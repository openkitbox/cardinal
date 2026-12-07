//! Shared in-memory admission state for official OpenCode Go. All overlapping
//! scopes are checked atomically. Dispatcher caps remain independently owned;
//! the gate only limits recovery and counts sends until their permits settle.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};

use crate::opencode::{Go429, Go429Scope};

const FIRST_DELAY: i64 = 30;
const MAX_DELAY: i64 = 300;
const QUOTA_FALLBACK: i64 = 900;
// Bound the number of independently tracked accounts and models, including
// active sends. An expired cooldown still requires successful recovery;
// never evict an unfinished restriction to make room for a new scope.
const MAX_SCOPE_ENTRIES: usize = 4096;
// After successful batches at 1, 2, 4 and 8 concurrent sends, return admission
// to the existing dispatcher caps. This is a local recovery ramp, not an RPM
// policy or an estimate of the upstream's limits.
const LAST_RECOVERY_CAP: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoDenied {
    /// A strictly enforced absolute upstream/local cooldown.
    Cooldown(Timestamp),
    /// Recovery capacity is occupied, or a late 429 belongs to a wave whose
    /// deadline has elapsed. Normal slot-release events can wake actual waiters.
    RecoveryBusy,
    /// Internal state cannot establish safe admission.
    Unavailable,
}

impl GoDenied {
    /// Conservative positive client hint, rounded up so a fractional upstream
    /// deadline is never truncated. RecoveryBusy is not an absolute cooldown.
    pub fn retry_after_secs(self, now: Timestamp) -> u64 {
        match self {
            Self::Cooldown(until) => {
                let remaining = until - now;
                if remaining <= SignedDuration::ZERO {
                    return 1;
                }
                let whole = remaining.as_secs() as u64;
                whole
                    .saturating_add(u64::from(remaining.subsec_nanos() > 0))
                    .max(1)
            }
            Self::RecoveryBusy | Self::Unavailable => FIRST_DELAY as u64,
        }
    }
}

/// One instance per gateway process, shared across all Go credentials/routes.
#[derive(Clone, Default)]
pub struct GoBackpressure {
    inner: Arc<Mutex<State>>,
}

/// One admission at the final send boundary. Dropping without a successful
/// response releases capacity without advancing recovery.
pub struct GoPermit {
    gate: GoBackpressure,
    key_id: i64,
    model: Arc<str>,
    sequence: u64,
    settled: bool,
    provisional: Option<Go429>,
}

impl std::fmt::Debug for GoPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoPermit")
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct State {
    sequence: u64,
    service: ScopeState,
    accounts: HashMap<i64, ScopeState>,
    models: HashMap<Arc<str>, ScopeState>,
    // A header-level refusal is service-wide until its bounded body establishes
    // a narrower scope. Separate entries cannot erase concurrent restrictions.
    pending: HashMap<u64, Timestamp>,
}

#[derive(Default)]
struct ScopeState {
    inflight: usize,
    restriction: Option<Restriction>,
}

struct Restriction {
    until: Timestamp,
    // All sends already admitted when this wave was recorded are stale.
    cutoff: u64,
    delay: i64,
    cap: usize,
    successes: usize,
}

#[derive(Debug, Clone, Copy)]
enum RecoveryTransition {
    Ramp { cap: usize },
    Ready,
}

impl ScopeState {
    fn denial(&self, now: Timestamp) -> Option<GoDenied> {
        let restriction = self.restriction.as_ref()?;
        if now < restriction.until {
            Some(GoDenied::Cooldown(restriction.until))
        } else if self.inflight >= restriction.cap {
            Some(GoDenied::RecoveryBusy)
        } else {
            None
        }
    }

    fn reject(
        &mut self,
        admitted: u64,
        latest: u64,
        rejection: Go429,
        now: Timestamp,
    ) -> Timestamp {
        let trusted = rejection.trusted_until().filter(|until| *until > now);
        if let Some(current) = &mut self.restriction
            && admitted <= current.cutoff
        {
            // Same wave: only stronger upstream evidence may extend the wait.
            if let Some(until) = trusted.filter(|until| *until > current.until) {
                current.until = until;
                current.cutoff = latest;
                current.cap = 1;
                current.successes = 0;
            }
            return current.until;
        }
        let delay = if rejection.scope == Go429Scope::Account {
            QUOTA_FALLBACK
        } else {
            self.restriction
                .as_ref()
                .map_or(FIRST_DELAY, |previous| (previous.delay * 2).min(MAX_DELAY))
        };
        let fallback = now
            .checked_add(SignedDuration::from_secs(delay))
            .unwrap_or(Timestamp::MAX);
        let until = match rejection.scope {
            Go429Scope::Account => trusted.unwrap_or(fallback),
            _ => trusted.map_or(fallback, |until| until.max(fallback)),
        };
        self.restriction = Some(Restriction {
            until,
            cutoff: latest,
            delay,
            cap: 1,
            successes: 0,
        });
        until
    }

    fn release(&mut self, sequence: u64, success: bool) -> Option<RecoveryTransition> {
        self.inflight = self.inflight.saturating_sub(1);
        if let Some(restriction) = &mut self.restriction
            && success
            && sequence > restriction.cutoff
        {
            restriction.successes += 1;
            if restriction.successes >= restriction.cap {
                if restriction.cap == LAST_RECOVERY_CAP {
                    self.restriction = None;
                    return Some(RecoveryTransition::Ready);
                } else {
                    restriction.cap *= 2;
                    restriction.successes = 0;
                    return Some(RecoveryTransition::Ramp {
                        cap: restriction.cap,
                    });
                }
            }
        }
        None
    }

    fn idle(&self) -> bool {
        self.inflight == 0 && self.restriction.is_none()
    }

    fn acquire(&mut self) {
        self.inflight += 1;
    }
}

impl State {
    fn check(&self, key_id: i64, model: &str, now: Timestamp) -> Result<(), GoDenied> {
        let scopes = [
            Some(&self.service),
            self.accounts.get(&key_id),
            self.models.get(model),
        ];
        let mut denial = self.pending.values().copied().max().map(|until| {
            if until > now {
                GoDenied::Cooldown(until)
            } else {
                GoDenied::RecoveryBusy
            }
        });
        for scope in scopes.into_iter().flatten() {
            denial = match (denial, scope.denial(now)) {
                (Some(GoDenied::Cooldown(a)), Some(GoDenied::Cooldown(b))) => {
                    Some(GoDenied::Cooldown(a.max(b)))
                }
                (Some(GoDenied::Cooldown(a)), _) => Some(GoDenied::Cooldown(a)),
                (_, Some(GoDenied::Cooldown(b))) => Some(GoDenied::Cooldown(b)),
                (previous, current) => previous.or(current),
            };
        }
        if let Some(denial) = denial {
            return Err(denial);
        }
        if (self.accounts.len() >= MAX_SCOPE_ENTRIES && !self.accounts.contains_key(&key_id))
            || (self.models.len() >= MAX_SCOPE_ENTRIES && !self.models.contains_key(model))
        {
            return Err(GoDenied::Unavailable);
        }
        Ok(())
    }

    fn release(
        &mut self,
        key_id: i64,
        model: &str,
        sequence: u64,
        success: bool,
    ) -> [Option<RecoveryTransition>; 3] {
        // Until the refusal's scope is known, no previously admitted success
        // can establish recovery of any scope.
        let success = success && self.pending.is_empty();
        let service = self.service.release(sequence, success);
        let account = if let Some(account) = self.accounts.get_mut(&key_id) {
            let transition = account.release(sequence, success);
            if account.idle() {
                self.accounts.remove(&key_id);
            }
            transition
        } else {
            None
        };
        let model = if let Some(state) = self.models.get_mut(model) {
            let transition = state.release(sequence, success);
            if state.idle() {
                self.models.remove(model);
            }
            transition
        } else {
            None
        };
        [service, account, model]
    }
}

impl GoBackpressure {
    /// Non-reserving live snapshot for dispatcher candidate selection. Final
    /// admission MUST still use `try_acquire` immediately before sending.
    pub fn check(&self, key_id: i64, model: &str, now: Timestamp) -> Result<(), GoDenied> {
        let state = self.inner.lock().map_err(|_| GoDenied::Unavailable)?;
        state.check(key_id, model, now)
    }

    /// Atomically check every scope and reserve recovery capacity. No lock is
    /// retained by the returned permit or across network awaits.
    pub fn try_acquire(
        &self,
        key_id: i64,
        model: &str,
        now: Timestamp,
    ) -> Result<GoPermit, GoDenied> {
        let mut state = self.inner.lock().map_err(|_| GoDenied::Unavailable)?;
        state.check(key_id, model, now)?;
        let sequence = state.sequence.checked_add(1).ok_or(GoDenied::Unavailable)?;
        state.sequence = sequence;
        state.service.acquire();
        state.accounts.entry(key_id).or_default().acquire();
        let model = match state.models.get_key_value(model) {
            Some((existing, _)) => Arc::clone(existing),
            None => Arc::from(model),
        };
        state
            .models
            .entry(Arc::clone(&model))
            .or_default()
            .acquire();
        Ok(GoPermit {
            gate: self.clone(),
            key_id,
            model,
            sequence,
            settled: false,
            provisional: None,
        })
    }
}

impl GoPermit {
    pub fn observe_429(&mut self, fallback: Go429, now: Timestamp) {
        self.provisional = Some(fallback);
        if let Ok(mut state) = self.gate.inner.lock() {
            let until = fallback.trusted_until().unwrap_or(now);
            state.pending.insert(self.sequence, until);
        }
    }

    /// Publish a real 429 before releasing any dispatcher slot. Return the
    /// latest overlapping deadline so the caller can report it to the client.
    pub fn reject(mut self, rejection: Go429, now: Timestamp) -> GoDenied {
        self.reject_inner(rejection, now)
    }

    fn reject_inner(&mut self, rejection: Go429, now: Timestamp) -> GoDenied {
        self.settled = true;
        let Ok(mut state) = self.gate.inner.lock() else {
            return GoDenied::Unavailable;
        };
        let latest = state.sequence;
        state.pending.remove(&self.sequence);
        let scope = match rejection.scope {
            Go429Scope::Service => Some(&mut state.service),
            Go429Scope::Account => state.accounts.get_mut(&self.key_id),
            Go429Scope::Model => state.models.get_mut(&self.model),
        };
        let until = scope.map(|scope| scope.reject(self.sequence, latest, rejection, now));
        state.release(self.key_id, &self.model, self.sequence, false);
        let denial = match state.check(self.key_id, &self.model, now) {
            Err(GoDenied::Cooldown(until)) => GoDenied::Cooldown(until),
            _ => match until {
                Some(until) if until > now => GoDenied::Cooldown(until),
                Some(_) => GoDenied::RecoveryBusy,
                None => GoDenied::Unavailable,
            },
        };
        drop(state);
        tracing::warn!(scope = ?rejection.scope, served_model = %self.model, retry_at = ?rejection.retry_at, reset_at = ?rejection.reset_at, ?denial, "Go backpressure rejection");
        denial
    }

    /// Count a successful response in its own recovery generation only.
    pub fn success(mut self) {
        if self.provisional.is_none() {
            self.release(true);
        }
    }

    fn release(&mut self, success: bool) {
        if !self.settled {
            self.settled = true;
            // Map the guard to small transition facts; it is dropped before
            // entering tracing, including on the poison-error path.
            let transitions = self
                .gate
                .inner
                .lock()
                .map(|mut state| state.release(self.key_id, &self.model, self.sequence, success))
                .map_err(|_| ());
            match transitions {
                Ok(transitions) => {
                    for (scope, transition) in
                        [Go429Scope::Service, Go429Scope::Account, Go429Scope::Model]
                            .into_iter()
                            .zip(transitions)
                    {
                        match transition {
                            Some(RecoveryTransition::Ramp { cap }) => {
                                tracing::debug!(?scope, cap, "Go recovery capacity increased")
                            }
                            Some(RecoveryTransition::Ready) => {
                                tracing::debug!(?scope, "Go recovery completed")
                            }
                            None => {}
                        }
                    }
                }
                Err(_) => tracing::warn!("Go backpressure lock poisoned; admission disabled"),
            }
        }
    }
}

impl Drop for GoPermit {
    fn drop(&mut self) {
        if !self.settled
            && let Some(fallback) = self.provisional.take()
        {
            self.reject_inner(fallback, Timestamp::now());
        } else {
            self.release(false);
        }
    }
}
