//! Bounded, in-memory session affinity for relay candidate ordering.
//!
//! This module owns exactly two things: pure decision logic (session identity
//! and pin promotion) and the bounded [`StickyPins`] map with its invariants.
//! It knows nothing about HTTP, the database or routing policy: callers supply
//! the identity inputs and the authoritative quota state, and nothing
//! here performs I/O or holds a lock across a yield point.

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde_json::Value;

use super::candidates::Candidate;
use crate::openai_tier::OpenAiServiceTier;

/// Longest accepted explicit session id. Longer values are treated as absent.
const MAX_EXPLICIT_SESSION: usize = 128;
/// A pin is forgotten after this much inactivity; reclamation runs on write.
const IDLE_TTL: Duration = Duration::from_secs(6 * 60 * 60);
/// Upper bound on live pins; the least recently seen entry is evicted once full.
const MAX_PINS: usize = 10_000;

/// The resolved route alias or the full direct model name.
#[derive(Clone, Copy)]
pub(super) enum SessionScope<'a> {
    Alias(&'a str),
    Direct(&'a str),
}

/// The dispatch's scoped explicit identity (also used by Codex), and the
/// account pin key when pinning is enabled. Only a pin needs a body-derived key.
pub(super) struct SessionKeys {
    explicit: Option<String>,
    body_pin: Option<String>,
    pinning: bool,
}

impl SessionKeys {
    pub(super) fn derive(
        scope: SessionScope<'_>,
        caller_key_id: Option<i64>,
        explicit_id: Option<&str>,
        body: &Value,
        pinning: bool,
    ) -> Self {
        // Only explicit identities need distinct alias/direct domains. The tag
        // follows the validated ID, which cannot contain NUL.
        let (name, explicit_suffix) = match scope {
            SessionScope::Alias(name) => (name, "\0alias"),
            SessionScope::Direct(name) => (name, "\0direct"),
        };
        let scoped = |identity: &str, suffix: &str| {
            let caller = caller_key_id.map(|id| id.to_string());
            let caller = caller.as_deref().unwrap_or("local");
            crate::db::sha256_hex_segments(&[name, "\0", caller, "\0", identity, suffix])
        };
        let explicit = explicit_id.map(|id| scoped(id, explicit_suffix));
        let body_pin = (pinning && explicit.is_none()).then(|| {
            let seed = super::dialects::conversation_seed(body);
            let prefix: String = seed.chars().take(1024).collect();
            scoped(&crate::db::sha256_hex(&prefix), "")
        });
        Self {
            explicit,
            body_pin,
            pinning,
        }
    }

    pub(super) fn explicit(&self) -> Option<&str> {
        self.explicit.as_deref()
    }

    pub(super) fn pin(&self) -> Option<&str> {
        if self.pinning {
            self.explicit().or(self.body_pin.as_deref())
        } else {
            None
        }
    }
}

/// Whether an explicit value is a usable session id. The dispatch boundaries
/// validate once, before deriving any keys or forwarding an HTTP header.
#[must_use]
pub fn session_id_valid(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= MAX_EXPLICIT_SESSION && id.chars().all(|c| !c.is_control())
}

/// Hoist a pinned primary, keeping reasons and quota deadlines position-aligned.
/// The quota flags and deadlines come from ordering's existing snapshot pass;
/// fallbacks and exhausted candidates keep their place. Returns the diagnostic
/// token for the promotion decision.
#[must_use]
pub(super) fn promote(
    candidates: &mut [Candidate],
    reasons: &mut [String],
    blocked_until: &mut [Option<Timestamp>],
    exhausted: &[bool],
    pin: Option<&Pin>,
    sticky_enabled: bool,
) -> &'static str {
    debug_assert!(
        reasons.is_empty() || reasons.len() == candidates.len(),
        "verdict reasons must be position-aligned with the candidate list: {} reasons for {} candidates",
        reasons.len(),
        candidates.len()
    );
    debug_assert_eq!(
        blocked_until.len(),
        candidates.len(),
        "blocked deadlines must be position-aligned with the candidate list"
    );
    debug_assert_eq!(
        exhausted.len(),
        candidates.len(),
        "pin exhaustion flags must be position-aligned with the candidate list"
    );
    if !sticky_enabled {
        return "off";
    }
    let Some(pin) = pin else {
        return "miss";
    };
    let Some(position) = candidates.iter().position(|candidate| {
        candidate.key.id == pin.key_id
            && candidate.upstream_model == pin.upstream_model
            && candidate.service_tier == pin.service_tier
    }) else {
        return "gone";
    };
    if candidates[position].fallback {
        return "fallback";
    }
    if exhausted[position] {
        return "spent";
    }
    if position > 0 {
        candidates[..=position].rotate_right(1);
        // Reasons can be empty before the first quota probe.
        if position < reasons.len() {
            reasons[..=position].rotate_right(1);
        }
        blocked_until[..=position].rotate_right(1);
    }
    "hit"
}

/// One remembered upstream from a successful dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub key_id: i64,
    pub upstream_model: String,
    pub service_tier: OpenAiServiceTier,
    pub last_seen: Instant,
}

/// Bounded map of session key to last successful upstream. Every operation is
/// a short synchronous critical section; the lock is never held across an
/// await. Poisoning degrades to "no affinity" instead of panicking.
#[derive(Clone, Default)]
pub struct StickyPins {
    inner: Arc<RwLock<HashMap<String, Pin>>>,
}

impl StickyPins {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read a pin. Returns a small owned value, or `None` on a poisoned lock.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<Pin> {
        match self.inner.read() {
            Ok(guard) => guard.get(key).cloned(),
            Err(_) => {
                tracing::warn!("sticky pins lock poisoned on read; dispatching without affinity");
                None
            }
        }
    }

    /// Remember the upstream that just succeeded for `key`, refreshing its
    /// idle clock. Reclaims idle pins first, then the oldest until under
    /// [`MAX_PINS`]. This is the only place where eviction runs.
    pub fn record(
        &self,
        key: &str,
        key_id: i64,
        upstream_model: &str,
        service_tier: OpenAiServiceTier,
    ) {
        let pin = Pin {
            key_id,
            upstream_model: upstream_model.to_owned(),
            service_tier,
            last_seen: Instant::now(),
        };
        match self.inner.write() {
            Ok(mut guard) => {
                let now = pin.last_seen;
                guard.retain(|_, existing| {
                    now.saturating_duration_since(existing.last_seen) <= IDLE_TTL
                });
                guard.remove(key);
                while guard.len() >= MAX_PINS {
                    let Some(oldest) = guard
                        .iter()
                        .min_by_key(|(_, existing)| existing.last_seen)
                        .map(|(session, _)| session.clone())
                    else {
                        break;
                    };
                    guard.remove(&oldest);
                }
                guard.insert(key.to_owned(), pin);
            }
            Err(_) => {
                tracing::warn!("sticky pins lock poisoned on record; keeping previous pins");
            }
        }
    }

    /// Forget one session, e.g. after every candidate failed.
    pub fn clear(&self, key: &str) {
        match self.inner.write() {
            Ok(mut guard) => {
                guard.remove(key);
            }
            Err(_) => {
                tracing::warn!("sticky pins lock poisoned on clear; keeping previous pins");
            }
        }
    }
}
