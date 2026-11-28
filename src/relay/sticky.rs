//! Bounded, in-memory session affinity for relay candidate ordering.
//!
//! This module owns exactly two things: pure decision logic (session identity
//! and pin promotion) and the bounded [`StickyPins`] map with its invariants.
//! It knows nothing about HTTP, the database or routing policy: callers supply
//! the identity inputs and the authoritative quota state, and nothing
//! here performs I/O or holds a lock across a yield point.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::candidates::Candidate;
use super::ordering::VerdictReasons;
use crate::openai_tier::OpenAiServiceTier;

/// Longest accepted explicit session id. Longer values are treated as absent.
const MAX_EXPLICIT_SESSION: usize = 128;
/// A pin is forgotten after this much inactivity; reclamation runs on write.
const IDLE_TTL: Duration = Duration::from_secs(6 * 60 * 60);
/// Upper bound on live pins; the least recently seen entry is evicted once full.
const MAX_PINS: usize = 10_000;

/// The caller's authoritative view of a pinned key, supplied to [`promote`].
/// Passing a value (rather than reading a cache inside `promote`) keeps the
/// promotion decision pure and lock-free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinState {
    /// Pinned key is ready and still has quota — safe to promote.
    Ready,
    /// Pinned key's quota is exhausted; a retry would fail the same way.
    Spent,
}

/// Derive the affinity key from `(scope, caller, session)`.
///
/// A printable, bounded explicit session id takes priority; otherwise the
/// first 1024 characters of the conversation seed are hashed. The result is
/// always an opaque digest — neither a prompt nor a raw session id is stored —
/// and including `scope` and `caller` prevents cross-route / cross-user pins.
#[must_use]
pub fn session_key(
    scope: &str,
    caller: &str,
    explicit_session: Option<&str>,
    body: &Value,
) -> String {
    let identity = explicit_session
        .filter(|id| session_id_valid(id))
        .map_or_else(
            || {
                let seed = super::dialects::conversation_seed(body);
                let prefix: String = seed.chars().take(1024).collect();
                crate::db::sha256_hex(&prefix)
            },
            str::to_owned,
        );
    crate::db::sha256_hex(&format!("{scope}\0{caller}\0{identity}"))
}

/// Whether an explicit header value is a usable session id. Shared with the
/// HTTP layer so the header is rejected once, by the same rule used here.
#[must_use]
pub fn session_id_valid(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= MAX_EXPLICIT_SESSION && id.chars().all(|c| !c.is_control())
}

/// Move the pinned candidate to the front of `ready`, carrying its verdict
/// reason along so reasons stay position-aligned. Returns the new order, the
/// realigned reasons and a diagnostic `sticky_why` token
/// (`hit` / `miss` / `gone` / `spent`).
///
/// `state` is the caller's verdict on the pinned key; no lock, database or
/// network access happens here. A candidate that is no longer ready, or is
/// spent, is never promoted. Resting candidates never reach this function:
/// the caller partitions them behind the ready list first.
#[must_use]
pub fn promote(
    mut ready: Vec<Candidate>,
    mut reasons: VerdictReasons,
    pin: Option<&Pin>,
    state: PinState,
) -> (Vec<Candidate>, VerdictReasons, &'static str) {
    let Some(pin) = pin else {
        return (ready, reasons, "miss");
    };
    let position = ready.iter().position(|candidate| {
        candidate.key.id == pin.key_id
            && candidate.upstream_model == pin.upstream_model
            && candidate.service_tier == pin.service_tier
    });
    let Some(position) = position else {
        return (ready, reasons, "gone");
    };
    match state {
        PinState::Spent => return (ready, reasons, "spent"),
        PinState::Ready => {}
    }
    if position > 0 {
        let candidate = ready.remove(position);
        ready.insert(0, candidate);
        // Reasons can be empty before the first quota probe. Move a reason
        // only when the pinned position actually exists in that vector.
        if position < reasons.len() {
            let reason = reasons.remove(position);
            reasons.insert(0, reason);
        }
    }
    (ready, reasons, "hit")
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
