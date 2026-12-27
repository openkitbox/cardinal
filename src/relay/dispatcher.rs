//! Centralized dispatcher: a single tokio task that atomically assigns
//! incoming requests to candidates. Replaces the per-request distributed
//! semaphore queuing with a global view of slot availability.
//!
//! The dispatcher owns all slot state and the pending queue. It knows
//! nothing about HTTP, upstreams, or protocols — only slot counts, FIFO
//! ordering, and the activity sink it announces occupancy to (so the GUI
//! mirrors live concurrency without polling the admin API).
//!
//! Account rest is not copied into the request: the dispatcher reads the live
//! [`RestCache`] on every assignment, so a rest inserted by one request (or
//! cleared by an operator) applies to every waiter immediately. Quota-blocked
//! candidates carry a deadline in [`CandidateCaps::blocked_until`] computed by
//! the relay and are treated as unavailable until it passes, waking the same
//! merged timer as resting candidates.
//!
//! Assignment is two-stage: the dispatcher serves primaries first and only
//! tries fallback candidates once every primary is unavailable (resting,
//! quota-blocked, excluded, or absent). A primary blocked only by concurrency
//! capacity makes the request wait for primary capacity instead of overflowing
//! into a fallback.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use jiff::Timestamp;
use tokio::sync::{mpsc, oneshot};

use super::rest_cache::RestCache;
use crate::activity::ActivitySink;

/// Events the dispatcher processes.
pub enum DispatchEvent {
    /// A new request to assign.
    Request(DispatchRequest),
    /// A slot was released (SlotGuard dropped).
    Release { key: SlotKey },
    /// A pending request timed out.
    Timeout { request_id: u64 },
    /// Admin query: current inflight count per key-level slot.
    QueryInflight {
        reply: oneshot::Sender<HashMap<u64, usize>>,
    },
    /// Replace the cap snapshot used for all new and pending requests.
    SyncKeyCaps {
        caps: Vec<(SlotKey, AdmissionCaps)>,
        generation: u64,
        reply: oneshot::Sender<()>,
    },
}

/// Namespaced key for the slot-state map. Prevents collision between raw
/// key IDs and hashed entry IDs.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum SlotKey {
    /// Key-level concurrency slot.
    Key(u64),
    /// Route-entry-level concurrency slot.
    Entry(u64),
}

/// Stable identity for one route entry's concurrency slot: (route, account
/// key, model) — exactly the entry's own identity. An entry's
/// `max_concurrency` therefore bounds that one account on that one route and
/// model; the same account on another route, or serving another model, gets
/// its own slot.
pub fn entry_slot_key(route_id: &str, key_id: i64, model: &str) -> SlotKey {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    route_id.hash(&mut hasher);
    key_id.hash(&mut hasher);
    model.hash(&mut hasher);
    SlotKey::Entry(hasher.finish())
}

/// A request for the dispatcher to assign a candidate.
pub struct DispatchRequest {
    /// Unique ID for timeout tracking.
    pub id: u64,
    /// The immutable slot identities, bootstrap caps and quota deadlines, shared
    /// by this dispatch and each reacquisition. Only the order changes.
    pub caps: Arc<[CandidateCaps]>,
    /// Indices of the remaining candidates in dispatch order.
    pub order: Vec<usize>,
    /// Number of leading candidates (relative to this request's candidate
    /// slice) that belong to the primary pool. Candidates are ordered
    /// primaries-then-fallbacks; fallbacks are only tried after every primary
    /// is unavailable and no primary is waiting on concurrency capacity.
    pub primary_len: usize,
    /// Reply channel: Some(Assignment) = assigned, None = timed out.
    pub reply: oneshot::Sender<Option<Assignment>>,
}

/// The authoritative admission limits for one slot.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdmissionCaps {
    /// Maximum simultaneous admissions; `None` means unlimited.
    pub max_concurrency: Option<usize>,
    /// Minimum time between admissions; `None` means unrestricted.
    pub interval_ms: Option<u64>,
}

/// A request-local cap snapshot used before the route cache has synchronized.
#[derive(Clone, Debug)]
pub struct CandidateCaps {
    /// Account slot and, on alias routes, the (route, account, model) slot.
    pub key_slot: SlotKey,
    pub entry_slot: Option<SlotKey>,
    /// Key-level cap (None = unlimited).
    pub key_cap: Option<usize>,
    /// Route-entry-level cap (None = unlimited).
    pub entry_cap: Option<usize>,
    /// Account-level minimum interval between admissions.
    pub key_interval_ms: Option<u64>,
    /// The candidate's upstream model, needed for a model-scoped rest lookup.
    pub model: Box<str>,
    /// When a quota snapshot reports this candidate's allowance exhausted:
    /// the latest future reset of any fully-used window. `None` = not quota
    /// blocked. Computed once per dispatch from the borrowed SmartCache
    /// snapshots; not a persistent second quota state.
    pub blocked_until: Option<Timestamp>,
}

/// The dispatcher's assignment of a candidate to a request.
pub struct Assignment {
    /// Index into `candidates`.
    pub index: usize,
    /// No other remaining candidate is admissible at assignment time.
    /// Temporary capacity waits still count as alternatives.
    pub is_last: bool,
    /// Slot handle: drop releases the slot.
    pub slot: SlotGuard,
    /// The dispatcher's lightweight decision record.
    pub decision: DispatchDecision,
}

/// Lightweight decision record: indices and states only, no candidate metadata.
/// The relay layer enriches this with labels/models to produce a DispatchTrace.
#[derive(Clone, Debug)]
pub struct DispatchDecision {
    /// Index of the selected candidate.
    pub selected: usize,
    /// State of each candidate, indexed by candidate index (not order position):
    /// `candidates[i]` describes the request's `candidates[i]`.
    pub candidates: Vec<CandidateState>,
}

/// State of one candidate during dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateState {
    /// Candidate was available and selected.
    Selected,
    /// Candidate was available but not selected (earlier candidate was chosen).
    Ready,
    /// The account or route entry is excluded by the current cap snapshot.
    Disabled,
    /// Candidate's concurrency cap was full.
    Full,
    /// Candidate's account was resting (cooldown) and was skipped.
    Rested,
}

/// RAII slot handle: drop releases the slot back to the dispatcher.
pub struct SlotGuard {
    /// The key-level slot to decrement on drop.
    key_slot_key: SlotKey,
    /// The entry-level slot to decrement on drop (if any).
    entry_slot_key: Option<SlotKey>,
    release_tx: mpsc::UnboundedSender<DispatchEvent>,
}

impl std::fmt::Debug for SlotGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotGuard")
            .field("key_slot_key", &self.key_slot_key)
            .field("entry_slot_key", &self.entry_slot_key)
            .finish()
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        // UnboundedSender::send never blocks and never fails silently when the
        // receiver is alive — the only error is a disconnected receiver, which
        // is a shutdown signal and safe to ignore.
        let _ = self.release_tx.send(DispatchEvent::Release {
            key: self.key_slot_key,
        });
        if let Some(entry_key) = self.entry_slot_key {
            let _ = self
                .release_tx
                .send(DispatchEvent::Release { key: entry_key });
        }
    }
}

/// Only occupancy is mutable. Every admission reads the current caps.
#[derive(Default)]
struct SlotState {
    inflight: usize,
    last_admission_at: Option<std::time::Instant>,
}

/// A request that couldn't be assigned immediately.
struct PendingRequest {
    request: DispatchRequest,
    /// When the earliest covering rest or quota-blocked deadline expires;
    /// `None` = waiting on capacity only, which a `Release` or `SyncKeyCaps`
    /// event wakes.
    wake_at: Option<std::time::Instant>,
}

/// Create a dispatcher channel pair. The sender is shared with the relay
/// for submitting requests; the receiver is consumed by [`run`].
pub fn channel() -> (
    mpsc::UnboundedSender<DispatchEvent>,
    mpsc::UnboundedReceiver<DispatchEvent>,
) {
    mpsc::unbounded_channel()
}

/// The dispatcher's main loop. Spawn this as a single tokio task.
///
/// The `release_tx` sender must feed back into the same event channel that
/// `rx` receives from. In production, clone the sender returned by
/// [`channel`] before passing the receiver here.
pub async fn run(
    mut rx: mpsc::UnboundedReceiver<DispatchEvent>,
    release_tx: mpsc::UnboundedSender<DispatchEvent>,
    sink: ActivitySink,
    rest_cache: RestCache,
) {
    let mut slots: HashMap<SlotKey, SlotState> = HashMap::new();
    let mut pending: VecDeque<PendingRequest> = VecDeque::new();
    let mut cap_generation = 0;
    // Once a route snapshot is synchronized, this is the sole authority for
    // initializing a slot. Request-local caps are only a bootstrap fallback
    // before the first snapshot reaches the dispatcher. This matters during
    // failover: the reacquire request may still carry the caps captured for
    // candidate A, while candidate B is a previously unseen slot.
    let mut authoritative_caps: Option<HashMap<SlotKey, AdmissionCaps>> = None;
    loop {
        // Register for rest-map changes BEFORE reading the map: a clear or a new
        // rest that lands between the drain and the wait must still wake us.
        let changed = rest_cache.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();

        // Assign whatever is assignable now. This runs after every event, so a
        // release, a cap change, a rest insert/clear and the rest timer all
        // funnel through one admission pass.
        drain_pending(
            &mut pending,
            &mut slots,
            authoritative_caps.as_ref(),
            &release_tx,
            &sink,
            &rest_cache,
        );

        // One merged timer for the whole queue: the earliest rest expiry.
        // Capacity-only waits have no deadline and are woken by their events.
        let wake = pending.iter().filter_map(|entry| entry.wake_at).min();
        let timer = async {
            match wake {
                Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(timer);

        let next = tokio::select! {
            event = rx.recv() => event,
            () = &mut changed => continue,
            () = &mut timer => continue,
        };
        let Some(event) = next else {
            // The relay dropped its sender: the dispatcher is shutting down.
            break;
        };

        match event {
            DispatchEvent::Request(req) => pending.push_back(PendingRequest {
                request: req,
                wake_at: None,
            }),
            DispatchEvent::Release { key } => {
                if let Some(state) = slots.get_mut(&key) {
                    state.inflight = state.inflight.saturating_sub(1);
                }
                publish_slot(&sink, &slots, key);
            }
            DispatchEvent::Timeout { request_id } => {
                if let Some(pos) = pending.iter().position(|p| p.request.id == request_id)
                    && let Some(req) = pending.remove(pos)
                {
                    let _ = req.request.reply.send(None);
                }
            }
            DispatchEvent::QueryInflight { reply } => {
                let counts: HashMap<u64, usize> = slots
                    .iter()
                    .filter_map(|(key, state)| match key {
                        SlotKey::Key(id) if state.inflight > 0 => Some((*id, state.inflight)),
                        _ => None,
                    })
                    .collect();
                let _ = reply.send(counts);
            }
            DispatchEvent::SyncKeyCaps {
                caps,
                generation,
                reply,
            } => {
                if generation < cap_generation {
                    let _ = reply.send(());
                    continue;
                }
                cap_generation = generation;
                authoritative_caps = Some(caps.into_iter().collect());
                for &key in slots.keys() {
                    publish_slot(&sink, &slots, key);
                }
                let _ = reply.send(());
            }
        }
    }
}

/// A full primary keeps the request waiting for primary capacity. Count it
/// as a retry alternative, just like any eligible fallback.
fn try_assign(
    req: &DispatchRequest,
    slots: &mut HashMap<SlotKey, SlotState>,
    authoritative_caps: Option<&HashMap<SlotKey, AdmissionCaps>>,
    rest_cache: &RestCache,
    now_std: std::time::Instant,
    release_tx: &mpsc::UnboundedSender<DispatchEvent>,
) -> Option<Assignment> {
    let mut states = vec![CandidateState::Ready; req.caps.len()];
    let mut selected = None;
    let mut eligible = 0;
    let mut primary_capacity_wait = false;
    // Once we have a winner, only look for one alternative; never reserve its slots.
    let primary = req.order.iter().filter(|&&i| i < req.primary_len);
    let fallback = req.order.iter().filter(|&&i| i >= req.primary_len);
    for &index in primary.chain(fallback) {
        if index >= req.primary_len && selected.is_none() && primary_capacity_wait {
            return None;
        }
        if is_unavailable(req, index, rest_cache, Timestamp::now()) {
            states[index] = CandidateState::Rested;
            continue;
        }
        let candidate = &req.caps[index];
        let Some((key_caps, entry_caps)) = enabled_caps(candidate, authoritative_caps) else {
            states[index] = CandidateState::Disabled;
            continue;
        };
        eligible += 1;
        if selected.is_some() {
            break;
        }
        let key_state = slots.get(&candidate.key_slot);
        let concurrency_full = key_caps
            .max_concurrency
            .is_some_and(|limit| key_state.is_some_and(|state| state.inflight >= limit));
        let interval_blocked = key_caps.interval_ms.is_some_and(|interval_ms| {
            key_state
                .and_then(|state| state.last_admission_at)
                .and_then(|last| last.checked_add(std::time::Duration::from_millis(interval_ms)))
                .is_some_and(|at| at > now_std)
        });
        let entry_full = candidate.entry_slot.is_some_and(|key| {
            entry_caps
                .and_then(|caps| caps.max_concurrency)
                .is_some_and(|limit| slots.get(&key).is_some_and(|state| state.inflight >= limit))
        });
        if concurrency_full || interval_blocked || entry_full {
            states[index] = CandidateState::Full;
            primary_capacity_wait = index < req.primary_len;
            continue;
        }
        selected = Some(index);
        if eligible > 1 {
            break;
        }
    }
    let index = selected?;
    let candidate = &req.caps[index];
    let (key_caps, _) = enabled_caps(candidate, authoritative_caps)?;
    slots.entry(candidate.key_slot).or_default().inflight += 1;
    if key_caps.interval_ms.is_some() {
        slots
            .entry(candidate.key_slot)
            .or_default()
            .last_admission_at = Some(now_std);
    }
    if let Some(entry) = candidate.entry_slot {
        slots.entry(entry).or_default().inflight += 1;
    }
    states[index] = CandidateState::Selected;
    Some(Assignment {
        index,
        is_last: eligible == 1,
        slot: SlotGuard {
            key_slot_key: candidate.key_slot,
            entry_slot_key: candidate.entry_slot,
            release_tx: release_tx.clone(),
        },
        decision: DispatchDecision {
            selected: index,
            candidates: states,
        },
    })
}

/// When the candidate is unavailable: the later of its account rest (keyed by
/// (key, model): a whole-key row covers every model, a model row only its own)
/// and its quota-exhaustion deadline. The caller compares with its clock so an
/// expired deadline never blocks.
fn unavailable_until(
    req: &DispatchRequest,
    index: usize,
    rest_cache: &RestCache,
) -> Option<Timestamp> {
    let mut deadline = req.caps[index].blocked_until;
    if let Some(key_id) = key_id(req, index)
        && let Some(rest) = rest_cache.rest_until(key_id, &req.caps[index].model)
    {
        deadline = Some(deadline.map_or(rest, |current| current.max(rest)));
    }
    deadline
}

/// Whether the candidate is currently resting or quota-blocked.
fn is_unavailable(
    req: &DispatchRequest,
    index: usize,
    rest_cache: &RestCache,
    now: Timestamp,
) -> bool {
    unavailable_until(req, index, rest_cache).is_some_and(|until| until > now)
}

/// The account key a candidate belongs to. The key slot is always `Key`; a
/// request that names only an entry slot has no account to rest-check.
fn key_id(req: &DispatchRequest, index: usize) -> Option<i64> {
    match req.caps[index].key_slot {
        SlotKey::Key(id) => i64::try_from(id).ok(),
        SlotKey::Entry(_) => None,
    }
}

/// The earliest future rest or quota-blocked deadline among the request's
/// candidates: what the merged timer must wait for. `None` = nothing to wake
/// for by time; capacity releases still wake the drain.
fn rest_wake(
    req: &DispatchRequest,
    rest_cache: &RestCache,
    now: Timestamp,
) -> Option<std::time::Instant> {
    let mut earliest: Option<Timestamp> = None;
    for &index in &req.order {
        if let Some(until) = unavailable_until(req, index, rest_cache).filter(|until| *until > now)
        {
            earliest = Some(earliest.map_or(until, |current| current.min(until)));
        }
    }
    earliest.and_then(|until| {
        // A future deadline must never collapse into an immediate refire or an
        // Instant overflow: cap far-future vendor timestamps to a bounded
        // horizon, and use checked addition for both the capped delay and the
        // conservative fallback so no unchecked Instant addition remains.
        const MAX_WAKE_HORIZON: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
        const FALLBACK_WAKE_DELAY: std::time::Duration = std::time::Duration::from_secs(30);
        let delay = std::time::Duration::try_from(until - now)
            .unwrap_or(FALLBACK_WAKE_DELAY)
            .min(MAX_WAKE_HORIZON);
        let base = std::time::Instant::now();
        base.checked_add(delay)
            .or_else(|| base.checked_add(FALLBACK_WAKE_DELAY))
    })
}

/// Try to assign every pending request that can run now, in arrival order.
///
/// The whole queue is scanned (n is tiny) instead of stopping at the head: a
/// request waiting on a resting account must not hold up a later request whose
/// accounts are ready. A request that still cannot run keeps its place and
/// records its earliest rest deadline for the merged timer; a capacity-only
/// wait has no deadline and is woken by its `Release`/`SyncKeyCaps` event.
fn drain_pending(
    pending: &mut VecDeque<PendingRequest>,
    slots: &mut HashMap<SlotKey, SlotState>,
    authoritative_caps: Option<&HashMap<SlotKey, AdmissionCaps>>,
    release_tx: &mpsc::UnboundedSender<DispatchEvent>,
    sink: &ActivitySink,
    rest_cache: &RestCache,
) {
    let now = Timestamp::now();
    let now_std = std::time::Instant::now();
    let mut scan = pending.len();
    while scan > 0 {
        scan -= 1;
        let Some(mut entry) = pending.pop_front() else {
            break;
        };
        // The relay may have already timed out waiting and dropped its receiver;
        // skip silently rather than handing a slot to nobody.
        if entry.request.reply.is_closed() {
            continue;
        }
        if !entry
            .request
            .order
            .iter()
            .any(|&index| enabled_caps(&entry.request.caps[index], authoritative_caps).is_some())
        {
            let _ = entry.request.reply.send(None);
            continue;
        }
        match try_assign(
            &entry.request,
            slots,
            authoritative_caps,
            rest_cache,
            now_std,
            release_tx,
        ) {
            Some(assignment) => {
                let key_slot = assignment.slot.key_slot_key;
                let _ = entry.request.reply.send(Some(assignment));
                publish_slot(sink, slots, key_slot);
            }
            None => {
                // Still blocked (a rest, capacity, or both): keep its place and
                // remember when rest admission could change.
                entry.wake_at = match (
                    rest_wake(&entry.request, rest_cache, now),
                    interval_wake(&entry.request, slots, authoritative_caps, now_std),
                ) {
                    (Some(rest), Some(interval)) => Some(rest.min(interval)),
                    (wake, None) | (None, wake) => wake,
                };
                pending.push_back(entry);
            }
        }
    }
}

fn interval_wake(
    req: &DispatchRequest,
    slots: &HashMap<SlotKey, SlotState>,
    authoritative_caps: Option<&HashMap<SlotKey, AdmissionCaps>>,
    now: std::time::Instant,
) -> Option<std::time::Instant> {
    req.order
        .iter()
        .filter_map(|&index| {
            let candidate = &req.caps[index];
            let (key, _) = enabled_caps(candidate, authoritative_caps)?;
            key.interval_ms.and_then(|_| {
                slots
                    .get(&candidate.key_slot)
                    .and_then(|state| state.last_admission_at)
                    .and_then(|last| {
                        key.interval_ms.and_then(|interval_ms| {
                            last.checked_add(std::time::Duration::from_millis(interval_ms))
                        })
                    })
                    .filter(|at| *at > now)
            })
        })
        .min()
}

fn enabled_caps(
    candidate: &CandidateCaps,
    authoritative_caps: Option<&HashMap<SlotKey, AdmissionCaps>>,
) -> Option<(AdmissionCaps, Option<AdmissionCaps>)> {
    let key = match authoritative_caps {
        Some(caps) => caps.get(&candidate.key_slot).copied()?,
        None => AdmissionCaps {
            max_concurrency: candidate.key_cap,
            interval_ms: candidate.key_interval_ms,
        },
    };
    let entry = match (candidate.entry_slot, authoritative_caps) {
        (Some(slot), Some(caps)) => Some(caps.get(&slot).copied()?),
        (Some(_), None) => Some(AdmissionCaps {
            max_concurrency: candidate.entry_cap,
            interval_ms: None,
        }),
        (None, _) => None,
    };
    (key.max_concurrency != Some(0) && entry.is_none_or(|caps| caps.max_concurrency != Some(0)))
        .then_some((key, entry))
}

/// Announce a key-level slot's occupancy (absolute, after the change) to the
/// live activity feed. An entry-level slot is one account on one route and
/// model and has no admin surface of its own, so only key slots are published.
fn publish_slot(sink: &ActivitySink, slots: &HashMap<SlotKey, SlotState>, key: SlotKey) {
    if let SlotKey::Key(id) = key
        && let Some(state) = slots.get(&key)
    {
        sink.slot(id as i64, state.inflight);
    }
}
