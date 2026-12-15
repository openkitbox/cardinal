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
    /// Replace the current cap for every known key and route entry, and update queued requests.
    SyncKeyCaps {
        caps: Vec<(SlotKey, Option<usize>)>,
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
    /// Precomputed (key_slot, entry_slot) pairs per candidate, in dispatch
    /// order. Entry slot is `Some` whenever the candidate came from a route
    /// (it carries a route alias), capped or not; `None` for direct
    /// `provider/model` requests.
    pub slot_keys: Vec<(SlotKey, Option<SlotKey>)>,
    /// smart-sorted order: indices into the candidate list.
    pub order: Vec<usize>,
    /// Per-candidate concurrency caps (key_cap, entry_cap), pre-computed.
    pub caps: Vec<CandidateCaps>,
    /// Number of leading candidates (relative to this request's candidate
    /// slice) that belong to the primary pool. Candidates are ordered
    /// primaries-then-fallbacks; fallbacks are only tried after every primary
    /// is unavailable and no primary is waiting on concurrency capacity.
    pub primary_len: usize,
    /// Route/key cap snapshot generation used to prevent stale requests from
    /// replacing a newer dispatcher cap.
    pub cap_generation: u64,
    /// Reply channel: Some(Assignment) = assigned, None = timed out.
    pub reply: oneshot::Sender<Option<Assignment>>,
}

/// Concurrency caps and rest identity for one candidate.
#[derive(Clone, Debug)]
pub struct CandidateCaps {
    /// Key-level cap (None = unlimited).
    pub key_cap: Option<usize>,
    /// Route-entry-level cap (None = unlimited).
    pub entry_cap: Option<usize>,
    /// The candidate's upstream model, needed for a model-scoped rest lookup.
    pub model: Arc<str>,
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

/// Internal slot state for one candidate.
struct SlotState {
    /// Current number of in-flight requests using this slot.
    inflight: usize,
    /// Maximum allowed (None = unlimited).
    cap: Option<usize>,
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
    let mut authoritative_caps: Option<HashMap<SlotKey, Option<usize>>> = None;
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
                let current: std::collections::HashMap<SlotKey, Option<usize>> =
                    caps.iter().copied().collect();
                authoritative_caps = Some(current);
                if let Some(authoritative_caps) = authoritative_caps.as_ref() {
                    let mut changed_keys = Vec::new();
                    for (key, state) in &mut slots {
                        state.cap = authoritative_caps.get(key).copied().unwrap_or(Some(0));
                        changed_keys.push(*key);
                    }
                    for key in changed_keys {
                        publish_slot(&sink, &slots, key);
                    }
                    update_pending_caps(&mut pending, cap_generation, &slots, authoritative_caps);
                }
                let _ = reply.send(());
            }
        }
    }
}

/// Construct a SlotGuard for the given assignment.
fn make_slot_guard(
    req: &DispatchRequest,
    index: usize,
    release_tx: &mpsc::UnboundedSender<DispatchEvent>,
) -> SlotGuard {
    let (key_slot_key, entry_slot_key) = req.slot_keys[index];
    SlotGuard {
        key_slot_key,
        entry_slot_key,
        release_tx: release_tx.clone(),
    }
}

/// Result of trying one candidate's concurrency slots.
enum OneOutcome {
    /// The candidate was assigned, carrying its index and decision record.
    Assigned(usize, DispatchDecision),
    /// A usable candidate whose concurrency cap is full: wait for capacity
    /// rather than treating the candidate as unavailable.
    CapacityFull,
    /// A cap set to zero excludes the candidate; it is not a capacity wait.
    Excluded,
}

/// Try to assign a request to a candidate. Returns (index, decision) on success.
/// The caller (run) constructs the SlotGuard.
///
/// Two-stage assignment, matching the candidates' primaries-then-fallbacks
/// order:
/// 1. Walk the primaries in dispatch order. A resting or quota-blocked
///    candidate is skipped. If a primary is usable but only blocked by
///    concurrency capacity, remember it and, when no primary could be selected,
///    return None to wait for primary capacity — fallbacks are not an overflow
///    pool. A cap of zero counts as excluded/unusable, not capacity.
/// 2. Only when every primary is resting, quota-blocked, excluded, or there
///    are no primaries, try the fallbacks in order. If no fallback can serve
///    either, return None and let the existing wake timer / queue timeout
///    handle it.
fn try_assign(
    req: &DispatchRequest,
    slots: &mut HashMap<SlotKey, SlotState>,
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
    rest_cache: &RestCache,
    now: Timestamp,
) -> Option<(usize, DispatchDecision)> {
    // Build the full state vector, indexed by candidate index (not order
    // position) so consumers can look up states directly by candidate. Sized by
    // caps, not by `order`: states are indexed by the candidate index, and a
    // non-dense order would otherwise leave later indices out of bounds.
    let mut states = vec![CandidateState::Ready; req.caps.len()];

    let mut primary_capacity_wait = false;
    for &index in &req.order {
        if index >= req.primary_len {
            continue;
        }
        if is_unavailable(req, index, rest_cache, now) {
            states[index] = CandidateState::Rested;
            continue;
        }
        match try_one(req, index, slots, authoritative_caps, &mut states) {
            OneOutcome::Assigned(index, decision) => return Some((index, decision)),
            OneOutcome::CapacityFull => primary_capacity_wait = true,
            OneOutcome::Excluded => {}
        }
    }
    if primary_capacity_wait {
        return None;
    }

    for &index in &req.order {
        if index < req.primary_len {
            continue;
        }
        if is_unavailable(req, index, rest_cache, now) {
            states[index] = CandidateState::Rested;
            continue;
        }
        match try_one(req, index, slots, authoritative_caps, &mut states) {
            OneOutcome::Assigned(index, decision) => return Some((index, decision)),
            OneOutcome::CapacityFull | OneOutcome::Excluded => {}
        }
    }

    None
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
    match req.slot_keys[index].0 {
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

/// Try to assign a single candidate: full-capacity and zero-cap are distinct
/// outcomes so the primary stage can tell a capacity wait from exclusion.
fn try_one(
    req: &DispatchRequest,
    index: usize,
    slots: &mut HashMap<SlotKey, SlotState>,
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
    states: &mut [CandidateState],
) -> OneOutcome {
    let caps = &req.caps[index];
    let (key_slot_key, entry_slot_key) = req.slot_keys[index];
    let key_cap = slot_cap(key_slot_key, caps.key_cap, authoritative_caps);
    let entry_cap =
        entry_slot_key.map(|entry_key| slot_cap(entry_key, caps.entry_cap, authoritative_caps));

    // Refresh both slot caps before checking. Zero-cap exclusion wins over a
    // full sibling slot: a full key whose entry cap is 0 is Excluded (fallback
    // eligible), never CapacityFull (30s wait).
    {
        let key_state = slots.entry(key_slot_key).or_insert(SlotState {
            inflight: 0,
            cap: key_cap,
        });
        key_state.cap = key_cap;
    }
    if let Some(entry_key) = entry_slot_key {
        let cap = entry_cap.flatten();
        let entry_state = slots
            .entry(entry_key)
            .or_insert(SlotState { inflight: 0, cap });
        entry_state.cap = cap;
    }
    if key_cap == Some(0) || entry_cap == Some(Some(0)) {
        states[index] = CandidateState::Full;
        return OneOutcome::Excluded;
    }

    if let Some(cap) = key_cap {
        let key_state = slots.get(&key_slot_key).expect("key slot inserted above");
        if key_state.inflight >= cap {
            states[index] = CandidateState::Full;
            return OneOutcome::CapacityFull;
        }
    }
    if let Some(entry_key) = entry_slot_key
        && let Some(cap) = entry_cap.flatten()
    {
        let entry_state = slots.get(&entry_key).expect("entry slot inserted above");
        if entry_state.inflight >= cap {
            states[index] = CandidateState::Full;
            return OneOutcome::CapacityFull;
        }
    }

    // Both caps available: assign!

    // Increment inflight counts
    let key_state = slots
        .get_mut(&key_slot_key)
        .expect("key slot inserted above");
    key_state.inflight += 1;

    if let Some(entry_key) = entry_slot_key {
        let entry_state = slots
            .get_mut(&entry_key)
            .expect("entry slot inserted above");
        entry_state.inflight += 1;
    }

    states[index] = CandidateState::Selected;

    let decision = DispatchDecision {
        selected: index,
        candidates: states.to_vec(),
    };

    OneOutcome::Assigned(index, decision)
}

fn slot_cap(
    key: SlotKey,
    request_cap: Option<usize>,
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
) -> Option<usize> {
    authoritative_caps
        .map(|caps| caps.get(&key).copied().unwrap_or(Some(0)))
        .unwrap_or(request_cap)
}

fn update_pending_caps(
    pending: &mut VecDeque<PendingRequest>,
    generation: u64,
    slots: &HashMap<SlotKey, SlotState>,
    authoritative_caps: &HashMap<SlotKey, Option<usize>>,
) {
    for pending in pending {
        if pending.request.cap_generation > generation {
            continue;
        }
        for (index, (key, entry)) in pending.request.slot_keys.iter().enumerate() {
            pending.request.caps[index].key_cap = authoritative_caps
                .get(key)
                .copied()
                .unwrap_or_else(|| slots.get(key).map_or(Some(0), |state| state.cap));
            pending.request.caps[index].entry_cap = entry.and_then(|entry| {
                authoritative_caps
                    .get(&entry)
                    .copied()
                    .unwrap_or_else(|| slots.get(&entry).map_or(Some(0), |state| state.cap))
            });
        }
        pending.request.cap_generation = generation;
    }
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
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
    release_tx: &mpsc::UnboundedSender<DispatchEvent>,
    sink: &ActivitySink,
    rest_cache: &RestCache,
) {
    let now = Timestamp::now();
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
        if !has_possible_candidate(&entry.request, authoritative_caps) {
            let _ = entry.request.reply.send(None);
            continue;
        }
        match try_assign(&entry.request, slots, authoritative_caps, rest_cache, now) {
            Some((index, decision)) => {
                let key_slot = entry.request.slot_keys[index].0;
                let slot = make_slot_guard(&entry.request, index, release_tx);
                let _ = entry.request.reply.send(Some(Assignment {
                    index,
                    slot,
                    decision,
                }));
                publish_slot(sink, slots, key_slot);
            }
            None => {
                // Still blocked (a rest, capacity, or both): keep its place and
                // remember when rest admission could change.
                entry.wake_at = rest_wake(&entry.request, rest_cache, now);
                pending.push_back(entry);
            }
        }
    }
}

/// Whether any candidate is still admissible by cap alone. A resting account
/// counts as possible: its rest expires and the request becomes assignable
/// again, so only caps set to zero make a request permanently unassignable.
fn has_possible_candidate(
    req: &DispatchRequest,
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
) -> bool {
    req.order.iter().any(|&index| {
        let caps = &req.caps[index];
        let key_cap = slot_cap(req.slot_keys[index].0, caps.key_cap, authoritative_caps);
        let entry_cap = req.slot_keys[index]
            .1
            .map(|key| slot_cap(key, caps.entry_cap, authoritative_caps));
        key_cap != Some(0) && entry_cap != Some(Some(0))
    })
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
