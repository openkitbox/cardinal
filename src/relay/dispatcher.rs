//! Centralized dispatcher: a single tokio task that atomically assigns
//! incoming requests to candidates. Replaces the per-request distributed
//! semaphore queuing with a global view of slot availability.
//!
//! The dispatcher owns all slot state and the pending queue. It knows
//! nothing about HTTP, upstreams, or protocols — only slot counts, FIFO
//! ordering, and the activity sink it announces occupancy to (so the GUI
//! mirrors live concurrency without polling the admin API).

use std::collections::{HashMap, VecDeque};

use tokio::sync::{mpsc, oneshot};

use super::opencode_backpressure::{GoBackpressure, GoDenied};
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
    /// Route/key cap snapshot generation used to prevent stale requests from
    /// replacing a newer dispatcher cap.
    pub cap_generation: u64,
    /// A local Go denial is distinct from ordinary slot exhaustion.
    pub reply: oneshot::Sender<Result<Option<Assignment>, GoDenied>>,
}

/// Concurrency caps for one candidate.
#[derive(Clone, Debug)]
pub struct CandidateCaps {
    /// Key-level cap (None = unlimited).
    pub key_cap: Option<usize>,
    /// Route-entry-level cap (None = unlimited).
    pub entry_cap: Option<usize>,
    /// Whether this candidate is resting (cooldown). Rested candidates are
    /// deprioritized behind ready ones but still tried when nothing else is
    /// available.
    pub rested: bool,
    /// Only official Go candidates carry a served-model identity.
    pub go_model: Option<std::sync::Arc<str>>,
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
#[derive(Clone, Debug)]
pub enum CandidateState {
    /// Candidate was available and selected.
    Selected,
    /// Candidate was available but not selected (earlier candidate was chosen).
    Ready,
    /// Candidate's concurrency cap was full.
    Full,
    /// Candidate was resting (cooldown).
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
}

#[derive(Default)]
struct PendingQueue {
    requests: VecDeque<PendingRequest>,
    go_count: usize,
}

impl PendingQueue {
    fn push(&mut self, request: DispatchRequest) {
        self.go_count += usize::from(
            request
                .order
                .iter()
                .any(|&index| request.caps[index].go_model.is_some()),
        );
        self.requests.push_back(PendingRequest { request });
    }

    fn remove(&mut self, index: usize) -> Option<DispatchRequest> {
        let request = self.requests.remove(index)?.request;
        self.go_count -= usize::from(
            request
                .order
                .iter()
                .any(|&index| request.caps[index].go_model.is_some()),
        );
        Some(request)
    }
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
    go_gate: GoBackpressure,
) {
    let mut slots: HashMap<SlotKey, SlotState> = HashMap::new();
    let mut pending = PendingQueue::default();
    let mut cap_generation = 0;
    // Once a route snapshot is synchronized, this is the sole authority for
    // initializing a slot. Request-local caps are only a bootstrap fallback
    // before the first snapshot reaches the dispatcher. This matters during
    // failover: the reacquire request may still carry the caps captured for
    // candidate A, while candidate B is a previously unseen slot.
    let mut authoritative_caps: Option<HashMap<SlotKey, Option<usize>>> = None;
    while let Some(event) = rx.recv().await {
        match event {
            DispatchEvent::Request(req) => {
                match try_assign(&req, &mut slots, authoritative_caps.as_ref(), &go_gate) {
                    Ok(Some((index, decision))) => {
                        let key_slot = req.slot_keys[index].0;
                        let slot = make_slot_guard(&req, index, &release_tx);
                        let _ = req.reply.send(Ok(Some(Assignment {
                            index,
                            slot,
                            decision,
                        })));
                        publish_slot(&sink, &slots, key_slot);
                    }
                    Err(denial) => {
                        let _ = req.reply.send(Err(denial));
                    }
                    Ok(None) if !has_possible_candidate(&req, authoritative_caps.as_ref()) => {
                        let _ = req.reply.send(Ok(None));
                    }
                    Ok(None) => pending.push(req),
                }
            }
            DispatchEvent::Release { key } => {
                if let Some(state) = slots.get_mut(&key) {
                    state.inflight = state.inflight.saturating_sub(1);
                }
                publish_slot(&sink, &slots, key);
                // Try to assign pending requests
                drain_pending(
                    &mut pending,
                    &mut slots,
                    authoritative_caps.as_ref(),
                    &release_tx,
                    &sink,
                    &go_gate,
                );
            }
            DispatchEvent::Timeout { request_id } => {
                if let Some(pos) = pending
                    .requests
                    .iter()
                    .position(|p| p.request.id == request_id)
                    && let Some(req) = pending.remove(pos)
                {
                    let _ = req.reply.send(Ok(None));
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
                    update_pending_caps(
                        &mut pending.requests,
                        cap_generation,
                        &slots,
                        authoritative_caps,
                    );
                }
                let _ = reply.send(());
                drain_pending(
                    &mut pending,
                    &mut slots,
                    authoritative_caps.as_ref(),
                    &release_tx,
                    &sink,
                    &go_gate,
                );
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

/// Try to assign a request to a candidate. Returns (index, decision) on success.
/// The caller (run) constructs the SlotGuard.
///
/// Implements restLast: first tries ready (non-rested) candidates in order;
/// if none are available, falls back to rested candidates in order.
fn try_assign(
    req: &DispatchRequest,
    slots: &mut HashMap<SlotKey, SlotState>,
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
    go_gate: &GoBackpressure,
) -> Result<Option<(usize, DispatchDecision)>, GoDenied> {
    // Build the full state vector, indexed by candidate index (not order
    // position) so consumers can look up states directly by candidate.
    let mut states = vec![CandidateState::Ready; req.caps.len()];
    // Pass 1: try ready candidates in order.
    for &index in &req.order {
        let caps = &req.caps[index];
        if caps.rested || go_denial(req, index, go_gate).is_some() {
            states[index] = CandidateState::Rested;
            continue;
        }
        if let Some(result) = try_one(req, index, slots, authoritative_caps, &mut states) {
            return Ok(Some(result));
        }
    }

    // Pass 2: fall back to rested candidates in order.
    for &index in &req.order {
        let caps = &req.caps[index];
        if !caps.rested || go_denial(req, index, go_gate).is_some() {
            continue; // already tried in pass 1
        }
        if let Some(result) = try_one(req, index, slots, authoritative_caps, &mut states) {
            return Ok(Some(result));
        }
    }

    // Re-read after the slot walk: a concurrent 429 may have arrived.
    match blocked_request(req, authoritative_caps, go_gate) {
        Some(denial) => Err(denial),
        None => Ok(None),
    }
}

fn blocked_request(
    req: &DispatchRequest,
    caps: Option<&HashMap<SlotKey, Option<usize>>>,
    gate: &GoBackpressure,
) -> Option<GoDenied> {
    let mut now = None;
    let mut denial = None;
    for &index in &req.order {
        if candidate_possible(req, index, caps) {
            let model = req.caps[index].go_model.as_deref()?;
            let SlotKey::Key(id) = req.slot_keys[index].0 else {
                return Some(GoDenied::Unavailable);
            };
            let now = *now.get_or_insert_with(jiff::Timestamp::now);
            denial = longer_denial(denial, gate.check(id as i64, model, now).err()?, now);
        }
    }
    denial
}

fn go_denial(req: &DispatchRequest, index: usize, gate: &GoBackpressure) -> Option<GoDenied> {
    let model = req.caps[index].go_model.as_deref()?;
    let SlotKey::Key(id) = req.slot_keys[index].0 else {
        return Some(GoDenied::Unavailable);
    };
    gate.check(id as i64, model, jiff::Timestamp::now()).err()
}

fn longer_denial(
    previous: Option<GoDenied>,
    current: GoDenied,
    now: jiff::Timestamp,
) -> Option<GoDenied> {
    Some(
        previous
            .filter(|old| old.retry_after_secs(now) >= current.retry_after_secs(now))
            .unwrap_or(current),
    )
}

/// Try to assign a single candidate. Returns Some((index, decision))
/// on success, None if the candidate's slots are full.
fn try_one(
    req: &DispatchRequest,
    index: usize,
    slots: &mut HashMap<SlotKey, SlotState>,
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
    states: &mut [CandidateState],
) -> Option<(usize, DispatchDecision)> {
    let caps = &req.caps[index];
    let (key_slot_key, entry_slot_key) = req.slot_keys[index];
    let key_cap = slot_cap(key_slot_key, caps.key_cap, authoritative_caps);

    // Check key-level cap
    let key_state = slots.entry(key_slot_key).or_insert(SlotState {
        inflight: 0,
        cap: key_cap,
    });
    key_state.cap = key_cap;
    if let Some(cap) = key_state.cap
        && key_state.inflight >= cap
    {
        states[index] = CandidateState::Full;
        return None;
    }

    // Check entry-level cap (if this candidate is from a route entry)
    if let Some(entry_key) = entry_slot_key {
        let entry_cap = slot_cap(entry_key, caps.entry_cap, authoritative_caps);
        let entry_state = slots.entry(entry_key).or_insert(SlotState {
            inflight: 0,
            cap: entry_cap,
        });
        entry_state.cap = entry_cap;
        if let Some(cap) = entry_state.cap
            && entry_state.inflight >= cap
        {
            states[index] = CandidateState::Full;
            return None;
        }
    }

    // Both caps available: assign!

    // Increment inflight counts
    let key_state = slots.get_mut(&key_slot_key)?;
    key_state.inflight += 1;

    if let Some(entry_key) = entry_slot_key {
        let entry_state = slots.get_mut(&entry_key)?;
        entry_state.inflight += 1;
    }

    states[index] = CandidateState::Selected;

    let decision = DispatchDecision {
        selected: index,
        candidates: states.to_vec(),
    };

    Some((index, decision))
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

/// Try to assign pending requests after a slot release.
/// Preserve FIFO for ordinary saturation, but remove fully blocked Go requests
/// even behind a saturated head. A mixed blocked Go request cannot hold up
/// otherwise available candidates behind it.
fn drain_pending(
    pending: &mut PendingQueue,
    slots: &mut HashMap<SlotKey, SlotState>,
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
    release_tx: &mpsc::UnboundedSender<DispatchEvent>,
    sink: &ActivitySink,
    go_gate: &GoBackpressure,
) {
    let mut remaining = pending.requests.len();
    let mut fifo_full = false;
    while remaining > 0 {
        remaining -= 1;
        let Some(req) = pending.remove(0) else {
            break;
        };
        // The relay may have already timed out waiting and dropped its receiver;
        // skip silently rather than handing a slot to nobody.
        if req.reply.is_closed() {
            continue;
        }
        if !has_possible_candidate(&req, authoritative_caps) {
            let _ = req.reply.send(Ok(None));
            continue;
        }
        if fifo_full {
            if let Some(denial) = blocked_request(&req, authoritative_caps, go_gate) {
                let _ = req.reply.send(Err(denial));
            } else {
                pending.push(req);
            }
            continue;
        }
        match try_assign(&req, slots, authoritative_caps, go_gate) {
            Ok(Some((index, decision))) => {
                let key_slot = req.slot_keys[index].0;
                let slot = make_slot_guard(&req, index, release_tx);
                let _ = req.reply.send(Ok(Some(Assignment {
                    index,
                    slot,
                    decision,
                })));
                publish_slot(sink, slots, key_slot);
            }
            Err(denial) => {
                let _ = req.reply.send(Err(denial));
            }
            Ok(None) => {
                // A still-valid request is temporarily full: preserve FIFO and
                // wait for its release. Permanently invalid requests were
                // removed by `has_possible_candidate` above.
                fifo_full = !req
                    .order
                    .iter()
                    .any(|&index| go_denial(&req, index, go_gate).is_some());
                if fifo_full
                    && pending.go_count == 0
                    && !req
                        .order
                        .iter()
                        .any(|&index| req.caps[index].go_model.is_some())
                {
                    // Pure non-Go saturation: preserve the original O(1)
                    // stop at the head instead of walking the whole queue.
                    pending.requests.push_front(PendingRequest { request: req });
                    break;
                }
                pending.push(req);
            }
        }
    }
}

fn has_possible_candidate(
    req: &DispatchRequest,
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
) -> bool {
    req.order
        .iter()
        .any(|&index| candidate_possible(req, index, authoritative_caps))
}

fn candidate_possible(
    req: &DispatchRequest,
    index: usize,
    authoritative_caps: Option<&HashMap<SlotKey, Option<usize>>>,
) -> bool {
    let caps = &req.caps[index];
    let key_cap = slot_cap(req.slot_keys[index].0, caps.key_cap, authoritative_caps);
    let entry_cap = req.slot_keys[index]
        .1
        .map(|key| slot_cap(key, caps.entry_cap, authoritative_caps));
    key_cap != Some(0) && entry_cap != Some(Some(0))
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
