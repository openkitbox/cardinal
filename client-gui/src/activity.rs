//! Live-activity feed (GUI side of `cardinal_api::activity`): drains the SSE
//! subscription to the standalone gateway's `/api/activity` (reconnect +
//! reseed live in `crate::gateway_client`) into a single GPUI entity the
//! status pages observe. The entity owns every event application — pages
//! only render `live()` and react to the persisted counter.
//!
//! Semantics (mirrors the publisher's): the feed is decorative, the ledger
//! is truth. A lost event heals two ways — a slow ticker re-reads the ledger
//! and sweeps ghost rows, and the pages re-query on `persisted` bumps.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::Timestamp;

use gpui::{Context, Hsla};

use crate::gateway_client::backoff_delay;
use cardinal_api::activity::{ActivityEvent, EndMetrics, EndStatus, PersistedRequest, StartEvent};
use cardinal_api::admin::Bootstrap;

use crate::runtime::{ActivitySubscription, GatewayRuntime};

/// A live row that saw no event for this long lost its End: sweep it. (The
/// clock is the last event, not the start — long streams stay alive as long
/// as Progress keeps arriving.)
const LIVE_TTL: Duration = Duration::from_secs(600);
/// Safety-net poll interval: heals dropped events and ages the live labels.
const POLL: Duration = Duration::from_secs(15);
/// Short debounce before the first persisted Usage reload reconciles its preview
/// with the authoritative ledger.
pub(crate) const PERSISTED_RELOAD_DEBOUNCE: Duration = Duration::from_millis(100);
/// Trailing delay after a Usage load completes before retrying a dirty load.
pub(crate) const USAGE_TRAILING_RELOAD_DELAY: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivityDrainAction {
    Acquire,
    Wait(Duration),
    Stop,
}

pub(crate) struct ActivityDrainState {
    action: ActivityDrainAction,
    failures: u32,
    connected_once: bool,
}

impl ActivityDrainState {
    pub(crate) fn new() -> Self {
        Self {
            action: ActivityDrainAction::Acquire,
            failures: 0,
            connected_once: false,
        }
    }

    pub(crate) fn action(&mut self) -> ActivityDrainAction {
        let action = self.action;
        if matches!(action, ActivityDrainAction::Wait(_)) {
            self.action = ActivityDrainAction::Stop;
        }
        action
    }

    pub(crate) fn receiver_closed(&mut self) {
        let delay = backoff_delay(self.failures);
        self.failures = self.failures.saturating_add(1);
        self.action = ActivityDrainAction::Wait(delay);
    }

    pub(crate) fn runtime_unavailable(&mut self) {
        self.action = ActivityDrainAction::Stop;
    }

    pub(crate) fn delay_elapsed(&mut self) {
        self.action = ActivityDrainAction::Acquire;
    }

    pub(crate) fn connection_frame_received(&mut self) -> bool {
        let reconnected = self.connected_once;
        self.connected_once = true;
        reconnected
    }

    pub(crate) fn stable_event_received(&mut self) {
        self.failures = 0;
    }
}

/// State token for a debounced persisted reload. Replacing or invalidating the
/// token makes an already sleeping timer a no-op when it wakes.
#[derive(Default)]
pub(crate) struct PersistedReloadGuard {
    next: u64,
    armed: Option<u64>,
}

impl PersistedReloadGuard {
    pub(crate) fn arm(&mut self) -> Option<u64> {
        if self.armed.is_some() {
            return None;
        }
        self.next = self.next.wrapping_add(1);
        self.armed = Some(self.next);
        Some(self.next)
    }

    pub(crate) fn invalidate(&mut self) {
        self.armed = None;
    }

    pub(crate) fn complete(&mut self, token: u64) -> bool {
        if self.armed == Some(token) {
            self.armed = None;
            true
        } else {
            false
        }
    }
}

/// A feed revision observed by a ledger-backed page. Resync is a separate
/// stream-continuity signal; it does not imply a persisted ledger event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LedgerReloadEvent {
    Resync,
    Persisted {
        revision: u64,
    },
    PersistedBatch {
        revision: u64,
    },
    /// The page itself reloaded: the pending debounce is stale and must not
    /// fire a second read.
    ManualReload,
    CursorInvalidation,
    TabInvalidation,
    TimerComplete(u64),
}

/// What the page must do with its HTTP reload after one [`LedgerReloadEvent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LedgerReloadAction {
    None,
    ReloadNow,
    Schedule(u64),
}

/// The revision change a ledger-backed page should consume from one observer
/// pass. A resync is authoritative for the persisted revision visible in that
/// same pass, so it suppresses a second persisted action; a later persisted
/// revision is still returned normally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LedgerRevisionChange {
    None,
    Resync,
    Persisted(u64),
}

/// Tracks the revisions covered by each observer pass without allowing an old
/// persisted snapshot to look new after a resync.
#[derive(Default)]
pub(crate) struct LedgerRevisionObserver {
    seen_resync: u64,
    resync_baseline: u64,
}

impl LedgerRevisionObserver {
    pub(crate) fn new(seen_resync: u64, persisted_baseline: u64) -> Self {
        Self {
            seen_resync,
            resync_baseline: persisted_baseline,
        }
    }

    pub(crate) fn observe(&mut self, resync: u64, persisted: u64) -> LedgerRevisionChange {
        if resync != self.seen_resync {
            self.seen_resync = resync;
            // The resync read is authoritative for the persisted revision visible
            // in this same pass, but its snapshot may be older than the current
            // baseline. Keep the upper bound so repeating that old snapshot is
            // ignored rather than emitted as a new persisted revision.
            self.resync_baseline = self.resync_baseline.max(persisted);
            return LedgerRevisionChange::Resync;
        }
        if persisted > self.resync_baseline {
            self.resync_baseline = persisted;
            return LedgerRevisionChange::Persisted(persisted);
        }
        LedgerRevisionChange::None
    }
}

/// Pure decision state for feed-driven ledger reloads: the pages own the HTTP
/// orchestration, this state machine owns coalescing and cancellation.
#[derive(Default)]
pub(crate) struct LedgerReloadState {
    guard: PersistedReloadGuard,
    last_persisted_revision: Option<u64>,
}

impl LedgerReloadState {
    pub(crate) fn cancel(&mut self) {
        self.guard.invalidate();
    }

    pub(crate) fn reduce(&mut self, active: bool, event: LedgerReloadEvent) -> LedgerReloadAction {
        match event {
            LedgerReloadEvent::Resync => {
                self.guard.invalidate();
                if active {
                    LedgerReloadAction::ReloadNow
                } else {
                    LedgerReloadAction::None
                }
            }
            LedgerReloadEvent::Persisted { revision }
            | LedgerReloadEvent::PersistedBatch { revision } => {
                if self
                    .last_persisted_revision
                    .is_some_and(|last| revision <= last)
                {
                    return LedgerReloadAction::None;
                }
                self.last_persisted_revision = Some(revision);
                if active {
                    self.guard
                        .arm()
                        .map_or(LedgerReloadAction::None, LedgerReloadAction::Schedule)
                } else {
                    LedgerReloadAction::None
                }
            }
            LedgerReloadEvent::ManualReload
            | LedgerReloadEvent::CursorInvalidation
            | LedgerReloadEvent::TabInvalidation => {
                self.guard.invalidate();
                if active {
                    LedgerReloadAction::ReloadNow
                } else {
                    LedgerReloadAction::None
                }
            }
            LedgerReloadEvent::TimerComplete(token) => {
                if self.guard.complete(token) && active {
                    LedgerReloadAction::ReloadNow
                } else {
                    LedgerReloadAction::None
                }
            }
        }
    }
}

/// A pure single-flight coordinator for the Usage page's heavier aggregate load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UsageReloadEvent {
    Persisted,
    Manual,
    Resync,
    LoadStarted,
    LoadFinished,
    Deactivate,
    TimerComplete(u64),
}

/// The I/O decision for one Usage reload event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UsageReloadAction {
    None,
    ReloadNow,
    Schedule { token: u64, delay: Duration },
}

/// Pure coordinator for the Usage page's single-flight aggregate query.
/// RequestsPage deliberately continues to use [`LedgerReloadState`], whose
/// short persisted debounce is appropriate for its lighter query.
#[derive(Default)]
pub(crate) struct UsageReloadState {
    in_flight: bool,
    dirty: bool,
    next_timer: u64,
    armed_timer: Option<u64>,
}

impl UsageReloadState {
    pub(crate) fn reduce(&mut self, active: bool, event: UsageReloadEvent) -> UsageReloadAction {
        match event {
            UsageReloadEvent::Persisted => {
                if self.in_flight {
                    self.dirty = true;
                    return UsageReloadAction::None;
                }
                if !active || self.armed_timer.is_some() {
                    return UsageReloadAction::None;
                }
                let token = self.arm_timer();
                UsageReloadAction::Schedule {
                    token,
                    delay: PERSISTED_RELOAD_DEBOUNCE,
                }
            }
            UsageReloadEvent::Manual | UsageReloadEvent::Resync => {
                self.invalidate_timer();
                self.dirty = false;
                if !active {
                    return UsageReloadAction::None;
                }
                let token = self.arm_timer();
                UsageReloadAction::Schedule {
                    token,
                    delay: PERSISTED_RELOAD_DEBOUNCE,
                }
            }
            UsageReloadEvent::Deactivate => {
                self.in_flight = false;
                self.dirty = false;
                self.invalidate_timer();
                UsageReloadAction::None
            }
            UsageReloadEvent::LoadStarted => {
                self.in_flight = true;
                self.dirty = false;
                UsageReloadAction::None
            }
            UsageReloadEvent::LoadFinished => {
                self.in_flight = false;
                if !active || !self.dirty || self.armed_timer.is_some() {
                    return UsageReloadAction::None;
                }
                let token = self.arm_timer();
                UsageReloadAction::Schedule {
                    token,
                    delay: USAGE_TRAILING_RELOAD_DELAY,
                }
            }
            UsageReloadEvent::TimerComplete(token) => {
                if self.armed_timer != Some(token) {
                    return UsageReloadAction::None;
                }
                self.armed_timer = None;
                self.dirty = false;
                if active {
                    UsageReloadAction::ReloadNow
                } else {
                    UsageReloadAction::None
                }
            }
        }
    }

    fn arm_timer(&mut self) -> u64 {
        self.next_timer = self.next_timer.wrapping_add(1);
        self.armed_timer = Some(self.next_timer);
        self.next_timer
    }

    pub(crate) fn timer_matches(&self, token: u64) -> bool {
        self.armed_timer == Some(token)
    }

    pub(crate) fn invalidate_timer(&mut self) {
        self.armed_timer = None;
    }
}

/// How many finished attempts the settled ring retains (newest first); the
/// oldest are dropped past the cap. An End moves the attempt out of `live`
/// into this buffer instead of dropping it.
///
/// This is retention, not display. The feed filters this ring by caller, so
/// retention has to outrun the display limit by enough that one client's
/// newest rows survive the traffic of every other client between them —
/// retaining only a screenful would leave a filtered feed showing the two or
/// three rows that client happened to own gateway-wide. The feed's own limit
/// (`pages::feed::FEED_LIMIT`) decides how many of these are drawn.
pub(crate) const SETTLED_CAP: usize = 256;

/// One in-flight relay attempt (one ledger row once it settles).
#[derive(Clone)]
pub(crate) struct LiveAttempt {
    /// Gateway identity shared by the live and settled projections.
    pub origin: u32,
    pub seq: u64,
    pub client_model: String,
    /// Route alias when the client hit a route (None = direct provider/model).
    pub route: Option<String>,
    /// The reasoning effort the client asked for, as pushed with Start.
    pub effort: Option<String>,
    pub account: Option<String>,
    pub served_model: String,
    /// The caller's identity (gateway key label); None renders as 本机.
    pub caller: Option<String>,
    /// Who the caller is, by id: the gateway key and its owning user. The
    /// feed's client filter matches on these (a label is clipped and only
    /// unique per user); None = a loopback or in-process call.
    pub caller_key_id: Option<i64>,
    pub caller_user_id: Option<i64>,
    /// Which client the request's User-Agent named; display wins over `caller`.
    pub agent: Option<String>,
    /// The provider key serving the attempt (identity for stage matching —
    /// the account label is a clipped display string, the id is not).
    pub key_id: Option<i64>,
    pub stream: bool,
    /// True once First arrived: the client is receiving bytes.
    pub streaming: bool,
    pub started: Instant,
    /// Last event for this attempt — the ghost sweep clocks this, not `started`.
    last_seen: Instant,
    /// Client-bound wire bytes so far (throttled Progress snapshots).
    pub bytes: u64,
}

impl LiveAttempt {
    /// Phase label: connecting until the first byte, streaming after (a
    /// non-streaming attempt stays "connecting" — headers-to-body is not
    /// observed).
    pub(crate) fn phase(&self) -> &'static str {
        if self.streaming {
            if self.stream {
                "传输中"
            } else {
                "接收中"
            }
        } else {
            "连接中"
        }
    }

    /// Settle the attempt into the feed's GUI-local projection, stamped with the
    /// End status, the ledger metrics the End carried, the settle time and the
    /// Start→End duration. The single owner of the field mapping, so the End arm
    /// just calls it.
    fn into_settled(self, status: EndStatus, metrics: EndMetrics, now: Instant) -> SettledAttempt {
        SettledAttempt {
            origin: self.origin,
            seq: self.seq,
            client_model: self.client_model,
            route: self.route,
            effort: self.effort,
            account: self.account,
            served_model: self.served_model,
            caller: self.caller,
            caller_key_id: self.caller_key_id,
            caller_user_id: self.caller_user_id,
            agent: self.agent,
            status,
            metrics,
            settled_at: Timestamp::now(),
            duration: now.saturating_duration_since(self.started),
        }
    }
}

/// One finished relay attempt: a live row that saw its End, kept in the
/// settled ring so it stays visible on the 动态 feed after it resolves. A
/// GUI-local projection of the attempt's display fields — NOT a ledger row
/// (the 请求 page owns the full record).
#[derive(Clone)]
pub(crate) struct SettledAttempt {
    /// Gateway identity inherited from the live attempt.
    pub origin: u32,
    pub seq: u64,
    /// Model id as the client sent it (route alias or `provider/model`).
    pub client_model: String,
    /// Route alias when the client hit a route (None = direct provider/model).
    pub route: Option<String>,
    /// The reasoning effort inherited from Start — the settled row's badge.
    pub effort: Option<String>,
    /// Account (key) label; the served model stands in when None.
    pub account: Option<String>,
    pub served_model: String,
    /// The caller's identity (gateway key label); None renders as 本机.
    pub caller: Option<String>,
    /// Who the caller is, by id — the feed's client filter matches on these
    /// (see [`LiveAttempt::caller_key_id`]).
    pub caller_key_id: Option<i64>,
    pub caller_user_id: Option<i64>,
    /// Which client the request's User-Agent named; display wins over `caller`.
    pub agent: Option<String>,
    /// How the attempt ended — colours the row (ok muted, error danger).
    pub status: EndStatus,
    /// The ledger's numbers for this attempt, as the End carried them: the
    /// settled row's speed reads them (output tokens over the decode window).
    pub metrics: EndMetrics,
    /// When End landed: the row's timestamp.
    pub settled_at: Timestamp,
    /// Start → End on the feed's own clock — the same clock the live row
    /// counted up, so a row does not jump when it settles. The ledger's
    /// `total_ms` (in [`Self::metrics`]) is what the speed divides by.
    pub duration: Duration,
}

/// The single feed entity: every event lands here, pages observe it.
pub(crate) struct ActivityFeed {
    /// In-flight attempts keyed by (origin, seq) — cross-process unique.
    live: HashMap<(u32, u64), LiveAttempt>,
    /// Insertion order, for stable rendering (newest last).
    order: Vec<(u32, u64)>,
    /// Finished attempts, newest first: a ring capped at [`SETTLED_CAP`].
    settled: VecDeque<SettledAttempt>,
    /// An event landed since the last ticker beat (drives the slow heal poll).
    dirty: bool,
    /// Bumped when a persisted batch lands; pages use it to consume the
    /// in-memory request projection without treating it as a reload signal.
    persisted: u64,
    /// The newest batch awaiting the requests page, newest first. Taking it
    /// moves the summaries once; no cumulative ring is replayed per revision.
    persisted_requests: Vec<PersistedRequest>,
    /// Bumped whenever the live attempt projection changes. Pages use this
    /// revision to distinguish a lifecycle update from persisted-only events;
    /// the feed remains the sole owner of live state.
    live_revision: u64,
    /// Bumped whenever a dispatched attempt starts or resolves — i.e. when a
    /// key's concurrency slot is taken or released. Pages showing live
    /// occupancy reload on this (not `persisted`: a settled request has already
    /// freed its slot, so a post-hoc read always sees zero).
    slot_changes: u64,
    /// Live key-level occupancy mirrored from `slot` events (absolute counts).
    /// The dispatcher is the single owner of slot state; this is its value
    /// pushed to the client, not a client-side tally.
    key_inflight: HashMap<i64, u32>,
    /// Bumped when the stream (re)connected or lagged: any mirror may be
    /// stale, so pages do one authoritative re-read.
    resync: u64,
    /// The pushed bootstrap document (the subscription's connect frame):
    /// every parameterless page read — providers, keys, routes, rests, quota
    /// snapshots, gateway keys, model-success. Pages render their slice from
    /// it, so opening the client costs one connection instead of a request
    /// per page. None until the frame lands.
    bootstrap: Option<Arc<Bootstrap>>,
    /// Bumped when the gateway announces a finished quota probe round: the
    /// snapshots in the database moved, so quota-showing pages re-read.
    quota_rev: u64,
    /// Bumped when a bootstrap lands: pages re-apply their slice.
    bootstrap_rev: u64,
}

impl ActivityFeed {
    pub(crate) fn new(cx: &mut Context<Self>) -> Self {
        let mut this = Self {
            live: HashMap::new(),
            order: Vec::new(),
            settled: VecDeque::new(),
            dirty: false,
            persisted: 0,
            persisted_requests: Vec::new(),
            live_revision: 0,
            slot_changes: 0,
            key_inflight: HashMap::new(),
            resync: 0,
            bootstrap: None,
            bootstrap_rev: 0,
            quota_rev: 0,
        };
        this.start_drain(cx);
        this.start_ticker(cx);
        this
    }

    /// In-flight attempts in arrival order.
    pub(crate) fn live(&self) -> impl Iterator<Item = &LiveAttempt> {
        self.order.iter().filter_map(|key| self.live.get(key))
    }

    /// Finished attempts, newest first (the settled ring).
    pub(crate) fn settled(&self) -> impl Iterator<Item = &SettledAttempt> {
        self.settled.iter()
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.live.is_empty()
    }

    pub(crate) fn persisted(&self) -> u64 {
        self.persisted
    }

    /// Live-projection revision: bumped for Start, First, Progress, End and
    /// stale-row sweeps. It is a render signal only; it never triggers I/O.
    pub(crate) fn live_revision(&self) -> u64 {
        self.live_revision
    }

    /// Move the pending summaries to their sole UI consumer. Bodies and
    /// credentials are not part of this projection.
    pub(crate) fn take_persisted_requests(&mut self) -> Vec<PersistedRequest> {
        std::mem::take(&mut self.persisted_requests)
    }

    /// Slot-change revision: bumped per `slot` event, so a page that mirrors
    /// live concurrency swings repaints when it actually changed.
    pub(crate) fn slot_changes(&self) -> u64 {
        self.slot_changes
    }

    /// Live key-level occupancy, as last published by the dispatcher. Absolute
    /// counts: a key with no entry has not changed hands since the last resync.
    pub(crate) fn key_inflight(&self) -> &HashMap<i64, u32> {
        &self.key_inflight
    }

    /// A resync invalidates all client-side mirrors but does not represent a
    /// persisted ledger update. The next independent persisted event has its
    /// own revision and is handled normally by page observers.
    pub(crate) fn resync(&self) -> u64 {
        self.resync
    }

    /// The pushed bootstrap document, if the connect frame has landed.
    pub(crate) fn bootstrap(&self) -> Option<&Bootstrap> {
        self.bootstrap.as_deref()
    }

    /// Bootstrap revision: bumped when a pushed document lands, so each page
    /// re-applies its slice exactly once per connect.
    pub(crate) fn bootstrap_rev(&self) -> u64 {
        self.bootstrap_rev
    }

    /// Quota-refresh revision: bumped per `QuotaRefreshed` event, so the
    /// account page re-reads its snapshots exactly when a probe round landed.
    pub(crate) fn quota_rev(&self) -> u64 {
        self.quota_rev
    }

    /// One synthetic persisted bump without an SSE event: used when the
    /// gateway link heals (unreachable → connected). The pump's first connect
    /// deliberately baselines without emitting Persisted, so without this the
    /// pages whose loads failed while the gateway was down would stay errored
    /// until real traffic lands.
    pub(crate) fn notify_persisted(&mut self, cx: &mut Context<Self>) {
        self.persisted_requests.clear();
        self.persisted += 1;
        cx.notify();
    }

    /// Apply one wire event. Unknown ids are ignored (events can arrive for
    /// attempts whose Start predates this listener or got dropped). Persisted
    /// bumps its counter immediately — that is the whole point of the event
    /// (pages refresh the moment rows land, not at the next ticker beat).
    fn apply(&mut self, event: ActivityEvent, cx: &mut Context<Self>) {
        // The connect frame: the whole page snapshot, pushed once. Store it,
        // seed the occupancy mirror from it (so a fresh subscription needs no
        // admin round-trip), and stop — nothing else consumes it.
        let event = match event {
            ActivityEvent::Bootstrap(document) => {
                self.key_inflight = document
                    .keys
                    .iter()
                    .filter_map(|key| {
                        key.inflight
                            .map(|inflight| (key.id, inflight.max(0) as u32))
                    })
                    .collect();
                self.bootstrap = Some(document);
                self.bootstrap_rev += 1;
                self.slot_changes += 1;
                cx.notify();
                return;
            }
            other => other,
        };
        match event {
            ActivityEvent::Persisted => {
                self.persisted_requests.clear();
                self.persisted += 1;
                cx.notify();
            }
            ActivityEvent::PersistedBatch { requests } => {
                self.persisted_requests = requests.into_iter().rev().collect();
                self.persisted += 1;
                cx.notify();
            }
            ActivityEvent::Slot { key_id, inflight } => {
                self.key_inflight.insert(key_id, inflight);
                self.slot_changes += 1;
                cx.notify();
            }
            ActivityEvent::QuotaRefreshed => {
                self.quota_rev += 1;
                cx.notify();
            }
            ActivityEvent::Resync => {
                self.key_inflight.clear();
                self.persisted_requests.clear();
                self.resync += 1;
                cx.notify();
            }
            other => {
                self.dirty |= apply_to(&mut self.live, &mut self.order, &mut self.settled, other);
                self.live_revision = self.live_revision.wrapping_add(1);
                cx.notify();
            }
        }
    }

    /// Drain the gateway's activity subscription and recreate it after a
    /// receiver closes. The runtime reservation prevents a second consumer.
    fn start_drain(&mut self, cx: &mut Context<Self>) {
        let runtime = cx.global::<GatewayRuntime>().clone();
        cx.spawn(async move |this, cx| {
            let mut state = ActivityDrainState::new();
            loop {
                match state.action() {
                    ActivityDrainAction::Acquire => {
                        let mut reservation = match runtime.take_activity() {
                            ActivitySubscription::Acquired(reservation) => reservation,
                            ActivitySubscription::Busy => {
                                tracing::warn!(
                                    "activity subscription already owned; stopping feed"
                                );
                                state.runtime_unavailable();
                                continue;
                            }
                            ActivitySubscription::Unavailable => {
                                tracing::warn!("activity subscription unavailable; stopping feed");
                                state.runtime_unavailable();
                                continue;
                            }
                        };
                        loop {
                            let event = reservation.receiver_mut().recv().await;
                            let Some(event) = event else {
                                break;
                            };
                            let is_bootstrap = matches!(&event, ActivityEvent::Bootstrap(_));
                            let is_connection_frame =
                                is_bootstrap || matches!(&event, ActivityEvent::Resync);
                            let is_stable_event = !is_connection_frame;
                            if this
                                .update(cx, |feed, cx| {
                                    let reconnected = if is_connection_frame {
                                        state.connection_frame_received()
                                    } else {
                                        false
                                    };
                                    if is_stable_event {
                                        state.stable_event_received();
                                    }
                                    feed.apply(event, cx);
                                    if reconnected && is_bootstrap {
                                        feed.notify_persisted(cx);
                                    }
                                })
                                .is_err()
                            {
                                return;
                            }
                        }
                        state.receiver_closed();
                    }
                    ActivityDrainAction::Wait(delay) => {
                        cx.background_executor().timer(delay).await;
                        state.delay_elapsed();
                    }
                    ActivityDrainAction::Stop => return,
                }
            }
        })
        .detach();
    }

    /// Safety net: every POLL interval, sweep ghosts (re-rendering the live
    /// block and aging its labels) and — only if events actually landed —
    /// bump `persisted` so observers re-read their ledger view (heals dropped
    /// events). An idle feed costs zero queries.
    fn start_ticker(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(POLL).await;
                let alive = this
                    .update(cx, |feed, cx| {
                        let swept =
                            sweep(&mut feed.live, &mut feed.order, Instant::now() - LIVE_TTL);
                        let had_events = feed.dirty;
                        if had_events {
                            feed.dirty = false;
                            feed.persisted_requests.clear();
                            feed.persisted += 1;
                        }
                        if swept {
                            feed.live_revision = feed.live_revision.wrapping_add(1);
                        }
                        // Re-render when there is something to show (or something just
                        // left); an idle feed needs no repaint.
                        if had_events || swept || !feed.live.is_empty() {
                            cx.notify();
                        }
                    })
                    .is_ok();
                if !alive {
                    return;
                }
            }
        })
        .detach();
    }
}

/// Sweep live rows whose last event is older than `cutoff` (their End was
/// lost). Returns whether anything was removed.
fn sweep(
    live: &mut HashMap<(u32, u64), LiveAttempt>,
    order: &mut Vec<(u32, u64)>,
    cutoff: Instant,
) -> bool {
    let stale: Vec<(u32, u64)> = live
        .iter()
        .filter(|(_, attempt)| attempt.last_seen < cutoff)
        .map(|(key, _)| *key)
        .collect();
    for key in &stale {
        live.remove(key);
    }
    if !stale.is_empty() {
        order.retain(|key| !stale.contains(key));
    }
    !stale.is_empty()
}

/// The publisher truncates user-controlled strings to the wire budget
/// (char-boundary safe) before they go out; compare wire values against the
/// equally truncated local form, or a long label/model id silently never
/// matches. The rule itself lives with the publisher
/// ([`cardinal_api::activity::clip_len`]) — borrowed rather than copied, so the two
/// sides cannot drift. Borrowed on purpose: the stage compares every route
/// entry against every live attempt on its 66ms beat, and a `String` here
/// would allocate per frame.
pub(crate) fn clipped(text: &str) -> &str {
    &text[..cardinal_api::activity::clip_len(text)]
}

/// Client name for a caller identity pair. Both present → `caller-agent`
/// ("john-opencode": who they are + which client they used). Only agent →
/// agent alone; only caller → caller (prefix-stripped). Neither → 本机.
pub(crate) fn named_client(agent: Option<&str>, caller: Option<&str>) -> String {
    let agent = agent.filter(|a| !a.is_empty());
    let caller = caller.filter(|c| !c.is_empty()).map(client_of);
    match (caller, agent) {
        (Some(caller), Some(agent)) if caller != agent => {
            clipped(&format!("{caller}-{agent}")).to_string()
        }
        (Some(caller), _) => clipped(caller).to_string(),
        (None, Some(agent)) => clipped(agent).to_string(),
        (None, None) => "本机".to_string(),
    }
}

/// Client name of a caller identity. The agent is derived from the API
/// token's suffix (`cardinal-opencode` → `opencode`):
/// cardinal follows that rule on the caller key's VALUE: the auth hoop
/// passes a `cardinal-`-prefixed key value through as the identity (see
/// api.rs gateway_auth), and this strips the prefix. A registered key without
/// the prefix carries its stored label instead, which shows as-is. Two
/// identities deriving to the same name are one client.
pub(crate) fn client_of(caller: &str) -> &str {
    caller
        .strip_prefix("cardinal-")
        .filter(|rest| !rest.is_empty())
        .unwrap_or(caller)
}

/// Known clients keep their maker's colour.
const CLIENT_HUES: [(&str, u32); 14] = [
    ("claude", 0xd97757),
    ("codex", 0x6366f1),
    ("gemini", 0x0ea5e9),
    ("copilot", 0xa855f7),
    ("cursor", 0x14b8a6),
    ("opencode", 0xeab308),
    ("crush", 0xec4899),
    ("goose", 0x84cc16),
    ("pi", 0x10b981),
    ("omp", 0xf43f5e),
    ("omo", 0x7c3aed),
    ("dsh", 0x06b6d4),
    ("commandcode", 0xf97316),
    ("mimocode", 0x3b82f6),
];
/// Unknown clients hash into this spare palette.
const CLIENT_HUES_SPARE: [u32; 8] = [
    0x8b5cf6, 0x22c55e, 0xe11d48, 0x0891b2, 0xca8a04, 0xdb2777, 0x2563eb, 0x65a30d,
];

/// The stable hue of a client:
/// named agents keep their maker's colour, the rest hash into the spare
/// palette with the same h·31+c hash, so a client's colour survives restarts.
/// Client identity lives here, next to [`named_client`].
pub(crate) fn client_hue(client: &str) -> Hsla {
    let rgb = CLIENT_HUES
        .iter()
        .find_map(|(name, rgb)| (*name == client).then_some(*rgb))
        .unwrap_or_else(|| {
            let mut hash: u32 = 0;
            for byte in client.bytes() {
                hash = hash.wrapping_mul(31).wrapping_add(u32::from(byte));
            }
            CLIENT_HUES_SPARE[(hash % CLIENT_HUES_SPARE.len() as u32) as usize]
        });
    gpui::rgb(rgb).into()
}

/// Event application, context-free so the state machine is testable (the
/// entity wrapper just notifies). A Start inserts into `live`; First/Progress
/// mutate it; the End moves it into `settled` (newest first, capped at
/// [`SETTLED_CAP`]) instead of dropping it. Returns whether the state changed.
fn apply_to(
    live: &mut HashMap<(u32, u64), LiveAttempt>,
    order: &mut Vec<(u32, u64)>,
    settled: &mut VecDeque<SettledAttempt>,
    event: ActivityEvent,
) -> bool {
    match event {
        ActivityEvent::Start(event) => {
            let StartEvent {
                origin,
                seq,
                client_model,
                route,
                effort,
                account,
                served_model,
                caller,
                caller_key_id,
                caller_user_id,
                agent,
                key_id,
                stream,
                ..
            } = *event;
            let now = Instant::now();
            live.insert(
                (origin, seq),
                LiveAttempt {
                    origin,
                    seq,
                    client_model,
                    route,
                    effort,
                    account,
                    served_model,
                    caller,
                    caller_key_id,
                    caller_user_id,
                    agent,
                    key_id,
                    stream,
                    streaming: false,
                    started: now,
                    last_seen: now,
                    bytes: 0,
                },
            );
            order.push((origin, seq));
            true
        }
        ActivityEvent::First { origin, seq } => {
            if let Some(attempt) = live.get_mut(&(origin, seq)) {
                attempt.streaming = true;
                attempt.last_seen = Instant::now();
                return true;
            }
            false
        }
        ActivityEvent::Progress {
            origin,
            seq,
            bytes,
            frames: _,
        } => {
            if let Some(attempt) = live.get_mut(&(origin, seq)) {
                attempt.bytes = bytes;
                attempt.last_seen = Instant::now();
                return true;
            }
            false
        }
        ActivityEvent::End {
            origin,
            seq,
            status,
            metrics,
        } => {
            // No prior Start (its Start predates the listener, or the sweep already
            // took the ghost): nothing to settle.
            let Some(attempt) = live.remove(&(origin, seq)) else {
                return false;
            };
            order.retain(|key| *key != (origin, seq));
            settled.push_front(attempt.into_settled(status, metrics, Instant::now()));
            settled.truncate(SETTLED_CAP);
            true
        }
        ActivityEvent::Persisted | ActivityEvent::PersistedBatch { .. } => false,
        // Slot / Resync / Bootstrap are applied to the occupancy mirror (and
        // the pushed document) in `apply` before this runs; they carry
        // nothing for the live/settled state machine.
        ActivityEvent::Slot { .. } | ActivityEvent::Resync | ActivityEvent::Bootstrap(_) => false,
        // QuotaRefreshed is applied in `apply` (it bumps `quota_rev`); the
        // live/settled state machine has nothing to do for it.
        ActivityEvent::QuotaRefreshed => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};

    use cardinal_api::activity::{ActivityEvent, EndMetrics, EndStatus, StartEvent};

    use super::{LiveAttempt, SettledAttempt, apply_to};

    /// A production-shaped Start: the effort field is the one under test, the
    /// rest are ordinary values so the event has the shape the publisher sends.
    fn start(effort: Option<&str>) -> ActivityEvent {
        ActivityEvent::Start(Box::new(StartEvent {
            origin: 3,
            seq: 11,
            client_model: "k3.1-pro".to_string(),
            route: Some("k3.1-pro".to_string()),
            effort: effort.map(str::to_string),
            account: Some("acct".to_string()),
            served_model: "hy4-flash-free".to_string(),
            protocol: "openai_chat".to_string(),
            client_protocol: None,
            caller: None,
            caller_key_id: None,
            caller_user_id: None,
            agent: None,
            key_id: Some(15),
            stream: true,
        }))
    }

    #[test]
    fn effort_flows_from_start_through_live_into_settled() {
        for case in [Some("high"), None] {
            let mut live: HashMap<(u32, u64), LiveAttempt> = HashMap::new();
            let mut order: Vec<(u32, u64)> = Vec::new();
            let mut settled: VecDeque<SettledAttempt> = VecDeque::new();
            let key = (3, 11);

            assert!(apply_to(&mut live, &mut order, &mut settled, start(case)));
            {
                let attempt = live.get(&key).expect("Start must insert a live attempt");
                assert_eq!(
                    attempt.effort.as_deref(),
                    case,
                    "live must keep Start's effort"
                );
            }

            assert!(apply_to(
                &mut live,
                &mut order,
                &mut settled,
                ActivityEvent::End {
                    origin: key.0,
                    seq: key.1,
                    status: EndStatus::Ok,
                    metrics: EndMetrics::default(),
                }
            ));
            assert!(live.is_empty(), "End must remove the live attempt");
            assert!(order.is_empty(), "End must drop the live ordering entry");
            let row = settled.front().expect("End must settle the attempt");
            assert_eq!(
                row.effort.as_deref(),
                case,
                "settled must keep live's effort"
            );
        }
    }
}
