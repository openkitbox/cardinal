//! Live activity feed: the relay publishes attempt lifecycle events on an
//! in-process broadcast channel and the GUI subscribes for its in-flight
//! block and ledger auto-refresh.
//!
//! Why an in-process broadcast channel: the gateway serves both the dispatch
//! entry points (publishers) and the admin SSE endpoint (subscriber) from the
//! same process, so a shared `tokio::sync::broadcast` channel needs no broker
//! at all. The GUI is DB-direct for management (#1249) but reaches this feed
//! over the gateway's own HTTP SSE endpoint, never directly.
//!
//! Semantics and budget discipline (mirrors the body capture's):
//! - Events are transient and lossy by design: nobody listening = events
//!   dropped; a listener that joins late sees nothing retroactive (a slow
//!   receiver loses the oldest events to `Lagged` — each SSE client holds its
//!   own receiver). The ledger rows in `gateway_requests` remain the source
//!   of truth; this feed only ever decorates the UI. The GUI self-heals drift
//!   with a slow poll.
//! - Publishing is fire-and-forget through the bounded channel; a full ring
//!   lags the slowest subscriber rather than blocking the hot path — the same
//!   fail-open rule accounting follows. Serialization now happens once per
//!   SSE frame (subscriber side), not once per event.
//! - The hot path (per SSE frame) only bumps two counters; the throttle
//!   gate runs before any serialization, so at most one Progress event per
//!   attempt per 500ms allocates an event.
//!
//! Wire shape (internally tagged, abbreviated):
//! - start: `{"t":"start","origin":2147483647,"seq":42,"client_model":"…","route":"…","account":"…","served_model":"…","protocol":"openai_chat","client_protocol":"…","effort":null,"caller":null,"caller_key_id":null,"caller_user_id":null,"agent":null,"key_id":7,"stream":true}`
//!   (`caller_key_id` / `caller_user_id` identify the calling gateway key and
//!   its owner, so a listener can scope the feed to one client; both `null`
//!   for a loopback or in-process call)
//! - first: `{"t":"first","origin":…,"seq":…}` · progress: `{"t":"progress","origin":…,"seq":…,"bytes":…,"frames":…}`
//! - end: `{"t":"end","origin":…,"seq":…,"status":"ok"}` — `status` is `"ok"`
//!   only for a genuine success; `"error"` for pre-commit failures/aborts/
//!   disconnects. A committed stream reads `"ok"` even if the client hangs up
//!   (the response committed, matching its 200 ledger row).
//! - persisted: `{"t":"persisted"}`

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub use cardinal_api::activity::{
    ActivityEvent, EndMetrics, EndStatus, PersistedRequest, StartEvent, clip_len,
};

#[must_use]
fn persisted_request_from_attempt(row: crate::store::AttemptLog) -> PersistedRequest {
    PersistedRequest {
        request_id: row.request_id,
        route: row.alias,
        provider_id: row.provider_id,
        provider_key_id: row.provider_key_id,
        model: row.model,
        served_model: row.served_model,
        caller_key: row.caller_key,
        user_id: row.user_id,
        status: row.status,
        error: row.error.map(|mut error| {
            error.truncate(clip_len(&error));
            error
        }),
        input_tokens: row.input_tokens,
        output_tokens: row.output_tokens,
        cached_input_tokens: row.cached_input_tokens,
        cost_usd: row.cost_usd,
        charged_microus: row.charged_microus,
        total_ms: row.total_ms,
        ttft_ms: row.ttft_ms,
    }
}

fn clip(text: &str) -> String {
    text[..clip_len(text)].to_owned()
}

/// Broadcast ring capacity (events). A slow SSE subscriber that falls this
/// far behind loses the oldest events to `Lagged` — the feed is decorative,
/// and the subscriber compensates with one synthetic
/// [`ActivityEvent::Persisted`] (the same self-heal a dropped frame needs).
const BROADCAST_CAPACITY: usize = 256;

/// Default minimum interval between Progress events of one attempt.
const DEFAULT_THROTTLE: Duration = Duration::from_millis(500);

/// Publisher handle. Cheap to clone (Arc inside), shared by the dispatch
/// entry points exactly like `BodyLog`/`Failover`.
#[derive(Clone)]
pub struct ActivitySink {
    inner: Arc<Inner>,
}

struct Inner {
    /// `None` = disabled (unit tests drive the throttle without a channel).
    /// Events go through this single broadcast ring: one slot allocation per
    /// event on the publish path, zero tasks between publisher and subscriber
    /// — every SSE client's drain task holds its own receiver.
    tx: Option<tokio::sync::broadcast::Sender<ActivityEvent>>,
    origin: u32,
    seq: AtomicU64,
    snapshot_generation: AtomicU64,
    /// Per-attempt Progress throttle, cleared on End (size = in-flight count).
    last_progress: dashmap::DashMap<u64, Instant>,
    throttle: Duration,
}

/// The identity of one upstream attempt, passed to [`ActivitySink::start`].
/// Strings are user-controlled and get truncated to the payload budget.
pub struct AttemptStart<'a> {
    /// Model id as the client sent it (route alias or `provider/model`).
    pub client_model: &'a str,
    /// Route alias when the client hit a route.
    pub route: Option<&'a str>,
    /// Account (key) label.
    pub account: Option<&'a str>,
    /// Model the upstream is actually asked for.
    pub served_model: &'a str,
    /// Client-facing protocol id (e.g. `openai_chat`).
    pub protocol: &'a str,
    /// The protocol the client request arrived as.
    pub client_protocol: Option<&'a str>,
    /// The reasoning effort the client asked for.
    pub effort: Option<&'a str>,
    /// The caller's identity (the gateway key's label); None for a loopback or
    /// in-process call.
    pub caller: Option<&'a str>,
    /// The gateway key the caller authenticated with, and the user owning it
    /// (None for a loopback or in-process call) — the identity a listener
    /// filters the feed on.
    pub caller_key_id: Option<i64>,
    pub caller_user_id: Option<i64>,
    /// Which client the request's User-Agent named.
    pub agent: Option<&'a str>,
    /// The provider key serving the attempt (identity for GUI-side matching).
    pub key_id: Option<i64>,
    pub stream: bool,
}

impl ActivitySink {
    /// Process-wide sink; `origin` distinguishes its events from any other
    /// publisher a subscriber might merge with.
    pub fn new() -> Self {
        // No rand dependency: pid ^ clock nanos is unique enough across two
        // local processes started milliseconds apart.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let (tx, _) = tokio::sync::broadcast::channel::<ActivityEvent>(BROADCAST_CAPACITY);
        Self::with_throttle(Some(tx), nanos ^ std::process::id(), DEFAULT_THROTTLE)
    }

    fn with_throttle(
        tx: Option<tokio::sync::broadcast::Sender<ActivityEvent>>,
        origin: u32,
        throttle: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                tx,
                origin,
                seq: AtomicU64::new(1),
                snapshot_generation: AtomicU64::new(0),
                last_progress: dashmap::DashMap::new(),
                throttle,
            }),
        }
    }

    /// Publish a Start event and hand back this attempt's seq. Truncates
    /// user-controlled strings to keep payloads far under the NOTIFY limit.
    pub fn start(&self, attempt: AttemptStart<'_>) -> u64 {
        let seq = self.inner.seq.fetch_add(1, Ordering::Relaxed);
        self.publish(ActivityEvent::Start(Box::new(StartEvent {
            origin: self.inner.origin,
            seq,
            client_model: clip(attempt.client_model),
            route: attempt.route.map(clip),
            account: attempt.account.map(clip),
            served_model: clip(attempt.served_model),
            protocol: clip(attempt.protocol),
            client_protocol: attempt.client_protocol.map(clip),
            effort: attempt.effort.map(clip),
            caller: attempt.caller.map(clip),
            caller_key_id: attempt.caller_key_id,
            caller_user_id: attempt.caller_user_id,
            agent: attempt.agent.map(clip),
            key_id: attempt.key_id,
            stream: attempt.stream,
        })));
        seq
    }

    /// The response committed; the client starts receiving bytes.
    pub fn first(&self, seq: u64) {
        self.publish(ActivityEvent::First {
            origin: self.inner.origin,
            seq,
        });
    }

    /// Client-bound counters, throttled: at most one event per attempt per
    /// throttle window (the gate runs before serialization).
    pub fn progress(&self, seq: u64, bytes: u64, frames: u64) {
        let now = Instant::now();
        if let Some(last) = self.inner.last_progress.get(&seq)
            && now.duration_since(*last) < self.inner.throttle
        {
            return;
        }
        self.inner.last_progress.insert(seq, now);
        self.publish(ActivityEvent::Progress {
            origin: self.inner.origin,
            seq,
            bytes,
            frames,
        });
    }

    /// The attempt resolved; clears its throttle slot. `status` is
    /// [`EndStatus::Ok`] only for a genuine successful completion; `metrics` are
    /// the ledger numbers of the row this attempt is about to write.
    pub fn end(&self, seq: u64, status: EndStatus, metrics: EndMetrics) {
        self.inner.last_progress.remove(&seq);
        self.publish(ActivityEvent::End {
            origin: self.inner.origin,
            seq,
            status,
            metrics,
        });
    }

    /// Ledger rows landed; listeners should re-read their view. Fired after
    /// the insert *attempt* — a swallowed insert failure still notifies.
    pub fn persisted(&self) {
        self.publish(ActivityEvent::Persisted);
    }

    /// Build summaries only for listeners of this completed batch.
    pub(crate) fn persisted_batch(&self, rows: impl Iterator<Item = crate::store::AttemptLog>) {
        if self
            .inner
            .tx
            .as_ref()
            .is_none_or(|tx| tx.receiver_count() == 0)
        {
            return;
        }
        let requests: Vec<_> = rows.map(persisted_request_from_attempt).collect();
        self.publish(ActivityEvent::PersistedBatch { requests });
    }

    /// Announce a key-level slot's new occupancy (absolute count). The
    /// dispatcher calls this on acquire and release; the GUI mirrors it onto
    /// the account cards, so live concurrency costs no admin round-trip.
    pub fn slot(&self, key_id: i64, inflight: usize) {
        self.publish(ActivityEvent::Slot {
            key_id,
            inflight: u32::try_from(inflight).unwrap_or(u32::MAX),
        });
    }

    /// Quota publication invalidates bootstrap even when nobody is listening.
    pub fn quota_refreshed(&self) {
        self.invalidate_snapshot();

        self.publish(ActivityEvent::QuotaRefreshed);
    }

    pub fn rests_changed(&self) {
        self.invalidate_snapshot();
        self.publish(ActivityEvent::RestsChanged);
    }

    // A subscriber may be absent or lagging. Advance before broadcasting so
    // even a reconnect cannot reuse a document built before the change.
    pub(crate) fn invalidate_snapshot(&self) {
        self.inner
            .snapshot_generation
            .fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn snapshot_generation(&self) -> u64 {
        self.inner.snapshot_generation.load(Ordering::Acquire)
    }

    /// Fire-and-forget: the broadcast `send` only fails when no subscriber
    /// exists (nobody listening = the event was decorative anyway — the GUI's
    /// slow poll self-heals any gap). A slow subscriber lags on its own ring
    /// and never blocks the publish path. A disabled sink (`tx: None`, unit
    /// tests) drops silently.
    fn publish(&self, event: ActivityEvent) {
        let Some(tx) = &self.inner.tx else { return };
        let _ = tx.send(event);
    }
}

impl Default for ActivitySink {
    fn default() -> Self {
        Self::new()
    }
}

/// Subscribe to the activity feed: a drain task reads the sink's broadcast
/// ring and forwards events into a per-client mpsc channel (the stream type
/// [`ActivityReceiver`] has always carried). Must be called from within a
/// tokio runtime. The returned receiver is single-consumer — exactly one
/// drain (one SSE client) per `listen` call.
///
/// A receiver that falls more than [`BROADCAST_CAPACITY`] events behind the
/// publisher loses the gap to `Lagged`; the drain injects one synthetic
/// [`ActivityEvent::Resync`] in its place (and one at the start of every
/// subscription) so the pages re-read their sources and self-heal.
///
/// The drain is cancellation-aware: it watches the channel's closed state, so
/// a dropped receiver terminates the task promptly even on a quiet feed — not
/// only when the next event arrives. The returned handle joins the drain
/// task; dropping the handle detaches it (the task still self-terminates with
/// the receiver).
pub type ActivityReceiver = tokio::sync::mpsc::Receiver<ActivityEvent>;

/// Subscribe to the activity feed. `initial` is the connect frame sent before
/// anything from the ring: normally [`ActivityEvent::Bootstrap`], or
/// [`ActivityEvent::Resync`] when the caller could not assemble a bootstrap
/// (the subscriber then re-reads whatever it can).
pub fn listen(
    sink: &ActivitySink,
    initial: ActivityEvent,
) -> (ActivityReceiver, tokio::task::JoinHandle<()>) {
    let (tx, rx) = tokio::sync::mpsc::channel(256);
    let mut events = sink
        .inner
        .tx
        .as_ref()
        .map(tokio::sync::broadcast::Sender::subscribe);
    let drain = tokio::spawn(async move {
        let Some(events) = events.as_mut() else {
            return;
        }; // disabled sink: nothing to forward
        // The connect frame goes first: a fresh bootstrap makes the mirrors
        // correct without a re-read burst; a Resync makes them re-read.
        if tx.send(initial).await.is_err() {
            return; // GUI gone
        }
        loop {
            tokio::select! {
              event = events.recv() => match event {
                Ok(event) => {
                  if tx.send(event).await.is_err() {
                    return; // GUI gone
                  }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                  tracing::debug!("activity listener: {skipped} events lost (subscriber lagged); injecting Resync re-read");
                  if tx.send(ActivityEvent::Resync).await.is_err() {
                    return; // GUI gone
                  }
                }
                // The broadcast ring closed (every sink dropped): the feed is gone
                // for good — close the channel so the SSE stream ends.
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
              },
              // A disconnected downstream terminates the drain promptly — without
              // this arm the task only exited when an event ARRIVED at the closed
              // channel: never, on a quiet feed.
              () = tx.closed() => return,
            }
        }
    });
    (rx, drain)
}
