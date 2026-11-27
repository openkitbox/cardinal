//! Live activity-feed wire contracts shared by the relay and the GUI.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

const MAX_LABEL: usize = 64;

/// One attempt lifecycle event (the wire contract shared by publisher and
/// subscriber). `origin` + `seq` identify an attempt across processes: `seq`
/// is a per-process counter, `origin` a random per-process tag, so a hosted
/// and an adopted standalone relay never collide.
///
/// Not `PartialEq`: [`Self::Bootstrap`] carries vendor quota readings, whose
/// float fields have no `Eq`. Tests match on variants instead.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ActivityEvent {
    /// An attempt started against an upstream (one per ledger row it will
    /// write; a failover reads as End → Start with a new seq). Exception:
    /// concurrency-gate rejections (queue timeout) write a ledger row without
    /// ever attempting upstream — they get no Start and never render in-flight.
    /// Boxed: a dozen string fields would bloat the enum far past its
    /// counters-only siblings. Serializes flat (tag + the struct's fields), so
    /// the wire shape is unchanged.
    Start(Box<StartEvent>),
    /// The response committed and the client starts receiving bytes (streaming
    /// attempts only; a JSON attempt stays "connecting" until End — the gap
    /// between headers and full body is not observed).
    First { origin: u32, seq: u64 },
    /// Client-bound byte/frame counters (throttled per attempt).
    Progress {
        origin: u32,
        seq: u64,
        bytes: u64,
        frames: u64,
    },
    /// The attempt resolved. `status` is `"ok"` only for a genuine successful
    /// completion — pre-commit failures, aborts and disconnects read `"error"`;
    /// a committed stream reads `"ok"` even if the client hangs up (the ledger
    /// row carries the precise outcome; the feed just says how the live row
    /// went away). `metrics` are that row's numbers, so a settled feed row
    /// shows the same duration and t/s as the 请求 page without a ledger read;
    /// absent on a payload from a publisher that predates them.
    End {
        origin: u32,
        seq: u64,
        status: EndStatus,
        #[serde(default)]
        metrics: EndMetrics,
    },
    /// Ledger rows were just inserted (or attempted); the legacy unit event
    /// remains available for reconnect reseeding.
    Persisted,
    /// Ledger rows were just inserted (or attempted), with the flush's
    /// lightweight request summaries. Serializes flat: `{"t":"persisted_batch",
    /// "requests":[…]}`.
    PersistedBatch {
        #[serde(default)]
        requests: Vec<PersistedRequest>,
    },
    /// A key-level concurrency slot was taken or released. `inflight` is the
    /// occupancy **after** the change (absolute, not a delta), so a dropped
    /// frame self-heals on the next event for that key. The GUI mirrors these
    /// directly instead of re-reading the admin API per request.
    Slot { key_id: i64, inflight: u32 },
    /// The subscriber missed events (ring lag): every mirror may be wrong, so
    /// pages re-read their sources. Carries no payload, like
    /// [`Self::Persisted`].
    Resync,
    /// A quota probe round completed (the GUI refreshes its quota cards).
    /// Carries no payload: the reload is a full re-read from the snapshot table.
    QuotaRefreshed,
    /// The admin bootstrap document: every parameterless read the status pages
    /// render from ([`crate::admin::Bootstrap`]), assembled when a
    /// subscriber connects. Sent as the FIRST frame of a subscription, so
    /// opening the client costs one connection instead of a request per page.
    /// Shared: cloning a broadcast event must not duplicate the document.
    Bootstrap(Arc<crate::admin::Bootstrap>),
}

/// The outcome an [`ActivityEvent::End`] reports: `"ok"` only when the
/// attempt completed genuinely successfully (including a committed stream
/// whose client later hung up), `"error"` for every pre-commit failure,
/// abort or disconnect (serialized snake_case on the wire).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EndStatus {
    Ok,
    Error,
}

/// The ledger numbers an [`ActivityEvent::End`] reports — the token split and
/// timing of the row that attempt just wrote, i.e. what the feed's speed and
/// token group read (the same `decode_window` the 请求 page's 速度 column uses).
/// Every field is absent when the ledger has no such number (a pre-commit
/// failure billed no tokens) and on a payload from a publisher that predates
/// the struct.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndMetrics {
    /// Output tokens the upstream billed; None when the attempt never got a
    /// response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<i64>,
    /// The attempt's total wall-clock, as the ledger's `total_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_ms: Option<i32>,
    /// Time to first content (streaming attempts only; None otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<i64>,
    /// Prompt tokens as the kernel normalized them — the whole prompt, cache
    /// reads and writes included (so `input + output` is the row's token total).
    /// None when the attempt never got a response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<i64>,
    /// The cache-read slice of [`Self::input_tokens`] (None when the vendor
    /// reported no caching, or never answered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<i64>,
    /// The row's HTTP status (the ledger's `status`: the upstream's own code,
    /// a mapped gateway code, or 499 for a client that hung up), so a failed
    /// feed row can say `err(429)` instead of a bare error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PersistedRequest {
    pub request_id: Option<String>,
    pub route: Option<String>,
    pub provider_id: i64,
    pub provider_key_id: i64,
    pub model: String,
    pub served_model: Option<String>,
    pub caller_key: Option<String>,
    pub user_id: Option<i64>,
    pub status: u16,
    pub error: Option<String>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cached_input_tokens: Option<i64>,
    pub cost_usd: Option<f64>,
    pub charged_microus: Option<i64>,
    pub total_ms: i32,
    pub ttft_ms: Option<i64>,
}

/// The payload of an [`ActivityEvent::Start`] (the old struct variant, boxed
/// so the whole enum stays small).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StartEvent {
    pub origin: u32,
    pub seq: u64,
    /// Model id as the client sent it (route alias or `provider/model`).
    pub client_model: String,
    /// Route alias when the client hit a route.
    pub route: Option<String>,
    /// Account (key) label.
    pub account: Option<String>,
    /// Model the upstream is actually asked for.
    pub served_model: String,
    /// Client-facing protocol id (e.g. `openai_chat`).
    pub protocol: String,
    /// The protocol the client request arrived as (None: not yet stamped).
    pub client_protocol: Option<String>,
    /// The reasoning effort the client asked for.
    pub effort: Option<String>,
    /// The caller's identity (the gateway key's label); None for a loopback
    /// or in-process call.
    pub caller: Option<String>,
    /// The gateway key the caller authenticated with, by id — the identity a
    /// listener filters on (labels are only unique per user, and the wire
    /// value is clipped). None for a loopback or in-process call; absent on
    /// the wire reads the same, like [`Self::caller`].
    #[serde(default)]
    pub caller_key_id: Option<i64>,
    /// The user owning [`Self::caller_key_id`], so a listener can filter by
    /// user without resolving the key. None for a loopback or in-process call.
    #[serde(default)]
    pub caller_user_id: Option<i64>,
    /// Which client the request's User-Agent named (None = no header or an
    /// in-process call).
    pub agent: Option<String>,
    /// The provider key serving the attempt (identity for GUI-side matching —
    /// labels are clipped display strings, ids are not).
    pub key_id: Option<i64>,
    pub stream: bool,
}

/// (client-gui/src/activity.rs) borrows the same cut to compare wire values
/// against equally-truncated local labels. The GUI must stay allocation-free
/// there (it runs once per route entry against every live attempt on the
/// stage's 66ms beat), so the borrow half is not `clip` itself — both sides
/// ask this for the boundary instead. `MAX_LABEL` stays private.
pub fn clip_len(text: &str) -> usize {
    if text.len() <= MAX_LABEL {
        return text.len();
    }
    let mut end = MAX_LABEL;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}
