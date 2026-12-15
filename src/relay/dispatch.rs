//! Dispatch facade: public request/response types, shared dependencies, one clock read.

use super::run::{dispatch_at, next_dispatch_event_id};
use super::streaming::StreamFrames;
use super::{
    CandidateCaps, DispatchEvent, DispatchRequest, Failover, LedgerWriter, PromptCache, ProtocolId,
    SlotGuard, SlotKey, smart_cache,
};
use super::{dispatcher, price_cache, rest_cache, rotate, route_cache, trace};
use crate::activity::ActivitySink;
use crate::body_log::BodyLog;
use crate::store;
use crate::upstream::antigravity_tokens::AntigravityTokens;
use crate::upstream::cursor_tokens::CursorTokens;
use crate::upstream::cursor_usage::CursorUsage;
use crate::upstream::kiro_tokens::KiroTokens;
use crate::upstream::openai_tokens::OpenaiTokens;
use crate::upstream::opencode_tokens::OpencodeTokens;
use crate::upstream::transport::Transport;
use serde_json::Value;
/// Full context of one client request.
pub struct RelayRequest {
    pub protocol: ProtocolId,
    pub body: Value,
    pub stream: bool,
    /// Mirror request/response payloads into the log (target `gateway::payload`).
    pub payload_log: bool,
    /// The caller the HTTP auth hoop verified (gateway key + owning user +
    /// group). None only for in-process calls that never pass HTTP auth (the
    /// admin chat facade, test hosts); every `/v1*` request carries one.
    pub principal: Option<store::Principal>,
    /// Which client the request's User-Agent names; None
    /// when the header is absent or the call is in-process.
    pub agent: Option<String>,
    /// Optional client-claimed session id; routing metadata only, never
    /// forwarded upstream, logged or echoed.
    pub session: Option<String>,
}
/// Final result of dispatch. The HTTP handler renders it into a response.
pub enum DispatchOutcome {
    /// Non-streaming success: upstream JSON bytes (already in the client protocol).
    Json { status: u16, body: Vec<u8> },
    /// Streaming success: client-protocol SSE frame stream plus a completion signal for post-processing (usage accounting and persistence run in a background task).
    Stream {
        status: u16,
        frames: StreamFrames,
        finalize: tokio::sync::oneshot::Receiver<()>,
    },
    /// Request-level failure (no route / no enabled key / all attempts failed): carries the status and message the client should get, plus a Retry-After hint (seconds) when waiting is the documented remedy (gateway-side saturation).
    Failed {
        status: u16,
        message: String,
        retry_after_secs: Option<u64>,
    },
}

/// Acquire a slot for the remaining failover candidates. The returned index is
/// absolute in the original candidate vector, and the guard belongs to exactly
/// that candidate.
pub(super) struct DispatchTimeoutGuard {
    dispatcher: tokio::sync::mpsc::UnboundedSender<dispatcher::DispatchEvent>,
    request_id: u64,
    armed: bool,
}

impl DispatchTimeoutGuard {
    pub(super) fn new(
        dispatcher: tokio::sync::mpsc::UnboundedSender<dispatcher::DispatchEvent>,
        request_id: u64,
    ) -> Self {
        Self {
            dispatcher,
            request_id,
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DispatchTimeoutGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.dispatcher.send(dispatcher::DispatchEvent::Timeout {
                request_id: self.request_id,
            });
        }
    }
}

/// The dispatcher task is gone (its channel closed): no assignment can arrive,
/// so the caller answers 500 immediately instead of waiting out the timeout.
pub(super) struct DispatcherGone;

/// Acquire a slot for the not-yet-attempted candidates. `order` indexes into
/// the full candidate arrays; the returned index is absolute in those arrays,
/// so an earlier primary skipped for capacity stays eligible after a later
/// candidate fails while attempted candidates are excluded.
pub(super) async fn acquire_remaining_candidate_slot(
    dispatcher: tokio::sync::mpsc::UnboundedSender<dispatcher::DispatchEvent>,
    queue_timeout: std::time::Duration,
    order: Vec<usize>,
    slot_keys: &[(SlotKey, Option<SlotKey>)],
    caps: &[CandidateCaps],
    primary_len: usize,
    cap_generation: u64,
) -> Result<Option<(usize, SlotGuard)>, DispatcherGone> {
    if order.is_empty() {
        return Ok(None);
    }
    let request_id = next_dispatch_event_id();
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    dispatcher
        .send(DispatchEvent::Request(DispatchRequest {
            id: request_id,
            slot_keys: slot_keys.to_vec(),
            order,
            caps: caps.to_vec(),
            primary_len,
            cap_generation,
            reply: reply_tx,
        }))
        .map_err(|_| DispatcherGone)?;
    let mut timeout_guard = DispatchTimeoutGuard::new(dispatcher, request_id);
    match tokio::time::timeout(queue_timeout, reply_rx).await {
        Ok(Ok(Some(assignment))) => {
            timeout_guard.disarm();
            Ok(Some((assignment.index, assignment.slot)))
        }
        Ok(Ok(None)) | Err(_) => Ok(None),
        Ok(Err(_)) => Err(DispatcherGone),
    }
}

/// The observability sidecars every dispatch threads through: the body
/// capture ring and the live-activity feed. Bundled because they always
/// travel together; both are fail-open by design.
pub struct Observability<'a> {
    pub body_log: &'a BodyLog,
    pub activity: &'a ActivitySink,
}

/// The shared dependencies every dispatch threads through: the upstream
/// transport, dispatcher queue wait, failover state and the provider-key
/// secret store (the relay resolves credentials from it at resolve time).
/// Bundled because they always travel together.
///
/// `pool` is the one deliberate PG touch on the request path, and only the
/// rotating-credential candidates reach it: a Kiro OIDC access token expires
/// hourly and an OpenCode account bearer rotates on the console's schedule, so
/// the credential plane must reread the row (another process may have rotated
/// it) and persist the rotated bundle. Every other candidate still reads cached
/// state only, and every other write still goes through `ledger`.
pub struct DispatchDeps<'a> {
    pub pool: &'a sqlx::PgPool,
    pub transport: &'a Transport,
    pub queue_timeout: std::time::Duration,
    pub dispatcher: &'a tokio::sync::mpsc::UnboundedSender<dispatcher::DispatchEvent>,
    pub failover: &'a std::sync::Arc<Failover>,
    /// Per-user outstanding-request counts. `Arc` (not a plain reference) for
    /// the same reason as `failover`: the streaming settlement task outlives
    /// this call, and that task is what frees the user's slot.
    pub exposure: &'a std::sync::Arc<crate::exposure::Exposure>,
    /// Process-wide admin bootstrap snapshot: resting a key makes its cached
    /// document stale so a GUI reload reflects the cooldown immediately.
    pub admin_snapshot: &'a crate::admin_ops::AdminSnapshot,
    /// Per-key Kiro OIDC token manager (lazy refresh, single-flight, write-back).
    pub kiro_tokens: &'a KiroTokens,
    /// Simulated Kiro prompt cache: remembered prompt prefixes per account and
    /// caller (KAS reports no cached-token split of its own).
    pub prompt_cache: &'a PromptCache,
    /// Per-key OpenCode account bearer manager (lazy refresh, single-flight, CAS
    /// write-back). The same instance backs model and quota probing.
    pub opencode_tokens: &'a OpencodeTokens,
    /// Per-key OpenAI Codex account bearer manager (lazy refresh, single-flight,
    /// CAS write-back).
    pub openai_tokens: &'a OpenaiTokens,
    pub codex_version: &'a crate::upstream::codex_version::CodexClientVersion,
    /// Per-key Cursor bearer manager (login-bundle refresh or API-key exchange,
    /// single-flight, write-back). The same instance backs model probing.
    pub cursor_tokens: &'a CursorTokens,
    /// Per-key WorkBuddy account bearer manager, shared with admin probes.
    pub workbuddy_tokens: &'a crate::upstream::WorkbuddyTokens,
    pub antigravity_tokens: &'a AntigravityTokens,
    /// The Cursor usage reconciler (dashboard events, claimed-event table,
    /// unreadable accounts). `Arc`: the streaming settlement task outlives
    /// this call.
    pub cursor_usage: &'a std::sync::Arc<CursorUsage>,
    /// Routing trace ring: each dispatch pushes its decision record here.
    pub trace_ring: &'a trace::TraceRing,
    /// In-memory quota snapshots for Smart ordering — no PG read on the
    /// request path.
    pub smart_cache: &'a smart_cache::SmartCache,
    /// In-memory session-affinity hints: the last upstream that succeeded for a
    /// session. A preference only; it never bypasses slots, caps or quotas.
    pub sticky: &'a super::sticky::StickyPins,
    /// Per-alias round-robin cursors for Rotate ordering — one atomic
    /// increment on the request path, no lock, no allocation.
    pub rotate_cursors: &'a rotate::RotateCursors,
    /// In-memory route/provider/key cache — no PG read on the request path.
    pub route_cache: &'a route_cache::RouteCache,
    /// In-memory cooldown cache — no PG read on the request path.
    pub rest_cache: &'a rest_cache::RestCache,
    /// In-memory price cache — no PG read on the request path.
    pub price_cache: &'a price_cache::PriceCache,
    /// Batch ledger writer: attempt rows are queued here and flushed to PG by
    /// a background task — the request path never blocks on the INSERT.
    pub ledger: &'a LedgerWriter,
    /// Cancelled once graceful shutdown has stopped the HTTP surface; each
    /// stream pump selects on it to settle instead of draining for usage.
    pub server_stopped: &'a tokio_util::sync::CancellationToken,
}
pub async fn dispatch(
    deps: &DispatchDeps<'_>,
    observability: &Observability<'_>,
    request: RelayRequest,
) -> DispatchOutcome {
    dispatch_at(deps, observability, request, jiff::ZonedDateTime::now()).await
}

/// Detail fragment for the "no active entry" 503, from the expansion's skip
/// counts. `None` means neither pause nor a window deny explains the empty
/// result, so the caller falls through to the generic 404. The window-only
/// wording is preserved verbatim; paused entries add their own count (and a
/// combined wording when both are present).
pub(super) fn no_active_entry_detail(paused: usize, window_skipped: usize) -> Option<String> {
    match (paused, window_skipped) {
        (0, 0) => None,
        (0, skipped) => Some(format!(
            "at this time ({skipped} outside their time window)"
        )),
        (paused, 0) => Some(format!("({paused} paused)")),
        (paused, skipped) => Some(format!(
            "({paused} paused, {skipped} outside their time window)"
        )),
    }
}
