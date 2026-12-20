//! Dispatch facade: public request/response types, shared dependencies, one clock read.

use super::run::{dispatch_at, dispatch_with_session, next_dispatch_event_id};
use super::streaming::StreamFrames;
use super::{
    Assignment, CandidateCaps, DispatchEvent, DispatchRequest, Failover, LedgerWriter, PromptCache,
    ProtocolId, smart_cache,
};
use super::{dispatcher, price_cache, rest_cache, rotate, route_cache, trace};
use crate::activity::ActivitySink;
use crate::body_log::BodyLog;
use crate::store;
use crate::upstream::cursor_tokens::CursorTokens;
use crate::upstream::cursor_usage::CursorUsage;
use crate::upstream::kiro_tokens::KiroTokens;
use crate::upstream::openai_tokens::OpenaiTokens;
use crate::upstream::opencode_tokens::OpencodeTokens;
use crate::upstream::transport::Transport;
use serde_json::Value;
use std::sync::Arc;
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
    /// Optional session identity for in-process callers; never forwarded as
    /// `x-session-id`, logged or echoed.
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

/// Cancel the queued request when the caller stops waiting for its assignment.
struct DispatchTimeoutGuard {
    dispatcher: tokio::sync::mpsc::UnboundedSender<dispatcher::DispatchEvent>,
    request_id: u64,
    armed: bool,
}

impl DispatchTimeoutGuard {
    fn new(
        dispatcher: tokio::sync::mpsc::UnboundedSender<dispatcher::DispatchEvent>,
        request_id: u64,
    ) -> Self {
        Self {
            dispatcher,
            request_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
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
    caps: Arc<[CandidateCaps]>,
    primary_len: usize,
) -> Result<Option<Assignment>, DispatcherGone> {
    if order.is_empty() {
        return Ok(None);
    }
    let request_id = next_dispatch_event_id();
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    dispatcher
        .send(DispatchEvent::Request(DispatchRequest {
            id: request_id,
            order,
            caps,
            primary_len,
            reply: reply_tx,
        }))
        .map_err(|_| DispatcherGone)?;
    let mut timeout_guard = DispatchTimeoutGuard::new(dispatcher, request_id);
    match tokio::time::timeout(queue_timeout, reply_rx).await {
        Ok(Ok(Some(assignment))) => {
            timeout_guard.disarm();
            Ok(Some(assignment))
        }
        Ok(Ok(None)) | Err(_) => Ok(None),
        Ok(Err(_)) => Err(DispatcherGone),
    }
}

/// Gateway-owned dependencies, borrowed by every dispatch. The pool backs
/// credential rotation and refusal-time quota refresh, not route selection.
pub struct DispatchDeps {
    pub pool: sqlx::PgPool,
    pub transport: Transport,
    pub queue_timeout: std::time::Duration,
    pub dispatcher: tokio::sync::mpsc::UnboundedSender<dispatcher::DispatchEvent>,
    pub failover: std::sync::Arc<Failover>,
    /// Per-user outstanding-request counts. `Arc` (not a plain reference) for
    /// the same reason as `failover`: the streaming settlement task outlives
    /// this call, and that task is what frees the user's slot.
    pub exposure: std::sync::Arc<crate::exposure::Exposure>,
    pub body_log: BodyLog,
    pub activity: ActivitySink,
    pub(crate) opencode_refresh: dashmap::DashMap<i64, crate::quota::RefreshSlot>,
    pub zcode_tokens: Arc<crate::upstream::ZcodeTokens>,
    /// Per-key Kiro OIDC token manager (lazy refresh, single-flight, write-back).
    pub kiro_tokens: Arc<KiroTokens>,
    /// Simulated Kiro prompt cache: remembered prompt prefixes per account and
    /// caller (KAS reports no cached-token split of its own).
    pub prompt_cache: PromptCache,
    /// Per-key OpenCode account bearer manager (lazy refresh, single-flight, CAS
    /// write-back). The same instance backs model and quota probing.
    pub opencode_tokens: Arc<OpencodeTokens>,
    /// Per-key OpenAI Codex account bearer manager (lazy refresh, single-flight,
    /// CAS write-back).
    pub openai_tokens: Arc<OpenaiTokens>,
    pub codex_version: crate::upstream::codex_version::CodexClientVersion,
    /// Per-key Cursor bearer manager (login-bundle refresh or API-key exchange,
    /// single-flight, write-back). The same instance backs model probing.
    pub cursor_tokens: Arc<CursorTokens>,
    /// Per-key WorkBuddy account bearer manager, shared with admin probes.
    pub workbuddy_tokens: Arc<crate::upstream::WorkbuddyTokens>,
    /// The Cursor usage reconciler (dashboard events, claimed-event table,
    /// unreadable accounts). `Arc`: the streaming settlement task outlives
    /// this call.
    pub cursor_usage: std::sync::Arc<CursorUsage>,
    /// Routing trace ring: each dispatch pushes its decision record here.
    pub trace_ring: Arc<trace::TraceRing>,
    /// In-memory quota snapshots for Smart ordering — no PG read on the
    /// request path.
    pub smart_cache: smart_cache::SmartCache,
    /// In-memory session-affinity hints: the last upstream that succeeded for a
    /// session. A preference only; it never bypasses slots, caps or quotas.
    pub sticky: super::sticky::StickyPins,
    /// Per-alias round-robin cursors for Rotate ordering — one atomic
    /// increment on the request path, no lock, no allocation.
    pub rotate_cursors: rotate::RotateCursors,
    /// In-memory route/provider/key cache — no PG read on the request path.
    pub route_cache: route_cache::RouteCache,
    /// In-memory cooldown cache — no PG read on the request path.
    pub rest_cache: rest_cache::RestCache,
    /// In-memory price cache — no PG read on the request path.
    pub price_cache: price_cache::PriceCache,
    /// Batch ledger writer: attempt rows are queued here and flushed to PG by
    /// a background task — the request path never blocks on the INSERT.
    pub ledger: LedgerWriter,
    /// Cancelled once graceful shutdown has stopped the HTTP surface; each
    /// stream pump selects on it to settle instead of draining for usage.
    pub server_stopped: tokio_util::sync::CancellationToken,
}
pub async fn dispatch(deps: &DispatchDeps, request: RelayRequest) -> DispatchOutcome {
    dispatch_at(deps, request, jiff::ZonedDateTime::now()).await
}

/// A validated explicit session, with forwarding reserved for the HTTP header.
#[derive(Clone, Copy)]
pub(crate) enum ExplicitSession<'a> {
    RoutingOnly(&'a str),
    Forwarded(&'a str),
}

pub(crate) async fn dispatch_http(
    deps: &DispatchDeps,
    request: RelayRequest,
    session: Option<ExplicitSession<'_>>,
) -> DispatchOutcome {
    dispatch_with_session(deps, &request, jiff::ZonedDateTime::now(), session).await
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
