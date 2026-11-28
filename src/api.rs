//! HTTP surface: /health, /v1/messages, /v1/chat/completions, /v1/responses (M4 adds /api/*).

use std::sync::Arc;
use std::time::Instant;

use salvo::affix_state;
use salvo::http::{ParseError, StatusCode, header};
use salvo::prelude::*;
use serde_json::Value;

use crate::protocol::ProtocolId;
use crate::relay::{self, RelayRequest};
use crate::store::Principal;
use crate::upstream::transport;

fn retain_allowed_routes<T>(
    routes: &mut Vec<T>,
    principal: &Principal,
    alias: impl Fn(&T) -> &str,
) {
    routes.retain(|route| crate::billing::route_is_allowed(principal, alias(route)));
}

/// Shared in-process state.
pub struct AppState {
    pub pool: sqlx::PgPool,
    pub transport: transport::Transport,
    /// Wait for a dispatcher slot assignment before answering 429
    /// ([gateway].queue_timeout_secs; at least one second).
    pub queue_timeout: std::time::Duration,
    /// Failover state: consecutive-failure counters + the last-candidate retry pause.
    pub failover: Arc<relay::Failover>,
    /// Per-user in-flight exposure counts (in-process; no DB, no persistence).
    pub exposure: Arc<crate::exposure::Exposure>,
    /// Centralized dispatcher for slot assignment.
    pub dispatcher: tokio::sync::mpsc::UnboundedSender<crate::relay::dispatcher::DispatchEvent>,
    /// Routing trace ring (last N dispatches), shared with relay dispatch and
    /// the admin surface.
    pub trace_ring: Arc<relay::trace::TraceRing>,
    /// Diagnostic body ring (shared with relay dispatch and the admin surface).
    pub body_log: crate::body_log::BodyLog,
    /// Live-activity publisher (shared with relay dispatch).
    pub activity: crate::activity::ActivitySink,
    /// In-memory quota snapshots for Smart ordering.
    pub smart_cache: relay::SmartCache,
    /// In-memory session-affinity hints for candidate ordering. Process-local:
    /// replicas keep independent pins, and a restart drops them.
    pub sticky: relay::StickyPins,
    /// Per-alias round-robin cursors for Rotate ordering.
    pub rotate_cursors: relay::RotateCursors,
    /// In-memory route/provider/key cache.
    pub route_cache: relay::RouteCache,
    /// In-memory cooldown cache.
    pub rest_cache: relay::RestCache,
    /// In-memory price cache.
    pub price_cache: relay::PriceCache,
    /// Process-wide bootstrap document shared by the admin surface and the
    /// activity stream (see [`crate::admin_ops::AdminSnapshot`]).
    pub admin_snapshot: crate::admin_ops::AdminSnapshot,
    /// Per-key Kiro OIDC token manager: lazy refresh, single-flight per key and
    /// write-back of the rotated bundle. The admin plane updates it on
    /// credential replace/delete.
    pub kiro_tokens: Arc<crate::upstream::KiroTokens>,
    pub antigravity_tokens: Arc<crate::upstream::AntigravityTokens>,
    /// Simulated Kiro prompt cache (remembered prompt prefixes).
    pub prompt_cache: relay::PromptCache,
    /// Per-key OpenCode account bearer manager, same contract; shared with model
    /// and quota probing.
    pub opencode_tokens: Arc<crate::upstream::OpencodeTokens>,
    /// Per-key OpenAI Codex account bearer manager, same contract.
    pub openai_tokens: Arc<crate::upstream::OpenaiTokens>,
    pub codex_version: crate::upstream::codex_version::CodexClientVersion,
    /// The stateless OpenAI issuer client shared by the token manager and the
    /// admin surface's device-login flow.
    pub openai_client: Arc<crate::openai::auth::Client>,
    /// In-flight OpenAI device logins: the admin surface starts one, the GUI
    /// polls it, an operator can cancel it.
    pub openai_logins: crate::openai::login::OpenaiLogins,
    /// Per-key Cursor bearer manager, same contract; shared with model probing.
    pub cursor_tokens: Arc<crate::upstream::CursorTokens>,
    /// Per-key WorkBuddy account bearer manager, shared with dispatch and probes.
    pub workbuddy_tokens: Arc<crate::upstream::WorkbuddyTokens>,
    /// The WorkBuddy browser-login client and session registry.
    pub workbuddy_client: Arc<crate::workbuddy::Client>,
    /// In-flight WorkBuddy browser logins.
    pub workbuddy_logins: crate::workbuddy::WorkbuddyLogins,
    /// The Cursor usage reconciler, shared with every settlement task.
    pub cursor_usage: Arc<crate::upstream::CursorUsage>,
    /// The stateless OpenCode Console client: one instance serves the login
    /// flow, dispatch and probing (tokens are per-call arguments).
    pub opencode_client: Arc<crate::opencode::auth::Client>,
    /// In-flight OpenCode device logins: the admin surface starts one, the GUI
    /// polls it, an operator can cancel it.
    pub opencode_logins: crate::opencode::login::OpencodeLogins,
    /// The Cursor browser-login client (stateless; the admin surface's login
    /// flow is its only caller).
    pub cursor_client: Arc<crate::cursor::Client>,
    /// In-flight Cursor browser logins: started, polled and cancelled by the
    /// admin surface.
    pub cursor_logins: crate::cursor::CursorLogins,
    /// Batch ledger writer: relay dispatch queues attempt rows here.
    pub ledger: relay::LedgerWriter,
    /// Cancelled once graceful shutdown has stopped the HTTP surface (shared
    /// with relay dispatch; stream pumps settle on it).
    pub server_stopped: tokio_util::sync::CancellationToken,
    /// `[gateway].payloads`: relay mirrors request/response bodies into the log.
    pub payload_log: bool,
}

#[handler]
async fn health() -> &'static str {
    "ok"
}

/// `GET /v1/models`: one full standard model object per route (the model ids
/// clients may call), enriched with the attributes derivable from the member
/// keys' model-list snapshots — context window, output cap, input modalities,
/// reasoning effort levels (see [`crate::models`]). Model pickers in clients
/// like omp/opencode can pull it directly.
///
/// Retrieval routes are listed too (OpenAI's own `/v1/models` lists embedding
/// models), but bare: no context window, no modalities, no reasoning — a
/// chat-shaped attribute on an embeddings id is a lie a picker would trust.
#[handler]
async fn list_models(depot: &mut Depot, response: &mut Response) {
    let principal = depot
        .remove_typed::<Principal>()
        .expect("gateway_auth principal");
    let state = depot.get_typed::<Arc<AppState>>().expect("state");
    let mut routes = state.route_cache.routes_with_kind();
    retain_allowed_routes(&mut routes, &principal, |(route, _)| &route.alias);
    let keys = state.route_cache.all_key_models();
    let data: Vec<Value> = routes
        .iter()
        .map(|(route, chat_capable)| crate::models::route_model_object(route, &keys, *chat_capable))
        .collect();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    let _ = response.body(
        serde_json::to_vec(&serde_json::json!({"object": "list", "data": data}))
            .unwrap_or_default(),
    );
}

fn stream_of(body: &Value) -> bool {
    body.get("stream").and_then(Value::as_bool).unwrap_or(false)
}

/// Common entry point for gateway auth + relay.
///
/// `endpoint_protocol` is determined by the route: /v1/messages = Anthropic, /v1/chat/completions = Chat,
/// /v1/responses = Responses. The handler only does HTTP parsing and rendering; all orchestration lives in
/// The outcome of a bounded request-body read, split so each endpoint can map
/// it onto its own wire dialect (relay uses bare statuses, Gemini a JSON error).
enum BodyRead {
    Ok(Value),
    TooLarge,
    Invalid,
    /// The client did not finish sending the body within `Limits::body_read`.
    Timeout,
}

/// Read the inbound JSON body under two bounds: `max_json_bytes` (size, via
/// salvo's secure max) and `Limits::body_read` (time, via a timeout). The time
/// bound is the guard against a slow or stalled client holding the connection
/// open forever while the request never dispatches — observed on prod behind a
/// tunnel as a request sitting "connecting" for minutes with zero dispatch.
async fn read_json_body(request: &mut Request, state: &AppState) -> BodyRead {
    let limits = state.transport.limits();
    request.set_secure_max_size(limits.max_json_bytes);
    let start = Instant::now();
    match tokio::time::timeout(limits.body_read, request.parse_json::<Value>()).await {
        Ok(Ok(value)) => BodyRead::Ok(value),
        Ok(Err(ParseError::PayloadTooLarge)) => BodyRead::TooLarge,
        Ok(Err(_)) => BodyRead::Invalid,
        Err(_elapsed) => {
            tracing::warn!(
                remote = %request.remote_addr(),
                path = request.uri().path(),
                waited_ms = start.elapsed().as_millis() as u64,
                "request body read timed out; client never finished sending it"
            );
            BodyRead::Timeout
        }
    }
}

/// [`relay::dispatch`].
async fn relay_endpoint(
    request: &mut Request,
    response: &mut Response,
    depot: &mut Depot,
    protocol: ProtocolId,
) {
    let state = depot.get_typed::<Arc<AppState>>().expect("state");
    let body: Value = match read_json_body(request, state.as_ref()).await {
        BodyRead::Ok(value) => value,
        BodyRead::TooLarge => {
            response.status_code(StatusCode::PAYLOAD_TOO_LARGE);
            let _ = response.body("request body too large");
            return;
        }
        BodyRead::Invalid => {
            response.status_code(StatusCode::BAD_REQUEST);
            let _ = response.body("invalid JSON body");
            return;
        }
        BodyRead::Timeout => {
            response.status_code(StatusCode::REQUEST_TIMEOUT);
            let _ = response.body("request body not received in time");
            return;
        }
    };
    relay_dispatch(
        response,
        depot,
        protocol,
        body,
        caller_agent(request),
        caller_session(request),
    )
    .await;
}

/// Which session the client claims; None when no usable header is present.
/// This is routing metadata only: never forwarded upstream, logged or returned.
fn caller_session(request: &Request) -> Option<String> {
    let pick = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|id| relay::session_id_valid(id))
            .map(str::to_owned)
    };
    pick("x-session-id").or_else(|| pick("x-conversation-id"))
}

/// Which client the request's User-Agent names; None
/// when the header is absent or empty.
fn caller_agent(request: &Request) -> Option<String> {
    let ua = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    crate::client::agent_of(ua)
}

/// The parsed-body half of [`relay_endpoint`], shared with the Gemini route
/// (whose model and stream flag arrive in the URL and are folded into the
/// body before dispatch).
async fn relay_dispatch(
    response: &mut Response,
    depot: &mut Depot,
    protocol: ProtocolId,
    body: Value,
    agent: Option<String>,
    session: Option<String>,
) {
    // The principal the gateway_auth hoop verified, moved out of the depot
    // (nothing after this handler reads it). Always present on the /v1 and
    // /v1beta routes, which every request reaches through that hoop.
    let principal = depot.remove_typed::<Principal>().ok();
    let state = depot.get_typed::<Arc<AppState>>().expect("state");
    let request = RelayRequest {
        protocol,
        stream: stream_of(&body),
        body,
        payload_log: state.payload_log,
        principal,
        agent,
        session,
    };

    let observability = relay::Observability {
        body_log: &state.body_log,
        activity: &state.activity,
    };
    let deps = relay::DispatchDeps {
        pool: &state.pool,
        transport: &state.transport,
        queue_timeout: state.queue_timeout,
        dispatcher: &state.dispatcher,
        failover: &state.failover,
        exposure: &state.exposure,
        kiro_tokens: state.kiro_tokens.as_ref(),
        prompt_cache: &state.prompt_cache,
        opencode_tokens: state.opencode_tokens.as_ref(),
        openai_tokens: state.openai_tokens.as_ref(),
        codex_version: &state.codex_version,
        cursor_tokens: state.cursor_tokens.as_ref(),
        workbuddy_tokens: state.workbuddy_tokens.as_ref(),
        antigravity_tokens: state.antigravity_tokens.as_ref(),
        cursor_usage: &state.cursor_usage,
        trace_ring: &state.trace_ring,
        smart_cache: &state.smart_cache,
        sticky: &state.sticky,
        rotate_cursors: &state.rotate_cursors,
        route_cache: &state.route_cache,
        rest_cache: &state.rest_cache,
        price_cache: &state.price_cache,
        ledger: &state.ledger,
        server_stopped: &state.server_stopped,
    };
    match relay::dispatch(&deps, &observability, request).await {
        relay::DispatchOutcome::Json { status, body } => {
            response.status_code(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            );
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/json"),
            );
            let _ = response.body(body);
        }
        relay::DispatchOutcome::Stream {
            status,
            frames,
            finalize: _,
        } => {
            response.status_code(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            );
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("text/event-stream"),
            );
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-cache"),
            );
            response.stream(frames);
            // Return immediately after installing the stream: salvo only hands the
            // Response to hyper once the handler future completes, so awaiting
            // `finalize` here would buffer the whole stream and deadlock the pump
            // once the frame channel (capacity 32) fills up. Usage accounting and
            // persistence run in the pump's trailing background task.
        }
        relay::DispatchOutcome::Failed {
            status,
            message,
            retry_after_secs,
        } => {
            response.status_code(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            );
            if let Some(secs) = retry_after_secs
                && let Ok(value) = header::HeaderValue::from_str(&secs.to_string())
            {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
            let _ = response.body(message);
        }
    }
}

#[handler]
async fn messages(request: &mut Request, response: &mut Response, depot: &mut Depot) {
    relay_endpoint(request, response, depot, ProtocolId::AnthropicMessages).await;
}

#[handler]
async fn chat_completions(request: &mut Request, response: &mut Response, depot: &mut Depot) {
    relay_endpoint(request, response, depot, ProtocolId::OpenAiChat).await;
}

#[handler]
async fn responses(request: &mut Request, response: &mut Response, depot: &mut Depot) {
    relay_endpoint(request, response, depot, ProtocolId::OpenAiResponses).await;
}

// ---------- Embeddings surface (`/v1/embeddings`) ----------

/// `POST /v1/embeddings`: OpenAI's retrieval API, passthrough-only.
///
/// The relay behind it is the same one chat uses — model resolution (route
/// alias or `provider/model`), failover, rest, dispatcher slots, ledger and
/// pricing all key off [`ProtocolId`], so nothing here is retrieval-specific
/// beyond the protocol's own two facts: it has no streaming wire, and it gets
/// a shorter call budget than a chat turn (`relay::call_budget`).
#[handler]
async fn embeddings(request: &mut Request, response: &mut Response, depot: &mut Depot) {
    // Cloned out of the depot: `relay_dispatch` below needs the depot mutably,
    // so no borrow of it may stay alive across the call.
    let state = depot.get_typed::<Arc<AppState>>().expect("state").clone();
    let mut body: Value = match read_json_body(request, state.as_ref()).await {
        BodyRead::Ok(value) => value,
        BodyRead::TooLarge => {
            response.status_code(StatusCode::PAYLOAD_TOO_LARGE);
            let _ = response.body("request body too large");
            return;
        }
        BodyRead::Invalid => {
            response.status_code(StatusCode::BAD_REQUEST);
            let _ = response.body("invalid JSON body");
            return;
        }
        BodyRead::Timeout => {
            response.status_code(StatusCode::REQUEST_TIMEOUT);
            let _ = response.body("request body not received in time");
            return;
        }
    };
    // The retrieval API has no SSE wire. A client that asked for one gets a
    // plain refusal instead of a single JSON body it would fail to frame.
    if stream_of(&body) {
        response.status_code(StatusCode::BAD_REQUEST);
        let _ = response.body("streaming is not supported for embeddings");
        return;
    }
    // Dispatch reads the flag off the body; clearing it keeps a stray
    // `"stream": false` out of the upstream wire, which some vendors validate
    // strictly. The body is the one parsed tree the relay owns — no clone.
    if let Some(object) = body.as_object_mut() {
        object.remove("stream");
    }
    // Validate the envelope here as well as in the kernel: the kernel must
    // refuse a bad body before any send, but its error reaches the caller as a
    // machine code alone. This entry point is the one place that can say *what*
    // is wrong, so a caller fixing a script gets a sentence, not a enum name.
    if let Err(error) = crate::protocol::embeddings::validate_request(&body) {
        response.status_code(StatusCode::BAD_REQUEST);
        let _ = response.body(match error {
            crate::protocol::ProtocolError::InvalidRequest => {
                "invalid embeddings request: \"model\" must be a non-empty string and \
                 \"input\" a non-empty string or array"
            }
            other => other.code(),
        });
        return;
    }
    relay_dispatch(
        response,
        depot,
        ProtocolId::OpenAiEmbeddings,
        body,
        caller_agent(request),
        caller_session(request),
    )
    .await;
}

// ---------- Google Gemini surface (`/v1beta/*`) ----------
//
// Gemini keeps the model and the streaming choice in the URL
// (…/models/{model}:generateContent vs …:streamGenerateContent); the handler
// folds both into the body so the shared relay sees one shape.
// Gemini-shaped errors
// ({"error":{"code","message","status"}}) answer the failures the route
// itself detects.

/// One Gemini-shaped error response (Google's `google.rpc.Status` JSON).
fn gemini_error(
    response: &mut Response,
    status: StatusCode,
    status_name: &str,
    message: impl Into<String>,
) {
    response.status_code(status);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    let body = serde_json::json!({"error": {"code": status.as_u16(), "message": message.into(), "status": status_name}});
    let _ = response.body(serde_json::to_vec(&body).unwrap_or_default());
}

/// `POST /v1beta/models/{**call}` where call = `{model}:{method}`. Model ids
/// may hold a colon, methods never do — the split is at the LAST colon.
/// Unsupported methods (countTokens included — this
/// gateway holds no prompt state to count) are 404, never a guessed answer.
#[handler]
async fn gemini_generate(request: &mut Request, response: &mut Response, depot: &mut Depot) {
    let call = request.param::<String>("call").unwrap_or_default();
    let Some((model, method)) = call.rsplit_once(':') else {
        return gemini_error(
            response,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "expected /v1beta/models/{model}:generateContent",
        );
    };
    let stream = match method {
        "generateContent" => false,
        "streamGenerateContent" => true,
        other => {
            return gemini_error(
                response,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("unknown method {other}"),
            );
        }
    };
    // salvo delivers path params percent-decoded; the `models/` prefix is the
    // resource spelling some clients send whole.
    let model = model.strip_prefix("models/").unwrap_or(model).trim();
    if model.is_empty() {
        return gemini_error(
            response,
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
            "model must be a nonempty string",
        );
    }
    let state = depot.get_typed::<Arc<AppState>>().expect("state");
    let mut body: Value = match read_json_body(request, state.as_ref()).await {
        BodyRead::Ok(value) => value,
        BodyRead::TooLarge => {
            return gemini_error(
                response,
                StatusCode::PAYLOAD_TOO_LARGE,
                "INVALID_ARGUMENT",
                "request body too large",
            );
        }
        BodyRead::Invalid => {
            return gemini_error(
                response,
                StatusCode::BAD_REQUEST,
                "INVALID_ARGUMENT",
                "invalid JSON body",
            );
        }
        BodyRead::Timeout => {
            return gemini_error(
                response,
                StatusCode::REQUEST_TIMEOUT,
                "DEADLINE_EXCEEDED",
                "request body not received in time",
            );
        }
    };
    let Some(object) = body.as_object_mut() else {
        return gemini_error(
            response,
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
            "expected a JSON object",
        );
    };
    object.insert("model".to_owned(), Value::String(model.to_owned()));
    object.insert("stream".to_owned(), Value::Bool(stream));
    relay_dispatch(
        response,
        depot,
        ProtocolId::Gemini,
        body,
        caller_agent(request),
        caller_session(request),
    )
    .await;
}

/// `GET /v1beta/models`: the route catalog in Google's shape — one entry per
/// route alias, with the token limits derivable from the member keys' model
/// snapshots (same derivation as `/v1/models`; omitted when not derivable).
/// Chat-capable routes only: Gemini's `supportedGenerationMethods` advertises
/// `generateContent`, which a retrieval route cannot serve.
#[handler]
async fn list_gemini_models(depot: &mut Depot, response: &mut Response) {
    let principal = depot
        .remove_typed::<Principal>()
        .expect("gateway_auth principal");
    let state = depot.get_typed::<Arc<AppState>>().expect("state");
    let mut routes = state.route_cache.chat_routes();
    retain_allowed_routes(&mut routes, &principal, |route| &route.alias);
    let keys = state.route_cache.all_key_models();
    let data: Vec<Value> = routes
        .iter()
        .map(|route| crate::models::gemini_model_object(route, &keys))
        .collect();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    let _ =
        response.body(serde_json::to_vec(&serde_json::json!({"models": data})).unwrap_or_default());
}

// ---------- Gateway auth hoop (`/v1/*`) ----------
//
// Gateway auth is an HTTP-surface concern: it reads salvo request headers and
// short-circuits the request, so it lives here, not in the relay layer. The
// caller-key model: multi-source credential extraction, one plaintext lookup
// per candidate (gateway_keys ⋈ users ⋈ user_groups), and refusal messages
// that tell a missing key apart from a wrong, disabled or expired one.

/// Headers a proxy or tunnel on this machine adds to a request it passes on:
/// cloudflared (Cf-Connecting-IP, and X-Forwarded-For beside it), ngrok,
/// Tailscale serve/funnel, frp's and Caddy's and nginx's HTTP proxies. An
/// agent calling the gateway directly sends none of them.
const FORWARD_HEADERS: [&str; 6] = [
    "forwarded",
    "x-forwarded-for",
    "x-real-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "tailscale-user-login",
];

/// The API keys a request carries, in read order: Authorization's bearer
/// token, x-api-key, x-goog-api-key, ?key=. A header
/// that carries none ("Authorization: Bearer ", sent beside an x-api-key by a
/// client with no token set) is passed over, and every candidate is tried in
/// turn: a client that sends two different values — a stale or placeholder
/// token in Authorization, the real key in x-api-key — is let in by whichever
/// is a gateway key.
fn caller_keys(request: &Request) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |value: &str| {
        let value = value.trim();
        if !value.is_empty() && !out.iter().any(|key| key == value) {
            out.push(value.to_owned());
        }
    };
    let authorization = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim();
    // A bare "Bearer" header value counts as empty; a non-bearer value counts
    // whole. The byte-prefix check guarantees byte 7 is a char
    // boundary before slicing.
    let bytes = authorization.as_bytes();
    let token = if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"Bearer ") {
        &authorization[7..]
    } else if authorization.eq_ignore_ascii_case("Bearer") {
        ""
    } else {
        authorization
    };
    add(token);
    for name in ["x-api-key", "x-goog-api-key"] {
        if let Some(value) = request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
        {
            add(value);
        }
    }
    if let Some(value) = request.queries().get("key") {
        add(value);
    }
    out
}

/// OX_TRUST_PROXY=1: a proxy on this machine authenticates its clients
/// itself, so what it forwards stays local.
fn trust_proxy() -> bool {
    let Ok(value) = std::env::var("OX_TRUST_PROXY") else {
        return false;
    };
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "t" | "true"
    )
}

/// A request from this computer: one that reached the
/// gateway on loopback and was NOT passed on by a proxy or tunnel running
/// here — a forwarding header makes it someone else's, from wherever the
/// proxy reaches (#1022: a Cloudflare Tunnel to 127.0.0.1), so it is treated
/// as remote. OX_TRUST_PROXY disables the forwarding-header check.
///
/// Also the admin surface's gate: `/api/*` is loopback-only (see admin.rs).
pub(crate) fn is_local(request: &Request) -> bool {
    // A non-IP peer (a unix socket) is never loopback: treated as remote.
    // to_canonical unmaps IPv4-mapped IPv6 (::ffff:127.0.0.1) so a dual-stack
    // listener still recognizes a genuinely local client.
    if !request
        .remote_addr()
        .ip()
        .is_some_and(|ip| ip.to_canonical().is_loopback())
    {
        return false;
    }
    trust_proxy()
        || !FORWARD_HEADERS.iter().any(|name| {
            request
                .headers()
                .get(*name)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| !value.is_empty())
        })
}

/// Why a caller was turned away: no credential
/// came, or the one that came is no gateway key — named by its last four
/// characters, and only when long enough that naming it doesn't give most of
/// it away. A value containing a space is a whole non-Bearer Authorization
/// header (e.g. `Basic dXNlcg==`) — it stays a candidate (a
/// bare key in Authorization works), but its tail is never named, since that
/// tail belongs to another scheme's credential. When several candidates came
/// and all failed, the first is named.
fn refused_key(key: Option<&str>) -> String {
    let Some(key) = key else {
        return "no API key was sent: send a gateway key as Authorization: Bearer <key> (or x-api-key)".to_owned();
    };
    if key.chars().count() >= 12 && !key.contains(' ') {
        let tail: String = key
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("the API key ending in …{tail} is not a gateway key: it was removed or mistyped")
    } else {
        "the API key sent is not a gateway key: it was removed or mistyped".to_owned()
    }
}

/// Why a matched key still may not call: the key is disabled, its owning
/// user is disabled, or the key has expired at `now`. `None` = admitted.
/// Messages name the key by its label, never by its value. Shared with the
/// user usage surface (`user_usage`), which admits the same keys.
pub(crate) fn refusal(principal: &Principal, now: jiff::Timestamp) -> Option<String> {
    if !principal.key_enabled {
        return Some(format!("the API key '{}' is disabled", principal.key_label));
    }
    if !principal.user_enabled {
        return Some("the account owning this API key is disabled".to_owned());
    }
    if principal
        .key_expires_at
        .is_some_and(|expires_at| expires_at <= now)
    {
        return Some(format!("the API key '{}' has expired", principal.key_label));
    }
    None
}

/// Turn the request away with 401 and log why (the access Logger already
/// logs the request line).
fn refuse(request: &Request, response: &mut Response, ctrl: &mut FlowCtrl, reason: String) {
    tracing::info!(
        "refused {} {} from {}: {reason}",
        request.method(),
        request.uri().path(),
        request.remote_addr()
    );
    response.status_code(StatusCode::UNAUTHORIZED);
    let _ = response.body(reason);
    ctrl.skip_rest();
}

/// Caller-key verification: every credential candidate is tried against
/// gateway_keys and the FIRST match wins (a stale Authorization beside a
/// correct x-api-key still gets in). The match resolves to a [`Principal`]
/// (key + owning user + group) injected into the depot for the relay
/// handler; identity comes only from the key's owner.
///
/// Every request needs a gateway key: there is no loopback or self-naming
/// fallback, so an unmatched or absent key is a 401 wherever it comes from.
/// A matched key is still refused (401) when it or its user is disabled or
/// the key has expired ([`refusal`]). A DB failure is not an auth failure:
/// 503, so monitoring can tell the two apart.
#[handler]
async fn gateway_auth(
    request: &mut Request,
    response: &mut Response,
    depot: &mut Depot,
    ctrl: &mut FlowCtrl,
) {
    let state = depot.get_typed::<Arc<AppState>>().expect("state");
    let pool = state.pool.clone();
    let candidates = caller_keys(request);
    if candidates
        .iter()
        .any(|candidate| crate::account_auth::is_portal_session_token(candidate))
    {
        refuse(
            request,
            response,
            ctrl,
            "a portal session is not a gateway API key".to_owned(),
        );
        return;
    }
    let mut principal: Option<Principal> = None;
    for candidate in &candidates {
        match crate::store::authenticate_principal(&pool, candidate).await {
            Ok(Some(found)) => {
                principal = Some(found);
                break;
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!("gateway key lookup failed: {error}");
                response.status_code(StatusCode::SERVICE_UNAVAILABLE);
                let _ = response.body("gateway key lookup failed");
                ctrl.skip_rest();
                return;
            }
        }
    }
    let Some(principal) = principal else {
        let reason = refused_key(candidates.first().map(String::as_str));
        refuse(request, response, ctrl, reason);
        return;
    };
    if let Some(reason) = refusal(&principal, jiff::Timestamp::now()) {
        refuse(request, response, ctrl, reason);
        return;
    }
    depot.insert_typed(principal);
}

pub(crate) fn router(
    state: Arc<AppState>,
    admin_key: Arc<crate::admin::AdminKey>,
    admin_remote: Arc<crate::admin::AdminRemote>,
    auth_state: crate::account_auth::AuthState,
) -> Router {
    Router::new()
        .hoop(crate::access_log::AccessLog)
        .push(Router::with_path("health").get(health))
        // Public webhook: signature is the credential; no gateway_auth hoop.
        .push(Router::with_path("payments/webhook/xiaodou").post(crate::user_topup::webhook))
        .push(
            Router::with_path("v1")
                .hoop(gateway_auth)
                .push(Router::with_path("models").get(list_models))
                .push(Router::with_path("messages").post(messages))
                .push(Router::with_path("chat/completions").post(chat_completions))
                .push(Router::with_path("responses").post(responses))
                .push(Router::with_path("embeddings").post(embeddings)),
        )
        .push(
            Router::with_path("v1beta")
                .hoop(gateway_auth)
                .push(Router::with_path("models").get(list_gemini_models))
                .push(Router::with_path("models/{**call}").post(gemini_generate)),
        )
        .push(crate::admin::router(
            Arc::clone(&admin_key),
            admin_remote,
            auth_state.clone(),
        ))
        .push(crate::account_auth::router(auth_state))
        .push(crate::user_usage::router(admin_key))
        .hoop(affix_state::inject(state))
}
