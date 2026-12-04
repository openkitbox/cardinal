//! `GatewayHttpClient`: the GUI's pure-HTTP client of the standalone
//! gateway's admin API (`/api/*`), plus the reconnecting SSE subscription to
//! the live activity feed.
//!
//! Step 2 of the gateway/GUI split (docs/specs/gateway-gui-split-plan.md):
//! the GUI no longer reaches the gateway database directly — every admin
//! operation is an HTTP call against the loopback admin surface, authorized
//! with `Authorization: Bearer <gateway_key>` (the same credential the
//! `admin_auth` hoop expects). Method names follow the pre-split in-process
//! facade (what remains of it lives in [`cardinal_api::admin`]) so the GUI's
//! call sites read unchanged.
//!
//! Error contract: transport failures and non-2xx answers both surface as
//! [`ClientError`], carrying the HTTP status plus the handler's message:
//! the `error` field of a `{"error": …}` body, else the body text verbatim
//! (handlers use both spellings).
//!
//! Wire-shape notes (deviations 12–13 of the spec):
//! - [`Self::bootstrap`] returns the whole page-bootstrap document (providers,
//!   every key, routes, rests, quota snapshots, gateway keys, model-success) in
//!   ONE request — the same payload the activity stream pushes as its connect
//!   frame. It carries no upstream credential: [`Self::reveal_key`] is the only
//!   credential-serving call, and the key's model snapshot rides along in the
//!   bootstrap's credential-free key shape.
//! - [`Self::find_or_create_provider`] emulates the general provider facade's
//!   find-or-create client-side (create, then on failure fall back to a
//!   name lookup with the base_url-mismatch guard). Kiro imports use the
//!   dedicated [`Self::find_or_create_kiro_provider`] endpoint instead.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use jiff::{SignedDuration, Timestamp};

use cardinal_api::activity::ActivityEvent;
use cardinal_api::admin::{ConcurrencyView, KeyQuotaRow, KeyQuotaSnapshotRow, KeyView};
pub use cardinal_api::admin::{
    ZcodeLoginStarted, ZcodeLoginStatus, ZcodeTeamCandidate, ZcodeTeamSelection,
};
use cardinal_api::catalog::{ClientKind, ProbeModel};
use cardinal_api::store::{
    EntryRow, GatewayKeyRow, GroupRow, ModelSuccessRow, ProviderInput, ProviderRow, RequestFilter,
    RequestRow, RequestStatus, RestRow, RouteEntry, RouteRow, RouteStrategy, TrendRow, TrendSplit,
    UsageWindow, UserRow,
};
use cardinal_api::trace::DispatchTrace;
use cardinal_api::wire::{CapturedBodies, KiroOAuth};

/// GUI-local receiver of live activity events from this client's SSE pump.
pub type ActivityReceiver = tokio::sync::mpsc::Receiver<ActivityEvent>;

/// What the GUI shows when the gateway is not running (spec §8 decision 1).
/// Single definition shared by the runtime's status plumbing and the admin
/// call error path.
pub const UNREACHABLE_MESSAGE: &str =
    "gateway 未运行，请先运行 `cardinal-gateway`（或 `task gateway`）";

/// The whole admin surface is loopback-bound: no request may take longer
/// than this. Generous because `/api/quotas` probes every vendor in
/// parallel (each probe carries an 8s budget).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// SSE reconnect backoff: first retry after [`BACKOFF_BASE`], doubling per
/// consecutive failure, capped at [`BACKOFF_MAX`].
const BACKOFF_BASE: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// One client-side failure: transport-level, a non-2xx answer, or an
/// undecodable success body (wire drift — surfaces loudly instead of
/// silently defaulting).
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The request never got a usable response (connection refused, timeout).
    #[error("request failed: {0}")]
    Transport(#[from] reqwest::Error),
    /// The gateway answered with a non-success status; `body` is the
    /// handler's message (the `error` field of a JSON error body, else the
    /// body text).
    #[error("HTTP {status}: {body}")]
    Http {
        status: reqwest::StatusCode,
        body: String,
    },
    /// A 2xx body did not decode into the expected shape — wire drift between
    /// this binary and the running gateway. Carries the serde cause's message.
    #[error("undecodable response body: {0}")]
    Decode(String),
}

impl ClientError {
    /// True when the connection itself failed (refused — the gateway is
    /// down): what the GUI maps onto its 「gateway 未运行」 state. Request
    /// timeouts are deliberately NOT included — a slow upstream probe
    /// (`list_key_models`, `quotas`) must not flip the status bar red while
    /// the gateway is answering.
    pub fn is_unreachable(&self) -> bool {
        matches!(self, ClientError::Transport(error) if error.is_connect())
    }
}

/// Build one reqwest client, with `timeout` as the total per-request budget
/// (`None` for the SSE stream — see [`GatewayHttpClient`]). The builder's
/// only realistic failure mode is TLS-backend init; on that we retry the
/// SAME configuration once (so the timeout can never be silently dropped by
/// a fallback) and only then accept reqwest's infallible default — at that
/// point TLS is broken process-wide and requests fail with legible
/// transport errors anyway.
fn build_client(timeout: Option<Duration>) -> reqwest::Client {
    let build = || {
        let mut builder = reqwest::Client::builder();
        if let Some(timeout) = timeout {
            builder = builder.timeout(timeout);
        }
        builder.build()
    };
    match build() {
        Ok(client) => client,
        Err(error) => {
            tracing::warn!(%error, "admin HTTP client build failed; retrying once");
            match build() {
                Ok(client) => client,
                Err(error) => {
                    tracing::warn!(%error, "admin HTTP client build failed twice");
                    reqwest::Client::new()
                }
            }
        }
    }
}

/// A partial key update for [`GatewayHttpClient::update_key`], serialized as
/// the PATCH body. `None` leaves a field out (the server keeps it); the
/// nested options are three-state: `Some(None)` sends `null` (clear the cap /
/// the whitelist). `group_ids` replaces the key's group memberships as a
/// whole (`Some(&[])` leaves every group). `archived` archives (`true`) or
/// unarchives (`false`) the key.
#[derive(Default, serde::Serialize)]
pub struct KeyUpdate<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<Option<i32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_models: Option<Option<Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_ids: Option<&'a [i64]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    /// The 429 cooldown switch (Kiro accounts): `Some(false)` stops a rate
    /// limit from cooling the account down.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rest_on_429: Option<bool>,
    /// Egress proxy, three-state: `None` leaves it untouched, `Some(None)`
    /// sends `null` (clear), `Some(Some(url))` sends the URL (replace).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<Option<String>>,
}

/// Which callers the usage endpoints aggregate over. One variant per
/// request, so the mutually exclusive `key_id` and `user_id` query parameters
/// can never be sent together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UsageScope {
    /// Every caller.
    #[default]
    All,
    /// One gateway key, by id (labels are only unique per user).
    Key(i64),
    /// Every key one user owns.
    User(i64),
}

impl UsageScope {
    fn key_id(self) -> Option<i64> {
        match self {
            UsageScope::Key(key_id) => Some(key_id),
            UsageScope::All | UsageScope::User(_) => None,
        }
    }

    fn user_id(self) -> Option<i64> {
        match self {
            UsageScope::User(user_id) => Some(user_id),
            UsageScope::All | UsageScope::Key(_) => None,
        }
    }
}

/// `POST /api/users` body. `rate_bp` `None` = the group rate applies;
/// `max_concurrent` `None` = the server default.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct UserCreate<'a> {
    pub login: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<&'a str>,
    pub group_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_bp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_aliases: Option<&'a [String]>,
}

/// `PATCH /api/users/{id}` body: `None` leaves a field untouched.
/// `rate_bp` is three-state: `Some(None)` clears the override back to the
/// group rate.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct UserUpdate<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_bp: Option<Option<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<i32>,
    /// Three-state: absent = untouched, null = inherit the group, array = whitelist.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_aliases: Option<Option<&'a [String]>>,
}

/// `POST /api/user-groups` body. `rate_bp` `None` = 1.0×; `route_aliases`
/// `None` = every route visible, a slice = the whitelist.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct UserGroupCreate<'a> {
    pub name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_bp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_aliases: Option<&'a [String]>,
}

/// `PATCH /api/user-groups/{id}` body: `None` leaves a field untouched.
/// `route_aliases` is three-state: `Some(None)` makes every route visible.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct UserGroupUpdate<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_bp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_aliases: Option<Option<&'a [String]>>,
}

/// Gateway key PATCH body, shared by `PATCH /api/gateway-keys/{id}` and
/// `PATCH /user/keys/{id}`: `None` leaves a field untouched. `expires_at`
/// and `quota_usd` are three-state: `Some(None)` clears them (never expires
/// / unlimited). `quota_usd` is a decimal USD string, parsed server-side.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct GatewayKeyUpdate<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Option<Timestamp>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_usd: Option<Option<&'a str>>,
    /// Three-state: absent = untouched, null = inherit the user, array = whitelist.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_aliases: Option<Option<&'a [String]>>,
}

/// The answer of `POST /api/users/{id}/topup` and `/adjust`: the written
/// ledger entry and the user's new balance.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Credited {
    pub entry: EntryRow,
    pub balance_microus: i64,
    /// `balance_microus` as a decimal USD string.
    pub balance_usd: String,
}

/// The answer of `GET /api/users/{id}/reconcile`. Defined next to the numbers
/// it wraps so the handler can serialize it without the server reaching into
/// the client module; re-exported here because it is also what the GUI reads.
pub use cardinal_api::store::ReconcileReport;

/// The body of `POST /api/providers/{id}/opencode-login`: the OpenCode account
/// to start logging in. `key_id` re-authenticates an existing account instead
/// of creating one (the server then ignores `label` and `group_ids`, which the
/// row already owns).
#[derive(Clone, serde::Serialize)]
pub struct OpencodeLoginRequest {
    /// The label of the account a fresh login creates.
    pub label: String,
    /// An existing `opencode_oauth` key to replace the credential of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<i64>,
    /// Groups to attach to the new account (ignored for a re-login).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub group_ids: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<i32>,
    /// Temporary egress proxy for this login and the resulting key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
}

/// The body of the synchronous Antigravity refresh-token import. The refresh
/// token is sent only in the request body and is redacted from `Debug`.
#[derive(Clone, serde::Serialize)]
pub struct AntigravityImportRequest {
    pub label: String,
    pub refresh_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_kind: Option<ClientKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub group_ids: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
}

impl std::fmt::Debug for AntigravityImportRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AntigravityImportRequest")
            .field("label", &self.label)
            .field("refresh_token", &"<redacted>")
            .field("client_kind", &self.client_kind)
            .field("key_id", &self.key_id)
            .field("group_ids", &self.group_ids)
            .field("max_concurrency", &self.max_concurrency)
            .field("proxy_url", &self.proxy_url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct AntigravityImportResult {
    pub key_id: i64,
    pub created: bool,
    pub email: Option<String>,
    pub plan_type: Option<String>,
}

impl std::fmt::Debug for OpencodeLoginRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpencodeLoginRequest")
            .field("label", &self.label)
            .field("key_id", &self.key_id)
            .field("group_ids", &self.group_ids)
            .field("max_concurrency", &self.max_concurrency)
            .field("proxy_url", &self.proxy_url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// The answer of `POST /api/providers/{id}/opencode-login`: the browser half of
/// a device login plus the session id to poll.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct OpencodeLoginStart {
    /// The login's registry id.
    pub session: String,
    /// The short code the operator confirms on the console.
    pub user_code: String,
    /// Absolute console URL that prefills the code.
    pub verification_url: String,
    /// Seconds the console keeps the grant open.
    pub expires_in: u64,
    /// Seconds the server polls the console with.
    pub interval: u64,
}

/// The answer of `GET /api/opencode-logins/{session}`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct OpencodeLoginStatus {
    /// `waiting`, `succeeded`, `failed`, `expired` or `cancelled`.
    pub state: String,
    /// The account key a successful login landed on.
    pub key_id: Option<i64>,
    /// Why a login failed; the server's wording is already display-safe.
    pub message: Option<String>,
}

/// The body of `POST /api/openai-logins`. `key_id` alone re-authenticates an
/// existing `openai_oauth` account (the server then ignores the rest, which the
/// row already owns); otherwise `provider_id` and `label` create one.
#[derive(Clone, serde::Serialize)]
pub struct OpenaiLoginRequest {
    /// The provider a new account belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<i64>,
    /// The label of the account a fresh login creates.
    pub label: String,
    /// An existing `openai_oauth` key to replace the credential of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<i64>,
    /// Groups to attach to the new account (ignored for a re-login).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub group_ids: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<i32>,
    /// Temporary egress proxy for this login and the resulting key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
}

impl std::fmt::Debug for OpenaiLoginRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenaiLoginRequest")
            .field("provider_id", &self.provider_id)
            .field("label", &self.label)
            .field("key_id", &self.key_id)
            .field("group_ids", &self.group_ids)
            .field("max_concurrency", &self.max_concurrency)
            .field("proxy_url", &self.proxy_url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// The answer of `POST /api/openai-logins`: the code to type plus the session
/// id to poll.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct OpenaiLoginStart {
    /// The login's registry id.
    pub session: String,
    /// The short code the operator types.
    pub user_code: String,
    /// Where the operator types it.
    pub verification_url: String,
    /// Seconds the server keeps polling.
    pub expires_in: u64,
    /// Seconds between the server's polls.
    pub interval: u64,
}

/// The answer of `GET /api/openai-logins/{session}`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct OpenaiLoginStatus {
    /// `waiting`, `succeeded`, `failed`, `expired` or `cancelled`.
    pub state: String,
    /// The account key a successful login landed on.
    pub key_id: Option<i64>,
    /// The account's email, when known.
    pub email: Option<String>,
    /// The subscription plan, when known.
    pub plan_type: Option<String>,
    /// The code to type (only while `waiting`).
    pub user_code: Option<String>,
    /// Where to type it (only while `waiting`).
    pub verification_url: Option<String>,
    /// Why a login failed; the server's wording is already display-safe.
    pub message: Option<String>,
}

/// One short-lived Codex reset credit. The id is returned only by the
/// authenticated reset-details action, never by bootstrap quota snapshots.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct OpenaiResetCredit {
    pub id: String,
    pub status: String,
    pub reset_type: Option<String>,
    pub granted_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub title: Option<String>,
    pub description: Option<String>,
}

/// Codex reset-credit details for one account.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct OpenaiResetDetails {
    pub available_count: u32,
    pub credits: Vec<OpenaiResetCredit>,
}

/// Body-free result of a Codex reset-credit consume action.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum OpenaiResetOutcome {
    Reset { windows_reset: Vec<String> },
    AlreadyRedeemed,
    NothingToReset,
    NoCredit,
    Unknown,
}

/// The body of `POST /api/providers/{id}/workbuddy-login`: the WorkBuddy
/// account to start logging in. WorkBuddy login responses never contain an
/// OAuth token.
pub type WorkbuddyLoginRequest = OpencodeLoginRequest;

/// The answer of `POST /api/providers/{id}/workbuddy-login`: the browser URL
/// plus the session id to poll. It contains no OAuth token.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct WorkbuddyLoginStart {
    /// The login's registry id.
    pub session: String,
    /// Absolute WorkBuddy URL to open in a browser.
    pub login_url: String,
    /// Seconds the gateway keeps polling for the sign-in.
    pub expires_in: u64,
}

/// The answer of `GET /api/workbuddy-logins/{session}`. It contains no OAuth
/// token and mirrors `workbuddy::login::Status` exactly.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct WorkbuddyLoginStatus {
    /// The registry session id.
    pub session: String,
    /// `waiting`, `succeeded`, `failed`, `expired` or `cancelled`.
    pub state: String,
    /// Why a login failed; the server's wording is already display-safe.
    pub message: Option<String>,
    /// The browser URL, present only while `waiting`.
    pub login_url: Option<String>,
    /// Seconds remaining until the session expires.
    pub expires_in: i64,
}

/// The body of `POST /api/providers/{id}/cursor-login`: the same shape as
/// [`OpencodeLoginRequest`] (`key_id` re-authenticates an existing
/// `cursor_oauth` account instead of creating one).
pub type CursorLoginRequest = OpencodeLoginRequest;

/// The answer of `POST /api/providers/{id}/cursor-login`: the URL the operator
/// signs in on plus the session id to poll. There is no user code — the
/// challenge travels inside the URL.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CursorLoginStart {
    /// The login's registry id.
    pub session: String,
    /// Absolute `cursor.com` URL to open in a browser.
    pub login_url: String,
    /// Seconds the gateway keeps polling for the sign-in.
    pub expires_in: u64,
}

/// The answer of `GET /api/cursor-logins/{session}`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CursorLoginStatus {
    /// `waiting`, `succeeded`, `failed`, `expired` or `cancelled`.
    pub state: String,
    /// The account key a successful login landed on.
    pub key_id: Option<i64>,
    /// The signed-in account's email, when the gateway could read it.
    pub email: Option<String>,
    /// The selected team, when the account signed in as a team member.
    pub team_id: Option<String>,
    /// Why a login failed; the server's wording is already display-safe.
    pub message: Option<String>,
}

/// The body of `POST /api/providers/{id}/zcode-login`: login channel plus
/// plan, with the team identifiers supplied only for a preselected team.
#[derive(Clone, serde::Serialize)]
pub struct ZcodeLoginRequest {
    pub family: &'static str,
    pub plan: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_id: Option<String>,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub group_ids: Vec<i64>,
    /// Account-level concurrency cap for a newly created key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<i32>,
    /// Temporary egress proxy for this login and the resulting key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
}

impl std::fmt::Debug for ZcodeLoginRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ZcodeLoginRequest")
            .field("family", &self.family)
            .field("plan", &self.plan)
            .field("organization_id", &self.organization_id)
            .field("project_id", &self.project_id)
            .field("product_id", &self.product_id)
            .field("label", &self.label)
            .field("key_id", &self.key_id)
            .field("group_ids", &self.group_ids)
            .field("max_concurrency", &self.max_concurrency)
            .field("proxy_url", &self.proxy_url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// HTTP client of the gateway's loopback admin API. Cheap to clone (the
/// reqwest clients are shared).
#[derive(Clone)]
pub struct GatewayHttpClient {
    /// Timed client for every request/response endpoint.
    http: reqwest::Client,
    /// Timeout-free client for `GET /api/activity` ONLY: a total timeout
    /// would kill the never-ending event stream every ~30s (a reconnect +
    /// reseed storm that defeats the server's keep-alive). Read timeouts are
    /// unnecessary here — the loop is loopback-bound and the server sends a
    /// 15s `:alive` heartbeat, so a wedged peer surfaces via TCP.
    stream: reqwest::Client,
    /// e.g. `http://127.0.0.1:10202` — every request path is appended to it.
    base: String,
    /// The `[gateway].gateway_key` admin credential (sent as a bearer token).
    admin_key: Arc<str>,
}

impl GatewayHttpClient {
    /// Build a client for the gateway at `listen`. Two shapes accepted:
    /// `host:port` (same as `[gateway].listen`, `http://` is prepended) or a
    /// full URL (`https://gateway.example.com:8787`), used as-is.
    pub fn new(listen: &str, admin_key: &str) -> Self {
        Self {
            http: build_client(Some(REQUEST_TIMEOUT)),
            stream: build_client(None),
            base: base_url(listen),
            admin_key: Arc::from(admin_key),
        }
    }

    /// The base URL the client talks to (for display: settings page, status
    /// bar).
    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// `GET /health` — no auth (the route sits outside the `/api` hoops).
    /// `Ok(())` when any 2xx answers.
    pub async fn health(&self) -> Result<(), ClientError> {
        ok(self.http.get(format!("{}/health", self.base))).await
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{}", self.base, path))
            .bearer_auth(&*self.admin_key)
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::GET, path)
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::POST, path)
    }

    fn put(&self, path: &str) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::PUT, path)
    }

    fn patch(&self, path: &str) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::PATCH, path)
    }

    fn delete(&self, path: &str) -> reqwest::RequestBuilder {
        self.request(reqwest::Method::DELETE, path)
    }

    // ---------- reads ----------

    /// Every provider, in id order. The wire shape is [`ProviderRow`] itself.
    pub async fn providers(&self) -> Result<Vec<ProviderRow>, ClientError> {
        json(self.get("/api/providers")).await
    }

    /// Every provider's key at once, credential-free (the shared
    /// [`cardinal_api::store::ProviderKeyView`] shape). One query server-side — the
    /// per-provider fan-out this replaces cost 1 + N requests. The plaintext
    /// credential is NOT here: it stays behind [`Self::reveal_key`].
    pub async fn bootstrap(&self) -> Result<cardinal_api::admin::Bootstrap, ClientError> {
        json(self.get("/api/bootstrap")).await
    }

    /// One provider's credential-free keys, used by idempotent import flows.
    pub async fn provider_keys(
        &self,
        provider_id: i64,
    ) -> Result<Vec<cardinal_api::store::ProviderKeyView>, ClientError> {
        json(self.get(&format!("/api/providers/{provider_id}/keys"))).await
    }

    /// One key's full view, plaintext credential included. The ONLY
    /// credential-serving call on the client.
    pub async fn reveal_key(&self, provider_id: i64, key_id: i64) -> Result<KeyView, ClientError> {
        json(self.get(&format!(
            "/api/providers/{provider_id}/keys/{key_id}/reveal"
        )))
        .await
    }

    /// Every concurrency-limited key with its live occupancy (health page).
    pub async fn concurrency_usage(&self) -> Result<Vec<ConcurrencyView>, ClientError> {
        items(self.get("/api/concurrency")).await
    }

    /// Every route (alias → key/model entries), ordered by alias.
    pub async fn routes(&self) -> Result<Vec<RouteRow>, ClientError> {
        json(self.get("/api/routes")).await
    }

    /// Whole-window usage aggregates for the KPI cards over `[since, until)`;
    /// `scope` restricts the callers counted.
    pub async fn usage_window(
        &self,
        since: Timestamp,
        until: Timestamp,
        scope: UsageScope,
    ) -> Result<UsageWindow, ClientError> {
        #[derive(serde::Serialize)]
        struct WindowParams {
            since: String,
            until: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            key_id: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            user_id: Option<i64>,
        }
        let params = WindowParams {
            since: rfc3339(since),
            until: rfc3339(until),
            key_id: scope.key_id(),
            user_id: scope.user_id(),
        };
        json(self.get("/api/usage/window").query(&params)).await
    }

    /// Usage aggregated by bucket × category for the trend chart. `split` is
    /// one of `route`, `model`, `provider`, `client`, or `user`;
    /// `local_offset` shifts bucket labels to the caller's wall clock;
    /// `scope` restricts the callers counted.
    pub async fn usage_trend(
        &self,
        since: Timestamp,
        until: Timestamp,
        split: TrendSplit,
        local_offset: SignedDuration,
        scope: UsageScope,
    ) -> Result<Vec<TrendRow>, ClientError> {
        #[derive(serde::Serialize)]
        struct TrendParams {
            since: String,
            until: String,
            split: TrendSplit,
            offset_seconds: i64,
            #[serde(skip_serializing_if = "Option::is_none")]
            key_id: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            user_id: Option<i64>,
        }
        let params = TrendParams {
            since: rfc3339(since),
            until: rfc3339(until),
            split,
            offset_seconds: local_offset.as_secs(),
            key_id: scope.key_id(),
            user_id: scope.user_id(),
        };
        items(self.get("/api/usage/trend").query(&params)).await
    }

    /// Models the chat picker offers (route aliases first, then probed direct
    /// entries).
    pub async fn chat_models(&self) -> Result<Vec<String>, ClientError> {
        #[derive(serde::Deserialize)]
        struct ChatModels {
            models: Vec<String>,
        }
        Ok(json::<ChatModels>(self.get("/api/chat-models"))
            .await?
            .models)
    }

    /// The most recent requests (clamped to 1..=500 server-side), newest
    /// first. `before_id` paginates; `filter` narrows the listing on top of
    /// the cursor (all/absent fields = unfiltered).
    pub async fn recent_requests(
        &self,
        limit: i64,
        before_id: Option<i64>,
        filter: RequestFilter,
    ) -> Result<Vec<RequestRow>, ClientError> {
        #[derive(serde::Serialize)]
        struct RequestsParams {
            limit: i64,
            #[serde(skip_serializing_if = "Option::is_none")]
            before_id: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            since: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            until: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            user_id: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            key_id: Option<i64>,
            status: RequestStatus,
        }
        items(self.get("/api/requests").query(&RequestsParams {
            limit,
            before_id,
            since: filter.since.map(rfc3339),
            until: filter.until.map(rfc3339),
            user_id: filter.user_id,
            key_id: filter.key_id,
            status: filter.status,
        }))
        .await
    }

    /// Latest successful request time per (key, served model) — the routes
    /// stage's "上次成功" markers.
    pub async fn model_success(&self) -> Result<Vec<ModelSuccessRow>, ClientError> {
        items(self.get("/api/requests/model-success")).await
    }

    /// The captured request/response bodies of one row, `None` when the ring
    /// never captured it or evicted it (404).
    pub async fn request_bodies(
        &self,
        request_id: i64,
    ) -> Result<Option<CapturedBodies>, ClientError> {
        let response = self
            .get(&format!("/api/requests/{request_id}/bodies"))
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if response.status().is_success() {
            return response
                .json::<CapturedBodies>()
                .await
                .map(Some)
                .map_err(decode_error);
        }
        Err(http_error(response).await)
    }

    /// The currently active cooldowns, with provider/key labels.
    pub async fn rests(&self) -> Result<Vec<RestRow>, ClientError> {
        items(self.get("/api/rests")).await
    }

    /// Live vendor quota/balance readings for every enabled key (probes the
    /// vendors; second-scale latency).
    pub async fn quotas(&self) -> Result<Vec<KeyQuotaRow>, ClientError> {
        items(self.get("/api/quotas")).await
    }

    /// Re-probe one account's quota (archived and disabled keys included).
    /// `Ok(None)` means the probe produced no reading; the stored snapshot is
    /// left untouched in that case.
    pub async fn key_quota(&self, key_id: i64) -> Result<Option<KeyQuotaRow>, ClientError> {
        json(self.get(&format!("/api/keys/{key_id}/quota"))).await
    }

    /// Stored quota snapshots (pure read, no vendor probing).
    pub async fn quota_snapshots(&self) -> Result<Vec<KeyQuotaSnapshotRow>, ClientError> {
        items(self.get("/api/quota-snapshots")).await
    }

    /// The recent routing traces, newest first (the ring's transient contents,
    /// capped server-side at its capacity of 128).
    pub async fn traces(&self) -> Result<Vec<DispatchTrace>, ClientError> {
        items(self.get("/api/traces")).await
    }

    /// One routing trace by its dispatch request id (`req_<uuid>`), `None` when
    /// the ring never held it or evicted it (404).
    pub async fn trace(&self, request_id: &str) -> Result<Option<DispatchTrace>, ClientError> {
        let response = self
            .get(&format!("/api/traces/{request_id}"))
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if response.status().is_success() {
            return response
                .json::<DispatchTrace>()
                .await
                .map(Some)
                .map_err(decode_error);
        }
        Err(http_error(response).await)
    }

    /// Validate a not-yet-saved key against its provider's model list (an
    /// upstream probe; nothing persisted).
    pub async fn validate_key(
        &self,
        input: &ProviderInput<'_>,
        api_key: &str,
        proxy_url: Option<&str>,
    ) -> Result<Vec<ProbeModel>, ClientError> {
        let body = serde_json::json!({
          "name": input.name,
          "protocol": input.protocol,
          "base_url": input.base_url,
          "auth_scheme": input.auth_scheme,
          "enabled": input.enabled,
        "dns": input.dns,
          "api_key": api_key,
          "proxy_url": proxy_url,
        });
        json(self.post("/api/keys/validate").json(&body)).await
    }

    /// The models a saved key can list (route editor's picker; a successful
    /// probe refreshes the persisted snapshot server-side).
    pub async fn list_key_models(&self, key_id: i64) -> Result<Vec<ProbeModel>, ClientError> {
        json(self.get(&format!("/api/keys/{key_id}/models"))).await
    }

    /// Persist a key's model-list snapshot. Returns false when no such key
    /// row exists (404).
    pub async fn save_key_models(
        &self,
        key_id: i64,
        models: &[ProbeModel],
    ) -> Result<bool, ClientError> {
        let response = self
            .put(&format!("/api/keys/{key_id}/models"))
            .json(&serde_json::json!({ "models": models }))
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if response.status().is_success() {
            return Ok(true);
        }
        Err(http_error(response).await)
    }

    // ---------- writes ----------

    /// Create a provider; returns the new id.
    pub async fn create_provider(&self, input: &ProviderInput<'_>) -> Result<i64, ClientError> {
        let body = provider_body(input);
        created_id(self.post("/api/providers").json(&body)).await
    }

    /// Find or create a Kiro provider by its endpoint identity. The gateway
    /// owns matching and returns whether this call created the provider.
    pub async fn find_or_create_kiro_provider(
        &self,
        name: &str,
        base_url: &str,
    ) -> Result<(i64, bool), ClientError> {
        #[derive(serde::Deserialize)]
        struct KiroProviderResponse {
            id: i64,
            created: bool,
        }
        let body = serde_json::json!({ "name": name, "base_url": base_url });
        let response: KiroProviderResponse =
            json(self.post("/api/providers/kiro").json(&body)).await?;
        Ok((response.id, response.created))
    }

    /// Find a provider by name, creating it when absent — client-side
    /// emulation of the facade's `find_or_create_provider`: create first, and
    /// when the insert fails (unique-name race with the survivor row), look
    /// the name up and reuse it when the base_url matches, mirroring the
    /// store's mismatch guard. No dedicated HTTP endpoint exists (the wire
    /// contract stays untouched).
    pub async fn find_or_create_provider(
        &self,
        input: &ProviderInput<'_>,
    ) -> Result<i64, ClientError> {
        self.create_or_reuse_provider(input).await.map(|(id, _)| id)
    }

    /// Create a provider after an initial name lookup. If another writer wins
    /// the insert race, re-read the name and reuse only an equivalent provider.
    pub async fn create_or_reuse_provider(
        &self,
        input: &ProviderInput<'_>,
    ) -> Result<(i64, bool), ClientError> {
        match self.create_provider(input).await {
            Ok(id) => Ok((id, true)),
            Err(create_error) => {
                let providers = self.providers().await.map_err(|lookup_error| {
                    ClientError::Decode(format!(
                        "provider creation failed: {create_error}; provider lookup failed: {lookup_error}"
                    ))
                })?;
                let Some(provider) = providers
                    .into_iter()
                    .find(|provider| provider.name.trim() == input.name.trim())
                else {
                    return Err(create_error);
                };
                if provider.protocol != input.protocol {
                    return Err(ClientError::Decode(format!(
                        "provider {} has incompatible protocol {}",
                        input.name, provider.protocol
                    )));
                }
                if provider.base_url.trim().trim_end_matches('/')
                    != input.base_url.trim().trim_end_matches('/')
                {
                    return Err(ClientError::Decode(format!(
                        "provider {} has incompatible endpoint {}",
                        input.name, provider.base_url
                    )));
                }
                if provider.dns != input.dns {
                    return Err(ClientError::Decode(format!(
                        "provider {} has incompatible DNS region {}",
                        input.name, provider.dns
                    )));
                }
                Ok((provider.id, false))
            }
        }
    }

    /// Replace a provider's endpoint config. Errors (404) when the id does
    /// not exist.
    pub async fn update_provider(
        &self,
        id: i64,
        input: &ProviderInput<'_>,
    ) -> Result<(), ClientError> {
        ok(self
            .patch(&format!("/api/providers/{id}"))
            .json(&provider_body(input)))
        .await
    }

    /// Enable/disable a provider — a full-body PATCH assembled from a fresh
    /// read (the wire has no enabled-only verb; errors when the id is gone).
    pub async fn set_provider_enabled(&self, id: i64, enabled: bool) -> Result<(), ClientError> {
        let provider: ProviderRow = json(self.get(&format!("/api/providers/{id}"))).await?;
        let input = ProviderInput {
            name: &provider.name,
            protocol: &provider.protocol,
            base_url: &provider.base_url,
            auth_scheme: Some(provider.auth_scheme.as_str()),
            enabled,
            dns: provider.dns,
        };
        self.update_provider(id, &input).await
    }

    /// Delete a provider. Errors (404) when the id does not exist.
    pub async fn delete_provider(&self, id: i64) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/providers/{id}"))).await
    }

    /// Delete a provider only if it has no keys. A 409 response means the
    /// provider still has keys; 404 means the provider does not exist.
    pub async fn delete_provider_if_empty(&self, id: i64) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/providers/{id}/if-empty"))).await
    }

    // ---------- gateway key management ----------

    /// Gateway keys with plaintext and owner: every key, or only those of
    /// `user_id`.
    pub async fn gateway_keys(
        &self,
        user_id: Option<i64>,
    ) -> Result<Vec<GatewayKeyRow>, ClientError> {
        #[derive(serde::Serialize)]
        struct Params {
            #[serde(skip_serializing_if = "Option::is_none")]
            user_id: Option<i64>,
        }
        items(self.get("/api/gateway-keys").query(&Params { user_id })).await
    }

    /// Create a gateway key and return its plaintext. `user_id` `None` = the
    /// built-in `owner` user; `expires_at` `None` = never expires;
    /// `quota_usd` (decimal USD string) `None` = unlimited. A taken label
    /// answers 409.
    pub async fn create_gateway_key(
        &self,
        user_id: Option<i64>,
        label: &str,
        expires_at: Option<Timestamp>,
        quota_usd: Option<&str>,
        route_aliases: Option<&[String]>,
    ) -> Result<String, ClientError> {
        #[derive(serde::Serialize)]
        struct KeyCreateBody<'a> {
            label: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            user_id: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            expires_at: Option<Timestamp>,
            #[serde(skip_serializing_if = "Option::is_none")]
            quota_usd: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            route_aliases: Option<&'a [String]>,
        }
        let body = KeyCreateBody {
            label,
            user_id,
            expires_at,
            quota_usd,
            route_aliases,
        };
        let response: GatewayKeyCreateResponse =
            json(self.post("/api/gateway-keys").json(&body)).await?;
        Ok(response.key)
    }

    /// Partial update of a gateway key's label, enabled flag, expiry and
    /// quota. Errors (404) when the id does not exist.
    pub async fn patch_gateway_key(
        &self,
        id: i64,
        patch: &GatewayKeyUpdate<'_>,
    ) -> Result<(), ClientError> {
        ok(self.patch(&format!("/api/gateway-keys/{id}")).json(patch)).await
    }

    /// Enable or disable a gateway key by its id. Errors (404) when not found.
    pub async fn set_gateway_key_enabled(&self, id: i64, enabled: bool) -> Result<(), ClientError> {
        let patch = GatewayKeyUpdate {
            enabled: Some(enabled),
            ..GatewayKeyUpdate::default()
        };
        self.patch_gateway_key(id, &patch).await
    }

    // ---------- users, groups and credit ----------

    /// Every user with group name, rates and balance.
    pub async fn users(&self) -> Result<Vec<UserRow>, ClientError> {
        items(self.get("/api/users")).await
    }

    /// One user. Errors (404) when the id does not exist.
    pub async fn user(&self, id: i64) -> Result<UserRow, ClientError> {
        json(self.get(&format!("/api/users/{id}"))).await
    }

    /// Create a user (balance 0) and return its row. A taken login answers
    /// 409, an unknown group 404.
    pub async fn create_user(&self, user: &UserCreate<'_>) -> Result<UserRow, ClientError> {
        json(self.post("/api/users").json(user)).await
    }

    /// Partial update of a user; returns the updated row.
    pub async fn patch_user(
        &self,
        id: i64,
        patch: &UserUpdate<'_>,
    ) -> Result<UserRow, ClientError> {
        json(self.patch(&format!("/api/users/{id}")).json(patch)).await
    }

    /// Every user group with its member count.
    pub async fn user_groups(&self) -> Result<Vec<GroupRow>, ClientError> {
        items(self.get("/api/user-groups")).await
    }

    /// Create a user group and return its row. A taken name answers 409.
    pub async fn create_user_group(
        &self,
        group: &UserGroupCreate<'_>,
    ) -> Result<GroupRow, ClientError> {
        json(self.post("/api/user-groups").json(group)).await
    }

    /// Partial update of a user group; returns the updated row.
    pub async fn patch_user_group(
        &self,
        id: i64,
        patch: &UserGroupUpdate<'_>,
    ) -> Result<GroupRow, ClientError> {
        json(self.patch(&format!("/api/user-groups/{id}")).json(patch)).await
    }

    /// Add money to a user's balance. `amount_usd` is a positive decimal
    /// USD string, parsed server-side.
    pub async fn topup(
        &self,
        id: i64,
        amount_usd: &str,
        note: Option<&str>,
    ) -> Result<Credited, ClientError> {
        let body = CreditBody { amount_usd, note };
        json(self.post(&format!("/api/users/{id}/topup")).json(&body)).await
    }

    /// Correct a user's balance in either direction. `amount_usd` is a
    /// signed decimal USD string; the server requires a non-empty `note`.
    pub async fn adjust(
        &self,
        id: i64,
        amount_usd: &str,
        note: &str,
    ) -> Result<Credited, ClientError> {
        let body = CreditBody {
            amount_usd,
            note: Some(note),
        };
        json(self.post(&format!("/api/users/{id}/adjust")).json(&body)).await
    }

    /// One page of a user's ledger, newest first: entries older than
    /// `before_id`, at most `limit` (`None` = the server default).
    pub async fn user_entries(
        &self,
        id: i64,
        before_id: Option<i64>,
        limit: Option<i64>,
    ) -> Result<Vec<EntryRow>, ClientError> {
        #[derive(serde::Serialize)]
        struct EntriesParams {
            #[serde(skip_serializing_if = "Option::is_none")]
            before_id: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            limit: Option<i64>,
        }
        let params = EntriesParams { before_id, limit };
        items(self.get(&format!("/api/users/{id}/entries")).query(&params)).await
    }

    /// Check a user's stored balance and key spends against the ledger.
    pub async fn reconcile(&self, id: i64) -> Result<ReconcileReport, ClientError> {
        json(self.get(&format!("/api/users/{id}/reconcile"))).await
    }

    /// Add a named key to a provider; returns the new key id.
    pub async fn create_key(
        &self,
        provider_id: i64,
        label: &str,
        api_key: &str,
        max_concurrency: Option<i32>,
        allowed_models: Option<Vec<String>>,
        proxy_url: Option<&str>,
    ) -> Result<i64, ClientError> {
        let body = serde_json::json!({
          "label": label,
          "api_key": api_key,
          "max_concurrency": max_concurrency,
          "allowed_models": allowed_models,
          "proxy_url": proxy_url,
        });
        created_id(
            self.post(&format!("/api/providers/{provider_id}/keys"))
                .json(&body),
        )
        .await
    }

    /// Probe then atomically create or replace a Kiro OIDC key selected by its
    /// label; returns `(key_id, created)`. The gateway validates the supplied
    /// credential against the Kiro model catalogue before persisting anything,
    /// so a failure here leaves an existing key's credential untouched.
    /// `group_ids`, when given, are added to the key's memberships (never
    /// removed); an unknown id fails the whole import.
    pub async fn upsert_kiro_key(
        &self,
        provider_id: i64,
        label: &str,
        oauth: &KiroOAuth,
        group_ids: Option<&[i64]>,
        max_concurrency: Option<Option<i32>>,
        proxy_url: Option<&str>,
    ) -> Result<(i64, bool), ClientError> {
        #[derive(serde::Serialize)]
        struct KiroUpsert<'a> {
            label: &'a str,
            oauth: &'a KiroOAuth,
            #[serde(skip_serializing_if = "Option::is_none")]
            group_ids: Option<&'a [i64]>,
            #[serde(skip_serializing_if = "Option::is_none")]
            max_concurrency: Option<Option<i32>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            proxy_url: Option<&'a str>,
        }
        let body = KiroUpsert {
            label,
            oauth,
            group_ids,
            max_concurrency,
            proxy_url,
        };
        let result: KiroUpserted = json(
            self.post(&format!("/api/providers/{provider_id}/kiro-key"))
                .json(&body),
        )
        .await?;
        Ok((result.id, result.created))
    }

    /// Import one Kiro account from a raw credential document (the server's
    /// allow-listed parser extracts the OAuth fields; `account` 0 is used),
    /// then probe and create-or-replace the key selected by `label`; returns
    /// `(key_id, created)`. `group_ids`, when given, are added to the key's
    /// memberships (never removed); an unknown id fails the whole import.
    pub async fn import_kiro(
        &self,
        provider_id: i64,
        label: &str,
        credentials: &serde_json::Value,
        group_ids: Option<&[i64]>,
        max_concurrency: Option<Option<i32>>,
        proxy_url: Option<&str>,
    ) -> Result<(i64, bool), ClientError> {
        #[derive(serde::Serialize)]
        struct KiroImport<'a> {
            label: &'a str,
            account: usize,
            credentials: &'a serde_json::Value,
            #[serde(skip_serializing_if = "Option::is_none")]
            group_ids: Option<&'a [i64]>,
            #[serde(skip_serializing_if = "Option::is_none")]
            max_concurrency: Option<Option<i32>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            proxy_url: Option<&'a str>,
        }
        let body = KiroImport {
            label,
            account: 0,
            credentials,
            group_ids,
            max_concurrency,
            proxy_url,
        };
        let result: KiroUpserted = json(
            self.post(&format!("/api/providers/{provider_id}/kiro-import"))
                .json(&body),
        )
        .await?;
        Ok((result.id, result.created))
    }

    // ---------- OpenCode account login ----------

    /// Import an Antigravity refresh token synchronously. The response carries
    /// only the account's display identity; tokens never leave the server.
    pub async fn import_antigravity(
        &self,
        provider_id: i64,
        body: &AntigravityImportRequest,
    ) -> Result<AntigravityImportResult, ClientError> {
        json(
            self.post(&format!("/api/providers/{provider_id}/antigravity-import"))
                .json(body),
        )
        .await
    }

    // ---------- OpenCode account login ----------

    /// Start an OpenCode Console device login. The login continues
    /// server-side: poll it with [`Self::opencode_login_status`] and abandon a
    /// waiting one with [`Self::cancel_opencode_login`].
    pub async fn start_opencode_login(
        &self,
        provider_id: i64,
        body: &OpencodeLoginRequest,
    ) -> Result<OpencodeLoginStart, ClientError> {
        json(
            self.post(&format!("/api/providers/{provider_id}/opencode-login"))
                .json(body),
        )
        .await
    }

    /// One device login's state. An unknown session, or one whose verdict aged
    /// out of the registry, answers 404 — an error like any other; the caller
    /// starts the flow over.
    pub async fn opencode_login_status(
        &self,
        session: &str,
    ) -> Result<OpencodeLoginStatus, ClientError> {
        json(self.get(&format!("/api/opencode-logins/{session}"))).await
    }

    /// Cancel a waiting device login (204). A finished login is not
    /// cancellable: the server answers 404 and this returns an error.
    pub async fn cancel_opencode_login(&self, session: &str) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/opencode-logins/{session}"))).await
    }

    // ---------- WorkBuddy account login ----------

    /// Start a WorkBuddy browser login. The gateway polls WorkBuddy in the
    /// background: follow it with [`Self::workbuddy_login_status`] and abandon a
    /// waiting one with [`Self::cancel_workbuddy_login`]. Responses never
    /// contain an OAuth token.
    pub async fn start_workbuddy_login(
        &self,
        provider_id: i64,
        body: &WorkbuddyLoginRequest,
    ) -> Result<WorkbuddyLoginStart, ClientError> {
        json(
            self.post(&workbuddy_login_start_path(provider_id))
                .json(body),
        )
        .await
    }

    /// One WorkBuddy browser login's state. Responses never contain an OAuth
    /// token. An unknown session answers 404.
    pub async fn workbuddy_login_status(
        &self,
        session: &str,
    ) -> Result<WorkbuddyLoginStatus, ClientError> {
        json(self.get(&workbuddy_login_status_path(session))).await
    }

    /// Cancel a waiting WorkBuddy browser login (204). A finished login is not
    /// cancellable: the server answers 404 and this returns an error.
    pub async fn cancel_workbuddy_login(&self, session: &str) -> Result<(), ClientError> {
        ok(self.delete(&workbuddy_login_cancel_path(session))).await
    }

    // ---------- OpenAI account login ----------

    /// Start an OpenAI Codex device login. The login continues server-side:
    /// poll it with [`Self::openai_login_status`] and abandon a waiting one
    /// with [`Self::cancel_openai_login`].
    pub async fn start_openai_login(
        &self,
        body: &OpenaiLoginRequest,
    ) -> Result<OpenaiLoginStart, ClientError> {
        json(self.post("/api/openai-logins").json(body)).await
    }

    /// One device login's state. An unknown session, or one whose verdict aged
    /// out of the registry, answers 404 — an error like any other; the caller
    /// starts the flow over.
    pub async fn openai_login_status(
        &self,
        session: &str,
    ) -> Result<OpenaiLoginStatus, ClientError> {
        json(self.get(&format!("/api/openai-logins/{session}"))).await
    }

    /// Cancel a waiting device login (204). A finished login is not
    /// cancellable: the server answers 404 and this returns an error.
    pub async fn cancel_openai_login(&self, session: &str) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/openai-logins/{session}"))).await
    }

    /// Fetch fresh reset-credit details for an OpenAI Codex account.
    pub async fn openai_reset_details(
        &self,
        provider_id: i64,
        key_id: i64,
    ) -> Result<OpenaiResetDetails, ClientError> {
        json(self.get(&format!(
            "/api/providers/{provider_id}/keys/{key_id}/openai-resets"
        )))
        .await
    }

    /// Consume one reset credit. The caller supplies the idempotency key and
    /// must reuse it if the result is uncertain.
    pub async fn consume_openai_reset(
        &self,
        provider_id: i64,
        key_id: i64,
        redeem_request_id: &str,
        credit_id: Option<&str>,
    ) -> Result<OpenaiResetOutcome, ClientError> {
        let body = serde_json::json!({
            "redeem_request_id": redeem_request_id,
            "credit_id": credit_id,
        });
        json(
            self.post(&format!(
                "/api/providers/{provider_id}/keys/{key_id}/openai-resets/consume"
            ))
            .json(&body),
        )
        .await
    }

    // ---------- Cursor account login ----------

    /// Start a Cursor browser login. The gateway polls Cursor in the
    /// background: follow it with [`Self::cursor_login_status`] and abandon a
    /// waiting one with [`Self::cancel_cursor_login`].
    pub async fn start_cursor_login(
        &self,
        provider_id: i64,
        body: &CursorLoginRequest,
    ) -> Result<CursorLoginStart, ClientError> {
        json(
            self.post(&format!("/api/providers/{provider_id}/cursor-login"))
                .json(body),
        )
        .await
    }

    /// One browser login's state (never a token). An unknown session, or one
    /// whose verdict aged out of the registry, answers 404.
    pub async fn cursor_login_status(
        &self,
        session: &str,
    ) -> Result<CursorLoginStatus, ClientError> {
        json(self.get(&format!("/api/cursor-logins/{session}"))).await
    }

    /// Cancel a waiting browser login (204). A finished login is not
    /// cancellable: the server answers 404 and this returns an error.
    pub async fn cancel_cursor_login(&self, session: &str) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/cursor-logins/{session}"))).await
    }

    // ---------- ZCode account login ----------

    /// Start a ZCode browser login. The gateway polls its own endpoint; the
    /// answer carries the URL to open, never a token.
    pub async fn start_zcode_login(
        &self,
        provider_id: i64,
        body: &ZcodeLoginRequest,
    ) -> Result<ZcodeLoginStarted, ClientError> {
        json(
            self.post(&format!("/api/providers/{provider_id}/zcode-login"))
                .json(body),
        )
        .await
    }

    /// One ZCode login's state. `needs_selection` carries the team candidates
    /// the operator must choose from; no credential crosses the wire here.
    pub async fn zcode_login_status(&self, session: &str) -> Result<ZcodeLoginStatus, ClientError> {
        json(self.get(&format!("/api/zcode-logins/{session}"))).await
    }

    /// Cancel a waiting ZCode login (204). A finished login answers 404.
    pub async fn cancel_zcode_login(&self, session: &str) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/zcode-logins/{session}"))).await
    }

    /// Commit the operator's organization/project choice for a team login.
    /// The gateway refuses to auto-select and answers 409 for a session that
    /// is not waiting for a choice.
    pub async fn select_zcode_team(
        &self,
        session: &str,
        selection: &ZcodeTeamSelection,
    ) -> Result<(), ClientError> {
        ok(self
            .post(&format!("/api/zcode-logins/{session}/select"))
            .json(selection))
        .await
    }

    /// Patch a key. Every unset field is left out of the body, so the server
    /// leaves it untouched; see [`KeyUpdate`].
    pub async fn update_key(
        &self,
        provider_id: i64,
        key_id: i64,
        update: &KeyUpdate<'_>,
    ) -> Result<(), ClientError> {
        ok(self
            .patch(&format!("/api/providers/{provider_id}/keys/{key_id}"))
            .json(update))
        .await
    }

    // ---------- account groups ----------

    /// Create an account group; returns its id. Errors (409) when the name is
    /// taken, (400) when it is empty or longer than 32 characters.
    pub async fn create_key_group(&self, name: &str) -> Result<i64, ClientError> {
        created_id(
            self.post("/api/key-groups")
                .json(&serde_json::json!({ "name": name })),
        )
        .await
    }

    /// Rename an account group. Errors (404) when it does not exist, (409)
    /// when the name is taken.
    pub async fn rename_key_group(&self, id: i64, name: &str) -> Result<(), ClientError> {
        ok(self
            .patch(&format!("/api/key-groups/{id}"))
            .json(&serde_json::json!({ "name": name })))
        .await
    }

    /// Delete an account group; its keys stay. Errors (404) when it does not
    /// exist.
    pub async fn delete_key_group(&self, id: i64) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/key-groups/{id}"))).await
    }

    /// Delete a key. Errors (404) when the key does not exist.
    pub async fn delete_key(&self, provider_id: i64, key_id: i64) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/providers/{provider_id}/keys/{key_id}"))).await
    }

    /// Reorder keys globally; `ids` must list every key exactly once.
    pub async fn reorder_keys(&self, ids: &[i64]) -> Result<(), ClientError> {
        ok(self
            .put("/api/keys/order")
            .json(&serde_json::json!({ "ids": ids })))
        .await
    }

    /// Create or replace a route (alias → key/model entries) with its dispatch
    /// `strategy` and optional display `note`. Strategy and note are always
    /// sent; the server defaults an absent strategy to `ordered` and treats an
    /// absent note as unset, for old clients. `efforts` 缺席时字段不发送,
    /// 服务端保留库值(三态);传 `Some(&[])` 显式清空变体。
    pub async fn put_route(
        &self,
        alias: &str,
        entries: &[RouteEntry],
        context_window: Option<i64>,
        strategy: RouteStrategy,
        note: Option<&str>,
        efforts: Option<&[String]>,
    ) -> Result<(), ClientError> {
        let mut body = serde_json::json!({ "entries": entries, "context_window": context_window, "strategy": strategy, "note": note });
        if let Some(efforts) = efforts {
            body["efforts"] = serde_json::json!(efforts);
        }
        ok(self.put(&format!("/api/routes/{alias}")).json(&body)).await
    }

    /// Delete a route. Errors (404) when the alias does not exist.
    pub async fn delete_route(&self, alias: &str) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/routes/{alias}"))).await
    }

    /// Clear one key's cooldown (idempotent).
    pub async fn clear_rest(&self, key_id: i64) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/rests/keys/{key_id}"))).await
    }

    /// Clear the cooldowns of every key of one provider (idempotent).
    pub async fn clear_provider_rests(&self, provider_id: i64) -> Result<(), ClientError> {
        ok(self.delete(&format!("/api/rests/providers/{provider_id}"))).await
    }

    // ---------- agent wiring ----------

    /// The wiring status of one agent (opencode / omp), as the agent module
    /// reports it.
    pub async fn agent_status(&self, agent: &str) -> Result<serde_json::Value, ClientError> {
        json(self.get(&format!("/api/agents/{agent}"))).await
    }

    /// Write the agent's config so it routes through this gateway.
    pub async fn agent_connect(
        &self,
        agent: &str,
        listen_addr: &str,
        gateway_key: &str,
        models: Vec<String>,
    ) -> Result<(), ClientError> {
        let body = serde_json::json!({ "listen_addr": listen_addr, "gateway_key": gateway_key, "models": models });
        ok(self
            .post(&format!("/api/agents/{agent}/connect"))
            .json(&body))
        .await
    }

    /// Remove the gateway wiring from the agent's config. Returns whether a
    /// backup was restored.
    pub async fn agent_disconnect(&self, agent: &str) -> Result<bool, ClientError> {
        #[derive(serde::Deserialize)]
        struct Disconnected {
            restored: bool,
        }
        Ok(
            json::<Disconnected>(self.post(&format!("/api/agents/{agent}/disconnect")))
                .await?
                .restored,
        )
    }

    // ---------- live activity (SSE) ----------

    /// Subscribe to `GET /api/activity`: a pump task owns the connection —
    /// exponential-backoff reconnect, and after every reconnect a reseed: the
    /// newest ledger row id is fetched through [`Self::recent_requests`] and,
    /// when it advanced past the high-water mark, one synthetic
    /// [`ActivityEvent::Persisted`] is emitted so the GUI's pages re-read the
    /// ledger and heal whatever the disconnect dropped (the same
    /// seed+dedupe semantic the PG LISTEN path had: events are lossy, the
    /// ledger is truth — the live map's (origin, seq) keying dedupes the
    /// in-flight side downstream).
    ///
    /// The tokio runtime handle the pump task is spawned on. Explicit
    /// parameter, NOT thread-local context: the GUI calls this from the GPUI
    /// main thread, which has no runtime — a bare `tokio::spawn` here panicked
    /// at startup (regression test:
    /// `tests::subscribe_activity_runs_without_caller_runtime_context`).
    pub fn subscribe_activity(&self, handle: &tokio::runtime::Handle) -> ActivityReceiver {
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        let client = self.clone();
        drop(handle.spawn(async move {
            let mut reseed = Reseed::default();
            let mut failures = 0u32;
            loop {
                if tx.is_closed() {
                    return; // the GUI's feed is gone
                }
                match client.activity_events().await {
                    Ok(stream) => {
                        // Connected: reseed BEFORE draining so the pages converge on the
                        // ledger state at stream start (events missed during the outage
                        // surface as one Persisted).
                        let newest = client
                            .recent_requests(1, None, RequestFilter::default())
                            .await
                            .ok()
                            .and_then(|rows| rows.first().map(|row| row.id));
                        if reseed.on_connect(newest)
                            && tx.send(ActivityEvent::Persisted).await.is_err()
                        {
                            return;
                        }
                        failures = 0;
                        futures_util::pin_mut!(stream);
                        while let Some(event) = stream.next().await {
                            match event {
                                Ok(event) => {
                                    if tx.send(event).await.is_err() {
                                        return;
                                    }
                                }
                                Err(error) => {
                                    tracing::warn!("activity sse: frame skipped ({error})")
                                }
                            }
                        }
                        tracing::warn!("activity sse: stream ended; reconnecting");
                    }
                    Err(error) => {
                        tracing::warn!("activity sse: connect failed ({error}); retrying");
                    }
                }
                let wait = backoff_delay(failures);
                failures = failures.saturating_add(1);
                tokio::select! {
                  () = tokio::time::sleep(wait) => {}
                  () = tx.closed() => return,
                }
            }
        }));
        rx
    }

    /// One connection attempt to the activity SSE endpoint: the decoded event
    /// stream. The stream ends (a transport error surfaces as one terminal
    /// `Err` item first) when the connection drops — reconnection and reseed
    /// are [`Self::subscribe_activity`]'s job.
    async fn activity_events(
        &self,
    ) -> Result<
        impl futures_util::Stream<Item = Result<ActivityEvent, ClientError>> + Send + 'static,
        ClientError,
    > {
        // `stream`, not `http`: no total timeout on the never-ending response.
        let response = self.activity_request().send().await?;
        if !response.status().is_success() {
            return Err(http_error(response).await);
        }
        // unfold over (byte stream, decoder, decoded backlog): one chunk may
        // complete several events; the backlog feeds them out one per poll.
        type State = (
            std::pin::Pin<
                Box<dyn futures_util::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send>,
            >,
            SseDecoder,
            std::collections::VecDeque<Result<ActivityEvent, ClientError>>,
        );
        let state: State = (
            Box::pin(response.bytes_stream()),
            SseDecoder::new(),
            std::collections::VecDeque::new(),
        );
        Ok(futures_util::stream::unfold(
            state,
            |(mut bytes, mut decoder, mut ready)| async move {
                loop {
                    if let Some(item) = ready.pop_front() {
                        return Some((item, (bytes, decoder, ready)));
                    }
                    match bytes.next().await {
                        Some(Ok(chunk)) => {
                            for data in decoder.push(&chunk) {
                                ready.push_back(
                                    match serde_json::from_str::<ActivityEvent>(&data) {
                                        Ok(event) => Ok(event),
                                        Err(error) => Err(ClientError::Decode(error.to_string())),
                                    },
                                );
                            }
                        }
                        // Terminal: after a transport error the byte stream yields None,
                        // so the next poll ends the event stream — the pump reconnects.
                        Some(Err(error)) => {
                            return Some((
                                Err(ClientError::Transport(error)),
                                (bytes, decoder, ready),
                            ));
                        }
                        None => return None,
                    }
                }
            },
        ))
    }

    fn activity_request(&self) -> reqwest::RequestBuilder {
        self.stream
            .get(format!("{}/api/activity", self.base))
            .bearer_auth(&*self.admin_key)
    }
}

/// Incremental SSE frame decoder (RFC 4329/`text/event-stream` core): feed
/// arbitrary byte chunks, get back the `data:` payloads of completed events.
/// Comment lines (`:…`) and field lines other than `data:` are ignored
/// (`event:`/`id:`/`retry:` carry nothing this client needs); a blank line
/// dispatches the event. Cutting at `\n` bytes is UTF-8 safe (a newline byte
/// never appears inside a multi-byte character).
#[derive(Default)]
pub struct SseDecoder {
    /// Undelivered bytes (a partial line at the chunk tail).
    pending: Vec<u8>,
    /// `data:` lines of the event currently being accumulated.
    data: Vec<String>,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Consume one byte chunk; return the data payloads of every event it
    /// completed (multi-line `data:` joins with `\n`, per the spec).
    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.pending.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(newline) = self.pending.iter().position(|byte| *byte == b'\n') {
            let mut line: Vec<u8> = self.pending.drain(..=newline).collect();
            line.pop(); // the \n
            if line.last() == Some(&b'\r') {
                line.pop(); // CRLF
            }
            let Ok(line) = String::from_utf8(line) else {
                continue;
            };
            if line.is_empty() {
                // Blank line: dispatch.
                if !self.data.is_empty() {
                    events.push(self.data.join("\n"));
                    self.data.clear();
                }
            } else if line.starts_with(':') {
                // Comment / keep-alive — ignored.
            } else if let Some(data) = line.strip_prefix("data:") {
                self.data
                    .push(data.strip_prefix(' ').unwrap_or(data).to_string());
            }
            // event:/id:/retry: fields are intentionally dropped.
        }
        events
    }
}

/// Exponential backoff for the SSE reconnect: 500ms, 1s, 2s, … capped at
/// 30s. `failures` is the consecutive-failure count (0 on the first retry).
pub fn backoff_delay(failures: u32) -> Duration {
    let shift = failures.min(10); // 2^10×base already far exceeds the cap
    (BACKOFF_BASE * 2u32.saturating_pow(shift)).min(BACKOFF_MAX)
}

/// Reseed bookkeeping for the SSE reconnect (spec §8 decision 7): the
/// high-water mark of ledger row ids the client has observed. The FIRST
/// connect only baselines (the pages load their own initial data — an
/// immediate Persisted would fire a redundant reload); every RECONNECT with
/// an advanced newest row emits one Persisted so the pages re-read the
/// ledger and converge. A same-or-lower id dedupes the bump (already seen).
#[derive(Default)]
pub struct Reseed {
    high_water: Option<i64>,
    connected_once: bool,
}

impl Reseed {
    /// Record one successful connect and the ledger's newest row id at that
    /// moment (None = empty ledger). Returns whether a synthetic
    /// `Persisted` should be emitted.
    pub fn on_connect(&mut self, newest: Option<i64>) -> bool {
        let reconnect = std::mem::replace(&mut self.connected_once, true);
        if !reconnect {
            self.high_water = newest;
            return false;
        }
        match (self.high_water, newest) {
            (Some(high), Some(newest)) if newest > high => {
                self.high_water = Some(newest);
                true
            }
            (None, Some(newest)) => {
                self.high_water = Some(newest);
                true
            }
            _ => false,
        }
    }
}

// ---------- response plumbing ----------

/// A base URL from either `host:port` (`http://` is prepended) or a full
/// URL (used as-is); a trailing `/` is dropped.
fn base_url(listen: &str) -> String {
    let trimmed = listen.trim_end_matches('/');
    if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

fn workbuddy_login_start_path(provider_id: i64) -> String {
    format!("/api/providers/{provider_id}/workbuddy-login")
}

fn workbuddy_login_status_path(session: &str) -> String {
    format!("/api/workbuddy-logins/{}", encode_path_segment(session))
}

fn workbuddy_login_cancel_path(session: &str) -> String {
    workbuddy_login_status_path(session)
}

/// Encode an opaque value as exactly one RFC 3986 path segment. In particular,
/// `/`, `?`, `#`, `%`, and control bytes cannot change the request target.
fn encode_path_segment(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    encoded
}

/// RFC3339 with the `Z` spelling — human-diffable in logs; reqwest's query
/// serializer percent-encodes whatever it gets, so the `+00:00` pitfall the
/// handler tests document cannot bite here.
fn rfc3339(ts: Timestamp) -> String {
    ts.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Body of `POST /api/users/{id}/topup` and `/adjust`.
#[derive(serde::Serialize)]
struct CreditBody<'a> {
    amount_usd: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'a str>,
}

/// The `{ "items": [...] }` envelope most list endpoints answer with.
#[derive(serde::Deserialize)]
struct Items<T> {
    items: Vec<T>,
}

/// `POST /api/gateway-keys` response: the plaintext key, shown once.
#[derive(serde::Deserialize)]
struct GatewayKeyCreateResponse {
    key: String,
}

/// `kiro-key` / `kiro-import` response: the key id and whether it was created.
#[derive(serde::Deserialize)]
struct KiroUpserted {
    id: i64,
    created: bool,
}

/// Decode the items envelope out of a list-endpoint request.
async fn items<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
) -> Result<Vec<T>, ClientError> {
    Ok(json::<Items<T>>(request).await?.items)
}

/// Send a request expecting a 2xx JSON body decoded as `T`.
async fn json<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
) -> Result<T, ClientError> {
    let response = request.send().await?;
    if !response.status().is_success() {
        return Err(http_error(response).await);
    }
    response.json::<T>().await.map_err(decode_error)
}

/// Send a request expecting any 2xx (body ignored — the `{"ok": true}`
/// acknowledgements).
async fn ok(request: reqwest::RequestBuilder) -> Result<(), ClientError> {
    let response = request.send().await?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(http_error(response).await)
    }
}

/// The `{"id": …}` answer of the create endpoints.
async fn created_id(request: reqwest::RequestBuilder) -> Result<i64, ClientError> {
    #[derive(serde::Deserialize)]
    struct Created {
        id: i64,
    }
    Ok(json::<Created>(request).await?.id)
}

/// A non-success response into the typed error: the status plus the
/// handler's message ([`error_message`]).
async fn http_error(response: reqwest::Response) -> ClientError {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    ClientError::Http {
        status,
        body: error_message(body),
    }
}

/// The message of an error body: the `error` string of a `{"error": …}`
/// JSON object, else the body text unchanged (plain-text handlers).
fn error_message(body: String) -> String {
    #[derive(serde::Deserialize)]
    struct ErrorBody {
        error: String,
    }
    match serde_json::from_str::<ErrorBody>(&body) {
        Ok(parsed) => parsed.error,
        Err(_) => body,
    }
}

/// reqwest's decode failure into the wire-drift variant: surface the serde
/// cause's message (it names the missing/mismatched field) instead of the
/// bare "error decoding response body".
fn decode_error(error: reqwest::Error) -> ClientError {
    use std::error::Error as _;
    let mut message = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        message = inner.to_string();
        cause = inner.source();
    }
    ClientError::Decode(message)
}

/// The provider create/update body (the shared catalog spec).
fn provider_body(input: &ProviderInput<'_>) -> serde_json::Value {
    serde_json::json!({
      "name": input.name,
      "protocol": input.protocol,
      "base_url": input.base_url,
      "auth_scheme": input.auth_scheme,
      "enabled": input.enabled,
        "dns": input.dns,
    })
}
