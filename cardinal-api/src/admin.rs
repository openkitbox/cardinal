//! Admin-plane response contracts shared with the GUI.

use std::collections::HashMap;

use crate::store;

use crate::catalog::ProbeModel;
use crate::quota::KeyQuota;

///
/// ⚠ `api_key` is the PLAINTEXT credential. On the wire (this type is
/// `Serialize` for exactly that) it is intended for one path only: the
/// loopback + admin-key guarded `GET /api/providers/{id}/keys/{key_id}/reveal`
/// endpoint backing the GUI's view-key flow. Never return a KeyView from any
/// endpoint that masks (e.g. the `list_keys` shape must stay masked).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KeyView {
    pub id: i64,
    pub provider_id: i64,
    pub label: String,
    pub api_key: String,
    pub enabled: bool,
    pub position: i32,
    pub max_concurrency: Option<i32>,
    pub inflight: Option<i32>,
    /// The key's cached model-list snapshot (None until the first successful probe).
    pub models: Option<Vec<ProbeModel>>,
    /// The key's model whitelist (None = unrestricted).
    pub allowed_models: Option<Vec<String>>,
    /// How the row authenticates upstream (`static`, `kiro_oidc`,
    /// `opencode_oauth`): the reveal view names the credential kind so the GUI
    /// can label the account instead of guessing from the api_key shape.
    pub auth_kind: String,
    /// When the account was archived (None = not archived).
    pub archived_at: Option<jiff::Timestamp>,
    /// Whether an egress proxy is configured on this account. The proxy URL is
    /// a secret and is never projected onto this (or any other) wire view;
    /// `default` keeps older payloads decodable.
    #[serde(default)]
    pub proxy_configured: bool,
}

/// One concurrency-limited key with its live occupancy, for the health page.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ConcurrencyView {
    pub key_id: i64,
    pub provider_id: i64,
    pub provider_name: String,
    pub key_label: String,
    pub max_concurrency: i32,
    pub inflight: i32,
}

/// One key's probed vendor quota reading ([`Admin::quotas`]). A named struct
/// rather than a tuple: tuples have no self-describing JSON shape, and this
/// row doubles as the `/api/quotas` wire shape.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KeyQuotaRow {
    pub key_id: i64,
    pub quota: KeyQuota,
    /// When the gateway sampled the vendor reading, not when it published it.
    pub fetched_at: jiff::Timestamp,
}

/// One key's stored quota snapshot ([`Admin::quota_snapshots`]): the last
/// successful reading and when it was probed. The `/api/quota-snapshots`
/// wire shape.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KeyQuotaSnapshotRow {
    pub key_id: i64,
    pub quota: KeyQuota,
    /// When the reading was probed (the snapshot row's `probed_at`).
    pub fetched_at: jiff::Timestamp,
}

/// The admin UI's bootstrap document: every parameterless admin read the
/// status pages render from, assembled in one pass.
///
/// It rides as the first frame of `GET /api/activity`, so opening the client
/// costs one connection instead of one HTTP request per page (plus a
/// per-provider fan-out for the key lists). `GET /api/bootstrap` serves the
/// same document for a manual refresh and as the reconnect fallback.
///
/// Credentials are excluded by construction: `keys` is the credential-free
/// [`store::ProviderKeyView`] shape, and the plaintext upstream credential
/// stays behind the single reveal endpoint.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Bootstrap {
    pub providers: Vec<store::ProviderRow>,
    /// Every provider key across all providers, credential-free.
    pub keys: Vec<store::ProviderKeyView>,
    pub routes: Vec<store::RouteRow>,
    /// Reasoning levels each route actually advertises, keyed by route alias.
    /// Derived once by the gateway from the same pure function as `/v1/models`;
    /// the GUI only renders it. Older gateways omit the field.
    #[serde(default)]
    pub route_efforts: HashMap<String, Vec<String>>,
    pub rests: Vec<store::RestRow>,
    /// The stored vendor quota readings (instant; the live probe is `/api/quotas`).
    pub quota_snapshots: Vec<KeyQuotaSnapshotRow>,
    /// Daily probe samples behind the quota readings, for the account cards'
    /// cumulative trend charts. Older gateways omit the field; the GUI then
    /// renders the current point alone.
    #[serde(default)]
    pub quota_history: Vec<store::QuotaHistoryPoint>,
    /// The current balance segment of every prepaid key (segment-opening row
    /// plus downsampled change rows), for the cards' balance charts. Older
    /// gateways omit the field; the GUI then renders the current reading alone.
    #[serde(default)]
    pub balance_history: Vec<store::BalanceHistoryPoint>,
    pub gateway_keys: Vec<store::GatewayKeyRow>,
    /// Latest successful request time per (key, model).
    pub model_success: Vec<store::ModelSuccessRow>,
    /// Account groups with their member key ids (the only place membership
    /// lives; `keys` carries none), in id order.
    pub key_groups: Vec<store::KeyGroupView>,
}

/// One reset credit returned to the authenticated admin GUI. The id is kept
/// only on this short-lived action response; quota snapshots use
/// [`crate::quota::CodexResetDisplay`] and omit it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct OpenaiResetCredit {
    pub id: String,
    pub status: String,
    pub reset_type: Option<String>,
    pub granted_at: Option<jiff::Timestamp>,
    pub expires_at: Option<jiff::Timestamp>,
    pub title: Option<String>,
    pub description: Option<String>,
}

/// The upstream's authoritative count and the reset credits included in the
/// details response.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct OpenaiResetDetails {
    pub available_count: u32,
    pub credits: Vec<OpenaiResetCredit>,
}

/// Body-free, fixed-vocabulary result of consuming a reset credit.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum OpenaiResetOutcome {
    Reset { windows_reset: Vec<String> },
    AlreadyRedeemed,
    NothingToReset,
    NoCredit,
    Unknown,
}

/// A started OpenCode device login: what
/// `POST /api/providers/{id}/opencode-login` answers with. The GUI shows the
/// code and the URL, then polls `session`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct OpencodeLoginStarted {
    /// The registry id to poll and to cancel.
    pub session: String,
    /// The short code the browser asks the user to confirm.
    pub user_code: String,
    /// Absolute console URL that prefills the code.
    pub verification_url: String,
    /// Seconds the console keeps the grant open (reported verbatim).
    pub expires_in: u64,
    /// Seconds between polls, as the console asked for them.
    pub interval: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WorkbuddyLoginStarted {
    pub session: String,
    pub login_url: String,
    pub expires_in: u64,
}

/// A started Cursor login: what `POST /api/providers/{id}/cursor-login`
/// answers with. The GUI opens `login_url`, then polls `session`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CursorLoginStarted {
    /// The registry id to poll and to cancel.
    pub session: String,
    /// The `cursor.com` URL the operator signs in on.
    pub login_url: String,
    /// Seconds the gateway keeps polling.
    pub expires_in: u64,
}

/// A started OpenAI device login: what `POST /api/openai-logins` answers with.
/// The grant handle the poller redeems stays server-side.
#[derive(Clone, Debug, serde::Serialize)]
pub struct OpenaiLoginStarted {
    /// The registry id to poll and to cancel.
    pub session: String,
    /// The short code the operator types.
    pub user_code: String,
    /// Where the operator types it.
    pub verification_url: &'static str,
    /// Seconds the gateway keeps polling.
    pub expires_in: u64,
    /// Seconds between polls, as the issuer asked for them.
    pub interval: u64,
}

/// A team candidate shown after a ZCode team login reaches ready. Only
/// identifiers and display names cross the wire; no credential does.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ZcodeTeamCandidate {
    pub organization_id: String,
    pub organization_name: Option<String>,
    pub project_id: String,
    pub project_name: Option<String>,
    pub product_id: Option<String>,
}

/// The operator's team choice for a ZCode team login.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ZcodeTeamSelection {
    pub organization_id: String,
    pub project_id: String,
    #[serde(default)]
    pub product_id: Option<String>,
}

/// What `POST /api/providers/{id}/zcode-login` answers with. The browser opens
/// `authorize_url`; the gateway keeps polling in the background.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ZcodeLoginStarted {
    pub session: String,
    pub authorize_url: String,
    pub expires_in: u64,
    pub poll_interval_sec: u64,
}

/// `GET /api/zcode-logins/{session}`. Tokens, the poll token and vendor error
/// details never appear in this document.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ZcodeLoginStatus {
    pub session: String,
    pub state: String,
    pub message: Option<String>,
    pub authorize_url: Option<String>,
    pub flow_id: Option<String>,
    pub expires_in: i64,
    pub poll_interval_sec: u64,
    pub candidates: Option<Vec<ZcodeTeamCandidate>>,
    pub key_id: Option<i64>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct AntigravityImportResult {
    pub key_id: i64,
    pub created: bool,
    pub email: Option<String>,
    pub plan_type: Option<String>,
}
