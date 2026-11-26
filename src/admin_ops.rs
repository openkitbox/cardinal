//! Business-logic admin facade shared by the HTTP admin API handlers.
//!
//! [`Admin`] is the assembly point for the admin operations that are more
//! than a bare store call: quota probing and snapshot reads, key validation
//! against upstream providers, usage aggregation, chat-model listing, live
//! concurrency views, and cooldown clearing (which forgives the relay's
//! in-memory failure streak alongside the DB row). The HTTP handlers in
//! [`crate::admin`] build it per request from the shared
//! [`crate::api::AppState`], so the facade sees the LIVE relay's registries.
//! Endpoint URLs go through the shared save-time SSRF check
//! ([`crate::upstream::transport::validate_saved_endpoint`]). Error messages
//! are preserved verbatim (`anyhow` chains) so the HTTP 400/404/502 bodies
//! stay informative.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicI64;
use std::sync::atomic::Ordering;

use anyhow::Context;
use jiff::SignedDuration;
use jiff::Timestamp;
use sqlx::PgPool;
use uuid::Uuid;

use crate::antigravity::AntigravityOAuth;
use crate::antigravity::ClientKind;
use crate::antigravity::auth as antigravity_auth;
use crate::credentials::AuthKind;
use crate::credentials::CursorOAuth;
use crate::credentials::KeyCredential;
use crate::cursor;
use crate::kiro::KiroOAuth;
use crate::openai::OpenaiOAuth;
use crate::openai::auth as openai_auth;
use crate::openai::login as openai_login;
use crate::opencode::OpencodeOAuth;
use crate::opencode::auth;
use crate::opencode::auth::TokenGrant;
use crate::opencode::login;
use crate::opencode::login::SessionState;
use crate::probe::{self, ProbeModel};
use crate::quota::{self, KeyQuota};
use crate::relay::capabilities::Build;
use crate::store::{self, ProviderInput};
use crate::workbuddy;
use crate::workbuddy::WorkbuddyOAuth;
use crate::workbuddy::auth::AccountPoll;
use crate::workbuddy::auth::TokenPoll;
use crate::workbuddy::login::SessionState as WorkbuddySessionState;

/// In-process key view: the full row plus the row-stored plaintext credential
/// (display layers mask it; empty when the key has none) plus the live
/// semaphore occupancy (`Some` only for limited keys).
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

/// How long a manual bootstrap refresh may reuse the process snapshot. SSE
/// reconnects have no age limit; configuration writes and completed quota
/// probes explicitly invalidate the document.
const BOOTSTRAP_SNAPSHOT_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(300);

/// A rebuildable, process-wide read cache for the admin bootstrap document.
/// PostgreSQL remains authoritative: every cached value can be discarded and
/// assembled again. The document is shared by `Arc`, never deep-copied by
/// readers, and the rebuild mutex coalesces concurrent cache misses.
#[derive(Clone, Default)]
pub struct AdminSnapshot {
    inner: Arc<AdminSnapshotInner>,
}

#[derive(Default)]
struct AdminSnapshotInner {
    current: tokio::sync::RwLock<Option<CachedBootstrap>>,
    rebuild: tokio::sync::Mutex<()>,
}

struct CachedBootstrap {
    document: Arc<Bootstrap>,
    built_at: tokio::time::Instant,
}

impl AdminSnapshot {
    pub fn new() -> Self {
        Self::default()
    }

    async fn cached(&self, max_age: Option<std::time::Duration>) -> Option<Arc<Bootstrap>> {
        let guard = self.inner.current.read().await;
        let cached = guard.as_ref()?;
        if max_age.is_some_and(|max_age| cached.built_at.elapsed() >= max_age) {
            return None;
        }
        Some(Arc::clone(&cached.document))
    }

    async fn get_or_build<F, Fut>(&self, load: F) -> anyhow::Result<Arc<Bootstrap>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<Bootstrap>>,
    {
        self.get_or_build_with_max_age(None, load).await
    }

    async fn get_or_build_recent<F, Fut>(&self, load: F) -> anyhow::Result<Arc<Bootstrap>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<Bootstrap>>,
    {
        self.get_or_build_with_max_age(Some(BOOTSTRAP_SNAPSHOT_MAX_AGE), load)
            .await
    }

    async fn get_or_build_with_max_age<F, Fut>(
        &self,
        max_age: Option<std::time::Duration>,
        load: F,
    ) -> anyhow::Result<Arc<Bootstrap>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<Bootstrap>>,
    {
        if let Some(document) = self.cached(max_age).await {
            return Ok(document);
        }
        let _rebuild = self.inner.rebuild.lock().await;
        // A concurrent reader may have populated the snapshot while this
        // caller waited for the rebuild turn.
        if let Some(document) = self.cached(max_age).await {
            return Ok(document);
        }
        let document = Arc::new(load().await?);
        *self.inner.current.write().await = Some(CachedBootstrap {
            document: Arc::clone(&document),
            built_at: tokio::time::Instant::now(),
        });
        Ok(document)
    }

    /// Drop the derived document after a successful mutation. Taking the
    /// rebuild turn prevents an in-flight read from republishing pre-write
    /// data after this invalidation.
    pub async fn invalidate(&self) {
        let _rebuild = self.inner.rebuild.lock().await;
        *self.inner.current.write().await = None;
    }
}

/// The probed key row does not exist. The admin HTTP surface maps this to
/// 404; in-process callers see the same message as before.
#[derive(Debug, thiserror::Error)]
#[error("no such key {0}")]
pub struct NoSuchKey(pub i64);

/// A fixed-message error for the OpenAI Codex reset-credit admin actions.
/// Upstream responses and credential details never cross this boundary.
#[derive(Debug, thiserror::Error)]
pub enum OpenaiResetError {
    #[error("OpenAI account key not found")]
    KeyNotFound,
    #[error("key is not an OpenAI Codex account")]
    NotOpenaiKey,
    #[error("provider is not an OpenAI Codex provider")]
    NotOpenaiProvider,
    #[error("OpenAI reset service is not configured")]
    ManagerUnavailable,
    #[error("OpenAI credentials are unavailable")]
    Credentials(#[source] crate::upstream::OpenaiTokenError),
    #[error("selected reset credit is unavailable")]
    CreditUnavailable,
    #[error("OpenAI reset service request failed")]
    Upstream,
    #[error("internal error")]
    Internal(#[source] anyhow::Error),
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
/// An outbound probe failed: the vendor rejected the credential, DNS,
/// timeout, or an undecodable payload. The admin HTTP surface maps this to
/// 502 Bad Gateway — the request was well-formed; the dependency failed.
#[derive(Debug)]
pub enum ProbeError {
    /// A regular provider probe keeps its detailed diagnostic for the GUI.
    Regular(anyhow::Error),
    /// Kiro probe details may include upstream-controlled content and must not
    /// cross the admin API boundary.
    Kiro(anyhow::Error),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Regular(error) => write!(formatter, "{error:#}"),
            Self::Kiro(_) => formatter.write_str("upstream probe failed"),
        }
    }
}

impl std::error::Error for ProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Regular(error) | Self::Kiro(error) => Some(error.as_ref()),
        }
    }
}

/// A key row plus its live slot occupancy (`inflight` = Some only for
/// limited keys) as a view — used by the loopback-only reveal endpoint
/// (`GET /api/providers/{id}/keys/{key_id}/reveal`, the GUI's view-key flow).
/// `api_key` is the row-stored plaintext credential (display layers mask
/// it); pass an empty string when the key has none yet.
///
/// Live occupancy currently reads 0: slot state moved into the centralized
/// dispatcher (an opaque task), so the admin surface has no read path yet.
pub fn key_view(row: &store::ProviderKeyRow, api_key: String) -> KeyView {
    let inflight = row.max_concurrency.map(|_| 0);
    KeyView {
        id: row.id,
        provider_id: row.provider_id,
        label: row.label.clone(),
        api_key,
        enabled: row.enabled,
        position: row.position,
        max_concurrency: row.max_concurrency,
        inflight,
        models: row.models.clone(),
        allowed_models: row.allowed_models.clone(),
        auth_kind: row.auth_kind.clone(),
        archived_at: row.archived_at,
        proxy_configured: row.proxy_url.is_some(),
    }
}

/// The proxy part of a Kiro import's PATCH decision, kept pure so the three
/// states are testable without a database: an absent field skips the patch, a
/// URL replaces the stored proxy, and `null` clears it.
fn kiro_proxy_change(proxy_url: Option<Option<&str>>) -> Option<store::KeyPatch<'_>> {
    proxy_url.map(|change| store::KeyPatch {
        proxy_url: Some(change),
        ..Default::default()
    })
}

/// A login's two proxy roles: the URL its exchange traffic must use, and the
/// URL the key editor is allowed to persist. They differ on a re-login without
/// an explicit URL, where the stored proxy is reused for egress but the row is
/// left untouched.
struct LoginProxyChoice<'a> {
    egress_url: Option<&'a str>,
    persist_url: Option<&'a str>,
}

/// Resolve the two roles from the request and, for a re-login, the existing
/// row. Pure so the fail-open case is testable without a database: an explicit
/// request URL wins for both roles; absent, a re-login reuses the stored URL
/// for egress only; a new account has no stored row and stays direct.
fn resolve_login_proxy<'a>(
    requested: Option<&'a str>,
    stored: Option<&'a str>,
) -> LoginProxyChoice<'a> {
    LoginProxyChoice {
        egress_url: requested.or(stored),
        persist_url: requested,
    }
}

/// The proxy a WorkBuddy model probe must use. A probe inside a login takes the
/// login's already-resolved egress proxy: a fresh key has no stored proxy yet,
/// and a re-login may change it before the probe, so the row is stale in both
/// cases. A plain key-model listing has no login proxy and uses the row.
fn workbuddy_probe_proxy<'a>(
    login_egress: Option<&'a crate::upstream::ProxySpec>,
    stored: Option<&'a crate::upstream::ProxySpec>,
) -> Option<&'a crate::upstream::ProxySpec> {
    login_egress.or(stored)
}

/// Create a key with the credential its create request resolved to: a static
/// api_key row, or an OAuth row whose bundle replaces the api_key (a Kiro OIDC
/// bundle or an OpenCode Console bundle). The caller
/// ([`crate::admin::router`]'s create endpoint) resolves the provider's protocol
/// and validates the bundle via [`crate::credentials::resolve_key_credential`];
/// the empty-static-key guard stays here as well so this public facade cannot
/// store a blank credential.
pub async fn create_key(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    credential: KeyCredential<'_>,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    proxy_url: Option<&str>,
) -> anyhow::Result<i64> {
    match credential {
        KeyCredential::Static(api_key) => {
            anyhow::ensure!(!api_key.trim().is_empty(), "api_key must not be empty");
            store::insert_provider_key(
                pool,
                provider_id,
                label,
                api_key,
                max_concurrency,
                allowed_models,
                proxy_url,
            )
            .await
        }
        KeyCredential::KiroOidc(oauth) => {
            store::insert_kiro_provider_key(
                pool,
                provider_id,
                label,
                oauth,
                max_concurrency,
                allowed_models,
                proxy_url,
            )
            .await
        }
        KeyCredential::OpencodeOauth(oauth) => {
            store::insert_opencode_provider_key(
                pool,
                provider_id,
                label,
                oauth,
                max_concurrency,
                allowed_models,
                proxy_url,
            )
            .await
        }
        KeyCredential::CursorOauth(oauth) => {
            store::insert_cursor_provider_key(
                pool,
                provider_id,
                label,
                oauth,
                max_concurrency,
                allowed_models,
                proxy_url,
            )
            .await
        }
        KeyCredential::OpenaiOauth(oauth) => {
            store::insert_openai_provider_key(
                pool,
                provider_id,
                label,
                oauth,
                max_concurrency,
                allowed_models,
                proxy_url,
            )
            .await
        }
        KeyCredential::WorkbuddyOauth(oauth) => {
            store::insert_workbuddy_provider_key(
                pool,
                provider_id,
                label,
                oauth,
                max_concurrency,
                allowed_models,
                proxy_url,
            )
            .await
        }
        KeyCredential::AntigravityOauth(oauth) => {
            store::insert_antigravity_provider_key(
                pool,
                provider_id,
                label,
                oauth,
                max_concurrency,
                allowed_models,
                proxy_url,
            )
            .await
        }
    }
}

/// Delete a key row (this account's route entries are stripped in the same
/// transaction).
/// Returns the deleted row's `auth_kind` (None = no such row), which the caller
/// uses to evict the per-key token cache that credential owned.
pub async fn delete_key(
    pool: &PgPool,
    provider_id: i64,
    key_id: i64,
) -> anyhow::Result<Option<String>> {
    store::delete_provider_key(pool, provider_id, key_id).await
}

/// How rarely quota history is pruned of rows no chart can show. Probe rounds
/// keep the trend series fresh every few minutes, but retention only has to
/// stay bounded — a table-wide DELETE per round would be exactly the write
/// amplification this gate exists to remove.
const QUOTA_HISTORY_PRUNE_INTERVAL_MS: i64 = 60 * 60 * 1000;

/// Low-frequency gate for the quota-history prune: the instant (unix millis)
/// from which the next prune may run. This is scheduling, not data — the rows,
/// the 45-day cutoff and the delete count all stay in PostgreSQL, so there is
/// no second copy of anything here.
struct HistoryPruneGate {
    due_ms: AtomicI64,
}

impl HistoryPruneGate {
    const fn new() -> Self {
        Self {
            due_ms: AtomicI64::new(0),
        }
    }

    /// Whether the caller may prune now; a `true` answer moves the next allowed
    /// instant one interval ahead, so whoever wins the race prunes and later
    /// rounds skip. Two rounds passing the gate together would both prune the
    /// same idempotent rows — harmless, and the compare-exchange keeps that to
    /// a lost update rather than a drift.
    fn claim(&self, now_ms: i64) -> bool {
        let due_ms = self.due_ms.load(Ordering::Relaxed);
        if now_ms < due_ms || due_ms == i64::MAX {
            return false;
        }
        self.due_ms
            .compare_exchange(
                due_ms,
                now_ms.saturating_add(QUOTA_HISTORY_PRUNE_INTERVAL_MS),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_ok()
    }
}

/// The process's gate: one prune an hour at most, however often (and by
/// whomever) the probe fan-out is triggered.
static QUOTA_HISTORY_PRUNE: HistoryPruneGate = HistoryPruneGate::new();

/// Probe every enabled, unarchived key of every enabled provider that has a
/// quota source,
/// persist each successful reading as that key's snapshot
/// (`gateway_key_quota_snapshots`), and return the live readings for the HTTP
/// admin surface. One task per probe; each reading is persisted as it joins.
///
/// Two probe kinds: a static key asks its provider's vendor endpoint
/// ([`quota::fetch_quota`]) with its own credential, while a Kiro key and an
/// OpenCode account key have no api_key — their OAuth bundles come from the
/// shared token managers ([`crate::upstream::KiroTokens`],
/// [`crate::upstream::OpencodeTokens`]). Those are the same instances dispatch
/// uses, so a probe's token refresh is a chat's refresh too, never a second
/// cache.
///
/// Quota is decorative: a key whose probe fails (or whose provider has no quota
/// source) simply has no entry, and a store failure degrades to a warning —
/// both logged, never an error. This is the single fan-out shared by the
/// request-driven admin refresh ([`Admin::quotas`]) and the background prober
/// that keeps Smart-routing snapshots fresh (spawned in `gateway::Gateway::start`).
/// The relay reads snapshots from the database, never from this call, so the
/// prober holds no request-path state; the prober's rounds are sequential —
/// the join set drains before the next tick.
///
/// History retention is enforced here, at most hourly, rather than inside the
/// per-key insert: the trend series only needs to stay bounded, so one
/// table-wide delete an hour costs far less than one delete per key per round.
pub struct QuotaProbeTokens {
    pub antigravity: Option<Arc<crate::upstream::AntigravityTokens>>,
    pub kiro: Option<Arc<crate::upstream::KiroTokens>>,
    pub opencode: Option<Arc<crate::upstream::OpencodeTokens>>,
    pub cursor: Option<Arc<crate::upstream::CursorTokens>>,
    pub openai: Option<Arc<crate::upstream::OpenaiTokens>>,
    pub workbuddy: Option<Arc<crate::upstream::WorkbuddyTokens>>,
    pub codex_version: Option<crate::upstream::codex_version::CodexClientVersion>,
}

/// Which credential a key's probe uses.
enum QuotaSource {
    Antigravity(Arc<crate::upstream::AntigravityTokens>),
    /// The row's own api_key, at its provider's vendor endpoint.
    Static(String),
    /// The shared Kiro token manager, at the credential's region host.
    Kiro(Arc<crate::upstream::KiroTokens>),
    /// The shared OpenCode token manager: the account's bearer, with the
    /// workspace header an organization-scoped login requires.
    Opencode(Arc<crate::upstream::OpencodeTokens>),
    /// The shared Cursor bearer cache, at the Cursor dashboard.
    Cursor(Arc<crate::upstream::CursorTokens>),
    /// The shared OpenAI token manager: the account's bearer, at the
    /// ChatGPT usage endpoint.
    Openai {
        tokens: Arc<crate::upstream::OpenaiTokens>,
        codex_version: crate::upstream::codex_version::CodexClientVersion,
    },
    /// The shared WorkBuddy token manager: the account's bearer, uid and
    /// domain, at the vendor's billing meter host.
    Workbuddy {
        tokens: Arc<crate::upstream::WorkbuddyTokens>,
        build: Build,
    },
}

/// The decision is shared by the full fan-out and the single-key refresh:
/// `SkipKey` is that loop's `continue`, `SkipProvider` its `break` (a missing
/// shared manager makes every remaining key of the provider unprobed).
enum QuotaSourceDecision {
    Source(QuotaSource),
    SkipKey,
    SkipProvider,
}

/// Decide which credential a key's probe uses. Kiro's and Cursor's sources are
/// decided by the provider's protocol and WorkBuddy's by its name plus
/// auth_kind, never by the presence of an api_key (an account row carries
/// none). Every other provider keeps the credential-or-nothing rule.
fn quota_source(
    key: &mut store::ProviderKeyRow,
    provider: &store::ProviderRow,
    tokens: &QuotaProbeTokens,
) -> QuotaSourceDecision {
    if key.auth_kind == AuthKind::AntigravityOauth.as_str() {
        let Some(tokens) = tokens.antigravity.as_ref() else {
            tracing::warn!(
                key_id = key.id,
                "quota probe: no Antigravity token manager wired"
            );
            return QuotaSourceDecision::SkipKey;
        };
        return QuotaSourceDecision::Source(QuotaSource::Antigravity(Arc::clone(tokens)));
    }
    if crate::relay::capabilities::workbuddy::is_workbuddy(&provider.name) {
        // WorkBuddy credits live on its billing meter, which needs the
        // account's uid/domain: static keys cannot be read, so skip
        // them quietly (quota is decorative).
        if key.auth_kind != AuthKind::WorkbuddyOauth.as_str() {
            return QuotaSourceDecision::SkipKey;
        }
        let Some(tokens) = tokens.workbuddy.as_ref() else {
            tracing::warn!(provider = %provider.name, "quota probe: no WorkBuddy token manager wired; skipping its keys");
            return QuotaSourceDecision::SkipProvider;
        };
        // `is_workbuddy` is exactly `Build::of(...).is_some()`.
        let Some(build) = Build::of(&provider.name) else {
            return QuotaSourceDecision::SkipKey;
        };
        QuotaSourceDecision::Source(QuotaSource::Workbuddy {
            tokens: Arc::clone(tokens),
            build,
        })
    } else if provider.protocol == "cursor" {
        // Same rule as Kiro: the bearer must come from the one live
        // manager, or a second cache would race dispatch's refreshes.
        let Some(tokens) = tokens.cursor.as_ref() else {
            tracing::warn!(provider = %provider.name, "quota probe: no Cursor token manager wired; skipping its keys");
            return QuotaSourceDecision::SkipProvider;
        };
        QuotaSourceDecision::Source(QuotaSource::Cursor(Arc::clone(tokens)))
    } else if provider.protocol == "kiro" {
        let Some(tokens) = tokens.kiro.as_ref() else {
            // Without the live manager there is no bearer to reuse, and
            // minting a second cache would race dispatch's refreshes.
            // Kiro quotas stay unprobed (decorative, and the GUI's last
            // snapshot remains) instead of spending vendor traffic.
            tracing::warn!(provider = %provider.name, "quota probe: no Kiro token manager wired; skipping its keys");
            return QuotaSourceDecision::SkipProvider;
        };
        QuotaSourceDecision::Source(QuotaSource::Kiro(Arc::clone(tokens)))
    } else if key.auth_kind == AuthKind::OpencodeOauth.as_str() {
        // Same rule for an OpenCode account row: no api_key by
        // construction, and minting a second token cache would race
        // dispatch's refreshes (which would lock the account out, since
        // the console rotates the refresh token).
        let Some(tokens) = tokens.opencode.as_ref() else {
            tracing::warn!(provider = %provider.name, "quota probe: no OpenCode token manager wired; skipping its keys");
            return QuotaSourceDecision::SkipProvider;
        };
        QuotaSourceDecision::Source(QuotaSource::Opencode(Arc::clone(tokens)))
    } else if key.auth_kind == AuthKind::OpenaiOauth.as_str() {
        // Same rule for an OpenAI account row: no api_key, and the
        // refresh token rotates, so only the shared manager may refresh.
        let Some(openai_tokens) = tokens.openai.as_ref() else {
            tracing::warn!(provider = %provider.name, "quota probe: no OpenAI token manager wired; skipping its keys");
            return QuotaSourceDecision::SkipProvider;
        };
        let Some(codex_version) = tokens.codex_version.as_ref() else {
            tracing::warn!(provider = %provider.name, "quota probe: Codex version state is not wired; skipping its keys");
            return QuotaSourceDecision::SkipProvider;
        };
        QuotaSourceDecision::Source(QuotaSource::Openai {
            tokens: Arc::clone(openai_tokens),
            codex_version: codex_version.clone(),
        })
    } else {
        match key.api_key.take() {
            Some(api_key) => QuotaSourceDecision::Source(QuotaSource::Static(api_key)),
            None => QuotaSourceDecision::SkipKey, // no credential — nothing to probe
        }
    }
}

/// One key's vendor read, with the vendor's own instant taken before any DB
/// work. All token-manager and proxy rules stay in this single probe body so
/// the full fan-out and the single-key refresh cannot drift apart.
async fn probe_key_reading(
    pool: &PgPool,
    transport: &crate::upstream::transport::Transport,
    key: &store::ProviderKeyRow,
    provider: &store::ProviderRow,
    source: QuotaSource,
    anchor: Option<u32>,
    proxy: Option<&crate::upstream::ProxySpec>,
) -> (i64, jiff::Timestamp, Option<KeyQuota>) {
    let key_id = key.id;
    let provider_dns = provider.dns;
    let mut quota = match &source {
        QuotaSource::Antigravity(tokens) => {
            let client = crate::antigravity::cloudcode::CloudCode::new(Arc::new(transport.clone()));
            quota::fetch_antigravity_quota(
                pool,
                tokens,
                key,
                &client,
                crate::upstream::Dns::Overseas,
                proxy,
            )
            .await
        }
        QuotaSource::Kiro(tokens) => {
            quota::fetch_kiro_quota(pool, tokens, key, provider_dns, proxy).await
        }
        QuotaSource::Cursor(tokens) => {
            quota::fetch_cursor_quota(pool, tokens, key, provider_dns, proxy).await
        }
        QuotaSource::Opencode(tokens) => match tokens.resolve(pool, key_id, proxy).await {
            Ok(bundle) => {
                quota::fetch_quota(
                    &provider.name,
                    &provider.base_url,
                    &bundle.access_token,
                    bundle.org_id.as_deref(),
                    provider_dns,
                    transport,
                    proxy,
                )
                .await
            }
            Err(error) => {
                // Quota is decorative: a credential-plane failure
                // only costs this round's reading.
                tracing::warn!(key_id, error = %error, "quota probe: OpenCode bearer unavailable");
                None
            }
        },
        QuotaSource::Openai {
            tokens,
            codex_version,
        } => match tokens.resolve(pool, key_id, proxy).await {
            Ok(bearer) => {
                let version = codex_version.current();
                quota::fetch_openai_codex_quota(
                    &bearer,
                    key_id,
                    transport,
                    provider_dns,
                    proxy,
                    version.as_ref(),
                )
                .await
            }
            Err(error) => {
                tracing::warn!(key_id, error = %error, "quota probe: OpenAI bearer unavailable");
                None
            }
        },
        QuotaSource::Workbuddy { tokens, build } => {
            quota::fetch_workbuddy_quota(pool, tokens, key, *build, provider_dns, transport).await
        }
        QuotaSource::Static(api_key) => {
            quota::fetch_quota(
                &provider.name,
                &provider.base_url,
                api_key,
                None,
                provider_dns,
                transport,
                proxy,
            )
            .await
        }
    };
    // The vendor read's own instant, taken before any DB work: the
    // balance history orders readings by it, so a probe that
    // finishes late cannot overwrite a newer one.
    let probed_at = jiff::Timestamp::now();
    if let (Some(day), Some(quota)) = (anchor, quota.as_mut()) {
        quota::apply_monthly_anchor(quota, day, probed_at);
    }
    (key_id, probed_at, quota)
}

/// Persist the three decorative series of one successful reading. A store
/// failure never loses the reading itself (the response and Smart cache carry
/// it), so every failure is only logged. The table-wide history prune stays
/// in [`probe_all_quotas`], once per round.
async fn persist_quota_reading(
    pool: &PgPool,
    key_id: i64,
    probed_at: jiff::Timestamp,
    quota: &KeyQuota,
) {
    if let Err(error) = store::quota_snapshot_upsert(pool, key_id, quota, probed_at).await {
        tracing::warn!(key_id, error = %format!("{error:#}"), "quota snapshot upsert failed");
    }
    // The trend chart's series: one row per window, in one statement
    // per probe. A failure never loses the reading itself (the
    // snapshot above and the in-memory cache below still carry it).
    if let Err(error) = store::quota_history_insert(pool, key_id, quota).await {
        tracing::warn!(key_id, error = %format!("{error:#}"), "quota history insert failed");
    }
    // The balance chart's series: written only when the amount
    // changed. A failure never loses the reading itself.
    if let Some(balance) = &quota.balance
        && let Err(error) = store::balance_history_record(pool, key_id, balance, probed_at).await
    {
        tracing::warn!(key_id, error = %format!("{error:#}"), "balance history record failed");
    }
}

pub async fn probe_all_quotas(
    pool: &PgPool,
    smart_cache: Option<&crate::relay::SmartCache>,
    transport: &crate::upstream::transport::Transport,
    tokens: &QuotaProbeTokens,
) -> Vec<KeyQuotaRow> {
    let providers = match store::list_providers(pool).await {
        Ok(providers) => providers,
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "quota probe: provider list failed");
            return Vec::new();
        }
    };
    let mut tasks = tokio::task::JoinSet::new();
    // Per-key quota anchors (quota_overrides) fill vendor-hidden monthly
    // resets; a store failure leaves every reading as the vendor reported it.
    let anchors = store::list_quota_reset_anchors(pool)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(error = %format!("{error:#}"), "quota probe: reset anchors unavailable");
            std::collections::HashMap::new()
        });
    for provider in providers.iter().filter(|provider| provider.enabled) {
        let keys = match store::list_provider_keys(pool, provider.id).await {
            Ok(keys) => keys,
            Err(error) => {
                tracing::warn!(provider = %provider.name, error = %format!("{error:#}"), "quota probe: key list failed");
                continue;
            }
        };
        // Only enabled, unarchived keys get probed — filter BEFORE the probe:
        // a disabled or archived key never costs a vendor call.
        let keys: Vec<_> = keys.into_iter().filter(|key| key.active()).collect();
        for mut key in keys {
            let source = match quota_source(&mut key, provider, tokens) {
                QuotaSourceDecision::Source(source) => source,
                QuotaSourceDecision::SkipKey => continue,
                QuotaSourceDecision::SkipProvider => break,
            };
            let provider = provider.clone();
            let anchor = anchors.get(&key.id).copied();
            // Parse the account proxy once at the probe boundary; every send
            // for this key (credential + vendor call) reuses it.
            let key_proxy =
                crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
            let pool = pool.clone();
            let transport = transport.clone();
            tasks.spawn(async move {
                probe_key_reading(
                    &pool,
                    &transport,
                    &key,
                    &provider,
                    source,
                    anchor,
                    key_proxy.as_ref(),
                )
                .await
            });
        }
    }
    let mut quotas = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((key_id, probed_at, Some(quota))) => {
                persist_quota_reading(pool, key_id, probed_at, &quota).await;
                quotas.push(KeyQuotaRow { key_id, quota });
            }
            Ok((key_id, _, None)) => tracing::debug!(key_id, "quota probe: no reading"),
            Err(error) => tracing::warn!(%error, "quota probe task panicked"),
        }
    }
    // Retention rides the round but not every round: the per-key DELETE that
    // used to accompany each insert is gone, and one table-wide prune an hour
    // keeps the series bounded whoever triggered the probe (background prober
    // or admin refresh). A failure only means the rows outlive 45 days by one
    // interval — the chart never reads past 35.
    if QUOTA_HISTORY_PRUNE.claim(jiff::Timestamp::now().as_millisecond()) {
        match store::quota_history_prune(pool).await {
            Ok(0) => {}
            Ok(deleted) => tracing::debug!(deleted, "quota history: rows past retention pruned"),
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "quota history prune failed");
            }
        }
    }
    // Feed the in-memory cache so Smart routes see the fresh readings on the
    // very next dispatch — no PG round-trip on the request path.
    if let Some(cache) = smart_cache {
        let snapshots: std::collections::HashMap<i64, crate::quota::KeyQuota> = quotas
            .iter()
            .map(|row| (row.key_id, row.quota.clone()))
            .collect();
        cache.refresh(snapshots);
    }
    quotas
}

/// In-process admin facade over the gateway store, assembled by the HTTP
/// handlers from the shared [`crate::api::AppState`]. Cheap to clone (the
/// pool and registries are shared).
#[derive(Clone)]
pub struct Admin {
    pool: PgPool,
    antigravity_tokens: Option<Arc<crate::upstream::AntigravityTokens>>,
    transport: crate::upstream::transport::Transport,
    /// Mirrors `Transport::limits().allow_private_destinations`: whether the
    /// save-time endpoint check accepts private/loopback upstreams.
    allow_private: bool,
    /// Consecutive-failure streaks (shared with relay dispatch): clearing a key's
    /// rest also forgives its streak.
    failover: Arc<crate::relay::Failover>,
    /// In-memory quota cache: probing refreshes it so Smart routes see the
    /// fresh readings immediately.
    smart_cache: crate::relay::SmartCache,
    /// In-memory route/provider/key cache.
    route_cache: crate::relay::RouteCache,
    /// In-memory cooldown cache.
    rest_cache: crate::relay::RestCache,
    /// Live-activity publisher: quota probes push a refresh notification so
    /// subscribed GUIs update their cards without polling.
    activity: crate::activity::ActivitySink,
    /// The process's single Kiro token manager (None until
    /// [`Self::with_kiro_tokens`] wires it). Kiro quota probes resolve their
    /// bearer through it — the same single-flight cache dispatch uses — so a
    /// refresh is shared instead of duplicated.
    kiro_tokens: Option<Arc<crate::upstream::KiroTokens>>,
    /// The same arrangement for OpenCode account rows (None until
    /// [`Self::with_opencode_tokens`] wires it): model probing and quota probing
    /// resolve their bearer through dispatch's cache.
    opencode_tokens: Option<Arc<crate::upstream::OpencodeTokens>>,
    /// The same arrangement for Cursor rows (None until
    /// [`Self::with_cursor_tokens`] wires it): model probing and save-time key
    /// validation resolve their bearer through dispatch's cache.
    cursor_tokens: Option<Arc<crate::upstream::CursorTokens>>,
    /// The same arrangement for WorkBuddy account rows.
    workbuddy_tokens: Option<Arc<crate::upstream::WorkbuddyTokens>>,
    /// The WorkBuddy browser-login client and process-wide session registry.
    workbuddy_login: Option<WorkbuddyLogin>,
    /// The OpenCode device-login flow's dependencies (None until
    /// [`Self::with_opencode_login`] wires them): the same stateless console
    /// client dispatch uses, plus the process's session registry.
    opencode_login: Option<OpencodeLogin>,
    /// The Cursor browser-login flow's dependencies (None until
    /// [`Self::with_cursor_login`] wires them): the login client and the
    /// process's session registry.
    cursor_login: Option<CursorLogin>,
    /// The same arrangement for OpenAI Codex rows (None until
    /// [`Self::with_openai_tokens`] wires it): model probing and quota probing
    /// resolve their bearer through dispatch's cache.
    openai_tokens: Option<Arc<crate::upstream::OpenaiTokens>>,
    codex_version: Option<crate::upstream::codex_version::CodexClientVersion>,
    /// The OpenAI Codex device-login flow's dependencies (None until
    /// [`Self::with_openai_login`] wires them).
    openai_login: Option<OpenaiLogin>,
    /// Centralized dispatcher: queried for live slot occupancy (None until
    /// [`Self::with_dispatcher`] wires it).
    dispatcher: Option<tokio::sync::mpsc::UnboundedSender<crate::relay::dispatcher::DispatchEvent>>,
    /// Process-wide bootstrap read model shared with [`crate::api::AppState`].
    snapshot: AdminSnapshot,
}

/// Fixed warning categories for failures before a Codex model probe can run.
#[derive(Clone, Copy)]
enum CodexProbeSetupFailure {
    TokenManagerUnavailable,
    TokenResolveFailed,
    VersionStateUnwired,
}

fn codex_probe_setup_warning_fields(
    failure: CodexProbeSetupFailure,
) -> (&'static str, &'static str) {
    match failure {
        CodexProbeSetupFailure::TokenManagerUnavailable => (
            "codex_probe_manager_unavailable",
            "Codex model probe token manager is unavailable",
        ),
        CodexProbeSetupFailure::TokenResolveFailed => (
            "codex_probe_bearer_unavailable",
            "Codex model probe bearer could not be resolved",
        ),
        CodexProbeSetupFailure::VersionStateUnwired => (
            "codex_probe_version_unwired",
            "Codex model probe version state is not wired",
        ),
    }
}

impl Admin {
    /// Construct the admin facade directly over a pool. The failover registry
    /// must be the live relay's own (the AppState one): with a fresh registry,
    /// clearing a rest cannot forgive the consecutive-failure streak held by
    /// the live relay process.
    pub fn new(
        pool: PgPool,
        transport_and_private: (crate::upstream::transport::Transport, bool),
        failover: Arc<crate::relay::Failover>,
        smart_cache: crate::relay::SmartCache,
        route_cache: crate::relay::RouteCache,
        rest_cache: crate::relay::RestCache,
        activity: crate::activity::ActivitySink,
    ) -> Self {
        Self {
            pool,
            antigravity_tokens: None,
            transport: transport_and_private.0,
            allow_private: transport_and_private.1,
            failover,
            smart_cache,
            route_cache,
            rest_cache,
            activity,
            kiro_tokens: None,
            opencode_tokens: None,
            cursor_tokens: None,
            workbuddy_tokens: None,
            workbuddy_login: None,
            opencode_login: None,
            cursor_login: None,
            openai_tokens: None,
            codex_version: None,
            openai_login: None,
            dispatcher: None,
            snapshot: AdminSnapshot::new(),
        }
    }

    /// Share the process's bootstrap snapshot. The HTTP admin surface wires
    /// the same instance into every per-request facade.
    pub fn with_snapshot(mut self, snapshot: AdminSnapshot) -> Self {
        self.snapshot = snapshot;
        self
    }

    /// Wire the live Cursor token manager so its model probes and key
    /// validation share dispatch's bearer cache. Called once by the admin
    /// surface which owns the same instance.
    pub fn with_cursor_tokens(mut self, cursor_tokens: Arc<crate::upstream::CursorTokens>) -> Self {
        self.cursor_tokens = Some(cursor_tokens);
        self
    }

    /// Wire the live Kiro token manager so Kiro quota probes share dispatch's
    /// single-flight credential cache. Called once by the admin surface which
    /// owns the same instance.
    pub fn with_kiro_tokens(mut self, kiro_tokens: Arc<crate::upstream::KiroTokens>) -> Self {
        self.kiro_tokens = Some(kiro_tokens);
        self
    }

    pub fn with_antigravity_tokens(
        mut self,
        tokens: Arc<crate::upstream::AntigravityTokens>,
    ) -> Self {
        self.antigravity_tokens = Some(tokens);
        self
    }

    /// Wire the live OpenCode token manager so its model and quota probes share
    /// dispatch's bearer cache. Called once by the admin surface which owns the
    /// same instance.
    pub fn with_opencode_tokens(
        mut self,
        opencode_tokens: Arc<crate::upstream::OpencodeTokens>,
    ) -> Self {
        self.opencode_tokens = Some(opencode_tokens);
        self
    }

    /// Wire the live OpenAI token manager so its model and quota probes share
    /// dispatch's bearer cache and a finished login installs its bundle there.
    pub fn with_openai_tokens(mut self, openai_tokens: Arc<crate::upstream::OpenaiTokens>) -> Self {
        self.openai_tokens = Some(openai_tokens);
        self
    }

    pub fn with_codex_version(
        mut self,
        codex_version: crate::upstream::codex_version::CodexClientVersion,
    ) -> Self {
        self.codex_version = Some(codex_version);
        self
    }

    /// Wire the live WorkBuddy token manager so dispatch and probes share its
    /// single-flight bearer refreshes.
    pub fn with_workbuddy_tokens(
        mut self,
        workbuddy_tokens: Arc<crate::upstream::WorkbuddyTokens>,
    ) -> Self {
        self.workbuddy_tokens = Some(workbuddy_tokens);
        self
    }

    /// Wire the WorkBuddy browser-login flow: one stateless client and the
    /// process-wide session registry used by spawned pollers.
    pub fn with_workbuddy_login(
        mut self,
        client: Arc<workbuddy::Client>,
        logins: workbuddy::WorkbuddyLogins,
    ) -> Self {
        self.workbuddy_login = Some(WorkbuddyLogin { client, logins });
        self
    }

    /// Wire the OpenAI Codex login flow: the issuer client and the process's
    /// session registry.
    pub fn with_openai_login(
        mut self,
        client: Arc<openai_auth::Client>,
        logins: openai_login::OpenaiLogins,
    ) -> Self {
        self.openai_login = Some(OpenaiLogin { client, logins });
        self
    }

    /// Wire the OpenCode login flow: the console client and the process's
    /// session registry. Called once by the admin surface, which owns the same
    /// client instance dispatch and probing use.
    pub fn with_opencode_login(
        mut self,
        client: Arc<auth::Client>,
        logins: login::OpencodeLogins,
    ) -> Self {
        self.opencode_login = Some(OpencodeLogin { client, logins });
        self
    }

    /// Wire the Cursor login flow: the login client and the process's session
    /// registry. Called once by the admin surface.
    pub fn with_cursor_login(
        mut self,
        client: Arc<cursor::Client>,
        logins: cursor::CursorLogins,
    ) -> Self {
        self.cursor_login = Some(CursorLogin { client, logins });
        self
    }

    /// Wire the dispatcher for live inflight queries. Called once by the
    /// admin surface which owns the sender.
    pub fn with_dispatcher(
        mut self,
        dispatcher: tokio::sync::mpsc::UnboundedSender<crate::relay::dispatcher::DispatchEvent>,
    ) -> Self {
        self.dispatcher = Some(dispatcher);
        self
    }

    /// Refresh the route cache and publish its complete concurrency-cap view. Existing
    /// inflight work is never cancelled; the dispatcher applies the new cap
    /// only to future assignments.
    ///
    /// Every caller is an admin mutation whose result the bootstrap document
    /// carries, so the shared snapshot is invalidated here: the next GUI
    /// connect or manual refresh rebuilds it from PostgreSQL instead of serving
    /// the pre-write document.
    pub(crate) async fn refresh_route_cache(&self) -> anyhow::Result<()> {
        self.invalidate_snapshot().await;
        let Some(dispatcher) = &self.dispatcher else {
            self.route_cache.refresh(&self.pool).await?;
            return Ok(());
        };
        self.route_cache
            .refresh_and_sync(&self.pool, dispatcher)
            .await
    }

    /// Assemble the admin UI's bootstrap document (see [`Bootstrap`]): every
    /// parameterless read the status pages render from, in one pass.
    ///
    /// The key list comes from a single global query rather than a
    /// per-provider fan-out, and live occupancy is filled from one dispatcher
    /// query — so this replaces the client's whole startup burst.
    ///
    /// The result is the process snapshot: a connect or reconnect reuses the
    /// current document, and only an empty (never built, or invalidated after
    /// a write/probe) snapshot triggers the PostgreSQL fan-out.
    pub async fn bootstrap(&self) -> anyhow::Result<Arc<Bootstrap>> {
        self.snapshot
            .get_or_build(|| async { self.load_bootstrap().await })
            .await
    }

    /// The document for a manual refresh: the snapshot unless it is older than
    /// five minutes, in which case it is rebuilt once. The long stale window
    /// keeps an operator's browser refresh from becoming a database read; a
    /// direct database edit shows up at the next rebuild.
    pub async fn bootstrap_for_refresh(&self) -> anyhow::Result<Arc<Bootstrap>> {
        self.snapshot
            .get_or_build_recent(|| async { self.load_bootstrap().await })
            .await
    }

    async fn load_bootstrap(&self) -> anyhow::Result<Bootstrap> {
        let providers = store::list_providers(&self.pool).await?;
        let rows = store::list_all_keys(&self.pool).await?;
        let live = self.live_inflight().await;
        let keys = rows
            .iter()
            .map(|row| {
                let inflight = row
                    .max_concurrency
                    .map(|_| live.get(&(row.id as u64)).copied().unwrap_or(0) as i32);
                store::ProviderKeyView::new(row, inflight)
            })
            .collect();
        Ok(Bootstrap {
            providers,
            keys,
            routes: store::list_routes(&self.pool).await?,
            rests: store::list_rests(&self.pool).await?,
            quota_snapshots: self.quota_snapshots().await,
            quota_history: store::list_quota_history(&self.pool).await?,
            balance_history: store::list_balance_history(&self.pool).await?,
            gateway_keys: store::list_gateway_keys(&self.pool, None).await?,
            model_success: store::last_model_success(&self.pool).await?,
            key_groups: store::list_key_groups(&self.pool).await?,
        })
    }

    /// Mark the shared bootstrap document stale after a configuration write or
    /// a completed quota probe; the next connection rebuilds it from PostgreSQL.
    pub async fn invalidate_snapshot(&self) {
        self.snapshot.invalidate().await;
    }

    /// Build the initial process snapshot after all gateway state is wired.
    pub async fn initialize_snapshot(&self) -> anyhow::Result<()> {
        self.bootstrap().await.map(|_| ())
    }

    /// Every concurrency-limited key with its live occupancy (for the health page).
    pub async fn concurrency_usage(&self) -> anyhow::Result<Vec<ConcurrencyView>> {
        let rows = self.route_cache.all_limited_keys();
        let live = self.live_inflight().await;
        Ok(rows
            .iter()
            .map(|row| ConcurrencyView {
                key_id: row.key_id,
                provider_id: row.provider_id,
                provider_name: row.provider_name.clone(),
                key_label: row.key_label.clone(),
                max_concurrency: row.max_concurrency,
                inflight: live.get(&(row.key_id as u64)).copied().unwrap_or(0) as i32,
            })
            .collect())
    }

    /// Query the dispatcher for live key-level inflight counts.
    pub(crate) async fn live_inflight(&self) -> std::collections::HashMap<u64, usize> {
        let Some(dispatcher) = &self.dispatcher else {
            return std::collections::HashMap::new();
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        if dispatcher
            .send(crate::relay::dispatcher::DispatchEvent::QueryInflight { reply: tx })
            .is_err()
        {
            return std::collections::HashMap::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Whole-window usage aggregates for the KPI cards over `[since, until)`
    /// (span capped at roughly a year, same as [`Self::usage_trend`]).
    /// `caller` restricts the window to one caller identity (None = all).
    pub async fn usage_window(
        &self,
        since: jiff::Timestamp,
        until: jiff::Timestamp,
        caller: Option<store::CallerFilter>,
    ) -> anyhow::Result<store::UsageWindow> {
        store::usage_window(
            &self.pool,
            since.clamp(until - jiff::SignedDuration::from_hours(24 * 370), until),
            until,
            caller,
        )
        .await
    }

    /// Usage aggregated by bucket × category for the trend chart over
    /// `[since, until)`; `local_offset` shifts bucket labels to the caller's
    /// wall clock. The span is capped at roughly a year. `caller` restricts
    /// the aggregates to one caller identity (None = all).
    pub async fn usage_trend(
        &self,
        since: jiff::Timestamp,
        until: jiff::Timestamp,
        split: store::TrendSplit,
        local_offset: SignedDuration,
        caller: Option<store::CallerFilter>,
    ) -> anyhow::Result<Vec<store::TrendRow>> {
        let since = since.clamp(until - jiff::SignedDuration::from_hours(24 * 370), until);
        store::usage_trend(&self.pool, since, until, split, local_offset, caller).await
    }

    /// Models the chat picker offers: route aliases first (routes are the
    /// user-facing models), then one `provider/model` direct entry per probed
    /// model of every enabled account (whitelist-filtered, deduped). An
    /// unprobed account contributes no direct entries until it is probed.
    /// Aliases are listed even when every entry's key is disabled — the relay
    /// is the source of truth for dispatch-time failure (404).
    ///
    /// Retrieval rows and retrieval-only routes are excluded: an embeddings id
    /// in a chat picker is a model no agent can hold a conversation with.
    pub async fn chat_models(&self) -> anyhow::Result<Vec<String>> {
        let mut models: Vec<String> = self
            .route_cache
            .chat_routes()
            .into_iter()
            .map(|route| route.alias)
            .collect();
        let mut direct = Vec::new();
        for key in self.route_cache.all_enabled_key_models() {
            for model in key.models.unwrap_or_default() {
                let allowed = key
                    .allowed_models
                    .as_ref()
                    .is_none_or(|whitelist| whitelist.is_empty() || whitelist.contains(&model.id));
                if allowed {
                    direct.push(format!("{}/{}", key.provider, model.id));
                }
            }
        }
        direct.sort();
        direct.dedup();
        models.extend(direct);
        Ok(models)
    }

    /// Live vendor quota/balance readings for every enabled, unarchived key of
    /// an enabled provider. Thin wrapper over [`probe_all_quotas`], which owns the
    /// probe/persist fan-out; the HTTP response shape (`{"items": [...]}`) is
    /// unchanged.
    pub async fn quotas(&self) -> Vec<KeyQuotaRow> {
        let rows = probe_all_quotas(
            &self.pool,
            Some(&self.smart_cache),
            &self.transport,
            &QuotaProbeTokens {
                antigravity: self.antigravity_tokens.clone(),
                kiro: self.kiro_tokens.clone(),
                opencode: self.opencode_tokens.clone(),
                cursor: self.cursor_tokens.clone(),
                openai: self.openai_tokens.clone(),
                workbuddy: self.workbuddy_tokens.clone(),
                codex_version: self.codex_version.clone(),
            },
        )
        .await;
        if !rows.is_empty() {
            // The probe persisted fresh quota snapshots, history and balances:
            // the cached bootstrap document predates them.
            self.invalidate_snapshot().await;
            self.activity.quota_refreshed();
        }
        rows
    }

    /// Probe one key's vendor quota on demand and persist the same snapshot,
    /// history and balance artifacts as a full round — for this key only.
    /// Returns `None` when no reading could be taken (no credential, unwired
    /// token manager, or a vendor with no data): quota is decorative, so this
    /// is a normal, read-only-looking answer rather than an error.
    ///
    /// Unlike [`Self::quotas`] and [`probe_all_quotas`], this deliberately does
    /// NOT check `key.active()` or `provider.enabled`. Archived and disabled
    /// accounts remain refreshable from their cards even though the full
    /// fan-out never probes them; the decision helpers are otherwise the same
    /// ones the fan-out uses. Only this key's Smart-cache entry changes, but
    /// the bootstrap snapshot and the activity event are refreshed so other
    /// clients converge on the persisted reading. The table-wide history
    /// prune stays with the full round.
    pub async fn refresh_key_quota(&self, key_id: i64) -> anyhow::Result<Option<KeyQuotaRow>> {
        let keys = store::list_keys_by_ids(&self.pool, &[key_id]).await?;
        let Some(mut key) = keys.into_iter().next() else {
            return Err(NoSuchKey(key_id).into());
        };
        let Some(provider) = store::get_provider(&self.pool, key.provider_id).await? else {
            anyhow::bail!("key {key_id} 的 provider {} 不存在", key.provider_id)
        };
        let tokens = QuotaProbeTokens {
            antigravity: self.antigravity_tokens.clone(),
            kiro: self.kiro_tokens.clone(),
            opencode: self.opencode_tokens.clone(),
            cursor: self.cursor_tokens.clone(),
            openai: self.openai_tokens.clone(),
            workbuddy: self.workbuddy_tokens.clone(),
            codex_version: self.codex_version.clone(),
        };
        let source = match quota_source(&mut key, &provider, &tokens) {
            QuotaSourceDecision::Source(source) => source,
            QuotaSourceDecision::SkipKey | QuotaSourceDecision::SkipProvider => return Ok(None),
        };
        let anchor = store::list_quota_reset_anchors(&self.pool)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(error = %format!("{error:#}"), "quota probe: reset anchors unavailable");
                std::collections::HashMap::new()
            })
            .get(&key_id)
            .copied();
        let key_proxy = crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
        let (key_id, probed_at, quota) = probe_key_reading(
            &self.pool,
            &self.transport,
            &key,
            &provider,
            source,
            anchor,
            key_proxy.as_ref(),
        )
        .await;
        if let Some(quota) = &quota {
            persist_quota_reading(&self.pool, key_id, probed_at, quota).await;
        } else {
            tracing::debug!(key_id, "single-key quota probe: no reading");
        }
        self.smart_cache.refresh_one(key_id, quota.clone());
        self.invalidate_snapshot().await;
        self.activity.quota_refreshed();
        Ok(quota.map(|quota| KeyQuotaRow { key_id, quota }))
    }

    /// Stored quota snapshots (key id, last reading, probe time) for the GUI's
    /// instant first paint — no vendor probing involved. Decorative like
    /// [`Self::quotas`]: a store failure degrades to an empty list, logged.
    pub async fn quota_snapshots(&self) -> Vec<KeyQuotaSnapshotRow> {
        match store::list_quota_snapshots(&self.pool).await {
            Ok(snapshots) => snapshots
                .into_iter()
                .map(|(key_id, quota, fetched_at)| KeyQuotaSnapshotRow {
                    key_id,
                    quota,
                    fetched_at,
                })
                .collect(),
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "quota snapshots: list failed");
                Vec::new()
            }
        }
    }

    /// Fetch reset-credit details for one OpenAI Codex account. The key and
    /// provider are checked before resolving the shared bearer.
    pub async fn openai_reset_details(
        &self,
        provider_id: i64,
        key_id: i64,
    ) -> Result<OpenaiResetDetails, OpenaiResetError> {
        let (key, provider) = self.openai_reset_key(key_id).await?;
        if key.provider_id != provider_id {
            return Err(OpenaiResetError::KeyNotFound);
        }
        let Some(tokens) = &self.openai_tokens else {
            return Err(OpenaiResetError::ManagerUnavailable);
        };
        let key_proxy = crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
        let proxy = key_proxy.as_ref();
        let bearer = tokens
            .resolve(&self.pool, key.id, proxy)
            .await
            .map_err(|error| {
                tracing::warn!(
                    key_id,
                    "Codex reset details: OpenAI credentials unavailable"
                );
                OpenaiResetError::Credentials(error)
            })?;
        let version = self
            .codex_version
            .as_ref()
            .ok_or(OpenaiResetError::ManagerUnavailable)?
            .current();
        let details = quota::fetch_openai_codex_resets(
            &bearer,
            &self.transport,
            provider.dns,
            proxy,
            version.as_ref(),
        )
        .await
        .map_err(|_error| {
            tracing::warn!(key_id, "Codex reset details: upstream request failed");
            OpenaiResetError::Upstream
        })?;
        Ok(OpenaiResetDetails {
            available_count: details.available_count,
            credits: details
                .credits
                .into_iter()
                .map(|credit| OpenaiResetCredit {
                    id: credit.id,
                    status: credit.status,
                    reset_type: credit.reset_type,
                    granted_at: credit.granted_at,
                    expires_at: credit.expires_at,
                    title: credit.title,
                    description: credit.description,
                })
                .collect(),
        })
    }

    /// Consume one reset credit without retrying the irreversible upstream
    /// operation. The caller owns the idempotency key and may reuse it after an
    /// uncertain transport result.
    pub async fn consume_openai_reset(
        &self,
        provider_id: i64,
        key_id: i64,
        redeem_request_id: String,
        credit_id: Option<String>,
    ) -> Result<OpenaiResetOutcome, OpenaiResetError> {
        let (key, provider) = self.openai_reset_key(key_id).await?;
        if key.provider_id != provider_id {
            return Err(OpenaiResetError::KeyNotFound);
        }
        let Some(tokens) = &self.openai_tokens else {
            return Err(OpenaiResetError::ManagerUnavailable);
        };
        let key_proxy = crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
        let proxy = key_proxy.as_ref();
        let bearer = tokens
            .resolve(&self.pool, key.id, proxy)
            .await
            .map_err(|error| {
                tracing::warn!(
                    key_id,
                    "Codex reset consume: OpenAI credentials unavailable"
                );
                OpenaiResetError::Credentials(error)
            })?;
        let version = self
            .codex_version
            .as_ref()
            .ok_or(OpenaiResetError::ManagerUnavailable)?
            .current();
        if credit_id.is_some() {
            let details = quota::fetch_openai_codex_resets(
                &bearer,
                &self.transport,
                provider.dns,
                proxy,
                version.as_ref(),
            )
            .await
            .map_err(|_error| {
                tracing::warn!(key_id, "Codex reset consume: upstream details failed");
                OpenaiResetError::Upstream
            })?;
            quota::validate_codex_reset_credit(&details, credit_id.as_deref())
                .map_err(|_| OpenaiResetError::CreditUnavailable)?;
        }
        let request = crate::quota::CodexResetConsumeRequest {
            redeem_request_id,
            credit_id,
        };
        quota::consume_openai_codex_reset(
            &bearer,
            &request,
            &self.transport,
            provider.dns,
            proxy,
            version.as_ref(),
        )
        .await
        .map_err(|_error| {
            tracing::warn!(key_id, "Codex reset consume: upstream request failed");
            OpenaiResetError::Upstream
        })
        .and_then(map_openai_reset_outcome)
    }

    async fn openai_reset_key(
        &self,
        key_id: i64,
    ) -> Result<(store::ProviderKeyRow, store::ProviderRow), OpenaiResetError> {
        let Some(key) = store::list_keys_by_ids(&self.pool, &[key_id])
            .await
            .map_err(|_error| {
                tracing::warn!(key_id, "Codex reset: key lookup failed");
                OpenaiResetError::Internal(anyhow::anyhow!("OpenAI reset key lookup failed"))
            })?
            .into_iter()
            .next()
        else {
            return Err(OpenaiResetError::KeyNotFound);
        };
        if key.auth_kind != AuthKind::OpenaiOauth.as_str() {
            return Err(OpenaiResetError::NotOpenaiKey);
        }
        let Some(provider) = store::get_provider(&self.pool, key.provider_id)
            .await
            .map_err(|_error| {
                tracing::warn!(key_id, "Codex reset: provider lookup failed");
                OpenaiResetError::Internal(anyhow::anyhow!("OpenAI reset provider lookup failed"))
            })?
        else {
            return Err(OpenaiResetError::NotOpenaiProvider);
        };
        ensure_openai_provider(&provider).map_err(|_| OpenaiResetError::NotOpenaiProvider)?;
        Ok((key, provider))
    }

    // ---------- writes (same validation semantics as the HTTP admin handlers) ----------

    /// Save-time endpoint check, identical to the HTTP admin handlers':
    /// SSRF policy plus the hardcoded-vendor base_url contract (version root,
    /// never a protocol leaf — see relay::capabilities).
    fn validate_endpoint(&self, name: &str, base_url: &str) -> anyhow::Result<()> {
        crate::upstream::transport::validate_saved_endpoint(base_url, self.allow_private)?;
        crate::relay::capabilities::validate_base_url(name, base_url)
    }

    /// Validate a not-yet-saved key against its provider's model list: the
    /// fetch proves the key authenticates and the endpoint answers, and the
    /// returned ids are what the route editor offers for picking. The input is
    /// the catalog spec — no provider row needs to exist yet.
    pub async fn validate_key(
        &self,
        input: &ProviderInput<'_>,
        api_key: &str,
        proxy: Option<&crate::upstream::ProxySpec>,
    ) -> anyhow::Result<Vec<probe::ProbeModel>> {
        self.validate_endpoint(input.name, input.base_url)?;
        if crate::relay::capabilities::workbuddy::is_workbuddy(input.name) {
            let build = crate::relay::capabilities::workbuddy::Build::of(input.name)
                .ok_or_else(|| anyhow::anyhow!("invalid WorkBuddy provider name"))?;
            let credential =
                crate::relay::capabilities::workbuddy::WorkbuddyCredential::Key(api_key);
            return probe::fetch_workbuddy_models(
                input.base_url,
                build,
                credential,
                &self.transport,
                input.dns,
                proxy,
            )
            .await
            .map_err(ProbeError::Regular)
            .map_err(Into::into);
        }
        if input.protocol == "cursor" {
            // A Cursor API key never authenticates a request itself: it is
            // exchanged for a bearer, and the usable-models list proves both
            // the exchange and the account.
            let Some(tokens) = &self.cursor_tokens else {
                anyhow::bail!("Cursor 模型列表需要已接线的 token 管理器")
            };
            let bearer = tokens
                .probe_static(api_key, input.dns, proxy)
                .await
                .map_err(|error| ProbeError::Regular(error.into()))?;
            return probe::fetch_cursor_models(tokens.transport(), &bearer, input.dns, proxy)
                .await
                .map_err(|error| ProbeError::Regular(error).into());
        }
        Ok(probe::fetch_models(
            input.base_url,
            input.protocol,
            input.resolved_auth_scheme(),
            &probe::ProbeCredentials {
                api_key,
                org_id: None,
            },
            &self.transport,
            input.dns,
            proxy,
        )
        .await
        .map_err(ProbeError::Regular)?)
    }

    /// The models a saved key can list (route editor's picker). A successful
    /// probe also refreshes the key's persisted model-list snapshot (the
    /// /v1/models route-object derivation reads it); a snapshot-store failure
    /// degrades to a warning — the fresh list is still returned.
    ///
    /// Two credential shapes reach two catalogues: a static key asks its
    /// provider's `/models` with `api_key`; a Kiro key has no api_key and its
    /// catalogue lives on the credential's control plane
    /// ([`Self::probe_kiro_models`]); an OpenCode account key also has no
    /// api_key and asks the provider's `/models` with its resolved bearer
    /// ([`Self::probe_opencode_models`]).
    pub async fn list_key_models(&self, key_id: i64) -> anyhow::Result<Vec<probe::ProbeModel>> {
        let keys = store::list_keys_by_ids(&self.pool, &[key_id]).await?;
        let Some(key) = keys.into_iter().next() else {
            return Err(NoSuchKey(key_id).into());
        };
        let Some(provider) = store::get_provider(&self.pool, key.provider_id).await? else {
            anyhow::bail!("key {key_id} 的 provider {} 不存在", key.provider_id)
        };
        let models = if provider.protocol == "kiro" {
            self.probe_kiro_models(&provider, &key).await?
        } else if provider.protocol == "cursor" {
            self.probe_cursor_models(&provider, &key).await?
        } else if crate::relay::capabilities::workbuddy::is_workbuddy(&provider.name) {
            let key_proxy =
                crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
            self.probe_workbuddy_models(
                &provider,
                &key,
                workbuddy_probe_proxy(None, key_proxy.as_ref()),
            )
            .await?
        } else if key.auth_kind == AuthKind::AntigravityOauth.as_str() {
            self.probe_antigravity_models(&provider, &key).await?
        } else if key.auth_kind == AuthKind::OpencodeOauth.as_str() {
            self.probe_opencode_models(&provider, &key).await?
        } else if key.auth_kind == AuthKind::OpenaiOauth.as_str() {
            self.probe_openai_models(&provider, &key).await?
        } else {
            let api_key = key
                .api_key
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("key {key_id} has no api_key to probe with"))?;
            let key_proxy =
                crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
            probe::fetch_models(
                &provider.base_url,
                &provider.protocol,
                &provider.auth_scheme,
                &probe::ProbeCredentials {
                    api_key,
                    org_id: None,
                },
                &self.transport,
                provider.dns,
                key_proxy.as_ref(),
            )
            .await
            .map_err(ProbeError::Regular)?
        };
        if let Err(error) = store::update_key_models(&self.pool, key_id, &models).await {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "model snapshot persistence failed after a successful probe"
            );
        }
        // The route cache is the only read path for /v1/models; refresh it so a
        // successful persist is visible immediately. A refresh failure degrades
        // to a warn — the next admin write retries it.
        if let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(key_id, error = %format!("{error:#}"), "route cache refresh after model snapshot failed");
        }
        Ok(models)
    }

    async fn probe_antigravity_models(
        &self,
        _provider: &store::ProviderRow,
        key: &store::ProviderKeyRow,
    ) -> anyhow::Result<Vec<ProbeModel>> {
        let Some(tokens) = &self.antigravity_tokens else {
            anyhow::bail!("Antigravity 模型列表需要已接线的 token 管理器")
        };
        let proxy = crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
        let bearer = tokens.resolve(&self.pool, key.id, proxy.as_ref()).await?;
        let client =
            crate::antigravity::cloudcode::CloudCode::new(Arc::new(self.transport.clone()));
        let project = client
            .load_code_assist(
                &bearer.access_token,
                crate::upstream::Dns::Overseas,
                proxy.as_ref(),
            )
            .await?;
        let project = project.id.as_deref().unwrap_or(&bearer.project_id);
        let models = client
            .fetch_available_models(
                &bearer.access_token,
                project,
                crate::upstream::Dns::Overseas,
                proxy.as_ref(),
            )
            .await?;
        Ok(models
            .into_iter()
            .map(|model| ProbeModel {
                id: model.id,
                rate_multiplier: None,
                context: model.context,
                max_output: model.max_output,
                input_modalities: model
                    .supports_images
                    .unwrap_or(false)
                    .then(|| "image".to_owned())
                    .into_iter()
                    .collect(),
                effort_levels: Vec::new(),
                default_effort: None,
                service_tiers: Vec::new(),
            })
            .collect())
    }

    /// One Kiro key's model catalogue via the control plane's
    /// `ListAvailableModels`. The bearer comes from the shared
    /// [`crate::upstream::KiroTokens`] instance — the same single-flight cache
    /// dispatch uses — and the host is derived from the credential's
    /// `api_region`, never from the provider row's runtime `base_url`.
    async fn probe_kiro_models(
        &self,
        provider: &store::ProviderRow,
        key: &store::ProviderKeyRow,
    ) -> anyhow::Result<Vec<ProbeModel>> {
        let Some(tokens) = &self.kiro_tokens else {
            // Without the live manager there is no bearer to reuse, and a
            // second cache would race dispatch's refresh-token rotation.
            anyhow::bail!("Kiro 模型列表需要已接线的 token 管理器")
        };
        let key_proxy = crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
        let proxy = key_proxy.as_ref();
        let context = tokens
            .access_token(&self.pool, key, provider.dns, proxy)
            .await
            .map_err(|error| ProbeError::Kiro(error.into()))?;
        probe::fetch_kiro_models(tokens.transport(), &context, provider.dns, proxy)
            .await
            .map_err(|error| ProbeError::Kiro(error).into())
    }

    /// One OpenCode account key's model catalogue via the provider's `/models`,
    /// authenticated with the account's resolved bearer. The bearer comes from
    /// the shared [`crate::upstream::OpencodeTokens`] instance — the same
    /// single-flight cache dispatch uses — so a probe's refresh is a chat's
    /// refresh, never a second rotation of the account's refresh token.
    async fn probe_opencode_models(
        &self,
        provider: &store::ProviderRow,
        key: &store::ProviderKeyRow,
    ) -> anyhow::Result<Vec<ProbeModel>> {
        let Some(tokens) = &self.opencode_tokens else {
            anyhow::bail!("OpenCode 模型列表需要已接线的 token 管理器")
        };
        let key_proxy = crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
        let bundle = tokens
            .resolve(&self.pool, key.id, key_proxy.as_ref())
            .await
            .map_err(|error| ProbeError::Regular(error.into()))?;
        probe::fetch_models(
            &provider.base_url,
            &provider.protocol,
            &provider.auth_scheme,
            &probe::ProbeCredentials {
                api_key: &bundle.access_token,
                org_id: bundle.org_id.as_deref(),
            },
            &self.transport,
            provider.dns,
            key_proxy.as_ref(),
        )
        .await
        .map_err(|error| ProbeError::Regular(error).into())
    }

    /// One OpenAI Codex account's model catalogue, authenticated with its
    /// resolved bearer from the shared [`crate::upstream::OpenaiTokens`]
    /// instance (a probe's refresh is a chat's refresh, never a second rotation
    /// of the account's refresh token).
    async fn probe_openai_models(
        &self,
        provider: &store::ProviderRow,
        key: &store::ProviderKeyRow,
    ) -> anyhow::Result<Vec<ProbeModel>> {
        let Some(tokens) = &self.openai_tokens else {
            let (category, message) =
                codex_probe_setup_warning_fields(CodexProbeSetupFailure::TokenManagerUnavailable);
            tracing::warn!(key_id = key.id, category, message);
            anyhow::bail!("OpenAI 模型列表需要已接线的 token 管理器")
        };
        let key_proxy = crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
        let bearer = match tokens.resolve(&self.pool, key.id, key_proxy.as_ref()).await {
            Ok(bearer) => bearer,
            Err(error) => {
                let (category, message) =
                    codex_probe_setup_warning_fields(CodexProbeSetupFailure::TokenResolveFailed);
                tracing::warn!(key_id = key.id, category, message);
                return Err(ProbeError::Regular(error.into()).into());
            }
        };
        let version = match self.codex_version.as_ref() {
            Some(version) => version,
            None => {
                let (category, message) =
                    codex_probe_setup_warning_fields(CodexProbeSetupFailure::VersionStateUnwired);
                tracing::warn!(key_id = key.id, category, message);
                return Err(anyhow::anyhow!("OpenAI Codex version state is not wired"));
            }
        };
        probe::fetch_openai_codex_models(
            key.id,
            &bearer,
            &self.transport,
            provider.dns,
            key_proxy.as_ref(),
            version,
        )
        .await
        .map_err(|error| ProbeError::Regular(error).into())
    }

    /// One Cursor key's usable-models list, authenticated with the account's
    /// resolved bearer: the row's login bundle refreshed, or its API key
    /// exchanged, by the shared [`crate::upstream::CursorTokens`] instance.
    /// The protocol decides (every Cursor row goes through the manager), not
    /// the credential kind.
    async fn probe_cursor_models(
        &self,
        provider: &store::ProviderRow,
        key: &store::ProviderKeyRow,
    ) -> anyhow::Result<Vec<ProbeModel>> {
        let Some(tokens) = &self.cursor_tokens else {
            anyhow::bail!("Cursor 模型列表需要已接线的 token 管理器")
        };
        let credential = match key.cursor_oauth() {
            Some(bundle) => KeyCredential::CursorOauth(bundle),
            None => KeyCredential::Static(key.api_key.as_deref().ok_or_else(|| {
                anyhow::anyhow!("key {} has no credential to probe with", key.id)
            })?),
        };
        let key_proxy = crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
        let bearer = tokens
            .resolve(
                &self.pool,
                key.id,
                &credential,
                provider.dns,
                key_proxy.as_ref(),
            )
            .await
            .map_err(|error| ProbeError::Regular(error.into()))?;
        probe::fetch_cursor_models(
            tokens.transport(),
            &bearer,
            provider.dns,
            key_proxy.as_ref(),
        )
        .await
        .map_err(|error| ProbeError::Regular(error).into())
    }

    async fn probe_workbuddy_models(
        &self,
        provider: &store::ProviderRow,
        key: &store::ProviderKeyRow,
        proxy: Option<&crate::upstream::ProxySpec>,
    ) -> anyhow::Result<Vec<ProbeModel>> {
        let build = crate::relay::capabilities::workbuddy::Build::of(&provider.name)
            .ok_or_else(|| anyhow::anyhow!("invalid WorkBuddy provider name"))?;
        let credential = if key.auth_kind == AuthKind::WorkbuddyOauth.as_str() {
            let Some(tokens) = &self.workbuddy_tokens else {
                anyhow::bail!("WorkBuddy model list needs a wired token manager")
            };
            let bundle = tokens
                .resolve_with_build(&self.pool, key.id, provider.dns, build, proxy)
                .await
                .map_err(|error| ProbeError::Regular(error.into()))?;
            return probe::fetch_workbuddy_models(
                &provider.base_url,
                build,
                crate::relay::capabilities::workbuddy::WorkbuddyCredential::Account {
                    access_token: &bundle.access_token,
                    uid: &bundle.uid,
                    domain: bundle.domain.as_deref(),
                },
                &self.transport,
                provider.dns,
                proxy,
            )
            .await
            .map_err(ProbeError::Regular)
            .map_err(Into::into);
        } else {
            let api_key = key
                .api_key
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("WorkBuddy key has no api_key"))?;
            crate::relay::capabilities::workbuddy::WorkbuddyCredential::Key(api_key)
        };
        probe::fetch_workbuddy_models(
            &provider.base_url,
            build,
            credential,
            &self.transport,
            provider.dns,
            proxy,
        )
        .await
        .map_err(ProbeError::Regular)
        .map_err(Into::into)
    }

    /// Start a WorkBuddy browser login. Validation and all database reads happen
    /// before the vendor is contacted, so rejected input leaves no session or
    /// row behind.
    pub async fn start_workbuddy_login(
        &self,
        provider_id: i64,
        label: &str,
        key_id: Option<i64>,
        group_ids: &[i64],
        max_concurrency: Option<i32>,
        proxy_url: Option<&str>,
    ) -> Result<WorkbuddyLoginStarted, WorkbuddyLoginError> {
        let wiring = self.workbuddy_login.as_ref().ok_or_else(|| {
            WorkbuddyLoginError::Internal(anyhow::anyhow!("WorkBuddy login is not wired"))
        })?;
        let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
            return Err(WorkbuddyLoginError::ProviderNotFound(provider_id));
        };
        let Some(build) = crate::relay::capabilities::workbuddy::Build::of(&provider.name) else {
            return Err(WorkbuddyLoginError::NotWorkbuddyProvider(provider_id));
        };
        if max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(WorkbuddyLoginError::Invalid(
                "max_concurrency must be positive".to_owned(),
            ));
        }
        let keys = store::list_provider_keys(&self.pool, provider_id).await?;
        let (label, key_id, group_ids, egress_url, persist_url) = match key_id {
            Some(key_id) => {
                let Some(existing) = keys.iter().find(|row| row.id == key_id) else {
                    return Err(WorkbuddyLoginError::KeyNotFound(key_id));
                };
                if existing.auth_kind != AuthKind::WorkbuddyOauth.as_str() {
                    return Err(WorkbuddyLoginError::KeyNotFound(key_id));
                }
                let choice = resolve_login_proxy(proxy_url, existing.proxy_url.as_deref());
                (
                    existing.label.clone(),
                    Some(key_id),
                    Vec::new(),
                    choice.egress_url.map(str::to_owned),
                    choice.persist_url.map(str::to_owned),
                )
            }
            None => {
                let label = label.trim();
                if label.is_empty() {
                    return Err(WorkbuddyLoginError::Invalid(
                        "label must not be empty".to_owned(),
                    ));
                }
                if keys.iter().any(|row| row.label == label) {
                    return Err(WorkbuddyLoginError::LabelConflict(label.to_owned()));
                }
                if !store::key_groups_exist(&self.pool, group_ids).await? {
                    return Err(WorkbuddyLoginError::Invalid("unknown group id".to_owned()));
                }
                (
                    label.to_owned(),
                    None,
                    group_ids.to_vec(),
                    proxy_url.map(str::to_owned),
                    proxy_url.map(str::to_owned),
                )
            }
        };
        let client = Arc::new(wiring.client.with_dns(provider.dns));
        let login_proxy =
            crate::upstream::ProxySpec::from_stored(egress_url.as_deref(), key_id.unwrap_or(0));
        let started = client
            .start(
                &provider.base_url,
                workbuddy::auth::BuildInfo {
                    platform: build.platform(),
                    app: build.app(),
                },
                login_proxy.as_ref(),
            )
            .await
            .map_err(|error| WorkbuddyLoginError::Internal(anyhow::Error::new(error)))?;
        let now = Timestamp::now();
        let expires_at = now + jiff::SignedDuration::from_secs(WORKBUDDY_LOGIN_LIFETIME_SECS);
        let (id, session) = wiring
            .logins
            .start(started.state, started.auth_url, expires_at, now);
        let poll = WorkbuddyLoginPoll {
            session,
            client,
            provider,
            build,
            label,
            key_id,
            group_ids,
            max_concurrency,
            proxy_url: persist_url,
            egress_proxy_url: egress_url,
        };
        tokio::spawn(self.clone().drive_workbuddy_login(poll));
        Ok(WorkbuddyLoginStarted {
            session: id.to_string(),
            login_url: wiring
                .logins
                .get(&id, now)
                .map(|session| session.login_url().to_owned())
                .unwrap_or_default(),
            expires_in: WORKBUDDY_LOGIN_LIFETIME_SECS as u64,
        })
    }

    async fn drive_workbuddy_login(self, poll: WorkbuddyLoginPoll) {
        let WorkbuddyLoginPoll {
            session,
            client,
            provider,
            build,
            label,
            key_id,
            group_ids,
            max_concurrency,
            proxy_url,
            egress_proxy_url,
        } = poll;
        let build_info = workbuddy::auth::BuildInfo {
            platform: build.platform(),
            app: build.app(),
        };
        let login_proxy = crate::upstream::ProxySpec::from_stored(
            egress_proxy_url.as_deref(),
            key_id.unwrap_or(0),
        );
        let proxy = login_proxy.as_ref();
        let wait = std::time::Duration::from_millis(WORKBUDDY_LOGIN_POLL_MS);
        let mut token = None;
        loop {
            tokio::time::sleep(wait).await;
            if session.state().is_terminal() {
                return;
            }
            if Timestamp::now() >= session.expires_at() {
                session.finish(WorkbuddySessionState::Expired, Timestamp::now());
                return;
            }
            if token.is_none() {
                match client
                    .poll_token(
                        &provider.base_url,
                        build_info,
                        session.vendor_state(),
                        proxy,
                    )
                    .await
                {
                    Ok(TokenPoll::Pending) => continue,
                    Ok(TokenPoll::Ready(bundle)) => token = Some(*bundle),
                    Err(error) => {
                        tracing::warn!(provider = %provider.name, %error, "WorkBuddy token poll failed");
                        session.finish(
                            WorkbuddySessionState::Failed {
                                message: WORKBUDDY_LOGIN_BACKEND_MESSAGE.to_owned(),
                            },
                            Timestamp::now(),
                        );
                        return;
                    }
                }
            }
            let Some(bundle) = token.as_ref() else {
                continue;
            };
            match client
                .poll_account(
                    &provider.base_url,
                    build_info,
                    session.vendor_state(),
                    &bundle.access_token,
                    proxy,
                )
                .await
            {
                Ok(AccountPoll::Pending) => {}
                Ok(AccountPoll::Ready { uid, account_name }) => {
                    let Some(mut bundle) = token.take() else {
                        tracing::warn!(
                            provider = %provider.name,
                            "WorkBuddy account poll returned ready without a token"
                        );
                        session.finish(
                            WorkbuddySessionState::Failed {
                                message: WORKBUDDY_LOGIN_BACKEND_MESSAGE.to_owned(),
                            },
                            Timestamp::now(),
                        );
                        return;
                    };
                    bundle.uid = uid;
                    bundle.account_name = account_name;
                    let verdict = match self
                        .finish_workbuddy_login(
                            &LoginCommitFields {
                                provider: &provider,
                                label: &label,
                                key_id,
                                group_ids: &group_ids,
                                max_concurrency,
                                proxy,
                            },
                            bundle,
                        )
                        .await
                    {
                        Ok(landed_key_id) => {
                            if let Some(url) = proxy_url.as_deref()
                                && let Err(error) = store::patch_provider_key(
                                    &self.pool,
                                    provider.id,
                                    landed_key_id,
                                    store::KeyPatch {
                                        proxy_url: Some(Some(url)),
                                        ..Default::default()
                                    },
                                )
                                .await
                            {
                                tracing::warn!(
                                    key_id = landed_key_id,
                                    error = %format!("{error:#}"),
                                    "WorkBuddy login key was created, but storing its proxy failed"
                                );
                            }
                            WorkbuddySessionState::Succeeded
                        }
                        Err(error) => {
                            tracing::warn!(
                                provider = %provider.name,
                                error = %format!("{error:#}"),
                                "WorkBuddy account login could not be committed"
                            );
                            WorkbuddySessionState::Failed {
                                message: login_failure_message(&error),
                            }
                        }
                    };
                    session.finish(verdict, Timestamp::now());
                    return;
                }
                Err(error) => {
                    tracing::warn!(provider = %provider.name, %error, "WorkBuddy account poll failed");
                    session.finish(
                        WorkbuddySessionState::Failed {
                            message: WORKBUDDY_LOGIN_BACKEND_MESSAGE.to_owned(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
            }
        }
    }

    async fn finish_workbuddy_login(
        &self,
        fields: &LoginCommitFields<'_>,
        bundle: WorkbuddyOAuth,
    ) -> anyhow::Result<i64> {
        let LoginCommitFields {
            provider,
            label,
            key_id,
            group_ids,
            max_concurrency,
            proxy,
        } = *fields;
        bundle.validate()?;
        let key_id = match key_id {
            Some(key_id) => {
                let Some(expected) = store::workbuddy_oauth(&self.pool, key_id).await? else {
                    anyhow::bail!("WorkBuddy account key no longer exists")
                };
                if !store::replace_workbuddy_oauth(&self.pool, key_id, &expected, &bundle).await? {
                    anyhow::bail!("WorkBuddy account key changed while login was completing")
                }
                key_id
            }
            None => {
                store::insert_workbuddy_provider_key_with_groups(
                    &self.pool,
                    provider.id,
                    label,
                    bundle.clone(),
                    max_concurrency,
                    None,
                    group_ids,
                )
                .await?
            }
        };
        if let Some(tokens) = &self.workbuddy_tokens {
            tokens.adopt(key_id, bundle.clone());
            let key = store::list_keys_by_ids(&self.pool, &[key_id])
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("WorkBuddy account key disappeared"))?;
            let stored_proxy =
                crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
            match self
                .probe_workbuddy_models(
                    provider,
                    &key,
                    workbuddy_probe_proxy(proxy, stored_proxy.as_ref()),
                )
                .await
            {
                Ok(models) => {
                    if let Err(error) = store::update_key_models(&self.pool, key_id, &models).await
                    {
                        tracing::warn!(key_id, error = %format!("{error:#}"), "WorkBuddy model snapshot persistence failed after login");
                    }
                }
                Err(error) => {
                    tracing::warn!(key_id, error = %format!("{error:#}"), "WorkBuddy model probe failed after login")
                }
            }
        }
        self.refresh_route_cache().await?;
        self.activity.quota_refreshed();
        Ok(key_id)
    }

    pub fn workbuddy_login_status(
        &self,
        session: &str,
    ) -> anyhow::Result<Option<workbuddy::login::Status>> {
        let id = Uuid::parse_str(session).map_err(|_| anyhow::anyhow!("invalid login session"))?;
        let wiring = self
            .workbuddy_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("WorkBuddy login is not wired"))?;
        Ok(wiring.logins.status(&id, Timestamp::now()))
    }

    pub fn cancel_workbuddy_login(&self, session: &str) -> anyhow::Result<bool> {
        let id = Uuid::parse_str(session).map_err(|_| anyhow::anyhow!("invalid login session"))?;
        let wiring = self
            .workbuddy_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("WorkBuddy login is not wired"))?;
        Ok(wiring.logins.cancel(&id, Timestamp::now()))
    }

    /// Persist a key's model-list snapshot. The add-account flow already holds
    /// the freshly validated list (from [`Self::validate_key`]) and stores it
    /// right after the key row exists, without a second upstream probe. Returns
    /// false when no such key row exists.
    pub async fn save_key_models(
        &self,
        key_id: i64,
        models: &[ProbeModel],
    ) -> anyhow::Result<bool> {
        let updated = store::update_key_models(&self.pool, key_id, models).await?;
        // The route cache is the only read path for /v1/models; refresh it so a
        // successful persist is visible immediately. A refresh failure degrades
        // to a warn — the next admin write retries it.
        if updated && let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(key_id, error = %format!("{error:#}"), "route cache refresh after model snapshot failed");
        }
        Ok(updated)
    }

    /// Find-or-create a Kiro key from an operator-supplied OAuth bundle, but
    /// only after that candidate proves usable against the Kiro model
    /// catalogue.
    ///
    /// The probe is deliberately pre-persistence: a failed probe leaves any
    /// existing key's credential and model snapshot untouched and creates no
    /// row. A stale candidate access token is refreshed in memory through the
    /// shared [`crate::upstream::KiroTokens`] lifecycle (no DB write), and the
    /// refreshed bundle — not the submitted one — is stored once the catalogue
    /// answers. That catalogue response is also the key's model snapshot (stored
    /// best-effort: a snapshot-write failure never undoes a proven credential),
    /// so the already-probed credential is not sent upstream a second time.
    ///
    /// Returns `(key_id, created)` like [`store::upsert_kiro_key_by_label`].
    /// `group_ids`, when given, are added to the key's memberships in the
    /// same transaction (never removed); an unknown id fails the whole write.
    pub async fn upsert_kiro_key(
        &self,
        provider_id: i64,
        label: &str,
        oauth: KiroOAuth,
        group_ids: Option<&[i64]>,
        max_concurrency: Option<Option<i32>>,
        proxy_url: Option<Option<&str>>,
    ) -> anyhow::Result<(i64, bool)> {
        if label.is_empty() {
            return Err(
                store::KiroUpsertError::InvalidInput("label must not be empty".to_owned()).into(),
            );
        }
        oauth
            .validate()
            .map_err(|error| store::KiroUpsertError::InvalidInput(format!("{error:#}")))?;
        if let Some(limit) = max_concurrency.flatten()
            && limit <= 0
        {
            return Err(store::KiroUpsertError::InvalidInput(
                "max_concurrency must be positive".to_owned(),
            )
            .into());
        }
        if let Some(Some(url)) = proxy_url
            && crate::upstream::ProxySpec::parse(url).is_err()
        {
            return Err(
                store::KiroUpsertError::InvalidInput("proxy URL is invalid".to_owned()).into(),
            );
        }
        // Both regions become URL hosts (the OIDC token endpoint and the
        // control plane), so the grammar guard dispatch shares applies before
        // any request is built — an unusable region is caller error, not a
        // vendor failure.
        for region in [&oauth.api_region, &oauth.auth_region] {
            if !crate::kiro::valid_region(region) {
                return Err(store::KiroUpsertError::InvalidInput(
                    "Kiro OAuth regions must be AWS region names".to_owned(),
                )
                .into());
            }
        }
        // Reject a missing/mismatched provider before spending a vendor probe.
        // The store repeats both checks under its transaction lock.
        let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
            return Err(store::KiroUpsertError::ProviderNotFound(provider_id).into());
        };
        if provider.protocol != "kiro" {
            return Err(store::KiroUpsertError::ProviderProtocolMismatch(provider_id).into());
        }
        if !crate::kiro::kas_endpoint_matches(&provider.base_url, &oauth.api_region) {
            return Err(store::KiroUpsertError::InvalidInput(
                "Kiro provider endpoint does not match the OAuth API region".to_owned(),
            )
            .into());
        }
        if let Some(group_ids) = group_ids
            && !store::key_groups_exist(&self.pool, group_ids).await?
        {
            return Err(store::KiroUpsertError::InvalidInput("unknown group id".to_owned()).into());
        }
        let expectation = store::kiro_upsert_expectation(&self.pool, provider_id, label).await?;
        let Some(tokens) = &self.kiro_tokens else {
            // Without the live manager there is no bearer to reuse, and minting
            // a second cache would race dispatch's refresh-token rotation.
            anyhow::bail!("Kiro 模型列表需要已接线的 token 管理器")
        };
        let import_proxy = crate::upstream::ProxySpec::from_stored(proxy_url.flatten(), 0);
        let candidate = tokens
            .candidate_for_probe(oauth, provider.dns, import_proxy.as_ref())
            .await
            .map_err(|error| ProbeError::Kiro(error.into()))?;
        let models = probe::fetch_kiro_models(
            tokens.transport(),
            &candidate.call,
            provider.dns,
            import_proxy.as_ref(),
        )
        .await
        .map_err(ProbeError::Kiro)?;
        let candidate_oauth = candidate.oauth;
        let (key_id, created) = store::upsert_kiro_key_by_label(
            &self.pool,
            provider_id,
            label,
            &candidate_oauth,
            &expectation,
            max_concurrency,
            group_ids,
        )
        .await?;
        // Three-state: absent leaves the row alone, a URL replaces it, and
        // `null` (Some(None)) clears it. The URL was validated above, before
        // the credential probe and the key write; a late DB failure degrades to
        // a warning because the key is already committed.
        if let Some(patch) = kiro_proxy_change(proxy_url)
            && let Err(error) =
                store::patch_provider_key(&self.pool, provider_id, key_id, patch).await
        {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "Kiro key was created, but storing its proxy failed"
            );
        }
        // The catalogue answer also becomes the key's model snapshot. That is a
        // second write, so its failure must not fail an import whose credential
        // is already proven and adopted: losing the snapshot only defers the
        // derived /v1/models attributes until the next successful probe — the
        // same degradation `list_key_models` accepts.
        let models_saved =
            store::update_key_models_for_oauth(&self.pool, key_id, &candidate_oauth, &models).await;
        tokens
            .adopt_persisted(&self.pool, provider_id, key_id, candidate_oauth)
            .await;
        if let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(key_id, error = %format!("{error:#}"), "route cache refresh after Kiro key upsert failed");
        }
        match models_saved {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                key_id,
                "Kiro key row vanished before its model snapshot could be stored"
            ),
            Err(error) => tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "Kiro model snapshot was not stored after a successful credential probe"
            ),
        }
        Ok((key_id, created))
    }

    /// Import an Antigravity Tools refresh token synchronously. The token is
    /// proven before the row is created or replaced: refresh, user-info and
    /// Cloud Code project initialization all use the same explicit proxy.
    pub async fn import_antigravity(
        &self,
        provider_id: i64,
        body: AntigravityImportRequest,
    ) -> Result<AntigravityImportResult, AntigravityImportError> {
        let AntigravityImportRequest {
            label,
            refresh_token,
            client_kind,
            key_id,
            group_ids,
            max_concurrency,
            proxy_url,
        } = body;
        let label = label.trim();
        let refresh_token = refresh_token.as_str();
        let client_kind = client_kind.unwrap_or(ClientKind::Personal);
        let group_ids = group_ids.as_slice();
        let proxy_url = proxy_url.as_deref();
        if let Err(error) = crate::antigravity::validate_refresh_token(refresh_token) {
            tracing::warn!(error = %error, "Antigravity refresh-token import rejected");
            return Err(AntigravityImportError::InvalidRefreshToken);
        }
        let Some(provider) = store::get_provider(&self.pool, provider_id)
            .await
            .map_err(AntigravityImportError::internal)?
        else {
            return Err(AntigravityImportError::ProviderNotFound);
        };
        if provider.name != "antigravity" || provider.protocol != "gemini" {
            return Err(AntigravityImportError::NotAntigravityProvider);
        }
        if max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(AntigravityImportError::InvalidConcurrency);
        }
        if let Some(url) = proxy_url
            && crate::upstream::ProxySpec::parse(url).is_err()
        {
            return Err(AntigravityImportError::InvalidProxy);
        }

        let existing = if let Some(key_id) = key_id {
            let Some(row) = store::list_keys_by_ids(&self.pool, &[key_id])
                .await
                .map_err(AntigravityImportError::internal)?
                .into_iter()
                .next()
            else {
                return Err(AntigravityImportError::KeyNotFound);
            };
            if row.provider_id != provider_id
                || row.auth_kind != AuthKind::AntigravityOauth.as_str()
            {
                return Err(AntigravityImportError::KeyNotFound);
            }
            Some(row)
        } else {
            let label = label.trim();
            if label.is_empty() {
                return Err(AntigravityImportError::InvalidLabel);
            }
            if !store::key_groups_exist(&self.pool, group_ids)
                .await
                .map_err(AntigravityImportError::internal)?
            {
                return Err(AntigravityImportError::UnknownGroup);
            }
            None
        };
        let stored_proxy = existing.as_ref().and_then(|row| row.proxy_url.as_deref());
        let egress_proxy_url = proxy_url.or(stored_proxy);
        let egress_proxy =
            crate::upstream::ProxySpec::from_stored(egress_proxy_url, key_id.unwrap_or(0));
        let auth_client = antigravity_auth::Client::new(Arc::new(self.transport.clone()));
        let tokens = auth_client
            .refresh(
                refresh_token,
                client_kind,
                egress_proxy.as_ref(),
                Timestamp::now(),
            )
            .await
            .map_err(|error| {
                tracing::warn!(%error, "Antigravity refresh-token exchange failed");
                AntigravityImportError::AuthenticationFailed
            })?;
        let user = auth_client
            .user_info(&tokens.access_token, egress_proxy.as_ref())
            .await
            .map_err(|error| {
                tracing::warn!(%error, "Antigravity user-info lookup failed");
                AntigravityImportError::AuthenticationFailed
            })?;
        let cloud_code =
            crate::antigravity::cloudcode::CloudCode::new(Arc::new(self.transport.clone()));
        let project = cloud_code
            .load_code_assist(
                &tokens.access_token,
                crate::upstream::Dns::Overseas,
                egress_proxy.as_ref(),
            )
            .await
            .map_err(|error| {
                tracing::warn!(%error, "Antigravity Cloud Code project initialization failed");
                AntigravityImportError::InitializationFailed
            })?;
        let Some(project_id) = project.id.filter(|id| !id.trim().is_empty()) else {
            return Err(AntigravityImportError::InitializationFailed);
        };
        let bundle = AntigravityOAuth {
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            expires_at: tokens.expires_at,
            client_kind,
            email: user.email,
            project_id,
            tier: project.tier,
        };
        bundle
            .validate()
            .map_err(|_| AntigravityImportError::InitializationFailed)?;

        let (key_id, created) = match existing {
            None => {
                let id = store::insert_antigravity_provider_key_with_groups(
                    &self.pool,
                    provider_id,
                    label.trim(),
                    bundle.clone(),
                    max_concurrency,
                    proxy_url,
                    group_ids,
                )
                .await
                .map_err(|error| {
                    if let Some(taken) = error.downcast_ref::<store::LabelTaken>() {
                        AntigravityImportError::LabelConflict(taken.label.clone())
                    } else {
                        AntigravityImportError::internal(error)
                    }
                })?;
                (id, true)
            }
            Some(row) => {
                let id = row.id;
                let mut expected = row
                    .antigravity_oauth()
                    .ok_or(AntigravityImportError::KeyNotFound)?;
                let mut replaced = false;
                for attempt in 0..LOGIN_CAS_ATTEMPTS {
                    if store::replace_antigravity_oauth(&self.pool, id, &expected, &bundle)
                        .await
                        .map_err(AntigravityImportError::internal)?
                    {
                        replaced = true;
                        break;
                    }
                    if attempt + 1 < LOGIN_CAS_ATTEMPTS {
                        expected = store::antigravity_oauth(&self.pool, id)
                            .await
                            .map_err(AntigravityImportError::internal)?
                            .ok_or(AntigravityImportError::KeyNotFound)?;
                    }
                }
                if !replaced {
                    return Err(AntigravityImportError::ConcurrentUpdate);
                }
                if let Some(proxy_url) = proxy_url {
                    store::patch_provider_key(
                        &self.pool,
                        provider_id,
                        id,
                        store::KeyPatch {
                            proxy_url: Some(Some(proxy_url)),
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(AntigravityImportError::internal)?;
                }
                (id, false)
            }
        };

        let mut probe_refreshed_route_cache = false;
        if let Some(tokens) = &self.antigravity_tokens {
            tokens.adopt(key_id, bundle.clone());
            if let Err(error) = self.list_key_models(key_id).await {
                tracing::warn!(key_id, error = %format!("{error:#}"), "Antigravity model probe after import failed");
            } else {
                probe_refreshed_route_cache = true;
            }
        } else {
            tracing::warn!(
                key_id,
                "Antigravity token manager is not wired after import"
            );
        }
        if !probe_refreshed_route_cache && let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(key_id, error = %format!("{error:#}"), "route cache refresh after Antigravity import failed");
        }
        self.activity.quota_refreshed();
        Ok(AntigravityImportResult {
            key_id,
            created,
            email: bundle.email,
            plan_type: bundle.tier,
        })
    }

    /// Start one OpenCode Console device login; the browser half comes back
    /// here and the rest of the handshake continues in the background.
    ///
    /// Every check runs before the console is dialed, so a rejected request
    /// leaves no session behind: the provider must be an OpenCode gateway on an
    /// inference protocol, `group_ids` must name existing groups, and `label`
    /// must be free (a taken label is a conflict, not an overwrite). For a
    /// re-login (`key_id`) the row must exist and already be an
    /// `opencode_oauth` account, whose label and memberships stay untouched.
    ///
    /// The poller is spawned here and owns everything after this call — the
    /// session, the account it creates or replaces, and its verdict — because a
    /// login outlives the HTTP request that started it. Its state therefore
    /// lives in the shared registry ([`login::OpencodeLogins`]), not in this
    /// call.
    pub async fn start_opencode_login(
        &self,
        provider_id: i64,
        label: &str,
        key_id: Option<i64>,
        group_ids: &[i64],
        max_concurrency: Option<i32>,
        proxy_url: Option<&str>,
    ) -> Result<OpencodeLoginStarted, OpencodeLoginError> {
        let wiring = self.opencode_login()?;
        let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
            return Err(OpencodeLoginError::ProviderNotFound(provider_id));
        };
        ensure_opencode_provider(&provider)?;
        if max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(OpencodeLoginError::Invalid(
                "max_concurrency must be positive".to_owned(),
            ));
        }
        let keys = store::list_provider_keys(&self.pool, provider_id).await?;
        let (label, key_id, group_ids, egress_url, persist_url) = match key_id {
            Some(key_id) => {
                let Some(existing) = keys.iter().find(|row| row.id == key_id) else {
                    return Err(OpencodeLoginError::KeyNotFound(key_id));
                };
                if existing.auth_kind != AuthKind::OpencodeOauth.as_str() {
                    return Err(OpencodeLoginError::KeyNotFound(key_id));
                }
                // A re-login replaces the credential of an account that already
                // exists and is configured: the key editor's PATCH owns its
                // label and memberships, so the login neither reads nor rewrites
                // them. The stored proxy is reused for egress only.
                let choice = resolve_login_proxy(proxy_url, existing.proxy_url.as_deref());
                (
                    existing.label.clone(),
                    Some(key_id),
                    Vec::new(),
                    choice.egress_url.map(str::to_owned),
                    choice.persist_url.map(str::to_owned),
                )
            }
            None => {
                let label = label.trim();
                if label.is_empty() {
                    return Err(OpencodeLoginError::Invalid(
                        "label must not be empty".to_owned(),
                    ));
                }
                if keys.iter().any(|row| row.label == label) {
                    return Err(OpencodeLoginError::LabelConflict(label.to_owned()));
                }
                if !store::key_groups_exist(&self.pool, group_ids).await? {
                    return Err(OpencodeLoginError::Invalid("unknown group id".to_owned()));
                }
                (
                    label.to_owned(),
                    None,
                    group_ids.to_vec(),
                    proxy_url.map(str::to_owned),
                    proxy_url.map(str::to_owned),
                )
            }
        };
        let login_proxy =
            crate::upstream::ProxySpec::from_stored(egress_url.as_deref(), key_id.unwrap_or(0));
        let code = wiring
            .client
            .device_code(auth::DEFAULT_SERVER, login_proxy.as_ref())
            .await
            .context("starting an OpenCode device login")?;
        let auth::DeviceCode {
            device_code,
            user_code,
            verification_url,
            expires_in,
            interval,
        } = code;
        // The console's lifetime is trusted for the answer but bounded for the
        // session: a bogus `expires_in` must not park a session in the registry
        // (and a poller) for the life of the process.
        let lifetime = i64::try_from(expires_in)
            .unwrap_or(i64::MAX)
            .min(LOGIN_MAX_LIFETIME_SECS);
        let now = Timestamp::now();
        let session = login::Session::new(
            device_code,
            now + jiff::SignedDuration::from_secs(lifetime),
            key_id,
        );
        let (id, session) = wiring.logins.insert(session, now);
        let poll = LoginPoll {
            session,
            client: Arc::clone(&wiring.client),
            provider,
            label,
            group_ids,
            max_concurrency,
            interval,
            proxy_url: persist_url,
            egress_proxy_url: egress_url,
        };
        tokio::spawn(self.clone().drive_opencode_login(poll));
        Ok(OpencodeLoginStarted {
            session: id.to_string(),
            user_code,
            verification_url,
            expires_in,
            interval,
        })
    }

    /// Drive one started login to its verdict: wait `interval`, trade the
    /// device code, back off on `slow_down`, give up at the deadline, and on
    /// `Ready` commit the account and land the session.
    ///
    /// A transient console failure (unreachable, 5xx, 429) only skips a round:
    /// the grant still lives, and a DNS blip must not kill a login the human is
    /// completing. The deadline ends it either way.
    async fn drive_opencode_login(self, poll: LoginPoll) {
        let LoginPoll {
            session,
            client,
            provider,
            label,
            group_ids,
            max_concurrency,
            interval,
            proxy_url,
            egress_proxy_url,
        } = poll;
        let login_proxy = crate::upstream::ProxySpec::from_stored(egress_proxy_url.as_deref(), 0);
        let proxy = login_proxy.as_ref();
        let mut wait = std::time::Duration::from_secs(interval.max(LOGIN_MIN_INTERVAL_SECS));
        loop {
            tokio::time::sleep(wait).await;
            // Cancelled between ticks: the cancel already wrote the verdict.
            if session.is_terminal() {
                return;
            }
            let now = Timestamp::now();
            if now >= session.expires_at() {
                session.finish(SessionState::Expired, now);
                return;
            }
            match client
                .poll_device_token(auth::DEFAULT_SERVER, session.device_code(), proxy)
                .await
            {
                Ok(TokenGrant::Pending) => {}
                Ok(TokenGrant::SlowDown) => {
                    wait = std::time::Duration::from_secs(
                        wait.as_secs().saturating_add(LOGIN_SLOW_DOWN_STEP_SECS),
                    );
                }
                Ok(TokenGrant::Expired) => {
                    session.finish(SessionState::Expired, Timestamp::now());
                    return;
                }
                Ok(TokenGrant::Ready(token)) => {
                    // The poll's own round trip may have outlived the grant: a
                    // session the registry (or this loop's next round) will
                    // report `expired` must not leave a key behind. Re-check
                    // before committing and drop the grant when it lost the
                    // race; the token itself never reaches a log line.
                    let approved_at = Timestamp::now();
                    if approved_at >= session.expires_at() {
                        tracing::warn!(
                            provider = %provider.name,
                            key_id = ?session.key_id(),
                            "OpenCode login was approved after its grant deadline; discarding the issued grant"
                        );
                        session.finish(SessionState::Expired, approved_at);
                        return;
                    }
                    let verdict = match self
                        .finish_opencode_login(
                            &LoginCommitFields {
                                provider: &provider,
                                label: &label,
                                key_id: session.key_id(),
                                group_ids: &group_ids,
                                max_concurrency,
                                proxy,
                            },
                            token,
                        )
                        .await
                    {
                        Ok(key_id) => {
                            if let Some(url) = proxy_url.as_deref()
                                && let Err(error) = store::patch_provider_key(
                                    &self.pool,
                                    provider.id,
                                    key_id,
                                    store::KeyPatch {
                                        proxy_url: Some(Some(url)),
                                        ..Default::default()
                                    },
                                )
                                .await
                            {
                                tracing::warn!(
                                    key_id,
                                    error = %format!("{error:#}"),
                                    "OpenCode login key was created, but storing its proxy failed"
                                );
                            }
                            SessionState::Succeeded { key_id }
                        }
                        Err(error) => {
                            tracing::warn!(
                                provider = %provider.name,
                                error = %format!("{error:#}"),
                                "OpenCode account login could not be committed"
                            );
                            // The session state is GUI text, so it carries a
                            // fixed message: a store error's DETAIL can quote
                            // the row (tokens included).
                            SessionState::Failed {
                                message: login_failure_message(&error),
                            }
                        }
                    };
                    session.finish(verdict, Timestamp::now());
                    return;
                }
                Err(error) if is_transient_poll_failure(&error) => {
                    tracing::warn!(
                        %error,
                        "OpenCode device poll failed transiently; retrying until the grant expires"
                    );
                }
                Err(error) => {
                    session.finish(
                        SessionState::Failed {
                            message: error.to_string(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
            }
        }
    }

    /// Commit one approved login: read the account's display identity from the
    /// console (best effort — decoration only), build and validate the bundle,
    /// persist it, probe the model catalogue, adopt the bundle into the bearer
    /// cache and refresh the route cache. Returns the account key id.
    ///
    /// Only persistence can fail the login. A missing display email, an
    /// unreachable catalogue or a failed cache refresh degrade to warnings: the
    /// credential is already committed, and the first dispatch refreshes what
    /// this step missed.
    async fn finish_opencode_login(
        &self,
        fields: &LoginCommitFields<'_>,
        token: auth::ReadyToken,
    ) -> anyhow::Result<i64> {
        let LoginCommitFields {
            provider,
            label,
            key_id,
            group_ids,
            max_concurrency,
            proxy,
        } = *fields;
        let wiring = self.opencode_login()?;
        let expires_at = token.expires_at(Timestamp::now());
        let auth::ReadyToken {
            access_token,
            refresh_token,
            org_id,
            ..
        } = token;
        let email = match wiring
            .client
            .fetch_account(auth::DEFAULT_SERVER, &access_token, proxy)
            .await
        {
            Ok(account) => Some(account.email),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "OpenCode account lookup failed after login; storing the account without an email"
                );
                None
            }
        };
        let org_name = match wiring
            .client
            .fetch_organizations(auth::DEFAULT_SERVER, &access_token, proxy)
            .await
        {
            Ok(organizations) => org_id.as_deref().and_then(|org_id| {
                organizations
                    .iter()
                    .find(|org| org.id == org_id)
                    .map(|org| org.name.clone())
            }),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "OpenCode organization lookup failed after login; storing the account without an organization name"
                );
                None
            }
        };
        let bundle = OpencodeOAuth {
            access_token,
            refresh_token,
            expires_at,
            server: auth::DEFAULT_SERVER.to_owned(),
            org_id,
            org_name,
            email,
        };
        bundle.validate()?;
        let key_id = match key_id {
            Some(key_id) => {
                self.replace_opencode_bundle(key_id, &bundle).await?;
                key_id
            }
            None => {
                self.insert_opencode_bundle(provider, label, group_ids, max_concurrency, &bundle)
                    .await?
            }
        };
        // The credential is committed: everything below is best effort, and the
        // new bearer is the one just minted, so the catalogue probe runs before
        // the cache adoption (which consumes the bundle).
        match probe::fetch_models(
            &provider.base_url,
            &provider.protocol,
            &provider.auth_scheme,
            &probe::ProbeCredentials {
                api_key: &bundle.access_token,
                org_id: bundle.org_id.as_deref(),
            },
            &self.transport,
            provider.dns,
            proxy,
        )
        .await
        {
            Ok(models) => {
                if let Err(error) = store::update_key_models(&self.pool, key_id, &models).await {
                    tracing::warn!(
                        key_id,
                        error = %format!("{error:#}"),
                        "model snapshot persistence failed after a successful OpenCode login"
                    );
                }
            }
            Err(error) => tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "model probe failed after a successful OpenCode login; the key keeps its old snapshot"
            ),
        }
        match &self.opencode_tokens {
            Some(tokens) => {
                tokens.adopt(key_id, bundle);
            }
            None => tracing::warn!(
                key_id,
                "OpenCode token manager is not wired; the first dispatch will read the row instead of this cache"
            ),
        }
        if let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "route cache refresh after an OpenCode login failed"
            );
        }
        // The account list changed: the same signal a quota round sends, so an
        // open GUI re-reads its account cards instead of waiting for the poll.
        self.activity.quota_refreshed();
        Ok(key_id)
    }

    /// Create the account key a fresh login lands on, attaching the form's
    /// group memberships the way the Kiro import attaches them.
    async fn insert_opencode_bundle(
        &self,
        provider: &store::ProviderRow,
        label: &str,
        group_ids: &[i64],
        max_concurrency: Option<i32>,
        bundle: &OpencodeOAuth,
    ) -> anyhow::Result<i64> {
        // One clone for the row: the caller still needs the bundle for the
        // catalogue probe and the cache adoption, and this path runs once per
        // manual login rather than per request.
        let key_id = store::insert_opencode_provider_key(
            &self.pool,
            provider.id,
            label,
            bundle.clone(),
            max_concurrency,
            None,
            None,
        )
        .await?;
        if !group_ids.is_empty() {
            // The insert and the memberships are two statements (the public
            // store surface attaches groups through the key PATCH), so a race
            // with a group delete can leave the row without them. The key row is
            // already committed, though: failing the login here would report a
            // dead account that exists, so the memberships degrade to a warning
            // and the key editor owns attaching them.
            if let Err(error) = store::patch_provider_key(
                &self.pool,
                provider.id,
                key_id,
                store::KeyPatch {
                    group_ids: Some(group_ids),
                    ..Default::default()
                },
            )
            .await
            {
                tracing::warn!(
                    key_id,
                    provider = provider.id,
                    groups = group_ids.len(),
                    error = %format!("{error:#}"),
                    "OpenCode account key was created, but attaching its groups failed; attach them from the key editor"
                );
            }
        }
        Ok(key_id)
    }

    /// Write a re-login's bundle over the pinned row with one retry when a
    /// concurrent writer (a dispatch-time refresh of the same account) wins the
    /// compare-and-swap: the retry rereads the row it lost to, so the second
    /// attempt is still compared against the current bundle.
    async fn replace_opencode_bundle(
        &self,
        key_id: i64,
        bundle: &OpencodeOAuth,
    ) -> anyhow::Result<()> {
        for _ in 0..LOGIN_CAS_ATTEMPTS {
            let Some(stored) = store::opencode_oauth(&self.pool, key_id).await? else {
                anyhow::bail!(
                    "account key {key_id} no longer exists or is no longer an OpenCode account"
                );
            };
            if store::replace_opencode_oauth(&self.pool, key_id, &stored, bundle).await? {
                return Ok(());
            }
            tracing::warn!(
                key_id,
                "OpenCode login write lost the compare-and-swap; rereading the row"
            );
        }
        anyhow::bail!(
            "account key {key_id} was rewritten concurrently, so the login's bundle was not stored"
        )
    }

    /// One login's current state; `Ok(None)` when the id is unknown (never
    /// issued, or pruned after its verdict aged out). A login past its deadline
    /// is marked `Expired` here, so a status read never reports `waiting` for a
    /// grant that can no longer be approved.
    pub fn opencode_login_status(&self, session: &str) -> anyhow::Result<Option<SessionState>> {
        let wiring = self.opencode_login()?;
        let id: Uuid = match session.parse() {
            Ok(id) => id,
            Err(_) => return Ok(None),
        };
        let now = Timestamp::now();
        let Some(session) = wiring.logins.get(&id, now) else {
            return Ok(None);
        };
        let state = session.state();
        if state == SessionState::Waiting && now >= session.expires_at() {
            session.finish(SessionState::Expired, now);
            return Ok(Some(SessionState::Expired));
        }
        Ok(Some(state))
    }

    /// Cancel a waiting login; `Ok(false)` when the id is unknown or the login
    /// already has a verdict (a finished login is not cancellable, and the
    /// admin API answers 404 for both).
    pub fn cancel_opencode_login(&self, session: &str) -> anyhow::Result<bool> {
        let wiring = self.opencode_login()?;
        let id: Uuid = match session.parse() {
            Ok(id) => id,
            Err(_) => return Ok(false),
        };
        Ok(wiring.logins.cancel(&id, Timestamp::now()))
    }

    /// The wired login dependencies, or a configuration error: every login
    /// endpoint fails closed when the surface was built without them.
    fn opencode_login(&self) -> anyhow::Result<&OpencodeLogin> {
        self.opencode_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("OpenCode 登录需要已接线的 console 客户端与会话注册表"))
    }

    /// Start an OpenAI Codex device login. A fresh login creates an account on
    /// `provider_id`; a re-login replaces the credential of an existing
    /// `openai_oauth` key and leaves its label, groups and cap alone.
    ///
    /// Every check runs before the issuer is dialed, so a rejected request leaves
    /// no session behind. The poller is spawned here and owns everything after
    /// this call, because a login outlives the HTTP request that started it.
    pub async fn start_openai_login(
        &self,
        target: OpenaiLoginTarget,
    ) -> Result<OpenaiLoginStarted, OpenaiLoginError> {
        let wiring = self.openai_login()?;
        let (provider, label, key_id, group_ids, max_concurrency, proxy_url, egress_url) =
            match target {
                OpenaiLoginTarget::Relogin { key_id, proxy_url } => {
                    let existing = store::list_keys_by_ids(&self.pool, &[key_id]).await?;
                    let Some(existing) = existing
                        .into_iter()
                        .find(|row| row.auth_kind == AuthKind::OpenaiOauth.as_str())
                    else {
                        return Err(OpenaiLoginError::KeyNotFound(key_id));
                    };
                    let Some(provider) =
                        store::get_provider(&self.pool, existing.provider_id).await?
                    else {
                        return Err(OpenaiLoginError::ProviderNotFound(existing.provider_id));
                    };
                    let egress_url =
                        resolve_login_proxy(proxy_url.as_deref(), existing.proxy_url.as_deref())
                            .egress_url
                            .map(str::to_owned);
                    (
                        provider,
                        existing.label,
                        Some(key_id),
                        Vec::new(),
                        None,
                        proxy_url,
                        egress_url,
                    )
                }
                OpenaiLoginTarget::New {
                    provider_id,
                    label,
                    group_ids,
                    max_concurrency,
                    proxy_url,
                } => {
                    let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
                        return Err(OpenaiLoginError::ProviderNotFound(provider_id));
                    };
                    let keys = store::list_provider_keys(&self.pool, provider_id).await?;
                    if keys.iter().any(|row| row.label == label) {
                        return Err(OpenaiLoginError::LabelConflict(label));
                    }
                    if !store::key_groups_exist(&self.pool, &group_ids).await? {
                        return Err(OpenaiLoginError::Invalid("unknown group id".to_owned()));
                    }
                    let egress_url = proxy_url.clone();
                    (
                        provider,
                        label,
                        None,
                        group_ids,
                        max_concurrency,
                        proxy_url,
                        egress_url,
                    )
                }
            };
        ensure_openai_provider(&provider)?;
        let login_proxy =
            crate::upstream::ProxySpec::from_stored(egress_url.as_deref(), key_id.unwrap_or(0));
        let grant = wiring
            .client
            .start_device(login_proxy.as_ref())
            .await
            .context("starting an OpenAI device login")?;
        let openai_auth::DeviceGrant {
            device_auth_id,
            user_code,
            interval,
        } = grant;
        let now = Timestamp::now();
        let session = openai_login::Session::new(
            device_auth_id,
            user_code.clone(),
            interval,
            now + jiff::SignedDuration::from_secs(OPENAI_LOGIN_LIFETIME_SECS),
            key_id,
        );
        let (id, session) = wiring.logins.insert(session, now);
        let poll = OpenaiLoginPoll {
            session,
            client: Arc::clone(&wiring.client),
            provider,
            label,
            group_ids,
            max_concurrency,
            proxy_url,
            egress_proxy_url: egress_url,
        };
        tokio::spawn(self.clone().drive_openai_login(poll));
        Ok(OpenaiLoginStarted {
            session: id.to_string(),
            user_code,
            verification_url: openai_login::VERIFICATION_URL,
            expires_in: OPENAI_LOGIN_LIFETIME_SECS.unsigned_abs(),
            interval: interval.as_secs(),
        })
    }

    /// Drive one started login to its verdict: wait, ask the issuer whether the
    /// operator approved, and on approval trade the code and commit the account.
    /// What each poll result means is [`decide_poll`]'s call; a transient issuer
    /// failure only skips a round, since the grant still lives.
    async fn drive_openai_login(self, poll: OpenaiLoginPoll) {
        let session = Arc::clone(&poll.session);
        let wait = openai_poll_wait(session.interval());
        let mut polls: u32 = 0;
        let login_proxy =
            crate::upstream::ProxySpec::from_stored(poll.egress_proxy_url.as_deref(), 0);
        let proxy = login_proxy.as_ref();
        loop {
            tokio::time::sleep(wait).await;
            // Cancelled between ticks: the cancel already wrote the verdict.
            if session.is_terminal() {
                return;
            }
            polls += 1;
            let observation = match poll
                .client
                .poll_device(session.device_auth_id(), session.user_code(), proxy)
                .await
            {
                Ok(openai_auth::PollVerdict::Pending) => PollObservation::Pending,
                Ok(openai_auth::PollVerdict::Approved(approval)) => {
                    // The poll's own round trip may have outlived the grant: a
                    // session the registry will report `expired` must not leave
                    // a key behind.
                    let approved_at = Timestamp::now();
                    if approved_at >= session.expires_at() {
                        tracing::warn!(
                            provider = %poll.provider.name,
                            key_id = ?session.key_id(),
                            "OpenAI login was approved after its grant deadline; discarding the approval"
                        );
                        session.finish(openai_login::SessionState::Expired, approved_at);
                        return;
                    }
                    let verdict = self.finish_openai_login(&poll, approval).await;
                    session.finish(verdict, Timestamp::now());
                    return;
                }
                Err(error) => {
                    tracing::warn!(%error, "OpenAI device poll failed");
                    observe_openai_failure(&error)
                }
            };
            match decide_poll(observation, Timestamp::now(), session.expires_at(), polls) {
                PollDecision::Continue => {}
                PollDecision::Expire => {
                    session.finish(openai_login::SessionState::Expired, Timestamp::now());
                    return;
                }
                PollDecision::Fail(message) => {
                    session.finish(
                        openai_login::SessionState::Failed {
                            message: message.to_owned(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
            }
        }
    }

    /// Commit one approved login and return its verdict: trade the approval
    /// for tokens, build the bundle, persist it, install it in the bearer
    /// cache, probe the model catalogue and refresh the route cache.
    ///
    /// Only the exchange and persistence can fail the login. A failed catalogue
    /// probe or cache refresh degrades to a warning: the credential is already
    /// committed and the first dispatch refreshes what this step missed. Every
    /// failure text is fixed; details go to the log (no token among them).
    async fn finish_openai_login(
        &self,
        poll: &OpenaiLoginPoll,
        approval: openai_auth::DeviceApproval,
    ) -> openai_login::SessionState {
        let provider = &poll.provider;
        let failed = |message: &str| openai_login::SessionState::Failed {
            message: message.to_owned(),
        };
        let exchange_proxy =
            crate::upstream::ProxySpec::from_stored(poll.egress_proxy_url.as_deref(), 0);
        let tokens = match poll
            .client
            .exchange_code(&approval, Timestamp::now(), exchange_proxy.as_ref())
            .await
        {
            Ok(tokens) => tokens,
            Err(error) => {
                tracing::warn!(provider = %provider.name, %error, "OpenAI code exchange failed");
                return failed(openai_exchange_failure_message(&error));
            }
        };
        let bundle = match tokens.into_bundle() {
            Ok(bundle) => bundle,
            Err(error) => {
                tracing::warn!(provider = %provider.name, %error, "OpenAI login produced no usable bundle");
                return failed(OPENAI_LOGIN_NO_WORKSPACE_MESSAGE);
            }
        };
        // Cancelled while the code exchange was in flight: no key may appear.
        if poll.session.is_terminal() {
            return poll.session.state();
        }
        let (email, plan_type) = (bundle.email.clone(), bundle.plan_type.clone());
        let key_id = match self.commit_openai_bundle(poll, &bundle).await {
            Ok(key_id) => key_id,
            Err(error) => {
                tracing::warn!(
                    provider = %provider.name,
                    error = %format!("{error:#}"),
                    "OpenAI account login could not be committed"
                );
                return failed(&openai_commit_failure_message(&error));
            }
        };
        // A supplied proxy is persisted once the key exists; on a re-login an
        // absent proxy leaves the row's existing proxy untouched (reuse).
        if let Some(url) = poll.proxy_url.as_deref()
            && let Err(error) = store::patch_provider_key(
                &self.pool,
                provider.id,
                key_id,
                store::KeyPatch {
                    proxy_url: Some(Some(url)),
                    ..Default::default()
                },
            )
            .await
        {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "OpenAI login key was created, but storing its proxy failed"
            );
        }
        // The credential is committed: everything below is best effort.
        if let Some(tokens) = &self.openai_tokens {
            let bearer = tokens.adopt(key_id, bundle);
            let result = match self.codex_version.as_ref() {
                Some(version) => {
                    probe::fetch_openai_codex_models(
                        key_id,
                        &bearer,
                        &self.transport,
                        provider.dns,
                        exchange_proxy.as_ref(),
                        version,
                    )
                    .await
                }
                None => Err(anyhow::anyhow!("OpenAI Codex version state is not wired")),
            };
            match result {
                Ok(models) => {
                    if let Err(error) = store::update_key_models(&self.pool, key_id, &models).await
                    {
                        tracing::warn!(
                            key_id,
                            error = %format!("{error:#}"),
                            "model snapshot persistence failed after a successful OpenAI login"
                        );
                    }
                }
                Err(error) => tracing::warn!(
                    key_id,
                    error = %format!("{error:#}"),
                    "model probe failed after a successful OpenAI login; the key keeps its old snapshot"
                ),
            }
        } else {
            tracing::warn!(
                key_id,
                "OpenAI token manager is not wired; the first dispatch will read the row instead of this cache"
            );
        }
        if let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "route cache refresh after an OpenAI login failed"
            );
        }
        // The account list changed: an open GUI re-reads its account cards.
        self.activity.quota_refreshed();
        openai_login::SessionState::Succeeded {
            key_id,
            email,
            plan_type,
        }
    }

    /// Write the bundle: a new key row (with the form's group memberships) or
    /// the pinned row of a re-login. Returns the account key id.
    async fn commit_openai_bundle(
        &self,
        poll: &OpenaiLoginPoll,
        bundle: &OpenaiOAuth,
    ) -> anyhow::Result<i64> {
        let provider = &poll.provider;
        let group_ids = poll.group_ids.as_slice();
        if let Some(key_id) = poll.session.key_id() {
            self.replace_openai_bundle(key_id, bundle).await?;
            return Ok(key_id);
        }
        // One clone for the row: the caller still needs the bundle for the
        // cache adoption, and this runs once per manual login.
        let key_id = store::insert_openai_provider_key(
            &self.pool,
            provider.id,
            &poll.label,
            bundle.clone(),
            poll.max_concurrency,
            None,
            None,
        )
        .await?;
        if !group_ids.is_empty()
            && let Err(error) = store::patch_provider_key(
                &self.pool,
                provider.id,
                key_id,
                store::KeyPatch {
                    group_ids: Some(group_ids),
                    ..Default::default()
                },
            )
            .await
        {
            // The key row is committed: failing the login would report a dead
            // account that exists, so the memberships degrade to a warning.
            tracing::warn!(
                key_id,
                provider = provider.id,
                groups = group_ids.len(),
                error = %format!("{error:#}"),
                "OpenAI account key was created, but attaching its groups failed; attach them from the key editor"
            );
        }
        Ok(key_id)
    }

    /// Write a re-login's bundle over the pinned row, retrying once when a
    /// dispatch-time refresh of the same account wins the compare-and-swap.
    async fn replace_openai_bundle(&self, key_id: i64, bundle: &OpenaiOAuth) -> anyhow::Result<()> {
        for _ in 0..OPENAI_LOGIN_CAS_ATTEMPTS {
            let Some(stored) = store::openai_oauth(&self.pool, key_id).await? else {
                anyhow::bail!(
                    "account key {key_id} no longer exists or is no longer an OpenAI account"
                );
            };
            if store::replace_openai_oauth(&self.pool, key_id, &stored, bundle).await? {
                return Ok(());
            }
            tracing::warn!(
                key_id,
                "OpenAI login write lost the compare-and-swap; rereading the row"
            );
        }
        anyhow::bail!(
            "account key {key_id} was rewritten concurrently, so the login's bundle was not stored"
        )
    }

    /// One login's current state; `Ok(None)` when the id is unknown (never
    /// issued, or pruned after its verdict aged out). The registry expires a
    /// waiting login past its deadline on read.
    pub fn openai_login_status(
        &self,
        session: &str,
    ) -> anyhow::Result<Option<openai_login::LoginStatus>> {
        let wiring = self.openai_login()?;
        let Ok(id) = session.parse::<Uuid>() else {
            return Ok(None);
        };
        Ok(wiring
            .logins
            .get(&id, Timestamp::now())
            .map(|session| session.status()))
    }

    /// Cancel a waiting login; `Ok(false)` when the id is unknown or the login
    /// already has a verdict (the admin API answers 404 for both).
    pub fn cancel_openai_login(&self, session: &str) -> anyhow::Result<bool> {
        let wiring = self.openai_login()?;
        let Ok(id) = session.parse::<Uuid>() else {
            return Ok(false);
        };
        Ok(wiring.logins.cancel(&id, Timestamp::now()))
    }

    /// The wired login dependencies, or a configuration error: every login
    /// endpoint fails closed when the surface was built without them.
    fn openai_login(&self) -> anyhow::Result<&OpenaiLogin> {
        self.openai_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("OpenAI 登录需要已接线的 issuer 客户端与会话注册表"))
    }

    /// Start a Cursor browser login for `provider_id` (plan §2.1.2).
    ///
    /// Mints the challenge pair, registers the session, spawns the poller and
    /// returns the URL the operator opens. Same contract as
    /// [`Self::start_opencode_login`] for labels, re-logins (`key_id` must name
    /// an existing `cursor_oauth` row) and groups. Nothing here touches the
    /// local Cursor app's stores (D5): the operator's browser signs in.
    pub async fn start_cursor_login(
        &self,
        provider_id: i64,
        label: &str,
        key_id: Option<i64>,
        group_ids: &[i64],
        max_concurrency: Option<i32>,
        proxy_url: Option<&str>,
    ) -> Result<CursorLoginStarted, CursorLoginError> {
        let wiring = self.cursor_login()?;
        let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
            return Err(CursorLoginError::ProviderNotFound(provider_id));
        };
        ensure_cursor_provider(&provider)?;
        if max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(CursorLoginError::Invalid(
                "max_concurrency must be positive".to_owned(),
            ));
        }
        let keys = store::list_provider_keys(&self.pool, provider_id).await?;
        let (label, key_id, group_ids, egress_url, persist_url) = match key_id {
            Some(key_id) => {
                let Some(existing) = keys.iter().find(|row| row.id == key_id) else {
                    return Err(CursorLoginError::KeyNotFound(key_id));
                };
                if existing.auth_kind != AuthKind::CursorOauth.as_str() {
                    return Err(CursorLoginError::KeyNotFound(key_id));
                }
                let choice = resolve_login_proxy(proxy_url, existing.proxy_url.as_deref());
                (
                    existing.label.clone(),
                    Some(key_id),
                    Vec::new(),
                    choice.egress_url.map(str::to_owned),
                    choice.persist_url.map(str::to_owned),
                )
            }
            None => {
                let label = label.trim();
                if label.is_empty() {
                    return Err(CursorLoginError::Invalid(
                        "label must not be empty".to_owned(),
                    ));
                }
                if keys.iter().any(|row| row.label == label) {
                    return Err(CursorLoginError::LabelConflict(label.to_owned()));
                }
                if !store::key_groups_exist(&self.pool, group_ids).await? {
                    return Err(CursorLoginError::Invalid("unknown group id".to_owned()));
                }
                (
                    label.to_owned(),
                    None,
                    group_ids.to_vec(),
                    proxy_url.map(str::to_owned),
                    proxy_url.map(str::to_owned),
                )
            }
        };
        let challenge = cursor::auth::Challenge::new();
        let login_url = challenge.login_url();
        let now = Timestamp::now();
        let session = cursor::login::Session::new(
            challenge,
            now + jiff::SignedDuration::from_secs(CURSOR_LOGIN_LIFETIME_SECS),
            key_id,
        );
        let (id, session) = wiring.logins.insert(session, now);
        let poll = CursorLoginPoll {
            session,
            client: Arc::clone(&wiring.client),
            provider,
            label,
            group_ids,
            max_concurrency,
            proxy_url: persist_url,
            egress_proxy_url: egress_url,
        };
        tokio::spawn(self.clone().drive_cursor_login(poll));
        Ok(CursorLoginStarted {
            session: id.to_string(),
            login_url,
            expires_in: CURSOR_LOGIN_LIFETIME_SECS.unsigned_abs(),
        })
    }

    /// Drive one started Cursor login to its verdict: poll every 500ms, keep
    /// going on 404 and on transient failures, stop at the deadline, end on a
    /// policy refusal, and on `Ready` commit the account.
    async fn drive_cursor_login(self, poll: CursorLoginPoll) {
        let CursorLoginPoll {
            session,
            client,
            provider,
            label,
            group_ids,
            max_concurrency,
            proxy_url,
            egress_proxy_url,
        } = poll;
        let login_proxy = crate::upstream::ProxySpec::from_stored(egress_proxy_url.as_deref(), 0);
        let proxy = login_proxy.as_ref();
        let wait = std::time::Duration::from_millis(CURSOR_LOGIN_POLL_MS);
        loop {
            tokio::time::sleep(wait).await;
            if session.is_terminal() {
                return;
            }
            let now = Timestamp::now();
            if now >= session.expires_at() {
                session.finish(cursor::login::SessionState::Expired, now);
                return;
            }
            match client.poll(session.challenge(), proxy).await {
                Ok(cursor::auth::PollVerdict::Waiting) => {}
                Ok(cursor::auth::PollVerdict::PolicyRefused) => {
                    tracing::warn!(
                        provider = %provider.name,
                        key_id = ?session.key_id(),
                        "Cursor login was refused by the account's sign-in policy"
                    );
                    session.finish(
                        cursor::login::SessionState::Failed {
                            message: CURSOR_LOGIN_POLICY_MESSAGE.to_owned(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
                Ok(cursor::auth::PollVerdict::Ready(token)) => {
                    let landed_at = Timestamp::now();
                    if landed_at >= session.expires_at() {
                        tracing::warn!(
                            provider = %provider.name,
                            key_id = ?session.key_id(),
                            "Cursor login landed after its deadline; discarding the issued tokens"
                        );
                        session.finish(cursor::login::SessionState::Expired, landed_at);
                        return;
                    }
                    let verdict = match self
                        .finish_cursor_login(
                            &LoginCommitFields {
                                provider: &provider,
                                label: &label,
                                key_id: session.key_id(),
                                group_ids: &group_ids,
                                max_concurrency,
                                proxy,
                            },
                            token,
                        )
                        .await
                    {
                        Ok(landed @ cursor::login::SessionState::Succeeded { key_id, .. }) => {
                            if let Some(url) = proxy_url.as_deref()
                                && let Err(error) = store::patch_provider_key(
                                    &self.pool,
                                    provider.id,
                                    key_id,
                                    store::KeyPatch {
                                        proxy_url: Some(Some(url)),
                                        ..Default::default()
                                    },
                                )
                                .await
                            {
                                tracing::warn!(
                                    key_id,
                                    error = %format!("{error:#}"),
                                    "Cursor login key was created, but storing its proxy failed"
                                );
                            }
                            landed
                        }
                        Ok(landed) => landed,
                        Err(error) => {
                            // Fixed GUI text; the detail (which may quote the
                            // row) goes to the log only.
                            tracing::warn!(
                                provider = %provider.name,
                                error = %format!("{error:#}"),
                                "Cursor account login could not be committed"
                            );
                            cursor::login::SessionState::Failed {
                                message: login_failure_message(&error),
                            }
                        }
                    };
                    session.finish(verdict, Timestamp::now());
                    return;
                }
                Err(error) if error.is_transient() => {
                    tracing::warn!(
                        %error,
                        "Cursor login poll failed transiently; retrying until the deadline"
                    );
                }
                Err(error) => {
                    tracing::warn!(%error, "Cursor login poll failed");
                    session.finish(
                        cursor::login::SessionState::Failed {
                            message: CURSOR_LOGIN_BACKEND_MESSAGE.to_owned(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
            }
        }
    }

    /// Commit one landed login: expiry from the access token's JWT `exp`
    /// (fail closed when unreadable), the account email (best effort), the
    /// bundle validated and persisted (insert, or CAS replace for a re-login),
    /// then the usable-models snapshot, the bearer-cache adoption, the route
    /// cache and the GUI signal — all best effort once the row is committed.
    async fn finish_cursor_login(
        &self,
        fields: &LoginCommitFields<'_>,
        token: cursor::auth::ReadyToken,
    ) -> anyhow::Result<cursor::login::SessionState> {
        let LoginCommitFields {
            provider,
            label,
            key_id,
            group_ids,
            max_concurrency,
            proxy,
        } = *fields;
        let wiring = self.cursor_login()?;
        let cursor::auth::ReadyToken {
            access_token,
            refresh_token,
            team_id,
        } = token;
        let Some(expires_at) = crate::upstream::cursor_tokens::jwt_expiry(&access_token) else {
            anyhow::bail!("the issued Cursor access token carries no readable expiry");
        };
        let email = wiring
            .client
            .email(&access_token, team_id.as_deref(), proxy)
            .await;
        let bundle = CursorOAuth {
            access_token,
            refresh_token,
            expires_at,
            email,
            team_id,
        };
        bundle.validate()?;
        let key_id = match key_id {
            Some(key_id) => {
                self.replace_cursor_bundle(key_id, &bundle).await?;
                key_id
            }
            None => {
                self.insert_cursor_bundle(provider, label, group_ids, max_concurrency, &bundle)
                    .await?
            }
        };
        match &self.cursor_tokens {
            Some(tokens) => {
                let bearer = tokens.adopt(key_id, &bundle);
                match probe::fetch_cursor_models(tokens.transport(), &bearer, provider.dns, proxy)
                    .await
                {
                    Ok(models) => {
                        if let Err(error) =
                            store::update_key_models(&self.pool, key_id, &models).await
                        {
                            tracing::warn!(
                                key_id,
                                error = %format!("{error:#}"),
                                "model snapshot persistence failed after a successful Cursor login"
                            );
                        }
                    }
                    Err(error) => tracing::warn!(
                        key_id,
                        error = %format!("{error:#}"),
                        "model probe failed after a successful Cursor login; the key keeps its old snapshot"
                    ),
                }
            }
            None => tracing::warn!(
                key_id,
                "Cursor token manager is not wired; the first dispatch will read the row instead of this cache"
            ),
        }
        if let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "route cache refresh after a Cursor login failed"
            );
        }
        self.activity.quota_refreshed();
        Ok(cursor::login::SessionState::Succeeded {
            key_id,
            email: bundle.email,
            team_id: bundle.team_id,
        })
    }

    /// Create the account key a fresh Cursor login lands on (`api_key IS
    /// NULL`, the bundle plus email/team on the row), attaching the form's
    /// groups the way [`Self::insert_opencode_bundle`] does.
    async fn insert_cursor_bundle(
        &self,
        provider: &store::ProviderRow,
        label: &str,
        group_ids: &[i64],
        max_concurrency: Option<i32>,
        bundle: &CursorOAuth,
    ) -> anyhow::Result<i64> {
        let key_id = store::insert_cursor_provider_key(
            &self.pool,
            provider.id,
            label,
            bundle.clone(),
            max_concurrency,
            None,
            None,
        )
        .await?;
        if !group_ids.is_empty()
            && let Err(error) = store::patch_provider_key(
                &self.pool,
                provider.id,
                key_id,
                store::KeyPatch {
                    group_ids: Some(group_ids),
                    ..Default::default()
                },
            )
            .await
        {
            tracing::warn!(
                key_id,
                provider = provider.id,
                groups = group_ids.len(),
                error = %format!("{error:#}"),
                "Cursor account key was created, but attaching its groups failed; attach them from the key editor"
            );
        }
        Ok(key_id)
    }

    /// Write a re-login's bundle over the pinned row with one retry when a
    /// concurrent writer (a dispatch-time refresh) wins the compare-and-swap.
    async fn replace_cursor_bundle(&self, key_id: i64, bundle: &CursorOAuth) -> anyhow::Result<()> {
        for _ in 0..LOGIN_CAS_ATTEMPTS {
            let Some(stored) = store::cursor_oauth(&self.pool, key_id).await? else {
                anyhow::bail!(
                    "account key {key_id} no longer exists or is no longer a Cursor account"
                );
            };
            if store::replace_cursor_oauth(&self.pool, key_id, &stored, bundle).await? {
                return Ok(());
            }
            tracing::warn!(
                key_id,
                "Cursor login write lost the compare-and-swap; rereading the row"
            );
        }
        anyhow::bail!(
            "account key {key_id} was rewritten concurrently, so the login's bundle was not stored"
        )
    }

    /// One Cursor login's current state; `Ok(None)` when the id is unknown. A
    /// login past its deadline is marked `Expired` here.
    pub fn cursor_login_status(
        &self,
        session: &str,
    ) -> anyhow::Result<Option<cursor::login::SessionState>> {
        let wiring = self.cursor_login()?;
        let id: Uuid = match session.parse() {
            Ok(id) => id,
            Err(_) => return Ok(None),
        };
        let now = Timestamp::now();
        let Some(session) = wiring.logins.get(&id, now) else {
            return Ok(None);
        };
        let state = session.state();
        if state == cursor::login::SessionState::Waiting && now >= session.expires_at() {
            session.finish(cursor::login::SessionState::Expired, now);
            return Ok(Some(cursor::login::SessionState::Expired));
        }
        Ok(Some(state))
    }

    /// Cancel a waiting Cursor login; `Ok(false)` when the id is unknown or
    /// the login already has a verdict.
    pub fn cancel_cursor_login(&self, session: &str) -> anyhow::Result<bool> {
        let wiring = self.cursor_login()?;
        let id: Uuid = match session.parse() {
            Ok(id) => id,
            Err(_) => return Ok(false),
        };
        Ok(wiring.logins.cancel(&id, Timestamp::now()))
    }

    fn cursor_login(&self) -> anyhow::Result<&CursorLogin> {
        self.cursor_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Cursor 登录需要已接线的登录客户端与会话注册表"))
    }

    /// Add a named key to a provider; returns the new key id.
    /// `credential`: the validated credential shape — a static api_key or an
    /// OAuth bundle (see [`crate::credentials::resolve_key_credential`]).
    /// `max_concurrency`: per-key in-flight cap (None = unlimited).
    /// `allowed_models`: the key's model whitelist (None/empty = unrestricted).
    pub async fn create_key(
        &self,
        provider_id: i64,
        label: &str,
        credential: KeyCredential<'_>,
        max_concurrency: Option<i32>,
        allowed_models: Option<Vec<String>>,
        proxy_url: Option<&str>,
    ) -> anyhow::Result<i64> {
        create_key(
            &self.pool,
            provider_id,
            label,
            credential,
            max_concurrency,
            allowed_models,
            proxy_url,
        )
        .await
    }

    /// Delete a key (row + its secret-store item, see [`delete_key`]).
    /// Errors when the key does not exist.
    pub async fn delete_key(&self, provider_id: i64, key_id: i64) -> anyhow::Result<()> {
        let deleted = delete_key(&self.pool, provider_id, key_id).await?;
        anyhow::ensure!(deleted.is_some(), "no such key {key_id}");
        self.invalidate_snapshot().await;
        Ok(())
    }

    /// Clear one key's cooldown (idempotent).
    pub async fn clear_rest(&self, key_id: i64) -> anyhow::Result<()> {
        self.failover.failures().clear(key_id);
        self.rest_cache.clear_key(key_id).await?;
        self.invalidate_snapshot().await;
        Ok(())
    }

    /// Clear all cooldown rows for every key of a provider (idempotent).
    pub async fn clear_provider_rests(&self, provider_id: i64) -> anyhow::Result<()> {
        // Forgive every key's failure streak first (the in-memory counter must not
        // re-rest them on the next attempt).
        for key in store::list_provider_keys(&self.pool, provider_id).await? {
            self.failover.failures().clear(key.id);
        }
        self.rest_cache.clear_provider(provider_id).await?;
        self.invalidate_snapshot().await;
        Ok(())
    }

    /// All active cooldown rows (admin display).
    pub async fn list_rests(&self) -> anyhow::Result<Vec<crate::store::RestRow>> {
        self.rest_cache.list_all().await
    }
}

// ---------- OpenCode account login ----------

/// How long a login poller waits between attempts before the console asks for
/// more (the protocol's floor; the console's `interval` only raises it).
const LOGIN_MIN_INTERVAL_SECS: u64 = 5;

/// Added to the poll interval every time the console answers `slow_down`.
const LOGIN_SLOW_DOWN_STEP_SECS: u64 = 5;

/// Ceiling on a login's lifetime. The console's `expires_in` is reported
/// verbatim to the GUI but bounded for the session: a bogus value must not park
/// a session (and a poller) in the registry for the life of the process.
const LOGIN_MAX_LIFETIME_SECS: i64 = 15 * 60;

/// Compare-and-swap attempts for a re-login's write (one retry after losing to
/// a concurrent writer, whose row the retry rereads).
const LOGIN_CAS_ATTEMPTS: usize = 2;

/// The wiring a login needs: the stateless console client and the process's
/// session registry. Grouped so one `None` covers both, and
/// [`Admin::with_opencode_login`] is the single place that supplies them.
#[derive(Clone)]
struct OpencodeLogin {
    client: Arc<auth::Client>,
    logins: login::OpencodeLogins,
}

/// The shared configuration a login's commit step needs, bundled so the finish
/// functions stay under clippy's argument ceiling while the proxy is resolved
/// once at the request boundary.
struct LoginCommitFields<'a> {
    provider: &'a store::ProviderRow,
    label: &'a str,
    key_id: Option<i64>,
    group_ids: &'a [i64],
    max_concurrency: Option<i32>,
    proxy: Option<&'a crate::upstream::ProxySpec>,
}

/// Everything one spawned login needs to reach its verdict.
struct LoginPoll {
    session: Arc<login::Session>,
    client: Arc<auth::Client>,
    /// The provider the account belongs to: its endpoint, protocol and auth
    /// scheme are what the catalogue probe uses once the bundle is committed.
    provider: store::ProviderRow,
    /// The label of the key to create (ignored by a re-login).
    label: String,
    /// Groups to attach to a newly created key (ignored by a re-login).
    group_ids: Vec<i64>,
    max_concurrency: Option<i32>,
    /// The console's poll cadence in seconds, before any `slow_down` backoff.
    interval: u64,
    /// Explicit request proxy only: persisted on the key after commit, never
    /// filled from the row so a re-login without a URL performs no DB write.
    proxy_url: Option<String>,
    /// The proxy the issuer exchange actually uses: the request URL, or a
    /// re-login's stored URL when the GUI withheld it.
    egress_proxy_url: Option<String>,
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

/// Why a login could not be started. The variants mirror the admin API's status
/// codes (404 / 400 / 409 / 500), so the handler maps them without parsing
/// messages.
#[derive(Debug, thiserror::Error)]
pub enum OpencodeLoginError {
    /// No such provider row.
    #[error("provider {0} does not exist")]
    ProviderNotFound(i64),
    /// The provider is not an OpenCode gateway, or speaks a protocol the
    /// console's tokens cannot authenticate.
    #[error(
        "provider {provider_id} is not an OpenCode gateway (protocol {protocol:?}, base_url {base_url:?})"
    )]
    NotOpencodeProvider {
        provider_id: i64,
        protocol: String,
        base_url: String,
    },
    /// A re-login named a row that is absent, or is not an OpenCode account.
    #[error("key {0} does not exist on this provider or is not an OpenCode account")]
    KeyNotFound(i64),
    /// Caller input: an empty label, a non-positive cap, an unknown group id.
    #[error("{0}")]
    Invalid(String),
    /// The label already names another key of this provider.
    #[error("a key with label {0:?} already exists on this provider")]
    LabelConflict(String),
    /// Wiring or storage failed. Never raised for caller input.
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// Whether the login may mint a console token for this provider: the endpoint
/// host must be OpenCode's gateway (Zen or Go) and the protocol one of the
/// inference protocols that gateway serves. The provider name is user-chosen,
/// so the wire host is the factual identity — the relay's own
/// [`crate::relay::is_opencode_upstream`] decides it, once for both planes.
fn ensure_opencode_provider(provider: &store::ProviderRow) -> Result<(), OpencodeLoginError> {
    let protocol = provider.protocol.as_str();
    let served = matches!(
        protocol,
        "openai_chat" | "anthropic_messages" | "openai_responses"
    );
    if served && crate::relay::is_opencode_upstream(&provider.base_url) {
        return Ok(());
    }
    Err(OpencodeLoginError::NotOpencodeProvider {
        provider_id: provider.id,
        protocol: provider.protocol.clone(),
        base_url: provider.base_url.clone(),
    })
}

/// The operator-facing reason an approved login could not be committed.
///
/// Never the raw error: the session state is shown in the GUI, and a store
/// failure's `DETAIL` can quote the row (credential bundle included), while a
/// vendor error can quote a request. The detail goes to the log instead.
fn login_failure_message(error: &anyhow::Error) -> String {
    match error.downcast_ref::<store::LabelTaken>() {
        // The label passed the pre-check and was taken before the commit.
        Some(taken) => format!(
            "a key with label {:?} already exists on this provider; log in again with another label",
            taken.label
        ),
        None => {
            "the account could not be stored after the console approved the login; see the server log"
                .to_owned()
        }
    }
}

/// Whether a poll failure is worth retrying: the console unreachable, or
/// answering 5xx/429. Everything else (wire drift, a refusal the protocol does
/// not model as a grant verdict) cannot improve by waiting.
fn is_transient_poll_failure(error: &auth::AuthError) -> bool {
    match error {
        auth::AuthError::Transport { .. } | auth::AuthError::Unavailable { .. } => true,
        auth::AuthError::Status { status, .. } => {
            status.is_server_error() || status.as_u16() == 429
        }
        _ => false,
    }
}

// ---------- Cursor account login ----------

const WORKBUDDY_LOGIN_POLL_MS: u64 = 500;
const WORKBUDDY_LOGIN_LIFETIME_SECS: i64 = 600;
const WORKBUDDY_LOGIN_BACKEND_MESSAGE: &str =
    "the WorkBuddy backend answered the login poll unexpectedly; see the server log";

#[derive(Clone)]
struct WorkbuddyLogin {
    client: Arc<workbuddy::Client>,
    logins: workbuddy::WorkbuddyLogins,
}

struct WorkbuddyLoginPoll {
    session: Arc<workbuddy::login::Session>,
    client: Arc<workbuddy::Client>,
    provider: store::ProviderRow,
    build: crate::relay::capabilities::workbuddy::Build,
    label: String,
    key_id: Option<i64>,
    group_ids: Vec<i64>,
    max_concurrency: Option<i32>,
    /// Explicit request proxy only: persisted on the key after commit, never
    /// filled from the row so a re-login without a URL performs no DB write.
    proxy_url: Option<String>,
    /// The proxy the issuer exchange actually uses: the request URL, or a
    /// re-login's stored URL when the GUI withheld it.
    egress_proxy_url: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WorkbuddyLoginStarted {
    pub session: String,
    pub login_url: String,
    pub expires_in: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkbuddyLoginError {
    #[error("provider {0} does not exist")]
    ProviderNotFound(i64),
    #[error("provider {0} is not a WorkBuddy provider")]
    NotWorkbuddyProvider(i64),
    #[error("key {0} does not exist on this provider or is not a WorkBuddy account")]
    KeyNotFound(i64),
    #[error("{0}")]
    Invalid(String),
    #[error("a key with label {0:?} already exists on this provider")]
    LabelConflict(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// The poll cadence (plan §2.1.2: 500ms).
const CURSOR_LOGIN_POLL_MS: u64 = 500;

/// How long a login may wait for the browser (plan §2.1.2: 180s).
const CURSOR_LOGIN_LIFETIME_SECS: i64 = 180;

/// The fixed operator text for a device-policy refusal (403
/// `sign_in_policy_violation`); the vendor's words stay in the log.
const CURSOR_LOGIN_POLICY_MESSAGE: &str =
    "Cursor refused this sign-in under the account's device policy; ask the team admin";

/// The fixed operator text for an unexpected backend answer during the poll.
const CURSOR_LOGIN_BACKEND_MESSAGE: &str =
    "the Cursor backend answered the login poll unexpectedly; see the server log";

/// The wiring a Cursor login needs. Grouped so one `None` covers both, and
/// [`Admin::with_cursor_login`] is the single place that supplies them.
#[derive(Clone)]
struct CursorLogin {
    client: Arc<cursor::Client>,
    logins: cursor::CursorLogins,
}

/// Everything one spawned Cursor login needs to reach its verdict.
struct CursorLoginPoll {
    session: Arc<cursor::login::Session>,
    client: Arc<cursor::Client>,
    provider: store::ProviderRow,
    label: String,
    group_ids: Vec<i64>,
    max_concurrency: Option<i32>,
    /// Explicit request proxy only: persisted on the key after commit, never
    /// filled from the row so a re-login without a URL performs no DB write.
    proxy_url: Option<String>,
    /// The proxy the issuer exchange actually uses: the request URL, or a
    /// re-login's stored URL when the GUI withheld it.
    egress_proxy_url: Option<String>,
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

/// Why a Cursor login could not be started (404 / 400 / 409 / 500).
#[derive(Debug, thiserror::Error)]
pub enum CursorLoginError {
    #[error("provider {0} does not exist")]
    ProviderNotFound(i64),
    /// The provider does not speak the Cursor protocol.
    #[error("provider {provider_id} is not a Cursor provider (protocol {protocol:?})")]
    NotCursorProvider { provider_id: i64, protocol: String },
    /// A re-login named a row that is absent, or is not a Cursor account.
    #[error("key {0} does not exist on this provider or is not a Cursor account")]
    KeyNotFound(i64),
    #[error("{0}")]
    Invalid(String),
    #[error("a key with label {0:?} already exists on this provider")]
    LabelConflict(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// Whether the login may mint Cursor tokens for this provider: its protocol
/// must be `cursor` (the base URL is not consulted — the Cursor backend origin
/// is fixed in code, not per provider).
fn ensure_cursor_provider(provider: &store::ProviderRow) -> Result<(), CursorLoginError> {
    if provider.protocol == "cursor" {
        return Ok(());
    }
    Err(CursorLoginError::NotCursorProvider {
        provider_id: provider.id,
        protocol: provider.protocol.clone(),
    })
}

// ---------- OpenAI Codex account login ----------

/// Ceiling on a login's lifetime. The issuer reports no grant lifetime, so the
/// session is bounded here (the Codex CLI waits the same 15 minutes).
const OPENAI_LOGIN_LIFETIME_SECS: i64 = 15 * 60;

/// Polls after which a login gives up even when the deadline is still ahead.
const OPENAI_LOGIN_MAX_POLLS: u32 = 120;

/// Added to the issuer's poll interval, so a clock that runs a little fast
/// never polls earlier than the issuer allows.
const OPENAI_LOGIN_POLL_MARGIN_SECS: u64 = 3;

/// The operator text for a device grant or code exchange the issuer refused.
const OPENAI_LOGIN_REJECTED_MESSAGE: &str =
    "OpenAI refused the login; start it again and re-enter the code";

/// The operator text for tokens that name no ChatGPT workspace.
const OPENAI_LOGIN_NO_WORKSPACE_MESSAGE: &str =
    "OpenAI's tokens did not identify a ChatGPT workspace, so this account cannot be used";

/// The operator text for a code exchange that failed without a refusal
/// (issuer unreachable or answering unusably); the approval is single-use, so
/// the login cannot retry it.
const OPENAI_LOGIN_EXCHANGE_MESSAGE: &str =
    "OpenAI approved the login but the token exchange failed; start it again";

/// Ceiling on the pause between polls, so a bogus issuer `interval` cannot
/// park the poller far past the grant.
const OPENAI_LOGIN_MAX_INTERVAL_SECS: u64 = 60;

/// Compare-and-swap attempts for a re-login's write.
const OPENAI_LOGIN_CAS_ATTEMPTS: usize = 2;

/// The operator text for an approved login that could not be stored.
const OPENAI_LOGIN_STORE_MESSAGE: &str =
    "the account could not be stored after OpenAI approved the login; see the server log";

/// `POST /api/openai-logins` body: the account to create, or (with `key_id`) the
/// existing account to re-authenticate.
#[derive(serde::Deserialize)]
pub struct OpenaiLoginRequest {
    /// The provider a new account belongs to. Ignored for a re-login, whose
    /// key row already names its provider.
    #[serde(default)]
    pub provider_id: Option<i64>,
    /// The label of the account a fresh login creates (ignored for a re-login).
    #[serde(default)]
    pub label: String,
    /// The existing `openai_oauth` key to replace the credential of.
    #[serde(default)]
    pub key_id: Option<i64>,
    /// Groups to attach to the new account (ignored for a re-login).
    #[serde(default)]
    pub group_ids: Vec<i64>,
    #[serde(default)]
    pub max_concurrency: Option<i32>,
    /// Temporary egress proxy for this login's token exchange, also stored on
    /// the resulting key. Absent on a re-login reuses the key's existing proxy.
    #[serde(default)]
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

/// What a validated start request asks for.
#[derive(PartialEq, Eq)]
pub enum OpenaiLoginTarget {
    /// Create an account on `provider_id`.
    New {
        provider_id: i64,
        label: String,
        group_ids: Vec<i64>,
        max_concurrency: Option<i32>,
        proxy_url: Option<String>,
    },
    /// Replace the credential of an existing account; its label, groups and
    /// cap stay as the key editor left them.
    Relogin {
        key_id: i64,
        proxy_url: Option<String>,
    },
}

impl std::fmt::Debug for OpenaiLoginTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::New {
                provider_id,
                label,
                group_ids,
                max_concurrency,
                proxy_url,
            } => formatter
                .debug_struct("OpenaiLoginTarget::New")
                .field("provider_id", provider_id)
                .field("label", label)
                .field("group_ids", group_ids)
                .field("max_concurrency", max_concurrency)
                .field("proxy_url", &proxy_url.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::Relogin { key_id, proxy_url } => formatter
                .debug_struct("OpenaiLoginTarget::Relogin")
                .field("key_id", key_id)
                .field("proxy_url", &proxy_url.as_ref().map(|_| "<redacted>"))
                .finish(),
        }
    }
}

impl OpenaiLoginRequest {
    /// Check the request's shape (no I/O): which of the two flows it asks for
    /// and that the inputs of that flow are usable.
    pub fn into_target(self) -> Result<OpenaiLoginTarget, OpenaiLoginError> {
        if let Some(url) = self.proxy_url.as_deref()
            && crate::upstream::ProxySpec::parse(url).is_err()
        {
            return Err(OpenaiLoginError::Invalid("proxy URL is invalid".to_owned()));
        }
        if let Some(key_id) = self.key_id {
            return Ok(OpenaiLoginTarget::Relogin {
                key_id,
                proxy_url: self.proxy_url,
            });
        }
        let Some(provider_id) = self.provider_id else {
            return Err(OpenaiLoginError::Invalid(
                "provider_id is required for a new login".to_owned(),
            ));
        };
        let label = self.label.trim();
        if label.is_empty() {
            return Err(OpenaiLoginError::Invalid(
                "label must not be empty".to_owned(),
            ));
        }
        if self.max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(OpenaiLoginError::Invalid(
                "max_concurrency must be positive".to_owned(),
            ));
        }
        Ok(OpenaiLoginTarget::New {
            provider_id,
            label: label.to_owned(),
            group_ids: self.group_ids,
            max_concurrency: self.max_concurrency,
            proxy_url: self.proxy_url,
        })
    }
}

/// What one issuer round told the poller, reduced to what the decision needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollObservation {
    /// Not approved yet.
    Pending,
    /// The issuer could not be reached or answered 5xx/429 (asking again can
    /// still work).
    Transient,
    /// The issuer refused the grant or the code (only a new login helps).
    Rejected,
}

/// The poller's next move.
#[derive(Debug, PartialEq, Eq)]
pub enum PollDecision {
    /// Wait and ask again.
    Continue,
    /// The grant ran out before the human approved it.
    Expire,
    /// End the login with this operator text.
    Fail(&'static str),
}

/// Classify an issuer failure for [`decide_poll`].
fn observe_openai_failure(error: &openai_auth::AuthError) -> PollObservation {
    if error.is_rejection() {
        PollObservation::Rejected
    } else {
        PollObservation::Transient
    }
}

/// The pause before each poll.
fn openai_poll_wait(interval: std::time::Duration) -> std::time::Duration {
    interval.min(std::time::Duration::from_secs(
        OPENAI_LOGIN_MAX_INTERVAL_SECS,
    )) + std::time::Duration::from_secs(OPENAI_LOGIN_POLL_MARGIN_SECS)
}

/// One poll result plus the clock decides what happens next. A refusal ends
/// the login; otherwise the deadline and the poll budget end it as expired.
fn decide_poll(
    observation: PollObservation,
    now: Timestamp,
    expires_at: Timestamp,
    polls: u32,
) -> PollDecision {
    if observation == PollObservation::Rejected {
        return PollDecision::Fail(OPENAI_LOGIN_REJECTED_MESSAGE);
    }
    if now >= expires_at || polls >= OPENAI_LOGIN_MAX_POLLS {
        return PollDecision::Expire;
    }
    PollDecision::Continue
}

/// The operator text for a failed code exchange.
fn openai_exchange_failure_message(error: &openai_auth::AuthError) -> &'static str {
    if error.is_rejection() {
        OPENAI_LOGIN_REJECTED_MESSAGE
    } else {
        OPENAI_LOGIN_EXCHANGE_MESSAGE
    }
}

/// The operator-facing reason an approved login could not be committed. Never
/// the raw error: a store failure's detail can quote the row, tokens included.
fn openai_commit_failure_message(error: &anyhow::Error) -> String {
    match error.downcast_ref::<store::LabelTaken>() {
        // The label passed the pre-check and was taken before the commit.
        Some(taken) => format!(
            "a key with label {:?} already exists on this provider; log in again with another label",
            taken.label
        ),
        None => OPENAI_LOGIN_STORE_MESSAGE.to_owned(),
    }
}

/// The wiring an OpenAI login needs: the stateless issuer client and the
/// process's session registry. Grouped so one `None` covers both, and
/// [`Admin::with_openai_login`] is the single place that supplies them.
#[derive(Clone)]
struct OpenaiLogin {
    client: Arc<openai_auth::Client>,
    logins: openai_login::OpenaiLogins,
}

/// Everything one spawned OpenAI login needs to reach its verdict.
struct OpenaiLoginPoll {
    session: Arc<openai_login::Session>,
    client: Arc<openai_auth::Client>,
    provider: store::ProviderRow,
    /// The label of the key to create (ignored by a re-login).
    label: String,
    /// Groups to attach to a newly created key (ignored by a re-login).
    group_ids: Vec<i64>,
    max_concurrency: Option<i32>,
    /// Explicit request proxy only: persisted on the key after commit, never
    /// filled from the row so a re-login without a URL performs no DB write.
    proxy_url: Option<String>,
    /// The proxy the issuer exchange actually uses: the request URL, or a
    /// re-login's stored URL when the GUI withheld it.
    egress_proxy_url: Option<String>,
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

/// Why an OpenAI login could not be started. The variants mirror the admin
/// API's status codes (404 / 400 / 409 / 500).
#[derive(Debug, thiserror::Error)]
pub enum OpenaiLoginError {
    /// No such provider row.
    #[error("provider {0} does not exist")]
    ProviderNotFound(i64),
    /// The provider does not speak the Responses protocol the Codex backend
    /// serves.
    #[error("provider {provider_id} is not an OpenAI Codex provider (protocol {protocol:?})")]
    NotOpenaiProvider { provider_id: i64, protocol: String },
    /// A re-login named a row that is absent, or is not an OpenAI account.
    #[error("key {0} does not exist or is not an OpenAI Codex account")]
    KeyNotFound(i64),
    /// Caller input: an empty label, a non-positive cap, an unknown group id.
    #[error("{0}")]
    Invalid(String),
    /// The label already names another key of this provider.
    #[error("a key with label {0:?} already exists on this provider")]
    LabelConflict(String),
    /// Wiring or storage failed. Never raised for caller input.
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// Fixed-safe errors for the synchronous Antigravity refresh-token import.
#[derive(Debug, thiserror::Error)]
pub enum AntigravityImportError {
    #[error("provider not found")]
    ProviderNotFound,
    #[error("provider is not Antigravity")]
    NotAntigravityProvider,
    #[error("invalid refresh token")]
    InvalidRefreshToken,
    #[error("invalid label")]
    InvalidLabel,
    #[error("invalid concurrency")]
    InvalidConcurrency,
    #[error("invalid proxy")]
    InvalidProxy,
    #[error("unknown group")]
    UnknownGroup,
    #[error("key not found")]
    KeyNotFound,
    #[error("label already exists")]
    LabelConflict(String),
    #[error("Antigravity authentication failed")]
    AuthenticationFailed,
    #[error("Antigravity account initialization failed")]
    InitializationFailed,
    #[error("account changed concurrently")]
    ConcurrentUpdate,
    #[error("internal error")]
    Internal(#[source] anyhow::Error),
}

impl AntigravityImportError {
    fn internal(error: anyhow::Error) -> Self {
        tracing::warn!(error = %format!("{error:#}"), "Antigravity import failed internally");
        Self::Internal(error)
    }
}

/// Server-side Antigravity import body. The refresh token and proxy URL are
/// accepted only here and never serialized or included in error messages.
#[derive(serde::Deserialize)]
pub struct AntigravityImportRequest {
    #[serde(default)]
    pub label: String,
    pub refresh_token: String,
    #[serde(default)]
    pub client_kind: Option<ClientKind>,
    #[serde(default)]
    pub key_id: Option<i64>,
    #[serde(default)]
    pub group_ids: Vec<i64>,
    #[serde(default)]
    pub max_concurrency: Option<i32>,
    #[serde(default)]
    pub proxy_url: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct AntigravityImportResult {
    pub key_id: i64,
    pub created: bool,
    pub email: Option<String>,
    pub plan_type: Option<String>,
}

/// Whether the login may mint ChatGPT tokens for this provider: its protocol
/// is `openai_responses` (the only one an `openai_oauth` key is accepted on,
/// see `credentials`) and its endpoint is the ChatGPT backend, so a credential
/// is never attached to some other host.
fn ensure_openai_provider(provider: &store::ProviderRow) -> Result<(), OpenaiLoginError> {
    let on_chatgpt = reqwest::Url::parse(&provider.base_url)
        .ok()
        .and_then(|url| url.host_str().map(|host| host == "chatgpt.com"))
        .unwrap_or(false);
    if provider.protocol == "openai_responses" && on_chatgpt {
        return Ok(());
    }
    Err(OpenaiLoginError::NotOpenaiProvider {
        provider_id: provider.id,
        protocol: provider.protocol.clone(),
    })
}

fn map_openai_reset_outcome(
    outcome: crate::quota::CodexResetOutcome,
) -> Result<OpenaiResetOutcome, OpenaiResetError> {
    match outcome {
        crate::quota::CodexResetOutcome::Reset { windows_reset } => {
            Ok(OpenaiResetOutcome::Reset { windows_reset })
        }
        crate::quota::CodexResetOutcome::AlreadyRedeemed => Ok(OpenaiResetOutcome::AlreadyRedeemed),
        crate::quota::CodexResetOutcome::NothingToReset => Ok(OpenaiResetOutcome::NothingToReset),
        crate::quota::CodexResetOutcome::NoCredit => Ok(OpenaiResetOutcome::NoCredit),
        crate::quota::CodexResetOutcome::Unknown => Err(OpenaiResetError::Upstream),
    }
}
