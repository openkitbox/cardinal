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

pub use cardinal_api::admin::{
    AntigravityImportResult, Bootstrap, ConcurrencyView, CursorLoginStarted, KeyQuotaRow,
    KeyQuotaSnapshotRow, KeyView, OpenaiLoginStarted, OpenaiResetCredit, OpenaiResetDetails,
    OpenaiResetOutcome, OpencodeLoginStarted, WorkbuddyLoginStarted,
};

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use jiff::SignedDuration;
use jiff::Timestamp;
use sqlx::PgPool;

use crate::antigravity::AntigravityOAuth;
use crate::antigravity::ClientKind;
use crate::antigravity::auth as antigravity_auth;
use crate::credentials::AuthKind;
use crate::credentials::KeyCredential;
use crate::cursor;
use crate::kiro::KiroOAuth;
use crate::openai::auth as openai_auth;
use crate::openai::login as openai_login;
use crate::opencode::auth;
use crate::opencode::login;
use crate::probe::{self, ProbeModel};
use crate::quota::{self};
use crate::store::{self, ProviderInput};
use crate::workbuddy;

#[path = "admin_ops/quota.rs"]
mod quota_probe;
#[path = "admin_ops/login.rs"]
mod vendor_login;

pub(crate) use quota_probe::{OpencodeProbeInput, refresh_opencode_go_status};
pub use quota_probe::{QuotaProbeTokens, probe_all_quotas};
pub use vendor_login::{
    CursorLoginError, OpenaiLoginError, OpenaiLoginRequest, OpenaiLoginTarget, OpencodeLoginError,
    PollDecision, PollObservation, WorkbuddyLoginError,
};

use quota_probe::{QuotaSourceDecision, persist_quota_reading, probe_key_reading, quota_source};
use vendor_login::{CursorLogin, OpenaiLogin, OpencodeLogin, WorkbuddyLogin};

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
    /// Bumped by every invalidation. A cached document is usable only while
    /// its generation matches, and a rebuild started before an invalidation
    /// must not republish its stale result.
    generation: AtomicU64,
}

struct CachedBootstrap {
    document: Arc<Bootstrap>,
    built_at: tokio::time::Instant,
    generation: u64,
}

impl AdminSnapshot {
    pub fn new() -> Self {
        Self::default()
    }

    async fn cached(&self, max_age: Option<std::time::Duration>) -> Option<Arc<Bootstrap>> {
        let guard = self.inner.current.read().await;
        let cached = guard.as_ref()?;
        if cached.generation != self.inner.generation.load(Ordering::Acquire) {
            return None;
        }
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
        let generation = self.inner.generation.load(Ordering::Acquire);
        let document = Arc::new(load().await?);
        // An invalidation landed while the document was loading. Do not
        // publish that pre-invalidation result; the next read rebuilds.
        if self.inner.generation.load(Ordering::Acquire) == generation {
            *self.inner.current.write().await = Some(CachedBootstrap {
                document: Arc::clone(&document),
                built_at: tokio::time::Instant::now(),
                generation,
            });
        }
        Ok(document)
    }

    /// Drop the derived document after a successful mutation. The generation
    /// bump is synchronous so the request path never waits for an in-flight
    /// rebuild, and a rebuild that started earlier cannot republish stale data.
    pub fn invalidate(&self) {
        self.inner.generation.fetch_add(1, Ordering::AcqRel);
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

pub(crate) struct KiroImportOptions<'a> {
    pub create_only: bool,
    pub group_ids: Option<&'a [i64]>,
    pub max_concurrency: Option<Option<i32>>,
    pub proxy_url: Option<Option<&'a str>>,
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
pub(super) struct LoginProxyChoice<'a> {
    egress_url: Option<&'a str>,
    persist_url: Option<&'a str>,
}

/// Resolve the two roles from the request and, for a re-login, the existing
/// row. Pure so the fail-open case is testable without a database: an explicit
/// request URL wins for both roles; absent, a re-login reuses the stored URL
/// for egress only; a new account has no stored row and stays direct.
pub(super) fn resolve_login_proxy<'a>(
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
pub(super) fn workbuddy_probe_proxy<'a>(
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
    create_key_with_extras(
        pool,
        provider_id,
        label,
        credential,
        max_concurrency,
        allowed_models,
        store::NewKeyExtras {
            proxy_url,
            group_ids: None,
        },
    )
    .await
}

/// Only static keys take initial memberships here; OAuth logins and imports
/// manage their own group assignments.
pub(crate) async fn create_key_with_extras(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    credential: KeyCredential<'_>,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    extras: store::NewKeyExtras<'_>,
) -> anyhow::Result<i64> {
    let proxy_url = extras.proxy_url;
    match credential {
        KeyCredential::Static(api_key) => {
            anyhow::ensure!(!api_key.trim().is_empty(), "api_key must not be empty");
            store::insert_static_provider_key(
                pool,
                provider_id,
                label,
                api_key,
                max_concurrency,
                allowed_models,
                extras,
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
        KeyCredential::ZcodeOauth(oauth) => {
            oauth
                .insert_provider_key(
                    pool,
                    provider_id,
                    label,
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
        self.invalidate_snapshot();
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
                store::provider_key_view(row, inflight)
            })
            .collect();
        let key_models = self.route_cache.all_key_models();
        // Only chat routes carry reasoning levels; retrieval routes are listed
        // bare in /v1/models too. Both cache reads degrade to an empty table
        // when the cache is unreadable, so a derived view never fails bootstrap.
        let route_efforts: std::collections::HashMap<String, Vec<String>> = self
            .route_cache
            .routes_with_kind()
            .into_iter()
            .filter(|(_, chat_capable)| *chat_capable)
            .filter_map(|(route, _)| {
                let efforts = crate::models::route_efforts(&route, &key_models);
                (!efforts.is_empty()).then_some((route.alias, efforts))
            })
            .collect();
        Ok(Bootstrap {
            providers,
            keys,
            routes: store::list_routes(&self.pool).await?,
            route_efforts,
            rests: store::list_rests(&self.pool).await?,
            quota_snapshots: self.quota_snapshots().await,
            quota_history: store::list_quota_history(&self.pool).await?,
            balance_history: store::list_balance_history(&self.pool).await?,
            gateway_keys: store::list_gateway_keys(&self.pool, None).await?,
            model_success: store::last_model_success(&self.pool).await?,
            key_groups: store::list_key_groups(&self.pool).await?,
        })
    }

    /// Mark the shared bootstrap document stale after a configuration write,
    /// cooldown change, or completed quota probe; the next connection rebuilds
    /// it from PostgreSQL.
    pub fn invalidate_snapshot(&self) {
        self.snapshot.invalidate();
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
            self.invalidate_snapshot();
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
        let started_at = jiff::Timestamp::now();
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
        let key_proxy = crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
        let (key_id, probed_at, quota) = probe_key_reading(
            &self.pool,
            &self.transport,
            &key,
            &provider,
            source,
            key_proxy.as_ref(),
        )
        .await;
        if let Some(quota) = &quota {
            persist_quota_reading(&self.pool, key_id, probed_at, quota).await;
            self.smart_cache
                .refresh_one(key_id, probed_at, Some(quota.clone()));
        } else {
            tracing::debug!(key_id, "single-key quota probe: no reading");
            self.smart_cache.refresh_one(key_id, started_at, None);
        }
        self.invalidate_snapshot();
        self.activity.quota_refreshed();
        Ok(quota.map(|quota| KeyQuotaRow {
            key_id,
            quota,
            fetched_at: probed_at,
        }))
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
    /// never a protocol leaf — see `crate::capabilities`).
    fn validate_endpoint(&self, name: &str, base_url: &str) -> anyhow::Result<()> {
        crate::upstream::transport::validate_saved_endpoint(base_url, self.allow_private)?;
        crate::capabilities::validate_base_url(name, base_url)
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
        if crate::capabilities::workbuddy::is_workbuddy(input.name) {
            let build = crate::capabilities::workbuddy::Build::of(input.name)
                .ok_or_else(|| anyhow::anyhow!("invalid WorkBuddy provider name"))?;
            let credential = crate::capabilities::workbuddy::WorkbuddyCredential::Key(api_key);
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
        } else if crate::capabilities::workbuddy::is_workbuddy(&provider.name) {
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
        } else if key.auth_kind == AuthKind::ZcodeOauth.as_str() {
            self.probe_zcode_models(&provider, &key).await?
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

    /// A ZCode account key has no plaintext api_key: its catalogue is the
    /// vendor's built-in whitelist for the pinned endpoint, not a `/models` GET.
    async fn probe_zcode_models(
        &self,
        provider: &store::ProviderRow,
        key: &store::ProviderKeyRow,
    ) -> anyhow::Result<Vec<ProbeModel>> {
        let oauth = key
            .oauth
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("key {} has no ZCode credential", key.id))?;
        let bundle: crate::zcode::ZcodeOAuth = serde_json::from_value(oauth.clone())
            .map_err(|_| anyhow::anyhow!("key {} has an unusable ZCode credential", key.id))?;
        let endpoint = crate::capabilities::zcode::endpoint(&provider.base_url)
            .ok_or_else(|| anyhow::anyhow!("key {} has an unpinned ZCode endpoint", key.id))?;
        anyhow::ensure!(
            bundle.plan == endpoint.plan(),
            "key {} plan does not match its ZCode endpoint",
            key.id
        );
        Ok(probe::zcode_catalogue(bundle.plan))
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
        let build = crate::capabilities::workbuddy::Build::of(&provider.name)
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
                crate::capabilities::workbuddy::WorkbuddyCredential::Account {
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
            crate::capabilities::workbuddy::WorkbuddyCredential::Key(api_key)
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
        self.import_kiro_key(
            provider_id,
            label,
            oauth,
            KiroImportOptions {
                create_only: false,
                group_ids,
                max_concurrency,
                proxy_url,
            },
        )
        .await
    }

    pub(crate) async fn import_kiro_key(
        &self,
        provider_id: i64,
        label: &str,
        oauth: KiroOAuth,
        options: KiroImportOptions<'_>,
    ) -> anyhow::Result<(i64, bool)> {
        let KiroImportOptions {
            create_only,
            group_ids,
            max_concurrency,
            proxy_url,
        } = options;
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
        // Reject a stale picker before probing. The store rechecks Missing under
        // lock if another import takes the label during the probe.
        if create_only && !matches!(expectation, store::KiroUpsertExpectation::Missing) {
            return Err(store::KiroUpsertError::Conflict.into());
        }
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
        self.invalidate_snapshot();
        Ok(())
    }

    /// Clear one key's cooldown (idempotent).
    pub async fn clear_rest(&self, key_id: i64) -> anyhow::Result<()> {
        self.failover.failures().clear(key_id);
        self.rest_cache.clear_key(key_id).await?;
        self.invalidate_snapshot();
        self.activity.rests_changed();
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
        self.invalidate_snapshot();
        self.activity.rests_changed();
        Ok(())
    }

    /// All active cooldown rows (admin display).
    pub async fn list_rests(&self) -> anyhow::Result<Vec<crate::store::RestRow>> {
        self.rest_cache.list_all().await
    }
}

/// Compare-and-swap attempts for a re-login's write (one retry after losing to
/// a concurrent writer, whose row the retry rereads).
pub(super) const LOGIN_CAS_ATTEMPTS: usize = 2;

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

/// Whether the login may mint ChatGPT tokens for this provider: its protocol
/// is `openai_responses` (the only one an `openai_oauth` key is accepted on,
/// see `credentials`) and its endpoint is the ChatGPT backend, so a credential
/// is never attached to some other host.
pub(super) fn ensure_openai_provider(
    provider: &store::ProviderRow,
) -> Result<(), OpenaiLoginError> {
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
