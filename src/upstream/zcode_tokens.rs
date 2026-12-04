//! One single-flight PAT/JWT cache per ZCode provider-key row.
//!
//! Paid ZCode plans authenticate with a short-lived project access token
//! (PAT); Start Plan authenticates with the ZCode JWT itself. Neither is ever
//! written to the database: the only durable fact this manager produces is the
//! dedicated API key's id, persisted with a compare-and-swap against the exact
//! bundle it started from. A PAT lives only in this process's memory, behind a
//! per-key single-flight gate, and is refreshed 120 s plus 0–60 s jitter before
//! its expiry. A 401 clears the cached value and mints once more on the next
//! resolve; an expired or missing login fails closed with a typed verdict and
//! never falls back to a static key.
//!
//! `relay` sees only [`ZcodeBearer`] and [`ZcodeTokenError`]; neither carries
//! upstream words, a token, or a URL. The manager has no timer: a cold cache is
//! the only thing that costs vendor HTTP.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use dashmap::DashMap;
use jiff::{SignedDuration, Timestamp};
use sqlx::PgPool;
use tokio::sync::Mutex;

use crate::credentials::KeyCredential;
use crate::upstream::Dns;
use crate::upstream::ProxySpec;
use crate::upstream::cursor_tokens::jwt_expiry;
use crate::upstream::transport::Transport;
use crate::zcode::Family;
use crate::zcode::Plan;
use crate::zcode::ZcodeOAuth;
use crate::zcode::exchange::{self, ExchangeError, Issued, KeyLocation, Origins};

/// Refresh this much before expiry, plus 0–60 s of jitter. The jitter keeps N
/// accounts minted at the same time from arriving as one thundering herd.
const REFRESH_SKEW: i64 = 120;
const JITTER_SECS: i64 = 60;
/// A ZCode JWT with no `exp` claim is still usable; cap its in-memory lifetime.
const START_UNKNOWN_LIFETIME_SECS: i64 = 3600;

/// One account's bearer. Debug redacts the token: this value travels through
/// request logs and error paths.
pub struct ZcodeBearer {
    token: Arc<str>,
    expires_at: Timestamp,
    family: Family,
    plan: Plan,
    organization_id: Option<Arc<str>>,
    project_id: Option<Arc<str>>,
}

impl ZcodeBearer {
    /// The value for `Authorization: Bearer …` (secret).
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Whether a BigModel team request must name its organization and project.
    #[must_use]
    pub fn bigmodel_team_scope(&self) -> Option<(&str, &str)> {
        if self.plan == Plan::Team && self.family == Family::Bigmodel {
            let org = self.organization_id.as_deref()?;
            let project = self.project_id.as_deref()?;
            Some((org, project))
        } else {
            None
        }
    }
}

impl std::fmt::Debug for ZcodeBearer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ZcodeBearer")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("family", &self.family)
            .field("plan", &self.plan)
            .field("organization_id", &self.organization_id)
            .field("project_id", &self.project_id)
            .finish()
    }
}

/// A credential-plane verdict. No token, id, URL or upstream message is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZcodeTokenError {
    /// No usable ZCode credential, team scope, or key location.
    Missing,
    /// The login is no longer accepted by the vendor.
    Expired,
    /// The key row could not be read or its key id could not be persisted.
    Store,
    /// The vendor could not be reached or timed out.
    Transport,
    /// The vendor is rate-limiting or temporarily unavailable.
    Unavailable,
    /// The vendor answered, but not with a usable credential.
    InvalidResponse,
}

impl ZcodeTokenError {
    /// Whether waiting and retrying can never help: only a new login or a new
    /// team selection recovers these.
    #[must_use]
    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Missing | Self::Expired)
    }

    /// The HTTP status a downstream client sees when every candidate failed.
    #[must_use]
    pub fn client_status(&self) -> u16 {
        match self {
            Self::Expired => 401,
            Self::Missing => 500,
            Self::Store | Self::Transport | Self::Unavailable | Self::InvalidResponse => 502,
        }
    }

    /// Stable machine code for the client error body and the request row.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "zcode_credentials_missing",
            Self::Expired => "zcode_credentials_expired",
            Self::Store => "zcode_credential_store_failed",
            Self::Transport => "zcode_vendor_unreachable",
            Self::Unavailable => "zcode_vendor_unavailable",
            Self::InvalidResponse => "zcode_token_invalid_response",
        }
    }
}

impl std::fmt::Display for ZcodeTokenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Missing => "the ZCode account has no usable login or team scope; log in again",
            Self::Expired => "the ZCode account's login is no longer accepted; log in again",
            Self::Store => "the ZCode account's stored credential could not be updated",
            Self::Transport => "the ZCode vendor could not be reached for a token request",
            Self::Unavailable => "the ZCode vendor is temporarily unavailable for a token request",
            Self::InvalidResponse => "the ZCode vendor issued no usable token for this account",
        })
    }
}

impl std::error::Error for ZcodeTokenError {}

/// Whether a caller may trust the credential it arrived with.
#[derive(Clone, Copy)]
enum Freshness<'a> {
    Check,
    /// The upstream just refused `rejected`; a cached bearer holding that
    /// value cannot be reused even when the clock says it is fresh.
    Force {
        rejected: &'a str,
    },
}

/// Cache coordinates. The login generation is a hash of the bundle's secret
/// strings: a re-login or a token rotation changes the slot without keeping a
/// second copy of either secret in the map key.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct CacheKey {
    key_id: i64,
    family: &'static str,
    plan: &'static str,
    account: Arc<str>,
    organization: Arc<str>,
    project: Arc<str>,
    api_key_id: Arc<str>,
    generation: u64,
}

fn cache_key(
    key_id: i64,
    bundle: &ZcodeOAuth,
    organization: &str,
    project: &str,
    api_key_id: &str,
) -> CacheKey {
    let mut hasher = DefaultHasher::new();
    bundle.provider.as_str().hash(&mut hasher);
    bundle.zcode_jwt.hash(&mut hasher);
    bundle.access_token.hash(&mut hasher);
    CacheKey {
        key_id,
        family: bundle.family.as_str(),
        plan: bundle.plan.as_str(),
        account: Arc::from(bundle.account_id.as_str()),
        organization: Arc::from(organization),
        project: Arc::from(project),
        api_key_id: Arc::from(api_key_id),
        generation: hasher.finish(),
    }
}

/// The process's ZCode bearer manager. One instance is installed at composition
/// time; the relay, the admin surface and the quota prober all share it, so one
/// account's refresh is one vendor call process-wide.
pub struct ZcodeTokens {
    transport: Transport,
    origins: Origins,
    bearers: DashMap<CacheKey, Arc<ZcodeBearer>>,
    gates: DashMap<i64, Arc<Mutex<()>>>,
}

static MANAGER: std::sync::OnceLock<Arc<ZcodeTokens>> = std::sync::OnceLock::new();

impl ZcodeTokens {
    /// Build a manager over the shared transport.
    #[must_use]
    pub fn new(transport: Transport) -> Self {
        Self {
            transport,
            origins: Origins::default(),
            bearers: DashMap::new(),
            gates: DashMap::new(),
        }
    }

    /// Install the process-wide manager. Called at composition time with the
    /// same instance dispatch and probes hold; a second caller keeps the first
    /// instead of splitting the cache in two.
    pub fn install(manager: Arc<Self>) -> &'static Self {
        Arc::as_ref(MANAGER.get_or_init(|| manager))
    }

    /// The installed manager, or one created from the shared transport when an
    /// in-process relay host has no composition root of its own.
    pub fn ensure(transport: Transport) -> &'static Self {
        Arc::as_ref(MANAGER.get_or_init(|| Arc::new(Self::new(transport))))
    }

    /// The installed manager, when a caller needs it without a transport.
    #[must_use]
    pub fn global() -> Option<&'static Self> {
        MANAGER.get().map(Arc::as_ref)
    }

    /// Resolve the bearer to present right now. A fresh cache hit is one map
    /// lookup and one `Arc` clone — no lock, no I/O, no token copy.
    pub async fn resolve(
        &self,
        pool: &PgPool,
        key_id: i64,
        credential: &KeyCredential<'_>,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> Result<Arc<ZcodeBearer>, ZcodeTokenError> {
        let KeyCredential::ZcodeOauth(bundle) = credential else {
            return Err(ZcodeTokenError::Missing);
        };
        bundle.validate().map_err(|_| ZcodeTokenError::Missing)?;
        if let Some(bearer) = self.adoptable(key_id, bundle, Freshness::Check) {
            return Ok(bearer);
        }
        self.resolve_locked(pool, key_id, bundle, Freshness::Check, dns, proxy)
            .await
    }

    /// Resolve past a 401 that presented `rejected`. Concurrent 401s on one
    /// account share the same refresh through the key's gate.
    pub async fn resolve_forced(
        &self,
        pool: &PgPool,
        key_id: i64,
        credential: &KeyCredential<'_>,
        rejected: &str,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> Result<Arc<ZcodeBearer>, ZcodeTokenError> {
        let KeyCredential::ZcodeOauth(bundle) = credential else {
            return Err(ZcodeTokenError::Missing);
        };
        bundle.validate().map_err(|_| ZcodeTokenError::Missing)?;
        // Start Plan presents the JWT from the bundle itself: once that exact
        // token was rejected there is nothing to mint. Require a new login
        // instead of refreshing the same JWT, and drop its cached copy.
        if bundle.plan == Plan::Start && rejected == bundle.zcode_jwt {
            let (org, project, api_key_id) = cached_coordinates(bundle);
            self.bearers
                .remove(&cache_key(key_id, bundle, org, project, api_key_id));
            return Err(ZcodeTokenError::Expired);
        }
        self.resolve_locked(
            pool,
            key_id,
            bundle,
            Freshness::Force { rejected },
            dns,
            proxy,
        )
        .await
    }

    /// Adopt a login that was just written: Start Plan's JWT is the bearer, so
    /// the first request needs no exchange. Paid plans have no PAT yet and are
    /// intentionally left to the cold path.
    pub fn adopt(&self, key_id: i64, bundle: &ZcodeOAuth) {
        if bundle.plan != Plan::Start {
            return;
        }
        let Some(expires_at) = start_expiry(bundle) else {
            return;
        };
        if expires_at - Timestamp::now() <= SignedDuration::ZERO {
            return;
        }
        let key = cache_key(key_id, bundle, "", "", "");
        let bearer = Arc::new(ZcodeBearer {
            token: Arc::from(bundle.zcode_jwt.as_str()),
            expires_at,
            family: bundle.family,
            plan: bundle.plan,
            organization_id: None,
            project_id: None,
        });
        self.bearers.insert(key, bearer);
    }

    /// Drop one key's cached bearer after a patch, delete or re-import. Only
    /// the durable key id is stable enough for the caller to name.
    pub fn forget(&self, key_id: i64) {
        self.bearers.retain(|key, _| key.key_id != key_id);
        self.gates.remove(&key_id);
    }

    /// Drop all cached bearers when the process's login set is replaced.
    pub fn forget_all(&self) {
        self.bearers.clear();
        self.gates.clear();
    }

    /// Cache lookup by the caller's key id: the bundle carries no row id.
    fn adoptable(
        &self,
        key_id: i64,
        bundle: &ZcodeOAuth,
        mode: Freshness<'_>,
    ) -> Option<Arc<ZcodeBearer>> {
        let (org, project, api_key_id) = cached_coordinates(bundle);
        let key = cache_key(key_id, bundle, org, project, api_key_id);
        let bearer = self.bearers.get(&key)?;
        let usable = match mode {
            Freshness::Check => {
                bearer.expires_at - Timestamp::now() > refresh_margin(key.generation)
            }
            Freshness::Force { rejected } => bearer.token.as_ref() != rejected,
        };
        usable.then(|| Arc::clone(bearer.value()))
    }

    /// One gate per account. A re-login changes the bearer cache key, but old
    /// and new generations still share this lock; `forget` drops it when the
    /// key row goes away.
    fn gate(&self, key_id: i64) -> Arc<Mutex<()>> {
        let gate = self
            .gates
            .entry(key_id)
            .or_insert_with(|| Arc::new(Mutex::new(())));
        Arc::clone(gate.value())
    }

    async fn resolve_locked(
        &self,
        pool: &PgPool,
        key_id: i64,
        bundle: &ZcodeOAuth,
        mode: Freshness<'_>,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> Result<Arc<ZcodeBearer>, ZcodeTokenError> {
        let (org, project, api_key_id) = cached_coordinates(bundle);
        let key = cache_key(key_id, bundle, org, project, api_key_id);
        let gate = self.gate(key_id);
        let _guard = gate.lock().await;
        if let Some(bearer) = self.adoptable(key_id, bundle, mode) {
            return Ok(bearer);
        }
        let issued = if bundle.plan == Plan::Start {
            let expires_at = start_expiry(bundle).ok_or(ZcodeTokenError::Expired)?;
            if expires_at - Timestamp::now() <= SignedDuration::ZERO {
                return Err(ZcodeTokenError::Expired);
            }
            Issued {
                token: Arc::from(bundle.zcode_jwt.as_str()),
                expires_at,
            }
        } else {
            self.resolve_pat(pool, key_id, bundle, dns, proxy).await?
        };
        let bearer = Arc::new(ZcodeBearer {
            token: issued.token,
            expires_at: issued.expires_at,
            family: bundle.family,
            plan: bundle.plan,
            organization_id: bundle
                .organization_id
                .as_deref()
                .map(Arc::from)
                .or_else(|| (!org.is_empty()).then(|| Arc::from(org))),
            project_id: bundle
                .project_id
                .as_deref()
                .map(Arc::from)
                .or_else(|| (!project.is_empty()).then(|| Arc::from(project))),
        });
        self.bearers.insert(key, bearer.clone());
        Ok(bearer)
    }

    /// The full paid-plan chain: business JWT (Z.ai only), key location, CAS
    /// key-id persistence, and PAT issuance.
    async fn resolve_pat(
        &self,
        pool: &PgPool,
        key_id: i64,
        bundle: &ZcodeOAuth,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> Result<Issued, ZcodeTokenError> {
        let business = if bundle.family == Family::Zai {
            exchange::business_jwt(
                &self.transport,
                &self.origins,
                dns,
                proxy,
                &bundle.access_token,
            )
            .await
        } else {
            Ok(Issued {
                token: Arc::from(bundle.access_token.as_str()),
                // Only an in-memory cache lifetime for this one call.
                expires_at: Timestamp::now() + SignedDuration::from_hours(1),
            })
        }
        .map_err(map_exchange)?;
        let location = if let (Some(org), Some(project), Some(id)) = (
            non_blank(bundle.organization_id.as_deref()),
            non_blank(bundle.project_id.as_deref()),
            non_blank(bundle.api_key_id.as_deref()),
        ) {
            KeyLocation {
                organization_id: org.to_owned(),
                project_id: project.to_owned(),
                api_key_id: id.to_owned(),
            }
        } else {
            let found = exchange::key_location(
                &self.transport,
                &self.origins,
                dns,
                proxy,
                bundle,
                &business,
            )
            .await
            .map_err(map_exchange)?;
            let stored = set_api_key_id(pool, key_id, bundle, &found.api_key_id)
                .await
                .map_err(|_| ZcodeTokenError::Store)?;
            if !stored {
                // Another writer rotated the bundle. Adopt its key id rather
                // than creating a second dedicated key for this account.
                let winner = stored_api_key_id(pool, key_id)
                    .await
                    .map_err(|_| ZcodeTokenError::Store)?
                    .filter(|id| !id.is_empty())
                    .ok_or(ZcodeTokenError::Store)?;
                KeyLocation {
                    api_key_id: winner,
                    ..found
                }
            } else {
                found
            }
        };
        match exchange::access_token(
            &self.transport,
            &self.origins,
            dns,
            proxy,
            bundle,
            &business,
            &location,
        )
        .await
        {
            Ok(issued) => Ok(issued),
            Err(ExchangeError::Missing) => {
                let _ = clear_api_key_id(pool, key_id, bundle).await;
                Err(ZcodeTokenError::Missing)
            }
            Err(error) => Err(map_exchange(error)),
        }
    }
}

/// 0–60 s of jitter, derived from the credential's stable generation so the
/// margin cannot flap between two reads near expiry. No random source and no
/// shared state: two accounts never arrive at exactly the same deadline.
fn refresh_margin(generation: u64) -> SignedDuration {
    let jitter = generation % (JITTER_SECS as u64 + 1);
    SignedDuration::from_secs(REFRESH_SKEW + jitter as i64)
}

fn start_expiry(bundle: &ZcodeOAuth) -> Option<Timestamp> {
    if let Some(at) = jwt_expiry(&bundle.zcode_jwt).or(bundle.expires_at) {
        return Some(at);
    }
    // The ZCode JWT issued by the CLI init/poll flow has no `exp` claim, yet
    // the vendor accepts it. A missing expiry is not a rejection: keep it in
    // memory for a bounded window and let a 401 force a fresh login.
    Some(
        Timestamp::now()
            + SignedDuration::from_secs(START_UNKNOWN_LIFETIME_SECS),
    )
}

fn cached_coordinates(bundle: &ZcodeOAuth) -> (&str, &str, &str) {
    let org = non_blank(bundle.organization_id.as_deref()).unwrap_or("");
    let project = non_blank(bundle.project_id.as_deref()).unwrap_or("");
    let key_id = non_blank(bundle.api_key_id.as_deref()).unwrap_or("");
    (org, project, key_id)
}

fn non_blank(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.trim().is_empty())
}

fn map_exchange(error: ExchangeError) -> ZcodeTokenError {
    match error {
        ExchangeError::Missing => ZcodeTokenError::Missing,
        ExchangeError::Expired => ZcodeTokenError::Expired,
        ExchangeError::Unavailable => ZcodeTokenError::Unavailable,
        ExchangeError::InvalidResponse => ZcodeTokenError::InvalidResponse,
    }
}

/// Persist the non-secret key id while the row still holds the exact bundle
/// the exchange started from. Lives beside its only caller so the guard and the
/// compare-and-swap stay in one place; no other module reads this field.
async fn set_api_key_id(
    pool: &PgPool,
    key_id: i64,
    expected: &ZcodeOAuth,
    api_key_id: &str,
) -> anyhow::Result<bool> {
    let expected = serde_json::to_value(expected)?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys
         SET oauth = jsonb_set(oauth, '{api_key_id}', to_jsonb($3::text), true)
         WHERE id = $1 AND auth_kind = 'zcode_oauth' AND oauth = $2",
    )
    .bind(key_id)
    .bind(expected)
    .bind(api_key_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

async fn stored_api_key_id(pool: &PgPool, key_id: i64) -> anyhow::Result<Option<String>> {
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT oauth ->> 'api_key_id' FROM gateway_provider_keys
         WHERE id = $1 AND auth_kind = 'zcode_oauth'",
    )
    .bind(key_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.and_then(|(id,)| id).filter(|id| !id.is_empty()))
}

async fn clear_api_key_id(
    pool: &PgPool,
    key_id: i64,
    expected: &ZcodeOAuth,
) -> anyhow::Result<bool> {
    let expected = serde_json::to_value(expected)?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys
         SET oauth = oauth - 'api_key_id'
         WHERE id = $1 AND auth_kind = 'zcode_oauth' AND oauth = $2",
    )
    .bind(key_id)
    .bind(expected)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Evict one key from the process-wide manager. Safe no-op before composition.
pub fn forget(key_id: i64) {
    if let Some(manager) = ZcodeTokens::global() {
        manager.forget(key_id);
    }
}

/// Adopt a freshly saved login into the process-wide manager (Start Plan only).
pub fn adopt(key_id: i64, bundle: &ZcodeOAuth) {
    if let Some(manager) = ZcodeTokens::global() {
        manager.adopt(key_id, bundle);
    }
}

/// Drop every cached bearer (login set replaced wholesale).
pub fn forget_all() {
    if let Some(manager) = ZcodeTokens::global() {
        manager.forget_all();
    }
}
