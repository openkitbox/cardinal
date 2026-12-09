//! Single-flight, lazily refreshed WorkBuddy OAuth bundles.
//!
//! The cache is intentionally keyed by provider-key id rather than by account
//! metadata. A cache hit only consults the per-key [`DashMap`]; database and
//! network work happen after the freshness check on the slow path.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use dashmap::DashMap;
use jiff::SignedDuration;
use jiff::Timestamp;
use sqlx::PgPool;
use tokio::sync::Mutex;

use crate::capabilities::workbuddy::{Build, normalize_credential_origin};
use crate::store;
use crate::upstream::ProxySpec;
use crate::workbuddy::WorkbuddyOAuth;
use crate::workbuddy::auth::Client;
use crate::workbuddy::auth::WorkbuddyError;

/// Refresh a bundle before its access token has five minutes of validity left.
pub const REFRESH_SKEW_SECS: i64 = 300;
/// A long-lived access token is renewed once it has ten days left.
const AHEAD_SECS: i64 = 10 * 86_400;
/// Only tokens minted to live at least twenty days take the ahead rule.
const LONG_LIVED_SECS: i64 = 20 * 86_400;
/// An in-use long-lived token is also rolled once it is a day old.
const AGED_SECS: i64 = 86_400;
/// A failed or non-rotating ahead attempt waits this long before asking again.
const AHEAD_HOLD_SECS: u64 = 60;

/// Why a WorkBuddy bearer could not be resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkbuddyTokenError {
    /// The key row is absent, is not a WorkBuddy OAuth row, or does not decode.
    Missing,
    /// WorkBuddy refused the refresh grant. A new login is required.
    Expired,
    /// Storage, transport, or response-shape failure while refreshing.
    Refresh,
}

impl std::fmt::Display for WorkbuddyTokenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Missing | Self::Expired | Self::Refresh => "WorkBuddy authentication failed",
        })
    }
}

impl std::error::Error for WorkbuddyTokenError {}

type AccessTimes = Option<(Timestamp, Timestamp)>;

/// A cached credential and the access token's timing, kept in one map value so
/// a reader can never pair one token with another token's claims.
struct CachedBundle {
    bundle: Arc<WorkbuddyOAuth>,
    times: AccessTimes,
}

impl CachedBundle {
    fn new(bundle: WorkbuddyOAuth) -> Self {
        let times = bundle.access_token_claims();
        Self {
            bundle: Arc::new(bundle),
            times,
        }
    }
}

/// Process-local WorkBuddy bearer cache.
pub struct WorkbuddyTokens {
    client: Arc<Client>,
    bundles: DashMap<i64, CachedBundle>,
    dead: DashMap<i64, ()>,
    gates: DashMap<i64, Arc<Mutex<()>>>,
    /// When an ahead renewal last failed or returned the same token. Ordinary
    /// resolution trusts the unexpired bundle until this instant; a rejected
    /// bearer still forces its own refresh.
    ahead_hold: DashMap<i64, Instant>,
}

impl WorkbuddyTokens {
    /// Construct a manager using the shared WorkBuddy authentication client.
    #[must_use]
    pub fn new(client: Arc<Client>) -> Self {
        Self {
            client,
            bundles: DashMap::new(),
            dead: DashMap::new(),
            gates: DashMap::new(),
            ahead_hold: DashMap::new(),
        }
    }

    /// Switch the refresh client to the provider's configured DNS while keeping
    /// the same transport and token cache.
    pub fn with_dns(&self, dns: crate::upstream::Dns) -> Self {
        Self {
            client: Arc::new(self.client.with_dns(dns)),
            bundles: DashMap::new(),
            dead: DashMap::new(),
            gates: DashMap::new(),
            ahead_hold: DashMap::new(),
        }
    }

    pub async fn resolve_with_build(
        &self,
        pool: &PgPool,
        key_id: i64,
        dns: crate::upstream::Dns,
        build: Build,
        proxy: Option<&ProxySpec>,
    ) -> Result<Arc<WorkbuddyOAuth>, WorkbuddyTokenError> {
        if self.dead.contains_key(&key_id) {
            return Err(WorkbuddyTokenError::Expired);
        }
        if let Some(cached) = self.bundles.get(&key_id)
            && self.is_fresh(&key_id, cached.value())
        {
            return Ok(Arc::clone(&cached.bundle));
        }
        self.resolve_slow(pool, key_id, dns, build, proxy, None)
            .await
    }

    /// Adopt a bundle written by login or credential replacement.
    pub fn adopt(&self, key_id: i64, bundle: WorkbuddyOAuth) -> Arc<WorkbuddyOAuth> {
        self.ahead_hold.remove(&key_id);
        self.cache(key_id, bundle)
    }

    fn cache(&self, key_id: i64, bundle: WorkbuddyOAuth) -> Arc<WorkbuddyOAuth> {
        let cached = CachedBundle::new(bundle);
        let bundle = Arc::clone(&cached.bundle);
        self.dead.remove(&key_id);
        self.bundles.insert(key_id, cached);
        bundle
    }

    fn remove_cached(&self, key_id: i64) {
        self.bundles.remove(&key_id);
    }

    pub async fn resolve_forced_with_build(
        &self,
        pool: &PgPool,
        key_id: i64,
        presented_access_token: &str,
        dns: crate::upstream::Dns,
        build: Build,
        proxy: Option<&ProxySpec>,
    ) -> Result<Arc<WorkbuddyOAuth>, WorkbuddyTokenError> {
        if let Some(cached) = self
            .bundles
            .get(&key_id)
            .map(|cached| Arc::clone(&cached.bundle))
        {
            if cached.access_token != presented_access_token {
                if unexpired(&cached) {
                    return Ok(cached);
                }
            } else {
                self.remove_cached(key_id);
            }
        }
        self.resolve_slow(
            pool,
            key_id,
            dns,
            build,
            proxy,
            Some(presented_access_token),
        )
        .await
    }

    /// Ask the billing meter whether this exact bundle's sign-in is refused.
    ///
    /// This is the second opinion for WorkBuddy's empty 550 and oversized
    /// reset responses: a 401 there turns the chat's failure into an
    /// authentication failure, while anything else leaves the original error
    /// untouched.
    pub async fn billing_refused(
        &self,
        bundle: &WorkbuddyOAuth,
        build: Build,
        dns: crate::upstream::Dns,
        proxy: Option<&ProxySpec>,
    ) -> bool {
        self.client
            .with_dns(dns)
            .billing_refused(build, bundle, proxy)
            .await
    }

    /// Forget the process-local state for one key.
    pub fn forget(&self, key_id: i64) {
        self.remove_cached(key_id);
        self.dead.remove(&key_id);
        self.ahead_hold.remove(&key_id);
    }

    async fn resolve_slow(
        &self,
        pool: &PgPool,
        key_id: i64,
        dns: crate::upstream::Dns,
        build: Build,
        proxy: Option<&ProxySpec>,
        forced_for: Option<&str>,
    ) -> Result<Arc<WorkbuddyOAuth>, WorkbuddyTokenError> {
        let gate = if let Some(gate) = self.gates.get(&key_id) {
            Arc::clone(gate.value())
        } else {
            Arc::clone(
                self.gates
                    .entry(key_id)
                    .or_insert_with(|| Arc::new(Mutex::new(())))
                    .value(),
            )
        };
        let _guard = gate.lock().await;
        if self.dead.contains_key(&key_id) {
            return Err(WorkbuddyTokenError::Expired);
        }

        let stored = match store::workbuddy_oauth(pool, key_id).await {
            Ok(Some(bundle)) => bundle,
            Ok(None) => {
                self.remove_cached(key_id);
                return Err(WorkbuddyTokenError::Missing);
            }
            Err(_) if forced_for.is_some() => return Err(WorkbuddyTokenError::Refresh),
            Err(_) => return self.cached_if_unexpired(key_id),
        };
        if stored.validate().is_err() {
            self.remove_cached(key_id);
            return Err(WorkbuddyTokenError::Missing);
        }
        let now = Timestamp::now();
        let ahead_held = self.ahead_held(key_id);
        let times = stored.access_token_claims();
        let fresh = fresh(&stored, times, ahead_held, now);
        match resolution(&stored, forced_for, fresh, unexpired(&stored)) {
            Resolution::ReuseStored => return Ok(self.cache(key_id, stored)),
            Resolution::Refresh => {}
        }
        if ahead_due(&stored, times, now) {
            self.ahead_hold.insert(
                key_id,
                Instant::now() + Duration::from_secs(AHEAD_HOLD_SECS),
            );
        }

        let Some(refresh_base) = refresh_base(&stored, build) else {
            self.remove_cached(key_id);
            return Err(WorkbuddyTokenError::Refresh);
        };
        let refreshed = self
            .client
            .with_dns(dns)
            .refresh(&refresh_base, &stored, proxy)
            .await;
        let next = match refreshed {
            Ok(bundle) => bundle,
            Err(error) if refresh_was_rejected(&error) => {
                self.remove_cached(key_id);
                self.dead.insert(key_id, ());
                return Err(WorkbuddyTokenError::Expired);
            }
            Err(_) => {
                if forced_for.is_some() {
                    return Err(WorkbuddyTokenError::Refresh);
                }
                if unexpired(&stored) {
                    return Ok(self.cache(key_id, stored));
                }
                return self.cached_if_unexpired(key_id);
            }
        };

        match store::replace_workbuddy_oauth(pool, key_id, &stored, &next).await {
            Ok(true) => Ok(self.cache(key_id, next)),
            Ok(false) => match store::workbuddy_oauth(pool, key_id).await {
                Ok(Some(winner)) if winner.validate().is_ok() => Ok(self.cache(key_id, winner)),
                Ok(Some(_)) => {
                    self.remove_cached(key_id);
                    Err(WorkbuddyTokenError::Missing)
                }
                Ok(None) => {
                    self.remove_cached(key_id);
                    Err(WorkbuddyTokenError::Missing)
                }
                Err(_) if forced_for.is_some() => Err(WorkbuddyTokenError::Refresh),
                Err(_) => self.cached_if_unexpired_matching(key_id, &stored.access_token),
            },
            Err(_) if forced_for.is_some() => Err(WorkbuddyTokenError::Refresh),
            Err(_) => self.cached_if_unexpired_matching(key_id, &stored.access_token),
        }
    }

    fn ahead_held(&self, key_id: i64) -> bool {
        self.ahead_hold
            .get(&key_id)
            .is_some_and(|until| Instant::now() < *until)
    }

    fn is_fresh(&self, key_id: &i64, bundle: &CachedBundle) -> bool {
        fresh(
            &bundle.bundle,
            bundle.times,
            self.ahead_held(*key_id),
            Timestamp::now(),
        )
    }

    fn cached_if_unexpired(&self, key_id: i64) -> Result<Arc<WorkbuddyOAuth>, WorkbuddyTokenError> {
        self.bundles
            .get(&key_id)
            .filter(|cached| unexpired(&cached.bundle))
            .map(|cached| Arc::clone(&cached.bundle))
            .ok_or(WorkbuddyTokenError::Refresh)
    }

    fn cached_if_unexpired_matching(
        &self,
        key_id: i64,
        access_token: &str,
    ) -> Result<Arc<WorkbuddyOAuth>, WorkbuddyTokenError> {
        self.bundles
            .get(&key_id)
            .filter(|cached| {
                unexpired(&cached.bundle) && cached.bundle.access_token == access_token
            })
            .map(|cached| Arc::clone(&cached.bundle))
            .ok_or(WorkbuddyTokenError::Refresh)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resolution {
    /// The stored bundle is already usable, or another request/login replaced
    /// the rejected bearer while this one waited for the gate.
    ReuseStored,
    /// Spend the stored refresh token now, regardless of access-token time.
    Refresh,
}

fn resolution(
    stored: &WorkbuddyOAuth,
    forced_for: Option<&str>,
    fresh: bool,
    unexpired: bool,
) -> Resolution {
    match forced_for {
        Some(presented) if stored.access_token == presented => Resolution::Refresh,
        Some(_) if unexpired => Resolution::ReuseStored,
        Some(_) => Resolution::Refresh,
        None if fresh => Resolution::ReuseStored,
        None => Resolution::Refresh,
    }
}

fn fresh(bundle: &WorkbuddyOAuth, times: AccessTimes, ahead_held: bool, now: Timestamp) -> bool {
    if bundle.expires_at - now <= SignedDuration::from_secs(REFRESH_SKEW_SECS) {
        return false;
    }
    !ahead_due(bundle, times, now) || ahead_held
}

fn ahead_due(bundle: &WorkbuddyOAuth, times: AccessTimes, now: Timestamp) -> bool {
    let Some((issued_at, expires_at)) = times else {
        return false;
    };
    let life = expires_at.duration_since(issued_at).as_secs();
    if life < LONG_LIVED_SECS {
        return false;
    }
    let left = (bundle.expires_at - now).as_secs();
    let age = (now - issued_at).as_secs();
    left > 0 && (left <= AHEAD_SECS || age >= AGED_SECS)
}

fn unexpired(bundle: &WorkbuddyOAuth) -> bool {
    bundle.expires_at > Timestamp::now()
}

fn refresh_was_rejected(error: &WorkbuddyError) -> bool {
    match error {
        WorkbuddyError::Envelope { code } => matches!(code, 401 | 403),
        WorkbuddyError::Protocol { operation } => operation
            .split("HTTP ")
            .filter_map(|suffix| suffix.split_whitespace().next())
            .filter_map(|status| status.parse::<u16>().ok())
            .any(|status| matches!(status, 401 | 403)),
        WorkbuddyError::Transport { .. } | WorkbuddyError::Shape { .. } => false,
    }
}

fn refresh_base(bundle: &WorkbuddyOAuth, build: Build) -> Option<String> {
    match bundle.domain.as_deref() {
        Some(domain) => normalize_credential_origin(build, domain),
        None => Some(build.endpoint().to_owned()),
    }
}
