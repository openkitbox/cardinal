//! Quota-probe fan-out for the admin facade.
//!
//! Owns the credential selection, vendor readings, snapshot persistence and
//! the low-frequency history prune. [`super::Admin`] remains the single
//! assembly point; this module only uses the registries it is handed.

use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicI64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use dashmap::DashMap;
use sqlx::PgPool;
use tokio::sync::Mutex;

use crate::admin_ops::KeyQuotaRow;
use crate::capabilities::Build;
use crate::credentials::AuthKind;
use crate::quota::{self, KeyQuota, OpencodeStatusKind};
use crate::store;

/// How rarely quota history is pruned of rows no chart can show. Probe rounds
/// keep the trend series fresh every few minutes, but retention only has to
/// stay bounded — a table-wide DELETE per round would be exactly the write
/// amplification this gate exists to remove.
const QUOTA_HISTORY_PRUNE_INTERVAL_MS: i64 = 60 * 60 * 1000;
/// Leave room in the GUI's 30-second request budget for the OpenCode Go
/// status read (and its usage fallback), up to 8 seconds each, plus response
/// handling. Only the optional OpenCode probe is capped.
const OPENCODE_PROBE_BUDGET: Duration = Duration::from_secs(18);
/// How long a relay-triggered OpenCode status refresh of one key is reused for
/// simultaneous 429s: at most one probe per key per window, never a probe
/// storm from a same-wave burst of refusals.
const RELAY_STATUS_REFRESH_COALESCE: Duration = Duration::from_secs(2);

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
/// [`crate::upstream::OpencodeTokens`]). A ZCode account likewise takes its
/// PAT/JWT from the process-wide [`crate::upstream::ZcodeTokens`]. Those are
/// the same instances dispatch uses, so a probe's token refresh is a chat's
/// refresh too, never a second cache.
///
/// Quota is decorative: a key whose probe fails (or whose provider has no quota
/// source) simply has no entry, and a store failure degrades to a warning —
/// both logged, never an error. This is the single fan-out shared by the
/// request-driven admin refresh ([`super::Admin::quotas`]) and the background prober
/// that keeps Smart-routing snapshots fresh (spawned in `gateway::Gateway::start`).
/// The relay reads snapshots from SmartCache, with PostgreSQL as the
/// persistent store, never from this call, so the prober holds no request-path state; the prober's rounds are sequential —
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
pub(super) enum QuotaSource {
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
    /// The process-wide ZCode token manager: the account's PAT or JWT, at the
    /// pinned Coding Plan monitor or Start Plan balance endpoint.
    Zcode,
    /// The row's own api_key, at Command Code's account endpoints (billing
    /// period, allowance and rate windows) — a sequence the generic endpoint
    /// table cannot express.
    Commandcode(String),
}

/// The decision is shared by the full fan-out and the single-key refresh:
/// `SkipKey` is that loop's `continue`, `SkipProvider` its `break` (a missing
/// shared manager makes every remaining key of the provider unprobed).
pub(super) enum QuotaSourceDecision {
    Source(QuotaSource),
    SkipKey,
    SkipProvider,
}

/// Decide which credential a key's probe uses. Kiro's and Cursor's sources are
/// decided by the provider's protocol and WorkBuddy's by its name plus
/// auth_kind, never by the presence of an api_key (an account row carries
/// none). Every other provider keeps the credential-or-nothing rule.
pub(super) fn quota_source(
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
    if key.auth_kind == AuthKind::ZcodeOauth.as_str() {
        return QuotaSourceDecision::Source(QuotaSource::Zcode);
    }
    if crate::capabilities::workbuddy::is_workbuddy(&provider.name) {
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
            // Command Code reads four account endpoints in sequence for its
            // billing period and allowance; the generic single-request table
            // cannot express that, so it takes the dedicated path.
            Some(api_key) if is_commandcode(&provider.name) => {
                QuotaSourceDecision::Source(QuotaSource::Commandcode(api_key))
            }
            Some(api_key) => QuotaSourceDecision::Source(QuotaSource::Static(api_key)),
            None => QuotaSourceDecision::SkipKey, // no credential — nothing to probe
        }
    }
}

fn is_commandcode(provider_name: &str) -> bool {
    crate::capabilities::provider_kind(provider_name).0 == "commandcode"
}

/// Attach a subscription validity end carried by a status read to a fallback
/// usage quota. A missing fallback reading stays `None` (no fabricated quota).
fn attach_active_until(
    reading: Option<KeyQuota>,
    active_until: Option<jiff::Timestamp>,
) -> Option<KeyQuota> {
    reading.map(|mut quota| {
        quota.active_until = active_until;
        quota
    })
}

/// One relay-triggered OpenCode status read: the persisted/cached reading plus
/// the exact status verdict used by the cooldown decision.
#[derive(Clone)]
pub(crate) struct OpencodeGoRefresh {
    pub quota: Option<KeyQuota>,
    pub status: OpencodeStatusKind,
    /// The subscription's validity end from the exact status read, when it
    /// carried one. Kept separately from `quota` so a status without meter
    /// windows still lets the failure path see an ended subscription.
    pub active_until: Option<jiff::Timestamp>,
}

/// The inputs of one OpenCode account probe. Grouped so the full admin
/// fan-out and the relay's 429 refresh share one body, one token manager and
/// one probe budget without drifting apart.
pub(crate) struct OpencodeProbeInput<'a> {
    pub pool: &'a PgPool,
    pub transport: &'a crate::upstream::transport::Transport,
    pub tokens: &'a crate::upstream::OpencodeTokens,
    pub key_id: i64,
    pub provider_name: &'a str,
    pub base_url: &'a str,
    pub dns: crate::upstream::Dns,
    pub proxy: Option<&'a crate::upstream::ProxySpec>,
}

/// Probe one OpenCode account with the shared token manager and admin probe
/// budget: exact Go console status when the provider is OpenCode Go, falling
/// back to the usage endpoint when status is unavailable or has no usable
/// meter window. Never reads a static api_key.
async fn probe_opencode(input: &OpencodeProbeInput<'_>) -> OpencodeGoRefresh {
    let deadline = Instant::now() + OPENCODE_PROBE_BUDGET;
    match input
        .tokens
        .resolve(input.pool, input.key_id, input.proxy)
        .await
    {
        Ok(bundle) => {
            // OpenCode Go's console status is the exact primary reading
            // (meters plus subscription validity). A status request/parse
            // failure or a status with no usable meter windows both fall back
            // once to the usage endpoint, carrying a valid active_until from
            // the status when it reported one without windows. The 18-second
            // relay probe budget leaves room for that intentional fallback.
            let status = if quota::is_opencode_go(input.provider_name, input.base_url) {
                quota::fetch_opencode_go_status(
                    &bundle,
                    input.dns,
                    input.transport,
                    input.proxy,
                    deadline,
                )
                .await
            } else {
                None
            };
            let status_kind = match &status {
                None => OpencodeStatusKind::Unavailable,
                Some(status) if status.quota.is_some() => OpencodeStatusKind::Meters,
                Some(_) => OpencodeStatusKind::NoWindows,
            };
            let active_until = status.as_ref().and_then(|status| status.active_until);
            let quota = match status.and_then(|status| status.quota) {
                Some(reading) => Some(reading),
                None => {
                    let reading = quota::fetch_quota(
                        input.provider_name,
                        input.base_url,
                        &bundle.access_token,
                        bundle.org_id.as_deref(),
                        input.dns,
                        input.transport,
                        input.proxy,
                    )
                    .await;
                    attach_active_until(reading, active_until)
                }
            };
            OpencodeGoRefresh {
                quota,
                status: status_kind,
                active_until,
            }
        }
        Err(error) => {
            // Quota is decorative: a credential-plane failure only costs this
            // round's reading.
            tracing::warn!(key_id = input.key_id, error = %error, "quota probe: OpenCode bearer unavailable");
            OpencodeGoRefresh {
                quota: None,
                status: OpencodeStatusKind::Unavailable,
                active_until: None,
            }
        }
    }
}

type RefreshSlot = Arc<Mutex<Option<(Instant, OpencodeGoRefresh)>>>;

/// One gate per key: simultaneous relay 429s for the same account coalesce
/// behind it (one probe, then a short reuse window). Unrelated keys use
/// unrelated slots; the lock is never held across another key's work.
fn relay_status_gate(key_id: i64) -> RefreshSlot {
    static GATES: OnceLock<DashMap<i64, RefreshSlot>> = OnceLock::new();
    let gates = GATES.get_or_init(DashMap::new);
    gates
        .entry(key_id)
        .or_insert_with(|| Arc::new(Mutex::new(None)))
        .clone()
}

/// Refresh one OpenCode account's exact console status on a relay 429, along
/// the same probe/persist/SmartCache path as the admin single-key refresh.
/// Simultaneous 429s for one key share a single probe; the failure path may
/// await this key's slot, never an unrelated key's.
pub(crate) async fn refresh_opencode_go_status(
    input: OpencodeProbeInput<'_>,
    smart_cache: &crate::relay::SmartCache,
) -> OpencodeGoRefresh {
    let slot = relay_status_gate(input.key_id);
    let mut slot_guard = slot.lock().await;
    if let Some((at, cached)) = slot_guard.as_ref()
        && at.elapsed() < RELAY_STATUS_REFRESH_COALESCE
    {
        return cached.clone();
    }
    // The per-key slot stays held across this key's probe and its own
    // snapshot writes: waiters then observe the persisted/cached reading
    // before deciding, and no other key or request send is gated by it.
    let started_at = jiff::Timestamp::now();
    let probe = probe_opencode(&input).await;
    let probed_at = jiff::Timestamp::now();
    match probe.quota.as_ref() {
        Some(quota) => {
            persist_quota_reading(input.pool, input.key_id, probed_at, quota).await;
            smart_cache.refresh_one(input.key_id, probed_at, probe.quota.clone());
        }
        None => {
            tracing::debug!(
                key_id = input.key_id,
                "relay OpenCode status refresh: no reading"
            );
            // A failed probe evicts at the instant the probe started, so a
            // slow failure cannot erase a snapshot a prober published newer.
            smart_cache.refresh_one(input.key_id, started_at, None);
        }
    }
    *slot_guard = Some((Instant::now(), probe.clone()));
    probe
}

/// One key's vendor read, with the vendor's own instant taken before any DB
/// work. All token-manager and proxy rules stay in this single probe body so
/// the full fan-out and the single-key refresh cannot drift apart.
pub(super) async fn probe_key_reading(
    pool: &PgPool,
    transport: &crate::upstream::transport::Transport,
    key: &store::ProviderKeyRow,
    provider: &store::ProviderRow,
    source: QuotaSource,
    proxy: Option<&crate::upstream::ProxySpec>,
) -> (i64, jiff::Timestamp, Option<KeyQuota>) {
    let key_id = key.id;
    let provider_dns = provider.dns;
    let quota = match &source {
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
        QuotaSource::Opencode(tokens) => {
            let input = OpencodeProbeInput {
                pool,
                transport,
                tokens: tokens.as_ref(),
                key_id,
                provider_name: &provider.name,
                base_url: &provider.base_url,
                dns: provider_dns,
                proxy,
            };
            probe_opencode(&input).await.quota
        }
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
        QuotaSource::Zcode => {
            quota::fetch_zcode_quota(
                pool,
                &provider.base_url,
                key,
                provider_dns,
                transport,
                proxy,
            )
            .await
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
        QuotaSource::Commandcode(api_key) => {
            quota::fetch_commandcode_quota(
                key_id,
                &provider.base_url,
                api_key,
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
    (key_id, probed_at, quota)
}

/// Persist the three decorative series of one successful reading. A store
/// failure never loses the reading itself (the response and Smart cache carry
/// it), so every failure is only logged. The table-wide history prune stays
/// in [`probe_all_quotas`], once per round.
pub(super) async fn persist_quota_reading(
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
    let started_at = jiff::Timestamp::now();
    let providers = match store::list_providers(pool).await {
        Ok(providers) => providers,
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "quota probe: provider list failed");
            return Vec::new();
        }
    };
    let mut tasks = tokio::task::JoinSet::new();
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
                quotas.push(KeyQuotaRow {
                    key_id,
                    quota,
                    fetched_at: probed_at,
                });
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
        let snapshots: std::collections::HashMap<_, _> = quotas
            .iter()
            .map(|row| (row.key_id, (row.quota.clone(), row.fetched_at)))
            .collect();
        cache.refresh(started_at, snapshots);
    }
    quotas
}
