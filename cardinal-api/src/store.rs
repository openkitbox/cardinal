//! Shared row/view wire contracts of the gateway.
//!
//! Only data shapes and pure impls live here; every query stays in the gateway.

use jiff::civil::Time;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};

use crate::catalog::{Dns, ProbeModel};

/// Public view of ProviderKeyRow: hides api_key. `inflight` is the live
/// semaphore occupancy (`Some` only for limited keys), filled by the caller
/// from the concurrency registry.
///
/// This is the shape everything that lists keys renders from — including the
/// pushed bootstrap document — so it carries no credential by construction.
/// The plaintext stays behind the single reveal endpoint.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ProviderKeyView {
    pub id: i64,
    pub provider_id: i64,
    pub label: String,
    pub enabled: bool,
    pub position: i32,
    pub max_concurrency: Option<i32>,
    pub request_interval_ms: Option<i32>,
    pub inflight: Option<i32>,
    /// Whether this account ignores upstream errors for cooldown purposes
    /// (never enters rest and never advances failure/rate streaks; 429 rate
    /// limits still retry in place before failing over un-rested). Defaults to
    /// `false` for payloads that predate the field.
    #[serde(default)]
    pub ignore_errors: bool,
    /// The key's cached model-list snapshot (None until the first successful
    /// probe). The key editor prefills its model picker from this instead of
    /// re-probing the vendor on open.
    pub models: Option<Vec<ProbeModel>>,
    /// The key's model whitelist (None = unrestricted).
    pub allowed_models: Option<Vec<String>>,
    /// How the row authenticates upstream: `static`, `kiro_oidc`,
    /// `opencode_oauth`, `cursor_oauth`, `openai_oauth` or `workbuddy_oauth`.
    /// Defaults to `static` for a payload that predates the field (an older
    /// gateway never had anything else to report).
    #[serde(default = "static_auth_kind")]
    pub auth_kind: String,
    /// The OpenCode, Cursor, or OpenAI account's e-mail, or a WorkBuddy
    /// account's uid, when its bundle carries one. None for every other
    /// credential kind — and for an account whose login could not read it, so a
    /// card falls back to the label rather than to a blank.
    #[serde(default)]
    pub account: Option<String>,
    /// The OpenAI Codex account's e-mail, when its OAuth bundle carries one.
    /// This is separate from `account` for the Codex card's identity shape.
    #[serde(default)]
    pub email: Option<String>,
    /// The OpenAI Codex subscription plan, when known.
    #[serde(default)]
    pub plan_type: Option<String>,
    /// The OpenCode account's organization name, when it belongs to one; the
    /// Cursor account's team (by id — the login records no team name).
    #[serde(default)]
    pub organization: Option<String>,
    /// When the account was archived (None = not archived).
    #[serde(default)]
    pub archived_at: Option<Timestamp>,
    /// Whether this account has an egress proxy configured. The proxy URL is a
    /// secret and never appears here; this boolean is the only proxy state the
    /// list/bootstrap/reveal surfaces expose. `default` keeps older gateways'
    /// payloads decodable by an older/newer client.
    #[serde(default)]
    pub proxy_configured: bool,
}

/// The `auth_kind` of a payload that predates the field: a row of that era
/// authenticated with its plaintext api_key.
pub fn static_auth_kind() -> String {
    "static".to_owned()
}

/// The (key id, model snapshot) rows the /v1/models route-object derivation
/// needs — nothing else: no api_key plaintext, no concurrency lookups. Route
/// entries name one account each, so keys are matched by id.
/// Only enabled, unarchived keys are listed: a disabled or archived account
/// serves nothing, so it must not void or narrow a route's derived attributes.
/// (The live `/v1/models` path is `relay::route_cache::servable_key_models`,
/// which additionally requires the provider to be enabled.)
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KeyModels {
    pub id: i64,
    #[cfg_attr(feature = "sqlx", sqlx(json(nullable)))]
    pub models: Option<Vec<ProbeModel>>,
    /// The key's model whitelist (NULL/empty = every model). The /v1/models
    /// derivation honors it: a route entry whose key does not serve the entry's
    /// model contributes nothing, so we never advertise a model that would 404.
    #[cfg_attr(feature = "sqlx", sqlx(json(nullable)))]
    pub allowed_models: Option<Vec<String>>,
}

/// One enabled account's model snapshot under its enabled provider — the
/// direct `provider/model` half of the chat picker's model list.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EnabledKeyModels {
    pub provider: String,
    /// Probe snapshot; None until the account was probed once.
    #[cfg_attr(feature = "sqlx", sqlx(json(nullable)))]
    pub models: Option<Vec<ProbeModel>>,
    #[cfg_attr(feature = "sqlx", sqlx(json(nullable)))]
    pub allowed_models: Option<Vec<String>>,
}

/// One concurrency-limited key, joined with its provider name so UIs can read it directly.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Clone, Debug)]
pub struct LimitedKeyRow {
    pub key_id: i64,
    pub provider_id: i64,
    pub provider_name: String,
    pub key_label: String,
    pub max_concurrency: i32,
}

/// One route entry: a single account (one `gateway_provider_keys` row) plus the
/// upstream model that account should serve, so an operator picks which account
/// runs which model. Identity is (route, key, model): the same account may
/// appear several times with different models, never twice with the same model.
/// `label` is an optional display name — clients and the GUI show the model id
/// when it is unset.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RouteEntry {
    pub key_id: i64,
    pub model: String,
    /// Relative share within a weighted route.
    #[serde(default = "default_route_weight")]
    pub weight: u16,
    #[serde(default)]
    pub label: Option<String>,
    /// This account's concurrency cap on this route and model (None = unlimited
    /// at the entry level; the key's own cap still applies). The slot is
    /// identified by (route, key, model), so the same account carries an
    /// independent cap per route and per model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<i64>,
    /// Ordered availability rules (first match wins, top to bottom). A matched
    /// rule's effect decides the entry; a NON-EMPTY list that matches nothing
    /// denies (a declared list means "only what a rule allows"), and an empty
    /// list means always available. Read-compatible with the legacy
    /// `active_window` field (see [`RouteEntry::rules`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<AvailabilityRule>,
    /// LEGACY single-window field, superseded by `rules`. Kept for reading
    /// rows written before rules existed; writes never emit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_window: Option<ActiveWindow>,
    /// Operator pause: the entry stays in the route config but is never
    /// dispatched. Availability, not identity — it does not change the
    /// weighted schedule incarnation. Omitted on write when false so legacy
    /// JSON stays untouched.
    #[serde(default, skip_serializing_if = "is_not_paused")]
    pub paused: bool,
    /// Fallback entry: only dispatched after every non-fallback entry on the
    /// route is unavailable (resting, quota-exhausted, excluded, or absent).
    /// Never ranked, weighted, or rotated with the primary pool. Omitted on
    /// write when false so legacy JSON and old readers stay untouched.
    #[serde(default, skip_serializing_if = "is_not_fallback")]
    pub fallback: bool,
    /// OpenAI-only speed tier for this upstream model. Absent or `None` means
    /// Standard; other providers ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_tier: Option<crate::catalog::OpenAiServiceTier>,
}

/// One availability rule: when `window` covers the request moment, `effect`
/// applies. Rules are evaluated top to bottom; the first match wins and no
/// later rule is consulted.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AvailabilityRule {
    pub window: ActiveWindow,
    pub effect: RuleEffect,
}

/// What a matched rule does: `Allow` admits the entry, `Deny` skips it
/// (silently, never rested).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Allow,
    Deny,
}

/// A local-time active window for a route entry, `start`/`end` as "HH:MM".
/// `start > end` wraps across midnight ("22:00"–"06:00" = the night window).
/// `days` restricts the window to those ISO weekdays (1 = Monday … 7 =
/// Sunday), judged by the weekday OF THE REQUEST MOMENT (no carry-over from
/// a wrap start); absent/empty = every day.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ActiveWindow {
    pub start: String,
    pub end: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days: Option<Vec<u8>>,
}

/// How a route orders its entries at dispatch. One entry is one candidate
/// (account × model), so the strategy is the whole ordering: `ordered` keeps the
/// stored order (first live candidate wins), `rotate` round-robins over the
/// ready candidates, `smart` ranks candidates by quota surplus
/// (`relay::smart`; an empty snapshot set degrades to stored order).
/// Serialized snake_case on the wire; rows written before the strategy column existed (and old
/// clients omitting the field) deserialize as [`RouteStrategy::Ordered`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteStrategy {
    /// Dispatch walks entries in stored order, first live candidate wins.
    #[default]
    Ordered,
    /// Ready candidates ranked globally by quota surplus.
    Smart,
    /// Ready candidates round-robin per request, ignoring quota/balance.
    Rotate,
    /// Smooth weighted round-robin across ready entries.
    Weighted,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RouteRow {
    /// Database-owned revision, changed on insertion or an entries/strategy update.
    #[serde(skip)]
    pub incarnation: i64,
    pub alias: String,
    pub entries: Vec<RouteEntry>,
    /// Declared context window in tokens; `None` = undeclared (/v1/models then
    /// derives it from the member keys' model snapshots when they all carry one).
    pub context_window: Option<i64>,
    /// Dispatch strategy; rows and clients predating the strategy column
    /// default to `ordered`.
    #[serde(default)]
    pub strategy: RouteStrategy,
    /// Admin-facing display note (备注); `None` = unset. Never read by the
    /// relay resolution path — it exists for the GUI's route header only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// 路由层固定对外 effort 档位(规范名,升序):`None` = legacy 派生
    /// (/v1/models 走成员快照交集), `Some([])` = 显式无变体,
    /// `Some([..])` = 固定列表,数组顺序即展示顺序。写路径经网关的
    /// `translation::ir::Effort::route_levels` 归一化。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub efforts: Option<Vec<String>>,
    /// Session affinity (sticky) for this route. `true` — the default, and the
    /// value rows predating the column and clients omitting the field get —
    /// keeps a conversation on the upstream it last succeeded on. `false`
    /// disables affinity for this route only: dispatch derives no pin key,
    /// promotes nothing and remembers nothing. It never changes which
    /// candidates are ready, only their order.
    #[serde(default = "default_sticky")]
    pub sticky: bool,
}

#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ProviderRow {
    pub id: i64,
    pub name: String,
    pub protocol: String,
    pub base_url: String,
    pub auth_scheme: String,
    pub enabled: bool,
    #[serde(default)]
    pub dns: Dns,
}

/// Auth scheme inferred from the protocol when a declaration omits it.
/// Also consumed by the GUI's provider editor — keep it the single source.
pub fn default_auth_scheme(protocol: &str) -> &'static str {
    match protocol {
        "anthropic_messages" => "x_api_key",
        "gemini" => "x_goog_api_key",
        _ => "bearer",
    }
}

#[derive(Debug)]
pub struct ProviderInput<'a> {
    pub name: &'a str,
    pub protocol: &'a str,
    pub base_url: &'a str,
    pub auth_scheme: Option<&'a str>,
    pub enabled: bool,
    pub dns: Dns,
}

/// Gateway key row for admin listing.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GatewayKeyRow {
    pub id: i64,
    /// Original key (plaintext, for display and copy in admin UI).
    pub key: String,
    pub label: String,
    pub enabled: bool,
    /// Owning user and that user's login.
    pub user_id: i64,
    pub login: String,
    pub created_at: Timestamp,
    pub created_by: Option<String>,
    pub last_used_at: Option<Timestamp>,
    pub disabled_at: Option<Timestamp>,
    /// After this instant the key no longer authenticates; `None` = never.
    pub expires_at: Option<Timestamp>,
    /// Cumulative spending cap, micro-USD; `None` = unlimited.
    pub quota_microus: Option<i64>,
    /// Micro-USD charged through this key so far (the sum of its charge
    /// entries, kept by settlement).
    pub spent_microus: i64,
    pub route_aliases: Option<Vec<String>>,
}

/// The terms a key is created with, already validated by the gateway's
/// `key_terms` module.
#[derive(Debug, Clone, Default)]
pub struct KeyTerms {
    /// `None` = never expires.
    pub expires_at: Option<Timestamp>,
    /// Cumulative cap in micro-USD; `None` = unlimited.
    pub quota_microus: Option<i64>,
    /// Route visibility: `None` inherits, an array is a whitelist.
    pub route_aliases: Option<Vec<String>>,
}

/// Partial key update: `None` leaves a field untouched. `expires_at` and
/// `quota_microus` are three-state: `Some(None)` clears the expiry or the
/// cap. Values are already validated by the gateway's `key_terms` module.
#[derive(Debug, Clone, Copy, Default)]
pub struct GatewayKeyPatch<'a> {
    pub label: Option<&'a str>,
    pub enabled: Option<bool>,
    pub expires_at: Option<Option<Timestamp>>,
    pub quota_microus: Option<Option<i64>>,
    pub route_aliases: Option<Option<&'a [String]>>,
}

/// Login of the built-in user that owns pre-existing and config-seeded keys
/// (created by migration 0012, member of the zero-rate `internal` group).
///
/// Its keys belong to no real user identity, so the usage client and user
/// series name them by bare label ([`crate::store::usage::usage_trend`]) rather
/// than `login/label` or an owner aggregate, and the admin UI lists them by
/// label rather than by login.
pub const OWNER_LOGIN: &str = "owner";

/// Authenticated caller identity: one gateway key joined with its owning user
/// and that user's group, read in a single query so auth, admission and
/// pricing all see the same snapshot.
#[derive(Debug, Clone)]
pub struct Principal {
    pub key_id: i64,
    pub key_label: String,
    pub key_enabled: bool,
    pub key_expires_at: Option<Timestamp>,
    /// The key's cumulative spending cap, micro-USD; `None` = unlimited.
    pub key_quota_microus: Option<i64>,
    /// Micro-USD charged through the key so far (lags settlement by up to
    /// one ledger flush).
    pub key_spent_microus: i64,
    pub user_id: i64,
    pub login: String,
    pub user_enabled: bool,
    pub group_id: i64,
    pub group_rate_bp: i64,
    /// User-level rate override; `None` means the group rate applies.
    pub user_rate_bp: Option<i64>,
    pub balance_microus: i64,
    pub max_concurrent: i32,
    /// Route whitelist from the group; `None` means every route is visible.
    pub group_route_aliases: Option<Vec<String>>,
    /// User-level route whitelist; `None` inherits the group.
    pub user_route_aliases: Option<Vec<String>>,
    /// Key-level route whitelist; `None` inherits the user.
    pub key_route_aliases: Option<Vec<String>>,
}

/// One user for the admin and self-service views: the row joined with its
/// group's name and rate. `rate_bp` is the user override (`None` = the group
/// rate applies); `crate::billing::effective_rate_bp` combines the two.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UserRow {
    pub id: i64,
    pub login: String,
    pub display_name: String,
    pub enabled: bool,
    pub group_id: i64,
    pub group_name: String,
    pub rate_bp: Option<i64>,
    pub group_rate_bp: i64,
    pub balance_microus: i64,
    pub max_concurrent: i32,
    pub rpm: Option<i32>,
    #[cfg_attr(feature = "sqlx", sqlx(try_from = "jiff_sqlx::Timestamp"))]
    pub created_at: Timestamp,
    pub route_aliases: Option<Vec<String>>,
}

/// One user group with its member count. `route_aliases` `None` means every
/// route is visible; an array is the whitelist. The built-in `internal`
/// group (rate 0, owner of the built-in `owner` user) is an ordinary row:
/// changing its rate or whitelist changes what in-house callers pay and see.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GroupRow {
    pub id: i64,
    pub name: String,
    pub rate_bp: i64,
    pub route_aliases: Option<Vec<String>>,
    pub user_count: i64,
}

/// Fields of a new user. The balance always starts at zero: money only
/// enters through a ledger entry.
#[derive(Debug, Clone)]
pub struct NewUser<'a> {
    pub login: &'a str,
    pub display_name: &'a str,
    pub group_id: i64,
    pub rate_bp: Option<i64>,
    pub max_concurrent: Option<i32>,
    pub route_aliases: Option<Option<&'a [String]>>,
}

/// Partial user update: `None` leaves a field untouched. `rate_bp` is
/// three-state: `Some(None)` clears the override back to the group rate.
/// The balance is deliberately absent; it changes only with a ledger entry.
#[derive(Debug, Clone, Default)]
pub struct UserPatch<'a> {
    pub display_name: Option<&'a str>,
    pub enabled: Option<bool>,
    pub group_id: Option<i64>,
    pub rate_bp: Option<Option<i64>>,
    pub max_concurrent: Option<i32>,
    pub route_aliases: Option<Option<&'a [String]>>,
}

/// Partial group update: `None` leaves a field untouched. `route_aliases`
/// is three-state: `Some(None)` makes every route visible again.
#[derive(Debug, Clone, Copy, Default)]
pub struct GroupPatch<'a> {
    pub name: Option<&'a str>,
    pub rate_bp: Option<i64>,
    pub route_aliases: Option<Option<&'a [String]>>,
}

/// Caller filter shared by the usage reads. `None` (no filter) = every
/// caller; `Null` = only unidentified rows (caller_key IS NULL: in-process
/// calls and history from before loopback access was closed); `Key` = one
/// gateway key, by id (labels are only unique per user, so a label cannot
/// name a key); `User` = every key one user owns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerFilter {
    Null,
    Key(i64),
    User(i64),
}

/// SQL bind values of an optional [`CallerFilter`]: the kind (`NULL` = no
/// filter) and the id it compares against (a key id or a user id).
pub struct CallerBinds {
    pub kind: Option<&'static str>,
    pub id: Option<i64>,
}

impl From<Option<CallerFilter>> for CallerBinds {
    fn from(caller: Option<CallerFilter>) -> Self {
        let (kind, id) = match caller {
            None => (None, None),
            Some(CallerFilter::Null) => (Some("null"), None),
            Some(CallerFilter::Key(key_id)) => (Some("key"), Some(key_id)),
            Some(CallerFilter::User(user_id)) => (Some("user"), Some(user_id)),
        };
        Self { kind, id }
    }
}

/// One day × alias usage aggregate over `gateway_requests`.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct UsageRow {
    /// UTC day, `YYYY-MM-DD`.
    pub day: String,
    pub alias: Option<String>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_input_tokens: i64,
    pub requests: i64,
    pub cost_usd: Option<f64>,
}

/// Category dimension of the usage trend chart (the GUI's 拆分维度 switch).
/// The serde names are the wire spelling of the `/api/usage/trend` `split`
/// query parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrendSplit {
    /// Route alias (NULL = a direct `provider/model` call).
    Route,
    /// Upstream-served model id (`served_model`): lowercased so case variants
    /// dedupe, and with a leading vendor namespace stripped (`deepseek/x` → `x`)
    /// so one model under several namespaces is a single category.
    Model,
    /// Provider name (joined from `gateway_providers`).
    Provider,
    /// Client identity: the UA's name (`agent`) wins, the gateway key falls
    /// back as `login/label` (labels are only unique per user; a one-user
    /// scope, and the built-in owner's keys, show the bare label). Rows with
    /// neither group as NULL (the GUI renders them as 本机).
    Client,
    /// User identity: the built-in owner's requests are split by caller key
    /// (bare label, one series per key, no agent override), while every real
    /// user's keys aggregate into one series per login (`users.login` joined
    /// on `user_id`). Rows with no owning user stay NULL; the GUI displays
    /// NULL as （未归属）.
    User,
}

/// One bucket × category aggregate behind the usage trend chart.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct TrendRow {
    /// Bucket label in the caller's local wall clock (the GUI passes its
    /// offset; the SQL shifts by it): `YYYY-MM-DD`, or `YYYY-MM-DD HH24:00`
    /// for a sub-day window (hourly buckets).
    pub bucket: String,
    /// Category value; NULL alias/model/provider falls back in the GUI.
    pub category: Option<String>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_input_tokens: i64,
    pub requests: i64,
    /// Attempts that ended in an error (same convention as [`UsageWindow`]).
    pub failed: i64,
    pub cost_usd: Option<f64>,
    /// Amount debited to users, micro-USD (sum of `charged_microus`; 0 when
    /// nothing was charged).
    pub charged_microus: i64,
    /// Output tokens over successful rows — the per-category speed numerator.
    pub timed_output: i64,
    /// Summed wall time of successful rows — the duration card's denominator.
    pub timed_ms: i64,
    /// Decode-window milliseconds over successful rows (total_ms - ttft_ms)
    /// — the per-category speed denominator.
    pub decode_ms: i64,
}

/// A window buckets hourly up to this span, else daily (a local calendar day
/// is 23–25 hours under DST, so a day still reads as hours). Shared by
/// [`usage_trend`]'s SQL and the GUI's bucket grid so the two always agree.
pub fn hourly_buckets(since: Timestamp, until: Timestamp) -> bool {
    until.duration_since(since) <= SignedDuration::from_hours(25)
}

/// Whole-window usage aggregates behind the KPI cards (one row; the daily ×
/// alias split stays with [`UsageRow`]). `cached_input_tokens` is already
/// contained in `input_tokens` (the gateway's `protocol::usage` contract) —
/// never add it to a total again.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct UsageWindow {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_input_tokens: i64,
    pub requests: i64,
    /// Attempts that ended in an error (the ledger's unit is the attempt).
    pub failed: i64,
    /// Sum over priced rows; None when no row was priced.
    pub cost_usd: Option<f64>,
    /// Amount debited to users, micro-USD (sum of `charged_microus`; 0 when
    /// nothing was charged).
    pub charged_microus: i64,
    /// Successful rows with usage but no known price (not counted in cost).
    pub unpriced: i64,
    /// Output tokens over successful rows — the speed card's numerator.
    pub timed_output: i64,
    /// Total milliseconds over successful rows — the duration card's denominator.
    pub timed_ms: i64,
    /// Decode-window milliseconds over successful rows (total_ms - ttft_ms)
    /// — the speed card's denominator.
    pub decode_ms: i64,
}

/// One `gateway_requests` row (the request log).
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RequestRow {
    pub id: i64,
    #[cfg_attr(feature = "sqlx", sqlx(try_from = "jiff_sqlx::Timestamp"))]
    pub ts: Timestamp,
    pub protocol: String,
    /// The client-facing protocol (None: rows predating migration 0018).
    pub client_protocol: Option<String>,
    /// The reasoning effort the client asked for (None = none named / pre-0019).
    pub effort: Option<String>,
    pub alias: Option<String>,
    pub provider_id: Option<i64>,
    pub provider_key_id: Option<i64>,
    pub model: Option<String>,
    pub served_model: Option<String>,
    pub status: i32,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cached_input_tokens: Option<i64>,
    pub cache_creation_input_tokens: Option<i64>,
    pub total_ms: Option<i32>,
    /// Time to first content, ms (0017; NULL = non-streaming / no content).
    pub ttft_ms: Option<i64>,
    pub cost_usd: Option<f64>,
    pub error: Option<String>,
    /// Who called (the gateway key label; None = in-process caller or a row
    /// from before loopback access was closed).
    pub caller_key: Option<String>,
    /// Which client the request's User-Agent named (None = no User-Agent or an
    /// in-process call; rows predating 0014).
    pub agent: Option<String>,
    /// The dispatch request id (`req_<uuid>`), correlating the row with its
    /// routing trace (0021; None for earlier rows).
    pub request_id: Option<String>,
    /// The serving account's label (LEFT JOIN on provider_key_id; None when the
    /// request had no key — e.g. a pre-candidate failure — or the key is gone).
    pub key_label: Option<String>,
    /// The user owning the caller's gateway key (0013; None = in-process call
    /// or an unattributed historical row).
    pub user_id: Option<i64>,
    /// That user's login (LEFT JOIN on user_id; None when `user_id` is None).
    pub login: Option<String>,
    /// The caller's gateway key id (0013; None as for `user_id`).
    pub gateway_key_id: Option<i64>,
    /// Amount debited for this attempt, micro-USD (0014; None = not charged).
    pub charged_microus: Option<i64>,
    /// The caller's effective rate at request time, basis points (0014; None
    /// = in-process call or a row predating billing).
    pub rate_bp: Option<i64>,
}

/// Which request statuses a listing admits. `Ok` is exactly 2xx; `Error` is
/// its complement (including nonstandard statuses outside 100..599). `All`
/// imposes no status restriction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestStatus {
    #[default]
    All,
    Ok,
    Error,
}

impl RequestStatus {
    /// The status arm the listing SQL matches (never caller-supplied text).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

/// Optional predicates for [`list_recent_requests`]. Every `None` field and
/// [`RequestStatus::All`] means "no restriction"; the zero value is the
/// unfiltered listing. `since` is inclusive, `until` exclusive.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestFilter {
    pub since: Option<Timestamp>,
    pub until: Option<Timestamp>,
    pub user_id: Option<i64>,
    pub key_id: Option<i64>,
    pub status: RequestStatus,
}

/// One unexpired cooldown row, as the in-memory rest cache seeds itself from PG.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ActiveRestRow {
    pub key_id: i64,
    /// NULL = the whole key rests; a model id cools only that (key, model) pair.
    pub model: Option<String>,
    #[cfg_attr(feature = "sqlx", sqlx(try_from = "jiff_sqlx::Timestamp"))]
    pub rest_until: Timestamp,
    pub reason: Option<String>,
}

/// One active cooldown, joined with provider/key names so UIs can read them directly.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RestRow {
    pub key_id: i64,
    pub provider_id: i64,
    /// NULL = the whole key rests; a model id cools only that (key, model) pair.
    pub model: Option<String>,
    #[cfg_attr(feature = "sqlx", sqlx(try_from = "jiff_sqlx::Timestamp"))]
    pub rest_until: Timestamp,
    pub reason: Option<String>,
    pub provider_name: String,
    pub key_label: String,
}

/// One group with its member key ids (ascending). An empty group has no ids.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KeyGroupView {
    pub id: i64,
    pub name: String,
    pub key_ids: Vec<i64>,
}

/// One volume tier: a request whose prompt total is
/// strictly above `above` bills whole at the tier's unit prices.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PriceTier {
    pub above: i64,
    #[serde(default)]
    pub input_usd: f64,
    #[serde(default)]
    pub output_usd: f64,
    #[serde(default)]
    pub cache_read_usd: f64,
    #[serde(default)]
    pub cache_write_usd: f64,
    #[serde(default)]
    pub cache_write_1h_usd: Option<f64>,
}

/// The flat unit prices one request bills at.
#[derive(Clone, Copy)]
pub struct UnitPrices {
    input: f64,
    output: f64,
    cache_read: f64,
    cache_write: f64,
    cache_write_1h: Option<f64>,
}

/// Price per million tokens (USD) — flat unit prices plus optional volume
/// tiers. A request's cost comes from
/// [`ModelPrice::cost_split`].
#[derive(Clone, Debug)]
pub struct ModelPrice {
    pub input_usd: f64,
    pub output_usd: f64,
    pub cache_read_usd: f64,
    pub cache_write_usd: f64,
    /// The 1-hour cache-write price; `None` bills the whole write at the
    /// 5-minute price. A Claude model's missing one is
    /// defaulted to 2x input at load time (Anthropic
    /// bills the 1-hour TTL at 2x the 5-minute one for every model).
    pub cache_write_1h_usd: Option<f64>,
    /// Volume tiers ascending by `above`; empty = flat pricing.
    pub tiers: Vec<PriceTier>,
}

impl ModelPrice {
    /// Build one price from a `(input, output, cache_read, cache_write,
    /// cache_write_1h, tiers)` DB row, applying the Claude one-hour default.
    /// Shared by the hot-path DB lookup and the startup cache load so the two
    /// cannot disagree about a price.
    pub fn parse_price_row(model: &str, row: PriceRow) -> anyhow::Result<Self> {
        let (input_usd, output_usd, cache_read_usd, cache_write_usd, cache_write_1h_usd, tiers) =
            row;
        let tiers = match tiers {
            Some(json) => serde_json::from_str::<Vec<PriceTier>>(&json)?,
            None => Vec::new(),
        };
        Ok(Self {
            input_usd,
            output_usd,
            cache_read_usd,
            cache_write_usd,
            cache_write_1h_usd: cache_write_1h_usd
                .or_else(|| claude_one_hour_default(model, input_usd, cache_write_usd)),
            tiers,
        })
    }

    /// The request bills whole at the unit prices of the
    /// highest tier its prompt total passes (OpenAI counts a request's input
    /// with its cached tokens in it, and the tier is chosen on that total),
    /// then per bucket — non-cached input, output, cache read, and the cache
    /// write split into its 1-hour and 5-minute parts. `input_tokens` is the
    /// kernel-normalized prompt total (cached and written tokens included).
    /// Reasoning tokens bill as output with every vendor and are already
    /// inside the output count.
    pub fn cost_split(
        &self,
        input_tokens: i64,
        output_tokens: i64,
        cached_input: i64,
        cache_write: i64,
        cache_write_1h: i64,
    ) -> f64 {
        let prompt = input_tokens.max(0);
        let unit = self.at(prompt);
        // The buckets partition the prompt (the kernels normalize them mutually
        // exclusive; nonsense input clamps without double-counting): the read
        // takes what it can of the prompt, the write takes what is left, the
        // rest is non-cached input.
        let read = cached_input.clamp(0, prompt);
        let written = cache_write.clamp(0, prompt - read);
        let write_1h = cache_write_1h.clamp(0, written) as f64;
        let one_hour = unit.cache_write_1h.unwrap_or(unit.cache_write);
        let non_cached = (prompt - read - written) as f64;
        (non_cached * unit.input
            + output_tokens.max(0) as f64 * unit.output
            + read as f64 * unit.cache_read
            + (written as f64 - write_1h) * unit.cache_write
            + write_1h * one_hour)
            / 1_000_000.0
    }

    /// The flat unit prices a request with this prompt total
    /// bills at — of the highest tier it is over, else the base price.
    fn at(&self, prompt: i64) -> UnitPrices {
        let mut flat = UnitPrices {
            input: self.input_usd,
            output: self.output_usd,
            cache_read: self.cache_read_usd,
            cache_write: self.cache_write_usd,
            cache_write_1h: self.cache_write_1h_usd,
        };
        for tier in &self.tiers {
            if prompt > tier.above {
                flat = UnitPrices {
                    input: tier.input_usd,
                    output: tier.output_usd,
                    cache_read: tier.cache_read_usd,
                    cache_write: tier.cache_write_usd,
                    cache_write_1h: tier.cache_write_1h_usd,
                };
            }
        }
        flat
    }
}

pub type PriceRow = (f64, f64, f64, f64, Option<f64>, Option<String>);

/// Latest successful request time per (key, served model), for the routes
/// stage's "上次成功" marker on idle entries.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ModelSuccessRow {
    pub key_id: i64,
    pub served_model: String,
    #[cfg_attr(feature = "sqlx", sqlx(try_from = "jiff_sqlx::Timestamp"))]
    pub last_ok: Timestamp,
}

/// One debit to settle: the amount a request costs its user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Charge {
    pub user_id: i64,
    /// The dispatch request id; the idempotency key of the charge.
    pub request_id: String,
    /// Amount to debit, positive micro-USD (stored negated).
    pub amount_microus: i64,
    /// Provider cost snapshot, micro-USD (None when it could not be converted).
    pub cost_microus: Option<i64>,
    /// The caller's effective rate at request time, basis points (`None`
    /// when the row did not record one; stored as NULL).
    pub rate_bp: Option<i64>,
    /// The gateway key the request used (`None` when the row did not record
    /// one); its `spent_microus` grows with the charge.
    pub gateway_key_id: Option<i64>,
}

/// What one [`settle_charges`] call did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SettleReport {
    /// Charges written (and debited).
    pub settled: usize,
    /// Charges whose request id was already charged; skipped, no debit.
    pub duplicates: usize,
    /// Distinct user ids that no longer exist; their charges were skipped
    /// (retrying cannot succeed, so the caller drops them).
    pub unknown_users: Vec<i64>,
    /// Number of charges skipped because their user no longer exists.
    pub unknown_charges: usize,
    /// Charges skipped because negating the amount or applying it to the
    /// balance would overflow `i64` (retrying cannot succeed).
    pub overflowed: Vec<Overflowed>,
}

/// A charge [`settle_charges`] skipped on `i64` overflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overflowed {
    pub user_id: i64,
    pub request_id: String,
}

/// The answer of `GET /api/users/{id}/reconcile`: the stored balances next
/// to the ledger sums, the request log's charge total next to the ledger's
/// (`uncollected_microus` is the gap), and the server's verdict on whether
/// everything agrees.
///
/// It lives next to [`Reconciliation`] because both ends of the wire need it:
/// the handler serializes it and the GUI deserializes it (the GUI re-exports it
/// as `gateway_client::ReconcileReport`). Flattening the report means a
/// field added there reaches the GUI without a second place to edit.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ReconcileReport {
    /// The numbers, flattened into the response object.
    #[serde(flatten)]
    pub report: Reconciliation,
    /// [`Reconciliation::is_consistent`] as of the same read.
    pub consistent: bool,
}

/// A user's stored balance next to the sum of their ledger entries, the same
/// check for each of their keys, and the request log's total charge next to
/// the ledger's; each pair must be equal, and the two totals must agree.
///
/// The pairs are written by one transaction ([`settle_charges`]) and therefore
/// agree by construction; [`Self::uncollected_microus`] is the check that can
/// actually disagree, because it compares the money the request log says was
/// owed (`gateway_requests.charged_microus`, written at dispatch) with the
/// money the ledger took.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Reconciliation {
    pub balance_microus: i64,
    pub entries_sum_microus: i64,
    /// The total the request log says this user should have been charged,
    /// micro-USD, over settled requests only (positive).
    pub requests_sum_microus: i64,
    /// `requests_sum_microus - charged_total`: positive means the ledger did
    /// not take charges the request log recorded — lost revenue, or money
    /// still waiting in the writer's retry queue after a failed settlement;
    /// negative means the ledger charged more than the request rows account
    /// for.
    pub uncollected_microus: i64,
    /// One row per key the user owns, by key id.
    pub keys: Vec<KeyReconciliation>,
}

impl Reconciliation {
    /// Whether every pair the ledger promises agrees: the stored balance with
    /// its entries, each key's spend with its charge entries, and the charged
    /// total with the request log. A non-zero [`Self::uncollected_microus`] is
    /// real money and makes the user inconsistent even when the local pairs
    /// match.
    #[must_use]
    pub fn is_consistent(&self) -> bool {
        let keys_agree = self
            .keys
            .iter()
            .all(|key| key.spent_microus == key.entries_sum_microus);
        self.balance_microus == self.entries_sum_microus
            && keys_agree
            && self.uncollected_microus == 0
    }
}

/// A key's stored spend next to the negated sum of its charge entries.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KeyReconciliation {
    pub key_id: i64,
    pub spent_microus: i64,
    pub entries_sum_microus: i64,
}

/// A manual balance change made by an operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditKind {
    /// Money paid in.
    Topup,
    /// A correction in either direction.
    Adjust,
}

impl CreditKind {
    /// The `billing_entries.kind` value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            CreditKind::Topup => "topup",
            CreditKind::Adjust => "adjust",
        }
    }
}

/// One ledger entry as stored.
#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EntryRow {
    pub id: i64,
    pub user_id: i64,
    pub kind: String,
    /// Signed: charges are negative, top-ups positive.
    pub amount_microus: i64,
    pub balance_after_microus: i64,
    pub request_id: Option<String>,
    pub cost_microus: Option<i64>,
    pub rate_bp: Option<i64>,
    /// The key a charge was made through; `None` on other kinds.
    pub gateway_key_id: Option<i64>,
    pub note: String,
    pub operator: Option<String>,
    #[cfg_attr(feature = "sqlx", sqlx(try_from = "jiff_sqlx::Timestamp"))]
    pub created_at: Timestamp,
}

/// One recorded probe reading of one window, as the GUI's trend chart reads
/// it. Flat rather than grouped: the chart filters by key and window name.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct QuotaHistoryPoint {
    pub key_id: i64,
    pub window_name: String,
    pub used_pct: f64,
    pub probed_at: Timestamp,
}

/// One recorded prepaid balance reading, as the GUI's balance chart reads it.
/// `opens_segment` marks a segment base (first record or a top-up); `topup`
/// is the observed increase, a lower bound when spend shared the interval.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct BalanceHistoryPoint {
    pub key_id: i64,
    pub amount: f64,
    pub opens_segment: bool,
    pub topup: Option<f64>,
    pub probed_at: Timestamp,
}

fn default_route_weight() -> u16 {
    1
}

/// Session affinity is on unless a row or client says otherwise: off is an
/// explicit per-route choice, never the implied state.
fn default_sticky() -> bool {
    true
}

fn is_not_paused(paused: &bool) -> bool {
    !*paused
}

fn is_not_fallback(fallback: &bool) -> bool {
    !*fallback
}

/// A Claude model whose 1-hour cache-write price was
/// left out gets 2x input — Anthropic bills the 1-hour TTL at 2x the
/// 5-minute one for every model it prices a 5-minute write on.
pub fn claude_one_hour_default(model: &str, input_usd: f64, cache_write_usd: f64) -> Option<f64> {
    if cache_write_usd > 0.0 && model.to_ascii_lowercase().contains("claude") {
        Some(2.0 * input_usd)
    } else {
        None
    }
}

#[cfg(feature = "sqlx")]
impl<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> for GatewayKeyRow {
    fn from_row(row: &'r sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row;
        Ok(Self {
            id: row.try_get("id")?,
            key: row.try_get("key")?,
            label: row.try_get("label")?,
            enabled: row.try_get("enabled")?,
            user_id: row.try_get("user_id")?,
            login: row.try_get("login")?,
            created_at: row
                .try_get::<jiff_sqlx::Timestamp, _>("created_at")?
                .to_jiff(),
            created_by: row.try_get("created_by")?,
            last_used_at: row
                .try_get::<Option<jiff_sqlx::Timestamp>, _>("last_used_at")?
                .map(jiff_sqlx::Timestamp::to_jiff),
            disabled_at: row
                .try_get::<Option<jiff_sqlx::Timestamp>, _>("disabled_at")?
                .map(jiff_sqlx::Timestamp::to_jiff),
            expires_at: row
                .try_get::<Option<jiff_sqlx::Timestamp>, _>("expires_at")?
                .map(jiff_sqlx::Timestamp::to_jiff),
            quota_microus: row.try_get("quota_microus")?,
            spent_microus: row.try_get("spent_microus")?,
            route_aliases: row.try_get("route_aliases")?,
        })
    }
}

#[cfg(feature = "sqlx")]
impl<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> for Principal {
    fn from_row(row: &'r sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row;
        Ok(Self {
            key_id: row.try_get("key_id")?,
            key_label: row.try_get("key_label")?,
            key_enabled: row.try_get("key_enabled")?,
            key_expires_at: row
                .try_get::<Option<jiff_sqlx::Timestamp>, _>("key_expires_at")?
                .map(jiff_sqlx::Timestamp::to_jiff),
            key_quota_microus: row.try_get("key_quota_microus")?,
            key_spent_microus: row.try_get("key_spent_microus")?,
            user_id: row.try_get("user_id")?,
            login: row.try_get("login")?,
            user_enabled: row.try_get("user_enabled")?,
            group_id: row.try_get("group_id")?,
            group_rate_bp: row.try_get("group_rate_bp")?,
            user_rate_bp: row.try_get("user_rate_bp")?,
            balance_microus: row.try_get("balance_microus")?,
            max_concurrent: row.try_get("max_concurrent")?,
            group_route_aliases: row.try_get("group_route_aliases")?,
            user_route_aliases: row.try_get("user_route_aliases")?,
            key_route_aliases: row.try_get("key_route_aliases")?,
        })
    }
}

impl ProviderInput<'_> {
    pub fn resolved_auth_scheme(&self) -> &str {
        self.auth_scheme
            .unwrap_or_else(|| default_auth_scheme(self.protocol))
    }
}

impl RouteEntry {
    /// The effective rule list: `rules` when present, otherwise the legacy
    /// `active_window` as one allow-rule (its exact old meaning). The result is
    /// borrowed; it never allocates.
    pub fn rules(&self) -> Vec<AvailabilityRule> {
        if !self.rules.is_empty() {
            self.rules.clone()
        } else if let Some(window) = &self.active_window {
            vec![AvailabilityRule {
                window: window.clone(),
                effect: RuleEffect::Allow,
            }]
        } else {
            Vec::new()
        }
    }

    /// Whether this entry is available at `now`: the first rule whose window
    /// contains `now` decides; an unmatched list with rules present is ALLOWED
    /// (every rule names a window it governs, so a moment no rule covers is the
    /// unrestricted default — a deny-only list cannot accidentally deny the
    /// whole day); no rules at all means always available.
    pub fn is_available(&self, now: &ZonedDateTime) -> bool {
        let rules = self.rules();
        if rules.is_empty() {
            return true;
        }
        for rule in &rules {
            if rule.window.contains(now) {
                return rule.effect == RuleEffect::Allow;
            }
        }
        true
    }
}

impl RouteStrategy {
    /// The column spelling; kept in sync with the serde rename above.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ordered => "ordered",
            Self::Smart => "smart",
            Self::Rotate => "rotate",
            Self::Weighted => "weighted",
        }
    }

    /// Parse the column spelling; unknown values fail loudly (same posture as
    /// undecodable entries JSON — a tampered row must not dispatch wrong).
    pub fn from_column(value: &str) -> anyhow::Result<Self> {
        match value {
            "ordered" => Ok(Self::Ordered),
            "smart" => Ok(Self::Smart),
            "rotate" => Ok(Self::Rotate),
            "weighted" => Ok(Self::Weighted),
            other => anyhow::bail!("unknown route strategy {other:?}"),
        }
    }
}

impl ActiveWindow {
    fn parse_hhmm(text: &str) -> Option<Time> {
        Time::strptime("%H:%M", text).ok()
    }

    /// Persist-time validation: both ends must parse as HH:MM, and every
    /// declared day must be an ISO weekday (1..=7). `start == end` means "the
    /// whole day" — only meaningful with a day restriction (the GUI builds it
    /// for days-only entries); without `days` it is rejected (a window that
    /// always matches should just be absent).
    pub fn validate(&self) -> anyhow::Result<()> {
        let (Some(start), Some(end)) = (Self::parse_hhmm(&self.start), Self::parse_hhmm(&self.end))
        else {
            anyhow::bail!(
                "active window must be HH:MM (got {:?}–{:?})",
                self.start,
                self.end
            );
        };
        anyhow::ensure!(
            start != end || self.days.as_ref().is_some_and(|days| !days.is_empty()),
            "active window start and end must differ (unless days restrict it)"
        );
        if let Some(days) = &self.days {
            anyhow::ensure!(
                days.iter().all(|day| (1..=7).contains(day)),
                "active window days must be ISO weekdays 1..=7 (got {days:?})"
            );
        }
        Ok(())
    }

    /// Whether `now` is inside the window: the weekday test (when `days` is
    /// declared) uses the request moment's own weekday, and the time-of-day
    /// test is [start, end), wrapping across midnight when start > end —
    /// `start == end` covers the whole day (only storable with `days`). An
    /// unparseable stored window is treated as always-active (writes are
    /// validated; this is only defensive).
    pub fn contains(&self, now: &ZonedDateTime) -> bool {
        if let Some(days) = &self.days
            && !days.is_empty()
            && !days.contains(&(now.weekday().to_monday_one_offset() as u8))
        {
            return false;
        }
        let (Some(start), Some(end)) = (Self::parse_hhmm(&self.start), Self::parse_hhmm(&self.end))
        else {
            return true;
        };
        if start == end {
            return true;
        }
        let time = now.time();
        if start < end {
            time >= start && time < end
        } else {
            time >= start || time < end
        }
    }
}
