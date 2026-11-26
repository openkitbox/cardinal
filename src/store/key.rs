use jiff::Timestamp;
use jiff::ZonedDateTime;
use jiff::civil::Time;
use sqlx::PgPool;

use crate::antigravity::AntigravityOAuth;
use crate::credentials::{AuthKind, CursorOAuth, KeyCredential};
use crate::kiro::KiroOAuth;
use crate::openai::OpenaiOAuth;
use crate::opencode::OpencodeOAuth;
use crate::probe::ProbeModel;
use crate::workbuddy::WorkbuddyOAuth;

use super::key_group::AddKeyGroupsError;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ProviderKeyRow {
    pub id: i64,
    pub provider_id: i64,
    pub label: String,
    /// The row-stored plaintext credential, for `auth_kind = 'static'` rows.
    /// NULL on an OAuth row (`kiro_oidc`, `opencode_oauth`, `cursor_oauth`,
    /// `openai_oauth`, `workbuddy_oauth`, `antigravity_oauth`) by constraint — its
    /// credential lives in `oauth`, and the relay resolves it by `auth_kind`
    /// instead; only a `static` row with no key is skipped with a warning.
    pub api_key: Option<String>,
    pub enabled: bool,
    /// Single global ordering across all providers (app-maintained).
    pub position: i32,
    /// Per-key in-flight cap; NULL = unlimited.
    pub max_concurrency: Option<i32>,
    /// Whether an upstream 429 short rate limit may cool this account down
    /// (`rest_on_429`, migrations/0020). TRUE = the cooldown policy every
    /// account had before the column existed; FALSE = the Kiro "429 不冷却"
    /// setting: retry the account in place, then fail over un-rested. Only a
    /// Kiro provider's keys can change it ([`patch_provider_key`]); the relay
    /// reads it generically.
    pub rest_on_429: bool,
    /// The key's cached model-list snapshot: what its provider's /models last
    /// answered (NULL until the first successful probe). Feeds the /v1/models
    /// route-object derivation.
    pub models: Option<Vec<ProbeModel>>,
    /// Model whitelist: NULL/empty = unrestricted (every model servable);
    /// a non-empty list = the exact upstream model ids this key may serve
    /// (relay candidate filtering).
    pub allowed_models: Option<Vec<String>>,
    /// How the row authenticates upstream: `static` (the plaintext api_key
    /// above), `kiro_oidc`, `opencode_oauth`, `cursor_oauth` or `openai_oauth`
    /// The bundle is stored in `oauth`; mirrors the column's CHECK constraint
    /// (migrations/0007, 0017, 0021, 0022, 0034).
    pub auth_kind: String,
    /// The OAuth bundle of the row's `auth_kind`; NULL for every static key
    /// (the DB keeps the two credential shapes disjoint). Deliberately untyped:
    /// `auth_kind` alone says which bundle a row holds, so the typed accessors
    /// ([`ProviderKeyRow::kiro_oauth`], [`ProviderKeyRow::opencode_oauth`],
    /// [`ProviderKeyRow::cursor_oauth`], [`ProviderKeyRow::openai_oauth`])
    /// decode it and a payload that does not decode is a missing credential,
    /// never a guess. Never serialized: this row is an internal read shape and
    /// the tokens must not reach any JSON surface (the bootstrap/reveal views
    /// carry no credential).
    #[serde(skip)]
    pub oauth: Option<serde_json::Value>,
    /// When the account was archived; None = not archived. Independent of
    /// `enabled` and of group membership (migrations/0011).
    pub archived_at: Option<Timestamp>,
    /// The per-account egress proxy endpoint (https/socks5), stored verbatim
    /// with optional credentials (migrations/0028). It is a live secret: the
    /// type-level `serde(skip)` keeps it out of every JSON surface, the manual
    /// `Debug` prints only a boolean, and the non-secret projection is
    /// [`ProviderKeyView::proxy_configured`].
    #[serde(skip)]
    pub proxy_url: Option<String>,
}

impl<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> for ProviderKeyRow {
    fn from_row(row: &'r sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row;
        Ok(Self {
            id: row.try_get("id")?,
            provider_id: row.try_get("provider_id")?,
            label: row.try_get("label")?,
            api_key: row.try_get("api_key")?,
            enabled: row.try_get("enabled")?,
            position: row.try_get("position")?,
            max_concurrency: row.try_get("max_concurrency")?,
            rest_on_429: row.try_get("rest_on_429")?,
            models: row
                .try_get::<Option<sqlx::types::Json<Vec<ProbeModel>>>, _>("models")?
                .map(|json| json.0),
            allowed_models: row
                .try_get::<Option<sqlx::types::Json<Vec<String>>>, _>("allowed_models")?
                .map(|json| json.0),
            auth_kind: row.try_get("auth_kind")?,
            oauth: row
                .try_get::<Option<sqlx::types::Json<serde_json::Value>>, _>("oauth")?
                .map(|json| json.0),
            archived_at: row
                .try_get::<Option<jiff_sqlx::Timestamp>, _>("archived_at")?
                .map(jiff_sqlx::Timestamp::to_jiff),
            proxy_url: row.try_get("proxy_url")?,
        })
    }
}

/// The row as diagnostics see it: every field except the credentials.
///
/// A row carries two live secrets — the plaintext `api_key` and the OAuth
/// bundle in `oauth` (an access and a refresh token) — and `relay::candidates`
/// derives `Debug` over this type, so one `{:?}` would put them in a log line.
/// Both print as `<redacted>`; nothing in the gateway needs their debug form.
impl std::fmt::Debug for ProviderKeyRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderKeyRow")
            .field("id", &self.id)
            .field("provider_id", &self.provider_id)
            .field("label", &self.label)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("enabled", &self.enabled)
            .field("position", &self.position)
            .field("max_concurrency", &self.max_concurrency)
            .field("rest_on_429", &self.rest_on_429)
            .field("models", &self.models)
            .field("allowed_models", &self.allowed_models)
            .field("auth_kind", &self.auth_kind)
            .field("oauth", &self.oauth.as_ref().map(|_| "<redacted>"))
            .field("archived_at", &self.archived_at)
            .field("proxy_configured", &self.proxy_url.is_some())
            .finish()
    }
}

impl ProviderKeyRow {
    /// Whether the key may be probed and dispatched: enabled and not archived.
    #[must_use]
    pub fn active(&self) -> bool {
        self.enabled && self.archived_at.is_none()
    }

    /// The row's Kiro OIDC bundle in its typed form.
    ///
    /// `None` when the row is not a `kiro_oidc` row or the stored JSON no
    /// longer decodes into a bundle: a credential the reader cannot type-check
    /// is a missing credential, so the caller skips the row instead of guessing
    /// at its contents. The decode borrows the stored JSON — no copy per read.
    #[must_use]
    pub fn kiro_oauth(&self) -> Option<KiroOAuth> {
        if self.auth_kind != AuthKind::KiroOidc.as_str() {
            return None;
        }
        decode_stored_bundle(self.oauth.as_ref()?)
    }

    /// The row's OpenCode Console bundle in its typed form; same contract as
    /// [`Self::kiro_oauth`].
    #[must_use]
    pub fn opencode_oauth(&self) -> Option<OpencodeOAuth> {
        if self.auth_kind != AuthKind::OpencodeOauth.as_str() {
            return None;
        }
        decode_stored_bundle(self.oauth.as_ref()?)
    }

    /// The row's Cursor browser-login bundle in its typed form; same contract
    /// as [`Self::kiro_oauth`].
    #[must_use]
    pub fn cursor_oauth(&self) -> Option<CursorOAuth> {
        if self.auth_kind != AuthKind::CursorOauth.as_str() {
            return None;
        }
        decode_stored_bundle(self.oauth.as_ref()?)
    }

    /// The row's OpenAI Codex (ChatGPT subscription) bundle in its typed form;
    /// same contract as [`Self::kiro_oauth`].
    #[must_use]
    pub fn openai_oauth(&self) -> Option<OpenaiOAuth> {
        if self.auth_kind != AuthKind::OpenaiOauth.as_str() {
            return None;
        }
        decode_stored_bundle(self.oauth.as_ref()?)
    }

    /// The row's WorkBuddy account bundle in its typed form.
    #[must_use]
    pub fn workbuddy_oauth(&self) -> Option<WorkbuddyOAuth> {
        if self.auth_kind != AuthKind::WorkbuddyOauth.as_str() {
            return None;
        }
        decode_stored_bundle(self.oauth.as_ref()?)
    }

    /// The row's Antigravity Google OAuth bundle in typed form.
    #[must_use]
    pub fn antigravity_oauth(&self) -> Option<AntigravityOAuth> {
        if self.auth_kind != AuthKind::AntigravityOauth.as_str() {
            return None;
        }
        decode_stored_bundle(self.oauth.as_ref()?)
    }
}

/// Decode one stored bundle straight from the borrowed JSON (serde_json drives
/// the typed decode from `&Value`, so a row read costs no clone). A failure
/// means "no usable credential", not "corrupt row": the row still dispatches or
/// not according to its kind, and the caller decides how loudly to skip it.
fn decode_stored_bundle<T>(value: &serde_json::Value) -> Option<T>
where
    T: serde::de::DeserializeOwned,
{
    T::deserialize(value).ok()
}

/// Validate a proxy URL before it is persisted. This is the one save-time
/// check every create/patch path calls; it delegates entirely to the shared
/// pure parser so there is a single set of accepted schemes and shapes. The
/// returned error's `Display` is a fixed, input-free message — no host, user
/// or password ever reaches a response or a log.
pub(crate) fn validate_proxy_url(url: &str) -> anyhow::Result<()> {
    crate::upstream::ProxySpec::parse(url)
        .map(|_| ())
        .map_err(anyhow::Error::from)
}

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
    pub inflight: Option<i32>,
    /// Whether a 429 rate limit cools the account down; see
    /// [`ProviderKeyRow::rest_on_429`].
    pub rest_on_429: bool,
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

impl ProviderKeyView {
    pub fn new(row: &ProviderKeyRow, inflight: Option<i32>) -> Self {
        // The bundle is decoded once per row; only the display projection is
        // kept, so the tokens never reach the view (and the decode's String
        // fields are moved out, not cloned).
        // Each accessor answers only for its own auth_kind.
        let (account, organization, email, plan_type) =
            if row.auth_kind == AuthKind::OpencodeOauth.as_str() {
                let OpenCodeIdentityProjection { email, org_name } = row
                    .oauth
                    .as_ref()
                    .and_then(opencode_identity_projection)
                    .unwrap_or_default();
                (email, org_name, None, None)
            } else if row.auth_kind == AuthKind::CursorOauth.as_str() {
                let CursorIdentityProjection { email, team_id } = row
                    .oauth
                    .as_ref()
                    .and_then(cursor_identity_projection)
                    .unwrap_or_default();
                (
                    email,
                    team_id.map(|team_id| format!("团队 {team_id}")),
                    None,
                    None,
                )
            } else if row.auth_kind == AuthKind::OpenaiOauth.as_str() {
                let OpenaiIdentityProjection { email, plan_type } = row
                    .oauth
                    .as_ref()
                    .and_then(openai_identity_projection)
                    .unwrap_or_default();
                (None, None, email, plan_type)
            } else if row.auth_kind == AuthKind::AntigravityOauth.as_str() {
                let AntigravityIdentityProjection { email, tier } = row
                    .oauth
                    .as_ref()
                    .and_then(antigravity_identity_projection)
                    .unwrap_or_default();
                (None, None, email, tier)
            } else if row.auth_kind == AuthKind::WorkbuddyOauth.as_str() {
                let WorkbuddyIdentityProjection { name, uid } = row
                    .oauth
                    .as_ref()
                    .and_then(workbuddy_identity_projection)
                    .unwrap_or_default();
                (name.or(uid), None, None, None)
            } else {
                (None, None, None, None)
            };
        Self {
            id: row.id,
            provider_id: row.provider_id,
            label: row.label.clone(),
            enabled: row.enabled,
            position: row.position,
            max_concurrency: row.max_concurrency,
            inflight,
            rest_on_429: row.rest_on_429,
            models: row.models.clone(),
            allowed_models: row.allowed_models.clone(),
            auth_kind: row.auth_kind.clone(),
            account,
            email,
            plan_type,
            organization,
            archived_at: row.archived_at,
            proxy_configured: row.proxy_url.is_some(),
        }
    }
}

/// The display-only identity fields of an OpenAI OAuth bundle. This projection
/// intentionally never deserializes the secret token fields.
#[derive(Default)]
struct OpenaiIdentityProjection {
    email: Option<String>,
    plan_type: Option<String>,
}

/// The display-only identity fields of an OpenCode OAuth bundle. This
/// projection intentionally never deserializes the secret token fields.
#[derive(Default)]
struct OpenCodeIdentityProjection {
    email: Option<String>,
    org_name: Option<String>,
}

fn opencode_identity_projection(value: &serde_json::Value) -> Option<OpenCodeIdentityProjection> {
    let object = value.as_object()?;
    Some(OpenCodeIdentityProjection {
        email: object
            .get("email")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        org_name: object
            .get("org_name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

/// The display-only identity fields of a Cursor OAuth bundle. This projection
/// intentionally never deserializes the secret token fields.
#[derive(Default)]
struct CursorIdentityProjection {
    email: Option<String>,
    team_id: Option<String>,
}

fn cursor_identity_projection(value: &serde_json::Value) -> Option<CursorIdentityProjection> {
    let object = value.as_object()?;
    Some(CursorIdentityProjection {
        email: object
            .get("email")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        team_id: object
            .get("team_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

fn openai_identity_projection(value: &serde_json::Value) -> Option<OpenaiIdentityProjection> {
    let object = value.as_object()?;
    Some(OpenaiIdentityProjection {
        email: object
            .get("email")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        plan_type: object
            .get("plan_type")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

/// The credential-free identity fields of an Antigravity OAuth bundle.
#[derive(Default)]
struct AntigravityIdentityProjection {
    email: Option<String>,
    tier: Option<String>,
}

fn antigravity_identity_projection(
    value: &serde_json::Value,
) -> Option<AntigravityIdentityProjection> {
    let object = value.as_object()?;
    Some(AntigravityIdentityProjection {
        email: object
            .get("email")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        tier: object
            .get("tier")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    })
}

/// The display-only identity of a WorkBuddy OAuth bundle: a human-readable
/// account name, falling back to the uid. Like the other projections this never
/// reads the secret token fields — only these two display strings reach the DTO.
#[derive(Default)]
struct WorkbuddyIdentityProjection {
    name: Option<String>,
    uid: Option<String>,
}

fn workbuddy_identity_projection(value: &serde_json::Value) -> Option<WorkbuddyIdentityProjection> {
    let object = value.as_object()?;
    let field = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };
    Some(WorkbuddyIdentityProjection {
        name: field("account_name"),
        uid: field("uid"),
    })
}

/// The `auth_kind` of a payload that predates the field: a row of that era
/// authenticated with its plaintext api_key.
fn static_auth_kind() -> String {
    AuthKind::Static.as_str().to_owned()
}

/// One provider's keys in global (position, id) order.
pub async fn list_provider_keys(
    pool: &PgPool,
    provider_id: i64,
) -> anyhow::Result<Vec<ProviderKeyRow>> {
    let rows = sqlx::query_as::<_, ProviderKeyRow>(
    "SELECT id, provider_id, label, api_key, enabled, position, max_concurrency, rest_on_429, models, allowed_models, auth_kind, oauth, archived_at, proxy_url FROM gateway_provider_keys
         WHERE provider_id = $1 ORDER BY position, id",
  )
  .bind(provider_id)
  .fetch_all(pool)
  .await?;
    Ok(rows)
}

/// Every key across all providers, in global (position, id) order — the
/// /v1/models route-object derivation resolves route entries against it.
pub async fn list_all_keys(pool: &PgPool) -> anyhow::Result<Vec<ProviderKeyRow>> {
    let rows = sqlx::query_as::<_, ProviderKeyRow>(
    "SELECT id, provider_id, label, api_key, enabled, position, max_concurrency, rest_on_429, models, allowed_models, auth_kind, oauth, archived_at, proxy_url FROM gateway_provider_keys
         ORDER BY position, id",
  )
  .fetch_all(pool)
  .await?;
    Ok(rows)
}

/// The (key id, model snapshot) rows the /v1/models route-object derivation
/// needs — nothing else: no api_key plaintext, no concurrency lookups. Route
/// entries name one account each, so keys are matched by id.
/// Only enabled, unarchived keys are listed: a disabled or archived account
/// serves nothing, so it must not void or narrow a route's derived attributes.
/// (The live `/v1/models` path is `relay::route_cache::servable_key_models`,
/// which additionally requires the provider to be enabled.)
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, sqlx::FromRow)]
pub struct KeyModels {
    pub id: i64,
    #[sqlx(json(nullable))]
    pub models: Option<Vec<ProbeModel>>,
    /// The key's model whitelist (NULL/empty = every model). The /v1/models
    /// derivation honors it: a route entry whose key does not serve the entry's
    /// model contributes nothing, so we never advertise a model that would 404.
    #[sqlx(json(nullable))]
    pub allowed_models: Option<Vec<String>>,
}

pub async fn list_all_key_models(pool: &PgPool) -> anyhow::Result<Vec<KeyModels>> {
    let rows = sqlx::query_as::<_, KeyModels>(
        "SELECT id, models, allowed_models FROM gateway_provider_keys
     WHERE enabled AND archived_at IS NULL
     ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// One enabled account's model snapshot under its enabled provider — the
/// direct `provider/model` half of the chat picker's model list.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, sqlx::FromRow)]
pub struct EnabledKeyModels {
    pub provider: String,
    /// Probe snapshot; None until the account was probed once.
    #[sqlx(json(nullable))]
    pub models: Option<Vec<ProbeModel>>,
    #[sqlx(json(nullable))]
    pub allowed_models: Option<Vec<String>>,
}

/// Enabled providers' enabled, unarchived keys with their model snapshots
/// (provider order, then global key order).
pub async fn list_enabled_key_models(pool: &PgPool) -> anyhow::Result<Vec<EnabledKeyModels>> {
    let rows = sqlx::query_as::<_, EnabledKeyModels>(
        "SELECT p.name AS provider, k.models, k.allowed_models FROM gateway_provider_keys k
     JOIN gateway_providers p ON p.id = k.provider_id
     WHERE p.enabled AND k.enabled AND k.archived_at IS NULL
     ORDER BY p.name, k.position, k.id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Keys by id, in global (position, id) order — the admin's single-account
/// lookups. Route expansion reads the in-memory snapshot instead
/// (`relay::route_cache::RouteCache::keys_by_ids`).
pub async fn list_keys_by_ids(pool: &PgPool, ids: &[i64]) -> anyhow::Result<Vec<ProviderKeyRow>> {
    let rows = sqlx::query_as::<_, ProviderKeyRow>(
    "SELECT id, provider_id, label, api_key, enabled, position, max_concurrency, rest_on_429, models, allowed_models, auth_kind, oauth, archived_at, proxy_url FROM gateway_provider_keys
         WHERE id = ANY($1) ORDER BY position, id",
  )
  .bind(ids)
  .fetch_all(pool)
  .await?;
    Ok(rows)
}

/// Persist one key's model-list snapshot (the probe result that doubles as key
/// validation), refreshing the probe timestamp.
pub async fn update_key_models(
    pool: &PgPool,
    key_id: i64,
    models: &[ProbeModel],
) -> anyhow::Result<bool> {
    let payload = serde_json::to_value(models)?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys SET models = $2, models_probed_at = now() WHERE id = $1",
    )
    .bind(key_id)
    .bind(payload)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Persist a model snapshot only while the key still carries the OAuth bundle
/// that produced it. A concurrent import or rotation must not attach an old
/// probe result to a newer credential.
pub async fn update_key_models_for_oauth(
    pool: &PgPool,
    key_id: i64,
    oauth: &KiroOAuth,
    models: &[ProbeModel],
) -> anyhow::Result<bool> {
    let payload = serde_json::to_value(models)?;
    let oauth = serde_json::to_value(oauth)?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys
         SET models = $3, models_probed_at = now()
         WHERE id = $1 AND auth_kind = 'kiro_oidc' AND oauth = $2",
    )
    .bind(key_id)
    .bind(oauth)
    .bind(payload)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Every key is named and holds a credential; new keys append to the end of the global ordering.
/// The advisory lock serializes the MAX(position)+1 append against concurrent inserts and reorders.
/// `allowed_models`: the key's model whitelist (None/empty = unrestricted).
/// `api_key` is the plaintext credential stored in the row (DB-backed since
/// 0013 — the Keychain round-trip caused per-read authorization prompts and
/// bought nothing for a single-user local service).
///
/// This is the static-credential shape (`auth_kind = "static"`) every
/// pre-login provider uses; [`insert_kiro_provider_key`] and
/// [`insert_opencode_provider_key`] own the OAuth shapes.
pub async fn insert_provider_key(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    api_key: &str,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    proxy_url: Option<&str>,
) -> anyhow::Result<i64> {
    insert_key_row(
        pool,
        provider_id,
        label,
        KeyCredential::Static(api_key),
        max_concurrency,
        allowed_models,
        NewKeyExtras {
            proxy_url,
            group_ids: None,
        },
    )
    .await
}

/// Insert a Kiro OIDC key: no api_key, the OAuth bundle stored under
/// `auth_kind = "kiro_oidc"`. The bundle is validated here too — the store
/// never persists an incomplete credential, whatever the caller checked. The
/// bundle is taken by value because the row is the only owner it gains.
pub async fn insert_kiro_provider_key(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    oauth: KiroOAuth,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    proxy_url: Option<&str>,
) -> anyhow::Result<i64> {
    oauth.validate()?;
    insert_key_row(
        pool,
        provider_id,
        label,
        KeyCredential::KiroOidc(oauth),
        max_concurrency,
        allowed_models,
        NewKeyExtras {
            proxy_url,
            group_ids: None,
        },
    )
    .await
}

/// Insert an OpenCode Console account key: no api_key, the device-flow bundle
/// stored under `auth_kind = "opencode_oauth"`, validated here as well.
pub async fn insert_opencode_provider_key(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    oauth: OpencodeOAuth,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    proxy_url: Option<&str>,
) -> anyhow::Result<i64> {
    oauth.validate()?;
    insert_key_row(
        pool,
        provider_id,
        label,
        KeyCredential::OpencodeOauth(oauth),
        max_concurrency,
        allowed_models,
        NewKeyExtras {
            proxy_url,
            group_ids: None,
        },
    )
    .await
}

/// Insert a Cursor account key: no api_key, the browser-login bundle stored
/// under `auth_kind = "cursor_oauth"`, validated here as well. The bundle is the
/// one the login flow received (that flow writes the row through
/// [`insert_key_row`] directly); this entry point exists for an admin who pastes
/// an already-extracted bundle.
pub async fn insert_cursor_provider_key(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    oauth: CursorOAuth,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    proxy_url: Option<&str>,
) -> anyhow::Result<i64> {
    oauth.validate()?;
    insert_key_row(
        pool,
        provider_id,
        label,
        KeyCredential::CursorOauth(oauth),
        max_concurrency,
        allowed_models,
        NewKeyExtras {
            proxy_url,
            group_ids: None,
        },
    )
    .await
}

/// Insert an OpenAI Codex account key: no api_key, the device-flow bundle
/// stored under `auth_kind = \"openai_oauth\"`, validated here as well. The
/// login flow writes the row through [`insert_key_row`] directly; this entry
/// point exists for an admin who pastes an already-extracted bundle.
pub async fn insert_openai_provider_key(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    oauth: OpenaiOAuth,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    proxy_url: Option<&str>,
) -> anyhow::Result<i64> {
    oauth.validate()?;
    insert_key_row(
        pool,
        provider_id,
        label,
        KeyCredential::OpenaiOauth(oauth),
        max_concurrency,
        allowed_models,
        NewKeyExtras {
            proxy_url,
            group_ids: None,
        },
    )
    .await
}

/// Insert a WorkBuddy account key: no api_key, the OAuth bundle stored under
/// `auth_kind = "workbuddy_oauth"`, validated here as well.
pub async fn insert_workbuddy_provider_key(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    oauth: WorkbuddyOAuth,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    proxy_url: Option<&str>,
) -> anyhow::Result<i64> {
    oauth.validate()?;
    insert_key_row(
        pool,
        provider_id,
        label,
        KeyCredential::WorkbuddyOauth(oauth),
        max_concurrency,
        allowed_models,
        NewKeyExtras {
            proxy_url,
            group_ids: None,
        },
    )
    .await
}

/// Insert a WorkBuddy account key and attach its group memberships in one
/// transaction. Any unknown group or database error rolls back the key row as
/// well as the membership writes.
pub async fn insert_workbuddy_provider_key_with_groups(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    oauth: WorkbuddyOAuth,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    group_ids: &[i64],
) -> anyhow::Result<i64> {
    oauth.validate()?;
    insert_key_row(
        pool,
        provider_id,
        label,
        KeyCredential::WorkbuddyOauth(oauth),
        max_concurrency,
        allowed_models,
        NewKeyExtras {
            proxy_url: None,
            group_ids: Some(group_ids),
        },
    )
    .await
}

/// Insert an Antigravity account key. The provider guard is repeated in the
/// shared insert transaction so callers cannot persist a Gemini OAuth bundle
/// under another provider.
pub async fn insert_antigravity_provider_key(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    oauth: AntigravityOAuth,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    proxy_url: Option<&str>,
) -> anyhow::Result<i64> {
    oauth.validate()?;
    insert_key_row(
        pool,
        provider_id,
        label,
        KeyCredential::AntigravityOauth(oauth),
        max_concurrency,
        allowed_models,
        NewKeyExtras {
            proxy_url,
            group_ids: None,
        },
    )
    .await
}

/// Insert an Antigravity account key and attach its group memberships in the
/// same transaction.
pub async fn insert_antigravity_provider_key_with_groups(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    oauth: AntigravityOAuth,
    max_concurrency: Option<i32>,
    proxy_url: Option<&str>,
    group_ids: &[i64],
) -> anyhow::Result<i64> {
    oauth.validate()?;
    insert_key_row(
        pool,
        provider_id,
        label,
        KeyCredential::AntigravityOauth(oauth),
        max_concurrency,
        None,
        NewKeyExtras {
            proxy_url,
            group_ids: Some(group_ids),
        },
    )
    .await
}

/// Find a Kiro OIDC key by provider and label, or create it atomically.
///
/// The provider row lock serializes this operation with provider-scoped key
/// changes; the position advisory lock then serializes the global append.
/// Duplicate labels fail closed rather than choosing an arbitrary row.
#[derive(Debug, thiserror::Error)]
pub enum KiroUpsertError {
    #[error("invalid Kiro key input: {0}")]
    InvalidInput(String),
    #[error("provider {0} does not exist")]
    ProviderNotFound(i64),
    #[error("provider {0} is not a Kiro provider")]
    ProviderProtocolMismatch(i64),
    #[error("Kiro key upsert conflicts with a concurrent or incompatible key update")]
    Conflict,
    #[error("Kiro key store operation failed")]
    Internal(#[source] anyhow::Error),
}

/// The provider/label state observed before a Kiro credential probe.
///
/// The OAuth bundle is retained only for the compare-and-swap check performed
/// after probing; it is never included in a conflict error or log message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KiroUpsertExpectation {
    Missing,
    Existing { key_id: i64, oauth: Box<KiroOAuth> },
}

pub async fn kiro_upsert_expectation(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
) -> Result<KiroUpsertExpectation, KiroUpsertError> {
    let rows: Vec<(i64, String, Option<serde_json::Value>)> = sqlx::query_as(
        "SELECT id, auth_kind, oauth FROM gateway_provider_keys
         WHERE provider_id = $1 AND label = $2 ORDER BY id",
    )
    .bind(provider_id)
    .bind(label)
    .fetch_all(pool)
    .await
    .map_err(|error| KiroUpsertError::Internal(error.into()))?;
    match rows.as_slice() {
        [] => Ok(KiroUpsertExpectation::Missing),
        [(key_id, auth_kind, Some(value))] if auth_kind == "kiro_oidc" => {
            let oauth = serde_json::from_value(value.clone())
                .map_err(|error| KiroUpsertError::Internal(error.into()))?;
            Ok(KiroUpsertExpectation::Existing {
                key_id: *key_id,
                oauth: Box::new(oauth),
            })
        }
        _ => Err(KiroUpsertError::Conflict),
    }
}

/// Upsert a Kiro OIDC key by `(provider_id, label)` and, when `group_ids` is
/// given, add the key to those groups in the same transaction. Membership is
/// only ever added (repeat imports never drop the key out of other groups);
/// an unknown group id rolls the whole upsert back as `InvalidInput`.
pub async fn upsert_kiro_key_by_label(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    oauth: &KiroOAuth,
    expected: &KiroUpsertExpectation,
    max_concurrency: Option<Option<i32>>,
    group_ids: Option<&[i64]>,
) -> Result<(i64, bool), KiroUpsertError> {
    if label.is_empty() {
        return Err(KiroUpsertError::InvalidInput(
            "label must not be empty".to_owned(),
        ));
    }
    oauth
        .validate()
        .map_err(|error| KiroUpsertError::InvalidInput(format!("{error:#}")))?;
    ensure_valid_max_concurrency(max_concurrency.flatten())
        .map_err(|error| KiroUpsertError::InvalidInput(format!("{error:#}")))?;
    let oauth = serde_json::to_value(oauth)
        .map_err(|error| KiroUpsertError::Internal(anyhow::Error::new(error)))?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|error| KiroUpsertError::Internal(error.into()))?;

    let provider: Option<(i64, String, String)> = sqlx::query_as(
        "SELECT id, protocol, base_url FROM gateway_providers WHERE id = $1 FOR UPDATE",
    )
    .bind(provider_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| KiroUpsertError::Internal(error.into()))?;
    let Some((_, protocol, base_url)) = provider else {
        return Err(KiroUpsertError::ProviderNotFound(provider_id));
    };
    if protocol != "kiro" {
        return Err(KiroUpsertError::ProviderProtocolMismatch(provider_id));
    }
    let oauth_bundle: KiroOAuth = serde_json::from_value(oauth.clone())
        .map_err(|error| KiroUpsertError::Internal(error.into()))?;
    if !crate::kiro::kas_endpoint_matches(&base_url, &oauth_bundle.api_region) {
        return Err(KiroUpsertError::InvalidInput(
            "Kiro provider endpoint does not match the OAuth API region".to_owned(),
        ));
    }

    let rows: Vec<(i64, String, Option<serde_json::Value>)> = sqlx::query_as(
        "SELECT id, auth_kind, oauth FROM gateway_provider_keys
         WHERE provider_id = $1 AND label = $2 ORDER BY id FOR UPDATE",
    )
    .bind(provider_id)
    .bind(label)
    .fetch_all(&mut *tx)
    .await
    .map_err(|error| KiroUpsertError::Internal(error.into()))?;
    let (key_id, created) = match rows.as_slice() {
        [] if matches!(expected, KiroUpsertExpectation::Missing) => {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('gateway_provider_keys.position'))")
                .execute(&mut *tx)
                .await
                .map_err(|error| KiroUpsertError::Internal(error.into()))?;
            let (id,): (i64,) = sqlx::query_as(
                "INSERT INTO gateway_provider_keys
                    (provider_id, label, api_key, auth_kind, oauth, position, max_concurrency, allowed_models)
                 VALUES ($1, $2, NULL, 'kiro_oidc', $3,
                    (SELECT COALESCE(MAX(position) + 1, 0) FROM gateway_provider_keys), $4, NULL)
                 RETURNING id",
            )
            .bind(provider_id)
            .bind(label)
            .bind(oauth)
            .bind(max_concurrency.flatten())
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| KiroUpsertError::Internal(error.into()))?;
            (id, true)
        }
        [(id, auth_kind, current_oauth)] if matches!(expected, KiroUpsertExpectation::Existing { key_id, oauth: expected_oauth } if *key_id == *id && auth_kind == "kiro_oidc" && current_oauth.as_ref().and_then(|value| serde_json::from_value::<KiroOAuth>(value.clone()).ok()).as_ref() == Some(expected_oauth)) =>
        {
            sqlx::query(
                "UPDATE gateway_provider_keys SET
                    oauth = $3,
                    max_concurrency = CASE WHEN $4 THEN $5 ELSE max_concurrency END
                 WHERE id = $1 AND provider_id = $2",
            )
            .bind(id)
            .bind(provider_id)
            .bind(oauth)
            .bind(max_concurrency.is_some())
            .bind(max_concurrency.flatten())
            .execute(&mut *tx)
            .await
            .map_err(|error| KiroUpsertError::Internal(error.into()))?;
            (*id, false)
        }
        _ => return Err(KiroUpsertError::Conflict),
    };
    if let Some(group_ids) = group_ids {
        // Any error drops `tx`, which rolls the key upsert back too.
        super::key_group::add_key_groups(&mut tx, key_id, group_ids)
            .await
            .map_err(|error| match error {
                AddKeyGroupsError::UnknownGroup => {
                    KiroUpsertError::InvalidInput("unknown group id".to_owned())
                }
                AddKeyGroupsError::Other(error) => KiroUpsertError::Internal(error.into()),
            })?;
    }
    tx.commit()
        .await
        .map_err(|error| KiroUpsertError::Internal(error.into()))?;
    Ok((key_id, created))
}

/// One provider holds at most one key per label. Typed rather than a plain
/// message so a caller can answer it as caller input: the login flow reports
/// "label already in use" instead of a storage failure, and the HTTP admin
/// handlers answer every store error — this one included — as a 400 through
/// `bad_request`, so nothing matches on the text.
#[derive(Debug, thiserror::Error)]
#[error("a key with label {label:?} already exists for provider {provider_id}")]
pub struct LabelTaken {
    pub label: String,
    pub provider_id: i64,
}

/// Optional columns of a new key row, grouped so the shared insert stays
/// within Rust's argument budget without suppressing the lint.
struct NewKeyExtras<'a> {
    proxy_url: Option<&'a str>,
    group_ids: Option<&'a [i64]>,
}

/// Shared insert body for every credential shape: validates, normalizes and
/// appends under the position lock. The credential variant itself names the
/// `auth_kind` that is written, so the column and the payload cannot disagree.
async fn insert_key_row(
    pool: &PgPool,
    provider_id: i64,
    label: &str,
    credential: KeyCredential<'_>,
    max_concurrency: Option<i32>,
    allowed_models: Option<Vec<String>>,
    extras: NewKeyExtras<'_>,
) -> anyhow::Result<i64> {
    let NewKeyExtras {
        proxy_url,
        group_ids,
    } = extras;
    let (api_key, auth_kind, oauth) = match credential {
        KeyCredential::Static(api_key) => (Some(api_key), AuthKind::Static, None),
        KeyCredential::KiroOidc(oauth) => {
            (None, AuthKind::KiroOidc, Some(serde_json::to_value(oauth)?))
        }
        KeyCredential::OpencodeOauth(oauth) => (
            None,
            AuthKind::OpencodeOauth,
            Some(serde_json::to_value(oauth)?),
        ),
        KeyCredential::CursorOauth(oauth) => (
            None,
            AuthKind::CursorOauth,
            Some(serde_json::to_value(oauth)?),
        ),
        KeyCredential::OpenaiOauth(oauth) => (
            None,
            AuthKind::OpenaiOauth,
            Some(serde_json::to_value(oauth)?),
        ),
        KeyCredential::WorkbuddyOauth(oauth) => (
            None,
            AuthKind::WorkbuddyOauth,
            Some(serde_json::to_value(oauth)?),
        ),
        KeyCredential::AntigravityOauth(oauth) => (
            None,
            AuthKind::AntigravityOauth,
            Some(serde_json::to_value(oauth)?),
        ),
    };
    anyhow::ensure!(!label.is_empty(), "label must not be empty");
    if let Some(url) = proxy_url {
        validate_proxy_url(url)?;
    }
    ensure_valid_max_concurrency(max_concurrency)?;
    let allowed_models = normalize_allowed_models(allowed_models)?;
    let mut tx = pool.begin().await?;
    let provider: Option<(i64, String, String)> =
        sqlx::query_as("SELECT id, name, protocol FROM gateway_providers WHERE id = $1 FOR UPDATE")
            .bind(provider_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((_, provider_name, protocol)) = provider else {
        anyhow::bail!("provider {provider_id} does not exist");
    };
    match auth_kind {
        AuthKind::Static => anyhow::ensure!(
            protocol != "kiro",
            "a provider with protocol \"kiro\" requires auth_kind \"kiro_oidc\""
        ),
        AuthKind::KiroOidc => anyhow::ensure!(
            protocol == "kiro",
            "auth_kind \"kiro_oidc\" requires a provider with protocol \"kiro\" (got {protocol:?})"
        ),
        // The Kiro kernel owns `protocol = "kiro"`; an OpenCode bearer must
        // never be written into a row that would send it there.
        AuthKind::OpencodeOauth => anyhow::ensure!(
            protocol != "kiro",
            "auth_kind \"opencode_oauth\" is not a Kiro credential (got provider protocol {protocol:?})"
        ),
        // The Cursor bundle is only ever sent to the Cursor backend, which the
        // `cursor` protocol kernel owns.
        AuthKind::CursorOauth => anyhow::ensure!(
            protocol == "cursor",
            "auth_kind \"cursor_oauth\" requires a provider with protocol \"cursor\" (got {protocol:?})"
        ),
        // The Codex backend speaks the Responses dialect; migrations/0022 adds
        // no protocol, so the provider's protocol is the only guard.
        AuthKind::OpenaiOauth => anyhow::ensure!(
            protocol == "openai_responses",
            "auth_kind \"openai_oauth\" requires a provider with protocol \"openai_responses\" (got {protocol:?})"
        ),
        AuthKind::WorkbuddyOauth => {
            let (vendor, _) = crate::relay::capabilities::provider_kind(&provider_name);
            anyhow::ensure!(
                vendor == "workbuddy"
                    && matches!(protocol.as_str(), "openai_chat" | "anthropic_messages"),
                "auth_kind \"workbuddy_oauth\" requires a WorkBuddy provider with protocol \"openai_chat\" or \"anthropic_messages\""
            );
        }
        AuthKind::AntigravityOauth => anyhow::ensure!(
            protocol == "gemini" && provider_name == "antigravity",
            "auth_kind \"antigravity_oauth\" requires the antigravity Gemini provider"
        ),
    }
    let duplicate: (bool,) = sqlx::query_as(
        "SELECT EXISTS(
             SELECT 1 FROM gateway_provider_keys WHERE provider_id = $1 AND label = $2
         )",
    )
    .bind(provider_id)
    .bind(label)
    .fetch_one(&mut *tx)
    .await?;
    if duplicate.0 {
        return Err(LabelTaken {
            label: label.to_owned(),
            provider_id,
        }
        .into());
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('gateway_provider_keys.position'))")
        .execute(&mut *tx)
        .await?;
    let id: (i64,) = sqlx::query_as(
    "INSERT INTO gateway_provider_keys (provider_id, label, api_key, auth_kind, oauth, position, max_concurrency, allowed_models, proxy_url)
         VALUES ($1, $2, $3, $4, $5, (SELECT COALESCE(MAX(position) + 1, 0) FROM gateway_provider_keys), $6, $7, $8) RETURNING id",
  )
  .bind(provider_id)
  .bind(label)
  .bind(api_key)
  .bind(auth_kind.as_str())
  .bind(oauth)
  .bind(max_concurrency)
  .bind(allowed_models.map(serde_json::to_value).transpose()?)
  .bind(proxy_url)
  .fetch_one(&mut *tx)
  .await?;
    if let Some(group_ids) = group_ids {
        super::key_group::add_key_groups(&mut tx, id.0, group_ids)
            .await
            .map_err(|error| match error {
                AddKeyGroupsError::UnknownGroup => anyhow::anyhow!("unknown group id"),
                AddKeyGroupsError::Other(error) => anyhow::Error::new(error),
            })?;
    }
    tx.commit().await?;
    Ok(id.0)
}

/// Replace an existing Kiro key's OAuth bundle (admin credential rotation).
///
/// Only a `kiro_oidc` row is a valid target: converting a static key to OIDC
/// is not a supported transition, so that case errors instead of writing.
/// Returns false when no such key exists.
pub async fn replace_kiro_oauth(
    pool: &PgPool,
    provider_id: i64,
    key_id: i64,
    expected: &KiroOAuth,
    oauth: &KiroOAuth,
) -> anyhow::Result<bool> {
    oauth.validate()?;
    let expected = serde_json::to_value(expected)?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys SET oauth = $3
         WHERE id = $1 AND provider_id = $2 AND auth_kind = 'kiro_oidc' AND oauth = $4",
    )
    .bind(key_id)
    .bind(provider_id)
    .bind(serde_json::to_value(oauth)?)
    .bind(expected)
    .execute(pool)
    .await?;
    if result.rows_affected() > 0 {
        return Ok(true);
    }
    let existing: Option<(String,)> = sqlx::query_as(
        "SELECT auth_kind FROM gateway_provider_keys WHERE id = $1 AND provider_id = $2",
    )
    .bind(key_id)
    .bind(provider_id)
    .fetch_optional(pool)
    .await?;
    match existing {
        Some((auth_kind,)) => {
            anyhow::bail!(
                "oauth can only be rotated on a kiro_oidc key; this row's auth_kind is \
                 {auth_kind:?} and its credential is maintained by its own login or import flow"
            )
        }
        None => Ok(false),
    }
}

/// One key's stored OAuth bundle, read fresh from the row.
///
/// The token manager calls this under its per-key lock before refreshing: a
/// bundle written by another process (or by kiro-cli, or by the admin plane) is
/// newer than the route cache's copy, and refreshing from a stale refresh token
/// would either fail or rotate it twice. `Ok(None)` means the row is gone.
pub async fn kiro_oauth(pool: &PgPool, key_id: i64) -> anyhow::Result<Option<KiroOAuth>> {
    let stored = sqlx::query_scalar::<_, Option<serde_json::Value>>(
        "SELECT oauth FROM gateway_provider_keys WHERE id = $1",
    )
    .bind(key_id)
    .fetch_optional(pool)
    .await?;
    match stored.flatten() {
        Some(value) => Ok(Some(serde_json::from_value(value)?)),
        None => Ok(None),
    }
}

/// One OpenCode account's stored bundle, read fresh from the row.
///
/// Same contract and the same reason as [`kiro_oauth`]: the token manager
/// rereads under its per-key lock before refreshing, because a bundle written by
/// another process is newer than the route cache's copy and refreshing from a
/// stale refresh token would rotate it twice. `Ok(None)` means the row is gone,
/// is not an `opencode_oauth` row, or holds a bundle that no longer decodes;
/// `Err` is reserved for a real database failure, because an undecodable
/// payload is a missing credential rather than a storage outage.
pub async fn opencode_oauth(pool: &PgPool, key_id: i64) -> anyhow::Result<Option<OpencodeOAuth>> {
    let stored: Option<(String, Option<serde_json::Value>)> =
        sqlx::query_as("SELECT auth_kind, oauth FROM gateway_provider_keys WHERE id = $1")
            .bind(key_id)
            .fetch_optional(pool)
            .await?;
    let Some((auth_kind, oauth)) = stored else {
        return Ok(None);
    };
    if auth_kind != AuthKind::OpencodeOauth.as_str() {
        return Ok(None);
    }
    let Some(value) = oauth else {
        return Ok(None);
    };
    match serde_json::from_value(value) {
        Ok(bundle) => Ok(Some(bundle)),
        Err(_) => {
            // The payload is never printed: it carries the account's tokens.
            tracing::warn!(
                key_id,
                "stored OpenCode bundle does not decode; the account has no usable credential"
            );
            Ok(None)
        }
    }
}

/// Replace one OpenCode account's bundle when the stored one is still
/// `expected` (compare-and-swap). Returns whether the row was written: `false`
/// means a concurrent writer won, so the caller keeps serving from memory and
/// adopts the newer row instead of overwriting it.
pub async fn replace_opencode_oauth(
    pool: &PgPool,
    key_id: i64,
    expected: &OpencodeOAuth,
    next: &OpencodeOAuth,
) -> anyhow::Result<bool> {
    next.validate()?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys SET oauth = $3
         WHERE id = $1 AND auth_kind = 'opencode_oauth' AND oauth = $2",
    )
    .bind(key_id)
    .bind(serde_json::to_value(expected)?)
    .bind(serde_json::to_value(next)?)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// One Cursor account's stored bundle, read fresh from the row; same contract
/// as [`opencode_oauth`] (the token manager rereads under its per-key gate
/// before refreshing, and the login flow before a re-login's write).
pub async fn cursor_oauth(pool: &PgPool, key_id: i64) -> anyhow::Result<Option<CursorOAuth>> {
    let stored: Option<(String, Option<serde_json::Value>)> =
        sqlx::query_as("SELECT auth_kind, oauth FROM gateway_provider_keys WHERE id = $1")
            .bind(key_id)
            .fetch_optional(pool)
            .await?;
    let Some((auth_kind, oauth)) = stored else {
        return Ok(None);
    };
    if auth_kind != AuthKind::CursorOauth.as_str() {
        return Ok(None);
    }
    let Some(value) = oauth else {
        return Ok(None);
    };
    match serde_json::from_value(value) {
        Ok(bundle) => Ok(Some(bundle)),
        Err(_) => {
            // The payload is never printed: it carries the account's tokens.
            tracing::warn!(
                key_id,
                "stored Cursor bundle does not decode; the account has no usable credential"
            );
            Ok(None)
        }
    }
}

/// Replace one Cursor account's bundle when the stored one is still
/// `expected` (compare-and-swap); same contract as [`replace_opencode_oauth`].
/// The guard also pins `auth_kind`, so a row whose credential was replaced by
/// another kind is never overwritten with a Cursor bundle.
pub async fn replace_cursor_oauth(
    pool: &PgPool,
    key_id: i64,
    expected: &CursorOAuth,
    next: &CursorOAuth,
) -> anyhow::Result<bool> {
    next.validate()?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys SET oauth = $3
         WHERE id = $1 AND auth_kind = 'cursor_oauth' AND oauth = $2",
    )
    .bind(key_id)
    .bind(serde_json::to_value(expected)?)
    .bind(serde_json::to_value(next)?)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// One OpenAI Codex account's stored bundle, read fresh from the row; same
/// contract as [`opencode_oauth`] (the token manager rereads under its per-key
/// gate before refreshing, because the refresh token rotates).
pub async fn openai_oauth(pool: &PgPool, key_id: i64) -> anyhow::Result<Option<OpenaiOAuth>> {
    let stored: Option<(String, Option<serde_json::Value>)> =
        sqlx::query_as("SELECT auth_kind, oauth FROM gateway_provider_keys WHERE id = $1")
            .bind(key_id)
            .fetch_optional(pool)
            .await?;
    let Some((auth_kind, oauth)) = stored else {
        return Ok(None);
    };
    if auth_kind != AuthKind::OpenaiOauth.as_str() {
        return Ok(None);
    }
    let Some(value) = oauth else {
        return Ok(None);
    };
    match serde_json::from_value(value) {
        Ok(bundle) => Ok(Some(bundle)),
        Err(_) => {
            // The payload is never printed: it carries the account's tokens.
            tracing::warn!(
                key_id,
                "stored OpenAI bundle does not decode; the account has no usable credential"
            );
            Ok(None)
        }
    }
}

/// One WorkBuddy account's stored bundle, read fresh from the row.
pub async fn workbuddy_oauth(pool: &PgPool, key_id: i64) -> anyhow::Result<Option<WorkbuddyOAuth>> {
    let stored: Option<(String, Option<serde_json::Value>)> =
        sqlx::query_as("SELECT auth_kind, oauth FROM gateway_provider_keys WHERE id = $1")
            .bind(key_id)
            .fetch_optional(pool)
            .await?;
    let Some((auth_kind, oauth)) = stored else {
        return Ok(None);
    };
    if auth_kind != AuthKind::WorkbuddyOauth.as_str() {
        return Ok(None);
    }
    let Some(value) = oauth else {
        return Ok(None);
    };
    match serde_json::from_value::<WorkbuddyOAuth>(value) {
        Ok(bundle) if bundle.validate().is_ok() => Ok(Some(bundle)),
        Ok(_) => {
            tracing::warn!(
                key_id,
                "stored WorkBuddy bundle failed validation; the account has no usable credential"
            );
            Ok(None)
        }
        Err(_) => {
            tracing::warn!(
                key_id,
                "stored WorkBuddy bundle does not decode; the account has no usable credential"
            );
            Ok(None)
        }
    }
}

/// One Antigravity account's stored bundle, read fresh before a refresh.
pub async fn antigravity_oauth(
    pool: &PgPool,
    key_id: i64,
) -> anyhow::Result<Option<AntigravityOAuth>> {
    let stored: Option<(String, Option<serde_json::Value>)> =
        sqlx::query_as("SELECT auth_kind, oauth FROM gateway_provider_keys WHERE id = $1")
            .bind(key_id)
            .fetch_optional(pool)
            .await?;
    let Some((auth_kind, oauth)) = stored else {
        return Ok(None);
    };
    if auth_kind != AuthKind::AntigravityOauth.as_str() {
        return Ok(None);
    }
    let Some(value) = oauth else {
        return Ok(None);
    };
    match serde_json::from_value::<AntigravityOAuth>(value) {
        Ok(bundle) if bundle.validate().is_ok() => Ok(Some(bundle)),
        _ => Ok(None),
    }
}

/// Replace one Antigravity bundle only when the stored JSON is unchanged.
pub async fn replace_antigravity_oauth(
    pool: &PgPool,
    key_id: i64,
    expected: &AntigravityOAuth,
    next: &AntigravityOAuth,
) -> anyhow::Result<bool> {
    next.validate()?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys SET oauth = $3
         WHERE id = $1 AND auth_kind = 'antigravity_oauth' AND oauth = $2",
    )
    .bind(key_id)
    .bind(serde_json::to_value(expected)?)
    .bind(serde_json::to_value(next)?)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Replace one WorkBuddy account's bundle when the stored one is still
/// `expected` (compare-and-swap).
pub async fn replace_workbuddy_oauth(
    pool: &PgPool,
    key_id: i64,
    expected: &WorkbuddyOAuth,
    next: &WorkbuddyOAuth,
) -> anyhow::Result<bool> {
    next.validate()?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys SET oauth = $3
         WHERE id = $1 AND auth_kind = 'workbuddy_oauth' AND oauth = $2",
    )
    .bind(key_id)
    .bind(serde_json::to_value(expected)?)
    .bind(serde_json::to_value(next)?)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Replace one OpenAI Codex account's bundle when the stored one is still
/// `expected` (compare-and-swap); same contract as [`replace_opencode_oauth`].
/// The guard also pins `auth_kind`, so a row whose credential was replaced by
/// another kind is never overwritten with an OpenAI bundle.
pub async fn replace_openai_oauth(
    pool: &PgPool,
    key_id: i64,
    expected: &OpenaiOAuth,
    next: &OpenaiOAuth,
) -> anyhow::Result<bool> {
    next.validate()?;
    let result = sqlx::query(
        "UPDATE gateway_provider_keys SET oauth = $3
         WHERE id = $1 AND auth_kind = 'openai_oauth' AND oauth = $2",
    )
    .bind(key_id)
    .bind(serde_json::to_value(expected)?)
    .bind(serde_json::to_value(next)?)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// The concurrency cap must be positive when set (mirrors the column CHECK,
/// with a readable error instead of a database violation).
fn ensure_valid_max_concurrency(max_concurrency: Option<i32>) -> anyhow::Result<()> {
    if let Some(limit) = max_concurrency {
        anyhow::ensure!(limit > 0, "max_concurrency must be positive");
    }
    Ok(())
}

/// Normalize a model whitelist for storage: trim each entry (a trimmed-empty
/// entry is a caller mistake, not data — rejected), dedupe in input order,
/// and normalize an empty result to None, so the column is either NULL
/// (unrestricted) or a non-empty array of distinct ids.
fn normalize_allowed_models(models: Option<Vec<String>>) -> anyhow::Result<Option<Vec<String>>> {
    let Some(models) = models else {
        return Ok(None);
    };
    let mut out: Vec<String> = Vec::with_capacity(models.len());
    for model in models {
        let model = model.trim();
        anyhow::ensure!(
            !model.is_empty(),
            "allowed_models entries must not be empty"
        );
        if !out.iter().any(|kept| kept == model) {
            out.push(model.to_owned());
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// The fields of a key PATCH besides the row identity, plus an optional
/// credential replacement. Three-state options keep PATCH semantics: outer
/// `None` = untouched, inner `None` = clear to the default.
#[derive(Clone, Default)]
pub struct KeyPatch<'a> {
    pub label: Option<&'a str>,
    pub enabled: Option<bool>,
    pub max_concurrency: Option<Option<i32>>,
    pub allowed_models: Option<Option<Vec<String>>>,
    /// Replacement OAuth bundle; only accepted on an existing `kiro_oidc` row.
    pub oauth: Option<&'a KiroOAuth>,
    /// Group memberships: `None` = untouched, `Some` = replace the key's
    /// groups with exactly this set (`Some(&[])` = leave every group).
    pub group_ids: Option<&'a [i64]>,
    /// Archive state: `None` = untouched, `Some(true)` = archive (keeps the
    /// first archive time), `Some(false)` = unarchive.
    pub archived: Option<bool>,
    /// 429 cooldown switch: `None` = untouched, `Some(false)` = never cool this
    /// account down on a rate limit (retry in place, then fail over). Only a
    /// Kiro provider's keys accept it.
    pub rest_on_429: Option<bool>,
    /// Egress proxy: outer `None` = untouched, `Some(None)` = clear to NULL,
    /// `Some(Some(url))` = replace. Non-empty/valid URL is required by
    /// [`validate_proxy_url`] before the write; an empty string is rejected.
    pub proxy_url: Option<Option<&'a str>>,
}

impl std::fmt::Debug for KeyPatch<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyPatch")
            .field("label", &self.label)
            .field("enabled", &self.enabled)
            .field("max_concurrency", &self.max_concurrency)
            .field("allowed_models", &self.allowed_models)
            .field("oauth", &self.oauth.as_ref().map(|_| "<redacted>"))
            .field("group_ids", &self.group_ids)
            .field("archived", &self.archived)
            .field("rest_on_429", &self.rest_on_429)
            .field(
                "proxy_url",
                &self.proxy_url.map(|change| {
                    if change.is_some() {
                        "<redacted>"
                    } else {
                        "<clear>"
                    }
                }),
            )
            .finish()
    }
}

/// Partial update (PATCH semantics) that may also rotate the credential:
/// every supplied field, the OAuth bundle included, commits in one
/// transaction, and every input is validated before the first write — a
/// rejected field never leaves a rotated credential behind.
///
/// `max_concurrency` is three-state: outer None = untouched, inner None = clear to unlimited.
/// `allowed_models` is three-state likewise: outer None = untouched, inner None
/// (or an empty list) = clear to unrestricted (stored as NULL).
/// Returns false when no such key exists. An `oauth` bundle on a row of any
/// other kind is an error: converting a key's credential kind is not a patch.
pub async fn patch_provider_key(
    pool: &PgPool,
    provider_id: i64,
    key_id: i64,
    patch: KeyPatch<'_>,
) -> anyhow::Result<bool> {
    if let Some(label) = patch.label {
        anyhow::ensure!(!label.is_empty(), "label must not be empty");
    }
    // Validate before opening the transaction: a rejected URL must leave no
    // partial write (credential rotation or group change) behind.
    if let Some(Some(url)) = patch.proxy_url {
        validate_proxy_url(url)?;
    }
    ensure_valid_max_concurrency(patch.max_concurrency.flatten())?;
    let allowed_models = match patch.allowed_models {
        Some(list) => Some(normalize_allowed_models(list)?),
        None => None,
    };
    if let Some(oauth) = patch.oauth {
        oauth.validate()?;
    }
    let oauth = patch.oauth.map(serde_json::to_value).transpose()?;
    // One statement, so the credential replacement and the other fields share
    // a commit. The `auth_kind` guard refuses the conversion; a zero row count
    // is disambiguated below (absent row vs rejected conversion).
    let mut tx = pool.begin().await?;
    // Every key mutation takes the provider row lock first. This keeps label
    // uniqueness checks ordered with inserts and avoids a provider/key lock
    // inversion under concurrent admin writes.
    let provider_row: Option<(i64, String)> =
        sqlx::query_as("SELECT id, protocol FROM gateway_providers WHERE id = $1 FOR UPDATE")
            .bind(provider_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((_, protocol)) = provider_row else {
        return Ok(false);
    };
    // The 429 switch is a Kiro setting: a Kiro 429 is an account-level rate
    // limit that clears in seconds, so resting the whole account costs more
    // than retrying it. Any other protocol keeps the column's default rather
    // than storing a value whose meaning nothing verified.
    if patch.rest_on_429.is_some() && protocol != "kiro" {
        anyhow::bail!(
            "rest_on_429 is a kiro provider setting; this provider's protocol is {protocol:?}"
        );
    }
    if let Some(label) = patch.label {
        let duplicate: Option<(i64,)> = sqlx::query_as(
            "SELECT id FROM gateway_provider_keys
             WHERE provider_id = $1 AND label = $2 AND id <> $3
             LIMIT 1",
        )
        .bind(provider_id)
        .bind(label)
        .bind(key_id)
        .fetch_optional(&mut *tx)
        .await?;
        if duplicate.is_some() {
            return Err(LabelTaken {
                label: label.to_owned(),
                provider_id,
            }
            .into());
        }
    }
    let result = sqlx::query(
        "UPDATE gateway_provider_keys SET
           label = COALESCE($3, label),
           enabled = COALESCE($4, enabled),
           max_concurrency = CASE WHEN $5 THEN $6 ELSE max_concurrency END,
           allowed_models = CASE WHEN $7 THEN $8 ELSE allowed_models END,
           oauth = CASE WHEN $9 THEN $10 ELSE oauth END,
           archived_at = CASE WHEN $11::boolean IS NULL THEN archived_at
                              WHEN $11 THEN COALESCE(archived_at, now())
                              ELSE NULL END,
           rest_on_429 = COALESCE($12, rest_on_429),
           proxy_url = CASE WHEN $13 THEN $14 ELSE proxy_url END
         WHERE id = $1 AND provider_id = $2
           AND (NOT $9 OR auth_kind = 'kiro_oidc')",
    )
    .bind(key_id)
    .bind(provider_id)
    .bind(patch.label)
    .bind(patch.enabled)
    .bind(patch.max_concurrency.is_some())
    .bind(patch.max_concurrency.flatten())
    .bind(allowed_models.is_some())
    .bind(
        allowed_models
            .flatten()
            .map(serde_json::to_value)
            .transpose()?,
    )
    .bind(oauth.is_some())
    .bind(oauth)
    .bind(patch.archived)
    .bind(patch.rest_on_429)
    .bind(patch.proxy_url.is_some())
    .bind(patch.proxy_url.flatten())
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT auth_kind FROM gateway_provider_keys WHERE id = $1 AND provider_id = $2",
        )
        .bind(key_id)
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.rollback().await?;
        return match existing {
            Some((auth_kind,)) => anyhow::bail!(
                "oauth can only be rotated on a kiro_oidc key; this row's auth_kind is \
                 {auth_kind:?} and its credential is maintained by its own login or import flow"
            ),
            None => Ok(false),
        };
    }
    if let Some(group_ids) = patch.group_ids {
        // An unknown group id fails the foreign key; `?` drops `tx`, which
        // rolls the whole patch back.
        super::key_group::replace_key_groups(&mut tx, key_id, group_ids).await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Partial update of the non-credential fields; the plaintext credential is
/// never replaced here (delete + recreate such a row instead), and an OAuth
/// rotation goes through [`patch_provider_key`].
pub async fn update_provider_key(
    pool: &PgPool,
    provider_id: i64,
    key_id: i64,
    label: Option<&str>,
    enabled: Option<bool>,
    max_concurrency: Option<Option<i32>>,
    allowed_models: Option<Option<Vec<String>>>,
) -> anyhow::Result<bool> {
    patch_provider_key(
        pool,
        provider_id,
        key_id,
        KeyPatch {
            label,
            enabled,
            max_concurrency,
            allowed_models,
            oauth: None,
            group_ids: None,
            archived: None,
            rest_on_429: None,
            proxy_url: None,
        },
    )
    .await
}

/// The key's stored secret reference (None = no such row or no reference).
/// The admin delete path reads it BEFORE the row goes away so the secret
/// store's item can be removed with it (admin_ops::delete_key).
pub async fn key_api_key(
    pool: &PgPool,
    provider_id: i64,
    key_id: i64,
) -> anyhow::Result<Option<String>> {
    let reference = sqlx::query_scalar(
        "SELECT api_key FROM gateway_provider_keys WHERE id = $1 AND provider_id = $2",
    )
    .bind(key_id)
    .bind(provider_id)
    .fetch_optional(pool)
    .await?;
    Ok(reference.flatten())
}

/// Delete a key row and strip it out of every route in the same transaction,
/// returning the deleted row's `auth_kind` (None = no such row). Callers evict
/// the per-key runtime state that credential owned — the Kiro token cache for
/// `kiro_oidc`, the OpenCode one for `opencode_oauth`.
pub async fn delete_provider_key(
    pool: &PgPool,
    provider_id: i64,
    key_id: i64,
) -> anyhow::Result<Option<String>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM gateway_providers WHERE id = $1 FOR UPDATE")
        .bind(provider_id)
        .fetch_optional(&mut *tx)
        .await?;
    let deleted: Option<(String,)> = sqlx::query_as(
        "DELETE FROM gateway_provider_keys
         WHERE id = $1 AND provider_id = $2
         RETURNING auth_kind",
    )
    .bind(key_id)
    .bind(provider_id)
    .fetch_optional(&mut *tx)
    .await?;
    if deleted.is_some() {
        super::route::strip_entries_of_keys(&mut tx, std::slice::from_ref(&key_id)).await?;
    }
    tx.commit().await?;
    Ok(deleted.map(|(auth_kind,)| auth_kind))
}

/// Reorder keys globally: `ids` must list every key exactly once (full-list contract keeps the
/// single-global-ordering invariant intact); positions are assigned 0..n in array order.
///
/// `position` is the account order the GUI and the direct `provider/model` picker show, and the
/// tiebreak when a provider's keys are listed together. The GUI reorders through this endpoint — by
/// dragging account cards, in its 「全部」 view only.
pub async fn reorder_keys(pool: &PgPool, ids: &[i64]) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('gateway_provider_keys.position'))")
        .execute(&mut *tx)
        .await?;
    let existing: Vec<(i64,)> = sqlx::query_as("SELECT id FROM gateway_provider_keys")
        .fetch_all(&mut *tx)
        .await?;
    let existing: std::collections::HashSet<i64> = existing.into_iter().map(|(id,)| id).collect();
    let submitted: std::collections::HashSet<i64> = ids.iter().copied().collect();
    anyhow::ensure!(
        submitted.len() == ids.len(),
        "reorder list contains duplicate key ids"
    );
    anyhow::ensure!(
        submitted == existing,
        "reorder list must contain every key exactly once (got {}, expected {})",
        ids.len(),
        existing.len()
    );
    for (position, key_id) in ids.iter().enumerate() {
        sqlx::query("UPDATE gateway_provider_keys SET position = $2 WHERE id = $1")
            .bind(key_id)
            .bind(position as i32)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

// ---------- availability rules (route entry scheduling) ----------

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
    /// OpenAI-only speed tier for this upstream model. Absent or `None` means
    /// Standard; other providers ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_tier: Option<crate::OpenAiServiceTier>,
}

fn default_route_weight() -> u16 {
    1
}

fn is_not_paused(paused: &bool) -> bool {
    !*paused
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

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RouteRow {
    /// Database-owned revision, changed on insertion or an entries/strategy update.
    #[serde(skip)]
    pub(crate) incarnation: i64,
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
    /// `Some([..])` = 固定列表,数组顺序即展示顺序。写路径经
    /// [`crate::translation::ir::Effort::route_levels`] 归一化。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub efforts: Option<Vec<String>>,
}

/// One concurrency-limited key, joined with its provider name so UIs can read it directly.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct LimitedKeyRow {
    pub key_id: i64,
    pub provider_id: i64,
    pub provider_name: String,
    pub key_label: String,
    pub max_concurrency: i32,
}

/// Every key with a concurrency cap, ordered for display. Live occupancy is
/// not in the database — the caller fills it from the concurrency registry.
pub async fn list_limited_keys(pool: &PgPool) -> anyhow::Result<Vec<LimitedKeyRow>> {
    let rows = sqlx::query_as::<_, LimitedKeyRow>(
    "SELECT k.id AS key_id, k.provider_id, p.name AS provider_name, k.label AS key_label, k.max_concurrency
         FROM gateway_provider_keys k
         JOIN gateway_providers p ON p.id = k.provider_id
         WHERE k.max_concurrency IS NOT NULL
         ORDER BY p.name, k.label, k.id",
  )
  .fetch_all(pool)
  .await?;
    Ok(rows)
}

/// The per-key quota anchors the probe merges into vendor readings:
/// (key_id, monthly reset day-of-month in UTC). Keys without a configured
/// `monthly_reset_day` are absent — the chart simply stays resetless for them.
///
/// Column overrides live on `gateway_provider_keys.quota_overrides` and are
/// read straight from the JSON: the row struct stays narrow and this stays a
/// probe-only concern.
pub async fn list_quota_reset_anchors(
    pool: &PgPool,
) -> anyhow::Result<std::collections::HashMap<i64, u32>> {
    let rows: Vec<(i64, Option<i32>)> = sqlx::query_as(
        "SELECT id, (quota_overrides ->> 'monthly_reset_day')::int
         FROM gateway_provider_keys
         WHERE quota_overrides ? 'monthly_reset_day'",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, day)| {
            day.and_then(|day| u32::try_from(day).ok())
                .map(|day| (id, day))
        })
        .collect())
}
