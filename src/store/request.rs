pub use cardinal_api::store::{RequestFilter, RequestRow, RequestStatus};

pub struct AttemptLog {
    pub protocol: ProtocolId,
    /// The client-facing protocol (None: not recorded — pre-0018 rows keep
    /// NULL; UIs fall back to showing the upstream protocol alone).
    pub client_protocol: Option<ProtocolId>,
    /// The reasoning effort the client asked for (low/medium/high/xhigh/max;
    /// None = no effort named, or a pre-0019 row).
    pub effort: Option<String>,
    /// Route alias on the route path; NULL on the direct `provider/model` path.
    pub alias: Option<String>,
    pub provider_id: i64,
    /// Candidate key actually used.
    pub provider_key_id: i64,
    /// The client-supplied model string (route alias or "provider/model").
    pub model: String,
    /// The upstream model actually requested (self-reported by the upstream when observed).
    pub served_model: Option<String>,
    pub status: u16,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cached_input_tokens: Option<i64>,
    /// Messages `cache_creation_input_tokens` (the cache write); other
    /// protocols never report one. Priced at cache_write_usd, 1-hour part at
    /// cache_write_1h_usd.
    pub cache_creation_input_tokens: Option<i64>,
    pub total_ms: i32,
    /// Time to first content (text/reasoning/tool-call delta), ms from the
    /// attempt's start. NULL: non-streaming, or died before any content.
    pub ttft_ms: Option<i64>,
    pub cost_usd: Option<f64>,
    pub error: Option<String>,
    /// The caller's identity (the gateway key's label, kept for display and
    /// grouping); NULL for an in-process direct call.
    pub caller_key: Option<String>,
    /// The user owning the caller's gateway key (0013); NULL for an
    /// in-process direct call. Usage scoping and billing key on this.
    pub user_id: Option<i64>,
    /// The caller's gateway key id (0013); NULL for an in-process direct call.
    pub gateway_key_id: Option<i64>,
    /// Which client the request's User-Agent named; NULL
    /// when the request carried no User-Agent or was in-process.
    pub agent: Option<String>,
    /// The dispatch request id (`req_<uuid>`) — correlates the ledger row with
    /// its routing trace (the trace ring and the upstream header share it).
    /// NULL for attempts constructed before a request id exists.
    pub request_id: Option<String>,
    /// Amount to debit for this attempt, micro-USD (0014). Set only on a
    /// successful attempt of a caller with known or estimated usage; None =
    /// not charged (failed attempt, unknown usage, unpriced model or an
    /// in-process call). Estimated usage is derivable from `protocol = kiro`.
    pub charged_microus: Option<i64>,
    /// The caller's effective rate multiplier in basis points at request
    /// time (0014); None for an in-process direct call.
    pub rate_bp: Option<i64>,
}

use crate::protocol::ProtocolId;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::PgPool;

#[cfg(test)]
mod tests;

/// The ledger time and dispatch request id of one request row — the anchor
/// for locating its captured bodies in the hourly payload files
/// (`body_log::BodyLog::get_near` keys captures by `req_<uuid>`, not row id:
/// the ledger writer batches inserts, so the row id is unknown at capture
/// time).
pub async fn request_row_anchor(
    pool: &PgPool,
    id: i64,
) -> anyhow::Result<Option<(Timestamp, Option<String>)>> {
    let row: Option<(jiff_sqlx::Timestamp, Option<String>)> =
        sqlx::query_as("SELECT ts, request_id FROM gateway_requests WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(ts, request_id)| (ts.to_jiff(), request_id)))
}

/// The 24 bind arrays must match the UNNEST, SELECT and INSERT column order.
/// Keep attempt order so row ids reflect the order of a request's attempts.
const REQUEST_LOG_INSERT_SQL: &str = "
INSERT INTO gateway_requests (protocol, client_protocol, effort, alias, provider_id, provider_key_id,
        model, served_model, status, input_tokens, output_tokens, cached_input_tokens,
        cache_creation_input_tokens, total_ms, ttft_ms, cost_usd, error, caller_key, agent, request_id,
        user_id, gateway_key_id, charged_microus, rate_bp)
SELECT protocol, client_protocol, effort, alias, provider_id, provider_key_id,
        model, served_model, status, input_tokens, output_tokens, cached_input_tokens,
        cache_creation_input_tokens, total_ms, ttft_ms, cost_usd, error, caller_key, agent, request_id,
        user_id, gateway_key_id, charged_microus, rate_bp
FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[],
        $5::bigint[], $6::bigint[], $7::text[], $8::text[], $9::integer[], $10::bigint[],
        $11::bigint[], $12::bigint[], $13::bigint[], $14::integer[], $15::bigint[], $16::float8[],
        $17::text[], $18::text[], $19::text[], $20::text[], $21::bigint[], $22::bigint[],
        $23::bigint[], $24::bigint[])
    WITH ORDINALITY AS batch(protocol, client_protocol, effort, alias, provider_id, provider_key_id,
        model, served_model, status, input_tokens, output_tokens, cached_input_tokens,
        cache_creation_input_tokens, total_ms, ttft_ms, cost_usd, error, caller_key, agent, request_id,
        user_id, gateway_key_id, charged_microus, rate_bp, ordinality)
ORDER BY ordinality";

struct BatchInsertError {
    error: sqlx::Error,
    fallback_allowed: bool,
}

/// Return whether a failed single-statement batch INSERT is guaranteed to have
/// committed zero rows, making row-by-row fallback safe against duplicates.
///
/// `REQUEST_LOG_INSERT_SQL` runs in PostgreSQL's implicit single-statement
/// transaction. A server-returned `Database` error guarantees zero rows were
/// committed; transport, timeout, or protocol errors leave the outcome
/// ambiguous and must not retry.
fn is_fallback_allowed(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(_))
}

struct RollupInputs<'a> {
    model_last_ok: Vec<(i64, &'a str)>,
    gateway_key_ids: Vec<i64>,
}

/// Extract deduplicated, PK-ordered rollup inputs from persisted attempts in a
/// single pass: `(provider_key_id, served_model)` for successful rows with a
/// non-empty `served_model`, and all non-null `gateway_key_id` values.
fn collect_rollup_inputs<'a>(
    attempts: impl IntoIterator<Item = &'a AttemptLog>,
) -> RollupInputs<'a> {
    let mut model_last_ok: Vec<(i64, &'a str)> = Vec::new();
    let mut gateway_key_ids: Vec<i64> = Vec::new();
    for attempt in attempts {
        if attempt.error.is_none()
            && let Some(model) = attempt.served_model.as_deref()
            && !model.is_empty()
        {
            model_last_ok.push((attempt.provider_key_id, model));
        }
        if let Some(key_id) = attempt.gateway_key_id {
            gateway_key_ids.push(key_id);
        }
    }
    model_last_ok.sort_unstable();
    model_last_ok.dedup();
    gateway_key_ids.sort_unstable();
    gateway_key_ids.dedup();
    RollupInputs {
        model_last_ok,
        gateway_key_ids,
    }
}

/// Return the number of confirmed inserts and best-effort update the
/// incremental rollup tables (`gateway_model_last_ok` and
/// `gateway_keys.last_used_at`) for the persisted rows.
///
/// Only a database-rejected single-statement batch permits retrying one row at
/// a time; transport or timeout errors leave the outcome ambiguous and refuse
/// fallback to avoid duplicate inserts.
pub async fn insert_request_logs(pool: &PgPool, attempts: &[AttemptLog]) -> u64 {
    if attempts.is_empty() {
        return 0;
    }
    match insert_batch(pool, attempts).await {
        Ok(inserted) => {
            if inserted > 0 {
                refresh_rollups(pool, attempts).await;
            }
            inserted
        }
        Err(batch_error) if batch_error.fallback_allowed => {
            tracing::error!(
                rows = attempts.len(),
                error = %batch_error.error,
                "failed to persist request log batch; retrying its rows one at a time"
            );
            let mut inserted = 0;
            let mut persisted: Vec<&AttemptLog> = Vec::with_capacity(attempts.len());
            for attempt in attempts {
                match insert_batch(pool, std::slice::from_ref(attempt)).await {
                    Ok(count) => {
                        inserted += count;
                        if count > 0 {
                            persisted.push(attempt);
                        }
                    }
                    Err(error) => {
                        tracing::error!("failed to persist requests row: {}", error.error);
                    }
                }
            }
            if !persisted.is_empty() {
                refresh_rollups(pool, persisted).await;
            }
            inserted
        }
        Err(batch_error) => {
            tracing::error!(
                rows = attempts.len(),
                error = %batch_error.error,
                "request log batch outcome is ambiguous; refusing row fallback"
            );
            0
        }
    }
}

async fn insert_batch(pool: &PgPool, attempts: &[AttemptLog]) -> Result<u64, BatchInsertError> {
    let query = sqlx::query(REQUEST_LOG_INSERT_SQL)
        .bind(column(attempts, |a| a.protocol.as_str()))
        .bind(column(attempts, |a| a.client_protocol.map(|p| p.as_str())))
        .bind(column(attempts, |a| a.effort.as_deref()))
        .bind(column(attempts, |a| a.alias.as_deref()))
        .bind(column(attempts, |a| a.provider_id))
        .bind(column(attempts, |a| a.provider_key_id))
        .bind(column(attempts, |a| a.model.as_str()))
        .bind(column(attempts, |a| a.served_model.as_deref()))
        .bind(column(attempts, |a| i32::from(a.status)))
        .bind(column(attempts, |a| a.input_tokens))
        .bind(column(attempts, |a| a.output_tokens))
        .bind(column(attempts, |a| a.cached_input_tokens))
        .bind(column(attempts, |a| a.cache_creation_input_tokens))
        .bind(column(attempts, |a| a.total_ms))
        .bind(column(attempts, |a| a.ttft_ms))
        .bind(column(attempts, |a| a.cost_usd))
        .bind(column(attempts, |a| a.error.as_deref()))
        .bind(column(attempts, |a| a.caller_key.as_deref()))
        .bind(column(attempts, |a| a.agent.as_deref()))
        .bind(column(attempts, |a| a.request_id.as_deref()))
        .bind(column(attempts, |a| a.user_id))
        .bind(column(attempts, |a| a.gateway_key_id))
        .bind(column(attempts, |a| a.charged_microus))
        .bind(column(attempts, |a| a.rate_bp));
    match query.execute(pool).await {
        Ok(result) => Ok(result.rows_affected()),
        Err(error) => {
            let fallback_allowed = is_fallback_allowed(&error);
            Err(BatchInsertError {
                error,
                fallback_allowed,
            })
        }
    }
}

async fn refresh_rollups<'a>(pool: &PgPool, attempts: impl IntoIterator<Item = &'a AttemptLog>) {
    let inputs = collect_rollup_inputs(attempts);
    let now = Timestamp::now();
    if let Err(error) = upsert_model_last_ok(pool, &inputs.model_last_ok, now).await {
        tracing::warn!(
            entries = inputs.model_last_ok.len(),
            error = %error,
            "failed to update gateway_model_last_ok rollup"
        );
    }
    if let Err(error) = touch_gateway_keys_last_used(pool, &inputs.gateway_key_ids, now).await {
        tracing::warn!(
            keys = inputs.gateway_key_ids.len(),
            error = %error,
            "failed to update gateway_keys.last_used_at"
        );
    }
}

/// Monotonically record the latest successful timestamp per
/// `(provider_key_id, served_model)` in a single `UNNEST` statement.
/// Empty model names are ignored and duplicate pairs are deduplicated in
/// primary-key order so `ON CONFLICT DO UPDATE` never collides or deadlocks.
async fn upsert_model_last_ok(
    pool: &PgPool,
    entries: &[(i64, &str)],
    ts: Timestamp,
) -> anyhow::Result<()> {
    let mut unique: Vec<(i64, &str)> = entries
        .iter()
        .copied()
        .filter(|(_, model)| !model.is_empty())
        .collect();
    unique.sort_unstable();
    unique.dedup();
    if unique.is_empty() {
        return Ok(());
    }
    let mut key_ids = Vec::with_capacity(unique.len());
    let mut models = Vec::with_capacity(unique.len());
    for (key_id, model) in unique {
        key_ids.push(key_id);
        models.push(model);
    }
    sqlx::query(
        "INSERT INTO public.gateway_model_last_ok (provider_key_id, served_model, last_ok)
         SELECT provider_key_id, served_model, $3
           FROM UNNEST($1::bigint[], $2::text[]) AS batch(provider_key_id, served_model)
         ON CONFLICT (provider_key_id, served_model) DO UPDATE
           SET last_ok = GREATEST(public.gateway_model_last_ok.last_ok, EXCLUDED.last_ok)
         WHERE public.gateway_model_last_ok.last_ok < EXCLUDED.last_ok",
    )
    .bind(key_ids)
    .bind(models)
    .bind(ts.to_sqlx())
    .execute(pool)
    .await?;
    Ok(())
}

/// Monotonically advance `gateway_keys.last_used_at` for a batch of caller
/// key ids in a single `ANY($1)` update.
async fn touch_gateway_keys_last_used(
    pool: &PgPool,
    key_ids: &[i64],
    ts: Timestamp,
) -> anyhow::Result<()> {
    let mut unique: Vec<i64> = key_ids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    if unique.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE public.gateway_keys
            SET last_used_at = GREATEST(last_used_at, $2)
          WHERE id = ANY($1::bigint[])
            AND (last_used_at IS NULL OR last_used_at < $2)",
    )
    .bind(unique)
    .bind(ts.to_sqlx())
    .execute(pool)
    .await?;
    Ok(())
}

/// One bind array per column. Strings are borrowed from `attempts`; only the
/// pointers and the copyable scalar fields are collected.
fn column<'a, T>(attempts: &'a [AttemptLog], map: impl Fn(&'a AttemptLog) -> T) -> Vec<T> {
    attempts.iter().map(map).collect()
}

/// One `gateway_requests` row (the request log).
pub async fn list_recent_requests(
    pool: &PgPool,
    limit: i64,
    before_id: Option<i64>,
    filter: RequestFilter,
) -> anyhow::Result<Vec<RequestRow>> {
    let anchor_ts = match before_id {
        Some(id) => request_row_anchor(pool, id).await?.map(|(ts, _)| ts),
        None => None,
    };
    let mut query = sqlx::QueryBuilder::<sqlx::Postgres>::new(
        "SELECT r.id, r.ts, r.protocol, r.client_protocol, r.effort, r.alias, r.provider_id, \
                r.provider_key_id, r.model, r.served_model, r.status, r.input_tokens, \
                r.output_tokens, r.cached_input_tokens, r.cache_creation_input_tokens, \
                r.total_ms, r.ttft_ms, r.cost_usd::float8, r.error, r.caller_key, r.agent, \
                r.request_id, k.label AS key_label, r.user_id, u.login, r.gateway_key_id, \
                r.charged_microus, r.rate_bp \
           FROM gateway_requests r \
           LEFT JOIN gateway_provider_keys k ON k.id = r.provider_key_id \
           LEFT JOIN users u ON u.id = r.user_id \
          WHERE TRUE",
    );
    match (before_id, anchor_ts) {
        (Some(id), Some(ts)) => {
            // Top-level `r.ts <=` enables TimescaleDB chunk exclusion on
            // paginated scans; the disjunction breaks ties within the same
            // timestamp in `ORDER BY r.ts DESC, r.id DESC` order.
            query
                .push(" AND r.ts <= ")
                .push_bind(ts.to_sqlx())
                .push(" AND (r.ts < ")
                .push_bind(ts.to_sqlx())
                .push(" OR r.id < ")
                .push_bind(id)
                .push(")");
        }
        (Some(id), None) => {
            query.push(" AND r.id < ").push_bind(id);
        }
        (None, _) => {}
    }
    if let Some(since) = filter.since {
        query.push(" AND r.ts >= ").push_bind(since.to_sqlx());
    }
    if let Some(until) = filter.until {
        query.push(" AND r.ts < ").push_bind(until.to_sqlx());
    }
    if let Some(user_id) = filter.user_id {
        query.push(" AND r.user_id = ").push_bind(user_id);
    }
    if let Some(key_id) = filter.key_id {
        query.push(" AND r.gateway_key_id = ").push_bind(key_id);
    }
    match filter.status {
        RequestStatus::All => {}
        RequestStatus::Ok => {
            query.push(" AND r.status >= 200 AND r.status < 300");
        }
        RequestStatus::Error => {
            query.push(" AND (r.status < 200 OR r.status >= 300)");
        }
    }
    query
        .push(" ORDER BY r.ts DESC, r.id DESC LIMIT ")
        .push_bind(limit);
    let rows = query.build_query_as::<RequestRow>().fetch_all(pool).await?;
    Ok(rows)
}
