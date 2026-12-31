use crate::store::usage_source::{self, SourcePlan};
use crate::store::user::OWNER_LOGIN;
pub use cardinal_api::store::{
    CallerBinds, CallerFilter, TrendRow, TrendSplit, UsageRow, UsageWindow, hourly_buckets,
};
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use sqlx::PgPool;

// ---------- admin reads: usage / request log / cooldowns ----------
//
// Typed rows shared by the HTTP admin handlers (`admin.rs`) and the
// in-process admin facade (`admin_ops.rs`). The SQL lives here exactly once;
// the HTTP layer only maps rows onto its wire shapes.

/// Caller filter shared by the usage reads. `None` (no filter) = every
/// caller; `Null` = only unidentified rows (caller_key IS NULL: in-process
/// calls and history from before loopback access was closed); `Key` = one
/// gateway key, by id (labels are only unique per user, so a label cannot
/// name a key); `User` = every key one user owns.
pub async fn usage_by_day(
    pool: &PgPool,
    days: i32,
    caller: Option<CallerFilter>,
) -> anyhow::Result<Vec<UsageRow>> {
    let binds = CallerBinds::from(caller);
    let watermark = usage_source::cagg_watermark(pool).await;
    let (source, cagg_watermark) = usage_source::daily_source(watermark);
    let sql = format!(
        "{source}, daily AS (
             SELECT date_trunc('day', hour AT TIME ZONE 'UTC') AS day, alias,
                    SUM(input_tokens) AS input_tokens,
                    SUM(output_tokens) AS output_tokens,
                    SUM(cached_input_tokens) AS cached_input_tokens,
                    SUM(requests) AS requests,
                    SUM(cost_usd) AS cost_usd
               FROM source
              GROUP BY 1, 2
         )
         SELECT to_char(day, 'YYYY-MM-DD') AS day, alias,
                COALESCE(input_tokens, 0)::bigint AS input_tokens,
                COALESCE(output_tokens, 0)::bigint AS output_tokens,
                COALESCE(cached_input_tokens, 0)::bigint AS cached_input_tokens,
                COALESCE(requests, 0)::bigint AS requests,
                cost_usd::float8 AS cost_usd
           FROM daily
          ORDER BY day DESC, alias"
    );
    let mut query = sqlx::query_as::<_, UsageRow>(sqlx::AssertSqlSafe(sql))
        .bind(days)
        .bind(binds.kind)
        .bind(binds.id);
    if let Some(wm) = cagg_watermark {
        query = query.bind(wm.to_sqlx());
    }
    let rows = query.fetch_all(pool).await?;
    Ok(rows)
}

/// Category dimension of the usage trend chart (the GUI's 拆分维度 switch).
/// The serde names are the wire spelling of the `/api/usage/trend` `split`
/// query parameter.
pub async fn usage_trend(
    pool: &PgPool,
    since: Timestamp,
    until: Timestamp,
    split: TrendSplit,
    local_offset: SignedDuration,
    caller: Option<CallerFilter>,
) -> anyhow::Result<Vec<TrendRow>> {
    let bucket = if hourly_buckets(since, until) {
        "to_char(date_trunc('hour', r.ts AT TIME ZONE 'UTC' + $3), 'YYYY-MM-DD HH24:00')"
    } else {
        "to_char(date_trunc('day', r.ts AT TIME ZONE 'UTC' + $3), 'YYYY-MM-DD')"
    };
    // The fourth element is the extra bind an arm's SQL text needs: only the
    // client and user splits reference `$6`. It lives beside the text so the
    // placeholder and its bind cannot drift apart (a missing bind is a Bind-
    // time error, not a compile error).
    let (category, join, filter, owner_login) = match split {
        TrendSplit::Route => ("r.alias", "", "", None),
        // Rows without a served model (rejected/failed attempts) are excluded
        // from the model split entirely — no "unknown" bucket. A leading
        // `namespace/` is a vendor namespace, not part of the model's identity
        // (`deepseek/deepseek-v4.1-flash` is the model `deepseek-v4.1-flash`), so
        // it is stripped before grouping: one series per model, its namespaces
        // merged. A slash-free id passes through untouched.
        TrendSplit::Model => (
            "LOWER(regexp_replace(r.served_model, '^[^/]+/', ''))",
            "",
            " AND r.served_model IS NOT NULL",
            None,
        ),
        TrendSplit::Provider => (
            "p.name",
            "LEFT JOIN gateway_providers p ON p.id = r.provider_id",
            "",
            None,
        ),
        // Labels are only unique per user, so the label fallback is
        // qualified with the owner's login (`alice/default`) unless the scope
        // is already one user ($4 = 'user'), where the bare label is unique.
        // The built-in owner's keys belong to no real user identity, so they
        // keep the bare label (`default`), as do historical rows with no
        // recorded user.
        TrendSplit::Client => (
            "COALESCE(r.agent,
                      CASE WHEN $4 IS DISTINCT FROM 'user'
                                AND u.login IS DISTINCT FROM $6
                           THEN u.login || '/' || r.caller_key END,
                      r.caller_key)",
            "LEFT JOIN users u ON u.id = r.user_id",
            "",
            Some(OWNER_LOGIN),
        ),
        // Owner rows split per key (bare label) so the owner is not a single
        // aggregate; a real user's keys merge into one login series, because
        // logins are unique, so grouping by the login is grouping by user_id.
        // No agent override here: the agent is client identity, not user
        // identity. Rows with no user stay NULL (GUI: （未归属）). A bare
        // owner key label equal to a real user's login shares that series.
        TrendSplit::User => (
            "CASE WHEN u.login = $6 THEN r.caller_key ELSE u.login END",
            "LEFT JOIN users u ON u.id = r.user_id",
            "",
            Some(OWNER_LOGIN),
        ),
    };
    if usage_source::can_use_cagg_trend(local_offset) {
        let watermark = usage_source::cagg_watermark(pool).await;
        let (plan, left_end, right_start) = usage_source::source_plan(since, until, watermark);
        let source = usage_source::trend_source(plan);
        let owner_placeholder = if matches!(plan, SourcePlan::Split { .. }) {
            "$8"
        } else {
            "$6"
        };
        let category = category.replace("$6", owner_placeholder);
        let bucket = if hourly_buckets(since, until) {
            "to_char(date_trunc('hour', r.hour AT TIME ZONE 'UTC' + $3), 'YYYY-MM-DD HH24:00')"
        } else {
            "to_char(date_trunc('day', r.hour AT TIME ZONE 'UTC' + $3), 'YYYY-MM-DD')"
        };
        let sql = format!(
            "WITH source AS ({source}), additive AS (
                 SELECT hour, alias, served_model, provider_id, caller_key, gateway_key_id,
                        user_id, agent, SUM(requests) AS requests, SUM(failed) AS failed,
                        SUM(input_tokens) AS input_tokens, SUM(output_tokens) AS output_tokens,
                        SUM(cached_input_tokens) AS cached_input_tokens,
                        SUM(charged_microus) AS charged_microus, SUM(cost_usd) AS cost_usd,
                        SUM(timed_output) AS timed_output, SUM(timed_ms) AS timed_ms,
                        SUM(decode_ms) AS decode_ms
                   FROM source
                  GROUP BY 1, 2, 3, 4, 5, 6, 7, 8
             )
             SELECT {bucket} AS bucket, {category} AS category,
                    COALESCE(SUM(r.input_tokens), 0)::bigint AS input_tokens,
                    COALESCE(SUM(r.output_tokens), 0)::bigint AS output_tokens,
                    COALESCE(SUM(r.cached_input_tokens), 0)::bigint AS cached_input_tokens,
                    COALESCE(SUM(r.requests), 0)::bigint AS requests,
                    COALESCE(SUM(r.failed), 0)::bigint AS failed,
                    SUM(r.cost_usd)::float8 AS cost_usd,
                    COALESCE(SUM(r.charged_microus), 0)::bigint AS charged_microus,
                    COALESCE(SUM(r.timed_output), 0)::bigint AS timed_output,
                    COALESCE(SUM(r.timed_ms), 0)::bigint AS timed_ms,
                    COALESCE(SUM(r.decode_ms), 0)::bigint AS decode_ms
               FROM additive r {join}
              WHERE TRUE
                {filter}
              GROUP BY 1, 2
              ORDER BY 1"
        );
        let binds = CallerBinds::from(caller);
        let mut query = sqlx::query_as::<_, TrendRow>(sqlx::AssertSqlSafe(sql))
            .bind(since.to_sqlx())
            .bind(until.to_sqlx())
            .bind(sqlx::postgres::types::PgInterval {
                months: 0,
                days: 0,
                microseconds: local_offset.as_secs() * 1_000_000
                    + i64::from(local_offset.subsec_micros()),
            })
            .bind(binds.kind)
            .bind(binds.id);
        if let SourcePlan::Split { .. } = plan {
            query = query
                .bind(jiff_sqlx::Timestamp::from(left_end))
                .bind(jiff_sqlx::Timestamp::from(right_start));
        }
        if let Some(owner_login) = owner_login {
            query = query.bind(owner_login);
        }
        return Ok(query.fetch_all(pool).await?);
    }
    let sql = format!(
    "SELECT {bucket} AS bucket, {category} AS category,
            COALESCE(SUM(r.input_tokens), 0)::bigint AS input_tokens,
            COALESCE(SUM(r.output_tokens), 0)::bigint AS output_tokens,
            COALESCE(SUM(r.cached_input_tokens), 0)::bigint AS cached_input_tokens,
            COUNT(*)::bigint AS requests,
            COUNT(*) FILTER (WHERE r.error IS NOT NULL)::bigint AS failed,
            SUM(r.cost_usd)::float8 AS cost_usd,
            COALESCE(SUM(r.charged_microus), 0)::bigint AS charged_microus,
            COALESCE(SUM(r.output_tokens) FILTER (WHERE r.error IS NULL), 0)::bigint AS timed_output,
            COALESCE(SUM(r.total_ms) FILTER (WHERE r.error IS NULL), 0)::bigint AS timed_ms,
            COALESCE(SUM(GREATEST(r.total_ms - COALESCE(r.ttft_ms, 0), 0)) FILTER (WHERE r.error IS NULL), 0)::bigint AS decode_ms
         FROM gateway_requests r {join}
         WHERE r.ts >= $1 AND r.ts < $2
           AND ($4::text IS NULL
                OR ($4 = 'null' AND r.caller_key IS NULL)
                OR ($4 = 'key' AND r.gateway_key_id = $5)
                OR ($4 = 'user' AND r.user_id = $5)){filter}
         GROUP BY 1, 2
         ORDER BY 1"
  );
    // Safe: the only interpolation is from the fixed
    // `bucket`/`category`/`join`/`filter` arms above; caller input goes through
    // bind parameters.
    let binds = CallerBinds::from(caller);
    let mut query = sqlx::query_as::<_, TrendRow>(sqlx::AssertSqlSafe(sql))
        .bind(since.to_sqlx())
        .bind(until.to_sqlx())
        .bind(sqlx::postgres::types::PgInterval {
            months: 0,
            days: 0,
            microseconds: local_offset.as_secs() * 1_000_000
                + i64::from(local_offset.subsec_micros()),
        })
        .bind(binds.kind)
        .bind(binds.id);
    // Only the client and user arms supply an extra bind, because only their
    // SQL text references `$6`; binding it for a statement without that
    // placeholder makes PostgreSQL reject the parameter at Bind time.
    if let Some(owner_login) = owner_login {
        query = query.bind(owner_login);
    }
    let rows = query.fetch_all(pool).await?;
    Ok(rows)
}

/// Whole-window usage aggregates behind the KPI cards (one row; the daily ×
/// alias split stays with [`UsageRow`]). `cached_input_tokens` is already
/// contained in `input_tokens` (crate::protocol::usage contract) — never add it
/// to a total again.
pub async fn usage_window(
    pool: &PgPool,
    since: Timestamp,
    until: Timestamp,
    caller: Option<CallerFilter>,
) -> anyhow::Result<UsageWindow> {
    let binds = CallerBinds::from(caller);
    let watermark = usage_source::cagg_watermark(pool).await;
    let (plan, left_end, right_start) = usage_source::source_plan(since, until, watermark);
    let source = usage_source::window_source(plan);
    let sql = format!(
        "WITH source AS ({source}), additive AS (
             SELECT SUM(input_tokens) AS input_tokens, SUM(output_tokens) AS output_tokens,
                    SUM(cached_input_tokens) AS cached_input_tokens, SUM(requests) AS requests,
                    SUM(failed) AS failed, SUM(cost_usd) AS cost_usd,
                    SUM(unpriced) AS unpriced, SUM(charged_microus) AS charged_microus,
                    SUM(timed_output) AS timed_output, SUM(timed_ms) AS timed_ms,
                    SUM(decode_ms) AS decode_ms
               FROM source
         )
         SELECT COALESCE(input_tokens, 0)::bigint AS input_tokens,
                COALESCE(output_tokens, 0)::bigint AS output_tokens,
                COALESCE(cached_input_tokens, 0)::bigint AS cached_input_tokens,
                COALESCE(requests, 0)::bigint AS requests,
                COALESCE(failed, 0)::bigint AS failed,
                cost_usd::float8 AS cost_usd,
                COALESCE(charged_microus, 0)::bigint AS charged_microus,
                COALESCE(unpriced, 0)::bigint AS unpriced,
                COALESCE(timed_output, 0)::bigint AS timed_output,
                COALESCE(timed_ms, 0)::bigint AS timed_ms,
                COALESCE(decode_ms, 0)::bigint AS decode_ms
           FROM additive"
    );
    let mut query = sqlx::query_as::<_, UsageWindow>(sqlx::AssertSqlSafe(sql))
        .bind(since.to_sqlx())
        .bind(until.to_sqlx())
        .bind(binds.kind)
        .bind(binds.id);
    if let SourcePlan::Split { .. } = plan {
        query = query.bind(left_end.to_sqlx()).bind(right_start.to_sqlx());
    }
    let window = query.fetch_one(pool).await?;
    Ok(window)
}
