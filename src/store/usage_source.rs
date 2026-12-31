use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};
use sqlx::PgPool;

#[cfg(test)]
mod tests;

const WATERMARK_CACHE_TTL: Duration = Duration::from_secs(15);
const WATERMARK_CACHE_MAX_ENTRIES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    host: String,
    port: u16,
    socket: Option<PathBuf>,
    database: Option<String>,
}

impl PoolKey {
    fn from_pool(pool: &PgPool) -> Self {
        let options = pool.connect_options();
        Self {
            host: options.get_host().to_owned(),
            port: options.get_port(),
            socket: options.get_socket().cloned(),
            database: options.get_database().map(str::to_owned),
        }
    }
}

struct CachedWatermark {
    watermark: Timestamp,
    fetched_at: Instant,
}

fn watermark_cache() -> &'static Mutex<HashMap<PoolKey, CachedWatermark>> {
    static CACHE: OnceLock<Mutex<HashMap<PoolKey, CachedWatermark>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Read the materialized watermark of `public.gateway_usage_hourly`, cached per
/// database identity for [`WATERMARK_CACHE_TTL`].
///
/// TimescaleDB's watermark only moves forward monotonically, so a slightly
/// stale cached value is always `<= actual_watermark` and only shifts a small
/// tail from the continuous aggregate to the raw hypertable without dropping
/// or double-counting rows. Returns `None` (fail-safe raw fallback) when the
/// aggregate has not been refreshed yet or the catalog lookup fails.
pub(crate) async fn cagg_watermark(pool: &PgPool) -> Option<Timestamp> {
    let key = PoolKey::from_pool(pool);
    let now = Instant::now();
    {
        let cache = watermark_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = cache.get(&key)
            && now.duration_since(entry.fetched_at) < WATERMARK_CACHE_TTL
        {
            return Some(entry.watermark);
        }
    }

    let fetched = query_cagg_watermark(pool).await;
    if let Some(watermark) = fetched {
        let mut cache = watermark_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fetched_at = Instant::now();
        if cache.len() >= WATERMARK_CACHE_MAX_ENTRIES && !cache.contains_key(&key) {
            cache.retain(|_, entry| {
                fetched_at.duration_since(entry.fetched_at) < WATERMARK_CACHE_TTL
            });
            if cache.len() >= WATERMARK_CACHE_MAX_ENTRIES
                && let Some(oldest_key) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.fetched_at)
                    .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            }
        }
        cache.insert(
            key,
            CachedWatermark {
                watermark,
                fetched_at,
            },
        );
    }
    fetched
}

async fn query_cagg_watermark(pool: &PgPool) -> Option<Timestamp> {
    let row = sqlx::query_scalar::<_, Option<jiff_sqlx::Timestamp>>(
        "SELECT CASE
                    WHEN w.watermark > 0
                    THEN _timescaledb_functions.to_timestamp(w.watermark)
                END
           FROM _timescaledb_catalog.continuous_agg ca
           JOIN _timescaledb_catalog.continuous_aggs_watermark w
             ON w.mat_hypertable_id = ca.mat_hypertable_id
          WHERE ca.user_view_schema = 'public'
            AND ca.user_view_name = 'gateway_usage_hourly'",
    )
    .fetch_optional(pool)
    .await;

    match row {
        Ok(Some(Some(ts))) => {
            let timestamp = ts.to_jiff();
            (timestamp.as_second() > 0).then_some(timestamp)
        }
        Ok(Some(None) | None) => None,
        Err(error) => {
            tracing::warn!(
                error = %error,
                "gateway_usage_hourly watermark lookup failed; falling back to raw scan"
            );
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourcePlan {
    Raw,
    Split {
        raw_left: bool,
        cagg: bool,
        raw_right: bool,
    },
}

pub(crate) fn source_plan(
    since: Timestamp,
    until: Timestamp,
    watermark: Option<Timestamp>,
) -> (SourcePlan, Timestamp, Timestamp) {
    let left_end = ceil_hour(since);
    let cagg_end = match watermark {
        Some(wm) => floor_hour(until).min(floor_hour(wm)),
        None => since,
    };
    if since >= until || left_end >= cagg_end {
        return (SourcePlan::Raw, since, until);
    }

    (
        SourcePlan::Split {
            raw_left: since < left_end,
            cagg: true,
            raw_right: cagg_end < until,
        },
        left_end,
        cagg_end,
    )
}

pub(crate) fn can_use_cagg_trend(local_offset: SignedDuration) -> bool {
    local_offset.as_secs().rem_euclid(3_600) == 0
}

fn floor_hour(timestamp: Timestamp) -> Timestamp {
    let seconds = timestamp.as_second().div_euclid(3_600) * 3_600;
    Timestamp::new(seconds, 0).expect("UTC timestamp remains representable")
}

fn ceil_hour(timestamp: Timestamp) -> Timestamp {
    let floor = floor_hour(timestamp);
    if timestamp == floor {
        floor
    } else {
        floor + SignedDuration::from_hours(1)
    }
}

const RAW_METRICS: &str = "COUNT(*) AS requests,
       COUNT(*) FILTER (WHERE {alias}.error IS NOT NULL) AS failed,
       SUM({alias}.input_tokens) AS input_tokens,
       SUM({alias}.output_tokens) AS output_tokens,
       SUM({alias}.cached_input_tokens) AS cached_input_tokens,
       SUM({alias}.charged_microus) AS charged_microus,
       SUM({alias}.cost_usd) AS cost_usd,
       COUNT(*) FILTER (WHERE {alias}.error IS NULL
                          AND {alias}.input_tokens IS NOT NULL
                          AND {alias}.cost_usd IS NULL) AS unpriced,
       SUM({alias}.output_tokens) FILTER (WHERE {alias}.error IS NULL) AS timed_output,
       SUM({alias}.total_ms) FILTER (WHERE {alias}.error IS NULL) AS timed_ms,
       SUM(GREATEST({alias}.total_ms - COALESCE({alias}.ttft_ms, 0), 0))
           FILTER (WHERE {alias}.error IS NULL) AS decode_ms";

const CAGG_METRICS: &str = "h.requests, h.failed, h.input_tokens, h.output_tokens,
       h.cached_input_tokens, h.charged_microus, h.cost_usd, h.unpriced,
       h.timed_output, h.timed_ms, h.decode_ms";

fn raw_source(predicate: &str, kind: &str, id: &str) -> String {
    format!(
        "SELECT date_trunc('hour', r.ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS hour,
       r.alias, r.served_model, r.provider_id, r.caller_key, r.gateway_key_id, r.user_id, r.agent,
       {metrics}
  FROM gateway_requests r
 WHERE {predicate}
   AND ({kind}::text IS NULL
        OR ({kind} = 'null' AND r.caller_key IS NULL)
        OR ({kind} = 'key' AND r.gateway_key_id = {id})
        OR ({kind} = 'user' AND r.user_id = {id}))
 GROUP BY 1, 2, 3, 4, 5, 6, 7, 8",
        metrics = RAW_METRICS.replace("{alias}", "r"),
    )
}

fn cagg_source(predicate: &str, kind: &str, id: &str) -> String {
    format!(
        "SELECT h.hour, h.alias, h.served_model, h.provider_id, h.caller_key,
       h.gateway_key_id, h.user_id, h.agent,
       {metrics}
  FROM gateway_usage_hourly h
 WHERE {predicate}
   AND ({kind}::text IS NULL
        OR ({kind} = 'null' AND h.caller_key IS NULL)
        OR ({kind} = 'key' AND h.gateway_key_id = {id})
        OR ({kind} = 'user' AND h.user_id = {id}))",
        metrics = CAGG_METRICS,
    )
}

fn source_with_params(plan: SourcePlan, kind: &str, id: &str, left: &str, right: &str) -> String {
    match plan {
        SourcePlan::Raw => raw_source("r.ts >= $1 AND r.ts < $2", kind, id),
        SourcePlan::Split {
            raw_left,
            cagg,
            raw_right,
        } => {
            let mut branches = Vec::with_capacity(3);
            if raw_left {
                branches.push(raw_source(
                    &format!("r.ts >= $1 AND r.ts < {left}"),
                    kind,
                    id,
                ));
            }
            if cagg {
                branches.push(cagg_source(
                    &format!("h.hour >= {left} AND h.hour < {right}"),
                    kind,
                    id,
                ));
            }
            if raw_right {
                branches.push(raw_source(
                    &format!("r.ts >= {right} AND r.ts < $2"),
                    kind,
                    id,
                ));
            }
            branches.join("\nUNION ALL\n")
        }
    }
}

pub(crate) fn trend_source(plan: SourcePlan) -> String {
    source_with_params(plan, "$4", "$5", "$6", "$7")
}

pub(crate) fn window_source(plan: SourcePlan) -> String {
    source_with_params(plan, "$3", "$4", "$5", "$6")
}

/// Build the daily source with the legacy strict lower boundary (`>`).
///
/// When `watermark` is `Some`, caps `right_start` at `LEAST(floor_hour(now()),
/// floor_hour(watermark))` (bound as `$4`) so `gateway_usage_hourly` never
/// misses the gap between the materialized watermark and the current hour even
/// under `materialized_only = true`. When `watermark` is `None`, emits a raw
/// scan only (fail-safe; no `$4` parameter).
pub(crate) fn daily_source(watermark: Option<Timestamp>) -> (String, Option<Timestamp>) {
    let Some(wm) = watermark else {
        let raw_only = raw_source("r.ts > b.since AND r.ts < b.until", "$2", "$3").replace(
            "FROM gateway_requests r",
            "FROM gateway_requests r CROSS JOIN bounds b",
        );
        let sql = format!(
            "WITH bounds AS (
    SELECT now() - make_interval(days => $1) AS since,
           now() AS until
), source AS (
{raw_only}
)"
        );
        return (sql, None);
    };

    let wm_hour = floor_hour(wm);
    let raw_full = raw_source(
        "NOT b.can_split AND r.ts > b.since AND r.ts < b.until",
        "$2",
        "$3",
    )
    .replace(
        "FROM gateway_requests r",
        "FROM gateway_requests r CROSS JOIN bounds b",
    );
    let raw_left = raw_source(daily_raw_left_predicate(), "$2", "$3").replace(
        "FROM gateway_requests r",
        "FROM gateway_requests r CROSS JOIN bounds b",
    );
    let cagg = cagg_source(
        "b.can_split AND h.hour >= b.first_cagg_hour AND h.hour < b.right_start",
        "$2",
        "$3",
    )
    .replace(
        "FROM gateway_usage_hourly h",
        "FROM gateway_usage_hourly h CROSS JOIN bounds b",
    );
    let raw_right = raw_source(
        "b.can_split AND r.ts >= b.right_start AND r.ts < b.until",
        "$2",
        "$3",
    )
    .replace(
        "FROM gateway_requests r",
        "FROM gateway_requests r CROSS JOIN bounds b",
    );

    let sql = format!(
        "WITH raw_bounds AS (
    SELECT now() - make_interval(days => $1) AS since,
           now() AS until,
           (date_trunc('hour', (now() - make_interval(days => $1)) AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
               + INTERVAL '1 hour' AS first_cagg_hour,
           LEAST(
               date_trunc('hour', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
               $4::timestamptz
           ) AS right_start
), bounds AS (
    SELECT since, until, first_cagg_hour, right_start,
           first_cagg_hour < right_start AS can_split
      FROM raw_bounds
), source AS (
{raw_full}
UNION ALL
{raw_left}
UNION ALL
{cagg}
UNION ALL
{raw_right}
)"
    );
    (sql, Some(wm_hour))
}

fn daily_raw_left_predicate() -> &'static str {
    "b.can_split AND r.ts > b.since AND r.ts < b.first_cagg_hour"
}
