pub use cardinal_api::store::QuotaHistoryPoint;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::PgPool;

use crate::quota::KeyQuota;

// ---------- quota history (append-only probe samples for the card trend) ----------

// ---------- quota snapshots (decorative GUI card cache, one row per key) ----------

/// Persist one key's quota reading taken from the vendor at `probed_at`.
/// Called by the admin probe fan-out after each successful read; the GUI
/// renders these snapshots instantly on load before re-probing. A reading
/// older than the stored one (a concurrent probe that finished late) is
/// dropped, so the snapshot never regresses behind the balance history.
pub async fn quota_snapshot_upsert(
    pool: &PgPool,
    key_id: i64,
    quota: &KeyQuota,
    probed_at: Timestamp,
) -> anyhow::Result<()> {
    let payload = serde_json::to_value(quota)?;
    sqlx::query(
        "INSERT INTO gateway_key_quota_snapshots (key_id, payload, probed_at) VALUES ($1, $2, $3)
         ON CONFLICT (key_id) DO UPDATE SET payload = EXCLUDED.payload, probed_at = EXCLUDED.probed_at
         WHERE gateway_key_quota_snapshots.probed_at < EXCLUDED.probed_at",
    )
    .bind(key_id)
    .bind(payload)
    .bind(probed_at.to_sqlx())
  .execute(pool)
  .await?;
    Ok(())
}

/// Every stored quota snapshot in key order: (key id, reading, probe time).
/// A row whose payload no longer deserializes (schema drift) is skipped with
/// a warning rather than failing the whole list — that key's card simply
/// shows no reading.
pub async fn list_quota_snapshots(
    pool: &PgPool,
) -> anyhow::Result<Vec<(i64, KeyQuota, Timestamp)>> {
    let rows = sqlx::query_as::<_, (i64, serde_json::Value, jiff_sqlx::Timestamp)>(
        "SELECT key_id, payload, probed_at FROM gateway_key_quota_snapshots ORDER BY key_id",
    )
    .fetch_all(pool)
    .await?;
    let mut snapshots = Vec::with_capacity(rows.len());
    for (key_id, payload, probed_at) in rows {
        match serde_json::from_value(payload) {
            Ok(quota) => snapshots.push((key_id, quota, probed_at.to_jiff())),
            Err(error) => {
                tracing::warn!(key_id, %error, "quota snapshot: undecodable payload skipped")
            }
        }
    }
    Ok(snapshots)
}

/// The stored quota snapshots for the given keys only, in key order:
/// (key id, reading). Keys without a snapshot — or whose payload no longer
/// deserializes (schema drift, skipped with a warning, same as
/// [`list_quota_snapshots`]) — are simply absent from the result. Used by
/// smart routing to score candidates without re-probing upstreams.
/// Duplicate ids in `key_ids` are not deduplicated (callers wanting unique
/// rows should dedupe first).
pub async fn list_quota_snapshots_by_keys(
    pool: &PgPool,
    key_ids: &[i64],
) -> anyhow::Result<Vec<(i64, KeyQuota)>> {
    if key_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query_as::<_, (i64, serde_json::Value)>(
    "SELECT key_id, payload FROM gateway_key_quota_snapshots WHERE key_id = ANY($1) ORDER BY key_id",
  )
  .bind(key_ids)
  .fetch_all(pool)
  .await?;
    let mut snapshots = Vec::with_capacity(rows.len());
    for (key_id, payload) in rows {
        match serde_json::from_value(payload) {
            Ok(quota) => snapshots.push((key_id, quota)),
            Err(error) => {
                tracing::warn!(key_id, %error, "quota snapshot: undecodable payload skipped")
            }
        }
    }
    Ok(snapshots)
}

/// Append one history row per plan window after a successful probe and upsert
/// its UTC hourly bucket into `gateway_key_quota_hourly` in a single atomic
/// CTE statement. Retention is NOT enforced here: a per-key DELETE on every
/// probe was write amplification, so pruning moved to [`quota_history_prune`],
/// which the probe fan-out runs at a low frequency.
///
/// History exists only because the snapshot table keeps the latest reading
/// alone — the card's cumulative trend needs the samples behind it. Callers
/// log a failure and carry on: quota is decorative.
pub async fn quota_history_insert(
    pool: &PgPool,
    key_id: i64,
    quota: &KeyQuota,
) -> anyhow::Result<()> {
    if quota.windows.is_empty() {
        return Ok(()); // nothing to append, and no statement to send
    }
    let mut query = sqlx::QueryBuilder::new(
        "WITH inserted AS (
             INSERT INTO public.gateway_key_quota_history (key_id, window_name, used_pct, resets_at) ",
    );
    query.push_values(quota.windows.iter(), |mut row, window| {
        let resets_at = window.resets_at;
        row.push_bind(key_id)
            .push_bind(&window.name)
            .push_bind(window.used_pct)
            .push_bind(resets_at.map(ToSqlx::to_sqlx));
    });
    // `probed_at` keeps its column default (`now()`): one statement stamps
    // every window of a probe with the same instant and feeds the exact same
    // timestamp into the hourly rollup table. `DISTINCT ON ... ORDER BY id DESC`
    // prevents duplicate `window_name` entries in one probe from tripping
    // PostgreSQL's single-statement `ON CONFLICT DO UPDATE` guard.
    query.push(
        " RETURNING id, key_id, window_name, used_pct, probed_at
         )
         INSERT INTO public.gateway_key_quota_hourly
             (key_id, window_name, bucket_hour, used_pct, probed_at)
         SELECT DISTINCT ON (
                    key_id,
                    window_name,
                    date_trunc('hour', probed_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                )
                key_id,
                window_name,
                date_trunc('hour', probed_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS bucket_hour,
                used_pct,
                probed_at
           FROM inserted
          ORDER BY key_id,
                   window_name,
                   date_trunc('hour', probed_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
                   id DESC
         ON CONFLICT (key_id, window_name, bucket_hour) DO UPDATE
           SET used_pct = EXCLUDED.used_pct,
               probed_at = EXCLUDED.probed_at
         WHERE public.gateway_key_quota_hourly.probed_at <= EXCLUDED.probed_at",
    );
    query.build().execute(pool).await?;
    Ok(())
}

/// Drop every history and hourly-rollup row no chart can show — older than 45
/// days, which is a monthly window (~31 days) plus a fortnight of slack for a
/// probe gap — returning how many rows were deleted across both tables.
///
/// Index-backed by `idx_gateway_key_quota_history_probed_at` and
/// `idx_gateway_key_quota_hourly_probed_at`, so a prune that finds nothing is
/// an index scan rather than a walk over either table.
///
/// Callers log a failure and carry on: quota is decorative.
pub async fn quota_history_prune(pool: &PgPool) -> anyhow::Result<u64> {
    let deleted_history = sqlx::query(
        "DELETE FROM public.gateway_key_quota_history WHERE probed_at < now() - interval '45 days'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    let deleted_hourly = sqlx::query(
        "DELETE FROM public.gateway_key_quota_hourly WHERE probed_at < now() - interval '45 days'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok(deleted_history + deleted_hourly)
}

/// The chart series for every key/window: the LAST probe of each hour over
/// the last 48 hours, and of each UTC day before that (out to 35 days), read
/// from the pre-aggregated `gateway_key_quota_hourly` rollup table. Window
/// usage is cumulative, so a bucket's last sample carries its end value and
/// downsampling loses no shape — hourly keeps a freshly deployed gateway's
/// curve visible within hours, daily keeps the month-scale shape cheap. The
/// point keeps its real `probed_at`, so the chart maps it to an exact x.
///
/// Rows from a previous window (before its reset) are included here and
/// filtered by the GUI against the current window's start — the gateway does
/// not need to know each window's period to serve the series.
pub async fn list_quota_history(pool: &PgPool) -> anyhow::Result<Vec<QuotaHistoryPoint>> {
    let rows = sqlx::query_as::<_, (i64, String, f64, jiff_sqlx::Timestamp)>(
        "WITH recent AS (
             SELECT key_id, window_name, used_pct, probed_at
               FROM public.gateway_key_quota_hourly
              WHERE probed_at >= now() - interval '48 hours'
         ), older AS (
             SELECT DISTINCT ON (
                        key_id,
                        window_name,
                        date_trunc('day', probed_at AT TIME ZONE 'UTC')
                    )
                    key_id, window_name, used_pct, probed_at
               FROM public.gateway_key_quota_hourly
              WHERE probed_at >= now() - interval '35 days'
                AND probed_at <  now() - interval '48 hours'
              ORDER BY key_id,
                       window_name,
                       date_trunc('day', probed_at AT TIME ZONE 'UTC'),
                       probed_at DESC
         )
         SELECT key_id, window_name, used_pct, probed_at
           FROM recent
         UNION ALL
         SELECT key_id, window_name, used_pct, probed_at
           FROM older
          ORDER BY key_id, window_name, probed_at",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(key_id, window_name, used_pct, probed_at)| QuotaHistoryPoint {
                key_id,
                window_name,
                used_pct,
                probed_at: probed_at.to_jiff(),
            },
        )
        .collect())
}
