//! End-to-end integration tests for T5 rollup queries, request pagination, and
//! watermark-aligned `gateway_usage_hourly` reads under `materialized_only = true`.
//!
//! Set `CARDINAL_TEST_DATABASE_URL` to an isolated PostgreSQL 18 cluster with
//! TimescaleDB >= 2.31 installed and a role able to create databases and the
//! extension. Each test creates and drops its own temporary database.

use std::collections::HashSet;

use cardinal::db::parse_pg_options;
use cardinal::protocol::ProtocolId;
use cardinal::quota::{KeyQuota, QuotaWindow};
use cardinal::store::{
    self, AttemptLog, CallerFilter, KeyTerms, RequestFilter, RequestStatus, TrendSplit,
};
use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use sqlx::migrate::MigrateDatabase;
use sqlx::postgres::PgPoolOptions;
use sqlx::{ConnectOptions, PgPool, Postgres};

struct TestDb {
    pool: PgPool,
    url: String,
}

impl TestDb {
    async fn migrated() -> Self {
        let base_url = std::env::var("CARDINAL_TEST_DATABASE_URL")
            .expect("set CARDINAL_TEST_DATABASE_URL to an isolated test cluster");
        let (options, _) = parse_pg_options(&base_url).expect("parse test DSN");
        let name = format!("cardinal_perf_rollups_{}", uuid::Uuid::new_v4().simple());
        let options = options.database(&name);
        let url = options.to_url_lossy().to_string();
        Postgres::create_database(&url)
            .await
            .expect("create test database");
        let pool = PgPoolOptions::new()
            .max_connections(6)
            .connect_with(options)
            .await
            .expect("connect to test database");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS timescaledb")
            .execute(&pool)
            .await
            .expect("install TimescaleDB in test database");
        cardinal::migrator()
            .run(&pool)
            .await
            .expect("migrate test database");
        Self { pool, url }
    }

    async fn close(self) {
        self.pool.close().await;
        Postgres::drop_database(&self.url)
            .await
            .expect("drop test database");
    }
}

async fn seed_provider_and_key(pool: &PgPool, name: &str) -> (i64, i64) {
    let provider_id: i64 = sqlx::query_scalar(
        "INSERT INTO public.gateway_providers (name, protocol, base_url, auth_scheme)
         VALUES ($1, 'openai_chat', 'https://example.com', 'bearer')
         RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("insert provider");
    let provider_key_id: i64 = sqlx::query_scalar(
        "INSERT INTO public.gateway_provider_keys (provider_id, label, position, api_key)
         VALUES ($1, 'pk-1', 0, 'sk-test')
         RETURNING id",
    )
    .bind(provider_id)
    .fetch_one(pool)
    .await
    .expect("insert provider key");
    (provider_id, provider_key_id)
}

fn sample_attempt(
    provider_id: i64,
    provider_key_id: i64,
    served_model: Option<&str>,
    error: Option<&str>,
    gateway_key_id: Option<i64>,
    user_id: Option<i64>,
) -> AttemptLog {
    AttemptLog {
        protocol: ProtocolId::OpenAiChat,
        client_protocol: Some(ProtocolId::OpenAiChat),
        effort: None,
        alias: Some("default".to_owned()),
        provider_id,
        provider_key_id,
        model: "default".to_owned(),
        served_model: served_model.map(str::to_owned),
        status: if error.is_some() { 502 } else { 200 },
        input_tokens: Some(100),
        output_tokens: Some(25),
        cached_input_tokens: Some(10),
        cache_creation_input_tokens: None,
        total_ms: 120,
        ttft_ms: Some(20),
        cost_usd: Some(0.01),
        error: error.map(str::to_owned),
        caller_key: Some("caller".to_owned()),
        user_id,
        gateway_key_id,
        agent: Some("test-agent".to_owned()),
        request_id: Some(format!("req_{}", uuid::Uuid::new_v4().simple())),
        charged_microus: Some(10_000),
        rate_bp: Some(10_000),
    }
}

fn sample_quota(windows: Vec<(&str, f64)>) -> KeyQuota {
    KeyQuota {
        windows: windows
            .into_iter()
            .map(|(name, used_pct)| QuotaWindow {
                name: name.to_owned(),
                used_pct,
                resets_at: None,
                period_minutes: None,
                total: None,
                used: None,
            })
            .collect(),
        balance: None,
        plan: None,
        details: Vec::new(),
        codex_resets: None,
        active_until: None,
        account_email: None,
    }
}

fn floor_hour(ts: Timestamp) -> Timestamp {
    let seconds = ts.as_second().div_euclid(3_600) * 3_600;
    Timestamp::new(seconds, 0).expect("valid floored UTC timestamp")
}

#[tokio::test]
async fn model_success_and_pricing_models_read_from_rollups() {
    let db = TestDb::migrated().await;
    let (provider_id, provider_key_id) = seed_provider_and_key(&db.pool, "prov-price").await;

    // 1. Seed a catalog price row.
    store::upsert_catalog_price(&db.pool, "catalog-only-model", 1.0, 2.0, 0.5, 1.5)
        .await
        .expect("seed catalog price");

    // 2. Insert one recent ok attempt and one recent error attempt via insert_request_logs.
    let batch = vec![
        sample_attempt(
            provider_id,
            provider_key_id,
            Some("recent-ok-model"),
            None,
            None,
            None,
        ),
        sample_attempt(
            provider_id,
            provider_key_id,
            Some("recent-err-model"),
            Some("upstream 502"),
            None,
            None,
        ),
    ];
    assert_eq!(store::insert_request_logs(&db.pool, &batch).await, 2);

    // 3. Seed an expired (> 30d) row directly into gateway_model_last_ok.
    let expired = Timestamp::from_second(Timestamp::now().as_second() - 35 * 86_400)
        .expect("valid expired ts");
    sqlx::query(
        "INSERT INTO public.gateway_model_last_ok (provider_key_id, served_model, last_ok)
         VALUES ($1, 'expired-ok-model', $2)",
    )
    .bind(provider_key_id)
    .bind(expired.to_sqlx())
    .execute(&db.pool)
    .await
    .expect("insert expired model_last_ok");

    // 4. Seed a historical failed row in an earlier completed hour and refresh CAGG
    //    so it appears only in gateway_usage_hourly (not gateway_model_last_ok).
    let base_hour = floor_hour(Timestamp::now());
    let earlier = base_hour - SignedDuration::from_hours(2) + SignedDuration::from_mins(15);
    sqlx::query(
        "INSERT INTO public.gateway_requests
             (ts, protocol, provider_id, provider_key_id, model, served_model, status, error)
         VALUES ($1, 'openai_chat', $2, $3, 'default', 'cagg-only-failed-model', 502, 'boom')",
    )
    .bind(earlier.to_sqlx())
    .bind(provider_id)
    .bind(provider_key_id)
    .execute(&db.pool)
    .await
    .expect("insert historical failed row");

    let refresh_start = base_hour - SignedDuration::from_hours(4);
    sqlx::query("CALL refresh_continuous_aggregate('public.gateway_usage_hourly', $1, $2)")
        .bind(refresh_start.to_sqlx())
        .bind(base_hour.to_sqlx())
        .execute(&db.pool)
        .await
        .expect("refresh CAGG");

    // Verify last_model_success returns only recent ok rows (excludes >30d and errors).
    let success_rows = store::last_model_success(&db.pool)
        .await
        .expect("last_model_success");
    assert_eq!(success_rows.len(), 1);
    assert_eq!(success_rows[0].key_id, provider_key_id);
    assert_eq!(success_rows[0].served_model, "recent-ok-model");

    // Verify served_models_for_pricing unions catalog + gateway_model_last_ok + gateway_usage_hourly.
    let models: HashSet<String> = store::served_models_for_pricing(&db.pool)
        .await
        .expect("served_models_for_pricing")
        .into_iter()
        .collect();
    assert!(models.contains("catalog-only-model"));
    assert!(models.contains("recent-ok-model"));
    assert!(models.contains("cagg-only-failed-model"));
    assert!(!models.contains("expired-ok-model"));

    db.close().await;
}

#[tokio::test]
async fn quota_history_insert_list_and_prune_use_hourly_rollup() {
    let db = TestDb::migrated().await;
    let (_provider_id, key_id) = seed_provider_and_key(&db.pool, "prov-quota").await;

    // 1. Insert via quota_history_insert, including duplicate window names in one probe.
    store::quota_history_insert(
        &db.pool,
        key_id,
        &sample_quota(vec![("5h", 12.0), ("5h", 34.5), ("weekly", 20.0)]),
    )
    .await
    .expect("first quota_history_insert");

    // A second probe in the same UTC hour updates the hourly rollup row in place.
    store::quota_history_insert(
        &db.pool,
        key_id,
        &sample_quota(vec![("5h", 55.0), ("weekly", 25.0)]),
    )
    .await
    .expect("second quota_history_insert");

    let raw_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM public.gateway_key_quota_history")
            .fetch_one(&db.pool)
            .await
            .expect("count quota history");
    assert_eq!(raw_count, 5);

    let hourly_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM public.gateway_key_quota_hourly")
            .fetch_one(&db.pool)
            .await
            .expect("count quota hourly");
    assert_eq!(hourly_count, 2);

    // 2. Seed older buckets into both tables:
    //    - 2 hours in the same UTC day (5 days ago): list_quota_history keeps only the latest hour.
    //    - 1 row 40 days ago: excluded from list_quota_history (>35d), retained by prune (<=45d).
    //    - 1 row 50 days ago: pruned from both tables by quota_history_prune (>45d).
    let now_day_start = (Timestamp::now().as_second().div_euclid(86_400)) * 86_400;
    let day5_h1 = Timestamp::from_second(now_day_start - 5 * 86_400 + 3_600).expect("ts");
    let day5_h2 = Timestamp::from_second(now_day_start - 5 * 86_400 + 7_200).expect("ts");
    let day40 = Timestamp::from_second(now_day_start - 40 * 86_400 + 3_600).expect("ts");
    let day50 = Timestamp::from_second(now_day_start - 50 * 86_400 + 3_600).expect("ts");

    for (ts, pct) in [
        (day5_h1, 10.0),
        (day5_h2, 42.0),
        (day40, 77.0),
        (day50, 99.0),
    ] {
        sqlx::query(
            "INSERT INTO public.gateway_key_quota_history (key_id, window_name, used_pct, probed_at)
             VALUES ($1, '5h', $2, $3)",
        )
        .bind(key_id)
        .bind(pct)
        .bind(ts.to_sqlx())
        .execute(&db.pool)
        .await
        .expect("insert older raw quota history");

        sqlx::query(
            "INSERT INTO public.gateway_key_quota_hourly
                 (key_id, window_name, bucket_hour, used_pct, probed_at)
             VALUES ($1, '5h', date_trunc('hour', $3 AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', $2, $3)",
        )
        .bind(key_id)
        .bind(pct)
        .bind(ts.to_sqlx())
        .execute(&db.pool)
        .await
        .expect("insert older hourly quota rollup");
    }

    let points = store::list_quota_history(&db.pool)
        .await
        .expect("list_quota_history");
    let five_h: Vec<_> = points
        .iter()
        .filter(|p| p.key_id == key_id && p.window_name == "5h")
        .collect();
    // Expect exactly 2 points for "5h": the downsampled day-5 latest hour (42.0) and current hour (55.0).
    assert_eq!(five_h.len(), 2);
    assert!((five_h[0].used_pct - 42.0).abs() < f64::EPSILON);
    assert_eq!(five_h[0].probed_at, day5_h2);
    assert!((five_h[1].used_pct - 55.0).abs() < f64::EPSILON);

    let weekly: Vec<_> = points
        .iter()
        .filter(|p| p.key_id == key_id && p.window_name == "weekly")
        .collect();
    assert_eq!(weekly.len(), 1);
    assert!((weekly[0].used_pct - 25.0).abs() < f64::EPSILON);

    // 3. Verify quota_history_prune removes >45d rows from BOTH raw and hourly tables.
    let deleted = store::quota_history_prune(&db.pool)
        .await
        .expect("quota_history_prune");
    assert_eq!(deleted, 2);

    let remaining_expired_raw: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.gateway_key_quota_history WHERE probed_at = $1",
    )
    .bind(day50.to_sqlx())
    .fetch_one(&db.pool)
    .await
    .expect("check expired raw");
    let remaining_expired_hourly: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.gateway_key_quota_hourly WHERE probed_at = $1",
    )
    .bind(day50.to_sqlx())
    .fetch_one(&db.pool)
    .await
    .expect("check expired hourly");
    assert_eq!(remaining_expired_raw, 0);
    assert_eq!(remaining_expired_hourly, 0);

    // Day-40 row must survive pruning.
    let retained_hourly: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.gateway_key_quota_hourly WHERE probed_at = $1",
    )
    .bind(day40.to_sqlx())
    .fetch_one(&db.pool)
    .await
    .expect("check retained hourly");
    assert_eq!(retained_hourly, 1);

    db.close().await;
}

#[tokio::test]
async fn list_gateway_keys_reads_last_used_at_column() {
    let db = TestDb::migrated().await;
    let (provider_id, provider_key_id) = seed_provider_and_key(&db.pool, "prov-gwkey").await;
    let owner_id = store::owner_user_id(&db.pool)
        .await
        .expect("resolve owner user id");

    let created =
        store::create_user_gateway_key(&db.pool, owner_id, "used-key", KeyTerms::default(), 10)
            .await
            .expect("create used key")
            .expect("within key limit");
    assert!(created.last_used_at.is_none());

    let unused =
        store::create_user_gateway_key(&db.pool, owner_id, "unused-key", KeyTerms::default(), 10)
            .await
            .expect("create unused key")
            .expect("within key limit");
    assert!(unused.last_used_at.is_none());

    let attempt = sample_attempt(
        provider_id,
        provider_key_id,
        Some("gpt-4o"),
        None,
        Some(created.id),
        Some(owner_id),
    );
    assert_eq!(store::insert_request_logs(&db.pool, &[attempt]).await, 1);

    let rows = store::list_gateway_keys(&db.pool, Some(owner_id))
        .await
        .expect("list_gateway_keys");
    let used_row = rows.iter().find(|r| r.id == created.id).expect("used row");
    let unused_row = rows.iter().find(|r| r.id == unused.id).expect("unused row");
    assert!(used_row.last_used_at.is_some());
    assert!(unused_row.last_used_at.is_none());

    db.close().await;
}

#[tokio::test]
async fn list_recent_requests_paginates_without_skips_or_duplicates_and_applies_filters() {
    let db = TestDb::migrated().await;
    let (provider_id, provider_key_id) = seed_provider_and_key(&db.pool, "prov-req").await;
    let owner_id = store::owner_user_id(&db.pool)
        .await
        .expect("resolve owner user id");

    let k1 = store::create_user_gateway_key(&db.pool, owner_id, "req-k1", KeyTerms::default(), 10)
        .await
        .expect("create k1")
        .expect("k1");
    let k2 = store::create_user_gateway_key(&db.pool, owner_id, "req-k2", KeyTerms::default(), 10)
        .await
        .expect("create k2")
        .expect("k2");

    // Insert 7 rows across two chunks (>7d apart), including 3 rows sharing the exact same timestamp.
    let now = floor_hour(Timestamp::now());
    let t_old = now - SignedDuration::from_hours(24 * 10);
    let t_mid = now - SignedDuration::from_hours(2);
    let t_tied = now - SignedDuration::from_mins(30);
    let t_new = now - SignedDuration::from_mins(5);

    let specs = [
        (t_old, k1.id, Some(owner_id), 200),
        (t_mid, k1.id, Some(owner_id), 502),
        (t_tied, k1.id, Some(owner_id), 200),
        (t_tied, k2.id, Some(owner_id), 200),
        (t_tied, k2.id, Some(owner_id), 500),
        (t_new, k1.id, Some(owner_id), 200),
        (t_new, k2.id, None, 200),
    ];

    let mut inserted_ids = Vec::with_capacity(specs.len());
    for (ts, gw_key_id, user_id, status) in specs {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO public.gateway_requests
                 (ts, protocol, provider_id, provider_key_id, model, served_model, status, gateway_key_id, user_id)
             VALUES ($1, 'openai_chat', $2, $3, 'default', 'gpt-4o', $4, $5, $6)
             RETURNING id",
        )
        .bind(ts.to_sqlx())
        .bind(provider_id)
        .bind(provider_key_id)
        .bind(status)
        .bind(gw_key_id)
        .bind(user_id)
        .fetch_one(&db.pool)
        .await
        .expect("insert request row");
        inserted_ids.push((ts, id));
    }

    // Expected order: (ts DESC, id DESC).
    let mut expected = inserted_ids.clone();
    expected.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let expected_ids: Vec<i64> = expected.iter().map(|(_, id)| *id).collect();

    // Paginate 2 rows at a time using before_id.
    let mut collected_ids = Vec::new();
    let mut cursor = None;
    loop {
        let page = store::list_recent_requests(&db.pool, 2, cursor, RequestFilter::default())
            .await
            .expect("list page");
        if page.is_empty() {
            break;
        }
        cursor = page.last().map(|r| r.id);
        collected_ids.extend(page.iter().map(|r| r.id));
    }
    assert_eq!(collected_ids, expected_ids);

    // Missing cursor id falls back cleanly to r.id < before_id.
    let missing_cursor = expected_ids.iter().copied().max().expect("non-empty") + 10_000;
    let fallback =
        store::list_recent_requests(&db.pool, 10, Some(missing_cursor), RequestFilter::default())
            .await
            .expect("missing cursor fallback");
    assert_eq!(fallback.len(), expected_ids.len());

    // Filter by key_id + status=Error.
    let err_k2 = store::list_recent_requests(
        &db.pool,
        10,
        None,
        RequestFilter {
            key_id: Some(k2.id),
            status: RequestStatus::Error,
            ..RequestFilter::default()
        },
    )
    .await
    .expect("filter key_id + error");
    assert_eq!(err_k2.len(), 1);
    assert_eq!(err_k2[0].status, 500);

    // Filter by since/until + user_id + status=Ok.
    let bounded_ok = store::list_recent_requests(
        &db.pool,
        10,
        None,
        RequestFilter {
            since: Some(t_tied),
            until: Some(t_new),
            user_id: Some(owner_id),
            key_id: None,
            status: RequestStatus::Ok,
        },
    )
    .await
    .expect("filter since/until + user_id + ok");
    assert_eq!(bounded_ok.len(), 2);

    db.close().await;
}

#[tokio::test]
async fn usage_reads_stay_exact_under_materialized_only_with_lagging_watermark() {
    let db = TestDb::migrated().await;
    let (provider_id, provider_key_id) = seed_provider_and_key(&db.pool, "prov-usage").await;
    let owner_id = store::owner_user_id(&db.pool)
        .await
        .expect("resolve owner user id");
    let gw_key =
        store::create_user_gateway_key(&db.pool, owner_id, "usage-k", KeyTerms::default(), 10)
            .await
            .expect("create key")
            .expect("key");

    // Switch gateway_usage_hourly to materialized_only = true (matching production optimization).
    sqlx::query(
        "ALTER MATERIALIZED VIEW public.gateway_usage_hourly
         SET (timescaledb.materialized_only = true)",
    )
    .execute(&db.pool)
    .await
    .expect("enable materialized_only on CAGG");

    let current_hour = floor_hour(Timestamp::now());
    let watermark_target = current_hour - SignedDuration::from_hours(2);

    // Insert 5 rows across 5 distinct regions:
    //  1. partial left hour before first CAGG hour: watermark - 3h + 20m
    //  2. materialized CAGG hour 1:                 watermark - 2h + 15m
    //  3. materialized CAGG hour 2:                 watermark - 1h + 45m
    //  4. unmaterialized gap hour 1 (lags wm!):     watermark + 10m
    //  5. unmaterialized gap hour 2 (lags wm!):     watermark + 1h + 25m
    //  6. current partial hour:                     current_hour + 1m (clamped < now())
    let now = Timestamp::now();
    let current_row_ts =
        (current_hour + SignedDuration::from_secs(5)).min(now - SignedDuration::from_secs(1));
    let row_times = [
        watermark_target - SignedDuration::from_hours(3) + SignedDuration::from_mins(20),
        watermark_target - SignedDuration::from_hours(2) + SignedDuration::from_mins(15),
        watermark_target - SignedDuration::from_hours(1) + SignedDuration::from_mins(45),
        watermark_target + SignedDuration::from_mins(10),
        watermark_target + SignedDuration::from_hours(1) + SignedDuration::from_mins(25),
        current_row_ts,
    ];

    for (idx, ts) in row_times.iter().enumerate() {
        let input_tokens = (idx as i64 + 1) * 100;
        let output_tokens = (idx as i64 + 1) * 10;
        sqlx::query(
            "INSERT INTO public.gateway_requests
                 (ts, protocol, alias, provider_id, provider_key_id, model, served_model, status,
                  input_tokens, output_tokens, cached_input_tokens, total_ms, ttft_ms, cost_usd,
                  caller_key, user_id, gateway_key_id, charged_microus)
             VALUES ($1, 'openai_chat', 'alpha', $2, $3, 'alpha', 'gpt-4o', 200,
                     $4, $5, 0, 100, 10, 0.01, 'usage-k', $6, $7, 10000)",
        )
        .bind(ts.to_sqlx())
        .bind(provider_id)
        .bind(provider_key_id)
        .bind(input_tokens)
        .bind(output_tokens)
        .bind(owner_id)
        .bind(gw_key.id)
        .execute(&db.pool)
        .await
        .expect("insert usage row");
    }

    let expected_requests: i64 = 6;
    let expected_input: i64 = (1..=6).map(|i| i * 100).sum();
    let expected_output: i64 = (1..=6).map(|i| i * 10).sum();

    let since = watermark_target - SignedDuration::from_hours(3) + SignedDuration::from_mins(10);
    let until = now + SignedDuration::from_mins(1);
    let caller = Some(CallerFilter::Key(gw_key.id));

    // Phase A: BEFORE any CAGG refresh (watermark is None -> must fall back to raw, never drop rows).
    let win_before = store::usage_window(&db.pool, since, until, caller)
        .await
        .expect("usage_window before refresh");
    assert_eq!(win_before.requests, expected_requests);
    assert_eq!(win_before.input_tokens, expected_input);
    assert_eq!(win_before.output_tokens, expected_output);

    let day_before = store::usage_by_day(&db.pool, 2, caller)
        .await
        .expect("usage_by_day before refresh");
    assert_eq!(
        day_before.iter().map(|r| r.requests).sum::<i64>(),
        expected_requests
    );

    // Phase B: Refresh CAGG ONLY up to watermark_target (leaving a 2-hour unmaterialized gap!).
    let refresh_start = watermark_target - SignedDuration::from_hours(4);
    sqlx::query("CALL refresh_continuous_aggregate('public.gateway_usage_hourly', $1, $2)")
        .bind(refresh_start.to_sqlx())
        .bind(watermark_target.to_sqlx())
        .execute(&db.pool)
        .await
        .expect("refresh CAGG up to lagging watermark");

    // Verify usage_window sees all 6 rows (raw_left + cagg + raw_right covering the 2h gap!).
    let win_after = store::usage_window(&db.pool, since, until, caller)
        .await
        .expect("usage_window after partial refresh");
    assert_eq!(win_after.requests, expected_requests);
    assert_eq!(win_after.input_tokens, expected_input);
    assert_eq!(win_after.output_tokens, expected_output);

    // Verify exact hour-aligned window completely inside materialized CAGG (raw_left=false, raw_right=false).
    let cagg_only_since = watermark_target - SignedDuration::from_hours(2);
    let cagg_only_until = watermark_target;
    let win_cagg_only = store::usage_window(&db.pool, cagg_only_since, cagg_only_until, caller)
        .await
        .expect("usage_window cagg-only aligned");
    assert_eq!(win_cagg_only.requests, 2);
    assert_eq!(win_cagg_only.input_tokens, 200 + 300);

    // Verify usage_trend with both whole-hour offset (+08:00) and non-whole-hour offset (+05:30).
    for offset in [
        SignedDuration::from_hours(8),
        SignedDuration::from_mins(330),
    ] {
        let trend = store::usage_trend(&db.pool, since, until, TrendSplit::Route, offset, caller)
            .await
            .expect("usage_trend after partial refresh");
        assert_eq!(
            trend.iter().map(|r| r.requests).sum::<i64>(),
            expected_requests
        );
        assert_eq!(
            trend.iter().map(|r| r.input_tokens).sum::<i64>(),
            expected_input
        );
    }

    // Verify usage_by_day sees all 6 rows without dropping the 2-hour lag gap.
    let day_after = store::usage_by_day(&db.pool, 2, caller)
        .await
        .expect("usage_by_day after partial refresh");
    assert_eq!(
        day_after.iter().map(|r| r.requests).sum::<i64>(),
        expected_requests
    );
    assert_eq!(
        day_after.iter().map(|r| r.input_tokens).sum::<i64>(),
        expected_input
    );

    db.close().await;
}
