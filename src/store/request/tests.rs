use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::ConnectOptions;
use sqlx::PgPool;
use sqlx::Postgres;
use sqlx::error::DatabaseError;
use sqlx::error::ErrorKind;
use sqlx::migrate::MigrateDatabase;
use sqlx::postgres::PgPoolOptions;

use super::*;
use crate::activity::ActivitySink;
use crate::db::parse_pg_options;
use crate::relay::ledger_writer;
use crate::store;

const MIGRATION_0041: &str = include_str!("../../../migrations/0041_perf_rollups.sql");

struct FakeDbError;

impl fmt::Debug for FakeDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FakeDbError")
    }
}

impl fmt::Display for FakeDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("synthetic database constraint error")
    }
}

impl StdError for FakeDbError {}

impl DatabaseError for FakeDbError {
    fn message(&self) -> &str {
        "synthetic database constraint error"
    }

    fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
        self
    }

    fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
        self
    }

    fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
        self
    }

    fn kind(&self) -> ErrorKind {
        ErrorKind::CheckViolation
    }
}

fn sample_attempt(
    provider_key_id: i64,
    served_model: Option<&str>,
    error: Option<&str>,
    gateway_key_id: Option<i64>,
) -> AttemptLog {
    AttemptLog {
        protocol: ProtocolId::OpenAiChat,
        client_protocol: Some(ProtocolId::OpenAiChat),
        effort: None,
        alias: Some("default".to_owned()),
        provider_id: 1,
        provider_key_id,
        model: "gpt-4o".to_owned(),
        served_model: served_model.map(str::to_owned),
        status: if error.is_some() { 502 } else { 200 },
        input_tokens: Some(100),
        output_tokens: Some(20),
        cached_input_tokens: None,
        cache_creation_input_tokens: None,
        total_ms: 42,
        ttft_ms: Some(12),
        cost_usd: Some(0.001),
        error: error.map(str::to_owned),
        caller_key: Some("caller".to_owned()),
        user_id: None,
        gateway_key_id,
        agent: None,
        request_id: Some(format!("req_{}", uuid::Uuid::new_v4().simple())),
        charged_microus: None,
        rate_bp: None,
    }
}

struct TestDb {
    pool: PgPool,
    url: String,
}

impl TestDb {
    async fn migrated() -> Self {
        let base_url = std::env::var("CARDINAL_TEST_DATABASE_URL")
            .expect("set CARDINAL_TEST_DATABASE_URL to an isolated test cluster");
        let (options, _) = parse_pg_options(&base_url).expect("parse test DSN");
        let name = format!("cardinal_req_test_{}", uuid::Uuid::new_v4().simple());
        let options = options.database(&name);
        let url = options.to_url_lossy().to_string();
        Postgres::create_database(&url)
            .await
            .expect("create test database");
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .expect("connect to test database");
        sqlx::query("CREATE EXTENSION IF NOT EXISTS timescaledb")
            .execute(&pool)
            .await
            .expect("install TimescaleDB in test database");
        crate::migrator()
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

#[test]
fn insert_request_logs_collect_rollup_inputs_deduplicates_and_filters() {
    let empty = collect_rollup_inputs(&[]);
    assert!(empty.model_last_ok.is_empty());
    assert!(empty.gateway_key_ids.is_empty());

    let attempts = vec![
        sample_attempt(20, Some("gpt-4o"), None, Some(5)),
        sample_attempt(10, Some("claude-sonnet"), None, Some(2)),
        sample_attempt(20, Some("gpt-4o"), None, Some(5)),
        sample_attempt(10, Some("gpt-4o"), Some("upstream 502"), Some(3)),
        sample_attempt(10, Some(""), None, Some(2)),
        sample_attempt(10, None, None, None),
        sample_attempt(10, Some("claude-haiku"), None, None),
    ];

    let inputs = collect_rollup_inputs(&attempts);
    assert_eq!(
        inputs.model_last_ok,
        vec![(10, "claude-haiku"), (10, "claude-sonnet"), (20, "gpt-4o"),]
    );
    assert_eq!(inputs.gateway_key_ids, vec![2, 3, 5]);
}

#[test]
fn insert_request_logs_fallback_allowed_only_for_database_errors() {
    let db_err = sqlx::Error::Database(Box::new(FakeDbError));
    assert!(
        is_fallback_allowed(&db_err),
        "PostgreSQL Database errors abort the single statement and allow row fallback"
    );

    assert!(
        !is_fallback_allowed(&sqlx::Error::PoolTimedOut),
        "pool timeout is ambiguous and must refuse fallback"
    );
    assert!(
        !is_fallback_allowed(&sqlx::Error::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset",
        ))),
        "I/O errors are ambiguous and must refuse fallback"
    );
    assert!(
        !is_fallback_allowed(&sqlx::Error::Protocol(
            Cow::Borrowed("truncated").into_owned()
        )),
        "protocol errors are ambiguous and must refuse fallback"
    );
    assert!(
        !is_fallback_allowed(&sqlx::Error::RowNotFound),
        "non-database errors must refuse fallback"
    );
}

#[test]
fn ledger_writer_default_flush_interval_matches_plan() {
    assert_eq!(
        ledger_writer::DEFAULT_FLUSH_INTERVAL,
        Duration::from_millis(500)
    );
    assert!(ledger_writer::DEFAULT_FLUSH_INTERVAL < ledger_writer::SETTLEMENT_GRACE);
}

#[tokio::test]
async fn insert_request_logs_persists_batch_updates_rollups_and_falls_back_on_db_error() {
    let db = TestDb::migrated().await;
    let owner_id = store::owner_user_id(&db.pool)
        .await
        .expect("resolve owner user id");
    let key1_secret =
        store::create_gateway_key(&db.pool, owner_id, "k1", store::KeyTerms::default(), None)
            .await
            .expect("create k1");
    let key2_secret =
        store::create_gateway_key(&db.pool, owner_id, "k2", store::KeyTerms::default(), None)
            .await
            .expect("create k2");
    let key3_secret =
        store::create_gateway_key(&db.pool, owner_id, "k3", store::KeyTerms::default(), None)
            .await
            .expect("create k3");
    let key1_id: i64 =
        sqlx::query_scalar("SELECT id FROM public.gateway_keys WHERE key_plaintext = $1")
            .bind(&key1_secret)
            .fetch_one(&db.pool)
            .await
            .expect("fetch k1 id");
    let key2_id: i64 =
        sqlx::query_scalar("SELECT id FROM public.gateway_keys WHERE key_plaintext = $1")
            .bind(&key2_secret)
            .fetch_one(&db.pool)
            .await
            .expect("fetch k2 id");
    let key3_id: i64 =
        sqlx::query_scalar("SELECT id FROM public.gateway_keys WHERE key_plaintext = $1")
            .bind(&key3_secret)
            .fetch_one(&db.pool)
            .await
            .expect("fetch k3 id");

    // 1. Normal batch insert updates both gateway_model_last_ok and gateway_keys.last_used_at.
    let batch = vec![
        sample_attempt(101, Some("gpt-4o"), None, Some(key1_id)),
        sample_attempt(101, Some("gpt-4o"), None, Some(key1_id)),
        sample_attempt(102, Some("failed-model"), Some("502"), Some(key2_id)),
    ];
    let inserted = insert_request_logs(&db.pool, &batch).await;
    assert_eq!(inserted, 3);

    let last_ok_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT provider_key_id, served_model
           FROM public.gateway_model_last_ok
          ORDER BY provider_key_id, served_model",
    )
    .fetch_all(&db.pool)
    .await
    .expect("read gateway_model_last_ok");
    assert_eq!(last_ok_rows, vec![(101, "gpt-4o".to_owned())]);

    let key_used: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT id, last_used_at IS NOT NULL
           FROM public.gateway_keys
          WHERE id = ANY($1)
          ORDER BY id",
    )
    .bind(vec![key1_id, key2_id, key3_id])
    .fetch_all(&db.pool)
    .await
    .expect("read gateway_keys.last_used_at");
    assert_eq!(
        key_used,
        vec![(key1_id, true), (key2_id, true), (key3_id, false)]
    );

    // 2. Monotonicity: older timestamp never regresses last_ok or last_used_at.
    let newer_ts = Timestamp::from_second(2_000_000_000).expect("valid ts");
    let older_ts = Timestamp::from_second(1_900_000_000).expect("valid ts");
    upsert_model_last_ok(
        &db.pool,
        &[(101, "gpt-4o"), (101, "gpt-4o"), (101, "")],
        newer_ts,
    )
    .await
    .expect("upsert newer");
    upsert_model_last_ok(&db.pool, &[(101, "gpt-4o")], older_ts)
        .await
        .expect("upsert older");
    let stored_ok: jiff_sqlx::Timestamp = sqlx::query_scalar(
        "SELECT last_ok FROM public.gateway_model_last_ok
          WHERE provider_key_id = 101 AND served_model = 'gpt-4o'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("fetch last_ok");
    assert_eq!(stored_ok.to_jiff(), newer_ts);

    touch_gateway_keys_last_used(&db.pool, &[key1_id, key1_id], newer_ts)
        .await
        .expect("touch newer");
    touch_gateway_keys_last_used(&db.pool, &[key1_id], older_ts)
        .await
        .expect("touch older");
    let stored_used: jiff_sqlx::Timestamp =
        sqlx::query_scalar("SELECT last_used_at FROM public.gateway_keys WHERE id = $1")
            .bind(key1_id)
            .fetch_one(&db.pool)
            .await
            .expect("fetch last_used_at");
    assert_eq!(stored_used.to_jiff(), newer_ts);

    // 3. Batch containing one numeric(12,6)-overflowing row triggers DB error
    //    fallback: the 2 valid rows persist and update rollups; the bad row does not.
    let mut bad_attempt = sample_attempt(999, Some("should-not-land"), None, Some(key3_id));
    bad_attempt.cost_usd = Some(1_000_000_000.0);
    let mixed = vec![
        sample_attempt(201, Some("good-first"), None, Some(key1_id)),
        bad_attempt,
        sample_attempt(202, Some("good-second"), None, Some(key2_id)),
    ];
    let inserted_mixed = insert_request_logs(&db.pool, &mixed).await;
    assert_eq!(inserted_mixed, 2);

    let total_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM public.gateway_requests")
        .fetch_one(&db.pool)
        .await
        .expect("count gateway_requests");
    assert_eq!(total_rows, 5);

    let models: Vec<(i64, String)> = sqlx::query_as(
        "SELECT provider_key_id, served_model
           FROM public.gateway_model_last_ok
          ORDER BY provider_key_id, served_model",
    )
    .fetch_all(&db.pool)
    .await
    .expect("read gateway_model_last_ok after fallback");
    assert_eq!(
        models,
        vec![
            (101, "gpt-4o".to_owned()),
            (201, "good-first".to_owned()),
            (202, "good-second".to_owned()),
        ]
    );

    let key3_used: Option<jiff_sqlx::Timestamp> =
        sqlx::query_scalar("SELECT last_used_at FROM public.gateway_keys WHERE id = $1")
            .bind(key3_id)
            .fetch_one(&db.pool)
            .await
            .expect("fetch k3 last_used_at");
    assert!(
        key3_used.is_none(),
        "rejected attempt must not touch gateway_keys.last_used_at"
    );

    db.close().await;
}

#[tokio::test]
async fn ledger_writer_migration_0041_backfills_idempotently_and_flush_updates_rollups() {
    let db = TestDb::migrated().await;

    // Seed provider + provider key + gateway keys.
    let provider_id: i64 = sqlx::query_scalar(
        "INSERT INTO public.gateway_providers (name, protocol, base_url, auth_scheme)
         VALUES ('test-prov', 'openai_chat', 'https://example.com', 'bearer')
         RETURNING id",
    )
    .fetch_one(&db.pool)
    .await
    .expect("insert provider");
    let prov_key_id: i64 = sqlx::query_scalar(
        "INSERT INTO public.gateway_provider_keys (provider_id, label, position, api_key)
         VALUES ($1, 'pk-1', 0, 'sk-test')
         RETURNING id",
    )
    .bind(provider_id)
    .fetch_one(&db.pool)
    .await
    .expect("insert provider key");

    let owner_id = store::owner_user_id(&db.pool)
        .await
        .expect("resolve owner user id");
    let gw_secret = store::create_gateway_key(
        &db.pool,
        owner_id,
        "gw-backfill",
        store::KeyTerms::default(),
        None,
    )
    .await
    .expect("create gw key");
    let gw_key_id: i64 =
        sqlx::query_scalar("SELECT id FROM public.gateway_keys WHERE key_plaintext = $1")
            .bind(&gw_secret)
            .fetch_one(&db.pool)
            .await
            .expect("fetch gw key id");

    // Insert historical request rows directly (bypassing insert_request_logs) to test 0041 backfill:
    // - one recent success (within 30d),
    // - one older success (> 30d, excluded from gateway_model_last_ok),
    // - one recent error (excluded from gateway_model_last_ok, included in gateway_keys.last_used_at).
    let recent_ok = Timestamp::from_second(Timestamp::now().as_second() - 3_600).expect("ts");
    let recent_err = Timestamp::from_second(Timestamp::now().as_second() - 1_800).expect("ts");
    let old_ok = Timestamp::from_second(Timestamp::now().as_second() - 40 * 86_400).expect("ts");

    for (ts, model, error) in [
        (recent_ok, "m-recent", None),
        (old_ok, "m-old", None),
        (recent_err, "m-err", Some("boom")),
    ] {
        sqlx::query(
            "INSERT INTO public.gateway_requests
                 (ts, protocol, provider_id, provider_key_id, model, served_model, status, error, gateway_key_id)
             VALUES ($1, 'openai_chat', $2, $3, $4, $4, 200, $5, $6)",
        )
        .bind(ts.to_sqlx())
        .bind(provider_id)
        .bind(prov_key_id)
        .bind(model)
        .bind(error)
        .bind(gw_key_id)
        .execute(&db.pool)
        .await
        .expect("insert historical request");
    }

    // Insert quota history samples: two in the same UTC hour (latest must win) and one > 45d old.
    let hour_start = (Timestamp::now().as_second() / 3_600 - 2) * 3_600;
    let probe_earlier = Timestamp::from_second(hour_start + 300).expect("ts");
    let probe_later = Timestamp::from_second(hour_start + 1_800).expect("ts");
    let probe_expired =
        Timestamp::from_second(Timestamp::now().as_second() - 50 * 86_400).expect("ts");
    for (probed_at, used_pct) in [
        (probe_earlier, 25.0_f64),
        (probe_later, 60.0_f64),
        (probe_expired, 99.0_f64),
    ] {
        sqlx::query(
            "INSERT INTO public.gateway_key_quota_history (key_id, window_name, used_pct, probed_at)
             VALUES ($1, 'daily', $2, $3)",
        )
        .bind(prov_key_id)
        .bind(used_pct)
        .bind(probed_at.to_sqlx())
        .execute(&db.pool)
        .await
        .expect("insert quota history");
    }

    // Re-execute migration 0041 twice to verify backfill + idempotency.
    for _ in 0..2 {
        let mut tx = db.pool.begin().await.expect("begin migration tx");
        sqlx::raw_sql(MIGRATION_0041)
            .execute(&mut *tx)
            .await
            .expect("run 0041_perf_rollups.sql");
        tx.commit().await.expect("commit migration tx");
    }

    let backfilled_models: Vec<(i64, String, jiff_sqlx::Timestamp)> = sqlx::query_as(
        "SELECT provider_key_id, served_model, last_ok FROM public.gateway_model_last_ok",
    )
    .fetch_all(&db.pool)
    .await
    .expect("read backfilled gateway_model_last_ok");
    assert_eq!(backfilled_models.len(), 1);
    assert_eq!(backfilled_models[0].0, prov_key_id);
    assert_eq!(backfilled_models[0].1, "m-recent");
    assert_eq!(backfilled_models[0].2.to_jiff(), recent_ok);

    let backfilled_quota: Vec<(i64, String, f64, jiff_sqlx::Timestamp)> = sqlx::query_as(
        "SELECT key_id, window_name, used_pct, probed_at FROM public.gateway_key_quota_hourly",
    )
    .fetch_all(&db.pool)
    .await
    .expect("read backfilled gateway_key_quota_hourly");
    assert_eq!(backfilled_quota.len(), 1);
    assert_eq!(backfilled_quota[0].0, prov_key_id);
    assert_eq!(backfilled_quota[0].1, "daily");
    assert!((backfilled_quota[0].2 - 60.0).abs() < f64::EPSILON);
    assert_eq!(backfilled_quota[0].3.to_jiff(), probe_later);

    let backfilled_last_used: jiff_sqlx::Timestamp =
        sqlx::query_scalar("SELECT last_used_at FROM public.gateway_keys WHERE id = $1")
            .bind(gw_key_id)
            .fetch_one(&db.pool)
            .await
            .expect("read backfilled last_used_at");
    assert_eq!(backfilled_last_used.to_jiff(), recent_err);

    // Exercise LedgerWriter end-to-end flush + shutdown.
    let (writer, handle) = ledger_writer::LedgerWriter::new(
        db.pool.clone(),
        ActivitySink::new(),
        ledger_writer::DEFAULT_FLUSH_INTERVAL,
        ledger_writer::DEFAULT_BATCH_SIZE,
    );
    let mut flushed = sample_attempt(prov_key_id, Some("m-flushed"), None, Some(gw_key_id));
    flushed.provider_id = provider_id;
    writer.push(vec![flushed]);
    handle.flush_and_shutdown().await;

    let flushed_ok: Option<jiff_sqlx::Timestamp> = sqlx::query_scalar(
        "SELECT last_ok FROM public.gateway_model_last_ok
          WHERE provider_key_id = $1 AND served_model = 'm-flushed'",
    )
    .bind(prov_key_id)
    .fetch_optional(&db.pool)
    .await
    .expect("read flushed model_last_ok");
    assert!(
        flushed_ok.is_some(),
        "LedgerWriter flush must populate gateway_model_last_ok"
    );

    let updated_last_used: jiff_sqlx::Timestamp =
        sqlx::query_scalar("SELECT last_used_at FROM public.gateway_keys WHERE id = $1")
            .bind(gw_key_id)
            .fetch_one(&db.pool)
            .await
            .expect("read updated last_used_at");
    assert!(
        updated_last_used.to_jiff() > recent_err,
        "LedgerWriter flush must advance gateway_keys.last_used_at"
    );

    db.close().await;
}
