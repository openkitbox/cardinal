//! Inference headers as observed by two local upstreams, through a real gateway.

use std::time::Duration;

use super::Gateway;
use crate::config::Config;
use crate::db::parse_pg_options;
use crate::store::{self, EffortsUpdate, RouteSpec};
use reqwest::Client;
use reqwest::header::{HeaderMap, HeaderValue};
use salvo::conn::{Acceptor, Listener, TcpListener};
use salvo::prelude::{Depot, Request, Response, Router, Server, StatusCode, Text, handler};
use serde_json::json;
use sqlx::ConnectOptions as _;
use sqlx::migrate::MigrateDatabase as _;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres};
use tokio::sync::mpsc;

const ADMIN_KEY: &str = "session-test-gateway-key";
const CHAT: &str = "/v1/chat/completions";
const RESPONSES: &str = "/v1/responses";
const SESSION: &str = "Run_01:a-Z";

async fn start_fixture_gateway(config: Config) -> Gateway {
    // The mock endpoints and test DB need no process-wide background workers.
    Gateway::start_with_workers(config, |_| Ok(()))
        .await
        .expect("start gateway")
}

async fn mock_upstream(
    path: &'static str,
    status: StatusCode,
    body: &'static str,
    seen: mpsc::UnboundedSender<(&'static str, HeaderMap)>,
) -> u16 {
    #[derive(Clone)]
    struct Mock {
        path: &'static str,
        status: StatusCode,
        body: &'static str,
        seen: mpsc::UnboundedSender<(&'static str, HeaderMap)>,
    }

    #[handler]
    async fn inference(request: &Request, depot: &Depot, response: &mut Response) {
        let mock = depot.get_typed::<Mock>().expect("mock state");
        mock.seen
            .send((mock.path, request.headers().clone()))
            .expect("record upstream inference headers");
        response.status_code(mock.status);
        if mock.body.starts_with("data: ") {
            response.headers_mut().insert(
                reqwest::header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            );
            response.write_body(mock.body).expect("write mock stream");
        } else {
            response.render(Text::Json(mock.body));
        }
    }

    let acceptor = TcpListener::new("127.0.0.1:0").bind().await;
    let binding = &acceptor.holdings()[0];
    let port = binding.local_addr.as_ipv4().expect("IPv4 binding").port();
    let router = Router::with_path(path.trim_start_matches('/'))
        .hoop(salvo::affix_state::inject(Mock {
            path,
            status,
            body,
            seen,
        }))
        .post(inference);
    tokio::spawn(Server::new(acceptor).serve(router));
    port
}

async fn temp_database() -> (String, PgPool) {
    let base = std::env::var("CARDINAL_TEST_DATABASE_URL")
        .expect("set CARDINAL_TEST_DATABASE_URL to an isolated test cluster");
    let (options, _) = parse_pg_options(&base).expect("parse test DSN");
    let name = format!("cardinal_session_{}", uuid::Uuid::new_v4().simple());
    let options = options.database(&name);
    let dsn = options.to_url_lossy().to_string();
    Postgres::create_database(&dsn)
        .await
        .expect("create test database");
    let pool = PgPoolOptions::new()
        .connect_with(options)
        .await
        .expect("connect to test database");
    sqlx::query("CREATE EXTENSION IF NOT EXISTS timescaledb")
        .execute(&pool)
        .await
        .expect("install TimescaleDB");
    let mut migrator = crate::migrator();
    migrator.dangerous_set_table_name("_sqlx_migrations_gateway".to_owned());
    migrator.run(&pool).await.expect("migrate test database");
    (dsn, pool)
}

async fn seed_route(pool: &PgPool, config: &Config) {
    store::seed_from_config(pool, &config.providers, &config.prices)
        .await
        .expect("seed the local mock providers");
    let mut entries = Vec::new();
    for name in ["chat", "responses"] {
        let provider_id: i64 =
            sqlx::query_scalar("SELECT id FROM gateway_providers WHERE name = $1")
                .bind(name)
                .fetch_one(pool)
                .await
                .expect("seeded provider");
        let key_id = store::insert_provider_key(
            pool,
            provider_id,
            name,
            "mock-key",
            store::NewKeyExtras {
                proxy_url: None,
                group_ids: None,
                request_interval_ms: None,
                max_concurrency: None,
                allowed_models: None,
            },
        )
        .await
        .expect("seed mock credential");
        entries.push(
            serde_json::from_value(json!({"key_id": key_id, "model": "mock-model"}))
                .expect("mock route entry"),
        );
    }
    store::put_route(
        pool,
        RouteSpec {
            alias: "mock-route",
            entries: &entries,
            context_window: None,
            strategy: Default::default(),
            note: None,
            efforts: EffortsUpdate::Preserve,
            sticky: false,
        },
    )
    .await
    .expect("seed ordered route without sticky");
}

fn assert_headers(headers: &HeaderMap, session: Option<&str>) {
    let values: Vec<_> = headers.get_all("x-session-id").iter().collect();
    assert_eq!(values, session.into_iter().collect::<Vec<_>>());
    assert!(!headers.contains_key("x-conversation-id"));
    assert!(!headers.contains_key("x-other-client-header"));
    assert_eq!(headers["authorization"], "Bearer mock-key");
}

#[tokio::test]
async fn session_header_crosses_protocols_and_failover_without_sticky() {
    let (seen, mut requests) = mpsc::unbounded_channel();
    let (chat_port, responses_port) = tokio::join!(
        mock_upstream(CHAT, StatusCode::SERVICE_UNAVAILABLE, "{}", seen.clone()),
        mock_upstream(
            RESPONSES,
            StatusCode::OK,
            r#"{"id":"mock","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":3,"output_tokens":1}}"#,
            seen,
        ),
    );
    let (dsn, pool) = temp_database().await;
    let config: Config = toml::from_str(&format!(
        "listen = '127.0.0.1:0'\n\
         sql_dsn = '{dsn}'\n\
         gateway_key = '{ADMIN_KEY}'\n\
         allow_insecure_upstream = true\n\
         queue_timeout_secs = 5\n\
         [[providers]]\n\
         name = 'chat'\n\
         protocol = 'openai_chat'\n\
         base_url = 'http://127.0.0.1:{chat_port}/v1'\n\
         dns = 'domestic'\n\
         [[providers]]\n\
         name = 'responses'\n\
         protocol = 'openai_responses'\n\
         base_url = 'http://127.0.0.1:{responses_port}/v1'\n\
         dns = 'domestic'\n"
    ))
    .expect("parse gateway config");
    seed_route(&pool, &config).await;
    let gateway = start_fixture_gateway(config).await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build client");
    let url = format!("http://{}{CHAT}", gateway.local_addr());

    let oversized = "X".repeat(129);
    for (model, ids, fallback, expected, paths) in [
        (
            "mock-route",
            &[SESSION][..],
            Some("unused"),
            Some(SESSION),
            &[CHAT, RESPONSES][..],
        ),
        (
            "responses/mock-model",
            &[][..],
            None,
            None,
            &[RESPONSES][..],
        ),
        (
            "responses/mock-model",
            &[][..],
            Some("fallback"),
            None,
            &[RESPONSES][..],
        ),
        (
            "responses/mock-model",
            &[" \t "][..],
            None,
            None,
            &[RESPONSES][..],
        ),
        (
            "responses/mock-model",
            &["bad\tid"][..],
            Some("fallback"),
            None,
            &[RESPONSES][..],
        ),
        (
            "responses/mock-model",
            &[oversized.as_str()][..],
            None,
            None,
            &[RESPONSES][..],
        ),
        (
            "responses/mock-model",
            &[SESSION, SESSION][..],
            Some("fallback"),
            None,
            &[RESPONSES][..],
        ),
    ] {
        let mut headers = HeaderMap::new();
        for id in ids {
            headers.append(
                "x-session-id",
                HeaderValue::from_str(id).expect("HTTP header value"),
            );
        }
        if let Some(fallback) = fallback {
            headers.insert("x-conversation-id", HeaderValue::from_static(fallback));
        }
        let reply = client
            .post(&url)
            .bearer_auth(ADMIN_KEY)
            .header("x-other-client-header", "do not forward")
            .headers(headers)
            .json(&json!({"model": model, "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .expect("send inference request");
        assert_eq!(
            reply.status(),
            StatusCode::OK,
            "{model}: {}",
            reply.text().await.expect("read body")
        );
        for expected_path in paths {
            let (path, headers) = requests.try_recv().expect("observe upstream inference");
            assert_eq!(&path, expected_path);
            assert_headers(&headers, expected);
        }
        assert!(
            requests.try_recv().is_err(),
            "no other inference calls expected"
        );
    }
    drop(client);
    gateway.shutdown().await.expect("shut down test gateway");
}

#[tokio::test]
async fn upstream_failure_diagnostics_preserve_reflected_session() {
    let (seen, mut requests) = mpsc::unbounded_channel();
    let (chat_port, responses_port) = tokio::join!(
        mock_upstream(
            CHAT,
            StatusCode::BAD_REQUEST,
            r#"{"error":{"message":"rejected fictional-session-42; unrelated detail"}}"#,
            seen.clone(),
        ),
        mock_upstream(
            RESPONSES,
            StatusCode::OK,
            concat!(
                "data: {\"type\":\"response.output_text.delta\",\"delta\":\"fictional-session-42 in successful content\"}\n\n",
                "data: {\"type\":\"error\",\"error\":{\"message\":\"rejected fictional-session-42; unrelated detail\"}}\n\n",
            ),
            seen,
        ),
    );
    let (dsn, pool) = temp_database().await;
    let config: Config = toml::from_str(&format!(
        "listen = '127.0.0.1:0'\n\
         sql_dsn = '{dsn}'\n\
         gateway_key = '{ADMIN_KEY}'\n\
         allow_insecure_upstream = true\n\
         [[providers]]\n\
         name = 'chat'\n\
         protocol = 'openai_chat'\n\
         base_url = 'http://127.0.0.1:{chat_port}/v1'\n\
         dns = 'domestic'\n\
         [[providers]]\n\
         name = 'responses'\n\
         protocol = 'openai_responses'\n\
         base_url = 'http://127.0.0.1:{responses_port}/v1'\n\
         dns = 'domestic'\n"
    ))
    .expect("parse gateway config");
    seed_route(&pool, &config).await;
    let gateway = start_fixture_gateway(config).await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build client");
    let session = "fictional-session-42";
    let response = client
        .post(format!("http://{}{CHAT}", gateway.local_addr()))
        .bearer_auth(ADMIN_KEY)
        .header("x-session-id", session)
        .json(&json!({"model": "chat/mock-model", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("send inference request");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (_, headers) = requests.try_recv().expect("observe upstream inference");
    assert_headers(&headers, Some(session));
    let client_error = response.text().await.expect("read client error");
    let response = client
        .post(format!("http://{}{RESPONSES}", gateway.local_addr()))
        .bearer_auth(ADMIN_KEY)
        .header("x-session-id", session)
        .json(&json!({"model": "responses/mock-model", "input": "hi", "stream": true}))
        .send()
        .await
        .expect("send streaming inference request");
    assert_eq!(response.status(), StatusCode::OK);
    let (path, headers) = requests.try_recv().expect("observe upstream stream");
    assert_eq!(path, RESPONSES);
    assert_headers(&headers, Some(session));
    let stream = response.text().await.expect("read client stream");
    drop(client);
    gateway.shutdown().await.expect("flush test gateway ledger");
    let ledger_error: String = sqlx::query_scalar(
        "SELECT error FROM gateway_requests WHERE status = 400 AND served_model = 'mock-model'",
    )
    .fetch_one(&pool)
    .await
    .expect("record upstream failure in ledger");
    assert!(stream.contains("fictional-session-42 in successful content"));
    let expected = "rejected fictional-session-42; unrelated detail";
    assert!(
        client_error.contains(expected)
            && ledger_error.contains(expected)
            && stream.contains(expected),
        "expected the full upstream error ({expected:?}) in HTTP, ledger, and Responses SSE; \
         HTTP: {client_error}; ledger: {ledger_error}; SSE: {stream}"
    );
}
