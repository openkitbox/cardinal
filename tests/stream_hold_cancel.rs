//! A client that disconnects while a streaming attempt is held before its
//! commit point must still close the live-activity row and leave a ledger row.
//! Until the commit point the dispatcher has not handed ownership to the pump,
//! so the abandonment guard has to remain armed across the hold wait.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use cardinal::config::Config;
use cardinal::db::parse_pg_options;
use cardinal::gateway::Gateway;
use futures::StreamExt as _;
use reqwest::Client;
use serde_json::{Value, json};
use sqlx::ConnectOptions as _;
use sqlx::migrate::MigrateDatabase as _;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

const ADMIN_KEY: &str = "stream-hold-admin";

async fn mock_upstream() -> (u16, oneshot::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let port = listener.local_addr().expect("mock upstream addr").port();
    let (headers_sent, headers_rx) = oneshot::channel();
    let headers_sent = Arc::new(Mutex::new(Some(headers_sent)));
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.expect("accept gateway");
            let headers_sent = Arc::clone(&headers_sent);
            tokio::spawn(async move {
                let mut socket = socket;
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let read = match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => read,
                    };
                    request.extend_from_slice(&chunk[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                // The gateway's startup quota prober may hit this listener
                // first; only the chat request gets the held SSE response.
                let request_line = String::from_utf8_lossy(&request);
                if !request_line.contains("/chat/completions") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                    return;
                }
                // 200 SSE headers satisfy the attempt's header wait; the pump then
                // stays in its pre-commit hold. Once `write_all` of comment lines
                // returns, the gateway has necessarily consumed part of this socket
                // through its stream reader (larger than any kernel buffering), so the
                // dispatcher is past `attempt()` and awaiting the hold's commit signal.
                if socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\n\
                          content-type: text/event-stream\r\n\
                          cache-control: no-cache\r\n\
                          transfer-encoding: chunked\r\n\
                          connection: keep-alive\r\n\r\n",
                    )
                    .await
                    .is_err()
                {
                    return;
                }
                let comments = vec![b'.'; 32 * 1024];
                let mut payload = Vec::with_capacity(comments.len() + 4);
                payload.extend_from_slice(b":");
                payload.extend_from_slice(&comments);
                payload.extend_from_slice(b"\n");
                let mut chunk = format!("{:x}\r\n", payload.len()).into_bytes();
                chunk.extend_from_slice(&payload);
                chunk.extend_from_slice(b"\r\n");
                for _ in 0..1024 {
                    if socket.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                if socket.flush().await.is_err() {
                    return;
                }
                if let Some(headers_sent) = headers_sent.lock().expect("mock signal lock").take() {
                    let _ = headers_sent.send(());
                }
                // Hold the body open until the gateway closes the upstream connection.
                let mut sink = [0u8; 64];
                loop {
                    match socket.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    (port, headers_rx)
}

async fn temp_database() -> (String, PgPool) {
    let base = std::env::var("CARDINAL_TEST_DATABASE_URL")
        .expect("set CARDINAL_TEST_DATABASE_URL to an isolated test cluster");
    let (options, _) = parse_pg_options(&base).expect("parse test DSN");
    let name = format!("cardinal_stream_hold_{}", uuid::Uuid::new_v4().simple());
    let options = options.database(&name);
    let dsn = options.to_url_lossy().to_string();
    Postgres::create_database(&dsn)
        .await
        .expect("create isolated test database");
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await
        .expect("connect to isolated test database");
    sqlx::query("CREATE EXTENSION IF NOT EXISTS timescaledb")
        .execute(&pool)
        .await
        .expect("install TimescaleDB");
    let mut migrator = cardinal::migrator();
    migrator.dangerous_set_table_name("_sqlx_migrations_gateway".to_owned());
    migrator.run(&pool).await.expect("migrate test database");
    (dsn, pool)
}

fn spawn_feed_reader(
    response: reqwest::Response,
) -> (mpsc::UnboundedReceiver<Value>, tokio::task::JoinHandle<()>) {
    let (events, rx) = mpsc::unbounded_channel();
    let reader = tokio::spawn(async move {
        let mut stream = response.bytes_stream();
        let mut buffer = String::new();
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else { break };
            buffer.push_str(&String::from_utf8_lossy(&chunk));
            buffer = buffer.replace("\r\n", "\n");
            while let Some(position) = buffer.find("\n\n") {
                let frame = buffer[..position].to_owned();
                buffer.drain(..position + 2);
                for line in frame.lines() {
                    let Some(data) = line.strip_prefix("data:") else {
                        continue;
                    };
                    if let Ok(event) = serde_json::from_str::<Value>(data.trim()) {
                        let _ = events.send(event);
                    }
                }
            }
        }
    });
    (rx, reader)
}

#[tokio::test]
async fn client_cancel_during_stream_hold_ends_live_row_and_records_request() {
    let (dsn, pool) = temp_database().await;
    let (upstream_port, headers_rx) = mock_upstream().await;
    let config: Config = toml::from_str(&format!(
        "listen = '127.0.0.1:0'\n\
         sql_dsn = '{dsn}'\n\
         gateway_key = '{ADMIN_KEY}'\n\
         allow_insecure_upstream = true\n\
         queue_timeout_secs = 5\n\
         [[providers]]\n\
         name = 'mock'\n\
         protocol = 'openai_chat'\n\
         base_url = 'http://127.0.0.1:{upstream_port}'\n\
         dns = 'domestic'\n\
         [[prices]]\n\
         model = 'mock-model'\n\
         provider = 'mock'\n\
         input_usd = 0.001\n\
         output_usd = 0.002\n"
    ))
    .expect("parse gateway config");
    cardinal::store::seed_from_config(&pool, &config.providers, &config.prices)
        .await
        .expect("seed provider and price");
    let provider_id: i64 =
        sqlx::query_scalar("SELECT id FROM gateway_providers WHERE name = 'mock'")
            .fetch_one(&pool)
            .await
            .expect("seeded provider id");
    cardinal::store::insert_provider_key(
        &pool,
        provider_id,
        "mock",
        "sk-test",
        cardinal::store::NewKeyExtras {
            proxy_url: None,
            group_ids: None,
            request_interval_ms: None,
            max_concurrency: None,
            allowed_models: None,
        },
    )
    .await
    .expect("insert provider key");

    let gateway = Gateway::start(config).await.expect("start gateway");
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let feed_client = Client::new();
    let feed = feed_client
        .get(format!("http://{}/api/activity", gateway.local_addr()))
        .header("authorization", format!("Bearer {ADMIN_KEY}"))
        .send()
        .await
        .expect("open activity feed");
    assert!(
        feed.status().is_success(),
        "activity feed: {}",
        feed.status()
    );
    let (mut events, feed_reader) = spawn_feed_reader(feed);
    let bootstrap = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("activity bootstrap timeout")
        .expect("activity bootstrap event");
    assert_eq!(bootstrap["t"], "bootstrap");

    let request_client = client.clone();
    let request_url = format!("http://{}/v1/chat/completions", gateway.local_addr());
    let request = tokio::spawn(async move {
        let _ = request_client
            .post(request_url)
            .header("authorization", format!("Bearer {ADMIN_KEY}"))
            .json(&json!({
                "model": "mock/mock-model",
                "messages": [{"role": "user", "content": "hold"}],
                "stream": true,
            }))
            .send()
            .await;
    });
    tokio::time::timeout(Duration::from_secs(5), headers_rx)
        .await
        .expect("upstream headers timeout")
        .expect("upstream headers signal");
    // The upstream answered 200, so the attempt is waiting in the pre-commit
    // hold. Drop the client request now: hyper drops the handler future.
    request.abort();
    let _ = request.await;

    let mut start_seq = None;
    let mut end_status = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Ok(Some(event)) = tokio::time::timeout(remaining, events.recv()).await else {
            break;
        };
        if event["t"] == "start" && event["served_model"] == "mock-model" {
            start_seq = event["seq"].as_u64();
        }
        if event["t"] == "end" && event["seq"].as_u64() == start_seq {
            end_status = event["status"].as_str().map(str::to_owned);
            break;
        }
    }
    assert!(
        start_seq.is_some(),
        "the attempt should publish a start event before the client cancels"
    );
    assert_eq!(
        end_status.as_deref(),
        Some("error"),
        "a client that cancels during the stream hold must close its live row"
    );

    // The pump for the orphaned attempt must not publish a late `first` after
    // the live row already ended, and no second `end` may follow.
    let quiet_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < quiet_deadline {
        let remaining = quiet_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining.min(Duration::from_millis(500)), events.recv()).await {
            Ok(Some(event)) if event["seq"].as_u64() == start_seq => {
                assert_ne!(
                    event["t"], "first",
                    "the orphaned pump must not publish a first event after the end"
                );
                assert_ne!(
                    event["t"], "end",
                    "the live row must not receive a duplicate end event"
                );
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => break,
        }
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut recorded = false;
    while tokio::time::Instant::now() < deadline {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM gateway_requests WHERE served_model = 'mock-model' AND status = 499",
        )
        .fetch_one(&pool)
        .await
        .expect("count cancelled requests");
        if count > 0 {
            recorded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        recorded,
        "the cancelled held attempt must also land a 499 request row"
    );

    feed_reader.abort();
    let _ = feed_reader.await;
    gateway.shutdown().await.expect("shutdown gateway");
}
