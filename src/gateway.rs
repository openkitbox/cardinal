//! Composition root: the assembly entry point for the gateway service.
//!
//! The `cardinal-gateway` binary (`src/bin/main.rs`, via [`crate::standalone`]) and
//! embedding test hosts call [`Gateway::start`] and hold the handle to decide when
//! to shut down. There is exactly one gateway per listen address: gateway state
//! (relay failover, metering) lives in the serving process, so a second process
//! binding the same address fails with AddrInUse instead of being adopted.
//!
//! Candidate model: the client-supplied `model` string is either a route alias (a named list of
//! account × model entries, ordered by the route's strategy) or `"<provider>/<upstream model>"`
//! addressing one provider's keys directly; one route entry is one account, a failed key cools
//! down alone, and failover walks the remaining candidates.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use salvo::conn::Acceptor as _;
use salvo::conn::rustls::{Keycert, RustlsConfig, RustlsListener};
use salvo::conn::tcp::{DynTcpAcceptors, TcpListener};
use salvo::prelude::*;
use salvo::server::ServerHandle;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::relay;
use crate::relay::dispatcher;
use crate::upstream::transport;
use crate::{admin, admin_ops, api, config, store};

/// Maximum wait for in-flight requests during graceful shutdown; streams still
/// open after it are cut. Production p99 request duration is about 60s, so a
/// restart lets nearly every in-flight stream finish (and be charged). The
/// systemd unit's `TimeoutStopSec` must exceed this plus
/// [`ACCOUNTING_DRAIN_TIMEOUT`] plus the final ledger flush (see README
/// "Deployment").
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum wait, after the HTTP server stopped, for streaming settlement
/// tasks still turning their pump's usage into ledger rows and charges.
/// [`SHUTDOWN_TIMEOUT`] (120s) + this (20s) + the final ledger flush must
/// stay under the systemd unit's `TimeoutStopSec=150` (README
/// "Deployment"), or systemd kills the process mid-flush.
const ACCOUNTING_DRAIN_TIMEOUT: Duration = Duration::from_secs(20);

/// Cadence of the background vendor-quota prober. The Smart route strategy
/// ranks a route's candidates by their stored quota snapshots, read by relay
/// dispatch per request, so the snapshots must be refreshed without a GUI
/// round-trip.
const QUOTA_PROBE_INTERVAL: Duration = Duration::from_secs(300);

/// Orchestration core handle: connection pool + upstream transport + dispatcher queue wait + failover state.
/// Shared by all three modes, independent of whether a port is listened on.
struct Core {
    pool: sqlx::PgPool,
    transport: transport::Transport,
    /// Wait for a dispatcher slot assignment before answering 429
    /// ([gateway].queue_timeout_secs; at least one second).
    queue_timeout: Duration,
    failover: Arc<relay::Failover>,
    /// Per-user counts of admitted-but-unsettled requests, the bound on a
    /// billed user's in-flight exposure (`crate::exposure`). Process-wide and
    /// shared by every dispatch entry (HTTP surface and in-process callers), so
    /// one user's cap is one number, not one per entry point.
    exposure: Arc<crate::exposure::Exposure>,
    /// Routing trace ring (last N dispatches), shared by the relay and the
    /// admin surface.
    trace_ring: Arc<relay::trace::TraceRing>,
    /// Diagnostic body ring, shared by the relay, the HTTP
    /// admin surface and the in-process admin facade.
    body_log: crate::body_log::BodyLog,
    /// Batch ledger writer: the relay queues attempt rows here; a background
    /// flush task writes them to PG. `writer_handle` is its graceful-shutdown
    /// handle.
    ledger: crate::relay::LedgerWriter,
    writer_handle: crate::relay::LedgerWriterHandle,
    /// Live-activity publisher, shared by every dispatch entry.
    activity: crate::activity::ActivitySink,
    /// Shutdown signal for the process-level background daemons (currently the
    /// quota prober) — cancelled by [`Gateway::shutdown`] before the pool
    /// closes so no daemon round ever races pool teardown.
    prober_cancel: CancellationToken,
    /// Cancelled by [`Gateway::shutdown`] once the HTTP server has stopped
    /// (every connection closed or the [`SHUTDOWN_TIMEOUT`] grace cut the
    /// rest). Stream pumps still draining an upstream for usage then settle
    /// at once, so their rows land inside [`ACCOUNTING_DRAIN_TIMEOUT`].
    server_stopped: CancellationToken,
    /// The quota prober's join handle, awaited in [`Gateway::shutdown`] after
    /// cancellation so an in-flight probe round finishes before the pool closes.
    prober_join: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// In-memory quota snapshots for Smart ordering — the prober writes,
    /// relay reads; no PG round-trip on the request path.
    smart_cache: relay::SmartCache,
    /// The process's single Kiro token manager: dispatch, the admin surface and
    /// the quota prober all share this instance, so a Kiro credential refresh
    /// happens once and its rotated bundle is visible to every caller.
    kiro_tokens: Arc<crate::upstream::KiroTokens>,
    antigravity_tokens: Arc<crate::upstream::AntigravityTokens>,
    /// Simulated Kiro prompt cache, read and written only by dispatch.
    prompt_cache: relay::PromptCache,
    /// The same arrangement for OpenCode account rows: one bearer cache shared
    /// by dispatch, model probing and quota probing.
    opencode_tokens: Arc<crate::upstream::OpencodeTokens>,
    /// And for OpenAI Codex account rows: one bearer cache shared by dispatch
    /// (the refresh client is stateless, so the manager owns its own).
    openai_tokens: Arc<crate::upstream::OpenaiTokens>,
    codex_version: crate::upstream::codex_version::CodexClientVersion,
    /// The OpenAI issuer client (stateless): the token manager refreshes
    /// through it and the device-login flow starts and polls through it.
    openai_client: Arc<crate::openai::auth::Client>,
    /// The process's in-flight OpenAI device logins, for the admin surface.
    openai_logins: crate::openai::login::OpenaiLogins,
    /// And for Cursor account rows: one bearer cache shared by dispatch and
    /// model probing (login-bundle refresh or API-key exchange).
    cursor_tokens: Arc<crate::upstream::CursorTokens>,
    /// The WorkBuddy account bearer manager shared by dispatch and probes.
    workbuddy_tokens: Arc<crate::upstream::WorkbuddyTokens>,
    /// The WorkBuddy browser-login client.
    workbuddy_client: Arc<crate::workbuddy::Client>,
    /// In-flight WorkBuddy browser logins.
    workbuddy_logins: crate::workbuddy::WorkbuddyLogins,
    /// The Cursor usage reconciler (dashboard events), shared by every
    /// settlement so an event is counted once process-wide.
    cursor_usage: Arc<crate::upstream::CursorUsage>,
    /// The OpenCode Console client (stateless: tokens are per-call arguments), so
    /// one instance serves login, dispatch and probing.
    opencode_client: Arc<crate::opencode::auth::Client>,
    /// The process's in-flight OpenCode device logins: the admin surface starts,
    /// polls and cancels them through the shared registry.
    opencode_logins: crate::opencode::login::OpencodeLogins,
    /// The Cursor browser-login client (stateless) and the process's in-flight
    /// Cursor logins, for the admin surface.
    cursor_client: Arc<crate::cursor::Client>,
    cursor_logins: crate::cursor::CursorLogins,
    /// Per-alias round-robin cursors for Rotate ordering — one atomic
    /// increment per dispatch, no lock, no allocation.
    rotate_cursors: relay::RotateCursors,
    /// In-memory route/provider/key cache — seeded from PG at startup, refreshed
    /// after admin writes; no PG round-trip on the request path.
    route_cache: relay::RouteCache,
    /// In-memory cooldown cache — seeded from PG at startup, write-through on
    /// rest insert/clear; no PG round-trip on the request path.
    rest_cache: relay::RestCache,
    /// In-memory price cache — seeded from PG at startup, write-through on
    /// catalog upsert; no PG round-trip on the request path.
    price_cache: relay::PriceCache,
    /// Shared GUI bootstrap read model.
    admin_snapshot: admin_ops::AdminSnapshot,
    /// `[gateway].payloads`: relay mirrors request/response bodies into the log.
    payload_log: bool,
}

impl Core {
    async fn build(config: &config::Config) -> anyhow::Result<Self> {
        let db = crate::db::Db::connect(&config.sql_dsn).await?;
        db.migrate("gateway", crate::migrator()).await?;
        let pool = db.pool().clone();
        // Provider-key credentials live in the database (0013); no secret store
        // at all — the Keychain round-trip caused per-read authorization prompts
        // for the locally-signed dev binary and bought nothing for a single-user
        // local service.
        store::seed_gateway_key(&pool, &config.gateway_key).await?;
        // Config is the source of truth for its seeds: a base_url that violates
        // the relay's version-root contract fails startup loudly rather than
        // double-appending a protocol leaf into an upstream 404 at relay time.
        for provider in &config.providers {
            crate::capabilities::validate_base_url(&provider.name, &provider.base_url)?;
        }
        store::seed_from_config(&pool, &config.providers, &config.prices).await?;
        // Existing rows (GUI/admin-created) predate the version-root contract: a
        // leaf-carrying base_url would silently double-append at relay time. Warn
        // per offender; DB rows must never block startup.
        for provider in store::list_providers(&pool).await? {
            if let Err(error) =
                crate::capabilities::validate_base_url(&provider.name, &provider.base_url)
            {
                tracing::warn!(provider = %provider.name, base_url = %provider.base_url, %error, "stored provider violates the base_url contract; fix it in the GUI");
            }
        }
        let activity = crate::activity::ActivitySink::new();
        let queue_timeout = config
            .queue_timeout_secs
            .map_or_else(
                || std::time::Duration::from_secs(30),
                std::time::Duration::from_secs,
            )
            .max(std::time::Duration::from_secs(1));
        let smart_cache = relay::SmartCache::new();
        // Seed the cache from PG so a restart does not wait for the first probe
        // round — Smart routes fall back to stored order only until this load.
        let seed_started_at = jiff::Timestamp::now();
        match store::list_quota_snapshots(&pool).await {
            Ok(rows) => {
                if !rows.is_empty() {
                    let snapshots: std::collections::HashMap<_, _> = rows
                        .into_iter()
                        .map(|(key_id, quota, probed_at)| (key_id, (quota, probed_at)))
                        .collect();
                    smart_cache.refresh(seed_started_at, snapshots);
                }
            }
            Err(error) => {
                tracing::warn!(%error, "smart cache seed failed; Smart routes degrade to stored order until the first probe")
            }
        }
        let route_cache = relay::RouteCache::new();
        if let Err(error) = route_cache.load(&pool).await {
            tracing::warn!(%error, "route cache seed failed; all requests will 404 until the first admin write refreshes the cache");
        }
        let rest_cache = relay::RestCache::new(pool.clone());
        if let Err(error) = rest_cache.load().await {
            tracing::warn!(%error, "rest cache seed failed; all keys treated as un-rested until the first rest write or admin clear");
        }
        let price_cache = relay::PriceCache::new();
        if let Err(error) = price_cache.load(&pool).await {
            tracing::warn!(%error, "price cache seed failed; cost tracking disabled until the first price upsert");
        }
        // Batch ledger writer: the request path queues attempt rows; the flush
        // task batches them into PG (default cadence/trigger — the relay traffic
        // of a personal gateway never strains these). Spawns the flush task.
        let (ledger, writer_handle) = crate::relay::LedgerWriter::new(
            pool.clone(),
            activity.clone(),
            crate::relay::ledger_writer::DEFAULT_FLUSH_INTERVAL,
            crate::relay::ledger_writer::DEFAULT_BATCH_SIZE,
        );
        // One upstream transport for the whole process: chat dispatch, OIDC
        // token refreshes and the vendor-quota probe share its destination
        // policy and connection pool. The Kiro token manager owns a handle to
        // it, so the quota probe reaches Kiro through the same policy.
        let transport = transport::Transport::new(limits(config))?;
        let kiro_tokens = Arc::new(crate::upstream::KiroTokens::new(transport.clone()));
        let antigravity_tokens = Arc::new(crate::upstream::AntigravityTokens::new(Arc::new(
            crate::antigravity::auth::Client::new(Arc::new(transport.clone())),
        )));
        // The OpenCode console client is stateless (tokens are per-call
        // arguments), so one instance serves login, dispatch and probing.
        let opencode_client = Arc::new(crate::opencode::auth::Client::new());
        let opencode_tokens = Arc::new(crate::upstream::OpencodeTokens::new(Arc::clone(
            &opencode_client,
        )));
        let openai_client = Arc::new(crate::openai::auth::Client::new());
        let openai_tokens = Arc::new(crate::upstream::OpenaiTokens::new(Arc::clone(
            &openai_client,
        )));
        let cursor_tokens = Arc::new(crate::upstream::CursorTokens::new(transport.clone()));
        let zcode_tokens = Arc::new(crate::upstream::ZcodeTokens::new(transport.clone()));
        crate::upstream::ZcodeTokens::install(Arc::clone(&zcode_tokens));
        let cursor_usage = Arc::new(crate::upstream::CursorUsage::new(transport.clone()));
        let workbuddy_client = Arc::new(crate::workbuddy::Client::new(
            transport.clone(),
            crate::upstream::Dns::Domestic,
        ));
        let workbuddy_tokens = Arc::new(crate::upstream::WorkbuddyTokens::new(Arc::clone(
            &workbuddy_client,
        )));
        Ok(Self {
            pool,
            transport,
            kiro_tokens,
            antigravity_tokens,
            opencode_tokens,
            openai_tokens,
            codex_version: crate::upstream::codex_version::CodexClientVersion::new(),
            openai_client,
            openai_logins: crate::openai::login::OpenaiLogins::new(),
            cursor_tokens,
            cursor_usage,
            workbuddy_tokens,
            workbuddy_client,
            workbuddy_logins: crate::workbuddy::WorkbuddyLogins::new(),
            opencode_client,
            opencode_logins: crate::opencode::login::OpencodeLogins::new(),
            cursor_client: Arc::new(crate::cursor::Client::new()),
            cursor_logins: crate::cursor::CursorLogins::new(),
            queue_timeout,
            failover: relay::Failover::new(),
            exposure: Arc::new(crate::exposure::Exposure::new()),
            trace_ring: Arc::new(relay::trace::TraceRing::new()),
            body_log: crate::body_log::BodyLog::new(),
            ledger,
            writer_handle,
            activity,
            prober_cancel: CancellationToken::new(),
            server_stopped: CancellationToken::new(),
            prober_join: std::sync::Mutex::new(None),
            smart_cache,
            prompt_cache: relay::PromptCache::new(),
            rotate_cursors: relay::RotateCursors::new(),
            route_cache,
            rest_cache,
            price_cache,
            admin_snapshot: admin_ops::AdminSnapshot::new(),
            payload_log: config.payloads,
        })
    }
}

/// The shared bearer managers the quota prober reads credentials from: the
/// same instances dispatch uses, so a probe's refresh is a chat's refresh.
struct QuotaTokens {
    kiro: Arc<crate::upstream::KiroTokens>,
    antigravity: Arc<crate::upstream::AntigravityTokens>,
    opencode: Arc<crate::upstream::OpencodeTokens>,
    cursor: Arc<crate::upstream::CursorTokens>,
    openai: Arc<crate::upstream::OpenaiTokens>,
    workbuddy: Arc<crate::upstream::WorkbuddyTokens>,
    codex_version: crate::upstream::codex_version::CodexClientVersion,
}

/// Background vendor-quota prober: every [`QUOTA_PROBE_INTERVAL`], run the
/// [`admin_ops::probe_all_quotas`] fan-out, which probes each enabled, unarchived key that
/// has a quota source and persists its snapshot. `tokio::time::interval`'s
/// first tick fires immediately, so the first round runs at boot rather than
/// after one full interval.
///
/// The loop never panics on a failure: `probe_all_quotas` logs every vendor,
/// credential, and store failure internally and still returns the readings it
/// did get, so there is no error to propagate — a bad round simply retries on
/// the next tick. Rounds are sequential (the join set drains before the next
/// tick), so concurrent probes can never build up, and the prober touches no
/// request-path lock: relay dispatch reads quota snapshots from SmartCache (the database is the persistent source).
/// `cancel` ends the loop between ticks at shutdown, before the pool closes.
///
/// A round that produced readings announces
/// [`crate::activity::ActivitySink::quota_refreshed`] (the same signal the
/// request-driven [`admin_ops::Admin::quotas`] sends), so connected GUIs
/// re-read the freshly persisted snapshots instead of waiting for a manual
/// refresh or a tab switch. Each round also prunes expired
/// `gateway_key_rests` rows (PG + the in-memory rest cache), keeping rest
/// maintenance off the request path.
struct QuotaProber {
    pool: sqlx::PgPool,
    smart_cache: relay::SmartCache,
    admin_snapshot: admin_ops::AdminSnapshot,
    rest_cache: relay::RestCache,
    tokens: QuotaTokens,
    transport: transport::Transport,
    activity: crate::activity::ActivitySink,
    cancel: CancellationToken,
}

async fn quota_prober(prober: QuotaProber) {
    let QuotaProber {
        pool,
        smart_cache,
        admin_snapshot,
        rest_cache,
        tokens,
        transport,
        activity,
        cancel,
    } = prober;
    let mut ticker = tokio::time::interval(QUOTA_PROBE_INTERVAL);
    // Delay, not the default Burst: if a round ever runs past the interval, skip
    // the missed tick(s) and wait a full interval rather than firing rounds
    // back-to-back.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
          _ = ticker.tick() => {
            let rows = admin_ops::probe_all_quotas(
                &pool,
                Some(&smart_cache),
                &transport,
                &admin_ops::QuotaProbeTokens {
                    kiro: Some(Arc::clone(&tokens.kiro)),
                    antigravity: Some(Arc::clone(&tokens.antigravity)),
                    opencode: Some(Arc::clone(&tokens.opencode)),
                    cursor: Some(Arc::clone(&tokens.cursor)),
                    openai: Some(Arc::clone(&tokens.openai)),
                    workbuddy: Some(Arc::clone(&tokens.workbuddy)),
                    codex_version: Some(tokens.codex_version.clone()),
                },
            )
            .await;
            if !rows.is_empty() {
                // The round persisted fresh snapshots, so the cached GUI
                // bootstrap document must be assembled again.
                admin_snapshot.invalidate();
                activity.quota_refreshed();
            }
            // Expired cooldown rows have no reader once `rest_until` passes;
            // prune them at the round's low cadence (never on the request path).
            match rest_cache.prune_expired().await {
                Ok(0) => {}
                Ok(deleted) => {
                    tracing::debug!(deleted, "gateway key rests: expired rows pruned");
                    admin_snapshot.invalidate();
                    activity.rests_changed();
                }
                Err(error) => {
                    tracing::warn!(error = %format!("{error:#}"), "gateway key rest prune failed");
                }
            }
          }
          // Shutdown: stop between rounds (a round in flight finishes; the pool
          // stays open until this task's owner proceeds past the cancel).
          () = cancel.cancelled() => return,
        }
    }
}

/// A running gateway instance. The holder (binary or embedding test host) decides when to [`Self::shutdown`].
pub struct Gateway {
    core: Core,
    server: ServerGuard,
}

/// Handle to the HTTP listening surface.
struct ServerGuard {
    addr: SocketAddr,
    handle: ServerHandle,
    join: JoinHandle<()>,
}

impl Gateway {
    /// Fully assemble and start the HTTP service: bind listener, then build
    /// the core (migrate + reconcile), then spawn the server.
    /// On return the port is already listening; on failure the whole call errors out (any established pool is dropped with it).
    ///
    /// The bind happens BEFORE [`Core::build`] on purpose: only the process
    /// that owns the port may run the destructive startup migration (the
    /// reconciler drops the legacy `api_key` column). A process that loses the
    /// bind race surfaces AddrInUse and never touches the schema — adopting a
    /// still-running old binary would DROP the column under its feet.
    pub async fn start(config: config::Config) -> anyhow::Result<Self> {
        // try_bind, not bind: bind() panics on failure, and a port conflict must
        // surface as AddrInUse, not a panic. salvo's Error has an empty source()
        // chain, so unwrap Error::Io here: callers must see the real io::ErrorKind,
        // not the locale-dependent "Address already in use" display string.
        let tcp = TcpListener::new(config.listen.clone());
        let acceptor = match &config.ssl {
            // TLS termination in-process: rustls wrapping the plain TCP listener.
            // `DynTcpAcceptors` erases the branch difference (salvo's `Server::new`
            // is generic over one acceptor type; TLS and plaintext acceptors are
            // different concrete types).
            Some(ssl) => {
                let keycert = Keycert::new()
                    .cert_from_path(&ssl.cert_path)
                    .and_then(|keycert| keycert.key_from_path(&ssl.key_path))
                    .with_context(|| {
                        format!("load TLS keypair ({} / {})", ssl.cert_path, ssl.key_path)
                    })?;
                DynTcpAcceptors::new(vec![
                    RustlsListener::new(RustlsConfig::new(keycert), tcp)
                        .try_bind()
                        .await
                        .map_err(|error| match error {
                            salvo::Error::Io(io) => anyhow::Error::from(io),
                            other => anyhow::anyhow!(other),
                        })
                        .with_context(|| format!("bind {}", config.listen))?
                        .into_boxed(),
                ])
            }
            None => DynTcpAcceptors::new(vec![
                tcp.try_bind()
                    .await
                    .map_err(|error| match error {
                        salvo::Error::Io(io) => anyhow::Error::from(io),
                        other => anyhow::anyhow!(other),
                    })
                    .with_context(|| format!("bind {}", config.listen))?
                    .into_boxed(),
            ]),
        };
        // Convert salvo's `conn::SocketAddr` back to `std` — TCP bindings are
        // always IPv4/IPv6.
        let holding = acceptor
            .holdings()
            .first()
            .context("bound listener reported no holdings")?
            .clone();
        let addr = match holding.local_addr {
            salvo::conn::addr::SocketAddr::IPv4(v4) => std::net::SocketAddr::V4(v4),
            salvo::conn::addr::SocketAddr::IPv6(v6) => std::net::SocketAddr::V6(v6),
            other => anyhow::bail!("unexpected bound address kind: {other:?}"),
        };
        let core = Core::build(&config).await?;
        // Process-level background daemons are spawned here, beside the price
        // keeper: both poll an external system for the lifetime of the process and
        // need only the pool. `Core::build` hosts wiring (store, transport,
        // registries), not daemons. Spawning here — past the bind and the config/
        // migration startup — means the standalone `cardinal-gateway` binary
        // (bin/main.rs → standalone::run → Gateway::start) and any embedding test
        // host that calls Gateway::start both inherit them. The GUI does not run a
        // Core at all (it is a separate process talking to the gateway over HTTP).
        // The prober honors `prober_cancel` (see `Gateway::shutdown`); the price
        // keeper has no shutdown signal — process exit aborts it.
        {
            let mut prober_join = match core.prober_join.lock() {
                Ok(guard) => guard,
                Err(_) => {
                    tracing::warn!("quota prober join lock poisoned; refusing to start gateway");
                    anyhow::bail!("quota prober state is unavailable")
                }
            };
            // Price catalog keeper (models.dev): only the process that owns the port
            // syncs prices; tests build routers directly and never fetch.
            crate::prices::start(core.pool.clone(), core.price_cache.clone());
            // Vendor-quota prober: keeps the snapshots the Smart route strategy ranks
            // by fresh (relay dispatch reads them from SmartCache per request).
            let prober_handle = tokio::spawn(quota_prober(QuotaProber {
                pool: core.pool.clone(),
                smart_cache: core.smart_cache.clone(),
                admin_snapshot: core.admin_snapshot.clone(),
                rest_cache: core.rest_cache.clone(),
                tokens: QuotaTokens {
                    antigravity: Arc::clone(&core.antigravity_tokens),
                    kiro: Arc::clone(&core.kiro_tokens),
                    opencode: Arc::clone(&core.opencode_tokens),
                    cursor: Arc::clone(&core.cursor_tokens),
                    openai: Arc::clone(&core.openai_tokens),
                    workbuddy: Arc::clone(&core.workbuddy_tokens),
                    codex_version: core.codex_version.clone(),
                },
                transport: core.transport.clone(),
                activity: core.activity.clone(),
                cancel: core.prober_cancel.clone(),
            }));
            *prober_join = Some(prober_handle);
        }
        // Centralized dispatcher: owns all slot state and the pending queue,
        // atomically assigning requests to candidates.
        let (dispatcher_tx, dispatcher_rx) = dispatcher::channel();
        let release_tx = dispatcher_tx.clone();
        tokio::spawn(dispatcher::run(
            dispatcher_rx,
            release_tx,
            core.activity.clone(),
            core.rest_cache.clone(),
        ));
        let admin_key = Arc::new(admin::AdminKey(config.gateway_key.clone()));
        let admin_remote = Arc::new(admin::AdminRemote(config.admin_remote));
        let auth_state = crate::account_auth::AuthState::new(
            core.pool.clone(),
            config.portal,
            &config.gateway_key,
            config.allow_insecure_upstream,
        )
        .await?;
        let state = Arc::new(api::AppState {
            pool: core.pool.clone(),
            transport: core.transport.clone(),
            queue_timeout: core.queue_timeout,
            failover: Arc::clone(&core.failover),
            exposure: Arc::clone(&core.exposure),
            dispatcher: dispatcher_tx.clone(),
            trace_ring: Arc::clone(&core.trace_ring),
            body_log: core.body_log.clone(),
            activity: core.activity.clone(),
            smart_cache: core.smart_cache.clone(),
            sticky: relay::StickyPins::default(),
            rotate_cursors: core.rotate_cursors.clone(),
            route_cache: core.route_cache.clone(),
            rest_cache: core.rest_cache.clone(),
            price_cache: core.price_cache.clone(),
            admin_snapshot: core.admin_snapshot.clone(),
            kiro_tokens: core.kiro_tokens.clone(),
            antigravity_tokens: Arc::clone(&core.antigravity_tokens),
            prompt_cache: core.prompt_cache.clone(),
            opencode_tokens: core.opencode_tokens.clone(),
            openai_tokens: Arc::clone(&core.openai_tokens),
            codex_version: core.codex_version.clone(),
            openai_client: Arc::clone(&core.openai_client),
            openai_logins: core.openai_logins.clone(),
            cursor_tokens: Arc::clone(&core.cursor_tokens),
            workbuddy_tokens: Arc::clone(&core.workbuddy_tokens),
            workbuddy_client: Arc::clone(&core.workbuddy_client),
            workbuddy_logins: core.workbuddy_logins.clone(),
            cursor_usage: Arc::clone(&core.cursor_usage),
            opencode_client: Arc::clone(&core.opencode_client),
            opencode_logins: core.opencode_logins.clone(),
            cursor_client: Arc::clone(&core.cursor_client),
            cursor_logins: core.cursor_logins.clone(),
            ledger: core.ledger.clone(),
            server_stopped: core.server_stopped.clone(),
            payload_log: core.payload_log,
        });
        // Assemble the GUI bootstrap document once, after the dispatcher and
        // every registry exist, so the first activity connect and every manual
        // refresh share one read model instead of repeating the PostgreSQL
        // fan-out. A failed build is not fatal: readers retry one rebuild.
        if let Err(error) = admin::admin_from_state(&state).initialize_snapshot().await {
            tracing::warn!(error = %format!("{error:#}"), "bootstrap snapshot: startup build failed; the first reader rebuilds");
        }

        let server = Server::new(acceptor);
        let handle = server.handle();
        let join =
            tokio::spawn(server.serve(api::router(state, admin_key, admin_remote, auth_state)));
        tracing::info!("listening on {addr}");
        Ok(Self {
            core,
            server: ServerGuard { addr, handle, join },
        })
    }

    /// The actual listen address. When `listen` is configured with `:0`, the
    /// system assigns the port, and the holder learns the real port from this.
    pub fn local_addr(&self) -> SocketAddr {
        self.server.addr
    }

    /// Graceful shutdown: the HTTP surface stops accepting new connections and waits for in-flight requests
    /// (at most [`SHUTDOWN_TIMEOUT`]), then the ledger writer flushes its buffered rows, then the database pool closes.
    pub async fn shutdown(self) -> anyhow::Result<()> {
        tracing::info!(
            timeout_secs = SHUTDOWN_TIMEOUT.as_secs(),
            "graceful shutdown: refusing new connections, draining in-flight requests"
        );
        self.server.handle.stop_graceful(SHUTDOWN_TIMEOUT);
        self.server
            .join
            .await
            .map_err(|error| anyhow::anyhow!("server task join failed: {error}"))?;
        // The grace is over and the server cut whatever was still open: a
        // billed pump draining its upstream for usage must settle now, with
        // the usage it has, or it would outlive the settlement drain below.
        self.core.server_stopped.cancel();
        // Stop the quota prober and wait for any in-flight round to finish
        // before the pool closes — no probe round ever races pool teardown.
        self.core.prober_cancel.cancel();
        let prober = match self.core.prober_join.lock() {
            Ok(mut guard) => guard.take(),
            Err(_) => {
                tracing::warn!(
                    "quota prober join lock poisoned; continuing shutdown without joining"
                );
                None
            }
        };
        if let Some(handle) = prober {
            let _ = handle.await;
        }
        // Streams the server already let go may still be settling: wait for
        // their accounting tasks so their rows and charges are queued.
        self.core
            .ledger
            .drain_settlements(ACCOUNTING_DRAIN_TIMEOUT)
            .await;
        // In-flight requests have settled (their rows are queued); flush before
        // the pool closes — the final batch still needs a live connection.
        self.core.writer_handle.flush_and_shutdown().await;
        self.core.pool.close().await;
        Ok(())
    }
}

/// Deterministic Keychain availability probe, run right after reconciliation.
/// Production default limits; with `allow_insecure_upstream`, plaintext loopback and arbitrary ports are permitted (local mock upstream).
fn limits(cfg: &config::Config) -> transport::Limits {
    let mut limits = transport::Limits::default();
    if cfg.allow_insecure_upstream {
        limits.allow_plaintext_loopback = true;
        limits.allowed_ports = (1024..=65535).collect();
        limits.allow_private_destinations = true;
    }
    limits
}
