//! db — PostgreSQL connection + migration infrastructure (inlined from the
//! cardinal monorepo's `db` crate).

use std::time::Duration;

use anyhow::{Context as _, Result};

/// Default PostgreSQL DSN: the single `ox` database (PG user `beaver`).
pub const DEFAULT_DATABASE_URL: &str = "postgres://beaver:beaver@127.0.0.1:5432/ox";

const DEFAULT_MAX_CONNECTIONS: u32 = 10;
const MIN_MAX_CONNECTIONS: u32 = 2;
const MAX_MAX_CONNECTIONS: u32 = 64;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

fn parse_max_connections(raw: Option<&str>) -> u32 {
    raw.and_then(|value| value.trim().parse::<u32>().ok())
        .map(|value| value.clamp(MIN_MAX_CONNECTIONS, MAX_MAX_CONNECTIONS))
        .unwrap_or(DEFAULT_MAX_CONNECTIONS)
}

/// A shared PostgreSQL handle: one pool for the whole process. Cheap to
/// clone (the pool is internally shared).
#[derive(Clone)]
pub struct Db {
    pool: sqlx::PgPool,
}

/// Parse a DSN, returning the connect options plus a credential-free
/// `host/database` label for error messages. Shared by [`Db::connect`] and
/// test fixtures that build custom pools, so the leak-safe pattern exists
/// exactly once.
pub fn parse_pg_options(url: &str) -> Result<(sqlx::postgres::PgConnectOptions, String)> {
    use std::str::FromStr as _;

    let options =
        sqlx::postgres::PgConnectOptions::from_str(url).context("invalid PostgreSQL DSN")?;
    let label = format!(
        "{}/{}",
        options.get_host(),
        options.get_database().unwrap_or("<default>")
    );
    Ok((options, label))
}

impl Db {
    /// Connect to PostgreSQL with the process-wide pool configuration
    /// (default 10 connections, overrideable via `CARDINAL_DB_MAX_CONNS` in
    /// `2..=64`, 60s idle timeout).
    ///
    /// Error contexts name only host/database — never the full DSN, which
    /// carries credentials and would leak into logs.
    pub async fn connect(url: &str) -> Result<Self> {
        let (options, label) = parse_pg_options(url)?;
        let max_connections =
            parse_max_connections(std::env::var("CARDINAL_DB_MAX_CONNS").ok().as_deref());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(max_connections)
            .idle_timeout(IDLE_TIMEOUT)
            .connect_with(options)
            .await
            .with_context(|| {
                format!("failed to connect to PostgreSQL at {label} (credentials omitted)")
            })?;
        Ok(Self { pool })
    }

    /// Wrap an existing pool (test fixtures that pin `search_path` to a
    /// per-test schema, embedders that already own the pool, …).
    pub fn from_pool(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    /// The shared connection pool, handed to the domain modules.
    pub fn pool(&self) -> &sqlx::PgPool {
        &self.pool
    }

    /// Run one domain's migrations under its `_sqlx_migrations_{domain}`
    /// bookkeeping table (idempotent). The error context names the domain.
    pub async fn migrate(&self, domain: &str, migrator: sqlx::migrate::Migrator) -> Result<()> {
        let mut migrator = migrator;
        migrator.dangerous_set_table_name(format!("_sqlx_migrations_{domain}"));
        migrator
            .run(&self.pool)
            .await
            .with_context(|| format!("{domain} migrations failed"))?;
        tracing::debug!(domain, "migrations applied");
        Ok(())
    }
}

/// SHA-256 hex digest. Used to compare secrets in constant length (admin key
/// checks) and to derive stable opaque ids; gateway keys themselves are stored
/// in plaintext so they stay viewable and copyable.
pub fn sha256_hex(input: &str) -> String {
    sha256_hex_segments(&[input])
}

/// Hash borrowed UTF-8 segments in order without concatenating them.
#[must_use]
pub(crate) fn sha256_hex_segments(segments: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for segment in segments {
        hasher.update(segment.as_bytes());
    }
    hex::encode(hasher.finalize())
}
