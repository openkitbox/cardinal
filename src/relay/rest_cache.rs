//! In-memory cache of key cooldowns (gateway_key_rests).
//! Write-through: PG is always written first, then the cache is updated.
//!
//! This cache is the single live authority for "is this account resting".
//! The dispatcher reads it on every assignment and waits on
//! [`RestCache::notified`]; every mutation (insert, clear, prune, startup
//! load) wakes that wait, so an admin activation takes effect without
//! polling. A successful request never clears a rest (an old in-flight
//! success must not erase a newer cooldown); rests end by expiry, admin clear
//! or background pruning.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, RwLock};

use jiff::Timestamp;
use tokio::sync::Notify;

use crate::store::RestRow;

/// Rest rows keyed by (key, model); `None` is the whole-key row. The value is
/// the deadline only — the reason text lives in PG for admin display.
type RestMap = HashMap<(i64, Option<String>), Timestamp>;

#[derive(Clone)]
pub struct RestCache {
    inner: Arc<RwLock<RestMap>>,
    pool: sqlx::PgPool, // for write-through
    /// Fires whenever the map changes, so a dispatcher waiting for a rest
    /// deadline re-reads the authority (a manual clear must not wait for the
    /// cleared rest's original expiry).
    changed: Arc<Notify>,
}

impl RestCache {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            pool,
            changed: Arc::new(Notify::new()),
        }
    }

    /// Wait for the next rest-map change. Callers enable the future before
    /// reading the map so a change landing in between is not lost.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.changed.notified()
    }

    /// The latest rest deadline covering `model` on `key_id`: the whole-key row
    /// (model NULL) or that model's own row. The map is tiny, so the scan
    /// allocates nothing. `None` = no row covers it; an expired row is returned
    /// as-is, and the caller compares it with its own clock.
    pub fn rest_until(&self, key_id: i64, model: &str) -> Option<Timestamp> {
        self.covering_rest(key_id, Some(model))
    }

    /// A model rest cannot cover a whole-account cooldown.
    pub(super) fn covering_rest(&self, key_id: i64, model: Option<&str>) -> Option<Timestamp> {
        let Some(model) = model else {
            return self.inner.read().ok()?.get(&(key_id, None)).copied();
        };
        let inner = self.inner.read().ok()?;
        let mut latest: Option<Timestamp> = None;
        for ((key, row_model), until) in inner.iter() {
            if *key == key_id && row_model.as_deref().is_none_or(|m| m == model) {
                latest = Some(latest.map_or(*until, |current| current.max(*until)));
            }
        }
        latest
    }

    /// Load from PG at startup. Swap-atomic: the replacement map is built
    /// outside the lock and installed with a single write, so a concurrent
    /// `insert` can never land between a clear and a rebuild and be lost.
    pub async fn load(&self) -> anyhow::Result<()> {
        let rows = crate::store::active_rest_rows(&self.pool).await?;
        let mut map = RestMap::new();
        for row in rows {
            map.insert((row.key_id, row.model), row.rest_until);
        }
        {
            *self
                .inner
                .write()
                .map_err(|e| anyhow::anyhow!("rest cache lock poisoned: {e}"))? = map;
        }
        self.changed.notify_waiters();
        Ok(())
    }

    /// Insert a rest (write-through: PG first, then cache).
    pub async fn insert(
        &self,
        key_id: i64,
        model: Option<&str>,
        rest_until: Timestamp,
        reason: &str,
    ) -> anyhow::Result<()> {
        crate::store::insert_rest(&self.pool, key_id, model, rest_until, reason).await?;
        self.remember(key_id, model.map(str::to_owned), rest_until)
    }

    /// Install one row in memory (never shortening it) and wake the waiting
    /// dispatcher. The lock is released before notifying: a woken reader must
    /// never queue behind us.
    fn remember(
        &self,
        key_id: i64,
        model: Option<String>,
        rest_until: Timestamp,
    ) -> anyhow::Result<()> {
        {
            let mut inner = self
                .inner
                .write()
                .map_err(|e| anyhow::anyhow!("rest cache lock poisoned: {e}"))?;
            // Same rule as the PG upsert: a shorter rest must not shorten an
            // existing longer one.
            match inner.entry((key_id, model)) {
                Entry::Occupied(mut entry) => {
                    if rest_until > *entry.get() {
                        *entry.get_mut() = rest_until;
                    }
                }
                Entry::Vacant(entry) => {
                    entry.insert(rest_until);
                }
            }
        }
        self.changed.notify_waiters();
        Ok(())
    }

    /// Delete expired cooldown rows from PG and drop them from the in-memory
    /// map. Called by the low-frequency background quota prober, never on the
    /// request path. Returns the PG delete count.
    pub async fn prune_expired(&self) -> anyhow::Result<u64> {
        let deleted = crate::store::prune_expired_rests(&self.pool).await?;
        let now = Timestamp::now();
        let removed = {
            let mut inner = self
                .inner
                .write()
                .map_err(|e| anyhow::anyhow!("rest cache lock poisoned: {e}"))?;
            retain_active(&mut inner, now)
        };
        if removed > 0 {
            self.changed.notify_waiters();
        }
        Ok(deleted)
    }

    /// Clear ALL rest rows for a key (write-through).
    pub async fn clear_key(&self, key_id: i64) -> anyhow::Result<()> {
        crate::store::clear_rest(&self.pool, key_id).await?;
        {
            let mut inner = self
                .inner
                .write()
                .map_err(|e| anyhow::anyhow!("rest cache lock poisoned: {e}"))?;
            inner.retain(|(k, _), _| *k != key_id);
        }
        self.changed.notify_waiters();
        Ok(())
    }

    /// Clear all rest rows for all keys of a provider (write-through).
    pub async fn clear_provider(&self, provider_id: i64) -> anyhow::Result<()> {
        crate::store::clear_provider_rests(&self.pool, provider_id).await?;
        // The cache doesn't know provider→key mapping; reload from PG (the table
        // is tiny, <10 rows). Brief staleness window: a concurrent rest insert
        // between the DELETE and the reload is overwritten by the snapshot — it
        // re-populates on the next failure, so this is accepted.
        self.load().await
    }

    /// List all rest rows for admin display (replaces `list_rests`).
    /// Keeps using PG for the JOIN with provider/key names (admin reads are not hot path).
    pub async fn list_all(&self) -> anyhow::Result<Vec<RestRow>> {
        crate::store::list_rests(&self.pool).await
    }
}

/// Drop expired rows from the in-memory map, returning how many were removed.
fn retain_active(map: &mut RestMap, now: Timestamp) -> usize {
    let before = map.len();
    map.retain(|_, until| *until > now);
    before - map.len()
}
