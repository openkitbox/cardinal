//! Short-TTL process-local read cache over [`crate::store::authenticate_principal`].
//!
//! PostgreSQL (`gateway_keys ⋈ users ⋈ user_groups`) remains the sole
//! authoritative source of truth. This cache absorbs repeated per-request
//! authentication lookups on the hot path while keeping every write path
//! immediately visible through explicit invalidation and an invalidation epoch
//! that prevents slow in-flight DB reads from repopulating stale snapshots.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use sqlx::PgPool;

use crate::store::Principal;

/// Default entry lifetime when no write invalidation intervenes.
const DEFAULT_TTL: Duration = Duration::from_secs(2);

/// Maximum number of cached principals kept in memory.
const MAX_ENTRIES: usize = 4096;

struct CacheEntry {
    principal: Arc<Principal>,
    expires_at: Instant,
}

struct Inner {
    entries: DashMap<String, CacheEntry>,
    ttl: Duration,
    max_entries: usize,
    epoch: AtomicU64,
}

/// Concurrent read cache for authenticated gateway [`Principal`] snapshots.
///
/// Cheap to clone (`Arc` handle). Only positive hits are cached; misses
/// (`Ok(None)`) and DB errors (`Err(_)`) are never cached.
#[derive(Clone)]
pub struct PrincipalCache {
    inner: Arc<Inner>,
}

impl Default for PrincipalCache {
    fn default() -> Self {
        Self::new()
    }
}

impl PrincipalCache {
    /// Construct a cache with [`DEFAULT_TTL`] and [`MAX_ENTRIES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_TTL, MAX_ENTRIES)
    }

    /// Construct a cache with explicit TTL and capacity limits.
    #[must_use]
    pub(crate) fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                entries: DashMap::new(),
                ttl,
                max_entries,
                epoch: AtomicU64::new(0),
            }),
        }
    }

    /// Resolve a gateway key to its [`Principal`], serving fresh hits from the
    /// cache and falling through to PostgreSQL on miss or expiry.
    ///
    /// Never caches `Ok(None)` or `Err(_)`. Callers must still evaluate
    /// time-sensitive admission checks (`billing::admission::refusal`) on every
    /// request after a cache hit.
    pub async fn authenticate(
        &self,
        pool: &PgPool,
        key: &str,
    ) -> anyhow::Result<Option<Arc<Principal>>> {
        self.authenticate_with(key, || crate::store::authenticate_principal(pool, key))
            .await
    }

    /// Immediately evict every cached principal belonging to `user_id` and
    /// advance the invalidation epoch so concurrent DB loads cannot repopulate
    /// pre-write snapshots.
    pub fn invalidate_user(&self, user_id: i64) {
        self.inner.epoch.fetch_add(1, Ordering::SeqCst);
        self.inner
            .entries
            .retain(|_, entry| entry.principal.user_id != user_id);
    }

    /// Immediately evict the cached principal for `key_id` and advance the
    /// invalidation epoch.
    pub fn invalidate_key(&self, key_id: i64) {
        self.inner.epoch.fetch_add(1, Ordering::SeqCst);
        self.inner
            .entries
            .retain(|_, entry| entry.principal.key_id != key_id);
    }

    /// Immediately clear all cached principals and advance the invalidation
    /// epoch.
    pub fn invalidate_all(&self) {
        self.inner.epoch.fetch_add(1, Ordering::SeqCst);
        self.inner.entries.clear();
    }

    async fn authenticate_with<F, Fut>(
        &self,
        key: &str,
        loader: F,
    ) -> anyhow::Result<Option<Arc<Principal>>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<Option<Principal>>>,
    {
        let now = Instant::now();
        let mut expired = false;
        if let Some(entry) = self.inner.entries.get(key) {
            if entry.expires_at > now {
                return Ok(Some(Arc::clone(&entry.principal)));
            }
            expired = true;
        }
        if expired {
            self.inner
                .entries
                .remove_if(key, |_, entry| entry.expires_at <= now);
        }

        let epoch_before = self.inner.epoch.load(Ordering::SeqCst);
        let Some(principal) = loader().await? else {
            return Ok(None);
        };
        let principal = Arc::new(principal);

        if self.inner.ttl.is_zero() || self.inner.max_entries == 0 {
            return Ok(Some(principal));
        }

        let after_load = Instant::now();
        let Some(expires_at) = now.checked_add(self.inner.ttl) else {
            return Ok(Some(principal));
        };
        if expires_at <= after_load {
            return Ok(Some(principal));
        }
        if self.inner.epoch.load(Ordering::Acquire) != epoch_before {
            return Ok(Some(principal));
        }

        self.evict_if_full(after_load);

        // Hold the shard write lock while re-checking the invalidation epoch.
        // Every `invalidate_*` bumps `epoch` with `SeqCst` BEFORE walking
        // shards with `retain`/`clear`, so a concurrent invalidation either:
        //   (a) acquires this shard lock after ours and removes what we insert,
        //   (b) acquires this shard lock before ours, so we observe the bumped
        //       epoch here and refuse to insert the stale principal.
        let slot = self.inner.entries.entry(key.to_owned());
        if self.inner.epoch.load(Ordering::SeqCst) == epoch_before {
            let entry = CacheEntry {
                principal: Arc::clone(&principal),
                expires_at,
            };
            match slot {
                Entry::Occupied(mut occupied) => {
                    occupied.insert(entry);
                }
                Entry::Vacant(vacant) => {
                    vacant.insert(entry);
                }
            }
        }
        Ok(Some(principal))
    }

    fn evict_if_full(&self, now: Instant) {
        if self.inner.entries.len() < self.inner.max_entries {
            return;
        }
        self.inner.entries.retain(|_, entry| entry.expires_at > now);
        for _ in 0..self.inner.max_entries {
            if self.inner.entries.len() < self.inner.max_entries {
                break;
            }
            let mut oldest: Option<(Instant, String)> = None;
            for entry in &self.inner.entries {
                let expires_at = entry.expires_at;
                if oldest.as_ref().is_none_or(|(best, _)| expires_at < *best) {
                    oldest = Some((expires_at, entry.key().clone()));
                }
            }
            let Some((_, oldest_key)) = oldest else {
                break;
            };
            self.inner.entries.remove(&oldest_key);
        }
    }
}

#[cfg(test)]
mod tests;
