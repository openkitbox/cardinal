//! In-memory quota snapshot cache for Smart route ordering.
//!
//! Snapshots change only when the prober runs (5-minute timer, GUI manual
//! refresh, or any caller of [`crate::admin_ops::probe_all_quotas`]), so the
//! per-request DB read is replaced by a memory lookup. PG remains the
//! persistent store — startup seeds from `gateway_key_quota_snapshots`.
//!
//! Ownership: one instance on `Core`, shared with relay via `DispatchDeps`.
//! The prober writes, relay reads. This cache orders publications by freshness;
//! `smart::order` alone ranks route candidates.

use std::collections::HashMap;
use std::sync::RwLock;

use jiff::Timestamp;

use crate::quota::KeyQuota;

/// Read-mostly snapshot cache. Written once per probe round, read once per
/// dispatch. The RwLock is never held across an await.
#[derive(Clone, Default)]
pub struct SmartCache {
    inner: std::sync::Arc<RwLock<Snapshots>>,
}

#[derive(Default)]
struct Snapshots {
    quotas: HashMap<i64, KeyQuota>,
    // Newest start time among published full rounds. Keys without a newer
    // timestamp reject writes at or below this floor.
    deletion_floor: Option<Timestamp>,
    // Only times newer than the floor: a sample if its quota exists, otherwise
    // a single-probe failure. Dispatch only borrows the quota map.
    key_observed_at: HashMap<i64, Timestamp>,
}

impl Snapshots {
    fn publish(&mut self, key_id: i64, observed_at: Timestamp, quota: Option<KeyQuota>) {
        let previous = self
            .key_observed_at
            .get(&key_id)
            .copied()
            .or(self.deletion_floor);
        if previous.is_some_and(|previous| previous >= observed_at) {
            return;
        }
        self.key_observed_at.insert(key_id, observed_at);
        if let Some(quota) = quota {
            self.quotas.insert(key_id, quota);
        } else {
            self.quotas.remove(&key_id);
        }
    }

    fn publish_round(
        &mut self,
        started_at: Timestamp,
        readings: HashMap<i64, (KeyQuota, Timestamp)>,
    ) {
        let advances_floor = self.deletion_floor.is_none_or(|floor| started_at > floor);
        if advances_floor {
            // A missing reading evicts a pre-round snapshot, but not one
            // sampled after the round began by a concurrent refresh.
            self.quotas.retain(|key_id, _| {
                readings.contains_key(key_id)
                    || self
                        .key_observed_at
                        .get(key_id)
                        .is_some_and(|&sampled_at| sampled_at > started_at)
            });
        }
        for (key_id, (quota, sampled_at)) in readings {
            self.publish(key_id, sampled_at, Some(quota));
        }
        if advances_floor {
            // Apply the new floor after merging its own readings so startup
            // can seed historical DB snapshots. The floor now covers old times.
            self.deletion_floor = Some(started_at);
            self.key_observed_at.retain(|_, time| *time > started_at);
        }
    }
}

impl SmartCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish a full probe round without replacing newer samples or evicting
    /// concurrent samples absent from this round. Not on the request path.
    ///
    /// Lock poisoning degrades instead of panicking (consistent with the
    /// other caches): a poisoned write keeps the previous snapshots and logs,
    /// since stale-but-present quota data beats crashing the process.
    pub fn refresh(&self, started_at: Timestamp, readings: HashMap<i64, (KeyQuota, Timestamp)>) {
        match self.inner.write() {
            Ok(mut guard) => guard.publish_round(started_at, readings),
            Err(_) => {
                tracing::warn!("smart cache lock poisoned on refresh; keeping previous snapshots");
            }
        }
    }

    /// Update one key with a newer sample, or remove its reading on failure
    /// only if the attempt started after that reading was sampled.
    ///
    /// Lock poisoning degrades like [`Self::refresh`]: keep the old data.
    pub fn refresh_one(&self, key_id: i64, observed_at: Timestamp, quota: Option<KeyQuota>) {
        match self.inner.write() {
            Ok(mut guard) => guard.publish(key_id, observed_at, quota),
            Err(_) => {
                tracing::warn!(
                    key_id,
                    "smart cache lock poisoned on refresh_one; keeping previous snapshot"
                );
            }
        }
    }

    /// Run `read` against the current snapshot map under one read lock — a
    /// dispatch's ordering pass borrows the map instead of deep-cloning it.
    /// The lock is a std `RwLock`, so `read` must stay synchronous (it is:
    /// ordering is pure computation).
    ///
    /// A poisoned lock degrades to an empty map, which the caller treats like
    /// "no snapshots yet" — ordering falls back to stored order.
    pub fn with_snapshots<Output>(
        &self,
        read: impl FnOnce(&HashMap<i64, KeyQuota>) -> Output,
    ) -> Output {
        match self.inner.read() {
            Ok(guard) => read(&guard.quotas),
            Err(_) => {
                tracing::warn!("smart cache lock poisoned on read; dispatching without quota data");
                read(&HashMap::new())
            }
        }
    }
}
