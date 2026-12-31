use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use super::*;

fn sample_principal(key_id: i64, user_id: i64, enabled: bool, balance_microus: i64) -> Principal {
    Principal {
        key_id,
        key_label: format!("key-{key_id}"),
        key_enabled: enabled,
        key_expires_at: None,
        key_quota_microus: None,
        key_spent_microus: 0,
        user_id,
        login: format!("user-{user_id}"),
        user_enabled: enabled,
        group_id: 1,
        group_rate_bp: 10_000,
        user_rate_bp: None,
        balance_microus,
        max_concurrent: 4,
        group_route_aliases: None,
        user_route_aliases: None,
        key_route_aliases: None,
    }
}

#[tokio::test]
async fn cache_hit_avoids_requery() {
    let cache = PrincipalCache::with_limits(Duration::from_secs(30), 16);
    let loads = Arc::new(AtomicUsize::new(0));

    let first = {
        let loads = Arc::clone(&loads);
        cache
            .authenticate_with("sk-hit", || async move {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(Some(sample_principal(10, 100, true, 5_000)))
            })
            .await
            .expect("first load succeeds")
            .expect("principal present")
    };
    let second = {
        let loads = Arc::clone(&loads);
        cache
            .authenticate_with("sk-hit", || async move {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(Some(sample_principal(10, 100, true, 9_999)))
            })
            .await
            .expect("second load succeeds")
            .expect("principal present")
    };

    assert_eq!(loads.load(Ordering::SeqCst), 1, "cache hit must not reload");
    assert!(
        Arc::ptr_eq(&first, &second),
        "cache hit should return the shared Arc<Principal>"
    );
    assert_eq!(second.balance_microus, 5_000);
}

#[tokio::test]
async fn misses_and_errors_are_never_cached() {
    let cache = PrincipalCache::with_limits(Duration::from_secs(30), 16);
    let loads = Arc::new(AtomicUsize::new(0));

    for _ in 0..3 {
        let loads = Arc::clone(&loads);
        let found = cache
            .authenticate_with("sk-missing", || async move {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            })
            .await
            .expect("miss succeeds");
        assert!(found.is_none(), "missing key must return None");
    }
    assert_eq!(
        loads.load(Ordering::SeqCst),
        3,
        "Ok(None) must never be cached"
    );
    assert_eq!(
        cache.inner.entries.len(),
        0,
        "misses must not consume cache capacity"
    );

    for _ in 0..2 {
        let loads = Arc::clone(&loads);
        let result = cache
            .authenticate_with("sk-error", || async move {
                loads.fetch_add(1, Ordering::SeqCst);
                Err(anyhow::anyhow!("transient db error"))
            })
            .await;
        assert!(result.is_err(), "DB error must propagate fail-closed");
    }
    assert_eq!(
        loads.load(Ordering::SeqCst),
        5,
        "Err(_) must never be cached"
    );
    assert_eq!(cache.inner.entries.len(), 0);
}

#[tokio::test]
async fn ttl_expiry_reloads_from_loader() {
    let ttl = Duration::from_millis(25);
    let cache = PrincipalCache::with_limits(ttl, 16);
    let loads = Arc::new(AtomicUsize::new(0));

    let inserted_at = Instant::now();
    let first = {
        let loads = Arc::clone(&loads);
        cache
            .authenticate_with("sk-ttl", || async move {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(Some(sample_principal(1, 1, true, 100)))
            })
            .await
            .expect("initial load")
            .expect("principal")
    };
    assert_eq!(first.balance_microus, 100);

    // Wait until the monotonic clock passes the entry's expiry deadline.
    let deadline = inserted_at + ttl + Duration::from_millis(5);
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let reloaded = {
        let loads = Arc::clone(&loads);
        cache
            .authenticate_with("sk-ttl", || async move {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(Some(sample_principal(1, 1, true, 200)))
            })
            .await
            .expect("reloaded")
            .expect("principal")
    };
    assert_eq!(
        loads.load(Ordering::SeqCst),
        2,
        "expired entry must reload from source"
    );
    assert_eq!(reloaded.balance_microus, 200);
}

#[tokio::test]
async fn invalidation_methods_evict_matching_entries_immediately() {
    let cache = PrincipalCache::with_limits(Duration::from_secs(30), 16);

    for (key, key_id, user_id) in [
        ("sk-u1-k1", 1, 10),
        ("sk-u1-k2", 2, 10),
        ("sk-u2-k3", 3, 20),
        ("sk-u3-k4", 4, 30),
    ] {
        cache
            .authenticate_with(key, || async move {
                Ok(Some(sample_principal(key_id, user_id, true, 1_000)))
            })
            .await
            .expect("populate")
            .expect("principal");
    }
    assert_eq!(cache.inner.entries.len(), 4);

    // invalidate_key removes only key 1.
    cache.invalidate_key(1);
    assert_eq!(cache.inner.entries.len(), 3);
    assert!(cache.inner.entries.get("sk-u1-k1").is_none());
    assert!(cache.inner.entries.get("sk-u1-k2").is_some());

    // Re-populate key 1, then invalidate_user(10) removes both keys for user 10.
    cache
        .authenticate_with("sk-u1-k1", || async {
            Ok(Some(sample_principal(1, 10, true, 1_000)))
        })
        .await
        .expect("repopulate");
    cache.invalidate_user(10);
    assert_eq!(cache.inner.entries.len(), 2);
    assert!(cache.inner.entries.get("sk-u1-k1").is_none());
    assert!(cache.inner.entries.get("sk-u1-k2").is_none());
    assert!(cache.inner.entries.get("sk-u2-k3").is_some());
    assert!(cache.inner.entries.get("sk-u3-k4").is_some());

    // invalidate_all clears everything remaining.
    cache.invalidate_all();
    assert_eq!(cache.inner.entries.len(), 0);
}

#[tokio::test]
async fn capacity_cap_prunes_expired_first_then_evicts_oldest() {
    let cache = PrincipalCache::with_limits(Duration::from_secs(60), 2);
    let now = Instant::now();

    // Seed one already-expired entry and one fresh entry.
    cache.inner.entries.insert(
        "sk-expired".to_owned(),
        CacheEntry {
            principal: Arc::new(sample_principal(1, 1, true, 1)),
            expires_at: now - Duration::from_secs(1),
        },
    );
    cache.inner.entries.insert(
        "sk-fresh-older".to_owned(),
        CacheEntry {
            principal: Arc::new(sample_principal(2, 2, true, 2)),
            expires_at: now + Duration::from_secs(10),
        },
    );

    // Inserting a new entry at capacity must prune the expired entry and keep
    // the fresh one.
    cache
        .authenticate_with("sk-fresh-newer", || async {
            Ok(Some(sample_principal(3, 3, true, 3)))
        })
        .await
        .expect("insert third");
    assert_eq!(cache.inner.entries.len(), 2);
    assert!(
        cache.inner.entries.get("sk-expired").is_none(),
        "expired entry should be pruned first"
    );
    assert!(
        cache.inner.entries.get("sk-fresh-older").is_some(),
        "fresh entry should survive when an expired entry frees capacity"
    );
    assert!(cache.inner.entries.get("sk-fresh-newer").is_some());

    // Both entries are now fresh; inserting another must evict the oldest
    // `expires_at` (`sk-fresh-older`).
    cache
        .authenticate_with("sk-newest", || async {
            Ok(Some(sample_principal(4, 4, true, 4)))
        })
        .await
        .expect("insert fourth");
    assert_eq!(cache.inner.entries.len(), 2);
    assert!(
        cache.inner.entries.get("sk-fresh-older").is_none(),
        "oldest expires_at entry must be evicted when full of live entries"
    );
    assert!(cache.inner.entries.get("sk-fresh-newer").is_some());
    assert!(cache.inner.entries.get("sk-newest").is_some());
}

#[tokio::test]
async fn inflight_invalidation_epoch_prevents_stale_repopulation() {
    let cache = PrincipalCache::with_limits(Duration::from_secs(60), 16);
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let reader_cache = cache.clone();
    let reader_entered = Arc::clone(&entered);
    let reader_release = Arc::clone(&release);
    let reader = tokio::spawn(async move {
        reader_cache
            .authenticate_with("sk-race", || async move {
                // Signal that the slow DB read is in flight with the old epoch.
                reader_entered.notify_one();
                reader_release.notified().await;
                Ok(Some(sample_principal(7, 70, true, 5_000)))
            })
            .await
    });

    // Wait until the DB query has captured `epoch_before`.
    entered.notified().await;

    // Concurrent admin write disables the key and invalidates it while the
    // slow DB read is still in flight.
    cache.invalidate_key(7);
    release.notify_one();

    let returned = reader
        .await
        .expect("reader task did not panic")
        .expect("reader returned Ok")
        .expect("reader returned pre-write principal");
    assert!(returned.key_enabled);

    // The stale pre-invalidation snapshot MUST NOT have been inserted.
    assert!(
        cache.inner.entries.get("sk-race").is_none(),
        "stale principal from pre-invalidation DB load must not repopulate the cache"
    );

    // Next request must reload the fresh post-disable snapshot.
    let fresh = cache
        .authenticate_with("sk-race", || async {
            Ok(Some(sample_principal(7, 70, false, 5_000)))
        })
        .await
        .expect("fresh load")
        .expect("principal");
    assert!(!fresh.key_enabled, "fresh post-disable state must be seen");
}

#[tokio::test]
async fn inflight_invalidate_user_and_all_prevent_stale_repopulation() {
    for mode in ["user", "all"] {
        let cache = PrincipalCache::with_limits(Duration::from_secs(60), 16);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let reader_cache = cache.clone();
        let reader_entered = Arc::clone(&entered);
        let reader_release = Arc::clone(&release);
        let reader = tokio::spawn(async move {
            reader_cache
                .authenticate_with("sk-race-u", || async move {
                    reader_entered.notify_one();
                    reader_release.notified().await;
                    Ok(Some(sample_principal(9, 90, true, 1_000)))
                })
                .await
        });

        entered.notified().await;
        match mode {
            "user" => cache.invalidate_user(90),
            _ => cache.invalidate_all(),
        }
        release.notify_one();

        let _ = reader
            .await
            .expect("reader joined")
            .expect("reader succeeded");
        assert!(
            cache.inner.entries.get("sk-race-u").is_none(),
            "in-flight {mode} invalidation must block stale cache insert"
        );
    }
}

#[tokio::test]
async fn zero_ttl_and_zero_capacity_never_store_entries() {
    let zero_ttl = PrincipalCache::with_limits(Duration::ZERO, 16);
    let found = zero_ttl
        .authenticate_with("sk-zero-ttl", || async {
            Ok(Some(sample_principal(1, 1, true, 100)))
        })
        .await
        .expect("zero ttl lookup")
        .expect("principal present");
    assert_eq!(found.key_id, 1);
    assert_eq!(zero_ttl.inner.entries.len(), 0);

    let zero_cap = PrincipalCache::with_limits(Duration::from_secs(60), 0);
    let found = zero_cap
        .authenticate_with("sk-zero-cap", || async {
            Ok(Some(sample_principal(2, 2, true, 200)))
        })
        .await
        .expect("zero cap lookup")
        .expect("principal present");
    assert_eq!(found.key_id, 2);
    assert_eq!(zero_cap.inner.entries.len(), 0);
}
