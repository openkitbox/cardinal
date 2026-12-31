use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

fn test_client_key(index: u16) -> ClientKey {
    ClientKey {
        scheme: "https".to_owned(),
        host: format!("upstream-{index}.example.com"),
        port: 443,
        pinned: vec![IpAddr::V4(Ipv4Addr::new(
            1,
            1,
            (index >> 8) as u8,
            index as u8,
        ))],
        http: Http::H1,
        dns: Dns::Overseas,
        proxy_identity: None,
    }
}

fn test_verified_key(index: u16) -> VerifiedDestKey {
    VerifiedDestKey {
        scheme: Scheme::Https,
        host: format!("host-{index}.example.com"),
        port: 443,
        dns: Dns::Overseas,
        allow_plaintext_loopback: false,
        allow_private_destinations: false,
    }
}

fn test_destination(index: u16) -> Destination {
    let address = IpAddr::V4(Ipv4Addr::new(1, 1, (index >> 8) as u8, index as u8));
    Destination {
        host: format!("host-{index}.example.com"),
        port: 443,
        address,
        addresses: vec![address],
    }
}

#[test]
fn client_key_normalizes_reordered_and_duplicate_ips() {
    let v4_a = IpAddr::V4(Ipv4Addr::new(104, 21, 1, 1));
    let v4_b = IpAddr::V4(Ipv4Addr::new(172, 67, 1, 1));
    let v6_a = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x3030, 0, 0, 0, 0, 1));
    let v6_b = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x3031, 0, 0, 0, 0, 2));

    let first = Destination {
        host: "api.openkodo.ai".to_owned(),
        port: 443,
        address: v6_b,
        addresses: vec![v6_b, v4_b, v4_a, v6_a, v4_a, v6_b],
    };
    let second = Destination {
        host: "api.openkodo.ai".to_owned(),
        port: 443,
        address: v4_a,
        addresses: vec![v4_a, v6_a, v4_b, v6_b],
    };

    let key_first = build_client_key("https", &first, Http::H1, Dns::Overseas, None);
    let key_second = build_client_key("https", &second, Http::H1, Dns::Overseas, None);

    assert_eq!(
        key_first, key_second,
        "reordered and duplicate IP lists must map to the same ClientKey"
    );
    assert_eq!(
        key_first.pinned,
        vec![v4_a, v4_b, v6_a, v6_b],
        "ClientKey pinned addresses must be sorted and deduplicated"
    );
}

#[tokio::test]
async fn client_for_reuses_pooled_client_across_reordered_ips() {
    let transport = Transport::new(Limits::default()).expect("transport should build");
    let v4_a = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let v4_b = IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1));
    let v6_a = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));

    let dest_a = Destination {
        host: "api.example.com".to_owned(),
        port: 443,
        address: v6_a,
        addresses: vec![v6_a, v4_a, v4_b, v4_a],
    };
    let dest_b = Destination {
        host: "api.example.com".to_owned(),
        port: 443,
        address: v4_b,
        addresses: vec![v4_b, v4_a, v6_a],
    };

    let _client_a = transport
        .client_for(
            "https://api.example.com/v1/chat/completions",
            &dest_a,
            Http::H1,
            Dns::Overseas,
            None,
        )
        .await
        .expect("first client build should succeed");
    let _client_b = transport
        .client_for(
            "https://api.example.com/v1/chat/completions",
            &dest_b,
            Http::H1,
            Dns::Overseas,
            None,
        )
        .await
        .expect("second client lookup should hit pool");

    let pool_len = transport.clients_lock().len();
    assert_eq!(
        pool_len, 1,
        "reordered IP sets for the same host must reuse the single pooled client, got {pool_len}"
    );
}

#[test]
fn client_pool_evicts_least_recently_used_and_preserves_hot_entries() {
    let mut pool = ClientPool::new();
    let base = Instant::now();

    for i in 0..MAX_POOLED_CLIENTS {
        let client = reqwest::Client::new();
        let _ = insert_pooled_client(
            &mut pool,
            test_client_key(i as u16),
            client,
            base + Duration::from_secs(i as u64),
        );
    }
    assert_eq!(pool.len(), MAX_POOLED_CLIENTS);

    // Touch entry 0 so it becomes the hottest entry; entry 1 is now the oldest.
    let hot_key = test_client_key(0);
    let hit = get_pooled_client(&mut pool, &hot_key, base + Duration::from_secs(100));
    assert!(
        hit.is_some(),
        "hot entry 0 must exist before capacity eviction"
    );

    let new_key = test_client_key(MAX_POOLED_CLIENTS as u16);
    let _ = insert_pooled_client(
        &mut pool,
        new_key.clone(),
        reqwest::Client::new(),
        base + Duration::from_secs(101),
    );

    assert_eq!(
        pool.len(),
        MAX_POOLED_CLIENTS,
        "pool must stay at capacity instead of clearing all entries"
    );
    assert!(
        !pool.contains_key(&test_client_key(1)),
        "least-recently-used entry 1 must be evicted"
    );
    assert!(
        pool.contains_key(&hot_key),
        "recently accessed hot entry 0 must be preserved"
    );
    assert!(
        pool.contains_key(&new_key),
        "newly inserted entry must be present"
    );
    for i in 2..MAX_POOLED_CLIENTS {
        assert!(
            pool.contains_key(&test_client_key(i as u16)),
            "warm entry {i} must not be wiped on single-entry eviction"
        );
    }
}

#[tokio::test]
async fn validate_destination_rejects_ssrf_and_invalid_urls_without_caching() {
    let transport = Transport::new(Limits::default()).expect("transport should build");
    let rejected_urls = [
        // Private / loopback / link-local / ULA literal IPs
        "https://10.0.0.1/v1/chat/completions",
        "https://127.0.0.1/v1/chat/completions",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/v1/chat/completions",
        "https://[fc00::1]/v1/chat/completions",
        // Non-443 port
        "https://1.1.1.1:8443/v1/chat/completions",
        // Userinfo in URL
        "https://user:pass@1.1.1.1/v1/chat/completions",
        "https://user@1.1.1.1/v1/chat/completions",
        // Plaintext HTTP to public host
        "http://1.1.1.1/v1/chat/completions",
        // Control characters in path
        "https://1.1.1.1/v1/chat\r\n/completions",
        "https://1.1.1.1/v1/chat\x00/completions",
        "https://1.1.1.1/v1/chat\x7f/completions",
    ];

    for url in rejected_urls {
        let cached_result = transport
            .validate_destination_cached(url, Dns::Overseas)
            .await;
        assert_eq!(
            cached_result,
            Err(TransportError::Connect),
            "validate_destination_cached must fail closed for {url:?}"
        );
    }

    assert!(
        transport.verified_destinations_lock().is_empty(),
        "rejected destinations must never be cached"
    );
}

#[tokio::test]
async fn validate_destination_cached_enforces_url_checks_even_when_host_is_cached() {
    let transport = Transport::new(Limits::default()).expect("transport should build");
    let valid = transport
        .validate_destination_cached("https://1.1.1.1/v1/chat/completions", Dns::Overseas)
        .await
        .expect("public literal IP over https:443 must succeed");
    assert_eq!(valid.addresses, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert_eq!(transport.verified_destinations_lock().len(), 1);

    let bypass_attempts = [
        "https://user:pass@1.1.1.1/v1/chat/completions",
        "https://1.1.1.1:8443/v1/chat/completions",
        "http://1.1.1.1/v1/chat/completions",
        "https://1.1.1.1/v1/chat\r\n/completions",
        "https://1.1.1.1/v1/chat\x00/completions",
    ];
    for url in bypass_attempts {
        let result = transport
            .validate_destination_cached(url, Dns::Overseas)
            .await;
        assert_eq!(
            result,
            Err(TransportError::Connect),
            "cached host must not bypass per-request URL validation for {url:?}"
        );
    }
}

#[tokio::test]
async fn validate_destination_cached_caches_public_ip_and_expires_after_ttl() {
    let transport = Transport::new(Limits::default()).expect("transport should build");
    let t0 = Instant::now();

    let first = transport
        .validate_destination_cached_at("https://1.1.1.1/v1/chat/completions", Dns::Overseas, t0)
        .await
        .expect("public IP literal should validate");
    assert_eq!(first.host, "1.1.1.1");
    assert_eq!(first.port, 443);
    assert_eq!(first.addresses, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);

    let key = VerifiedDestKey {
        scheme: Scheme::Https,
        host: "1.1.1.1".to_owned(),
        port: 443,
        dns: Dns::Overseas,
        allow_plaintext_loopback: false,
        allow_private_destinations: false,
    };

    // Before TTL boundary: cache hit.
    {
        let mut cache = transport.verified_destinations_lock();
        let before_expiry =
            get_verified_destination(&mut cache, &key, t0 + Duration::from_secs(29));
        assert_eq!(before_expiry, Some(first.clone()));
    }

    // At TTL boundary (30s): expired and evicted fail-closed.
    {
        let mut cache = transport.verified_destinations_lock();
        let at_expiry = get_verified_destination(&mut cache, &key, t0 + VERIFIED_DESTINATION_TTL);
        assert_eq!(
            at_expiry, None,
            "verified destination must expire at TTL boundary"
        );
        assert!(
            cache.is_empty(),
            "expired entry must be removed from cache on lookup"
        );
    }

    // Re-validating after expiry re-populates with a fresh TTL.
    let t1 = t0 + VERIFIED_DESTINATION_TTL;
    let refreshed = transport
        .validate_destination_cached_at("https://1.1.1.1/v1/chat/completions", Dns::Overseas, t1)
        .await
        .expect("re-validation after expiry should succeed");
    assert_eq!(refreshed, first);
    {
        let cache = transport.verified_destinations_lock();
        let (_, expires_at) = cache.get(&key).expect("refreshed entry must be cached");
        assert_eq!(*expires_at, t1 + VERIFIED_DESTINATION_TTL);
    }
}

#[test]
fn verify_resolved_addresses_rejects_empty_and_mixed_private_answers() {
    let empty = verify_resolved_addresses(
        Scheme::Https,
        "api.example.com".to_owned(),
        443,
        Vec::new(),
        false,
        false,
    );
    assert_eq!(empty, Err(TransportError::Connect));

    let mixed = verify_resolved_addresses(
        Scheme::Https,
        "api.example.com".to_owned(),
        443,
        vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        false,
        false,
    );
    assert_eq!(
        mixed,
        Err(TransportError::Connect),
        "a single private answer in a multi-IP set must reject the entire host"
    );

    let normalized = verify_resolved_addresses(
        Scheme::Https,
        "api.example.com".to_owned(),
        443,
        vec![
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ],
        false,
        false,
    )
    .expect("all-public IP list must validate");
    assert_eq!(
        normalized.addresses,
        vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ]
    );
    assert_eq!(normalized.address, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
}

#[tokio::test]
async fn verified_destination_cache_isolates_http_loopback_from_https() {
    let limits = Limits {
        allow_plaintext_loopback: true,
        ..Limits::default()
    };
    let transport = Transport::new(limits).expect("transport should build");

    let http_dest = transport
        .validate_destination_cached("http://127.0.0.1:443/v1/chat/completions", Dns::Overseas)
        .await
        .expect("plaintext loopback http should be allowed when configured");
    assert_eq!(http_dest.addresses, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    // Same host and port over HTTPS must NOT hit the HTTP loopback cache entry
    // and must be rejected because 127.0.0.1 is not global unicast.
    let https_result = transport
        .validate_destination_cached("https://127.0.0.1:443/v1/chat/completions", Dns::Overseas)
        .await;
    assert_eq!(
        https_result,
        Err(TransportError::Connect),
        "cached http loopback entry must never satisfy https destination check"
    );
}

#[test]
fn verified_destination_cache_evicts_expired_first_then_oldest_at_capacity() {
    let mut cache = VerifiedDestCache::new();
    let base = Instant::now();

    // Fill 256 entries: first 4 inserted at `base`, remaining 252 at `base + 10s`.
    for i in 0..MAX_VERIFIED_DESTINATIONS {
        let inserted_at = if i < 4 {
            base
        } else {
            base + Duration::from_secs(10)
        };
        insert_verified_destination(
            &mut cache,
            test_verified_key(i as u16),
            test_destination(i as u16),
            inserted_at,
        );
    }
    assert_eq!(cache.len(), MAX_VERIFIED_DESTINATIONS);

    // At base + 31s, the first 4 entries are expired (expires_at == base + 30s)
    // while entries 4..256 are still live (expires_at == base + 40s).
    let after_first_expiry = base + Duration::from_secs(31);
    let new_key_a = test_verified_key(1000);
    insert_verified_destination(
        &mut cache,
        new_key_a.clone(),
        test_destination(1000),
        after_first_expiry,
    );
    assert_eq!(
        cache.len(),
        MAX_VERIFIED_DESTINATIONS - 4 + 1,
        "expired entries must be purged first when capacity is reached"
    );
    for i in 0..4 {
        assert!(!cache.contains_key(&test_verified_key(i as u16)));
    }
    assert!(cache.contains_key(&new_key_a));

    // Refill back to 256 with all entries live, making entry 4 the oldest live entry.
    for i in 1001..1004 {
        insert_verified_destination(
            &mut cache,
            test_verified_key(i),
            test_destination(i),
            after_first_expiry + Duration::from_secs(1),
        );
    }
    assert_eq!(cache.len(), MAX_VERIFIED_DESTINATIONS);

    // Insert one more while all entries are still live (at base + 33s < base + 40s):
    // must evict only one oldest entry (one of the base+10s cohort), keeping len == 256.
    let new_key_b = test_verified_key(2000);
    insert_verified_destination(
        &mut cache,
        new_key_b.clone(),
        test_destination(2000),
        base + Duration::from_secs(33),
    );
    assert_eq!(cache.len(), MAX_VERIFIED_DESTINATIONS);
    assert!(cache.contains_key(&new_key_a));
    assert!(cache.contains_key(&new_key_b));
}
