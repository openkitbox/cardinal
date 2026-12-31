use jiff::{SignedDuration, Timestamp};

use super::{
    CooldownPolicy, Failure, MAX_QUOTA_REST, MAX_TRUSTED_QUOTA_REST, QuotaResetSource,
    RateLimitKind,
};

fn sample_failures(now: Timestamp) -> [Failure; 10] {
    [
        Failure::Credit,
        Failure::Quota {
            reset_until: None,
            source: QuotaResetSource::Body,
        },
        Failure::Quota {
            reset_until: Some(now + SignedDuration::from_hours(2)),
            source: QuotaResetSource::Body,
        },
        Failure::Quota {
            reset_until: Some(now + SignedDuration::from_hours(24 * 10)),
            source: QuotaResetSource::TrustedStatus,
        },
        Failure::Rate {
            retry_after: None,
            kind: RateLimitKind::Generic,
        },
        Failure::Rate {
            retry_after: None,
            kind: RateLimitKind::Concurrency,
        },
        Failure::Rate {
            retry_after: Some(SignedDuration::from_secs(45)),
            kind: RateLimitKind::Generic,
        },
        Failure::Unserved,
        Failure::Blameless,
        Failure::Request,
    ]
}

#[test]
fn transferable_excludes_only_request_faults() {
    let now = Timestamp::UNIX_EPOCH;
    for failure in sample_failures(now) {
        let expected = !matches!(failure, Failure::Request);
        assert_eq!(
            failure.transferable(),
            expected,
            "unexpected transferability for {failure:?}"
        );
    }
    assert!(
        Failure::Other.transferable(),
        "Other failures must be transferable"
    );
}

#[test]
fn in_place_retries_under_normal_and_ignore_errors() {
    let now = Timestamp::UNIX_EPOCH;
    for is_last in [false, true] {
        for policy in [CooldownPolicy::Normal, CooldownPolicy::IgnoreErrors] {
            for failure in sample_failures(now) {
                let expected = match (failure, policy) {
                    (Failure::Rate { .. }, CooldownPolicy::IgnoreErrors) => 3,
                    _ => 0,
                };
                assert_eq!(
                    failure.in_place_retries(is_last, policy),
                    expected,
                    "unexpected in_place_retries for {failure:?} (is_last={is_last}, policy={policy:?})"
                );
            }
            let expected_other = if is_last { 2 } else { 0 };
            assert_eq!(
                Failure::Other.in_place_retries(is_last, policy),
                expected_other,
                "Other retries only on last candidate (is_last={is_last}, policy={policy:?})"
            );
        }
    }
}

#[test]
fn advances_consecutive_streak_only_for_normal_other() {
    let now = Timestamp::UNIX_EPOCH;
    for policy in [CooldownPolicy::Normal, CooldownPolicy::IgnoreErrors] {
        for failure in sample_failures(now) {
            assert!(
                !failure.advances_consecutive_streak(policy),
                "non-Other failure {failure:?} must not advance consecutive streak under {policy:?}"
            );
        }
    }
    assert!(
        Failure::Other.advances_consecutive_streak(CooldownPolicy::Normal),
        "Normal Other must advance consecutive streak"
    );
    assert!(
        !Failure::Other.advances_consecutive_streak(CooldownPolicy::IgnoreErrors),
        "IgnoreErrors Other must not advance consecutive streak"
    );
}

#[test]
fn advances_rate_streak_only_for_normal_unrested_rate() {
    let now = Timestamp::UNIX_EPOCH;
    for policy in [CooldownPolicy::Normal, CooldownPolicy::IgnoreErrors] {
        for has_active_rest in [false, true] {
            for failure in sample_failures(now) {
                let expected = matches!(failure, Failure::Rate { .. })
                    && policy == CooldownPolicy::Normal
                    && !has_active_rest;
                assert_eq!(
                    failure.advances_rate_streak(policy, has_active_rest),
                    expected,
                    "unexpected advances_rate_streak for {failure:?} (policy={policy:?}, has_active_rest={has_active_rest})"
                );
            }
            assert!(
                !Failure::Other.advances_rate_streak(policy, has_active_rest),
                "Other must not advance rate streak"
            );
        }
    }
}

#[test]
fn may_extend_active_rest_blocks_only_normal_default_rate_backoff() {
    let now = Timestamp::UNIX_EPOCH;
    for policy in [CooldownPolicy::Normal, CooldownPolicy::IgnoreErrors] {
        for failure in sample_failures(now) {
            let expected = !matches!(
                (failure, policy),
                (
                    Failure::Rate {
                        retry_after: None,
                        ..
                    },
                    CooldownPolicy::Normal
                )
            );
            assert_eq!(
                failure.may_extend_active_rest(policy),
                expected,
                "unexpected may_extend_active_rest for {failure:?} under {policy:?}"
            );
        }
        assert!(
            Failure::Other.may_extend_active_rest(policy),
            "Other may extend active rest under {policy:?}"
        );
    }
}

#[test]
fn rest_duration_is_always_none_when_ignoring_errors() {
    let now = Timestamp::UNIX_EPOCH + SignedDuration::from_hours(100);
    for failure in sample_failures(now) {
        assert_eq!(
            failure.rest_duration(CooldownPolicy::IgnoreErrors, 3, 4, now),
            None,
            "IgnoreErrors must suppress cooldown for {failure:?}"
        );
    }
    assert_eq!(
        Failure::Other.rest_duration(CooldownPolicy::IgnoreErrors, 3, 4, now),
        None,
        "IgnoreErrors must suppress cooldown for Other"
    );
}

#[test]
fn rest_duration_normal_preserves_every_variant_schedule() {
    let now = Timestamp::UNIX_EPOCH + SignedDuration::from_hours(100);
    let normal = CooldownPolicy::Normal;

    assert_eq!(
        Failure::Credit.rest_duration(normal, 1, 1, now),
        Some(SignedDuration::from_mins(30)),
        "Credit rests 30min"
    );
    assert_eq!(
        Failure::Unserved.rest_duration(normal, 1, 1, now),
        Some(SignedDuration::from_mins(15)),
        "Unserved rests 15min"
    );
    assert_eq!(
        Failure::Blameless.rest_duration(normal, 1, 1, now),
        None,
        "Blameless never rests"
    );
    assert_eq!(
        Failure::Request.rest_duration(normal, 1, 1, now),
        None,
        "Request never rests"
    );

    // Quota: None or past timestamp falls back to 15min; future respects provenance cap.
    assert_eq!(
        Failure::Quota {
            reset_until: None,
            source: QuotaResetSource::Body,
        }
        .rest_duration(normal, 1, 1, now),
        Some(SignedDuration::from_mins(15)),
        "Quota without reset_until rests 15min"
    );
    assert_eq!(
        Failure::Quota {
            reset_until: Some(now - SignedDuration::from_secs(10)),
            source: QuotaResetSource::Body,
        }
        .rest_duration(normal, 1, 1, now),
        Some(SignedDuration::from_mins(15)),
        "Quota with past reset_until rests 15min"
    );
    assert_eq!(
        Failure::Quota {
            reset_until: Some(now + SignedDuration::from_hours(2)),
            source: QuotaResetSource::Body,
        }
        .rest_duration(normal, 1, 1, now),
        Some(SignedDuration::from_hours(2)),
        "Quota body reset within cap uses exact delta"
    );
    assert_eq!(
        Failure::Quota {
            reset_until: Some(now + MAX_QUOTA_REST + SignedDuration::from_hours(5)),
            source: QuotaResetSource::Body,
        }
        .rest_duration(normal, 1, 1, now),
        Some(MAX_QUOTA_REST),
        "Quota body reset caps at MAX_QUOTA_REST"
    );
    assert_eq!(
        Failure::Quota {
            reset_until: Some(now + MAX_QUOTA_REST + SignedDuration::from_hours(24)),
            source: QuotaResetSource::TrustedStatus,
        }
        .rest_duration(normal, 1, 1, now),
        Some(MAX_QUOTA_REST + SignedDuration::from_hours(24)),
        "TrustedStatus quota reset allows past body cap up to trusted cap"
    );
    assert_eq!(
        Failure::Quota {
            reset_until: Some(now + MAX_TRUSTED_QUOTA_REST + SignedDuration::from_hours(5)),
            source: QuotaResetSource::TrustedStatus,
        }
        .rest_duration(normal, 1, 1, now),
        Some(MAX_TRUSTED_QUOTA_REST),
        "TrustedStatus quota reset caps at MAX_TRUSTED_QUOTA_REST"
    );

    // Rate: explicit Retry-After capped at 30min; default backoff ladders.
    assert_eq!(
        Failure::Rate {
            retry_after: Some(SignedDuration::from_secs(45)),
            kind: RateLimitKind::Generic,
        }
        .rest_duration(normal, 1, 5, now),
        Some(SignedDuration::from_secs(45)),
        "explicit Retry-After within 30min is honored directly"
    );
    assert_eq!(
        Failure::Rate {
            retry_after: Some(SignedDuration::from_mins(90)),
            kind: RateLimitKind::Generic,
        }
        .rest_duration(normal, 1, 5, now),
        Some(SignedDuration::from_mins(30)),
        "explicit Retry-After caps at 30min"
    );
    assert_eq!(
        Failure::Rate {
            retry_after: None,
            kind: RateLimitKind::Generic,
        }
        .rest_duration(normal, 1, 1, now),
        Some(SignedDuration::from_secs(5)),
        "Generic rate backoff starts at 5s"
    );
    assert_eq!(
        Failure::Rate {
            retry_after: None,
            kind: RateLimitKind::Generic,
        }
        .rest_duration(normal, 1, 3, now),
        Some(SignedDuration::from_secs(20)),
        "Generic rate backoff doubles per streak"
    );
    assert_eq!(
        Failure::Rate {
            retry_after: None,
            kind: RateLimitKind::Generic,
        }
        .rest_duration(normal, 1, 10, now),
        Some(SignedDuration::from_secs(300)),
        "Generic rate backoff caps at 300s"
    );
    assert_eq!(
        Failure::Rate {
            retry_after: None,
            kind: RateLimitKind::Concurrency,
        }
        .rest_duration(normal, 1, 1, now),
        Some(SignedDuration::from_secs(2)),
        "Concurrency rate backoff starts at 2s"
    );
    assert_eq!(
        Failure::Rate {
            retry_after: None,
            kind: RateLimitKind::Concurrency,
        }
        .rest_duration(normal, 1, 10, now),
        Some(SignedDuration::from_secs(30)),
        "Concurrency rate backoff caps at 30s"
    );

    // Other: 1m, 2m, 4m, 8m, capped at 10m.
    for (streak, expected_mins) in [(1, 1), (2, 2), (3, 4), (4, 8), (5, 10)] {
        assert_eq!(
            Failure::Other.rest_duration(normal, streak, 1, now),
            Some(SignedDuration::from_mins(expected_mins)),
            "Other backoff at streak {streak} should be {expected_mins}min"
        );
    }
}
