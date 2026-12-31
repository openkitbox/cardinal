use jiff::{SignedDuration, Timestamp};

use super::*;

fn ts(rfc3339: &str) -> Timestamp {
    rfc3339.parse().expect("valid RFC3339 test timestamp")
}

#[test]
fn watermark_none_falls_back_to_raw() {
    let since = ts("2026-12-30T00:00:00Z");
    let until = ts("2026-12-31T12:00:00Z");
    let (plan, left, right) = source_plan(since, until, None);
    assert_eq!(plan, SourcePlan::Raw);
    assert_eq!(left, since);
    assert_eq!(right, until);
}

#[test]
fn watermark_lagging_behind_until_covers_gap_in_raw_right() {
    let since = ts("2026-12-31T10:15:00Z");
    let until = ts("2026-12-31T13:00:00Z");
    let watermark = ts("2026-12-31T12:00:00Z");

    let (plan, left, right) = source_plan(since, until, Some(watermark));
    assert_eq!(
        plan,
        SourcePlan::Split {
            raw_left: true,
            cagg: true,
            raw_right: true,
        }
    );
    assert_eq!(left, ts("2026-12-31T11:00:00Z"));
    assert_eq!(right, ts("2026-12-31T12:00:00Z"));
}

#[test]
fn sub_hour_watermark_floors_cagg_end_to_whole_utc_hour() {
    let since = ts("2026-12-31T10:00:00Z");
    let until = ts("2026-12-31T13:00:00Z");
    let watermark = ts("2026-12-31T11:45:30Z");

    let (plan, left, right) = source_plan(since, until, Some(watermark));
    assert_eq!(
        plan,
        SourcePlan::Split {
            raw_left: false,
            cagg: true,
            raw_right: true,
        }
    );
    assert_eq!(left, ts("2026-12-31T10:00:00Z"));
    assert_eq!(right, ts("2026-12-31T11:00:00Z"));
}

#[test]
fn watermark_at_or_beyond_until_uses_cagg_only_on_hour_boundaries() {
    let since = ts("2026-12-31T10:00:00Z");
    let until = ts("2026-12-31T12:00:00Z");

    for watermark in [ts("2026-12-31T12:00:00Z"), ts("2026-12-31T15:00:00Z")] {
        let (plan, left, right) = source_plan(since, until, Some(watermark));
        assert_eq!(
            plan,
            SourcePlan::Split {
                raw_left: false,
                cagg: true,
                raw_right: false,
            }
        );
        assert_eq!(left, since);
        assert_eq!(right, until);
    }
}

#[test]
fn watermark_at_or_before_left_end_falls_back_to_raw() {
    let since = ts("2026-12-31T10:30:00Z");
    let until = ts("2026-12-31T13:30:00Z");

    for watermark in [ts("2026-12-31T09:00:00Z"), ts("2026-12-31T11:00:00Z")] {
        let (plan, left, right) = source_plan(since, until, Some(watermark));
        assert_eq!(plan, SourcePlan::Raw);
        assert_eq!(left, since);
        assert_eq!(right, until);
    }
}

#[test]
fn inverted_or_empty_window_returns_raw() {
    let point = ts("2026-12-31T12:00:00Z");
    let earlier = ts("2026-12-31T10:00:00Z");
    let watermark = ts("2026-12-31T14:00:00Z");

    assert_eq!(
        source_plan(point, point, Some(watermark)),
        (SourcePlan::Raw, point, point)
    );
    assert_eq!(
        source_plan(point, earlier, Some(watermark)),
        (SourcePlan::Raw, point, earlier)
    );
}

#[test]
fn can_use_cagg_trend_rejects_non_whole_hour_offsets() {
    assert!(can_use_cagg_trend(SignedDuration::ZERO));
    assert!(can_use_cagg_trend(SignedDuration::from_hours(8)));
    assert!(can_use_cagg_trend(SignedDuration::from_hours(-5)));
    assert!(!can_use_cagg_trend(SignedDuration::from_mins(330))); // UTC+05:30
    assert!(!can_use_cagg_trend(SignedDuration::from_mins(-210))); // UTC-03:30
    assert!(!can_use_cagg_trend(SignedDuration::from_mins(345))); // UTC+05:45
}

#[test]
fn daily_source_handles_missing_and_present_watermark() {
    let (raw_sql, raw_bind) = daily_source(None);
    assert!(raw_bind.is_none());
    assert!(!raw_sql.contains("gateway_usage_hourly"));
    assert!(!raw_sql.contains("$4"));

    let wm = ts("2026-12-31T12:34:56Z");
    let (split_sql, split_bind) = daily_source(Some(wm));
    assert_eq!(split_bind, Some(ts("2026-12-31T12:00:00Z")));
    assert!(split_sql.contains("gateway_usage_hourly"));
    assert!(split_sql.contains("LEAST("));
    assert!(split_sql.contains("$4::timestamptz"));
}
