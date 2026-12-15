//! Smart route ordering: quota progress-margin ordering over cardinal's
//! quota snapshots.
//!
//! Pure computation apart from the per-route round-robin cursor: no I/O, no
//! DB, no async. The dispatcher hands it the route's candidates in stored order
//! plus the keys' quota snapshots and gets back the dispatch order with a
//! per-candidate reason for the feed.
//!
//! The metric is the per-window **progress margin**: how far the window's time
//! progress is ahead of its quota usage, in percentage points.
//! - `start = resets_at - period_minutes` (a future reset without a positive
//!   `period_minutes` uses the historical 7-day default; a reset already in the
//!   past reads as a fresh 0 margin);
//! - `elapsed = clamp((now - start) / (resets_at - start), 0, 1)`;
//! - `used = clamp(used_pct / 100, 0, 1)`;
//! - `margin = (elapsed - used) * 100`.
//!
//! A key ranks by its tightest window (the min margin):
//! - margin > 0: quota use trails the window's clock, so the key can absorb
//!   more traffic;
//! - margin < 0: quota is burning faster than the window passes, so the key
//!   risks a hard mid-stream refusal and sinks behind the others.
//!
//! Deliberate choices:
//! - Every window of the key's snapshot counts (no model-scoped windows); the
//!   min over windows is the binding constraint.
//! - A window with no reset, non-finite usage (NaN/inf), or an
//!   unrepresentable start is ignored; a future reset missing or with a
//!   non-positive period uses the 7-day default instead of being ignored. A
//!   key whose every window is ignored is Unknown.
//! - A window whose reset has passed has renewed: it contributes a fresh 0
//!   margin (used = 0, elapsed = 0, regardless of its stored period or usage)
//!   until the next probe refreshes it.
//! - A key with no snapshot is Unknown: dispatched after every known key, in
//!   stored order.
//! - Known keys sort by margin descending. Keys within one percentage point of
//!   the best score form a near-tie band that rotates around the route's
//!   per-alias cursor, so near-equal accounts share traffic instead of a stable
//!   sort always picking the first. Outside the band strict margin order holds.
//!   A band below two candidates or a route without an alias does not consume a
//!   cursor tick (the stable stored order remains).
//! - A key with an exhausted window (`used_pct >= 100`) whose reset is still in
//!   the future is reported as 额度耗尽 and ranks last among known keys. The
//!   same verdict drives [`blocked_until`], which the dispatcher uses as
//!   candidate availability (expired resets are fresh and do not block).

use std::cmp::Ordering;
use std::collections::HashMap;

use jiff::{SignedDuration, Timestamp};

use super::candidates::Candidate;
use super::rotate::RotateCursors;
use crate::quota::{KeyQuota, QuotaWindow};

/// Near-tie band width in percentage points.
const TIE_BAND_POINTS: f64 = 1.0;
/// Reason for a key without a usable snapshot.
const UNKNOWN_REASON: &str = "未知额度";
/// Reason for a key whose allowance is exhausted until a future reset.
pub(super) const EXHAUSTED_REASON: &str = "额度耗尽";

/// Per-candidate Smart verdict: the human reason shown in the feed.
#[derive(Clone, Debug, PartialEq)]
pub struct SmartVerdict {
    /// The human reason (short Chinese — it renders inline in the live feed).
    pub reason: String,
}

/// Reorder ready candidates for a Smart route. Input order is the route's
/// stored order; output is the dispatch order, each candidate paired with
/// its verdict. Snapshot lookup is by the candidate's key id; a missing
/// entry reads as Unknown. Near-equal leading candidates rotate around the
/// per-alias cursor; a route without an alias keeps the stored order.
pub fn order(
    candidates: Vec<Candidate>,
    snapshots: &HashMap<i64, KeyQuota>,
    now: Timestamp,
    cursors: &RotateCursors,
    alias: Option<&str>,
) -> Vec<(Candidate, SmartVerdict)> {
    let ranked: Vec<(Candidate, SmartVerdict, Option<f64>)> = candidates
        .into_iter()
        .map(|candidate| {
            let (verdict, margin) = evaluate(snapshots.get(&candidate.key.id), now);
            (candidate, verdict, margin)
        })
        .collect();
    arrange(ranked, alias, cursors)
}

/// Sort scored entries (known by margin descending, Unknown last, stable
/// stored order on ties), rotate the near-tie leading band, and strip the
/// scores while keeping verdicts position-aligned.
fn arrange<T>(
    mut ranked: Vec<(T, SmartVerdict, Option<f64>)>,
    alias: Option<&str>,
    cursors: &RotateCursors,
) -> Vec<(T, SmartVerdict)> {
    ranked.sort_by(|(.., a), (.., b)| match (a, b) {
        (Some(x), Some(y)) => y.total_cmp(x),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    });
    spread_near_ties(&mut ranked, alias, cursors);
    ranked
        .into_iter()
        .map(|(item, verdict, _)| (item, verdict))
        .collect()
}

/// Rotate the leading known band whose scores are within
/// [`TIE_BAND_POINTS`] of the best score. A band below two candidates or a
/// route with no alias does not consume a cursor tick.
fn spread_near_ties<T>(
    ranked: &mut [(T, SmartVerdict, Option<f64>)],
    alias: Option<&str>,
    cursors: &RotateCursors,
) {
    let Some(alias) = alias else {
        return;
    };
    let Some(best) = ranked.first().and_then(|(.., margin)| *margin) else {
        return;
    };
    let band_len = ranked
        .iter()
        .take_while(|(.., margin)| margin.is_some_and(|score| best - score <= TIE_BAND_POINTS))
        .count();
    if band_len < 2 {
        return;
    }
    let start = cursors.next(alias) % band_len;
    ranked[..band_len].rotate_left(start);
}

/// The verdict reason per candidate, in the INPUT order — for the strategies
/// that keep the stored order (`Ordered`, `Rotate`) yet still report why a key
/// ranks where it does. Same evaluation as [`order`], no sorting, so the output
/// stays position-aligned with the caller's candidate list.
pub fn verdicts(
    candidates: &[Candidate],
    snapshots: &HashMap<i64, KeyQuota>,
    now: Timestamp,
) -> Vec<String> {
    candidates
        .iter()
        .map(|candidate| evaluate(snapshots.get(&candidate.key.id), now).0.reason)
        .collect()
}

/// A non-vendor window (or an older snapshot) may omit a positive period while
/// still naming a future reset; keep the historical 7-day fallback so its
/// margin remains rankable instead of degrading to Unknown.
const DEFAULT_PERIOD_MINUTES: i64 = 7 * 24 * 60;

/// One window's progress margin in percentage points, or `None` when the
/// window has non-finite usage or no usable anchor (no reset, an overflowed
/// period, or a start that overflows the timestamp range). A future reset
/// without a positive period uses the 7-day default. A renewed window (reset
/// in the past) reads a fresh 0 margin: used and elapsed are both 0.
fn window_margin(window: &QuotaWindow, now: Timestamp) -> Option<f64> {
    let resets_at = window.resets_at?;
    if !window.used_pct.is_finite() {
        return None;
    }
    if resets_at <= now {
        return Some(0.0);
    }
    let period_minutes = window
        .period_minutes
        .filter(|&minutes| minutes > 0)
        .unwrap_or(DEFAULT_PERIOD_MINUTES);
    let period = SignedDuration::from_secs(period_minutes.checked_mul(60)?);
    let start = resets_at.checked_sub(period).ok()?;
    let total_seconds = (resets_at - start).as_secs_f64();
    if total_seconds <= 0.0 {
        return None;
    }
    let elapsed = ((now - start).as_secs_f64() / total_seconds).clamp(0.0, 1.0);
    let used = (window.used_pct / 100.0).clamp(0.0, 1.0);
    Some((elapsed - used) * 100.0)
}

/// Whether one window reports a finite, fully consumed allowance.
fn is_exhausted_window(window: &QuotaWindow) -> bool {
    window.used_pct.is_finite() && window.used_pct >= 100.0
}

/// Whether any window reports its allowance exhausted, regardless of whether a
/// future reset timestamp is present.
pub(super) fn has_exhausted_window(windows: &[QuotaWindow]) -> bool {
    windows.iter().any(is_exhausted_window)
}

/// The latest vendor-stated reset among windows that are actually exhausted.
/// A window with unused allowance is no evidence of when a refusal lifts. This
/// is the single owner of the exhausted-window + future-reset rule shared by
/// Smart ranking and the relay's 429/quota-reset paths.
pub(super) fn exhausted_reset(windows: &[QuotaWindow], now: Timestamp) -> Option<Timestamp> {
    windows
        .iter()
        .filter(|window| is_exhausted_window(window))
        .filter_map(|window| window.resets_at)
        .filter(|reset| *reset > now)
        .max()
}

/// The deadline until which a snapshot's allowance is exhausted, if any:
/// the latest future reset among finite windows reporting `used_pct >= 100`.
/// A reset already in the past has renewed and does not block; a window with
/// no reset (or no snapshot at all) is unknown, not a future deadline.
pub(super) fn blocked_until(snapshot: Option<&KeyQuota>, now: Timestamp) -> Option<Timestamp> {
    exhausted_reset(snapshot?.windows.as_slice(), now)
}

/// Whether any window is exhausted with no reset or a future reset. A past
/// reset has renewed and stays fresh. Unlike [`blocked_until`], an exhausted
/// window without a reset counts as spent for sticky-pin suppression (the
/// historical pin rule), even though it is not a dispatch-blocking deadline.
pub(super) fn exhausted_without_renewal(snapshot: Option<&KeyQuota>, now: Timestamp) -> bool {
    snapshot.is_some_and(|quota| {
        quota.windows.iter().any(|window| {
            is_exhausted_window(window) && window.resets_at.is_none_or(|reset| reset > now)
        })
    })
}

/// The key's verdict and ranking margin: the min across its windows (the
/// tightest window is the binding constraint), `None` when no window can
/// rank the key.
fn evaluate(snapshot: Option<&KeyQuota>, now: Timestamp) -> (SmartVerdict, Option<f64>) {
    if blocked_until(snapshot, now).is_some() {
        return (
            SmartVerdict {
                reason: EXHAUSTED_REASON.to_owned(),
            },
            Some(f64::NEG_INFINITY),
        );
    }
    let windows = snapshot
        .map(|snapshot| snapshot.windows.as_slice())
        .filter(|windows| !windows.is_empty());
    let Some(windows) = windows else {
        return (unknown(), None);
    };
    let mut margin: Option<f64> = None;
    for window in windows {
        if let Some(value) = window_margin(window, now) {
            margin = Some(match margin {
                Some(tightest) => tightest.min(value),
                None => value,
            });
        }
    }
    let Some(margin) = margin else {
        // Every window lacked a usable anchor: nothing ranks this key.
        return (unknown(), None);
    };
    (
        SmartVerdict {
            reason: if margin >= 0.0 {
                format!("富余+{}%", margin.round() as i64)
            } else {
                format!("超支-{}%", (-margin).round() as i64)
            },
        },
        Some(margin),
    )
}

fn unknown() -> SmartVerdict {
    SmartVerdict {
        reason: UNKNOWN_REASON.to_owned(),
    }
}
