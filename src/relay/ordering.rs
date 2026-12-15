//! Candidate ordering and per-candidate verdict reasons.

use super::candidates;
use super::smart_cache;
use super::{rotate, smart, weighted};
use crate::store;

/// Verdict reason for a fallback entry: it is never ranked, weighted, or
/// rotated with the primary pool.
const FALLBACK_REASON: &str = "兜底";

/// The verdict reason per READY candidate, position-aligned with the ordered
/// ready list the dispatch loop walks (the resting tail is chained after it, so
/// a resting candidate lands past the end and reads as "no reason", never as
/// its ready sibling's verdict). Position, not key id, is the identity: a route
/// may hang several models on one account, and each entry is its own candidate
/// with its own verdict.
pub(super) type VerdictReasons = Vec<String>;

/// Order the ready partition per the route's strategy and compute each
/// candidate's verdict reason and quota-blocked deadline:
/// - Fallback candidates are split out first and appended after the primaries
///   in their stored order; no strategy sees them (no weight, cursor, or quota
///   score is consumed by a fallback), and their reason is [`FALLBACK_REASON`].
/// - Primaries whose snapshot says `额度耗尽` (future exhausted-window reset) are
///   excluded from strategy input and kept after the available primaries in
///   stored order with reason [`smart::EXHAUSTED_REASON`], so the dispatcher can
///   still wait on their deadline without any strategy advancing cursor or
///   weight state for them.
/// - `Ordered` keeps the available primary stored order;
/// - `Rotate` moves the available primary list around the per-alias cursor — a
///   no-op below two available primaries, and a no-op must not consume a tick;
/// - `Smart` ranks the available primary list by quota progress margin
///   (`smart::order`) and rotates the near-tie band around the per-alias cursor;
/// - `Weighted` runs smooth weighted selection over the available primaries only.
///
/// The snapshot cache is read once and only BORROWED (`with_snapshots`, no
/// clone); an empty cache degrades to the stored order with a debug log —
/// dispatch must NEVER fail because of quota lookups.
///
/// Every strategy reports the quota reason of each candidate, because the feed
/// shows it: `Smart` gets the reasons from its ranking (computed once, moved
/// alongside), the stored-order strategies get the same verdicts in their final
/// order (`smart::verdicts`, no ranking side effect), quota-blocked primaries
/// get [`smart::EXHAUSTED_REASON`], and fallbacks get [`FALLBACK_REASON`]. The
/// returned `blocked_until` and `exhausted` vectors are position-aligned with
/// the ordered candidates and built from this same snapshot pass.
pub(super) fn order_ready(
    smart_cache: &smart_cache::SmartCache,
    rotate_cursors: &rotate::RotateCursors,
    strategy: store::RouteStrategy,
    weighted: Option<&weighted::Snapshot>,
    alias: Option<&str>,
    ready: Vec<candidates::Candidate>,
    now: jiff::Timestamp,
) -> (
    Vec<candidates::Candidate>,
    VerdictReasons,
    Vec<Option<jiff::Timestamp>>,
    Vec<bool>,
) {
    let (primaries, fallbacks): (Vec<_>, Vec<_>) =
        ready.into_iter().partition(|candidate| !candidate.fallback);
    smart_cache.with_snapshots(|quotas| {
        if quotas.is_empty() {
            // Not a warning: the prober may not have run yet, and many healthy
            // keys legitimately carry no snapshot.
            tracing::debug!(
                route = alias.unwrap_or(""),
                "no quota snapshots yet; no quota verdict this dispatch"
            );
        }
        let mut available = Vec::with_capacity(primaries.len());
        let mut blocked = Vec::new();
        for candidate in primaries {
            let deadline = smart::blocked_until(quotas.get(&candidate.key.id), now)
                .filter(|until| *until > now);
            match deadline {
                Some(until) => blocked.push((candidate, until)),
                None => available.push(candidate),
            }
        }
        let fallback_with_deadline: Vec<_> = fallbacks
            .into_iter()
            .map(|candidate| {
                let deadline = smart::blocked_until(quotas.get(&candidate.key.id), now)
                    .filter(|until| *until > now);
                (candidate, deadline)
            })
            .collect();

        let (available, ranked_reasons) = match strategy {
            store::RouteStrategy::Smart if !quotas.is_empty() => {
                let (ordered, reasons): (Vec<_>, VerdictReasons) =
                    smart::order(available, quotas, now, rotate_cursors, alias)
                        .into_iter()
                        .map(|(candidate, verdict)| (candidate, verdict.reason))
                        .unzip();
                (ordered, Some(reasons))
            }
            store::RouteStrategy::Rotate => (rotate_ready(available, rotate_cursors, alias), None),
            store::RouteStrategy::Weighted => (
                match weighted {
                    Some((state, generation)) => state.order(*generation, available),
                    None => available,
                },
                None,
            ),
            // Ordered, and Smart with no snapshot to rank by.
            _ => (available, None),
        };

        let available_count = available.len();
        let blocked_count = blocked.len();
        let fallback_count = fallback_with_deadline.len();
        let mut ordered = available;
        let mut blocked_until =
            Vec::with_capacity(available_count + blocked_count + fallback_count);
        blocked_until.extend(std::iter::repeat_n(None, available_count));
        for (candidate, deadline) in blocked {
            ordered.push(candidate);
            blocked_until.push(Some(deadline));
        }
        for (candidate, deadline) in fallback_with_deadline {
            ordered.push(candidate);
            blocked_until.push(deadline);
        }

        let mut reasons = match ranked_reasons {
            Some(reasons) => reasons,
            // Nothing to report without snapshots and without blocked/fallback
            // entries; an empty list reads as "no verdict", never as a stale
            // sibling's reason.
            None if quotas.is_empty() && blocked_count == 0 && fallback_count == 0 => {
                VerdictReasons::new()
            }
            None if quotas.is_empty() => vec![String::new(); available_count],
            None => smart::verdicts(&ordered[..available_count], quotas, now),
        };
        if !reasons.is_empty() || blocked_count > 0 || fallback_count > 0 {
            reasons.extend(std::iter::repeat_n(
                smart::EXHAUSTED_REASON.to_owned(),
                blocked_count,
            ));
            reasons.extend(std::iter::repeat_n(
                FALLBACK_REASON.to_owned(),
                fallback_count,
            ));
        }
        let exhausted = ordered
            .iter()
            .map(|candidate| smart::exhausted_without_renewal(quotas.get(&candidate.key.id), now))
            .collect();
        (ordered, reasons, blocked_until, exhausted)
    })
}

/// Rotate: start the ready list after the candidate that served last. A no-op
/// below two candidates must not advance the cursor (it would only cause a skip
/// once a second candidate becomes ready again). Pure apart from the cursor's
/// `fetch_add`.
pub(super) fn rotate_ready(
    mut ready: Vec<candidates::Candidate>,
    rotate_cursors: &rotate::RotateCursors,
    alias: Option<&str>,
) -> Vec<candidates::Candidate> {
    // Direct `provider/model` has no alias and is never Rotate; the guard keeps
    // this total.
    let Some(alias) = alias else {
        return ready;
    };
    let len = ready.len();
    if len < 2 {
        return ready;
    }
    let start = rotate_cursors.next(alias) % len;
    ready.rotate_left(start);
    ready
}
