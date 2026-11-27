//! Candidate ordering and per-candidate verdict reasons.

use super::candidates;
use super::smart_cache;
use super::{rotate, smart, weighted};
use crate::store;
/// The verdict reason per READY candidate, position-aligned with the ordered
/// ready list the dispatch loop walks (the resting tail is chained after it, so
/// a resting candidate lands past the end and reads as "no reason", never as
/// its ready sibling's verdict). Position, not key id, is the identity: a route
/// may hang several models on one account, and each entry is its own candidate
/// with its own verdict.
pub(super) type VerdictReasons = Vec<String>;

/// Order the ready partition per the route's strategy and compute each
/// candidate's verdict reason:
/// - `Ordered` keeps the stored order (the user-arranged GUI order);
/// - `Rotate` moves the whole list around the per-alias cursor — a no-op below
///   two ready candidates, and a no-op must not consume a tick;
/// - `Smart` ranks the whole list by quota surplus (`smart::order`).
///
/// The snapshot cache is read once and only BORROWED (`with_snapshots`, no
/// clone); an empty cache degrades to the stored order with a debug log —
/// dispatch must NEVER fail because of quota lookups.
///
/// Every strategy reports the quota reason of each candidate, because the feed
/// shows it: `Smart` gets the reasons from its ranking (computed once, moved
/// alongside), the stored-order strategies get the same verdicts in their final
/// order (`smart::verdicts`, no ranking side effect).
pub(super) fn order_ready(
    smart_cache: &smart_cache::SmartCache,
    rotate_cursors: &rotate::RotateCursors,
    strategy: store::RouteStrategy,
    weighted: Option<&weighted::Snapshot>,
    alias: Option<&str>,
    ready: Vec<candidates::Candidate>,
    now: jiff::Timestamp,
) -> (Vec<candidates::Candidate>, VerdictReasons) {
    smart_cache.with_snapshots(|quotas| {
        if quotas.is_empty() {
            // Not a warning: the prober may not have run yet, and many healthy
            // keys legitimately carry no snapshot.
            tracing::debug!(
                route = alias.unwrap_or(""),
                "no quota snapshots yet; no quota verdict this dispatch"
            );
        }
        let (ready, ranked_reasons) = match strategy {
            store::RouteStrategy::Smart if !quotas.is_empty() => {
                let (ordered, reasons): (Vec<_>, VerdictReasons) = smart::order(ready, quotas, now)
                    .into_iter()
                    .map(|(candidate, verdict)| (candidate, verdict.reason))
                    .unzip();
                (ordered, Some(reasons))
            }
            store::RouteStrategy::Rotate => (rotate_ready(ready, rotate_cursors, alias), None),
            store::RouteStrategy::Weighted => (
                match weighted {
                    Some((state, generation)) => state.order(*generation, ready),
                    None => ready,
                },
                None,
            ),
            // Ordered, and Smart with no snapshot to rank by.
            _ => (ready, None),
        };
        let reasons = match ranked_reasons {
            Some(reasons) => reasons,
            // Nothing to report without snapshots; an empty list reads as "no
            // verdict", never as a stale sibling's reason.
            None if quotas.is_empty() => VerdictReasons::new(),
            None => smart::verdicts(&ready, quotas, now),
        };
        (ready, reasons)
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
