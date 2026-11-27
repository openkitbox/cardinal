//! Routing-trace construction from the dispatcher decision record.

use super::DispatchDecision;
use super::candidates;
use super::{dispatcher, trace};
use crate::store;
/// Everything [`build_trace`] needs to render one dispatch: identity, route
/// metadata, the candidates the dispatcher saw, and its decision record.
pub(super) struct TraceInputs<'a> {
    pub(super) request_id: &'a str,
    pub(super) model: &'a str,
    pub(super) alias: Option<&'a str>,
    pub(super) strategy: &'a store::RouteStrategy,
    pub(super) candidates: &'a [candidates::Candidate],
    pub(super) excluded: &'a [(candidates::Candidate, trace::SkipReason)],
    pub(super) decision: &'a DispatchDecision,
    /// Verdict reasons, indexed by candidate index (empty when no quota
    /// snapshots were available; absent for the resting tail).
    pub(super) reasons: &'a [String],
}

/// Build a routing trace from the dispatcher's decision record.
///
/// The trace shows every candidate with its final state: skipped (with
/// reason), ready, full, rested, or selected. Excluded candidates appear
/// first (they weren't in the ordered list), followed by the ordered
/// candidates in dispatch order.
pub(super) fn build_trace(inputs: TraceInputs<'_>) -> trace::DispatchTrace {
    let TraceInputs {
        request_id,
        model,
        alias,
        strategy,
        candidates,
        excluded,
        decision,
        reasons,
    } = inputs;
    let mut trace_candidates = Vec::new();

    // Add excluded candidates first (they weren't in the ordered list).
    for (candidate, reason) in excluded {
        trace_candidates.push(trace::CandidateTrace {
            key_label: candidate.key.label.clone(),
            provider_name: candidate.provider.name.clone(),
            model: candidate.upstream_model.clone(),
            skipped: Some(reason.clone()),
            smart_reason: String::new(), // excluded candidates don't have smart reasons
        });
    }

    // Add ordered candidates (from the dispatcher's decision).
    // decision.candidates is indexed by candidate index, matching `candidates`.
    for (index, state) in decision.candidates.iter().enumerate() {
        let candidate = &candidates[index];
        let smart_reason = reasons.get(index).cloned().unwrap_or_default();

        let skipped = match state {
            dispatcher::CandidateState::Selected | dispatcher::CandidateState::Ready => None,
            dispatcher::CandidateState::Full => Some(trace::SkipReason::ConcurrencyFull),
            dispatcher::CandidateState::Rested => Some(trace::SkipReason::Resting),
        };

        trace_candidates.push(trace::CandidateTrace {
            key_label: candidate.key.label.clone(),
            provider_name: candidate.provider.name.clone(),
            model: candidate.upstream_model.clone(),
            skipped,
            smart_reason,
        });
    }

    trace::DispatchTrace {
        request_id: request_id.to_owned(),
        model: model.to_owned(),
        alias: alias.map(str::to_owned),
        strategy: format!("{strategy:?}").to_lowercase(),
        candidates: trace_candidates,
        ts: jiff::Timestamp::now(),
    }
}
