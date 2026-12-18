//! The dispatch loop: resolution, ordering, attempts and settlement.

use super::attempt::{
    AntigravityDeps, AttemptContext, CursorDeps, KiroDeps, OpenaiDeps, OpencodeDeps, WorkbuddyDeps,
    ZcodeDeps, attempt,
};
use super::dialects::{
    ChatFixups, conversation_seed, is_deepseek_model, is_glm_upstream, is_opencode_upstream,
    vendor_thinking_off_fields,
};
use super::streaming::spawn_stream_pump;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use super::dispatch::{
    DispatchDeps, DispatchOutcome, DispatchTimeoutGuard, DispatcherGone, Observability,
    RelayRequest, acquire_remaining_candidate_slot, no_active_entry_detail,
};

use super::payload::{
    PAYLOAD_TARGET, RequestCapture, push_capture, render_payload_bounded, truncate_payload,
};
use super::policy::{
    MAX_RETRY_PAUSE, call_budget, codex_failed_terminal_retry_delay, extract_effort,
    service_tier_allowed,
};

use super::streaming::{
    AttemptSuccess, HoldSignal, OnClientGone, PumpSide, RelayOutcome, StreamFrames, StreamUsage,
};

use super::candidates;
use super::ordering::order_ready;
use super::prepare::ClientIr;
use super::resolution::{Resolution, resolve};
use super::rest_cache::RestCache;
use super::smart;
use super::sticky::{Pin, PinState, promote, session_key};
use super::trace_build::{TraceInputs, build_trace};
use super::{CandidateCaps, DispatchEvent, DispatchRequest, LedgerWriter, ProtocolId, SlotKey};
use super::{dispatcher, failover, prompt_cache, trace};
use crate::activity::ActivitySink;
use crate::activity::EndStatus;
use crate::billing;
use crate::body_log::CapturedBody;
use crate::capabilities;
use crate::credentials::KeyCredential;
use crate::store::{self, AttemptLog};
use crate::upstream::ProxySpec;
use crate::upstream::transport;

use secrecy::ExposeSecret as _;
use serde_json::Value;
use std::sync::atomic::Ordering;
/// Records the attempt the client walked away from.
///
/// A disconnect makes hyper drop the handler future: no error is produced, no
/// ledger row is queued, no access-log line is written, and the live-activity
/// row never ends — the request simply vanishes while the GUI still shows it
/// "connecting". The guard is armed for exactly the in-flight attempt and
/// disarmed the moment it resolves; a `Drop` while still armed is that case.
/// It records the client-closed row (499) and one WARN with the attempt's
/// identity and elapsed time.
struct AbandonGuard<'a> {
    request_id: &'a str,
    provider: &'a str,
    key: &'a str,
    model: &'a str,
    /// The upstream model the in-flight attempt requested.
    served_model: &'a str,
    alias: Option<&'a str>,
    protocol: ProtocolId,
    client_protocol: ProtocolId,
    effort: Option<&'a str>,
    provider_id: i64,
    provider_key_id: i64,
    principal: Option<&'a store::Principal>,
    agent: Option<&'a str>,
    started: std::time::Instant,
    ledger: &'a LedgerWriter,
    activity: &'a ActivitySink,
    seq: u64,
    armed: bool,
}

impl AbandonGuard<'_> {
    /// The attempt settled on its own (any outcome): dropping it now must not
    /// fabricate a client-closed row.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for AbandonGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let error = failover::AttemptError::Transport(transport::TransportError::ClientGone);
        let row = AttemptLog::from_error(
            self.protocol,
            self.alias,
            self.provider_id,
            self.provider_key_id,
            self.model,
            &error,
            self.started,
        )
        .with_caller(self.principal)
        .with_agent(self.agent)
        .with_client_protocol(self.client_protocol)
        .with_effort(self.effort)
        .with_request_id(self.request_id)
        .with_served_model(self.served_model);
        let metrics = row.end_metrics();
        tracing::warn!(
            request_id = self.request_id,
            provider = self.provider,
            key = self.key,
            model = self.model,
            elapsed_ms = row.total_ms,
            "client closed before the attempt settled"
        );
        self.ledger.push(vec![row]);
        self.activity.end(self.seq, EndStatus::Error, metrics);
    }
}

/// Sticky state for a pin: an exhausted window (including one with no usable
/// reset) keeps the pin from being hoisted; a renewed past reset stays Ready.
fn pin_state(exhausted: bool) -> PinState {
    if exhausted {
        PinState::Spent
    } else {
        PinState::Ready
    }
}

/// The pinned candidate's index in the ordered ready list, matched on the same
/// identity triple as `sticky::promote`.
fn pin_position(candidates: &[candidates::Candidate], pin: &Pin) -> Option<usize> {
    candidates.iter().position(|candidate| {
        candidate.key.id == pin.key_id
            && candidate.upstream_model == pin.upstream_model
            && candidate.service_tier == pin.service_tier
    })
}

/// Apply session affinity without ever crossing the primaries/fallbacks
/// boundary: a pin on a fallback entry leaves the ordered list untouched. The
/// quota-blocked deadline travels with its candidate when a primary is hoisted.
fn apply_sticky(
    candidates: Vec<candidates::Candidate>,
    reasons: Vec<String>,
    mut blocked_until: Vec<Option<jiff::Timestamp>>,
    pin: Option<&Pin>,
    pin_index: Option<usize>,
    state: PinState,
    sticky_enabled: bool,
) -> (
    Vec<candidates::Candidate>,
    Vec<String>,
    Vec<Option<jiff::Timestamp>>,
    &'static str,
) {
    if !sticky_enabled {
        // This route switched affinity off: no pin was read for this request.
        return (candidates, reasons, blocked_until, "off");
    }
    let Some(pin) = pin else {
        return (candidates, reasons, blocked_until, "miss");
    };
    let Some(position) = pin_index else {
        return (candidates, reasons, blocked_until, "gone");
    };
    if candidates[position].fallback {
        return (candidates, reasons, blocked_until, "fallback");
    }
    let (candidates, reasons, why) = promote(candidates, reasons, Some(pin), state);
    if why == "hit" && position > 0 {
        let deadline = blocked_until.remove(position);
        blocked_until.insert(0, deadline);
    }
    (candidates, reasons, blocked_until, why)
}

/// Candidate indices not yet attempted, in dispatch order. Reacquire requests
/// send the full arrays with only this order so an earlier primary skipped for
/// capacity stays eligible, while attempted candidates are never retried.
fn remaining_order(attempted: &[bool]) -> Vec<usize> {
    attempted
        .iter()
        .enumerate()
        .filter_map(|(index, attempted)| (!*attempted).then_some(index))
        .collect()
}

/// Whether another unattempted candidate could currently serve: not resting,
/// not quota-blocked, and not excluded by a zero cap. Capacity-full candidates
/// stay eligible because a slot may free up; capability/price admissibility is
/// only known when the loop processes them, so they conservatively count until
/// attempted. `is_last` uses this so an in-place Other retry is not deferred to
/// a 30s busy wait when the only remaining candidates are resting or blocked.
fn has_other_admissible_unattempted(
    attempted: &[bool],
    current: usize,
    candidates: &[candidates::Candidate],
    caps: &[CandidateCaps],
    rest_cache: &RestCache,
    now: jiff::Timestamp,
) -> bool {
    candidates.iter().enumerate().any(|(index, candidate)| {
        if index == current || attempted[index] {
            return false;
        }
        let Some(cap) = caps.get(index) else {
            return false;
        };
        if cap.key_cap == Some(0) || cap.entry_cap == Some(0) {
            return false;
        }
        if cap.blocked_until.is_some_and(|until| until > now) {
            return false;
        }
        let resting = rest_cache
            .rest_until(candidate.key.id, candidate.upstream_model.as_str())
            .is_some_and(|until| until > now);
        !resting
    })
}

/// Monotonic, process-local id for dispatcher events (assignment requests
/// and their timeout tracking). Not the request's idempotency key: it resets
/// on restart, so the persisted request id is a UUID (see [`dispatch`]).
pub(super) static DISPATCH_EVENT_ID: AtomicU64 = AtomicU64::new(0);

pub(super) fn next_dispatch_event_id() -> u64 {
    DISPATCH_EVENT_ID.fetch_add(1, Ordering::Relaxed)
}
/// Ask the vendor's own quota endpoint when a quota-refused key's window
/// resets (the `quota.rs` per-vendor source, previously admin-plane only).
/// The binding constraint is the latest-stated reset among the windows — a
/// monthly exhaustion outlasts the weekly one. This fallback is for static
/// keys only: an OAuth row has no api_key, and OpenCode Go OAuth 429s refresh
/// through the shared token manager instead. `None` = no source, probe
/// failure, or no forward-looking reset; the caller then rests the default.
pub(super) async fn probe_quota_reset(
    provider_name: &str,
    base_url: &str,
    api_key: Option<&str>,
    dns: crate::upstream::Dns,
    transport: &crate::upstream::transport::Transport,
    proxy: Option<&ProxySpec>,
) -> Option<jiff::Timestamp> {
    let api_key = api_key?;
    let quota = crate::quota::fetch_quota(
        provider_name,
        base_url,
        api_key,
        None,
        dns,
        transport,
        proxy,
    )
    .await?;
    let now = jiff::Timestamp::now();
    let reset = smart::exhausted_reset(&quota.windows, now)?;
    tracing::info!(provider = provider_name, %reset, "quota refused: resting until the vendor's stated window reset");
    Some(reset)
}

/// Test affordance: dispatch with an explicit local time so route active
/// windows (time-of-day AND weekday) can be exercised deterministically.
/// Production calls use [`dispatch`], which reads the clock once per request.
#[doc(hidden)]
pub async fn dispatch_at(
    deps: &DispatchDeps<'_>,
    observability: &Observability<'_>,
    request: RelayRequest,
    now: jiff::ZonedDateTime,
) -> DispatchOutcome {
    let &DispatchDeps {
        pool,
        transport,
        queue_timeout,
        dispatcher,
        failover,
        exposure,
        admin_snapshot,
        kiro_tokens,
        prompt_cache,
        opencode_tokens,
        openai_tokens,
        codex_version,
        cursor_tokens,
        cursor_usage,
        workbuddy_tokens,
        antigravity_tokens,
        trace_ring,
        smart_cache,
        sticky,
        rotate_cursors,
        route_cache,
        rest_cache,
        price_cache,
        ledger,
        server_stopped,
    } = deps;
    let body_log = observability.body_log;
    let activity = observability.activity;
    let protocol = request.protocol;
    let Some(model) = request
        .body
        .get("model")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return DispatchOutcome::Failed {
            status: 400,
            message: "missing model".into(),
            retry_after_secs: None,
        };
    };
    // One caller identity per request: shared by every attempt row it writes.
    let principal = request.principal.as_ref();
    // Admission before any routing work: a refused caller costs no candidate
    // expansion, slot or ledger row. In-process calls (no principal) are not
    // subject to billing.
    if let Some(principal) = principal
        && let Err(deny) = billing::admit(principal, &model)
    {
        return DispatchOutcome::Failed {
            status: deny.status(),
            message: deny.message(&principal.key_label),
            retry_after_secs: None,
        };
    }
    // Exposure gate: how many requests a billed caller may have in flight is
    // bounded by the user's `max_concurrent`, because admission reads the
    // balance from the authentication snapshot while the debit only lands on
    // the next ledger flush — inside that window a small balance could go
    // arbitrarily negative. Free callers (rate 0) and in-process calls take no
    // slot: their traffic creates no receivable.
    //
    // The slot frees itself on `Drop`, so every early return below balances it
    // without another line of code, and so does the non-streaming success (it
    // queues its attempt rows before returning). Only the streaming arm moves
    // the slot into the settlement task, where the charge is still in flight
    // until those rows are queued.
    let mut exposure_slot = match principal {
        Some(principal) if billing::is_billed(principal) => {
            match exposure.try_acquire(principal.user_id, principal.max_concurrent) {
                Some(slot) => Some(slot),
                None => {
                    tracing::debug!(
                        user_id = principal.user_id,
                        limit = principal.max_concurrent,
                        in_flight = exposure.in_flight(principal.user_id),
                        "refusing dispatch: the user is at max_concurrent requests in flight"
                    );
                    return DispatchOutcome::Failed {
                        status: 429,
                        message: "too many concurrent requests for this account; retry shortly"
                            .into(),
                        retry_after_secs: Some(1),
                    };
                }
            }
        }
        _ => None,
    };
    // The caller's rate multiplier, `Copy` so the streaming accounting task
    // captures it without holding the principal.
    let rate_bp = principal.map(billing::rate_bp);
    let caller_key = principal.map(|principal| principal.key_label.as_str());
    let effort = extract_effort(request.protocol, &request.body);
    let agent = request.agent.as_deref();
    // Serialize the body at most once (payloads on): the tracing line and the
    // capture snapshot share the same bounded rendering, so a long-context
    // body costs the capped buffer plus a byte count, never a full copy.
    let rendered = request
        .payload_log
        .then(|| render_payload_bounded(&request.body));
    if let Some(rendered) = &rendered {
        tracing::debug!(
          target: PAYLOAD_TARGET,
          direction = "client_request",
          protocol = protocol.as_str(),
          model = model.as_str(),
          caller = caller_key.unwrap_or(""),
          body = %truncate_payload(&rendered.text, rendered.total_bytes),
        );
    }

    // Diagnostic body capture, gated by the same payloads
    // flag: the client body is snapshotted now; the response side lands when
    // the final attempt settles, correlated by the dispatch's request id.
    let capture = rendered.as_ref().map(|rendered| {
        let (request_text, request_truncated) = crate::body_log::capture_text(&rendered.text);
        // The render itself may have been the cut — report truncation either way.
        let request_truncated = request_truncated || rendered.total_bytes > rendered.text.len();
        RequestCapture {
            request_text,
            request_truncated,
            streaming: request.stream,
            started: jiff::Timestamp::now(),
        }
    });

    // Model resolution: direct `provider/model` first, then the route table.
    // `now` (one read per request) is what route active windows are judged against.
    let (
        alias,
        strategy,
        weighted,
        mut expanded,
        excluded,
        window_skipped,
        secret_skipped,
        efforts,
        sticky_enabled,
    ) = match resolve(route_cache, &model, now) {
        Ok(Resolution::Candidates {
            alias,
            strategy,
            weighted,
            candidates,
            excluded,
            window_skipped,
            secret_skipped,
            efforts,
            sticky,
        }) => (
            alias,
            strategy,
            weighted,
            candidates,
            excluded,
            window_skipped,
            secret_skipped,
            efforts,
            sticky,
        ),
        Ok(Resolution::EmptySuffix) => {
            return DispatchOutcome::Failed {
                status: 400,
                message: format!("missing upstream model after the provider prefix in {model}"),
                retry_after_secs: None,
            };
        }
        Ok(Resolution::NoRoute) => {
            return DispatchOutcome::Failed {
                status: 404,
                message: format!("no route for model {model}"),
                retry_after_secs: None,
            };
        }
        Err(error) => {
            tracing::warn!("model resolution failed: {error}");
            return DispatchOutcome::Failed {
                status: 500,
                message: "model resolution failed".into(),
                retry_after_secs: None,
            };
        }
    };
    // Session affinity is a preference, never a routing authority: the key is
    // looked up once here and only reorders candidates already judged ready.
    // A route with affinity switched off derives no key at all, so this
    // request neither reads a pin nor writes one back.
    let pin_key = sticky_enabled.then(|| {
        let sticky_caller = principal.map_or_else(|| "local".to_owned(), |p| p.key_id.to_string());
        let sticky_scope = alias.as_deref().unwrap_or(model.as_str());
        session_key(
            sticky_scope,
            &sticky_caller,
            request.session.as_deref(),
            &request.body,
        )
    });
    let pin = pin_key.as_deref().and_then(|key| sticky.get(key));
    if secret_skipped > 0 {
        tracing::warn!(
            model = model.as_str(),
            secret_skipped,
            "candidates dropped: secrets unreadable in the secret store"
        );
    }
    // Fail closed on pricing: a billed caller is only ever served by a
    // candidate whose model has a price, so every success can be charged.
    // Free callers and in-process calls keep every candidate. An empty
    // resolution falls through to the window/no-key answers below.
    if billing::needs_price(principal) && !expanded.is_empty() {
        let mut unpriced_providers: Vec<String> = Vec::new();
        expanded.retain(|candidate| {
            let price_model = candidate.price_model();
            let priced = price_cache.contains(candidate.provider.id, &price_model);
            if !priced {
                // May be new to models.dev: nudge the catalog keeper (6h-throttled).
                crate::prices::missing(&price_model);
                let name = &candidate.provider.name;
                if !unpriced_providers.iter().any(|existing| existing == name) {
                    unpriced_providers.push(name.clone());
                }
            }
            priced
        });
        if expanded.is_empty() {
            if let Some((state, generation)) = &weighted {
                state.order(*generation, Vec::new());
            }
            tracing::warn!(
                model = model.as_str(),
                providers = ?unpriced_providers,
                user_id = principal.map(|principal| principal.user_id),
                "no priced candidate for a billed caller; refusing"
            );
            return DispatchOutcome::Failed {
                status: 503,
                message: format!("model {model} is not priced yet; try again later"),
                retry_after_secs: None,
            };
        }
    }
    if expanded.is_empty() {
        if let Some((state, generation)) = &weighted {
            state.order(*generation, Vec::new());
        }
        let paused = excluded
            .iter()
            .filter(|(_, reason)| matches!(reason, trace::SkipReason::Paused))
            .count();
        // Paused entries and entries denied by their time window are a
        // temporary state, not a missing route — say so plainly instead of the
        // generic 404.
        if let Some(detail) = no_active_entry_detail(paused, window_skipped) {
            return DispatchOutcome::Failed {
                status: 503,
                message: format!("route {model} has no active entry {detail}"),
                retry_after_secs: None,
            };
        }
        // Resolution succeeded but nothing in it is usable (no enabled key of an enabled provider).
        return DispatchOutcome::Failed {
            status: 404,
            message: format!("no enabled key for model {model}"),
            retry_after_secs: None,
        };
    }

    let deadline = std::time::Instant::now() + call_budget(protocol, &transport.limits());
    let mut attempts: Vec<AttemptLog> = Vec::new();
    // Retry-After for the terminal verdict: the busy-gate queue wait when
    // waiting is the end, otherwise the final 429's remaining rest/header hint
    // (a non-429 attempt error clears it).
    let mut retry_after_hint: Option<u64> = None;
    let mut terminal_concurrency_busy = false;

    // Rest admission belongs to the dispatcher: it reads the live rest cache at
    // assignment time and skips a resting account (waiting for its expiry), so
    // the route only orders candidates here.
    //
    // Order the candidates by the route's strategy (one candidate per entry).
    // Dispatch must never fail because of a quota lookup: when no snapshots
    // exist yet (or the cache lock is poisoned) the candidates keep their
    // stored order for this request — `order_ready` logs the empty cache at
    // debug, and the cache warns on a poisoned lock.
    let quota_now = jiff::Timestamp::now();
    let (candidates, reasons, blocked_until, exhausted) = order_ready(
        smart_cache,
        rotate_cursors,
        strategy,
        weighted.as_ref(),
        alias.as_deref(),
        expanded,
        quota_now,
    );
    debug_assert!(
        reasons.is_empty() || reasons.len() == candidates.len(),
        "verdict reasons must be position-aligned with the candidate list: {} reasons for {} candidates",
        reasons.len(),
        candidates.len()
    );
    debug_assert_eq!(
        blocked_until.len(),
        candidates.len(),
        "blocked deadlines must be position-aligned with the candidate list"
    );
    debug_assert_eq!(
        exhausted.len(),
        candidates.len(),
        "pin exhaustion flags must be position-aligned with the candidate list"
    );
    // Ordering returned the quota-blocked deadlines and pin exhaustion flags
    // from its single borrowed snapshot pass; no second cache read is needed
    // here. A pinned fallback is never hoisted above the primary pool, and the
    // blocked deadline follows a hoisted primary.
    let pin_index = pin.as_ref().and_then(|pin| pin_position(&candidates, pin));
    let pinned_exhausted = pin_index.is_some_and(|index| exhausted[index]);
    let state = pin_state(pinned_exhausted);
    let (candidates, reasons, blocked_until, sticky_why) = apply_sticky(
        candidates,
        reasons,
        blocked_until,
        pin.as_ref(),
        pin_index,
        state,
        sticky_enabled,
    );
    tracing::debug!(
        route = alias.as_deref().unwrap_or(""),
        session_source = if request.session.is_some() {
            "header"
        } else {
            "seed"
        },
        sticky_why,
        "session affinity candidate order"
    );
    // Set when at least one candidate was skipped because none of its
    // capabilities can serve the client protocol (shapes the final error).
    let mut unserved = false;
    // Set when a streaming-only candidate (the Codex backend) was skipped for a
    // non-streaming request (shapes the final error like `unserved`).
    let mut stream_required = false;
    // Set when a billed caller's candidate lost its price after admission
    // (shapes the final error like the admission refusal).
    let mut unpriced = false;
    // Conversation identity for OpenCode and Codex session headers: derived
    // from the request body alone, so it is computed at most once per dispatch
    // and reused by every attempt (the input must stay byte-identical — both
    // upstreams' cache affinity depends on its stability across attempts and
    // processes). `None` while neither upstream has appeared.
    let mut session_seed: Option<String> = None;
    // The client body's IR, shared by every translated attempt of this
    // dispatch (see [`ClientIr`]).
    let mut client_ir = ClientIr::default();

    // === Dispatcher integration: centralized slot assignment ===
    // Instead of acquiring semaphores per-candidate, submit a DispatchRequest
    // to the dispatcher task and wait for an assignment. The dispatcher owns
    // all slot state and the pending queue.

    // Build CandidateCaps for all candidates (computed once per dispatch). The
    // model travels as a shared name: the dispatcher needs it for a
    // model-scoped rest lookup, and every copy is an Arc bump, not a string.
    let candidate_caps: Vec<CandidateCaps> = candidates
        .iter()
        .zip(blocked_until)
        .map(|(c, blocked_until)| CandidateCaps {
            key_cap: c.key.max_concurrency.map(|n| n as usize),
            entry_cap: c.entry_cap.map(|n| n as usize),
            model: Arc::from(c.upstream_model.as_str()),
            blocked_until,
        })
        .collect();

    // The dispatcher's walk order (indices into the candidates vector). The
    // vector is already in dispatch order — `order_ready` ranks primaries and
    // appends fallbacks, and sticky promotion never crosses that boundary — so
    // the walk is the identity. `primary_len` marks the primaries-then-fallbacks
    // split for the dispatcher's two-stage assignment.
    let order: Vec<usize> = (0..candidates.len()).collect();
    let primary_len = candidates
        .iter()
        .take_while(|candidate| !candidate.fallback)
        .count();

    // Precompute the dispatcher's slot keys: the dispatcher only needs the
    // key id and the route-entry identity, so it never holds the candidates
    // (an Arc<[Candidate]> here would deep-clone every SecretString into the
    // pending queue). The entry-slot hash mirrors the route entry identity:
    // key id + upstream model + route alias — one slot per account, route and
    // model.
    let slot_keys: Vec<(SlotKey, Option<SlotKey>)> = candidates
        .iter()
        .map(|c| {
            let key_slot = SlotKey::Key(c.key.id as u64);
            let entry_slot = c
                .route_alias
                .as_deref()
                .map(|alias| dispatcher::entry_slot_key(alias, c.key.id, &c.upstream_model));
            (key_slot, entry_slot)
        })
        .collect();

    // One request id per dispatch, shared by the trace, the ledger rows, the
    // captured bodies and the billing charge. A UUID, not a counter: the
    // billing idempotency index keys on it, so it must stay unique across
    // restarts. The dispatcher keeps its own process-local numeric event id.
    let request_id = format!("req_{}", uuid::Uuid::new_v4().simple());
    let dispatch_event_id = next_dispatch_event_id();

    // Create a reply channel for this request.
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();

    // Submit the dispatch request.
    let dispatch_req = DispatchRequest {
        id: dispatch_event_id,
        slot_keys: slot_keys.clone(),
        order,
        caps: candidate_caps.clone(),
        primary_len,
        cap_generation: route_cache.generation(),
        reply: reply_tx,
    };

    if dispatcher
        .send(DispatchEvent::Request(dispatch_req))
        .is_err()
    {
        // Dispatcher died — this is a fatal error.
        return DispatchOutcome::Failed {
            status: 500,
            message: "dispatcher unavailable".into(),
            retry_after_secs: None,
        };
    }

    let mut timeout_guard = DispatchTimeoutGuard::new(dispatcher.clone(), dispatch_event_id);

    // Wait for assignment with timeout.
    let assignment = match tokio::time::timeout(queue_timeout, reply_rx).await {
        Ok(Ok(Some(assignment))) => {
            timeout_guard.disarm();
            assignment
        }
        Ok(Ok(None)) | Err(_) => {
            retry_after_hint = Some(queue_timeout.as_secs());
            return DispatchOutcome::Failed {
                status: 429,
                message: format!("all candidates busy after {queue_timeout:?}"),
                retry_after_secs: retry_after_hint,
            };
        }
        Ok(Err(_)) => {
            // Reply channel closed (dispatcher died).
            return DispatchOutcome::Failed {
                status: 500,
                message: "dispatcher unavailable".into(),
                retry_after_secs: None,
            };
        }
    };

    // Get the assigned candidate index and start the loop from there.
    let start_index = assignment.index;
    let mut slot = Some(assignment.slot); // SlotGuard — drop to release

    // Build trace from the dispatcher's decision and record it in the ring.
    let trace = build_trace(TraceInputs {
        request_id: &request_id,
        model: &model,
        alias: alias.as_deref(),
        strategy: &strategy,
        candidates: &candidates,
        excluded: &excluded,
        decision: &assignment.decision,
        reasons: &reasons,
    });
    trace_ring.push(trace);

    let mut attempted = vec![false; candidates.len()];
    let mut index = start_index;
    'candidates: loop {
        if slot.is_none() {
            let order = remaining_order(&attempted);
            if order.is_empty() {
                break;
            }
            match acquire_remaining_candidate_slot(
                dispatcher.clone(),
                queue_timeout,
                order,
                &slot_keys,
                &candidate_caps,
                primary_len,
                route_cache.generation(),
            )
            .await
            {
                Ok(Some((assigned_index, candidate_slot))) => {
                    debug_assert!(
                        !attempted[assigned_index],
                        "dispatcher must only assign an unattempted candidate"
                    );
                    index = assigned_index;
                    slot = Some(candidate_slot);
                }
                Ok(None) => {
                    terminal_concurrency_busy = true;
                    retry_after_hint = Some(queue_timeout.as_secs());
                    break;
                }
                Err(DispatcherGone) => {
                    return DispatchOutcome::Failed {
                        status: 500,
                        message: "dispatcher unavailable".into(),
                        retry_after_secs: None,
                    };
                }
            }
        }
        let Some(candidate) = candidates.get(index) else {
            break;
        };
        attempted[index] = true;
        let is_last = !has_other_admissible_unattempted(
            &attempted,
            index,
            &candidates,
            &candidate_caps,
            rest_cache,
            jiff::Timestamp::now(),
        );
        let provider = &candidate.provider;
        let target_model = candidate.upstream_model.as_str();
        // Parse the account's proxy once at the resolve boundary; the parsed
        // spec is borrowed by AttemptContext and every send on this candidate.
        let proxy = candidate.proxy();
        // Per-candidate protocol selection, passthrough-first: an exact protocol
        // match relays natively at the capability's endpoint; otherwise the
        // capability table's preferred translation target (a candidate that can
        // do neither is skipped — translation makes a candidate usable, never
        // reorders them). Anthropic rows carrying `claude_only` (aggregator
        // vendors) additionally gate on Claude model ids.
        let caps = capabilities::capabilities(
            &provider.name,
            &provider.protocol,
            &provider.base_url,
            &provider.auth_scheme,
        );
        // The public OpenAI API serves this gateway exclusively through
        // Responses; Chat clients take the existing Chat→Responses translation.
        // Only the capability selection changes — the client's protocol and
        // body stay untouched.
        let public_api = capabilities::openai::is_public_api(&provider.name, &provider.base_url);
        let client_protocol = if protocol == ProtocolId::OpenAiChat && public_api {
            ProtocolId::OpenAiResponses
        } else {
            protocol
        };
        let Some(capability) = capabilities::select(&caps, client_protocol, target_model) else {
            if caps.is_empty() {
                tracing::warn!(
                    "provider {} has an invalid protocol or credential scheme; skipping candidate",
                    provider.name
                );
            } else {
                unserved = true;
                tracing::info!(
                    provider = provider.name.as_str(),
                    key = candidate.key.label.as_str(),
                    "no capability serves the {} protocol; skipping candidate",
                    client_protocol.as_str()
                );
            }
            drop(slot.take()); // Release the slot before failing over.
            continue 'candidates;
        };
        // Gemini bakes the upstream model into the URL; substitute the pattern's
        // `{model}` placeholder now that the candidate's target model is known.
        let capability = capabilities::resolve_for_model(capability, target_model);
        let capability = &capability;
        let workbuddy_build = capabilities::workbuddy::is_workbuddy(&provider.name)
            .then(|| capabilities::Build::of(&provider.name))
            .flatten();
        if let Some(build) = workbuddy_build {
            let allowed = reqwest::Url::parse(&capability.endpoint)
                .ok()
                .and_then(|url| {
                    url.host_str()
                        .map(|host| capabilities::workbuddy::host_allowed(build, host))
                })
                .unwrap_or(false);
            if !allowed {
                tracing::warn!(
                    provider = provider.name.as_str(),
                    key = candidate.key.label.as_str(),
                    "WorkBuddy endpoint host is not allowed; skipping candidate"
                );
                unserved = true;
                drop(slot.take());
                continue 'candidates;
            }
        }
        // A ChatGPT Codex account's key kind decides (one provider row can hold
        // many accounts). The backend only streams, and the gateway does not
        // aggregate its SSE into a JSON reply: a non-streaming client cannot be
        // served here, so this candidate is skipped like any unservable one.
        let codex = candidate.key.auth_kind == "openai_oauth";
        let service_tier_supported = candidate.service_tier_supported(public_api);
        // A configured tier is a contract with two specific exits. A candidate
        // that cannot satisfy it is dropped here, like any other unservable
        // candidate, so later candidates still get their turn. This is a
        // configuration mismatch, not a vendor outage: no cooldown (`unserved`).
        if !service_tier_allowed(
            candidate.service_tier,
            public_api,
            codex,
            service_tier_supported,
        ) {
            tracing::warn!(
                provider = provider.name.as_str(),
                key = candidate.key.label.as_str(),
                model = target_model,
                "service tier is not supported by this upstream; skipping candidate"
            );
            drop(slot.take());
            continue 'candidates;
        }
        if codex && !request.stream {
            stream_required = true;
            tracing::info!(
                provider = provider.name.as_str(),
                key = candidate.key.label.as_str(),
                "the Codex backend only streams; skipping candidate for a non-streaming request"
            );
            drop(slot.take()); // Release the slot before failing over.
            continue 'candidates;
        }
        if codex && !capabilities::codex::is_backend_endpoint(&capability.endpoint) {
            // Fail closed: the bearer is minted for ChatGPT and goes nowhere else.
            tracing::warn!(
                provider = provider.name.as_str(),
                key = candidate.key.label.as_str(),
                "an OpenAI OAuth key is attached to a provider outside the ChatGPT backend; skipping candidate"
            );
            unserved = true;
            drop(slot.take()); // Release the slot before failing over.
            continue 'candidates;
        }
        if session_seed.is_none()
            && (codex || is_opencode_upstream(&capability.endpoint) || workbuddy_build.is_some())
        {
            session_seed = Some(conversation_seed(&request.body));
        }
        // The secret is exposed only here, at the injection point; AuthSchemeMaterial
        // never logs it.
        let credential = crate::providers::AuthSchemeMaterial::new(
            capability.auth_scheme,
            candidate.credential().expose_secret(),
        );
        // A Cursor candidate's credential in the shape the bearer manager
        // takes: the row's login bundle, or its API key for the exchange.
        let cursor_credential =
            (capability.protocol == ProtocolId::Cursor).then(|| {
                match candidate.key.cursor_oauth() {
                    Some(bundle) => KeyCredential::CursorOauth(bundle),
                    None => KeyCredential::Static(candidate.credential().expose_secret()),
                }
            });
        // A ZCode account row has no static secret: its bundle is the only
        // credential, and a missing one is a configuration fault rather than a
        // candidate to send unauthenticated.
        let zcode_credential = if candidate.key.auth_kind == "zcode_oauth" {
            match candidate.key.zcode_oauth() {
                Some(bundle) => Some(KeyCredential::ZcodeOauth(bundle)),
                None => {
                    tracing::warn!(
                        key_id = candidate.key.id,
                        "ZCode provider key has no OAuth bundle; skipping candidate"
                    );
                    unserved = true;
                    drop(slot.take());
                    continue 'candidates;
                }
            }
        } else {
            None
        };
        let key_id = candidate.rest_key();
        let price_model = candidate.price_model();
        let price = match price_cache.get(provider.id, &price_model) {
            Some(price) => Some(price),
            None => {
                // A priceless model may be new to models.dev: nudge the catalog
                // keeper (6h-throttled, no-op when no keeper runs).
                crate::prices::missing(&price_model);
                // The admission filter saw a price, but it vanished since (a
                // catalog reload): a billed caller must never be served
                // unpriced, so skip this candidate like an unservable one.
                if billing::needs_price(principal) {
                    tracing::warn!(
                        request_id = %request_id,
                        provider = provider.name.as_str(),
                        model = %price_model,
                        "price vanished after admission; skipping candidate for a billed caller"
                    );
                    unpriced = true;
                    drop(slot.take()); // Release the slot before failing over.
                    continue 'candidates;
                }
                None
            }
        };
        // In-place retries (`Failure::in_place_retries`) run inside this loop
        // with the dispatcher slot guard held: Rate ×3 only for an account set
        // to 429 不冷却 (`rest_on_429 = false`, `RetryInPlace`) — a `Rest`
        // account's 429 rests immediately and fails over with no in-place
        // retry — and Other ×2 on the last candidate.
        let mut retried = 0u32;
        let mut codex_failed_terminal_retries = 0;
        // Zhipu GLM passthrough fixup: the 5.x always-thinking models reject
        // `thinking: {"type": "disabled"}` (HTTP 400, code 1210 — "该模型始终思考，
        // 不支持关闭思考；请使用 low、high 或 max"). The field never reaches the
        // wire: prepare omits it for this candidate via the skip list (no body
        // copy). Per candidate: a later non-glm candidate must see the client's
        // original body — it does; the tree is never touched.
        let vendor_skip = if codex {
            // The Codex backend refuses sampling controls and output caps.
            capabilities::codex::SKIP_FIELDS
        } else {
            vendor_thinking_off_fields(
                &provider.name,
                &provider.base_url,
                target_model,
                protocol,
                capability.protocol,
                &request.body,
            )
        };
        if !vendor_skip.is_empty() {
            tracing::info!(
                provider = provider.name.as_str(),
                model = target_model,
                "always-thinking upstream: stripped thinking field"
            );
        }
        // Chat upstreams only (the native anthropic surface's behavior is
        // unverified, so it keeps the client's encoding), and candidate-scoped: a
        // non-GLM, non-DeepSeek sibling in the same route sees the client's original
        // body untouched.
        let fixups = ChatFixups {
            strip_glm_images: capability.protocol == ProtocolId::OpenAiChat
                && is_glm_upstream(&provider.name, &provider.base_url),
            // Any candidate serving a DeepSeek model — the official API, OpenCode
            // Go/Zen, Command Code, a later reseller — obeys the same thinking dialect
            // (see [`is_deepseek_model`]).
            deepseek_dialect: capability.protocol == ProtocolId::OpenAiChat
                && is_deepseek_model(target_model),
        };
        let request = &request;
        loop {
            // Failure generation captured before this attempt: a success may
            // reset the streaks only when no newer failure landed meanwhile.
            let failure_generation = failover.failures().generation(key_id);
            let started = std::time::Instant::now();
            // Live-activity feed: one Start per attempt (each retry is its own
            // ledger row, so it gets its own seq). Published fire-and-forget;
            // nothing here can stall the request.
            let seq = activity.start(crate::activity::AttemptStart {
                client_model: &model,
                route: alias.as_deref(),
                account: Some(candidate.key.label.as_str()),
                served_model: target_model,
                protocol: protocol.as_str(),
                client_protocol: Some(request.protocol.as_str()),
                effort: effort.as_deref(),
                caller: caller_key,
                caller_key_id: principal.map(|principal| principal.key_id),
                caller_user_id: principal.map(|principal| principal.user_id),
                agent: request.agent.as_deref(),
                key_id: Some(candidate.key.id),
                stream: request.stream,
            });
            // The client-closed watchdog covers the attempt until its result
            // has an owner. A streaming attempt is not settled when the 200
            // headers return: the pump's commit verdict is the handoff point,
            // and the dispatcher still owns the live row and slot until then.
            // Keeping the guard armed across `commit_rx.await` means a client
            // that disconnects during the hold still closes the row and queues
            // the abandoned row. Scoped to this block so the borrows end before
            // `effort` / `request_id` move into the streaming accounting task.
            let outcome: Result<AttemptSuccess, failover::AttemptError> = {
                let mut watchdog = AbandonGuard {
                    request_id: &request_id,
                    provider: provider.name.as_str(),
                    key: candidate.key.label.as_str(),
                    model: &model,
                    served_model: target_model,
                    alias: alias.as_deref(),
                    protocol: capability.protocol,
                    client_protocol: request.protocol,
                    effort: effort.as_deref(),
                    provider_id: provider.id,
                    provider_key_id: key_id,
                    principal,
                    agent,
                    started,
                    ledger,
                    activity,
                    seq,
                    armed: true,
                };
                let settled = attempt(
                    &AttemptContext {
                        transport,
                        capability,
                        provider_name: &provider.name,
                        base_url: &provider.base_url,
                        credential: &credential,
                        unfit: failover.unfit(),
                        provider_id: provider.id,
                        dns: provider.dns,
                        proxy: proxy.as_ref(),
                        vendor_skip,
                        session_seed: session_seed.as_deref(),
                        codex_version,
                        fixups,
                        supported_efforts: candidate.supported_efforts.as_deref(),
                        default_effort: candidate.default_effort,
                        context_window: candidate.context_window,
                        service_tier: candidate.service_tier,
                        route_efforts: efforts.as_deref(),
                        dial: capabilities::effort_dial(&provider.name, target_model),
                        // Only a Kiro candidate touches token state or PG.
                        kiro: (capability.protocol == ProtocolId::Kiro).then_some(KiroDeps {
                            key: &candidate.key,
                            pool,
                            tokens: kiro_tokens,
                            prompt_cache,
                            cache_caller_key_id: request
                                .principal
                                .as_ref()
                                .filter(|_| prompt_cache::prices_cache_reads(price.as_ref()))
                                .map(|principal| principal.key_id),
                        }),
                        // An OpenCode account row authenticates per attempt. The
                        // key's `auth_kind` decides, not the protocol: one
                        // account serves chat, messages and responses.
                        opencode: (candidate.key.auth_kind == "opencode_oauth").then_some(
                            OpencodeDeps {
                                tokens: opencode_tokens,
                                pool,
                                key_id: candidate.key.id,
                            },
                        ),
                        // An OpenAI Codex account authenticates per attempt too.
                        openai: codex.then_some(OpenaiDeps {
                            tokens: openai_tokens,
                            pool,
                            key_id: candidate.key.id,
                        }),
                        // WorkBuddy OAuth rows authenticate through the shared
                        // account bearer manager; static rows keep normal material.
                        workbuddy: (candidate.key.auth_kind == "workbuddy_oauth")
                            .then(|| {
                                capabilities::Build::of(&provider.name).map(|build| WorkbuddyDeps {
                                    tokens: workbuddy_tokens,
                                    pool,
                                    key_id: candidate.key.id,
                                    build,
                                })
                            })
                            .flatten(),
                        workbuddy_build,
                        workbuddy_key: (workbuddy_build.is_some()
                            && candidate.key.auth_kind != "workbuddy_oauth")
                            .then(|| candidate.credential().expose_secret()),
                        antigravity: (candidate.key.auth_kind == "antigravity_oauth").then_some(
                            AntigravityDeps {
                                tokens: antigravity_tokens,
                                pool,
                                key_id: candidate.key.id,
                            },
                        ),
                        // Every Cursor Run authenticates through the manager.
                        cursor: cursor_credential.as_ref().map(|credential| CursorDeps {
                            tokens: cursor_tokens,
                            pool,
                            key_id: candidate.key.id,
                            credential,
                            usage: cursor_usage,
                            dns: candidate.provider.dns,
                            proxy: proxy.as_ref(),
                        }),
                        zcode: zcode_credential.as_ref().map(|credential| ZcodeDeps {
                            tokens: crate::upstream::ZcodeTokens::global().unwrap_or_else(|| {
                                crate::upstream::ZcodeTokens::ensure(transport.clone())
                            }),
                            pool,
                            key_id: candidate.key.id,
                            credential,
                            dns: candidate.provider.dns,
                            proxy: proxy.as_ref(),
                        }),
                    },
                    target_model,
                    request,
                    &mut client_ir,
                    &request_id,
                    deadline,
                    codex_failed_terminal_retries != 0,
                )
                .await;
                match settled {
                    Ok(RelayOutcome::Json {
                        status,
                        body,
                        observed,
                    }) => {
                        watchdog.disarm();
                        Ok(AttemptSuccess::Json {
                            status,
                            body,
                            observed,
                        })
                    }
                    Ok(RelayOutcome::Stream {
                        status,
                        reader,
                        pump,
                        cursor,
                    }) => {
                        let (usage_tx, usage_rx) = tokio::sync::oneshot::channel();
                        let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
                        // The slot moves into the pump only on commit: until then a
                        // failed attempt still holds it here for failover.
                        let (slot_tx, slot_rx) = tokio::sync::oneshot::channel();
                        // Response-body accumulator, one per streaming attempt (an
                        // aborted attempt's buffer is dropped unread with the outcome).
                        let captured = capture.as_ref().map(|_| CapturedBody::new());
                        let frames = spawn_stream_pump(
                            reader,
                            pump,
                            usage_tx,
                            commit_tx,
                            slot_rx,
                            PumpSide {
                                payload_log: request.payload_log,
                                captured,
                                activity: Some((activity.clone(), seq)),
                                started,
                                request_id: request_id.clone(),
                                // A billed caller is charged for what the upstream
                                // generated, even past a client hang-up.
                                on_client_gone: if billing::needs_price(principal) {
                                    OnClientGone::DrainUsage
                                } else {
                                    OnClientGone::Stop
                                },
                                server_stopped: server_stopped.clone(),
                            },
                        );
                        let verdict = commit_rx.await;
                        // The verdict has an owner from here on: a committed stream
                        // hands the End to the settlement task; every error arm is
                        // handled synchronously by the dispatcher below.
                        watchdog.disarm();
                        match verdict {
                            Ok(HoldSignal::Committed) => {
                                // Locked in: the pump now owns the slot and releases it
                                // when the upstream read ends, not when the client's
                                // response body is dropped. A failed send (the pump
                                // task already died) returns the guard, which drops
                                // here and releases the slot.
                                if let Some(guard) = slot.take() {
                                    let _ = slot_tx.send(guard);
                                }
                                Ok(AttemptSuccess::Stream {
                                    status,
                                    frames,
                                    usage_rx,
                                    cursor,
                                })
                            }
                            // A dropped verdict channel means the pump panicked: nothing
                            // reached the client either way, so it reads as an abort.
                            Ok(HoldSignal::Aborted) | Err(_) => {
                                Err(failover::AttemptError::AbortedStream)
                            }
                            Ok(HoldSignal::UpstreamTerminal {
                                terminal,
                                diagnostic,
                            }) => Err(failover::AttemptError::UpstreamTerminal {
                                terminal,
                                codex_diagnostic: if codex { diagnostic } else { None },
                            }),
                            Ok(HoldSignal::ClientGone) => Err(failover::AttemptError::Transport(
                                transport::TransportError::ClientGone,
                            )),
                        }
                    }
                    Err(error) => {
                        watchdog.disarm();
                        Err(error)
                    }
                }
            };
            match outcome {
                Ok(AttemptSuccess::Json {
                    status,
                    body,
                    observed,
                }) => {
                    // Release the slots before the accounting writes below: a queued waiter
                    // must not time out on the predecessor's DB round-trips.
                    drop(slot);
                    let attempt = AttemptLog::from_observed(
                        (
                            capability.protocol,
                            alias.as_deref(),
                            provider.id,
                            key_id,
                            model.as_str(),
                            target_model,
                        ),
                        status,
                        &observed,
                        price.as_ref(),
                        started,
                    )
                    .with_caller(principal)
                    .with_agent(agent)
                    .with_client_protocol(request.protocol)
                    .with_effort(effort.as_deref())
                    .with_request_id(&request_id)
                    .with_charge(billing::certainty(
                        observed.usage.is_some(),
                        capability.protocol,
                    ));
                    let metrics = attempt.end_metrics();
                    attempts.push(attempt);
                    // Success breaks the failure streaks only when no newer failure
                    // landed while this attempt was in flight: an old success must
                    // not erase a newer 429's backoff level, and it never clears a
                    // rest (cooldowns end by expiry, admin clear, or pruning).
                    settle_success_streaks(failover, key_id, failure_generation, true);
                    if let Some(pin_key) = pin_key.as_deref() {
                        sticky.record(pin_key, key_id, target_model, candidate.service_tier);
                    }
                    // Queue the attempt rows for the batched ledger write — the
                    // request path no longer blocks on the INSERT (the Persisted
                    // activity event fires from the flush task, per batch).
                    ledger.push(std::mem::take(&mut attempts));
                    activity.end(seq, EndStatus::Ok, metrics);
                    if let Some(capture) = capture {
                        // The settled request's response body (lossy for readability,
                        // like the streaming capture — the body log is a diagnostic aid).
                        let response =
                            crate::body_log::capture_text(&String::from_utf8_lossy(&body));
                        push_capture(body_log, &request_id, capture, Some(response));
                    }
                    return DispatchOutcome::Json { status, body };
                }
                Ok(AttemptSuccess::Stream {
                    status,
                    frames,
                    usage_rx,
                    cursor,
                }) => {
                    // The stream commit point: the upstream accepted and the client
                    // will receive frames, so this attempt is the session's winner.
                    if let Some(pin_key) = pin_key.as_deref() {
                        sticky.record(pin_key, key_id, target_model, candidate.service_tier);
                    }
                    let (finalize_tx, finalize_rx) = tokio::sync::oneshot::channel();
                    // Streaming post-processing: after the pump ends, take usage → account → reset the generation-guarded failure streaks → queue the ledger rows, all in a background task,
                    // so neither the HTTP nor the in-process entry has to duplicate this.
                    //
                    // The exposure slot travels with the rows: until this task
                    // queues them the charge is still in flight, so the user's
                    // slot must not be freed when dispatch returns.
                    let exposure_claim = exposure_slot.take();
                    let failover = std::sync::Arc::clone(failover);
                    let body_log = body_log.clone();
                    let ledger = ledger.clone();
                    let attempt_protocol = capability.protocol;
                    let provider_id = provider.id;
                    let alias = alias.clone();
                    let model = model.clone();
                    let served_model = candidate.upstream_model.clone();
                    let caller_key = caller_key.map(str::to_owned);
                    let user_id = principal.map(|principal| principal.user_id);
                    let gateway_key_id = principal.map(|principal| principal.key_id);
                    let agent = agent.map(str::to_owned);
                    let client_protocol = request.protocol;
                    let activity = activity.clone();
                    let stream_request_id = request_id.clone();
                    let mut attempts = std::mem::take(&mut attempts);
                    let settlement_ledger = ledger.clone();
                    settlement_ledger.spawn_settlement(async move {
                        // Held until this block ends, i.e. past `ledger.push`
                        // below: the user's slot must cover the charge until
                        // the attempt rows are queued, and no longer.
                        let _exposure_claim = exposure_claim;
                        let outcome = usage_rx.await.ok();
                        let ttft_ms = outcome.as_ref().and_then(|outcome| outcome.ttft_ms);
                        let mut usage = outcome.as_ref().and_then(|outcome| outcome.usage);
                        // A Cursor Run that carried no usage inline (a tool
                        // step, or a turn with no counters): wait for the
                        // dashboard's count (≤6s), else estimate (D9). The
                        // client's stream is already over; this is the ledger's.
                        if usage.is_none()
                            && let Some(handle) = cursor
                        {
                            usage = handle.settle().await.map(StreamUsage::from);
                        }
                        let cost_usd = price.as_ref().map(|price| {
                            let (input, output, cached, written, written_1h) = usage
                                .map(|u| {
                                    (
                                        u.input_tokens,
                                        u.output_tokens,
                                        u.cached_input_tokens.unwrap_or(0),
                                        u.cache_creation_input_tokens.unwrap_or(0),
                                        u.cache_creation_1h_input_tokens.unwrap_or(0),
                                    )
                                })
                                .unwrap_or_default();
                            price.cost_split(input, output, cached, written, written_1h)
                        });
                        let interrupted = outcome
                            .as_ref()
                            .and_then(|outcome| outcome.interrupted.clone());
                        let completed = outcome.as_ref().is_some_and(|outcome| outcome.completed);
                        let clean_stream = stream_clean(completed, interrupted.as_deref());
                        let attempt = AttemptLog {
                            protocol: attempt_protocol,
                            client_protocol: Some(client_protocol),
                            effort,
                            alias,
                            provider_id,
                            provider_key_id: key_id,
                            model,
                            served_model: Some(served_model.clone()),
                            status,
                            input_tokens: usage.as_ref().map(|u| u.input_tokens),
                            output_tokens: usage.as_ref().map(|u| u.output_tokens),
                            cached_input_tokens: usage.as_ref().and_then(|u| u.cached_input_tokens),
                            cache_creation_input_tokens: usage
                                .as_ref()
                                .and_then(|u| u.cache_creation_input_tokens),
                            total_ms: started.elapsed().as_millis().min(i32::MAX as u128) as i32,
                            ttft_ms,
                            cost_usd,
                            error: interrupted,
                            caller_key,
                            user_id,
                            gateway_key_id,
                            agent,
                            request_id: Some(stream_request_id),
                            charged_microus: None,
                            rate_bp,
                        }
                        .with_charge(billing::certainty(usage.is_some(), attempt_protocol));
                        let metrics = attempt.end_metrics();
                        attempts.push(attempt);
                        // Generation-guarded clean success: a post-commit stream
                        // interruption is not a success, and a rest is never cleared.
                        settle_success_streaks(&failover, key_id, failure_generation, clean_stream);
                        // Queue the attempt rows for the batched ledger write; the
                        // Persisted event fires from the flush task, per batch.
                        ledger.push(std::mem::take(&mut attempts));
                        activity.end(seq, EndStatus::Ok, metrics);
                        if let Some(capture) = capture {
                            let response = outcome
                                .and_then(|outcome| outcome.captured)
                                .map(CapturedBody::finish);
                            push_capture(&body_log, &request_id, capture, response);
                        }
                        let _ = finalize_tx.send(());
                    });
                    return DispatchOutcome::Stream {
                        status,
                        frames: StreamFrames::new(frames),
                        finalize: finalize_rx,
                    };
                }
                Err(error) => {
                    terminal_concurrency_busy = false;
                    let is_429 = error.ledger_status() == 429;
                    retry_after_hint = attempt_retry_after_hint(&error);
                    let attempt = AttemptLog::from_error(
                        capability.protocol,
                        alias.as_deref(),
                        provider.id,
                        key_id,
                        &model,
                        &error,
                        started,
                    )
                    .with_caller(principal)
                    .with_agent(agent)
                    .with_client_protocol(request.protocol)
                    .with_effort(effort.as_deref())
                    .with_request_id(&request_id)
                    .with_served_model(target_model);
                    let metrics = attempt.end_metrics();
                    attempts.push(attempt);
                    // The attempt resolved in failure: drop its live row (the row it
                    // just pushed is persisted at the terminal insert below).
                    activity.end(seq, EndStatus::Error, metrics);
                    // A Codex stream that reports Failed before its commit point
                    // is safe to replay on the same candidate. Keep this outside
                    // the generic failover taxonomy: it neither cools the key nor
                    // transfers the request, and each try retains its own row.
                    if let Some(delay) = codex_failed_terminal_retry_delay(
                        codex,
                        request.stream,
                        codex_failed_terminal_retries,
                        &error,
                        deadline.saturating_duration_since(std::time::Instant::now()),
                    ) {
                        codex_failed_terminal_retries += 1;
                        tracing::info!(
                            request_id = %request_id,
                            provider = provider.name.as_str(),
                            key = candidate.key.label.as_str(),
                            model = target_model,
                            retry = codex_failed_terminal_retries,
                            delay_ms = delay.as_millis() as u64,
                            "Codex stream failed before commit; retrying on a fresh connection"
                        );
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    // The client disappeared: record the row for the ledger and stop —
                    // never classify, cool the key, bump the counter, fail over, or
                    // retry in place (a reconnect replays the whole request anyway).
                    if matches!(
                        &error,
                        failover::AttemptError::Transport(transport::TransportError::ClientGone)
                    ) {
                        drop(slot.take()); // accounting must not hold the slots
                        ledger.push(std::mem::take(&mut attempts));
                        // No response ever arrived (the client left): capture the request
                        // side with an empty response.
                        if let Some(capture) = capture {
                            push_capture(body_log, &request_id, capture, None);
                        }
                        return DispatchOutcome::Failed {
                            status: error.ledger_status(),
                            message: error.message(),
                            retry_after_secs: None,
                        };
                    }
                    let mut failure = failover::classify(&error);
                    // Every key-blaming failure advances the generation before any
                    // await in the error path, so an in-flight success that started
                    // earlier cannot clear the newer streak (Quota/Credit/Unserved
                    // and coalesced Rate included).
                    let mut failure_marked = false;
                    if failure.marks_failure_generation() {
                        failover.failures().mark_failure(key_id);
                        failure_marked = true;
                    }
                    // OpenCode Go OAuth 429s ask the vendor's exact console status
                    // before finalizing the failure: an exhausted window earns a
                    // trusted quota rest at its real reset, while a healthy status
                    // proves the refusal is a short rate/concurrency limit (not a
                    // body-word quota rest). The shared admin probe path owns the
                    // credential, parser, persistence and SmartCache update.
                    if error.is_rate_limited()
                        && candidate.key.auth_kind == "opencode_oauth"
                        && crate::quota::is_opencode_go(&provider.name, &provider.base_url)
                    {
                        let refreshed = crate::admin_ops::refresh_opencode_go_status(
                            crate::admin_ops::OpencodeProbeInput {
                                pool,
                                transport,
                                tokens: opencode_tokens,
                                key_id,
                                provider_name: &provider.name,
                                base_url: &provider.base_url,
                                dns: provider.dns,
                                proxy: proxy.as_ref(),
                            },
                            smart_cache,
                        )
                        .await;
                        let retry_after = error
                            .retry_after_duration()
                            .and_then(|d| jiff::SignedDuration::try_from(d).ok());
                        let short_failure =
                            failover::rate_failure_for_429(&error).unwrap_or(failure);
                        failure = failover::refine_opencode_go_failure(
                            failure,
                            refreshed.status,
                            refreshed.quota.as_ref(),
                            refreshed.active_until,
                            retry_after,
                            short_failure,
                            jiff::Timestamp::now(),
                        );
                    }
                    if !failure_marked && failure.marks_failure_generation() {
                        failover.failures().mark_failure(key_id);
                    }
                    // A quota refusal with no word of when (static keys only):
                    // ask the vendor's own quota endpoint whether a window
                    // reports its reset — rest to that instead of re-probing
                    // every 15 minutes for the rest of the month.
                    if matches!(
                        failure,
                        failover::Failure::Quota {
                            reset_until: None,
                            ..
                        }
                    ) && let Some(api_key) = candidate.key.api_key.as_deref()
                    {
                        let reset = probe_quota_reset(
                            provider.name.as_str(),
                            provider.base_url.as_str(),
                            Some(api_key),
                            provider.dns,
                            transport,
                            proxy.as_ref(),
                        )
                        .await;
                        failure = failover::Failure::Quota {
                            reset_until: reset,
                            source: failover::QuotaResetSource::Body,
                        };
                    }
                    // The request itself is at fault: no failover, no rest — hand the
                    // upstream's own status and words back (a mapped 5xx would mislead).
                    if !failure.transferable() {
                        drop(slot.take()); // accounting must not hold the slots
                        ledger.push(std::mem::take(&mut attempts));
                        if let Some(capture) = capture {
                            push_capture(body_log, &request_id, capture, None);
                        }
                        return DispatchOutcome::Failed {
                            status: error.client_status(),
                            message: error.message(),
                            retry_after_secs: None,
                        };
                    }
                    // In-place retry (`Failure::in_place_retries`): Rate ×3 only
                    // for an account set to 429 不冷却 (`rest_on_429 = false`,
                    // `RetryInPlace`); under `Rest` a 429 rests the key and fails
                    // over at once with no in-place retry, even on the last
                    // candidate. Other keeps ×2 on the last candidate. Pause:
                    // doubling backoff from `retry_pause`, overridden by
                    // Retry-After when present, never beyond 8s or the request
                    // budget. Each try is its own attempt row; the rest and the
                    // counter bump happen once, after the final failure. The
                    // dispatcher slot guard is held across the sleeps: the retry
                    // sends to the account this request was admitted for, so it
                    // keeps its slot instead of freeing capacity it is about to
                    // reuse (a queued waiter on the key may time out meanwhile).
                    let rate_policy = if candidate.key.rest_on_429 {
                        failover::RateLimitPolicy::Rest
                    } else {
                        failover::RateLimitPolicy::RetryInPlace
                    };
                    let retries_left = failure.in_place_retries(is_last, rate_policy);
                    if retried < retries_left {
                        // Total over both failure families: a Kiro OIDC 429
                        // carries its own Retry-After, and the token error's
                        // variant is not the transport one.
                        let retry_after = error.retry_after_duration();
                        let pause = retry_after.unwrap_or_else(|| {
                            failover.retry_pause().saturating_mul(1u32 << retried)
                        });
                        let remaining =
                            deadline.saturating_duration_since(std::time::Instant::now());
                        if pause <= MAX_RETRY_PAUSE && pause <= remaining {
                            retried += 1;
                            tracing::info!(
                                request_id = %request_id,
                                provider = provider.name.as_str(),
                                key = candidate.key.label.as_str(),
                                model = target_model,
                                elapsed_ms = started.elapsed().as_millis() as u64,
                                "attempt failed ({}), retrying the same account in {}ms ({retried}/{retries_left})",
                                error.message(),
                                pause.as_millis()
                            );
                            tokio::time::sleep(pause).await;
                            continue;
                        }
                    }
                    // Neither the key nor the model is at fault (request shape / channel
                    // refusal): fail over without resting anyone, and don't bump the
                    // failure counter.
                    if matches!(failure, failover::Failure::Blameless) {
                        tracing::warn!(
                            request_id = %request_id,
                            provider = provider.name.as_str(),
                            key = candidate.key.label.as_str(),
                            model = target_model,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "attempt failed without blaming the key, failing over: {}",
                            error.message()
                        );
                        // Nobody rests, so the slot may be released before moving on.
                        drop(slot.take());
                        continue 'candidates;
                    }
                    // An `Other` failure bumps the key's consecutive-failure counter once
                    // (after any in-place retries) and drives the backoff. Short rate
                    // limits keep their own per-key streak, bumped only when no rest
                    // already covers this model. The whole check/bump/insert critical
                    // section is serialized per key so simultaneous 429s for one key
                    // reuse the first deadline instead of all escalating the ladder.
                    let rest_gate = failover.lock_rest(key_id).await;
                    let now = jiff::Timestamp::now();
                    let active_rest = rest_cache
                        .rest_until(key_id, target_model)
                        .filter(|until| *until > now);
                    let consecutive = if matches!(failure, failover::Failure::Other) {
                        failover.failures().bump(key_id)
                    } else {
                        1
                    };
                    let rate_failures =
                        if failure.advances_rate_streak(rate_policy, active_rest.is_some()) {
                            failover.failures().bump_rate(key_id)
                        } else {
                            failover.failures().rate_streak(key_id)
                        };
                    let Some(rest_target) =
                        failure.rest_target(rate_policy, consecutive, rate_failures, now)
                    else {
                        // Nobody rests: either the class says so (Credit/Quota/Rate all
                        // rest; Blameless and Request never reach here) or this account's
                        // 429 switch suppressed its own rate-limit cooldown. Name the
                        // latter, so the log explains the extra attempts and failover
                        // instead of reading like a cooldown that got lost.
                        if matches!(failure, failover::Failure::Rate { .. }) {
                            tracing::info!(
                                request_id = %request_id,
                                provider = provider.name.as_str(),
                                key = candidate.key.label.as_str(),
                                model = target_model,
                                elapsed_ms = started.elapsed().as_millis() as u64,
                                "429: account is set to not cool down, failing over un-rested: {}",
                                error.message()
                            );
                        }
                        // No rest to publish: release before moving on.
                        drop(rest_gate);
                        drop(slot.take());
                        continue 'candidates;
                    };
                    let (duration, rest_model) = match rest_target {
                        failover::RestTarget::Key(duration) => (duration, None),
                        failover::RestTarget::KeyModel(duration) => (duration, Some(target_model)),
                    };
                    let Ok(until) = now.checked_add(duration) else {
                        tracing::warn!(key_id, "rest deadline overflow; skipping cooldown");
                        drop(rest_gate);
                        drop(slot.take());
                        continue 'candidates;
                    };
                    // Same-wave coalescing: an active rest covering this model is
                    // only extended by an explicit Retry-After or a trusted quota
                    // reset (and only when the new deadline is later); default
                    // backoff stands down without bumping the streak again.
                    if let Some(existing) = active_rest
                        && (!failure.may_extend_active_rest(rate_policy) || until <= existing)
                    {
                        if is_429 && let Some(secs) = rest_retry_after_hint(existing, now) {
                            retry_after_hint = Some(secs);
                        }
                        drop(rest_gate);
                        tracing::info!(
                            request_id = %request_id,
                            provider = provider.name.as_str(),
                            key = candidate.key.label.as_str(),
                            model = target_model,
                            code = error.code(),
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "attempt failed while an active rest already covers this model until {existing}; coalescing"
                        );
                        drop(slot.take());
                        continue 'candidates;
                    }
                    // Publish the rest BEFORE releasing the slot: a waiter the
                    // dispatcher admits in the gap would otherwise be sent to the
                    // account that just refused. This write-through insert (like
                    // the quota probe above it on a Quota failure) is failure-path
                    // work held under the per-key rest gate, not an unrelated wait.
                    let persist_result = rest_cache
                        .insert(key_id, rest_model, until, error.code())
                        .await;
                    if persist_result.is_ok() {
                        admin_snapshot.invalidate();
                        activity.rests_changed();
                    }
                    drop(rest_gate);
                    if is_429 && let Some(secs) = rest_retry_after_hint(until, now) {
                        retry_after_hint = Some(secs);
                    }
                    if let Err(persist_error) = persist_result {
                        tracing::warn!(
                            key_id,
                            error = %persist_error,
                            "failed to persist account rest; the account may be retried"
                        );
                    }
                    drop(slot.take()); // accounting must not hold the slots
                    tracing::warn!(
                        request_id = %request_id,
                        provider = provider.name.as_str(),
                        key = candidate.key.label.as_str(),
                        model = target_model,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "attempt failed, failing over: {} (resting until {until})",
                        error.message()
                    );
                    continue 'candidates;
                }
            }
        }
    }
    // Queue whatever attempts accumulated for the batched ledger write (the
    // Persisted event fires from the flush task). Unserved/all-invalid paths
    // leave attempts empty — the push is then a no-op and no Persisted fires,
    // same as the old per-request guard. The outcome fields are lifted first
    // so the push can take ownership (no clone of the attempt rows).
    let outcome = if terminal_concurrency_busy {
        Some((
            429,
            format!("all candidates busy after {queue_timeout:?}"),
            retry_after_hint,
        ))
    } else {
        attempts.last().map(|last| {
            (
                last.status,
                last.error
                    .clone()
                    .unwrap_or_else(|| "upstream failed".into()),
                terminal_retry_after_hint(last.status, retry_after_hint),
            )
        })
    };
    // Only a real failed attempt invalidates the pin. A 429 from the user's
    // concurrency cap or an unserved/unpriced route says nothing about the
    // remembered upstream, so keep the hint for the next request.
    if !attempts.is_empty()
        && let Some(pin_key) = pin_key.as_deref()
    {
        sticky.clear(pin_key);
    }
    ledger.push(attempts);
    match outcome {
        Some((status, message, retry_after_secs)) => {
            // The request settled in failure: capture the request side (the error
            // lives on the row; there is no response body).
            if let Some(capture) = capture {
                push_capture(body_log, &request_id, capture, None);
            }
            DispatchOutcome::Failed {
                status,
                message,
                retry_after_secs,
            }
        }
        // No attempt ran and at least one candidate was skipped for capability
        // reasons: nobody can serve this protocol (e.g. an Anthropic client with
        // only Responses-capable candidates — that pair is not translatable).
        None if unpriced => DispatchOutcome::Failed {
            status: 503,
            message: format!("model {model} is not priced yet; try again later"),
            retry_after_secs: None,
        },
        None if stream_required && !unserved => DispatchOutcome::Failed {
            status: 400,
            message: "this model is served by a ChatGPT Codex account, which only streams; \
                      set \"stream\": true"
                .into(),
            retry_after_secs: None,
        },
        None if unserved => DispatchOutcome::Failed {
            status: 501,
            message: format!("no candidate can serve the {} protocol", protocol.as_str()),
            retry_after_secs: None,
        },
        // All candidates had invalid rows (skipped via continue); no real attempt was made.
        None => DispatchOutcome::Failed {
            status: 500,
            message: "no usable provider credential".into(),
            retry_after_secs: None,
        },
    }
}

/// Positive whole seconds (rounded up) for a `Retry-After` hint.
fn retry_after_secs(duration: std::time::Duration) -> Option<u64> {
    (!duration.is_zero()).then(|| {
        duration
            .as_secs()
            .saturating_add(u64::from(duration.subsec_nanos() > 0))
    })
}

/// Initial per-attempt Retry-After hint: only a 429 carries one, from the
/// upstream header. Non-429 failures clear the hint so a stale earlier 429
/// never leaks into the terminal verdict.
fn attempt_retry_after_hint(error: &failover::AttemptError) -> Option<u64> {
    if error.ledger_status() != 429 {
        return None;
    }
    error.retry_after_duration().and_then(retry_after_secs)
}

/// Remaining seconds until a computed rest deadline, for the terminal 429.
fn rest_retry_after_hint(until: jiff::Timestamp, now: jiff::Timestamp) -> Option<u64> {
    std::time::Duration::try_from(until - now)
        .ok()
        .and_then(retry_after_secs)
}

/// Terminal Retry-After belongs to 429 verdicts only; the busy-queue branch
/// has its own 429 hint. Any stale hint is dropped for other statuses.
fn terminal_retry_after_hint(status: u16, hint: Option<u64>) -> Option<u64> {
    if status == 429 { hint } else { None }
}

/// A stream is clean only when its pump normally reached upstream completion
/// and recorded no post-commit interruption. A dropped/cancelled pump (no
/// outcome) or a client-gone/server-stopped stream is not a clean success for
/// the streak reset, even though client-gone streams keep `interrupted=None` in
/// the ledger.
fn stream_clean(completed: bool, interrupted: Option<&str>) -> bool {
    completed && interrupted.is_none()
}

/// Settle a successful attempt's failure streaks: only a clean completion
/// (no post-commit interruption) with an unchanged failure generation may
/// reset the streaks.
fn settle_success_streaks(
    failover: &failover::Failover,
    key_id: i64,
    failure_generation: u64,
    clean: bool,
) {
    if clean {
        failover
            .failures()
            .clear_if_unchanged(key_id, failure_generation);
    }
}
