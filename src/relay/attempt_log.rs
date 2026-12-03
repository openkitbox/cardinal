//! Attempt-log row construction.

use super::ProtocolId;
use super::failover;
use crate::activity::EndMetrics;
use crate::billing;
use crate::metering::UsageCertainty;
use crate::protocol;
use crate::store::{self, AttemptLog};
impl AttemptLog {
    /// Record of a non-streaming success. `model` is the client-supplied string; `served_model` is
    /// the upstream model (self-reported when the response says so, otherwise the requested target).
    pub(super) fn from_observed(
        (protocol, alias, provider_id, provider_key_id, model, target_model): (
            ProtocolId,
            Option<&str>,
            i64,
            i64,
            &str,
            &str,
        ),
        status: u16,
        observed: &protocol::ObservedResponse,
        price: Option<&crate::store::ModelPrice>,
        started: std::time::Instant,
    ) -> Self {
        let usage = observed.usage.clone();
        let cost_usd = price.map(|price| {
            let (input, output, cached, written, written_1h) = usage
                .as_ref()
                .map(|u| {
                    (
                        u.input_tokens as i64,
                        u.output_tokens as i64,
                        u.cached_input_tokens.unwrap_or(0) as i64,
                        u.cache_creation_input_tokens.unwrap_or(0) as i64,
                        u.cache_creation_1h_input_tokens.unwrap_or(0) as i64,
                    )
                })
                .unwrap_or_default();
            price.cost_split(input, output, cached, written, written_1h)
        });
        Self {
            protocol,
            client_protocol: None,
            effort: None,
            alias: alias.map(str::to_owned),
            provider_id,
            provider_key_id,
            model: model.to_owned(),
            served_model: observed
                .upstream_model
                .clone()
                .or_else(|| Some(target_model.to_owned())),
            status,
            input_tokens: usage.as_ref().map(|u| u.input_tokens as i64),
            output_tokens: usage.as_ref().map(|u| u.output_tokens as i64),
            cached_input_tokens: usage
                .as_ref()
                .and_then(|u| u.cached_input_tokens)
                .map(|v| v as i64),
            cache_creation_input_tokens: usage
                .as_ref()
                .and_then(|u| u.cache_creation_input_tokens)
                .map(|v| v as i64),
            total_ms: started.elapsed().as_millis().min(i32::MAX as u128) as i32,
            ttft_ms: None,
            cost_usd,
            error: None,
            caller_key: None,
            user_id: None,
            gateway_key_id: None,
            agent: None,
            request_id: None,
            charged_microus: None,
            rate_bp: None,
        }
    }

    /// Record of a failed attempt.
    pub(super) fn from_error(
        protocol: ProtocolId,
        alias: Option<&str>,
        provider_id: i64,
        provider_key_id: i64,
        model: &str,
        error: &failover::AttemptError,
        started: std::time::Instant,
    ) -> Self {
        Self {
            protocol,
            client_protocol: None,
            effort: None,
            alias: alias.map(str::to_owned),
            provider_id,
            provider_key_id,
            model: model.to_owned(),
            served_model: None,
            status: error.ledger_status(),
            input_tokens: None,
            output_tokens: None,
            cached_input_tokens: None,
            cache_creation_input_tokens: None,
            total_ms: started.elapsed().as_millis().min(i32::MAX as u128) as i32,
            ttft_ms: None,
            cost_usd: None,
            error: Some(error.ledger_message()),
            caller_key: None,
            user_id: None,
            gateway_key_id: None,
            agent: None,
            request_id: None,
            charged_microus: None,
            rate_bp: None,
        }
    }

    /// Stamp the caller identity — key label, owning user and key id (one per
    /// dispatch, shared by every attempt row of the request — the
    /// constructors leave it empty).
    pub(super) fn with_caller(mut self, principal: Option<&store::Principal>) -> Self {
        if let Some(principal) = principal {
            self.caller_key = Some(principal.key_label.clone());
            self.user_id = Some(principal.user_id);
            self.gateway_key_id = Some(principal.key_id);
            self.rate_bp = Some(billing::rate_bp(principal));
        }
        self
    }

    /// Price a successful attempt: the debit derived from its cost, the
    /// usage certainty and the caller's rate (stamped by
    /// [`Self::with_caller`]; None — an in-process call — is never charged).
    /// A billed caller's success with unknown usage is served free and
    /// warned about: unknown is never treated as zero.
    pub(super) fn with_charge(mut self, certainty: UsageCertainty) -> Self {
        let Some(rate_bp) = self.rate_bp else {
            return self;
        };
        if rate_bp > 0 && certainty == UsageCertainty::Unknown {
            tracing::warn!(
                request_id = self.request_id.as_deref().unwrap_or(""),
                user_id = self.user_id,
                model = self.model.as_str(),
                "billed request succeeded without usage; not charged"
            );
        }
        self.charged_microus = billing::attempt_charge(self.cost_usd, certainty, rate_bp);
        self
    }

    /// Stamp the client identity (the User-Agent's name; same one-per-dispatch
    /// sharing as [`Self::with_caller`]).
    pub(super) fn with_agent(mut self, agent: Option<&str>) -> Self {
        self.agent = agent.map(str::to_owned);
        self
    }

    /// Stamp the client-facing protocol (the protocol the request arrived as;
    /// same one-per-dispatch sharing as [`Self::with_caller`]).
    pub(super) fn with_client_protocol(mut self, protocol: ProtocolId) -> Self {
        self.client_protocol = Some(protocol);
        self
    }

    /// Stamp the reasoning effort the client asked for (same one-per-dispatch
    /// sharing as [`Self::with_caller`]).
    pub(super) fn with_effort(mut self, effort: Option<&str>) -> Self {
        self.effort = effort.map(str::to_owned);
        self
    }

    /// Stamp the dispatch request id (the `req_<uuid>` string the trace ring and
    /// upstream header share; same one-per-dispatch sharing as
    /// [`Self::with_caller`]).
    pub(super) fn with_request_id(mut self, request_id: &str) -> Self {
        self.request_id = Some(request_id.to_owned());
        self
    }

    /// Stamp the upstream model a failed attempt requested ([`Self::from_error`]
    /// leaves it empty), so the model split counts the failure under its model.
    pub(super) fn with_served_model(mut self, served_model: &str) -> Self {
        self.served_model = Some(served_model.to_owned());
        self
    }

    /// The ledger numbers the attempt's End reports ([`EndMetrics`]) so a settled
    /// feed row shows the same duration/decode-window speed as the 请求 page
    /// without a ledger read — taken from the very row about to be inserted.
    pub(super) fn end_metrics(&self) -> EndMetrics {
        EndMetrics {
            output_tokens: self.output_tokens,
            total_ms: Some(self.total_ms),
            ttft_ms: self.ttft_ms,
            input_tokens: self.input_tokens,
            cached_input_tokens: self.cached_input_tokens,
            http_status: Some(self.status),
        }
    }
}
