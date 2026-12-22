//! Attempt-log row construction.

use super::ProtocolId;
use super::failover;
use crate::activity::EndMetrics;
use crate::billing;
use crate::metering::UsageCertainty;
use crate::protocol;
use crate::store::{self, AttemptLog};
impl AttemptLog {
    pub(super) fn from_success(
        (protocol, alias, provider_id, provider_key_id, model, served_model): (
            ProtocolId,
            Option<&str>,
            i64,
            i64,
            &str,
            &str,
        ),
        status: u16,
    ) -> Self {
        Self {
            protocol,
            client_protocol: None,
            effort: None,
            alias: alias.map(str::to_owned),
            provider_id,
            provider_key_id,
            model: model.to_owned(),
            served_model: Some(served_model.to_owned()),
            status,
            input_tokens: None,
            output_tokens: None,
            cached_input_tokens: None,
            cache_creation_input_tokens: None,
            total_ms: 0,
            ttft_ms: None,
            cost_usd: None,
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

    pub(super) fn metered(
        mut self,
        usage: Option<&protocol::usage::UsageCounts>,
        price: Option<&store::ModelPrice>,
        started: std::time::Instant,
    ) -> Self {
        self.input_tokens = usage.map(|counts| counts.input_tokens as i64);
        self.output_tokens = usage.map(|counts| counts.output_tokens as i64);
        self.cached_input_tokens = usage
            .and_then(|counts| counts.cached_input_tokens)
            .map(|value| value as i64);
        self.cache_creation_input_tokens = usage
            .and_then(|counts| counts.cache_creation_input_tokens)
            .map(|value| value as i64);
        self.cost_usd = price.map(|price| {
            price.cost_split(
                self.input_tokens.unwrap_or_default(),
                self.output_tokens.unwrap_or_default(),
                self.cached_input_tokens.unwrap_or_default(),
                self.cache_creation_input_tokens.unwrap_or_default(),
                usage
                    .and_then(|counts| counts.cache_creation_1h_input_tokens)
                    .unwrap_or_default() as i64,
            )
        });
        self.total_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;
        let certainty = billing::certainty(usage.is_some(), self.protocol);
        self.with_charge(certainty)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metering_splits_cache_ttls_and_keeps_missing_usage_unknown() {
        let price = store::ModelPrice {
            input_usd: 2.0,
            output_usd: 10.0,
            cache_read_usd: 1.0,
            cache_write_usd: 3.0,
            cache_write_1h_usd: Some(6.0),
            tiers: vec![],
        };
        let meter = |usage: Option<&protocol::usage::UsageCounts>| {
            let mut row = AttemptLog::from_success(
                (ProtocolId::AnthropicMessages, None, 1, 2, "alias", "model"),
                200,
            );
            row.rate_bp = Some(10_000);
            row.metered(usage, Some(&price), std::time::Instant::now())
        };
        let missing = meter(None);
        assert_eq!(missing.input_tokens, None);
        assert_eq!(missing.charged_microus, None);
        assert_eq!(meter(Some(&Default::default())).charged_microus, Some(0));
        let row = meter(Some(&protocol::usage::UsageCounts {
            input_tokens: 20,
            output_tokens: 3,
            cached_input_tokens: Some(4),
            cache_creation_input_tokens: Some(6),
            cache_creation_1h_input_tokens: Some(2),
            ..Default::default()
        }));
        assert_eq!(row.charged_microus, Some(78));
        assert_eq!(row.cached_input_tokens, Some(4));
        assert_eq!(row.cache_creation_input_tokens, Some(6));
    }
}
