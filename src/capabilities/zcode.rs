//! ZCode's three pinned Anthropic endpoints.
//!
//! The built-in client names three API roots (Z.ai coding, BigModel coding and
//! the shared Start Plan host). A ZCode row may only use one of them; the
//! gateway appends `v1/messages` itself. No other protocol, path, host or IR
//! translation is involved.

use crate::protocol::ProtocolId;
use crate::zcode::{Family, Plan};

use super::Capability;
use super::bearer;

/// Z.ai Global Coding Plan (`api.z.ai`).
pub(crate) const BASE_ZAI: &str = "https://api.z.ai/api/anthropic";
/// BigModel Coding Plan (`open.bigmodel.cn`).
pub(crate) const BASE_BIGMODEL: &str = "https://open.bigmodel.cn/api/anthropic";
/// Start Plan, shared by every login family.
pub(crate) const BASE_START: &str = "https://zcode.z.ai/api/v1/zcode-plan/anthropic";

/// What a pinned endpoint serves, kept beside the whitelist that identifies it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endpoint {
    /// A paid Coding Plan on one upstream family.
    Coding(Family),
    /// Start Plan, authenticated with the ZCode JWT.
    Start,
}

impl Endpoint {
    /// The plan whose built-in model list this endpoint serves. Coding Plan's
    /// personal and team tiers share one list, so `Individual` names both.
    pub(crate) const fn plan(self) -> Plan {
        match self {
            Self::Coding(_) => Plan::Individual,
            Self::Start => Plan::Start,
        }
    }
}

/// Identify a ZCode endpoint by its exact, canonical base URL.
pub(crate) fn endpoint(base_url: &str) -> Option<Endpoint> {
    let url = reqwest::Url::parse(base_url.trim()).ok()?;
    if url.scheme() != "https"
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port().is_some()
    {
        return None;
    }
    match (url.host_str()?, url.path().trim_end_matches('/')) {
        ("api.z.ai", "/api/anthropic") => Some(Endpoint::Coding(Family::Zai)),
        ("open.bigmodel.cn", "/api/anthropic") => Some(Endpoint::Coding(Family::Bigmodel)),
        ("zcode.z.ai", "/api/v1/zcode-plan/anthropic") => Some(Endpoint::Start),
        _ => None,
    }
}

/// The plan a pinned base URL serves, for the built-in model catalogue.
pub(crate) fn plan_for(base_url: &str) -> Option<Plan> {
    endpoint(base_url).map(Endpoint::plan)
}

/// Save-time base_url contract: exactly one of the three built-in API roots.
pub(crate) fn validate_base_url(base_url: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        endpoint(base_url).is_some(),
        "zcode base_url 只允许 {} / {} / {} 三个内置端点",
        BASE_ZAI,
        BASE_BIGMODEL,
        BASE_START
    );
    Ok(())
}

/// One capability per pinned row: native Anthropic Messages at `{base}/v1/messages`.
/// An unpinned row gets no capability — the relay fails closed rather than
/// sending an account bearer to an arbitrary host.
pub(crate) fn capabilities(base: &str) -> Vec<Capability> {
    if endpoint(base).is_none() {
        tracing::warn!(
            base_url = base,
            "zcode base_url is not whitelisted; no capability"
        );
        return Vec::new();
    }
    vec![bearer(
        ProtocolId::AnthropicMessages,
        format!("{}/v1/messages", base.trim_end_matches('/')),
    )]
}
