//! Antigravity's Gemini-shaped Cloud Code inference capability.

use crate::protocol::ProtocolId;
use crate::providers::AuthScheme;

use super::Capability;

pub(super) fn capabilities(base: &str) -> Vec<Capability> {
    vec![Capability {
        protocol: ProtocolId::Gemini,
        endpoint: format!("{base}/v1internal:generateContent"),
        stream_endpoint: Some(format!("{base}/v1internal:streamGenerateContent")),
        auth_scheme: AuthScheme::Bearer,
        claude_only: false,
    }]
}

/// Antigravity is the only provider allowed to use the Gemini upstream adapter.
/// Native Gemini remains passthrough; the three existing conversational clients
/// may select this Gemini target, while every other pair fails closed.
pub(super) fn select(caps: &[Capability], client: ProtocolId) -> Option<&Capability> {
    if matches!(
        client,
        ProtocolId::Gemini
            | ProtocolId::OpenAiChat
            | ProtocolId::AnthropicMessages
            | ProtocolId::OpenAiResponses
    ) {
        caps.iter().find(|cap| cap.protocol == ProtocolId::Gemini)
    } else {
        None
    }
}
