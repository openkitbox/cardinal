//! OpenAI-only service tier: pure decisions shared by route persistence,
//! upstream injection and variant pricing. This module owns no state and
//! performs no I/O — it only interprets strings, model IDs and advertised
//! capability lists given to it.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

/// Speed tier configured for a single route model. Serialized with the same
/// snake_case literals the admin API accepts, so an absent field means
/// [`Self::Standard`] in persisted route entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenAiServiceTier {
    #[default]
    Standard,
    Fast,
    Ultrafast,
}

/// Models that support Ultrafast on the public OpenAI API. Its model listing
/// does not advertise service tiers, so capability checks need this static
/// whitelist in addition to the provider's own snapshot.
pub const PUBLIC_API_ULTRAFAST_MODELS: &[&str] =
    &["gpt-6-astra", "gpt-6.1-sol", "gpt-6.2-astra", "gpt-6.2-sol"];

impl OpenAiServiceTier {
    /// Parse a configured literal, mapping the upstream's `priority` alias to
    /// [`Self::Fast`]; every other string is refused.
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        match input {
            "standard" => Ok(Self::Standard),
            "fast" | "priority" => Ok(Self::Fast),
            "ultrafast" => Ok(Self::Ultrafast),
            _ => Err("service_tier must be standard, fast, priority or ultrafast"),
        }
    }

    /// The Responses `service_tier` value to send upstream; Standard sends no
    /// field at all so the upstream default is preserved.
    #[must_use]
    pub fn upstream_literal(self) -> Option<&'static str> {
        match self {
            Self::Standard => None,
            Self::Fast => Some("priority"),
            Self::Ultrafast => Some("ultrafast"),
        }
    }

    /// Local price key for this tier. Standard borrows the model ID; only a
    /// non-standard tier allocates a suffixed variant key.
    #[must_use]
    pub fn price_model<'a>(self, model: &'a str) -> Cow<'a, str> {
        match self {
            Self::Standard => Cow::Borrowed(model),
            Self::Fast => Cow::Owned(format!("{model}#fast")),
            Self::Ultrafast => Cow::Owned(format!("{model}#ultrafast")),
        }
    }

    /// Whether `model_id` supports this tier, using the provider's advertised
    /// tier names plus the public API whitelist. Advertised names are compared
    /// case-insensitively and unknown names are ignored.
    #[must_use]
    pub fn supports(self, model_id: &str, advertised: &[String]) -> bool {
        match self {
            Self::Standard => true,
            Self::Fast => advertised.iter().any(|tier| {
                tier.eq_ignore_ascii_case("fast") || tier.eq_ignore_ascii_case("priority")
            }),
            Self::Ultrafast => {
                PUBLIC_API_ULTRAFAST_MODELS.contains(&model_id)
                    || advertised
                        .iter()
                        .any(|tier| tier.eq_ignore_ascii_case("ultrafast"))
            }
        }
    }
}
