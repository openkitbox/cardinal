//! Pure catalog vocabulary: probe readings, service tiers and DNS regions.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

/// One model a key can list at its provider, with the attributes the list
/// carries. Most vendor endpoints return ids only; the optional fields are
/// populated when the wire says so. Two attribute namings are read:
/// OpenRouter-flavoured (`context_length`, `modalities.input`) and
/// DeepSeek/Kimi-flavoured (`context_window`, flat `input_modalities`, and the
/// effort block in any of its published shapes — see the model-list parser).
///
/// The struct is also the wire shape of a key's persisted model-list snapshot
/// (`gateway_provider_keys.models`), so it round-trips through serde; the
/// defaults keep older/partial payloads decodable.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProbeModel {
    pub id: String,
    /// Kiro's model pricing multiplier. Other providers leave this absent.
    #[serde(default, deserialize_with = "deserialize_rate_multiplier")]
    pub rate_multiplier: Option<f64>,
    /// Context window in tokens (`context_length` or `context_window`).
    #[serde(default)]
    pub context: Option<u64>,
    /// Longest reply in tokens (`max_output_tokens`).
    #[serde(default)]
    pub max_output: Option<u64>,
    /// Non-text input modalities, coarsened to the media family (`image`,
    /// `audio`, `video`, `pdf`, …). Vendors name them inconsistently — Kiro
    /// says `IMAGE`, OpenCode lists MIME types (`image/jpeg`) — so the parsed
    /// kind, not the wire token, is what a snapshot stores and a UI shows.
    #[serde(default)]
    pub input_modalities: Vec<String>,
    /// Reasoning effort levels the list says the model takes.
    #[serde(default)]
    pub effort_levels: Vec<String>,
    /// The vendor's default reasoning level, canonical; `None` when the list
    /// does not name one. Dispatch falls back to it when a client sends a
    /// level outside the closed vocabulary.
    #[serde(default)]
    pub default_effort: Option<String>,
    /// Service tiers the vendor says the model supports. Only Codex's catalogue
    /// currently supplies this; older snapshots decode to an empty list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_tiers: Vec<String>,
}

/// Read a vendor rate multiplier tolerantly. The field is optional metadata, so
/// a malformed, non-positive, or non-finite value degrades to `None` instead of
/// rejecting the whole model list or a persisted snapshot that carries it.
pub fn deserialize_rate_multiplier<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = <Option<serde_json::Value> as serde::Deserialize>::deserialize(deserializer)?;
    Ok(value
        .as_ref()
        .and_then(serde_json::Value::as_f64)
        .filter(|value| value.is_finite() && *value > 0.0))
}

/// Speed tier configured for a single route model. Serialized with the same
/// snake_case literals the admin API accepts, so an absent field means
/// [`Self::Standard`] in persisted route entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

/// OAuth client family used by the official Antigravity clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    Personal,
    Business,
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(feature = "sqlx", sqlx(type_name = "text", rename_all = "lowercase"))]
#[serde(rename_all = "lowercase")]
pub enum Dns {
    #[default]
    Overseas,
    Domestic,
}

impl fmt::Display for Dns {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Overseas => "overseas",
            Self::Domestic => "domestic",
        })
    }
}

impl FromStr for Dns {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "overseas" => Ok(Self::Overseas),
            "domestic" => Ok(Self::Domestic),
            _ => Err(anyhow::anyhow!("unknown DNS region: {value}")),
        }
    }
}
