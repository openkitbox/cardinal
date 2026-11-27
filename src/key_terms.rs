//! Gateway key terms: validation of the label, expiry and quota a key is
//! created or edited with. Pure functions shared by the admin API and the
//! self-service API; handlers only wrap the error message in a 400.
//!
//! Rules: a label is non-empty after trimming and at most
//! [`MAX_LABEL_CHARS`] characters; a quota is a non-negative decimal USD
//! string (see [`crate::billing::parse_usd`]) stored as micro-USD, a
//! cumulative cap that never resets; an expiry must lie after `now`.
//!
//! [`create`] and [`patch`] turn a create request or a [`PatchBody`] into
//! the store values both APIs write; they stay free of I/O.

use jiff::Timestamp;
use serde::Deserialize;

use crate::store::GatewayKeyPatch;
pub use cardinal_api::helpers::{MAX_LABEL_CHARS, create, expiry, label, quota};

/// The JSON body of a key PATCH, shared by `PATCH /api/gateway-keys/{id}`
/// and `PATCH /user/keys/{id}`.
#[derive(Debug, Deserialize)]
pub struct PatchBody {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Three-state: absent = untouched, null = never expires, RFC 3339 = set.
    #[serde(default, deserialize_with = "crate::tri_state::deserialize")]
    pub expires_at: Option<Option<Timestamp>>,
    /// Three-state: absent = untouched, null = unlimited, decimal USD
    /// string = set the cap.
    #[serde(default, deserialize_with = "crate::tri_state::deserialize")]
    pub quota_usd: Option<Option<String>>,
}

/// The JSON body of an administrator gateway-key PATCH. Unlike the
/// self-service [`PatchBody`], administrators may change the key's route
/// whitelist.
#[derive(Debug, Deserialize)]
pub struct AdminPatchBody {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Three-state: absent = untouched, null = never expires, RFC 3339 = set.
    #[serde(default, deserialize_with = "crate::tri_state::deserialize")]
    pub expires_at: Option<Option<Timestamp>>,
    /// Three-state: absent = untouched, null = unlimited, decimal USD
    /// string = set the cap.
    #[serde(default, deserialize_with = "crate::tri_state::deserialize")]
    pub quota_usd: Option<Option<String>>,
    /// Three-state: absent = untouched, null = inherit, array = whitelist.
    #[serde(default, deserialize_with = "crate::tri_state::deserialize")]
    pub route_aliases: Option<Option<Vec<String>>>,
}

/// Validate a key PATCH body into a store patch, or the 400 message.
pub fn patch(body: &PatchBody, now: Timestamp) -> Result<GatewayKeyPatch<'_>, &'static str> {
    Ok(GatewayKeyPatch {
        label: body.label.as_deref().map(label).transpose()?,
        enabled: body.enabled,
        expires_at: body
            .expires_at
            .map(|expires_at| expiry(expires_at, now))
            .transpose()?,
        quota_microus: body
            .quota_usd
            .as_ref()
            .map(|cap| quota(cap.as_deref()))
            .transpose()?,
        route_aliases: None,
    })
}

/// Validate an administrator key PATCH body into a store patch.
pub fn admin_patch(
    body: &AdminPatchBody,
    now: Timestamp,
) -> Result<GatewayKeyPatch<'_>, &'static str> {
    Ok(GatewayKeyPatch {
        label: body.label.as_deref().map(label).transpose()?,
        enabled: body.enabled,
        expires_at: body
            .expires_at
            .map(|expires_at| expiry(expires_at, now))
            .transpose()?,
        quota_microus: body
            .quota_usd
            .as_ref()
            .map(|cap| quota(cap.as_deref()))
            .transpose()?,
        route_aliases: body
            .route_aliases
            .as_ref()
            .map(|aliases| aliases.as_deref()),
    })
}
