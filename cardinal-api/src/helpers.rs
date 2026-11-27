//! Pure validation helpers shared across gateway surfaces.

use jiff::Timestamp;

use crate::store::KeyTerms;

/// Longest label, in characters.
pub const MAX_LABEL_CHARS: usize = 64;

/// The trimmed label, or why it is refused.
pub fn label(text: &str) -> Result<&str, &'static str> {
    let label = text.trim();
    if label.is_empty() {
        return Err("label is required");
    }
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err("label must be at most 64 characters");
    }
    Ok(label)
}

/// The quota in micro-USD (`None` = unlimited), or why it is refused.
pub fn quota(quota_usd: Option<&str>) -> Result<Option<i64>, &'static str> {
    let Some(text) = quota_usd else {
        return Ok(None);
    };
    match crate::billing::parse_usd(text.trim()) {
        Some(microus) if microus >= 0 => Ok(Some(microus)),
        Some(_) => Err("quota_usd must not be negative"),
        None => Err("quota_usd must be a decimal USD string with at most 6 decimals"),
    }
}

/// The expiry (`None` = never expires), or why it is refused: a key cannot
/// be given an expiry at or before `now`.
pub fn expiry(
    expires_at: Option<Timestamp>,
    now: Timestamp,
) -> Result<Option<Timestamp>, &'static str> {
    match expires_at {
        Some(at) if at <= now => Err("expires_at must be in the future"),
        other => Ok(other),
    }
}

/// The trimmed label and validated terms of a key being created, or why
/// they are refused.
pub fn create<'a>(
    label_text: &'a str,
    expires_at: Option<Timestamp>,
    quota_usd: Option<&str>,
    route_aliases: Option<&[String]>,
    now: Timestamp,
) -> Result<(&'a str, KeyTerms), &'static str> {
    let label = label(label_text)?;
    let terms = KeyTerms {
        expires_at: expiry(expires_at, now)?,
        quota_microus: quota(quota_usd)?,
        route_aliases: route_aliases.map(<[String]>::to_vec),
    };
    Ok((label, terms))
}
