use crate::store::Principal;

/// Why a matched key still may not call: the key is disabled, its owning
/// user is disabled, or the key has expired at `now`. `None` = admitted.
/// Messages name the key by its label, never by its value. Shared with the
/// user usage surface (`user_usage`), which admits the same keys.
pub(crate) fn refusal(principal: &Principal, now: jiff::Timestamp) -> Option<String> {
    if !principal.key_enabled {
        return Some(format!("the API key '{}' is disabled", principal.key_label));
    }
    if !principal.user_enabled {
        return Some("the account owning this API key is disabled".to_owned());
    }
    if principal
        .key_expires_at
        .is_some_and(|expires_at| expires_at <= now)
    {
        return Some(format!("the API key '{}' has expired", principal.key_label));
    }
    None
}
