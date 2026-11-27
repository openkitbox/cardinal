//! The Kiro OIDC credential bundle: the exact JSON persisted in
//! `gateway_provider_keys.oauth` and accepted by the admin key API. Pure data
//! — validation and freshness decisions only, no I/O and no vendor knowledge.
pub use cardinal_api::wire::{AuthMethod, KiroOAuth, parse_import_credentials, valid_region};

/// Whether an endpoint is exactly the KAS origin for `api_region`:
/// `https://runtime.{api_region}.kiro.dev` on port 443, with no userinfo, query,
/// fragment, or non-root path.
pub fn kas_endpoint_matches(endpoint: &str, api_region: &str) -> bool {
    if !valid_region(api_region) {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case(&format!("runtime.{api_region}.kiro.dev"))
        })
}
