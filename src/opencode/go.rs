//! Official Go endpoint identity. No I/O, mutable state, or local backoff
//! policy lives here; a Go refusal is an ordinary 429 and rests its own
//! account through the shared failover policy.

/// Both documented Go base paths share the same official service. Provider names
/// and route labels are not evidence of service identity.
#[must_use]
pub fn is_opencode_go_url(base_url: &str) -> bool {
    reqwest::Url::parse(base_url.trim()).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some("opencode.ai")
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && matches!(
                url.path().trim_end_matches('/'),
                "/zen/go" | "/inference/go"
            )
    })
}
