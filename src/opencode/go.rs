//! Official Go endpoint identity and the pure 429 body fact. No I/O, mutable
//! state, or local backoff policy lives here; a Go refusal is an ordinary 429
//! and rests its own account through the shared failover policy. The
//! classifier only tells the failover taxonomy whether a 429 body reports a
//! workspace concurrency refusal (a transient capacity verdict) or a generic
//! rate limit; durations stay in `relay::failover`.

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

/// Whether a 429 error body reports a workspace/model concurrency refusal
/// rather than a generic short rate limit. Pure body classification: no I/O
/// and no policy — the failover layer maps the variant to its backoff.
#[must_use]
pub fn is_concurrency_limit(body: &str) -> bool {
    static PATTERN: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    PATTERN
        .get_or_init(|| {
            regex::Regex::new(
                r"(?i)concurrency[ _-]?limit|too many concurrent|concurrent (?:request|connection)s? (?:limit|exceeded)|并发(?:数)?(?:上限|限制|已满|超限)",
            )
            .ok()
        })
        .as_ref()
        .is_some_and(|pattern| pattern.is_match(body))
}
