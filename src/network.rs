pub use cardinal_api::catalog::Dns;
use sha2::{Digest as _, Sha256};
use std::{fmt, net::IpAddr};

/// Fixed, input-free errors for proxy parsing. Neither `Display` nor `Debug`
/// echoes the URL, the host or any credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyError {
    /// The URL could not be parsed.
    InvalidUrl,
    /// Only `https` and `socks5` proxies are supported.
    UnsupportedScheme,
    /// The URL has no host.
    MissingHost,
    /// The port is missing or out of range.
    InvalidPort,
    /// A query or fragment is not allowed on a proxy endpoint.
    QueryOrFragment,
    /// Credentials are present but incomplete (or malformed).
    InvalidCredentials,
    /// The endpoint is a local or non-global address.
    DisallowedAddress,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidUrl => "proxy URL is invalid",
            Self::UnsupportedScheme => "proxy scheme is not supported",
            Self::MissingHost => "proxy URL has no host",
            Self::InvalidPort => "proxy URL port is invalid",
            Self::QueryOrFragment => "proxy URL must not contain a query or fragment",
            Self::InvalidCredentials => "proxy credentials are incomplete",
            Self::DisallowedAddress => "proxy address is not allowed",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for ProxyError {}

/// A validated account-level proxy endpoint.
///
/// The full URL (including credentials) is kept privately so it can be handed
/// to reqwest for sending. `Debug`/`Display` are deliberately opaque: no part
/// of the endpoint or its credentials may reach a log or an error string.
#[derive(Clone)]
pub struct ProxySpec {
    url: reqwest::Url,
    host: String,
    port: u16,
    username: String,
    password: Option<String>,
    /// SHA-256 of the canonical URL; irreversible, safe for cache keys and logs.
    identity: String,
}

impl ProxySpec {
    /// Parse and validate a proxy URL. Accepts `https://host:port` and
    /// `socks5://host:port`, each with optional URL credentials. The port may be
    /// explicit or omitted (the scheme's default is then used); plaintext
    /// `http`, `socks5h`, query/fragment, empty or one-sided credentials and
    /// local/private literal addresses are refused.
    pub fn parse(input: &str) -> Result<Self, ProxyError> {
        let url = reqwest::Url::parse(input).map_err(|_| ProxyError::InvalidUrl)?;
        match url.scheme() {
            "https" | "socks5" => {}
            _ => return Err(ProxyError::UnsupportedScheme),
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(ProxyError::QueryOrFragment);
        }
        let host = url.host_str().ok_or(ProxyError::MissingHost)?.to_owned();
        if host.is_empty() {
            return Err(ProxyError::MissingHost);
        }
        // `port_or_known_default()` keeps an explicitly written scheme-default
        // port (e.g. `https://host:443`) instead of normalising it away the way
        // `port()` does, and supplies the scheme default when the port is
        // omitted. Both are safe here: the proxy port does not take part in the
        // upstream target SSRF check (`validate_destination` still owns that).
        // `Url::parse` still rejects out-of-range values and port 0 is unusable.
        let port = url
            .port_or_known_default()
            .filter(|port| *port != 0)
            .ok_or(ProxyError::InvalidPort)?;

        let username = url.username();
        let password = url.password();
        let (username, password) = match (username.is_empty(), password) {
            (true, None) => (String::new(), None),
            (true, Some(_)) => return Err(ProxyError::InvalidCredentials),
            (false, Some(password)) if !password.is_empty() => {
                (username.to_owned(), Some(password.to_owned()))
            }
            (false, _) => return Err(ProxyError::InvalidCredentials),
        };

        // `url::host_str()` returns IPv6 literals with brackets (`[::1]`), which
        // `IpAddr::parse` rejects. Normalise once here so the stored host is the
        // same literal form used by the allowlist check below and by the
        // resolver-facing `host()` accessor; the full URL (and therefore
        // `to_reqwest_proxy`) is untouched.
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host.as_str())
            .to_owned();
        // IP-literal endpoints share the upstream address policy. Hostnames are
        // resolved by the transport's secure resolver, whose answers are checked
        // against the same allowlist when the client is constructed; the target
        // itself is still validated by `validate_destination`.
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !is_global_unicast(ip) {
                return Err(ProxyError::DisallowedAddress);
            }
        } else if is_local_hostname(&host) {
            return Err(ProxyError::DisallowedAddress);
        }

        let mut hasher = Sha256::new();
        hasher.update(url.as_str().as_bytes());
        let digest = hasher.finalize();
        let identity = hex::encode(digest);

        Ok(Self {
            url,
            host,
            port,
            username,
            password,
            identity,
        })
    }

    /// Irreversible, stable identity for client-pool partitioning.
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// Parse the proxy configured on an account row. Every write path validates
    /// the URL before it is stored, so a failure here is defensive: degrade to
    /// the direct path with a redacted warning that never echoes the URL.
    pub fn from_stored(url: Option<&str>, key_id: i64) -> Option<Self> {
        let url = url?;
        match Self::parse(url) {
            Ok(spec) => Some(spec),
            Err(_) => {
                tracing::warn!(
                    key_id,
                    "stored proxy configuration is invalid; sending directly"
                );
                None
            }
        }
    }

    /// Proxy scheme: `https` or `socks5`.
    pub fn scheme(&self) -> &str {
        self.url.scheme()
    }

    /// Proxy endpoint host, normalised to an unbracketed IP literal when the
    /// endpoint is IPv6 (safe for the resolver and for diagnostics).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Proxy endpoint port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Proxy username, or an empty string for an unauthenticated proxy.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Proxy password, if credentials are configured.
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    /// Build the reqwest `Proxy` that carries credentials to the connector.
    pub fn to_reqwest_proxy(&self) -> Result<reqwest::Proxy, ProxyError> {
        reqwest::Proxy::all(self.url.as_str()).map_err(|_| ProxyError::InvalidUrl)
    }
}

impl fmt::Debug for ProxySpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProxySpec(<redacted>)")
    }
}

impl fmt::Display for ProxySpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("proxy(<redacted>)")
    }
}

fn is_local_hostname(host: &str) -> bool {
    matches!(host, "localhost" | "metadata.google.internal")
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
}

/// Global-unicast allowlist. Explicitly excludes the ranges that matter for
/// SSRF, including RFC6598 (cloud metadata) and every IPv6 form that embeds an
/// IPv4 address (B §3.3 item 4).
pub(crate) fn is_global_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            !(v4.is_private()
        || octets[0] == 0
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        // RFC6598 carrier-grade NAT, includes 100.100.100.200 metadata
        || octets[0] == 100 && (64..128).contains(&octets[1])
        // 192.0.0.0/24, 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 240.0.0.0/4
        || octets[0] == 192 && octets[1] == 0 && octets[2] == 0
        || octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
        || octets[0] == 192 && octets[1] == 88 && octets[2] == 99
        || octets[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_global_unicast(IpAddr::V4(mapped));
            }
            // IPv4-compatible ::x/96 is deprecated and must not be used as a target.
            if v6.segments()[..6].iter().all(|segment| *segment == 0) {
                return false;
            }
            let segments = v6.segments();
            !(v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // unique local fc00::/7
        || segments[0] & 0xfe00 == 0xfc00
        // link-local fe80::/10
        || segments[0] & 0xffc0 == 0xfe80
        // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
        || (segments[0] == 0x64 && segments[1] == 0xff9b)
        // 6to4 2002::/16, Teredo 2001::/32
        || segments[0] == 0x2002
        // 2001:db8::/32 documentation
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        // 2001:2::/48 benchmarking and 3fff::/20 documentation
        || (segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0)
        || (segments[0] == 0x3fff && segments[1] & 0xf000 == 0)
        || (segments[0] == 0x2001 && segments[1] == 0))
        }
    }
}
