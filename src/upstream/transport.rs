//! Outbound HTTP transport (A §5 `transport`, §7.4; B §3.3, §4.7).
//!
//! One long-lived client per process with bounded resources:
//! - environment proxies are ignored, so `*_PROXY` cannot reroute upstream
//!   traffic past the destination policy (B §3.3 item 5);
//! - connect/opening/idle/total deadlines come from the caller's shared budget;
//! - JSON bodies and SSE frames are read incrementally and refused past their
//!   limit instead of being buffered without bound;
//! - transport performs exactly one send; retry policy belongs to the relay.

use super::dns::{Dns, HickoryResolver, Resolvers};
use super::proxy::{ProxySpec, configure_client_builder};
use crate::protocol::Prepared;
use crate::protocol::ProtocolId;
use crate::protocol::wire::{WireError, WireFrame, WireFramer};
use jiff::SignedDuration;
use jiff::Timestamp;
use reqwest::header::{CONTENT_TYPE, HeaderMap, RETRY_AFTER};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Shared deadline and size budget (A §7.4 is the single owner of the time
/// values; B §4.7 owns the wire limits).
#[derive(Clone, Debug)]
pub struct Limits {
    pub connect: Duration,
    pub opening: Duration,
    pub idle: Duration,
    pub total: Duration,
    pub max_json_bytes: usize,
    /// Inbound request-body read deadline: how long the gateway waits for the
    /// client to finish sending the body before it gives up with 408. Distinct
    /// from `max_json_bytes` (a size cap) — this is a TIME cap on the read, so a
    /// slow or stalled client (e.g. a request trickling through a CDN/tunnel)
    /// cannot hold the connection open indefinitely while the relay sits
    /// "connecting" without ever dispatching.
    pub body_read: Duration,
    /// Test-only affordance: permits plaintext loopback URLs. Production policy
    /// requires HTTPS to a validated global destination (B §3.3).
    pub allow_plaintext_loopback: bool,
    /// Ports other than 443 that an audited destination policy explicitly allows.
    pub allowed_ports: Vec<u16>,
    /// Development-only escape for environments whose resolver maps every domain
    /// into a private range (fake-IP proxies). Production must keep this false:
    /// it disables the address-class allowlist (B §3.3).
    pub allow_private_destinations: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            // Response-header deadline (1 minute): waiting for the first byte is
            // the one phase no other bound covers (`connect` ends at the socket,
            // `idle` starts at the first frame). A big prompt on a slow upstream
            // (kimi's coding-plan endpoint takes >30s to first byte on a cache
            // miss; measured p99 total 103s, and the slowest legitimate antb
            // request on prod was 124s) is slow to start anywhere, so the relay
            // fails over instead of calling it dead — but 600s only matched the
            // client's own give-up. 60s covers the observed p99 start with
            // headroom.
            opening: Duration::from_secs(60),
            // Inter-frame silence budget (5 minutes): third-party coding-plan
            // relays stall mid-stream for minutes at a time (glm-code normal
            // streams run up to 22min; official kimi 343s max with continuous
            // deltas). 60s cut real thinking-phase silences; 300s aligns with
            // the client-side consensus (new-api STREAMING_TIMEOUT, Codex
            // stream_idle_timeout_ms). A truly dead connection is cut by this,
            // and the pump reports the truncation (see drive_stream).
            idle: Duration::from_secs(300),
            // Whole-dispatch cap: must clear opening plus a long stream; a stalled
            // stream is cut by idle long before this ever fires.
            total: Duration::from_secs(3600),
            max_json_bytes: 32 * 1024 * 1024,
            // Inbound body read deadline (2 minutes): a normal chat body lands in
            // well under a second; 120s absorbs a slow client/CDN hop without ever
            // being the path that stalls an ordinary request.
            body_read: Duration::from_secs(120),
            allow_plaintext_loopback: false,
            allowed_ports: Vec::new(),
            allow_private_destinations: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    Connect,
    Timeout,
    /// Upstream returned a non-success status; `body` is a bounded capture
    /// (≤ [`MAX_ERROR_BODY`] bytes) of the vendor's error body, so the relay can
    /// classify the failure and the attempt log shows the vendor's own words.
    /// The two raw header captures feed the cooldown's recovery-time ladder
    /// (parsing lives in [`Self`], policy in `failover`).
    Status {
        status: u16,
        /// Raw `Retry-After` header value (integer or float seconds).
        retry_after: Option<String>,
        /// Raw value of a vendor reset header (any `*reset*ratelimit*` name).
        reset_header: Option<String>,
        body: bytes::Bytes,
    },
    BodyTooLarge,
    InvalidBody,
    /// The client disconnected while the relay was reading from upstream.
    ClientGone,
}

/// `Retry-After` header value → relative duration. Integer or float seconds
/// (the HTTP-date form is not parsed — no vendor in evidence sends it).
pub fn parse_retry_after(raw: &str) -> Option<SignedDuration> {
    let secs = raw.trim().parse::<f64>().ok()?;
    (secs > 0.).then(|| SignedDuration::from_millis((secs * 1000.) as i64))
}

/// A vendor reset header (`*reset*ratelimit*`) → absolute reset time. RFC 3339
/// timestamp, epoch seconds (>1e9) or milliseconds (>1e12), or a single-unit
/// duration (`26s`, `5m`, `1h`) anchored at `now`.
pub fn parse_reset_header(raw: &str, now: Timestamp) -> Option<Timestamp> {
    let raw = raw.trim();
    if let Ok(t) = raw.parse::<Timestamp>() {
        return Some(t);
    }
    if let Ok(n) = raw.parse::<i64>() {
        let t = if n > 1_000_000_000_000 {
            Timestamp::from_millisecond(n).ok()
        } else {
            Timestamp::from_second(n).ok()
        };
        return t;
    }
    // Single-unit duration: "<float><s|m|h>". Strip an ASCII suffix instead
    // of slicing at the last byte: a non-ASCII tail is not a char boundary.
    let (digits, multiplier) = if let Some(digits) = raw.strip_suffix('s') {
        (digits, 1)
    } else if let Some(digits) = raw.strip_suffix('m') {
        (digits, 60)
    } else {
        (raw.strip_suffix('h')?, 3600)
    };
    let secs = digits.parse::<f64>().ok()?;
    if secs > 0. {
        // Checked add: an absurd header saturates the float→int cast near
        // i64::MAX and would overflow `now + duration`.
        let millis = (secs * 1000. * multiplier as f64) as i64;
        now.checked_add(SignedDuration::from_millis(millis)).ok()
    } else {
        None
    }
}

impl TransportError {
    /// The upstream's `Retry-After` ask, parsed from the raw capture.
    pub fn retry_after(&self) -> Option<SignedDuration> {
        match self {
            Self::Status {
                retry_after: Some(raw),
                ..
            } => parse_retry_after(raw),
            _ => None,
        }
    }
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status { status, body, .. } => {
                let snippet = body_snippet(body);
                if snippet.is_empty() {
                    write!(formatter, "upstream HTTP {status}")
                } else {
                    write!(formatter, "upstream HTTP {status}: {snippet}")
                }
            }
            Self::Connect => formatter.write_str("upstream connection failed"),
            Self::Timeout => formatter.write_str("upstream timed out"),
            Self::BodyTooLarge => formatter.write_str("upstream body exceeded the limit"),
            Self::InvalidBody => formatter.write_str("upstream body could not be read"),
            Self::ClientGone => formatter.write_str("client disconnected"),
        }
    }
}

impl std::error::Error for TransportError {}

/// The HTTP version a pooled client speaks.
///
/// Every ordinary upstream stays on HTTP/1.1 (the behaviour the gateway had
/// before HTTP/2 was compiled in: one request per connection turn, bodies sent
/// before the response is read). [`Http::H2`] is the full-duplex client a
/// Connect bidi stream needs: the request body keeps flowing while the
/// response streams back, which HTTP/1.1 cannot do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Http {
    H1,
    H2,
}

const MAX_POOLED_CLIENTS: usize = 64;
const VERIFIED_DESTINATION_TTL: Duration = Duration::from_secs(30);
const MAX_VERIFIED_DESTINATIONS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Scheme {
    Http,
    Https,
}

/// Per-destination clients keyed by validated address and HTTP version. The
/// address is part of the pool identity so connections are never reused across
/// a re-resolved host; the version, so a bidi stream never lands on an HTTP/1.1
/// connection. The final component is the proxy identity (`None` for the
/// no-proxy path), so proxied clients are isolated from each other and from the
/// direct path without ever putting the proxy URL in a cache key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ClientKey {
    scheme: String,
    host: String,
    port: u16,
    pinned: Vec<IpAddr>,
    http: Http,
    dns: Dns,
    proxy_identity: Option<String>,
}

/// Cache key for short-TTL verified DNS destinations. Includes the scheme and
/// policy flags so entries validated under one policy (e.g. loopback HTTP) can
/// never satisfy a stricter check (e.g. HTTPS without private destinations).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct VerifiedDestKey {
    scheme: Scheme,
    host: String,
    port: u16,
    dns: Dns,
    allow_plaintext_loopback: bool,
    allow_private_destinations: bool,
}

type ClientPool = HashMap<ClientKey, (reqwest::Client, Instant)>;
type VerifiedDestCache = HashMap<VerifiedDestKey, (Destination, Instant)>;

/// Process-wide outbound transport.
#[derive(Clone)]
pub struct Transport {
    clients: Arc<Mutex<ClientPool>>,
    verified_destinations: Arc<Mutex<VerifiedDestCache>>,
    resolvers: Resolvers,
    limits: Limits,
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Transport")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Destination decision for one URL (B §3.3 items 2, 4, 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    pub host: String,
    pub port: u16,
    pub address: IpAddr,
    /// Every validated address for the host. All are pinned so the client can
    /// still use Happy Eyeballs across address families (B §3.3 item 5).
    pub addresses: Vec<IpAddr>,
}

/// Save-time endpoint check for administrator input.
///
/// DNS is intentionally not resolved here (the send path validates the
/// resolved address again, including rebinding); literal private/loopback
/// addresses and well-known local hostnames are refused up front so an
/// obviously internal endpoint cannot be persisted.
pub fn validate_saved_endpoint(url: &str, allow_private: bool) -> anyhow::Result<()> {
    let parsed =
        reqwest::Url::parse(url).map_err(|_| anyhow::anyhow!("endpoint is not a valid URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("endpoint must not contain a username or password");
    }
    if parsed.fragment().is_some() {
        anyhow::bail!("endpoint must not contain a fragment");
    }
    for (key, _) in parsed.query_pairs() {
        let key = key.to_ascii_lowercase();
        if [
            "api_key",
            "apikey",
            "access_token",
            "token",
            "secret",
            "password",
            "key",
        ]
        .iter()
        .any(|sensitive| key == *sensitive)
        {
            anyhow::bail!("endpoint query must not contain credential parameters");
        }
    }
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("endpoint must use http(s)");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("endpoint is missing a hostname"))?;
    if !allow_private {
        let local = matches!(host, "localhost")
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal")
            || host == "metadata.google.internal";
        if local {
            anyhow::bail!("endpoint must not point to a local or internal host");
        }
        if let Ok(ip) = host.parse::<IpAddr>()
            && !is_global_unicast(ip)
        {
            anyhow::bail!("endpoint must not point to an internal or reserved address");
        }
    }
    Ok(())
}
struct CheckedUrl {
    scheme: Scheme,
    host: String,
    port: u16,
}

fn normalize_addresses(mut addresses: Vec<IpAddr>) -> Vec<IpAddr> {
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

fn parse_and_check_url(
    url: &str,
    allow_plaintext_loopback: bool,
    allow_ports: &[u16],
) -> Result<CheckedUrl, TransportError> {
    if url.chars().any(char::is_control) {
        return Err(TransportError::Connect);
    }
    let parsed = reqwest::Url::parse(url).map_err(|_| TransportError::Connect)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(TransportError::Connect);
    }
    let host = parsed.host_str().ok_or(TransportError::Connect)?.to_owned();
    let loopback_host = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    let scheme = match parsed.scheme() {
        "https" => Scheme::Https,
        "http" if allow_plaintext_loopback && loopback_host => Scheme::Http,
        _ => return Err(TransportError::Connect),
    };
    let port = parsed
        .port_or_known_default()
        .ok_or(TransportError::Connect)?;
    let loopback_plaintext = allow_plaintext_loopback && scheme == Scheme::Http && loopback_host;
    if !loopback_plaintext && port != 443 && !allow_ports.contains(&port) {
        return Err(TransportError::Connect);
    }
    if parsed
        .path()
        .contains(|character: char| character.is_control())
    {
        return Err(TransportError::Connect);
    }
    Ok(CheckedUrl { scheme, host, port })
}

fn verify_resolved_addresses(
    scheme: Scheme,
    host: String,
    port: u16,
    resolved: Vec<IpAddr>,
    allow_plaintext_loopback: bool,
    allow_private_destinations: bool,
) -> Result<Destination, TransportError> {
    if resolved.is_empty() {
        return Err(TransportError::Connect);
    }
    // Every resolved address must be acceptable: one private answer refuses the
    // whole host, so a split-horizon/rebinding record cannot smuggle a private
    // target past the check.
    for ip in &resolved {
        let loopback = ip.is_loopback();
        if allow_plaintext_loopback && loopback && scheme == Scheme::Http {
            continue;
        }
        if !allow_private_destinations && !is_global_unicast(*ip) {
            return Err(TransportError::Connect);
        }
    }
    let addresses = normalize_addresses(resolved);
    let address = addresses.first().copied().ok_or(TransportError::Connect)?;
    Ok(Destination {
        host,
        port,
        address,
        addresses,
    })
}

fn build_client_key(
    scheme: &str,
    destination: &Destination,
    http: Http,
    dns: Dns,
    proxy: Option<&ProxySpec>,
) -> ClientKey {
    // A proxied socket reaches the proxy, not the upstream address, so the
    // upstream DNS answer is irrelevant to that client's pool identity.
    let pinned = if proxy.is_some() {
        Vec::new()
    } else {
        normalize_addresses(destination.addresses.clone())
    };
    ClientKey {
        scheme: scheme.to_owned(),
        host: destination.host.clone(),
        port: destination.port,
        pinned,
        http,
        dns,
        proxy_identity: proxy.map(|spec| spec.identity().to_owned()),
    }
}

fn get_pooled_client(
    clients: &mut ClientPool,
    key: &ClientKey,
    now: Instant,
) -> Option<reqwest::Client> {
    let (client, last_used) = clients.get_mut(key)?;
    *last_used = now;
    Some(client.clone())
}

fn insert_pooled_client(
    clients: &mut ClientPool,
    key: ClientKey,
    client: reqwest::Client,
    now: Instant,
) -> reqwest::Client {
    if let Some((existing, last_used)) = clients.get_mut(&key) {
        *last_used = now;
        return existing.clone();
    }
    while clients.len() >= MAX_POOLED_CLIENTS {
        let Some(oldest_key) = clients
            .iter()
            .min_by_key(|(_, (_, last_used))| *last_used)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        clients.remove(&oldest_key);
    }
    clients.insert(key, (client.clone(), now));
    client
}

fn get_verified_destination(
    cache: &mut VerifiedDestCache,
    key: &VerifiedDestKey,
    now: Instant,
) -> Option<Destination> {
    if let Some((destination, expires_at)) = cache.get(key) {
        if *expires_at > now {
            return Some(destination.clone());
        }
        cache.remove(key);
    }
    None
}

fn insert_verified_destination(
    cache: &mut VerifiedDestCache,
    key: VerifiedDestKey,
    destination: Destination,
    now: Instant,
) {
    let Some(expires_at) = now.checked_add(VERIFIED_DESTINATION_TTL) else {
        return;
    };
    if !cache.contains_key(&key) && cache.len() >= MAX_VERIFIED_DESTINATIONS {
        cache.retain(|_, (_, entry_expires_at)| *entry_expires_at > now);
        while cache.len() >= MAX_VERIFIED_DESTINATIONS {
            let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, (_, entry_expires_at))| *entry_expires_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            cache.remove(&oldest_key);
        }
    }
    cache.insert(key, (destination, expires_at));
}

pub(crate) use crate::network::is_global_unicast;

/// Validate a proxy endpoint's resolved addresses against the global-unicast
/// allowlist. Every egress client that configures a proxy must call this before
/// building its client: the secure resolver performs DNS only and never filters
/// answers, so a domain-type proxy could otherwise reach a private address.
/// Fail closed on a resolution error, an empty answer or any disallowed answer.
/// IP literals were pre-checked in `ProxySpec::parse`, and `resolve_all`
/// short-circuits them identically.
pub(crate) async fn validate_proxy_endpoint(
    spec: &ProxySpec,
    resolver: &HickoryResolver,
) -> Result<(), TransportError> {
    let resolved = resolver
        .resolve_all(spec.host())
        .await
        .map_err(|_| TransportError::Connect)?;
    if !proxy_endpoint_addresses_allowed(&resolved) {
        return Err(TransportError::Connect);
    }
    Ok(())
}

/// A proxy endpoint's DNS answers must all pass the same global-unicast
/// allowlist as an upstream target. An empty answer and a single private answer
/// both fail closed; `HickoryResolver::resolve_all` does not filter addresses.
fn proxy_endpoint_addresses_allowed(addresses: &[IpAddr]) -> bool {
    !addresses.is_empty() && addresses.iter().all(|ip| is_global_unicast(*ip))
}

#[derive(Clone, Copy)]
enum ClientMode {
    Pooled,
    Fresh,
}

/// Pool/fresh decision and the account proxy travel together through the two
/// `send_with_headers` entry points into the shared send path.
#[derive(Clone, Copy)]
struct SendOptions<'a> {
    proxy: Option<&'a ProxySpec>,
    mode: ClientMode,
}

impl Transport {
    fn clients_lock(&self) -> std::sync::MutexGuard<'_, ClientPool> {
        match self.clients.lock() {
            Ok(guard) => guard,
            Err(error) => {
                tracing::warn!("upstream client pool mutex was poisoned; recovering its state");
                error.into_inner()
            }
        }
    }

    fn verified_destinations_lock(&self) -> std::sync::MutexGuard<'_, VerifiedDestCache> {
        match self.verified_destinations.lock() {
            Ok(guard) => guard,
            Err(error) => {
                tracing::warn!(
                    "verified destination cache mutex was poisoned; clearing cached entries"
                );
                let mut guard = error.into_inner();
                guard.clear();
                guard
            }
        }
    }

    pub fn new(limits: Limits) -> anyhow::Result<Self> {
        // Validate the client configuration at startup so a misconfigured
        // transport fails fast instead of on the first request. Per-destination
        // clients are built lazily in `client_for`.
        let resolvers = Resolvers::new()?;
        // The startup check uses the same shared builder policy as the send path
        // (secure resolver, no environment proxy, connect deadline), so a
        // misconfigured transport fails fast. Per-destination clients are built
        // lazily in `client_for_mode`.
        configure_client_builder(
            reqwest::Client::builder(),
            Arc::clone(resolvers.default_resolver()),
            limits.connect,
            None,
        )
        .map_err(|_| anyhow::anyhow!("upstream client configuration failed"))?
        // A redirect to another authority would carry the injected credential
        // headers (reqwest only strips authorization/cookie) and would bypass
        // the destination policy entirely (B §3.3 item 5).
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(64)
        .tcp_keepalive(Duration::from_secs(60))
        .tcp_nodelay(true)
        .build()?;
        Ok(Self {
            clients: Arc::new(Mutex::new(HashMap::new())),
            verified_destinations: Arc::new(Mutex::new(HashMap::new())),
            resolvers,
            limits,
        })
    }

    /// Validate a destination URL with a short-TTL (30s) cache of previously
    /// verified DNS answers. All synchronous URL, scheme, port, credential, and
    /// path checks execute unconditionally on every call; only verified
    /// global-unicast (or explicitly allowed) DNS resolutions are cached.
    pub(crate) async fn validate_destination_cached(
        &self,
        url: &str,
        dns: Dns,
    ) -> Result<Destination, TransportError> {
        self.validate_destination_cached_at(url, dns, Instant::now())
            .await
    }

    async fn validate_destination_cached_at(
        &self,
        url: &str,
        dns: Dns,
        now: Instant,
    ) -> Result<Destination, TransportError> {
        let checked = parse_and_check_url(
            url,
            self.limits.allow_plaintext_loopback,
            &self.limits.allowed_ports,
        )?;
        let key = VerifiedDestKey {
            scheme: checked.scheme,
            host: checked.host.clone(),
            port: checked.port,
            dns,
            allow_plaintext_loopback: self.limits.allow_plaintext_loopback,
            allow_private_destinations: self.limits.allow_private_destinations,
        };
        let cached = {
            let mut cache = self.verified_destinations_lock();
            get_verified_destination(&mut cache, &key, now)
        };
        if let Some(destination) = cached {
            return Ok(destination);
        }
        let resolved = self
            .resolvers
            .resolver(dns)
            .resolve_all(&checked.host)
            .await
            .map_err(|_| TransportError::Connect)?;
        let destination = verify_resolved_addresses(
            checked.scheme,
            checked.host,
            checked.port,
            resolved,
            self.limits.allow_plaintext_loopback,
            self.limits.allow_private_destinations,
        )?;
        {
            let mut cache = self.verified_destinations_lock();
            insert_verified_destination(&mut cache, key, destination.clone(), now);
        }
        Ok(destination)
    }

    pub fn limits(&self) -> Limits {
        self.limits.clone()
    }

    /// The long-lived resolver for one DNS region. Admin-plane probes borrow it
    /// from the process's transport instead of building resolver trees per call.
    pub(crate) fn resolver(&self, dns: Dns) -> &Arc<HickoryResolver> {
        self.resolvers.resolver(dns)
    }

    /// Send one prepared request. `deadline` is the request's absolute budget.
    pub async fn send(
        &self,
        prepared: &Prepared,
        dns: Dns,
        deadline: Instant,
    ) -> Result<reqwest::Response, TransportError> {
        self.send_with_headers(prepared, dns, &[], &[], deadline)
            .await
    }

    /// Send with authentication headers produced by the credential module. The
    /// caller never receives the secret back from this function.
    pub async fn send_with_headers(
        &self,
        prepared: &Prepared,
        dns: Dns,
        headers: &[(&'static str, String)],
        query: &[(&'static str, String)],
        deadline: Instant,
    ) -> Result<reqwest::Response, TransportError> {
        self.send_with_headers_with_proxy(prepared, dns, headers, query, None, deadline)
            .await
    }

    /// [`Self::send_with_headers`] with an optional account-level egress proxy.
    /// `None` is byte-for-byte the direct path above.
    pub async fn send_with_headers_with_proxy(
        &self,
        prepared: &Prepared,
        dns: Dns,
        headers: &[(&'static str, String)],
        query: &[(&'static str, String)],
        proxy: Option<&ProxySpec>,
        deadline: Instant,
    ) -> Result<reqwest::Response, TransportError> {
        self.send_with_headers_mode(
            prepared,
            dns,
            headers,
            query,
            deadline,
            SendOptions {
                proxy,
                mode: ClientMode::Pooled,
            },
        )
        .await
    }

    /// Send one prepared HTTP/1.1 request through a client that is never placed
    /// in, or read from, the shared client pool. The client is created after the
    /// same destination validation and DNS pinning as the pooled path, and its
    /// idle pool is disabled so this attempt cannot reuse a prior connection.
    pub async fn send_with_headers_fresh(
        &self,
        prepared: &Prepared,
        dns: Dns,
        headers: &[(&'static str, String)],
        query: &[(&'static str, String)],
        deadline: Instant,
    ) -> Result<reqwest::Response, TransportError> {
        self.send_with_headers_with_proxy_fresh(prepared, dns, headers, query, None, deadline)
            .await
    }

    /// [`Self::send_with_headers_fresh`] with an optional account-level egress
    /// proxy. A fresh retry must reuse the same proxy as its original attempt.
    pub async fn send_with_headers_with_proxy_fresh(
        &self,
        prepared: &Prepared,
        dns: Dns,
        headers: &[(&'static str, String)],
        query: &[(&'static str, String)],
        proxy: Option<&ProxySpec>,
        deadline: Instant,
    ) -> Result<reqwest::Response, TransportError> {
        self.send_with_headers_mode(
            prepared,
            dns,
            headers,
            query,
            deadline,
            SendOptions {
                proxy,
                mode: ClientMode::Fresh,
            },
        )
        .await
    }

    async fn send_with_headers_mode(
        &self,
        prepared: &Prepared,
        dns: Dns,
        headers: &[(&'static str, String)],
        query: &[(&'static str, String)],
        deadline: Instant,
        options: SendOptions<'_>,
    ) -> Result<reqwest::Response, TransportError> {
        let SendOptions { proxy, mode } = options;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout);
        }
        // Re-run synchronous URL/policy checks on every send and re-verify DNS
        // at most once per VERIFIED_DESTINATION_TTL (30s), failing closed on
        // any disallowed address (B §3.3 item 5).
        let destination = self.validate_destination_cached(&prepared.url, dns).await?;
        let client = match mode {
            ClientMode::Pooled => {
                self.client_for(&prepared.url, &destination, Http::H1, dns, proxy)
                    .await?
            }
            ClientMode::Fresh => {
                self.fresh_client_for(&prepared.url, &destination, dns, proxy)
                    .await?
            }
        };
        let mut request = client
            .post(&prepared.url)
            .header(CONTENT_TYPE, prepared.content_type)
            .header("accept", accept_for(prepared))
            .body(prepared.body.clone());
        for (name, value) in &prepared.headers {
            request = request.header(*name, value.clone());
        }
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        if !query.is_empty() {
            request = request.query(
                &query
                    .iter()
                    .map(|(k, v)| (k.to_owned(), v.clone()))
                    .collect::<Vec<_>>(),
            );
        }
        self.await_headers(request, &destination, remaining).await
    }

    /// Send a GET request with borrowed header/query values through the same
    /// destination validation, DNS pinning, redirect policy, and deadline as
    /// ordinary upstream requests.
    pub async fn send_get_with_headers(
        &self,
        url: &str,
        dns: Dns,
        headers: &[(&'static str, String)],
        query: &[(&'static str, String)],
        deadline: Instant,
    ) -> Result<reqwest::Response, TransportError> {
        self.send_get_with_headers_with_proxy(url, dns, headers, query, None, deadline)
            .await
    }

    /// [`Self::send_get_with_headers`] with an optional account-level egress
    /// proxy. Used by quota/probe token planes bound to a specific account.
    pub async fn send_get_with_headers_with_proxy(
        &self,
        url: &str,
        dns: Dns,
        headers: &[(&'static str, String)],
        query: &[(&'static str, String)],
        proxy: Option<&ProxySpec>,
        deadline: Instant,
    ) -> Result<reqwest::Response, TransportError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout);
        }
        let destination = self.validate_destination_cached(url, dns).await?;
        let client = self
            .client_for(url, &destination, Http::H1, dns, proxy)
            .await?;
        let mut request = client.get(url).header("accept", "application/json");
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        if !query.is_empty() {
            request = request.query(query);
        }
        self.await_headers(request, &destination, remaining).await
    }

    /// as it yields while the response streams back. Returns at the response
    /// headers, like [`Self::send_with_headers`]; the body stream keeps being
    /// polled by the connection task after that, and ends the request when it
    /// ends. The client is HTTP/2 prior-knowledge: a destination that cannot
    /// speak it fails at the connection ([`TransportError::Connect`]) instead
    /// of an HTTP/1.1 exchange that would wait for the whole body first.
    pub async fn send_bidi(
        &self,
        prepared: &Prepared,
        dns: Dns,
        headers: &[(&'static str, String)],
        body: impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static,
        deadline: Instant,
    ) -> Result<reqwest::Response, TransportError> {
        self.send_bidi_with_proxy(prepared, dns, headers, body, None, deadline)
            .await
    }

    /// [`Self::send_bidi`] with an optional account-level egress proxy. The H2
    /// client carries the same proxy identity as the relay's pooled/fresh H1
    /// clients for that account.
    pub async fn send_bidi_with_proxy(
        &self,
        prepared: &Prepared,
        dns: Dns,
        headers: &[(&'static str, String)],
        body: impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static,
        proxy: Option<&ProxySpec>,
        deadline: Instant,
    ) -> Result<reqwest::Response, TransportError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout);
        }
        let destination = self.validate_destination_cached(&prepared.url, dns).await?;
        let client = self
            .client_for(&prepared.url, &destination, Http::H2, dns, proxy)
            .await?;
        let mut request = client
            .post(&prepared.url)
            .header(CONTENT_TYPE, prepared.content_type)
            .header("accept", accept_for(prepared))
            .body(reqwest::Body::wrap_stream(body));
        for (name, value) in &prepared.headers {
            request = request.header(*name, value.clone());
        }
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let response = self.await_headers(request, &destination, remaining).await?;
        if response.version() != reqwest::Version::HTTP_2 {
            // Cannot happen with a prior-knowledge client; refused all the same
            // rather than letting a half-duplex exchange pose as a stream.
            tracing::warn!(host = %destination.host, "upstream answered a bidi stream below HTTP/2");
            return Err(TransportError::Connect);
        }
        Ok(response)
    }

    /// Send `request` and wait for its response headers within `remaining`,
    /// mapping reqwest's failure to the transport's categories without ever
    /// rendering the error (its Display can carry the URL).
    async fn await_headers(
        &self,
        request: reqwest::RequestBuilder,
        destination: &Destination,
        remaining: Duration,
    ) -> Result<reqwest::Response, TransportError> {
        // The opening deadline (`opening`, capped by the dispatch budget) is the
        // only bound on the wait for response headers: `connect_timeout` ends at
        // the socket and `idle` starts at the first frame, so without it a silent
        // upstream holds the dispatch — and the client — indefinitely.
        let wait = self.limits.opening.min(remaining);
        let sent = tokio::time::timeout(wait, request.send()).await;
        match sent {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(error)) if error.is_timeout() => {
                tracing::warn!(host = %destination.host, "upstream send timed out");
                Err(TransportError::Timeout)
            }
            // Query-carried credentials (e.g. `?key=`) live in the request URL that
            // reqwest's Display renders; the raw error must never reach the log.
            Ok(Err(error)) if error.is_connect() => {
                tracing::warn!(host = %destination.host, category = "connect", "upstream connection failed");
                Err(TransportError::Connect)
            }
            Ok(Err(error)) => {
                let category = if error.is_timeout() {
                    "timeout"
                } else if error.is_body() || error.is_decode() {
                    "body"
                } else {
                    "request"
                };
                tracing::warn!(host = %destination.host, category, "upstream send failed");
                Err(TransportError::InvalidBody)
            }
            // The opening deadline elapsed: the connection is up but the upstream
            // never started answering. Report it as a timeout (transferable, so the
            // relay fails over) and keep `waited_ms` to tell it apart from a
            // reqwest-level one.
            Err(_elapsed) => {
                tracing::warn!(
                    host = %destination.host,
                    waited_ms = wait.as_millis() as u64,
                    "upstream sent no response headers within the opening deadline"
                );
                Err(TransportError::Timeout)
            }
        }
    }

    /// Client for one destination and HTTP version. This is the single place
    /// that decides how a proxy changes client construction: it partitions the
    /// pool by proxy identity and skips upstream-address pinning when a proxy is
    /// configured (the proxy resolves its own CONNECT target). The four send
    /// paths only supply a destination and `Option<&ProxySpec>`.
    async fn client_for(
        &self,
        url: &str,
        destination: &Destination,
        http: Http,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> Result<reqwest::Client, TransportError> {
        self.client_for_mode(url, destination, http, dns, ClientMode::Pooled, proxy)
            .await
    }

    async fn fresh_client_for(
        &self,
        url: &str,
        destination: &Destination,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> Result<reqwest::Client, TransportError> {
        self.client_for_mode(url, destination, Http::H1, dns, ClientMode::Fresh, proxy)
            .await
    }

    async fn client_for_mode(
        &self,
        url: &str,
        destination: &Destination,
        http: Http,
        dns: Dns,
        mode: ClientMode,
        proxy: Option<&ProxySpec>,
    ) -> Result<reqwest::Client, TransportError> {
        let parsed = reqwest::Url::parse(url).map_err(|_| TransportError::Connect)?;
        let key = build_client_key(parsed.scheme(), destination, http, dns, proxy);
        if matches!(mode, ClientMode::Pooled) {
            let mut clients = self.clients_lock();
            if let Some(client) = get_pooled_client(&mut clients, &key, Instant::now()) {
                return Ok(client);
            }
        }
        // A configured proxy is an independent second authority. Its hostname
        // must resolve to global-unicast addresses under the same allowlist as
        // an upstream target: see `validate_proxy_endpoint`.
        if let Some(spec) = proxy {
            validate_proxy_endpoint(spec, self.resolvers.resolver(dns)).await?;
        }
        let mut builder = reqwest::Client::builder()
            // A redirect to another authority would carry the injected credential
            // headers and bypass the destination policy.
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(if matches!(mode, ClientMode::Fresh) {
                0
            } else {
                64
            })
            .tcp_keepalive(Duration::from_secs(60));
        if matches!(mode, ClientMode::Pooled) {
            builder = builder.tcp_nodelay(true);
        }
        // Pin the validated upstream addresses to the socket only on the direct
        // path. With a proxy the CONNECT target is resolved proxy-side, so
        // `resolve_to_addrs` would neither be honoured nor desirable. The
        // destination itself was already validated by `validate_destination`.
        if proxy.is_none() {
            let addrs: Vec<SocketAddr> = key
                .pinned
                .iter()
                .map(|address| SocketAddr::new(*address, destination.port))
                .collect();
            builder = builder.resolve_to_addrs(&destination.host, &addrs);
        }
        builder = match http {
            Http::H1 => builder.http1_only(),
            // Keep-alive pings on the stream's connection, at the cadence the
            // vendor's own HTTP/2 client uses (10s interval, 20s timeout), so a
            // long silent turn is told apart from a dead connection.
            Http::H2 => builder
                .http2_prior_knowledge()
                .http2_keep_alive_interval(Duration::from_secs(10))
                .http2_keep_alive_timeout(Duration::from_secs(20))
                .http2_keep_alive_while_idle(true),
        };
        // One shared policy for the secure resolver, the connect deadline and
        // proxy-vs-`.no_proxy()`; environment proxies stay ignored.
        let builder = configure_client_builder(
            builder,
            Arc::clone(self.resolvers.resolver(dns)),
            self.limits.connect,
            proxy,
        )
        .map_err(|_| TransportError::Connect)?;
        let client = builder.build().map_err(|_| TransportError::Connect)?;
        if matches!(mode, ClientMode::Pooled) {
            let mut clients = self.clients_lock();
            return Ok(insert_pooled_client(
                &mut clients,
                key,
                client,
                Instant::now(),
            ));
        }
        Ok(client)
    }

    /// Read a complete JSON body with a hard size ceiling.
    /// Read the complete body as raw bytes so the caller parses it once and
    /// forwards the same bytes to the client (no re-encoding).
    pub async fn read_body(
        &self,
        mut response: reqwest::Response,
        limit: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>, TransportError> {
        let mut body = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(TransportError::Timeout);
            }
            let chunk = match tokio::time::timeout(remaining, response.chunk()).await {
                Err(_) => return Err(TransportError::Timeout),
                Ok(Err(error)) if error.is_timeout() => return Err(TransportError::Timeout),
                Ok(Err(_)) => return Err(TransportError::InvalidBody),
                Ok(Ok(chunk)) => chunk,
            };
            let Some(chunk) = chunk else { break };
            if body.len() + chunk.len() > limit {
                return Err(TransportError::BodyTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// Wrap a streaming response in a bounded, deadline-aware frame reader for
    /// the protocol's response wire.
    pub fn stream(
        &self,
        response: reqwest::Response,
        deadline: Instant,
        protocol: ProtocolId,
    ) -> StreamReader {
        StreamReader {
            source: Source::Http(Box::new(HttpSource {
                response,
                framer: WireFramer::for_protocol(protocol),
            })),
            idle: self.limits.idle,
            deadline,
            pending: VecDeque::new(),
            finished: false,
            broken: false,
        }
    }

    /// Wrap an already-framed stream (a Cursor Run's downlink, framed and
    /// observed by its driver) in the same bounded, deadline-aware reader, so
    /// the relay pump reads it exactly like an HTTP response body.
    pub fn stream_frames(
        &self,
        frames: tokio::sync::mpsc::Receiver<Result<WireFrame, TransportError>>,
        deadline: Instant,
    ) -> StreamReader {
        StreamReader {
            source: Source::Frames(frames),
            idle: self.limits.idle,
            deadline,
            pending: VecDeque::new(),
            finished: false,
            broken: false,
        }
    }
}

/// The `accept` header for one prepared request: a Connect endpoint answers in
/// the request's own content type; an SSE stream and a JSON body each in
/// theirs.
fn accept_for(prepared: &Prepared) -> &'static str {
    if prepared.protocol == ProtocolId::Cursor {
        prepared.content_type
    } else if prepared.stream {
        "text/event-stream"
    } else {
        "application/json"
    }
}

/// Hard cap on an error body's captured bytes (classification + log snippet
/// never need more than this).
pub const MAX_ERROR_BODY: usize = 8192;

/// Classify a non-2xx status, capturing the cooldown's reset-evidence
/// headers (raw; parsing lives on [`TransportError`]) and the (already
/// bounded) error body the caller captured.
pub fn status_error(
    status: u16,
    headers: &HeaderMap,
    body: bytes::Bytes,
) -> Option<TransportError> {
    if (200..300).contains(&status) {
        return None;
    }
    let value = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    let reset_header = headers
        .iter()
        .find(|(name, _)| name.as_str().contains("reset") && name.as_str().contains("ratelimit"))
        .and_then(|(_, value)| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    Some(TransportError::Status {
        status,
        retry_after: value(RETRY_AFTER.as_str()),
        reset_header,
        body,
    })
}

/// A ≤200-char lossy, trimmed snippet of an error body, for logs and the
/// requests page. Char-safe: `from_utf8_lossy` output is never byte-sliced.
fn body_snippet(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    text.trim().chars().take(200).collect()
}

/// Where a [`StreamReader`]'s frames come from.
enum Source {
    /// An HTTP response body, framed here by the protocol's wire framer.
    Http(Box<HttpSource>),
    /// Frames another task already split (and may have failed): a closed
    /// channel is the EOF, an `Err` item is the terminal failure.
    Frames(tokio::sync::mpsc::Receiver<Result<WireFrame, TransportError>>),
}

/// The HTTP body and the framer that splits it.
struct HttpSource {
    response: reqwest::Response,
    framer: WireFramer,
}

/// Incremental wire reader (SSE, AWS Event Stream or pre-framed) with an idle
/// ceiling and the request deadline.
pub struct StreamReader {
    source: Source,
    idle: Duration,
    deadline: Instant,
    pending: VecDeque<WireFrame>,
    finished: bool,
    /// A framing failure is terminal for the whole response body: every later
    /// read reports [`TransportError::InvalidBody`] instead of looking like a
    /// clean EOF.
    broken: bool,
}

impl StreamReader {
    /// Next complete frame without copying the payload into a String.
    pub async fn next_wire_frame(&mut self) -> Result<Option<WireFrame>, TransportError> {
        if self.broken {
            return Err(TransportError::InvalidBody);
        }
        if let Some(frame) = self.pending.pop_front() {
            return Ok(Some(frame));
        }
        if self.finished {
            return Ok(None);
        }
        loop {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(TransportError::Timeout);
            }
            let wait = self.idle.min(remaining);
            let (response, framer) = match &mut self.source {
                Source::Http(http) => (&mut http.response, &mut http.framer),
                Source::Frames(frames) => {
                    return match tokio::time::timeout(wait, frames.recv()).await {
                        Err(_) => Err(TransportError::Timeout),
                        Ok(None) => {
                            self.finished = true;
                            Ok(None)
                        }
                        Ok(Some(Ok(frame))) => Ok(Some(frame)),
                        Ok(Some(Err(error))) => {
                            self.broken = true;
                            Err(error)
                        }
                    };
                }
            };
            match tokio::time::timeout(wait, response.chunk()).await {
                Err(_) => return Err(TransportError::Timeout),
                Ok(Err(error)) if error.is_timeout() => return Err(TransportError::Timeout),
                Ok(Err(_)) => return Err(TransportError::InvalidBody),
                Ok(Ok(None)) => {
                    // Mark the stream finished only after the framer accepted the
                    // end: a frame cut short by EOF is a terminal error, and a
                    // later read must not degrade it into a clean EOF.
                    let frames = match framer.finish() {
                        Ok(frames) => frames,
                        Err(error) => {
                            self.broken = true;
                            tracing::warn!(
                                wire_error = ?error,
                                "upstream wire ended mid-frame; refusing a clean EOF"
                            );
                            return Err(TransportError::from(error));
                        }
                    };
                    self.finished = true;
                    self.pending.extend(frames);
                    return Ok(self.pending.pop_front());
                }
                Ok(Ok(Some(chunk))) => {
                    let frames = match framer.push(&chunk) {
                        Ok(frames) => frames,
                        Err(error) => {
                            self.broken = true;
                            tracing::warn!(
                                wire_error = ?error,
                                "upstream wire framing failed; ending the stream"
                            );
                            return Err(TransportError::from(error));
                        }
                    };
                    self.pending.extend(frames);
                    if let Some(frame) = self.pending.pop_front() {
                        return Ok(Some(frame));
                    }
                }
            }
        }
    }
}

/// Every framing failure — an SSE size limit, an invalid UTF-8 payload, an AWS
/// CRC mismatch or a frame cut short by EOF — means the upstream body cannot
/// be trusted. One verdict, and never a partial success.
impl From<WireError> for TransportError {
    fn from(_error: WireError) -> Self {
        Self::InvalidBody
    }
}

#[cfg(test)]
mod tests;
