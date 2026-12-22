pub use crate::network::{ProxyError, ProxySpec};
use crate::upstream::dns::HickoryResolver;
use std::{sync::Arc, time::Duration};

/// The single place that turns a resolver, a connect timeout and an optional
/// proxy into a reqwest client builder. With no proxy this applies exactly the
/// same `.no_proxy()` policy as the existing transport (environment proxies
/// stay ignored); with a proxy the endpoint is configured on the builder.
///
/// Callers own the rest of the builder (redirect policy, pool sizing, HTTP
/// version, request timeout) so authentication clients and the relay share the
/// "how to apply a proxy" knowledge without sharing a connection pool.
pub(crate) fn configure_client_builder(
    builder: reqwest::ClientBuilder,
    resolver: Arc<HickoryResolver>,
    connect_timeout: Duration,
    proxy: Option<&ProxySpec>,
) -> Result<reqwest::ClientBuilder, ProxyError> {
    let builder = builder
        .dns_resolver(resolver)
        .connect_timeout(connect_timeout);
    match proxy {
        None => Ok(builder.no_proxy()),
        Some(spec) => Ok(builder.proxy(spec.to_reqwest_proxy()?)),
    }
}
