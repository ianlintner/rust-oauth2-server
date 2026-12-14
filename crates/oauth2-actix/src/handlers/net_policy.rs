//! Shared egress policy for URLs supplied by clients or operators.
//!
//! Both CIMD client IDs and JWKS URIs are attacker-influenced outbound fetch
//! targets. This module holds the URL shape checks, the special-use address
//! classification and the resolve-then-pin logic so those two fetchers cannot
//! drift apart or accidentally weaken one another.

use std::net::{IpAddr, SocketAddr};

use oauth2_core::OAuth2Error;
use url::Url;

/// Default description for DNS/connection/read failures.
///
/// The underlying error is logged but never returned: interpolating it would
/// let an unauthenticated caller distinguish connection-refused from timeout
/// from TLS failure for an arbitrary `host:port`, turning the fetcher into a
/// port scanner. Callers pass their own opaque label so existing descriptions
/// stay stable.
pub const FETCH_FAILED_DESC: &str = "target could not be retrieved";

/// Canonicalize a host for policy comparison: lowercase, with the DNS root
/// label (`example.com.`) stripped.
///
/// WHATWG host parsing preserves a trailing dot, but the resolver treats
/// `example.com.` and `example.com` as the same name, so comparing the raw
/// form against an operator's list would let a trailing dot slip past a deny
/// list.
pub fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Special-use address ranges that an outbound fetch must never reach.
///
/// `allow_loopback` is the test-only escape hatch: it permits loopback while
/// still refusing every other private/special range.
pub fn is_special_use(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            (v4.is_loopback() && !allow_loopback)
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                // 0.0.0.0/8 ("this network")
                || octets[0] == 0
                // 100.64.0.0/10 (carrier-grade NAT)
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        }
        IpAddr::V6(v6) => {
            // An IPv4-mapped address (::ffff:10.0.0.1) reaches the IPv4 host,
            // so evaluate it under the IPv4 rules.
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_special_use(IpAddr::V4(mapped), allow_loopback);
            }
            let segments = v6.segments();
            (v6.is_loopback() && !allow_loopback)
                || v6.is_multicast()
                || v6.is_unspecified()
                // fc00::/7 (unique local)
                || (segments[0] & 0xfe00) == 0xfc00
                // fe80::/10 (link-local)
                || (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Options for [`validate_fetch_url`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ValidateOptions {
    /// Accept `http` for loopback hosts (tests only).
    pub allow_loopback: bool,
    /// Reject a query string (required by the CIMD draft).
    pub reject_query: bool,
    /// Reject a fragment.
    pub reject_fragment: bool,
    /// Require a path other than `/`.
    pub require_path: bool,
}

/// Validate the common URL shape rules: absolute URL, `https` (or test-only
/// `http` on loopback), a host, and no userinfo.
pub fn validate_fetch_url(
    value: &str,
    label: &str,
    opts: ValidateOptions,
) -> Result<Url, OAuth2Error> {
    let url: Url = Url::parse(value)
        .map_err(|e| OAuth2Error::invalid_client(&format!("{label} is not a valid URL: {e}")))?;

    let raw_host: &str = url
        .host_str()
        .ok_or_else(|| OAuth2Error::invalid_client(&format!("{label} URL has no host")))?;
    let host: String = raw_host.to_ascii_lowercase();

    let scheme_ok: bool = url.scheme() == "https"
        || (opts.allow_loopback
            && url.scheme() == "http"
            && matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1"));
    if !scheme_ok {
        return Err(OAuth2Error::invalid_client(&format!(
            "{label} URL must use the https scheme"
        )));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(OAuth2Error::invalid_client(&format!(
            "{label} URL must not contain userinfo"
        )));
    }

    if opts.reject_fragment && url.fragment().is_some() {
        return Err(OAuth2Error::invalid_client(&format!(
            "{label} URL must not contain a fragment"
        )));
    }

    if opts.reject_query && url.query().is_some() {
        return Err(OAuth2Error::invalid_client(&format!(
            "{label} URL must not contain a query string"
        )));
    }

    if opts.require_path && (url.path().is_empty() || url.path() == "/") {
        return Err(OAuth2Error::invalid_client(&format!(
            "{label} URL must have a path other than '/'"
        )));
    }

    Ok(url)
}

/// Resolve `host` and reject the answer if *any* address is special-use.
///
/// Rejecting on any (rather than filtering to the public subset) means a host
/// that mixes public and private records cannot be used to probe the internal
/// network. The returned addresses are the ones the caller must pin the HTTP
/// client to, so DNS rebinding after the check cannot redirect the connection.
pub async fn resolve_public_host(
    host: &str,
    port: u16,
    label: &str,
    failure_desc: &str,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, OAuth2Error> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| {
            tracing::warn!(host, port, error = %e, "{label} host did not resolve");
            OAuth2Error::invalid_client(failure_desc)
        })?
        .collect();

    if addrs.is_empty() {
        tracing::warn!(host, port, "{label} host resolved to no addresses");
        return Err(OAuth2Error::invalid_client(failure_desc));
    }

    for addr in &addrs {
        if is_special_use(addr.ip(), allow_loopback) {
            return Err(OAuth2Error::invalid_client(&format!(
                "{label} host '{host}' resolves to a non-public address"
            )));
        }
    }

    Ok(addrs)
}
