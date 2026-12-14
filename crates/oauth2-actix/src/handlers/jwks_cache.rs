/// JWKS URI TTL cache (RFC 7517 / RFC 7636 / RFC 7523 §2.2)
///
/// Fetches and caches JWKS documents from `jwks_uri` endpoints.
/// TTL is derived from `Cache-Control: max-age` in the HTTP response;
/// falls back to [`DEFAULT_TTL_SECS`] if the header is absent or unparseable.
///
/// Every `jwks_uri` is an attacker-influenced outbound fetch target: a client
/// supplies its own URI at registration, and operators register trusted issuer
/// and transaction-challenge URIs. This module therefore applies the shared
/// egress policy from [`crate::handlers::net_policy`] before any network I/O:
/// `https` only, no userinfo, no special-use addresses, DNS resolve-and-pin,
/// no redirects, and a body size cap.
use std::{
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use lru::LruCache;
use serde_json::Value;
use url::Url;

use crate::handlers::net_policy::{
    normalize_host, resolve_public_host, validate_fetch_url, ValidateOptions, FETCH_FAILED_DESC,
};
use oauth2_core::OAuth2Error;

/// Default TTL when the server does not advertise `Cache-Control: max-age`.
const DEFAULT_TTL_SECS: u64 = 300; // 5 minutes

/// Minimum TTL to prevent hammering a slow JWKS endpoint.
const MIN_TTL_SECS: u64 = 30;

/// Maximum TTL to ensure keys are eventually rotated even if the server says
/// to cache forever.
const MAX_TTL_SECS: u64 = 86_400; // 24 hours

/// Maximum JWKS document size, in bytes.
const MAX_BYTES: usize = 65_536;

/// Per-request timeout for the JWKS fetch.
const FETCH_TIMEOUT_SECS: u64 = 10;

/// Maximum number of cached JWKS documents.
///
/// The cache key is an attacker-influenced URL, so the map is bounded and
/// least-recently-used entries are evicted rather than accumulating.
const CACHE_MAX_ENTRIES: usize = 1024;

#[derive(Clone, Debug)]
struct CachedJwks {
    value: Value,
    fetched_at: Instant,
    ttl: Duration,
}

impl CachedJwks {
    fn is_fresh(&self) -> bool {
        self.fetched_at.elapsed() < self.ttl
    }
}

/// Shared, cloneable JWKS URI cache.
///
/// Register this as Actix `app_data` so all handlers share one cache.
#[derive(Clone, Debug)]
pub struct JwksCache {
    /// Test-only escape hatch: permit loopback addresses (and `http` on
    /// loopback hosts) so unit tests can serve documents in-process.
    allow_loopback: bool,
    /// `jwks_uri` -> cached document, bounded at [`CACHE_MAX_ENTRIES`].
    inner: Arc<Mutex<LruCache<String, CachedJwks>>>,
}

impl JwksCache {
    /// Strict production constructor: `https` on public addresses only.
    ///
    /// Operators registering trusted-issuer or transaction-challenge JWKS URIs
    /// must use public HTTPS URLs. No config allow-list exists for these
    /// targets: `k8s/`, `e2e/` and the BDD/conformance fixtures were checked and
    /// none uses an in-cluster or `http` JWKS URI, so no operator opt-in is
    /// needed. The only exception is [`Self::allow_loopback_for_tests`].
    pub fn new() -> Self {
        Self {
            allow_loopback: false,
            inner: Arc::new(Mutex::new(LruCache::new(
                NonZeroUsize::new(CACHE_MAX_ENTRIES).expect("non-zero"),
            ))),
        }
    }

    /// Allow loopback destinations. **Tests only** — this disables the SSRF
    /// guard that keeps client-controlled URLs away from the local host.
    pub fn allow_loopback_for_tests(mut self) -> Self {
        self.allow_loopback = true;
        self
    }

    /// Fetch JWKS from `url`, using the cache when the entry is still fresh.
    ///
    /// On a cache miss (or stale entry) this validates the target and performs
    /// an HTTPS GET with `reqwest`, updating the cache before returning.
    pub async fn fetch(&self, url: &str) -> Result<Value, OAuth2Error> {
        let parsed: Url = validate_fetch_url(
            url,
            "jwks_uri",
            ValidateOptions {
                allow_loopback: self.allow_loopback,
                ..ValidateOptions::default()
            },
        )?;

        // Fast path: check the cache under a short lock.
        {
            let mut guard: std::sync::MutexGuard<LruCache<String, CachedJwks>> = self
                .inner
                .lock()
                .map_err(|_| OAuth2Error::new("server_error", Some("JWKS cache lock poisoned")))?;
            if let Some(entry) = guard.get(url) {
                if entry.is_fresh() {
                    return Ok(entry.value.clone());
                }
            }
        }

        // Slow path: resolve, vet, pin, then fetch from the network.
        let raw_host: &str = parsed
            .host_str()
            .ok_or_else(|| OAuth2Error::invalid_client("jwks_uri has no host"))?;
        let host: String = normalize_host(raw_host);
        if host.is_empty() {
            return Err(OAuth2Error::invalid_client("jwks_uri has no host"));
        }
        let port: u16 = parsed.port_or_known_default().unwrap_or(443);
        let addrs: Vec<SocketAddr> = resolve_public_host(
            &host,
            port,
            "jwks_uri",
            FETCH_FAILED_DESC,
            self.allow_loopback,
        )
        .await?;

        let (jwks, ttl): (Value, Duration) = fetch_jwks_from_url(&parsed, raw_host, &addrs).await?;

        // Store in cache.
        {
            let mut guard: std::sync::MutexGuard<LruCache<String, CachedJwks>> = self
                .inner
                .lock()
                .map_err(|_| OAuth2Error::new("server_error", Some("JWKS cache lock poisoned")))?;
            guard.put(
                url.to_string(),
                CachedJwks {
                    value: jwks.clone(),
                    fetched_at: Instant::now(),
                    ttl,
                },
            );
        }

        Ok(jwks)
    }
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Perform the actual HTTP GET and parse the JWKS document.
///
/// Returns `(jwks_value, ttl)` where `ttl` is derived from `Cache-Control:
/// max-age`, clamped to `[MIN_TTL_SECS, MAX_TTL_SECS]`.
async fn fetch_jwks_from_url(
    url: &Url,
    host: &str,
    addrs: &[SocketAddr],
) -> Result<(Value, Duration), OAuth2Error> {
    // Pinning the already-vetted addresses closes the DNS-rebinding window
    // between the check above and the connection below.
    let http_client: reqwest::Client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(FETCH_TIMEOUT_SECS))
        .resolve_to_addrs(host, addrs)
        .build()
        .map_err(|e| {
            tracing::warn!(error = %e, "failed to build JWKS HTTP client");
            OAuth2Error::new("server_error", Some(FETCH_FAILED_DESC))
        })?;

    let mut response: reqwest::Response = http_client
        .get(url.clone())
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| {
            tracing::warn!(jwks_uri = %url, error = %e, "JWKS fetch failed");
            OAuth2Error::invalid_client(FETCH_FAILED_DESC)
        })?;

    // Redirects are not followed, so a 3xx lands here and is rejected.
    if !response.status().is_success() {
        tracing::warn!(jwks_uri = %url, status = %response.status(), "JWKS fetch returned non-success");
        return Err(OAuth2Error::invalid_client(&format!(
            "jwks_uri '{url}' returned HTTP {}",
            response.status()
        )));
    }

    let ttl = parse_cache_control_max_age(response.headers());

    if response
        .content_length()
        .is_some_and(|n| n > MAX_BYTES as u64)
    {
        return Err(OAuth2Error::invalid_client(&format!(
            "jwks_uri '{url}' response exceeds {MAX_BYTES} bytes"
        )));
    }

    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        tracing::warn!(jwks_uri = %url, error = %e, "JWKS response read failed");
        OAuth2Error::invalid_client(FETCH_FAILED_DESC)
    })? {
        if body.len() + chunk.len() > MAX_BYTES {
            return Err(OAuth2Error::invalid_client(&format!(
                "jwks_uri '{url}' response exceeds {MAX_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    let jwks: Value = serde_json::from_slice(&body).map_err(|e| {
        tracing::warn!(jwks_uri = %url, error = %e, "JWKS response is invalid JSON");
        OAuth2Error::invalid_client(&format!("jwks_uri '{url}' returned invalid JSON"))
    })?;

    // Basic structural validation.
    if jwks
        .get("keys")
        .and_then(|v: &Value| v.as_array())
        .is_none()
    {
        return Err(OAuth2Error::invalid_client(&format!(
            "jwks_uri '{url}' JWKS document missing 'keys' array"
        )));
    }

    Ok((jwks, ttl))
}

/// Parse `Cache-Control: max-age=N` from response headers.
///
/// Returns a TTL in `[MIN_TTL_SECS, MAX_TTL_SECS]`, falling back to
/// `DEFAULT_TTL_SECS` when the header is absent or unparseable.
fn parse_cache_control_max_age(headers: &reqwest::header::HeaderMap) -> Duration {
    let secs = headers
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.split(',')
                .map(str::trim)
                .find(|d| d.starts_with("max-age="))
                .and_then(|d| d["max-age=".len()..].parse::<u64>().ok())
        })
        .unwrap_or(DEFAULT_TTL_SECS);

    Duration::from_secs(secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};

    use actix_web::{web, App, HttpRequest, HttpResponse, HttpServer};
    use serde_json::json;

    /// Single catch-all handler serving every JWKS fixture by path.
    async fn dispatch(req: HttpRequest, hits: web::Data<Arc<AtomicUsize>>) -> HttpResponse {
        hits.fetch_add(1, Ordering::SeqCst);
        match req.path() {
            "/jwks" => HttpResponse::Ok().json(json!({ "keys": [] })),
            "/redirect" => HttpResponse::Found()
                .insert_header(("Location", "/jwks"))
                .finish(),
            "/big" => HttpResponse::Ok().body(format!(
                "{{\"keys\":[],\"pad\":\"{}\"}}",
                "x".repeat(70_000)
            )),
            _ => HttpResponse::NotFound().finish(),
        }
    }

    /// Spawn an in-process HTTP server on an ephemeral loopback port.
    /// Returns `(base_url, request_counter)`.
    fn spawn_server() -> (String, Arc<AtomicUsize>) {
        let hits: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
        let for_app: Arc<AtomicUsize> = hits.clone();

        let server = HttpServer::new(move || {
            App::new()
                .app_data(web::Data::new(for_app.clone()))
                .default_service(web::to(dispatch))
        })
        .workers(1)
        .disable_signals()
        .bind(("127.0.0.1", 0))
        .expect("bind loopback");

        let port: u16 = server.addrs()[0].port();
        actix_web::rt::spawn(server.run());

        (format!("http://127.0.0.1:{port}"), hits)
    }

    fn cache() -> JwksCache {
        JwksCache::new().allow_loopback_for_tests()
    }

    // ------------------------------------------------------------------
    // URL + address policy (default cache, no network I/O expected)
    // ------------------------------------------------------------------

    #[actix_web::test]
    async fn default_cache_rejects_unsafe_jwks_urls() {
        let cache = JwksCache::new();
        // URL shape: rejected synchronously, before any resolution or I/O.
        for url in [
            "http://example.com/jwks",
            "file:///etc/passwd",
            "https://user:pw@example.com/jwks",
        ] {
            let err = validate_fetch_url(url, "jwks_uri", ValidateOptions::default())
                .expect_err("unsafe jwks_uri must be rejected: {url}");
            assert_eq!(err.error, "invalid_client", "url: {url}");
        }
        // Address policy: rejected during the resolve-and-vet step.
        for url in [
            "https://127.0.0.1/jwks",
            "https://[::1]/jwks",
            "https://10.0.0.1/jwks",
            "https://169.254.169.254/x",
        ] {
            let err = cache
                .fetch(url)
                .await
                .expect_err("unsafe address must be rejected: {url}");
            assert_eq!(err.error, "invalid_client", "url: {url}");
        }
    }

    #[actix_web::test]
    async fn default_cache_rejects_live_loopback_server() {
        let (base, hits) = spawn_server();
        let url = format!("{base}/jwks");
        let err = JwksCache::new()
            .fetch(&url)
            .await
            .expect_err("default cache must not fetch loopback");
        assert_eq!(err.error, "invalid_client");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "no request may be sent");
    }

    #[actix_web::test]
    async fn default_cache_rejects_hostname_resolving_to_loopback() {
        let err = JwksCache::new()
            .fetch("https://localhost/jwks")
            .await
            .expect_err("localhost must be rejected");
        assert_eq!(err.error, "invalid_client");
        assert!(err
            .error_description
            .unwrap()
            .contains("non-public address"));
    }

    // ------------------------------------------------------------------
    // Test-hatch fetch behaviour
    // ------------------------------------------------------------------

    #[actix_web::test]
    async fn hatch_fetch_returns_jwks_and_caches_it() {
        let (base, hits) = spawn_server();
        let url = format!("{base}/jwks");
        let c = cache();

        let first = c.fetch(&url).await.expect("first fetch");
        let second = c.fetch(&url).await.expect("cached fetch");
        assert_eq!(first, json!({ "keys": [] }));
        assert_eq!(first, second);
        assert_eq!(hits.load(Ordering::SeqCst), 1, "second fetch hit cache");
    }

    #[actix_web::test]
    async fn hatch_does_not_follow_redirects() {
        let (base, hits) = spawn_server();
        let err = cache()
            .fetch(&format!("{base}/redirect"))
            .await
            .expect_err("3xx must not be followed");
        assert_eq!(err.error, "invalid_client");
        assert!(err.error_description.unwrap().contains("returned HTTP 302"));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "redirect target not fetched"
        );
    }

    #[actix_web::test]
    async fn hatch_rejects_oversize_body() {
        let (base, _hits) = spawn_server();
        let err = cache()
            .fetch(&format!("{base}/big"))
            .await
            .expect_err("oversize body");
        assert_eq!(err.error, "invalid_client");
        assert!(err
            .error_description
            .unwrap()
            .contains("exceeds 65536 bytes"));
    }

    /// A refused connection on a caller-chosen port must not leak the port or
    /// the underlying reqwest error text.
    #[actix_web::test]
    async fn hatch_connection_failure_description_is_opaque() {
        let (base, _hits) = spawn_server();
        let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();
        let dead_port: u16 = if port < 60_000 { port + 1 } else { port - 1 };

        // Bind the port so the address is in use, then rely on a different
        // closed port for the actual request; the exact error text varies by
        // platform, so assert on what must never appear.
        let url = format!("http://127.0.0.1:{dead_port}/jwks");
        let err = cache().fetch(&url).await.expect_err("connection refused");
        assert_eq!(err.error, "invalid_client");
        let desc = err.error_description.unwrap();
        assert_eq!(
            desc, FETCH_FAILED_DESC,
            "description must be opaque: {desc}"
        );
        assert!(!desc.contains(&dead_port.to_string()));
        assert!(!desc.contains("connection"));
        assert!(!desc.contains("error"));
    }

    #[test]
    fn cache_evicts_least_recently_used_beyond_capacity() {
        let c = cache();
        let entry = CachedJwks {
            value: json!({ "keys": [] }),
            fetched_at: Instant::now(),
            ttl: Duration::from_secs(300),
        };
        let key = |i: usize| format!("https://h.example/{i}");

        for i in 0..CACHE_MAX_ENTRIES {
            c.inner.lock().unwrap().put(key(i), entry.clone());
        }
        assert_eq!(c.inner.lock().unwrap().len(), CACHE_MAX_ENTRIES);

        let extra = key(CACHE_MAX_ENTRIES);
        c.inner.lock().unwrap().put(extra.clone(), entry);
        assert_eq!(c.inner.lock().unwrap().len(), CACHE_MAX_ENTRIES);
        assert!(c.inner.lock().unwrap().get(&key(0)).is_none());
        assert!(c.inner.lock().unwrap().get(&key(1)).is_some());
        assert!(c.inner.lock().unwrap().get(&extra).is_some());
    }
}
