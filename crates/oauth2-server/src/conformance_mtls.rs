//! Conformance-mode RFC 8705 mTLS terminating reverse proxy (contract §7.6).
//!
//! Activated **only** in conformance mode when `OAUTH2_CONFORMANCE_MTLS_ADDR`
//! is configured. Exposes a `rustls` HTTPS listener that **requests but does not
//! require** a client certificate (`allow_unauthenticated`), validates presented
//! client certificates against `seed.mtls.client_ca`, derives `x5t#S256` and
//! RFC 2253 Subject DN headers from the verified leaf certificate, strips any
//! client-supplied proxy headers, and forwards requests over HTTP/1.1 to the
//! server's local Actix listener.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use x509_parser::objects::{oid2abbrev, oid_registry};
use x509_parser::prelude::{FromDer, X509Certificate, X509Name};

use crate::conformance::Seed;

pub const MTLS_ADDR_ENV: &str = "OAUTH2_CONFORMANCE_MTLS_ADDR";
pub const MTLS_CERT_ENV: &str = "OAUTH2_CONFORMANCE_MTLS_CERT";
pub const MTLS_KEY_ENV: &str = "OAUTH2_CONFORMANCE_MTLS_KEY";
pub const MTLS_BASE_URL_ENV: &str = "OAUTH2_CONFORMANCE_MTLS_BASE_URL";

pub const INTERNAL_PROXY_TOKEN_HEADER: &str = "x-internal-mtls-proxy-token";
pub const CLIENT_CERT_HEADER_NAMES: [&str; 5] = [
    "x-client-cert-thumbprint",
    "x-ssl-client-s-dn",
    "x-ssl-client-san-uri",
    "x-ssl-client-san-dns",
    INTERNAL_PROXY_TOKEN_HEADER,
];

#[derive(Debug, Clone)]
pub struct MtlsConfig {
    pub listen_addr: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub base_url: String,
    pub client_ca_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCertInfo {
    pub thumbprint_s256: String,
    pub subject_dn: String,
}

/// Generate a per-process random token shared strictly between the mTLS reverse
/// proxy and the local Actix middleware so plain HTTP requests cannot spoof
/// `X-Client-Cert-Thumbprint` / `X-SSL-Client-S-DN` while conformance mTLS is active.
pub fn generate_proxy_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| format!("entropy failure for mTLS proxy token: {e}"))?;
    Ok(hex::encode(bytes))
}

/// Parse conformance mTLS configuration from env vars and the loaded seed.
///
/// Returns `Ok(None)` when `OAUTH2_CONFORMANCE_MTLS_ADDR` is unset/empty.
/// Fails closed if any companion env var is set without the others, if
/// `seed.mtls.client_ca` is absent, or if `base_url` is not a valid `https://` origin.
pub fn config_from_env(
    get: impl Fn(&str) -> Option<String>,
    seed: &Seed,
) -> Result<Option<MtlsConfig>, String> {
    let addr = get(MTLS_ADDR_ENV)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cert = get(MTLS_CERT_ENV)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let key = get(MTLS_KEY_ENV)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let base_url_env = get(MTLS_BASE_URL_ENV)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let Some(listen_addr) = addr else {
        if cert.is_some() || key.is_some() || base_url_env.is_some() {
            return Err(format!(
                "{MTLS_ADDR_ENV} is unset while companion mTLS env vars are configured"
            ));
        }
        return Ok(None);
    };

    let cert_path = cert
        .map(PathBuf::from)
        .ok_or_else(|| format!("{MTLS_ADDR_ENV} requires {MTLS_CERT_ENV}"))?;
    let key_path = key
        .map(PathBuf::from)
        .ok_or_else(|| format!("{MTLS_ADDR_ENV} requires {MTLS_KEY_ENV}"))?;

    let seed_mtls = seed.mtls.as_ref().ok_or_else(|| {
        format!("{MTLS_ADDR_ENV} requires `mtls.client_ca` to be present in the conformance seed")
    })?;

    let base_url = base_url_env.unwrap_or_else(|| format!("https://{listen_addr}"));
    let parsed = url::Url::parse(&base_url)
        .map_err(|e| format!("{MTLS_BASE_URL_ENV} {base_url:?} is not a valid URL: {e}"))?;
    if parsed.scheme() != "https" || base_url.ends_with('/') {
        return Err(format!(
            "{MTLS_BASE_URL_ENV} {base_url:?} must be an https:// origin without a trailing slash"
        ));
    }

    Ok(Some(MtlsConfig {
        listen_addr,
        cert_path,
        key_path,
        base_url,
        client_ca_pem: seed_mtls.client_ca.clone(),
    }))
}

fn parse_certificates(pem_text: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let items = pem::parse_many(pem_text).map_err(|e| format!("invalid certificate PEM: {e}"))?;
    let certs: Vec<CertificateDer<'static>> = items
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| CertificateDer::from(p.into_contents()))
        .collect();
    if certs.is_empty() {
        return Err("no CERTIFICATE blocks found in PEM input".to_string());
    }
    Ok(certs)
}

fn parse_private_key(pem_text: &str) -> Result<PrivateKeyDer<'static>, String> {
    let items = pem::parse_many(pem_text).map_err(|e| format!("invalid private key PEM: {e}"))?;
    for item in items {
        match item.tag() {
            "PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    item.into_contents(),
                )));
            }
            "RSA PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                    item.into_contents(),
                )));
            }
            "EC PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
                    item.into_contents(),
                )));
            }
            _ => {}
        }
    }
    Err(
        "no supported private key block (PRIVATE KEY / RSA PRIVATE KEY / EC PRIVATE KEY) found"
            .to_string(),
    )
}

pub fn build_server_config(
    cert_pem: &str,
    key_pem: &str,
    client_ca_pem: &str,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs = parse_certificates(cert_pem)?;
    let key = parse_private_key(key_pem)?;
    let ca_certs = parse_certificates(client_ca_pem)?;

    let mut roots = RootCertStore::empty();
    for ca in ca_certs {
        roots
            .add(ca)
            .map_err(|e| format!("invalid mtls.client_ca certificate: {e}"))?;
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| format!("failed to build mTLS client verifier: {e}"))?;

    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS protocol versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| format!("failed to configure server TLS cert/key: {e}"))?;
    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(tls_config))
}

/// Escape an RFC 4514 §2.4 attribute value string to match `openssl x509 -nameopt RFC2253`.
fn escape_rfc4514_value(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    for (idx, &ch) in chars.iter().enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == chars.len();
        let needs_escape = matches!(ch, '"' | '+' | ',' | ';' | '<' | '>' | '\\')
            || (is_first && matches!(ch, ' ' | '#'))
            || (is_last && ch == ' ');
        if needs_escape {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Format an X.509 `Name` in RFC 2253 / RFC 4514 order (reverse RDN sequence,
/// comma-separated without extra whitespace), matching `openssl -nameopt RFC2253`.
pub fn format_rfc2253_name(name: &X509Name<'_>) -> Result<String, String> {
    let registry = oid_registry();
    let mut rdns = Vec::new();
    let rdn_vec: Vec<_> = name.iter_rdn().collect();
    for rdn in rdn_vec.into_iter().rev() {
        let mut attrs = Vec::new();
        for attr in rdn.iter() {
            let key = match oid2abbrev(attr.attr_type(), registry) {
                Ok(s) => s.to_string(),
                Err(_) => attr.attr_type().to_id_string(),
            };
            let val = attr
                .as_str()
                .map_err(|e| format!("unsupported ASN.1 string in Subject DN: {e}"))?;
            attrs.push(format!("{key}={}", escape_rfc4514_value(val)));
        }
        rdns.push(attrs.join("+"));
    }
    Ok(rdns.join(","))
}

/// Derive `x5t#S256` (base64url SHA-256 of DER, unpadded) and RFC 2253 Subject DN
/// from a peer leaf X.509 DER certificate.
pub fn extract_peer_cert_info(cert_der: &[u8]) -> Result<PeerCertInfo, String> {
    let thumbprint_s256 = URL_SAFE_NO_PAD.encode(Sha256::digest(cert_der));
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| format!("failed to parse peer X.509 certificate: {e}"))?;
    let subject_dn = format_rfc2253_name(cert.subject())?;
    Ok(PeerCertInfo {
        thumbprint_s256,
        subject_dn,
    })
}

pub struct MtlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    proxy_token: String,
    pub base_url: String,
    pub local_addr: SocketAddr,
}

impl MtlsListener {
    /// Load TLS credentials, bind the TCP socket synchronously (fail closed), and
    /// return the ready listener to spawn once the upstream HTTP port is known.
    pub fn bind(cfg: &MtlsConfig, proxy_token: String) -> Result<Self, String> {
        let cert_pem = std::fs::read_to_string(&cfg.cert_path).map_err(|e| {
            format!(
                "cannot read mTLS server certificate {}: {e}",
                cfg.cert_path.display()
            )
        })?;
        let key_pem = std::fs::read_to_string(&cfg.key_path).map_err(|e| {
            format!(
                "cannot read mTLS server private key {}: {e}",
                cfg.key_path.display()
            )
        })?;
        let tls_config = build_server_config(&cert_pem, &key_pem, &cfg.client_ca_pem)?;
        let std_listener = std::net::TcpListener::bind(&cfg.listen_addr).map_err(|e| {
            format!(
                "cannot bind conformance mTLS listener on {}: {e}",
                cfg.listen_addr
            )
        })?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed setting mTLS listener non-blocking: {e}"))?;
        let listener = TcpListener::from_std(std_listener)
            .map_err(|e| format!("failed wrapping mTLS TcpListener in Tokio: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed reading mTLS local_addr: {e}"))?;

        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(tls_config),
            proxy_token,
            base_url: cfg.base_url.clone(),
            local_addr,
        })
    }

    pub async fn serve(self, upstream_addr: String) {
        let mut connector = HttpConnector::new();
        connector.enforce_http(true);
        let client: Client<HttpConnector, Incoming> =
            Client::builder(TokioExecutor::new()).build(connector);
        let upstream_addr = Arc::new(upstream_addr);
        let proxy_token = Arc::new(self.proxy_token);

        loop {
            let (tcp_stream, peer_addr) = match self.listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(error = %e, "mTLS accept error");
                    continue;
                }
            };
            let acceptor = self.acceptor.clone();
            let client = client.clone();
            let upstream_addr = Arc::clone(&upstream_addr);
            let proxy_token = Arc::clone(&proxy_token);

            tokio::spawn(async move {
                let tls_stream = match acceptor.accept(tcp_stream).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!(peer = %peer_addr, error = %e, "mTLS TLS handshake failed");
                        return;
                    }
                };

                let peer_info = match tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                {
                    Some(leaf) => match extract_peer_cert_info(leaf.as_ref()) {
                        Ok(info) => Some(info),
                        Err(e) => {
                            tracing::warn!(peer = %peer_addr, error = %e, "failed parsing verified peer certificate");
                            return;
                        }
                    },
                    None => None,
                };

                let io = TokioIo::new(tls_stream);
                let service = service_fn(move |req: Request<Incoming>| {
                    let client = client.clone();
                    let upstream_addr = Arc::clone(&upstream_addr);
                    let proxy_token = Arc::clone(&proxy_token);
                    let peer_info = peer_info.clone();
                    async move {
                        Ok::<_, Infallible>(
                            forward_request(
                                client,
                                &upstream_addr,
                                &proxy_token,
                                peer_info.as_ref(),
                                req,
                            )
                            .await,
                        )
                    }
                });

                if let Err(e) = http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(io, service)
                    .await
                {
                    tracing::debug!(peer = %peer_addr, error = %e, "mTLS HTTP/1.1 connection ended");
                }
            });
        }
    }
}

fn empty_error_response(
    status: StatusCode,
    msg: &'static str,
) -> Response<BoxBody<Bytes, hyper::Error>> {
    let body = Full::new(Bytes::from_static(msg.as_bytes()))
        .map_err(|never| match never {})
        .boxed();
    Response::builder()
        .status(status)
        .body(body)
        .expect("static error response builds")
}

async fn forward_request(
    client: Client<HttpConnector, Incoming>,
    upstream_addr: &str,
    proxy_token: &str,
    peer_info: Option<&PeerCertInfo>,
    mut req: Request<Incoming>,
) -> Response<BoxBody<Bytes, hyper::Error>> {
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target_uri: Uri = match format!("http://{upstream_addr}{path_and_query}").parse() {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "invalid mTLS upstream URI");
            return empty_error_response(StatusCode::BAD_REQUEST, "invalid request URI");
        }
    };
    *req.uri_mut() = target_uri;

    // Strip any client-supplied cert or internal proxy headers before injecting verified metadata.
    for hdr in CLIENT_CERT_HEADER_NAMES {
        req.headers_mut().remove(HeaderName::from_static(hdr));
    }

    if let Ok(token_val) = HeaderValue::from_str(proxy_token) {
        req.headers_mut().insert(
            HeaderName::from_static(INTERNAL_PROXY_TOKEN_HEADER),
            token_val,
        );
    }

    if let Some(info) = peer_info {
        if let Ok(thumb) = HeaderValue::from_str(&info.thumbprint_s256) {
            req.headers_mut()
                .insert(HeaderName::from_static("x-client-cert-thumbprint"), thumb);
        }
        if let Ok(dn) = HeaderValue::from_str(&info.subject_dn) {
            req.headers_mut()
                .insert(HeaderName::from_static("x-ssl-client-s-dn"), dn);
        }
    }

    match client.request(req).await {
        Ok(resp) => resp.map(|b| b.boxed()),
        Err(e) => {
            tracing::warn!(error = %e, "mTLS proxy upstream request failed");
            empty_error_response(StatusCode::BAD_GATEWAY, "upstream error")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBZjCCARigAwIBAgIBATAFBgMrZXAwKjEoMCYGA1UEAwwfb2F1dGgyLWNvbmZv
cm1hbmNlIG1UTFMgdGVzdCBDQTAeFw0yNjExMjkyMjQyNDhaFw0zNjExMjYyMjQy
NDhaMCoxKDAmBgNVBAMMH29hdXRoMi1jb25mb3JtYW5jZSBtVExTIHRlc3QgQ0Ew
KjAFBgMrZXADIQCadaemLroLoYOB/ndkGQEACD2ryCulxFDAYjjLLNliDaNjMGEw
HQYDVR0OBBYEFNMSnD7Wy4Fubmaq5B9Hx67PTry0MB8GA1UdIwQYMBaAFNMSnD7W
y4Fubmaq5B9Hx67PTry0MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEG
MAUGAytlcANBAGo6t+mIwSregjtUjpCyGKn+NpYhf35TRLZ9kVFrED4R3iJDw3If
LWVohKHacCbQmggNGh3VB9ml+Xy739mMDAM=
-----END CERTIFICATE-----";

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    fn seed_with_mtls(ca_pem: Option<&str>) -> Seed {
        let mtls_block = ca_pem
            .map(|pem| {
                let indented = pem
                    .lines()
                    .map(|l| format!("    {l}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                format!("mtls:\n  client_ca: |\n{indented}\n")
            })
            .unwrap_or_default();
        Seed::parse(&format!(
            "seed_version: 1\nissuer: http://localhost:8080\n{mtls_block}clients:\n  - client_id: c\n    client_secret: s\n    redirect_uris: [https://c.example/cb]\nusers:\n  - {{username: alice, password: pw}}\n"
        ))
        .unwrap()
    }

    #[test]
    fn config_disabled_when_addr_unset_and_fails_on_dangling_vars() {
        let seed = seed_with_mtls(Some(TEST_CA_PEM));
        assert!(config_from_env(env(&[]), &seed).unwrap().is_none());
        let err = config_from_env(env(&[(MTLS_CERT_ENV, "/tmp/cert.pem")]), &seed)
            .expect_err("dangling MTLS_CERT must fail closed");
        assert!(err.contains(MTLS_ADDR_ENV), "{err}");
    }

    #[test]
    fn config_requires_seed_mtls_and_valid_https_base_url() {
        let no_mtls_seed = seed_with_mtls(None);
        let err = config_from_env(
            env(&[
                (MTLS_ADDR_ENV, "127.0.0.1:8443"),
                (MTLS_CERT_ENV, "/tmp/c.pem"),
                (MTLS_KEY_ENV, "/tmp/k.pem"),
            ]),
            &no_mtls_seed,
        )
        .expect_err("missing seed.mtls must fail closed");
        assert!(err.contains("mtls.client_ca"), "{err}");

        let seed = seed_with_mtls(Some(TEST_CA_PEM));
        let bad_url = config_from_env(
            env(&[
                (MTLS_ADDR_ENV, "127.0.0.1:8443"),
                (MTLS_CERT_ENV, "/tmp/c.pem"),
                (MTLS_KEY_ENV, "/tmp/k.pem"),
                (MTLS_BASE_URL_ENV, "http://127.0.0.1:8443"),
            ]),
            &seed,
        )
        .expect_err("non-https base_url must fail");
        assert!(bad_url.contains("https://"), "{bad_url}");

        let ok = config_from_env(
            env(&[
                (MTLS_ADDR_ENV, "127.0.0.1:8443"),
                (MTLS_CERT_ENV, "/tmp/c.pem"),
                (MTLS_KEY_ENV, "/tmp/k.pem"),
            ]),
            &seed,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok.base_url, "https://127.0.0.1:8443");
    }

    #[test]
    fn extracts_ca_cert_thumbprint_and_rfc2253_dn() {
        let certs = parse_certificates(TEST_CA_PEM).unwrap();
        let info = extract_peer_cert_info(certs[0].as_ref()).unwrap();
        assert_eq!(info.subject_dn, "CN=oauth2-conformance mTLS test CA");
        assert_eq!(info.thumbprint_s256.len(), 43); // base64url(SHA-256) without padding
        assert!(!info.thumbprint_s256.contains('='));
    }

    #[test]
    fn rfc4514_escaping_handles_reserved_chars_and_leading_trailing_spaces() {
        assert_eq!(escape_rfc4514_value("client-mtls"), "client-mtls");
        assert_eq!(escape_rfc4514_value(" a,b+c "), r"\ a\,b\+c\ ");
        assert_eq!(escape_rfc4514_value("#abc"), r"\#abc");
    }
}
