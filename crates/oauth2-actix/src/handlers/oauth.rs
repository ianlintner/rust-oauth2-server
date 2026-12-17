use actix::Addr;
use actix_session::Session;
use actix_web::{web, HttpRequest, HttpResponse, Result};
use base64::{engine::general_purpose, Engine as _};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use url::{form_urlencoded, Url};
use uuid::Uuid;

use oauth2_observability::Metrics;

use crate::actors::{
    AuthActor, ClientActor, CreateAuthorizationCode, CreateToken, GetPARRequest,
    MarkAuthorizationCodeUsed, StorePARRequest, TokenActorPool, ValidateAuthorizationCode,
    ValidateRefreshToken,
};
use crate::handlers::cimd::CimdFetcher;
use crate::handlers::client_resolver::{
    canonical_cimd_client_id, materialize_cimd_client, resolve_client,
};
use crate::handlers::dpop::{
    build_request_url_bounded, enforce_dpop_nonce, validate_dpop_proof, DpopReplayStore,
};
use crate::handlers::dpop_nonce::{use_dpop_nonce_response, DpopNonceIssuer};
use crate::handlers::jwks_cache::JwksCache;
use crate::handlers::wellknown::OidcConfig;
use oauth2_core::models::actor::SUB_PROFILE_AI_AGENT;
use oauth2_core::models::key_set::KeySet;
use oauth2_core::{IdTokenClaims, OAuth2Error, ProtectedResource, TokenResponse};
use oauth2_ports::DynStorage;

const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// RFC 8693: Token Exchange grant type URI.
const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// RFC 9449 §7.1: If the `cnf` claim carries a `jkt` (DPoP key thumbprint), the token
/// response MUST use `token_type: "DPoP"` instead of `"Bearer"`.
pub(crate) fn apply_dpop_token_type(
    mut response: oauth2_core::TokenResponse,
    cnf_claim: Option<&serde_json::Value>,
) -> oauth2_core::TokenResponse {
    if cnf_claim.and_then(|c| c.get("jkt")).is_some() {
        response.token_type = "DPoP".to_string();
    }
    response
}

/// Parse RFC6749 client authentication via HTTP Basic.
///
/// Header format (RFC7617): `Authorization: Basic base64(client_id:client_secret)`
pub(crate) fn parse_client_basic_auth(
    req: &HttpRequest,
) -> Result<Option<(String, String)>, OAuth2Error> {
    let header = match req.headers().get(actix_web::http::header::AUTHORIZATION) {
        Some(h) => h,
        None => return Ok(None),
    };
    let header = header
        .to_str()
        .map_err(|_| OAuth2Error::invalid_request("Invalid Authorization header"))?;

    let b64 = match header.strip_prefix("Basic ") {
        Some(v) => v.trim(),
        None => return Ok(None),
    };

    let decoded = general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| OAuth2Error::invalid_request("Invalid Basic auth encoding"))?;
    let decoded = String::from_utf8(decoded)
        .map_err(|_| OAuth2Error::invalid_request("Invalid Basic auth bytes"))?;

    let (client_id, client_secret) = decoded
        .split_once(':')
        .ok_or_else(|| OAuth2Error::invalid_request("Invalid Basic auth format"))?;

    if client_id.is_empty() {
        return Err(OAuth2Error::invalid_request("Missing client_id"));
    }
    if client_secret.is_empty() {
        return Err(OAuth2Error::invalid_client("Missing client_secret"));
    }

    // RFC 6749 §2.3.1: credentials are application/x-www-form-urlencoded before
    // being combined and base64-encoded.  Decode percent-encoded chars so the
    // values match what is stored in the database.  In that encoding a space is
    // `+` (a literal `+` is `%2B`), so `+` must become a space before the
    // percent-decode.
    let form_decode = |value: &str, what: &str| -> Result<String, OAuth2Error> {
        percent_decode_str(&value.replace('+', " "))
            .decode_utf8()
            .map(|v| v.into_owned())
            .map_err(|_| OAuth2Error::invalid_request(&format!("Invalid {what} encoding")))
    };
    let client_id = form_decode(client_id, "client_id")?;
    let client_secret = form_decode(client_secret, "client_secret")?;

    Ok(Some((client_id, client_secret)))
}

/// RFC 6749 §2.3: a client MUST NOT use more than one authentication method in
/// each request. A Basic `Authorization` header together with a body
/// `client_secret` or `client_assertion` is two methods; §5.2 reports it as
/// `invalid_request`.
pub(crate) fn reject_multiple_client_auth_methods(
    basic_present: bool,
    body_client_secret: bool,
    body_client_assertion: bool,
) -> Result<(), OAuth2Error> {
    if basic_present && (body_client_secret || body_client_assertion) {
        return Err(OAuth2Error::invalid_request(
            "Multiple client authentication methods in one request (RFC 6749 §2.3)",
        ));
    }
    Ok(())
}

pub(crate) fn validate_scope_subset(requested: &str, allowed: &str) -> Result<(), OAuth2Error> {
    let allowed_scopes: Vec<&str> = allowed
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .collect();
    let requested_scopes: Vec<&str> = requested
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .collect();

    if requested_scopes.is_empty() {
        return Err(OAuth2Error::invalid_scope("scope must not be empty"));
    }

    let all_allowed = requested_scopes.iter().all(|s| allowed_scopes.contains(s));

    if !all_allowed {
        return Err(OAuth2Error::invalid_scope(
            "requested scope exceeds client permissions",
        ));
    }

    Ok(())
}

/// RFC 8707 §2: validate the `resource` request parameter on grants that
/// otherwise pass it straight through to the token actor. Each value must be
/// an absolute URI without a fragment. When the protected-resource registry
/// is populated, only registered resource URIs may be requested; an empty
/// registry falls back to syntax validation only (documented compatibility
/// behaviour for deployments that do not use the registry).
pub(crate) async fn validate_resource_indicators(
    requested: &[String],
    storage: Option<&DynStorage>,
) -> Result<Vec<String>, OAuth2Error> {
    let mut values = Vec::with_capacity(requested.len());
    for value in requested {
        ProtectedResource::validate_uri(value)?;
        if !values.contains(value) {
            values.push(value.clone());
        }
    }

    if let Some(storage) = storage {
        let registry = storage.list_resources().await?;
        if !registry.is_empty() {
            for value in &values {
                if !registry.iter().any(|r| r.resource_uri == *value) {
                    return Err(OAuth2Error::new(
                        "invalid_target",
                        Some("requested resource is not a registered protected resource"),
                    ));
                }
            }
        }
    }

    Ok(values)
}

/// RFC 8707 §2.2: on refresh, the requested resources must stay within the
/// resources bound to the token being refreshed. An omitted `resource`
/// inherits the original set. Exact string comparison only — no prefix or
/// case-normalised matching.
pub(crate) fn validate_refresh_resources(
    requested: Vec<String>,
    original: &[String],
) -> Result<Vec<String>, OAuth2Error> {
    if requested.is_empty() {
        return Ok(original.to_vec());
    }
    if !requested.iter().all(|r| original.contains(r)) {
        return Err(OAuth2Error::new(
            "invalid_target",
            Some("requested resource exceeds the original grant's resources"),
        ));
    }
    Ok(requested)
}

pub(crate) fn client_secret_matches(client: &oauth2_core::Client, presented_secret: &str) -> bool {
    // An empty shared secret is never a credential (RFC 6749 §2.3.1). Public
    // clients store an empty secret; comparing it with an empty form parameter
    // must not authenticate them. Stored v1 records are verified in constant
    // time; legacy plaintext never matches.
    if client.client_secret.is_empty() || presented_secret.is_empty() {
        return false;
    }
    client.verify_secret(presented_secret)
}

/// The credentials needed to authenticate a client at any OAuth endpoint.
///
/// `TokenRequest` converts into this; the introspection and revocation
/// endpoints build it directly. All three then share
/// [`authenticate_confidential_client`], so a client is authenticated by the
/// method it registered everywhere (RFC 7662 §2.1 / RFC 7009 §2.1).
#[derive(Debug, Default)]
pub(crate) struct ClientCredentials {
    pub(crate) client_secret: Option<String>,
    pub(crate) client_assertion_type: Option<String>,
    pub(crate) client_assertion: Option<String>,
}

impl From<&TokenRequest> for ClientCredentials {
    fn from(req: &TokenRequest) -> Self {
        Self {
            client_secret: req.client_secret.clone(),
            client_assertion_type: req.client_assertion_type.clone(),
            client_assertion: req.client_assertion.clone(),
        }
    }
}

/// Authenticate a confidential client for the token endpoint.
///
/// Dispatches to the correct authentication method based on the client's
/// `token_endpoint_auth_method`:
///   - `client_secret_basic` / `client_secret_post`: constant-time secret comparison
///   - `client_secret_jwt` / `private_key_jwt`: JWT assertion validation (RFC 7523)
///   - `tls_client_auth`: mTLS certificate validation with optional Subject DN check
///   - `tls_client_auth_san_uri` / `tls_client_auth_san_dns`: mTLS certificate
///     validation against the registered `subjectAltName` (RFC 8705 §2.1.2)
///   - `none`: public client (caller should handle separately)
///
/// `resolved_jwks` must be pre-fetched by the caller (via [`resolve_client_jwks`])
/// when the client uses `private_key_jwt`; pass `None` for all other methods.
/// `mtls_subject_dn` should be the Subject DN from the X-SSL-Client-S-DN header,
/// and `mtls_san_uri` / `mtls_san_dns` the subjectAltName values from the
/// X-SSL-Client-SAN-URI / X-SSL-Client-SAN-DNS headers.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authenticate_confidential_client(
    client: &oauth2_core::Client,
    credentials: &ClientCredentials,
    token_endpoint_url: &str,
    issuer: &str,
    resolved_jwks: Option<&serde_json::Value>,
    mtls_thumbprint: Option<&str>,
    mtls_subject_dn: Option<&str>,
    mtls_san_uri: Option<&str>,
    mtls_san_dns: Option<&str>,
    storage: Option<&dyn oauth2_ports::Storage>,
) -> Result<(), OAuth2Error> {
    match client.token_endpoint_auth_method.as_str() {
        "client_secret_basic" | "client_secret_post" => {
            match credentials.client_secret.as_deref() {
                Some(secret) => {
                    if !client_secret_matches(client, secret) {
                        return Err(OAuth2Error::invalid_client("Invalid client_secret"));
                    }
                    Ok(())
                }
                None => Err(OAuth2Error::invalid_client("Missing client_secret")),
            }
        }
        "client_secret_jwt" | "private_key_jwt" => {
            let assertion_type = credentials
                .client_assertion_type
                .as_deref()
                .ok_or_else(|| OAuth2Error::invalid_client("Missing client_assertion_type"))?;
            if assertion_type != JWT_BEARER_ASSERTION_TYPE {
                return Err(OAuth2Error::invalid_client(
                    "Unsupported client_assertion_type",
                ));
            }
            let assertion = credentials
                .client_assertion
                .as_deref()
                .ok_or_else(|| OAuth2Error::invalid_client("Missing client_assertion"))?;
            validate_jwt_client_assertion(
                client,
                assertion,
                token_endpoint_url,
                issuer,
                resolved_jwks,
                storage,
            )
            .await
        }
        "tls_client_auth" => {
            // RFC 8705 §2.1: client is authenticated by TLS certificate.
            // The reverse proxy must set X-Client-Cert-Thumbprint with the
            // SHA-256 thumbprint of the presented certificate.
            match mtls_thumbprint {
                Some(_tb) => {
                    // Thumbprint is present — client is authenticated.
                    // If client.tls_client_certificate_subject_dn is configured,
                    // verify it matches the Subject DN from X-SSL-Client-S-DN header.
                    if !client.tls_client_certificate_subject_dn.is_empty() {
                        match mtls_subject_dn {
                            Some(presented_dn)
                                if presented_dn == client.tls_client_certificate_subject_dn =>
                            {
                                tracing::debug!(
                                    client_id = %client.client_id,
                                    expected_dn = %client.tls_client_certificate_subject_dn,
                                    presented_dn = %presented_dn,
                                    "mTLS Subject DN validated successfully"
                                );
                                Ok(())
                            }
                            Some(presented_dn) => {
                                tracing::warn!(
                                    client_id = %client.client_id,
                                    expected_dn = %client.tls_client_certificate_subject_dn,
                                    presented_dn = %presented_dn,
                                    "mTLS Subject DN mismatch"
                                );
                                Err(OAuth2Error::invalid_client(
                                    "tls_client_auth: client certificate Subject DN does not match",
                                ))
                            }
                            None => {
                                tracing::warn!(
                                    client_id = %client.client_id,
                                    expected_dn = %client.tls_client_certificate_subject_dn,
                                    "mTLS Subject DN required but X-SSL-Client-S-DN header missing"
                                );
                                Err(OAuth2Error::invalid_client(
                                    "tls_client_auth requires X-SSL-Client-S-DN header when Subject DN is configured",
                                ))
                            }
                        }
                    } else {
                        // No Subject DN configured — accept any valid certificate.
                        Ok(())
                    }
                }
                None => Err(OAuth2Error::invalid_client(
                    "tls_client_auth requires a TLS client certificate \
                     (X-Client-Cert-Thumbprint header missing)",
                )),
            }
        }
        method @ ("tls_client_auth_san_uri" | "tls_client_auth_san_dns") => {
            // RFC 8705 §2.1.2: the client is bound to a subjectAltName of its
            // certificate rather than to the Subject DN. The reverse proxy is
            // the only trusted source for both the thumbprint and the SAN.
            if mtls_thumbprint.is_none() {
                return Err(OAuth2Error::invalid_client(&format!(
                    "{method} requires a TLS client certificate \
                     (X-Client-Cert-Thumbprint header missing)"
                )));
            }
            let expected = client.tls_client_auth_san.as_str();
            if expected.is_empty() {
                // Refuse rather than fall back to "any certificate": a client
                // registered for SAN auth without a SAN has no binding at all.
                return Err(OAuth2Error::invalid_client(&format!(
                    "{method} requires a registered tls_client_auth_san"
                )));
            }
            let (presented, header) = if method == "tls_client_auth_san_uri" {
                (mtls_san_uri, "X-SSL-Client-SAN-URI")
            } else {
                (mtls_san_dns, "X-SSL-Client-SAN-DNS")
            };
            match presented {
                Some(san) if san == expected => {
                    tracing::debug!(
                        client_id = %client.client_id,
                        auth_method = %method,
                        "mTLS subjectAltName validated successfully"
                    );
                    Ok(())
                }
                Some(_) => {
                    tracing::warn!(
                        client_id = %client.client_id,
                        auth_method = %method,
                        "mTLS subjectAltName mismatch"
                    );
                    Err(OAuth2Error::invalid_client(&format!(
                        "{method}: client certificate subjectAltName does not match"
                    )))
                }
                None => Err(OAuth2Error::invalid_client(&format!(
                    "{method} requires the {header} header"
                ))),
            }
        }
        "self_signed_tls_client_auth" => {
            // RFC 8705 §2.2: client is authenticated by a self-signed certificate.
            // Accept if the reverse proxy provided the cert thumbprint.
            match mtls_thumbprint {
                Some(_) => Ok(()),
                None => Err(OAuth2Error::invalid_client(
                    "self_signed_tls_client_auth requires a TLS client certificate \
                     (X-Client-Cert-Thumbprint header missing)",
                )),
            }
        }
        "none" => {
            // Public clients must be gated by callers *before* reaching this
            // function.  Returning Ok here would silently bypass authentication
            // for any misconfigured public client that slips through.
            Err(OAuth2Error::invalid_client(
                "Public clients (token_endpoint_auth_method=none) cannot use this authentication path",
            ))
        }
        other => Err(OAuth2Error::invalid_client(&format!(
            "Unsupported token_endpoint_auth_method: {other}"
        ))),
    }
}

/// Resolve the JWKS for a client that uses `private_key_jwt`.
///
/// Returns:
/// - `Ok(Some(jwks))` if the client has an inline `jwks` or a `jwks_uri` that
///   was successfully fetched/cached.
/// - `Ok(None)` if the client does not use `private_key_jwt` (no fetch needed).
/// - `Err(_)` if `jwks_uri` fetch fails or is unavailable without a cache.
pub(crate) async fn resolve_client_jwks(
    client: &oauth2_core::Client,
    cache: Option<&JwksCache>,
) -> Result<Option<serde_json::Value>, OAuth2Error> {
    if client.token_endpoint_auth_method != "private_key_jwt" {
        return Ok(None);
    }
    // Prefer inline JWKS (no network needed).
    let jwks_str = client.jwks.trim();
    if !jwks_str.is_empty() {
        let jwks: serde_json::Value = serde_json::from_str(jwks_str)
            .map_err(|_| OAuth2Error::invalid_client("Client inline JWKS is not valid JSON"))?;
        return Ok(Some(jwks));
    }
    // Fall back to jwks_uri with TTL cache.
    let uri = client.jwks_uri.trim();
    if !uri.is_empty() {
        let c = cache.ok_or_else(|| {
            OAuth2Error::invalid_client(
                "jwks_uri is not supported in this context (no JWKS cache available)",
            )
        })?;
        let jwks = c.fetch(uri).await?;
        return Ok(Some(jwks));
    }
    Err(OAuth2Error::invalid_client(
        "Client must register jwks or jwks_uri for private_key_jwt",
    ))
}

pub(crate) fn no_store_headers(mut resp: HttpResponse) -> HttpResponse {
    resp.headers_mut().insert(
        actix_web::http::header::CACHE_CONTROL,
        "no-store".parse().unwrap(),
    );
    resp.headers_mut()
        .insert(actix_web::http::header::PRAGMA, "no-cache".parse().unwrap());
    resp
}

fn auth_response_security_headers(mut resp: HttpResponse) -> HttpResponse {
    // These headers are aligned with OAuth 2.0 Security BCP and help with OAuch's
    // clickjacking/referrer leakage checks.
    resp.headers_mut().insert(
        actix_web::http::header::REFERRER_POLICY,
        "no-referrer".parse().unwrap(),
    );
    resp.headers_mut().insert(
        actix_web::http::header::X_FRAME_OPTIONS,
        "DENY".parse().unwrap(),
    );
    resp.headers_mut().insert(
        actix_web::http::header::CONTENT_SECURITY_POLICY,
        "frame-ancestors 'none'".parse().unwrap(),
    );
    resp.headers_mut().insert(
        actix_web::http::header::X_CONTENT_TYPE_OPTIONS,
        "nosniff".parse().unwrap(),
    );
    resp
}

fn ensure_no_duplicate_query_params(req: &HttpRequest) -> Result<(), OAuth2Error> {
    let mut seen: HashSet<String> = HashSet::new();
    for (k, _v) in form_urlencoded::parse(req.query_string().as_bytes()) {
        let key = k.into_owned();
        if !seen.insert(key) {
            return Err(OAuth2Error::invalid_request(
                "Duplicate query parameters are not allowed",
            ));
        }
    }
    Ok(())
}

/// Form parameters that may legitimately be repeated: RFC 8707 §2 allows
/// multiple `resource` indicators and RFC 8693 §2.1 allows multiple
/// `audience` values. Every other parameter is still single-valued.
const REPEATABLE_FORM_PARAMS: [&str; 2] = ["resource", "audience"];

/// Parsed request body: single-valued parameters plus the collected values of
/// the repeatable ones (see [`REPEATABLE_FORM_PARAMS`]).
struct ParsedForm {
    single: HashMap<String, String>,
    repeated: HashMap<String, Vec<String>>,
}

impl ParsedForm {
    fn get(&self, key: &str) -> Option<&String> {
        self.single.get(key)
    }

    fn all(&self, key: &str) -> Vec<String> {
        self.repeated.get(key).cloned().unwrap_or_default()
    }
}

fn parse_form_no_dupes(body: &web::Bytes) -> Result<ParsedForm, OAuth2Error> {
    let mut single: HashMap<String, String> = HashMap::new();
    let mut repeated: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in form_urlencoded::parse(body) {
        let key = k.into_owned();
        let val = v.into_owned();
        if REPEATABLE_FORM_PARAMS.contains(&key.as_str()) {
            repeated.entry(key).or_default().push(val);
            continue;
        }
        if single.contains_key(&key) {
            return Err(OAuth2Error::invalid_request(
                "Duplicate form parameters are not allowed",
            ));
        }
        single.insert(key, val);
    }
    Ok(ParsedForm { single, repeated })
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    /// Required (RFC 6749 §4.1.1) but parsed as optional so a missing value is
    /// reported on the redirect URI once `client_id` and `redirect_uri` have
    /// validated (RFC 6749 §4.1.2.1), not as a pre-validation 400 from the
    /// query extractor.
    response_type: Option<String>,
    client_id: String,
    /// Required unless `request_uri` (PAR, RFC 9126) supplies it.
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
    /// OIDC Core §3.1.2.1: optional hint about the login identifier the user may use.
    /// Stored in session so the login form can pre-fill the username field.
    login_hint: Option<String>,
    /// OIDC Core §3.1.2.1: space-delimited list of prompt values.
    /// Supported: `none` (no UI), `login` (force re-authentication).
    prompt: Option<String>,
    /// OIDC Core §3.1.2.1: maximum authentication age in seconds.
    /// If `auth_time` + `max_age` < now, the user must re-authenticate.
    max_age: Option<u64>,
    /// OAuth 2.0 Form Post Response Mode: "query" (default) or "form_post".
    response_mode: Option<String>,
    /// RFC 8707: resource server URI for the requested access token audience.
    resource: Option<String>,
    /// RFC 9126: reference to a pushed authorization request (PAR).
    request_uri: Option<String>,
    /// RFC 9470 / OIDC Core §3.1.2.1: space-delimited ACR values required for this request.
    acr_values: Option<String>,
    /// OIDC Core §5.5: JSON-encoded claims request (e.g. `{"id_token":{"email":null}}`).
    claims: Option<String>,
    /// RFC 9396: Rich Authorization Request (JSON array string).
    authorization_details: Option<String>,
    /// RFC 9101: JWT-Secured Authorization Request (JAR) — inline request object JWT.
    /// If present, the JWT payload claims override the corresponding query parameters.
    /// Supported signing: `alg=none` (public clients only), HS256, RS256.
    request: Option<String>,
    /// `draft-oauth-ai-agents-on-behalf-of-user`: client_id of the agent the
    /// user is being asked to let act on their behalf. Only honoured when
    /// `AgentConfig::obo_enabled` is set; otherwise ignored (RFC 6749 §3.1
    /// requires unrecognised parameters to be ignored).
    requested_actor: Option<String>,
}
fn html_escape_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// RFC 9198 §4.2: Returns an HTML auto-submit form POSTing `params` to `redirect_uri`.
fn form_post_response(redirect_uri: &str, params: &[(&str, &str)]) -> HttpResponse {
    let inputs: String = params
        .iter()
        .map(|(k, v)| {
            format!(
                r#"<input type="hidden" name="{}" value="{}"/>"#,
                html_escape_attr(k),
                html_escape_attr(v)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let esc_action = html_escape_attr(redirect_uri);
    let body = format!(
        "<!DOCTYPE html>\n<html><body onload=\"document.forms[0].submit()\">\n<form method=\"post\" action=\"{esc_action}\">\n{inputs}\n</form></body></html>"
    );
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(body)
}

/// RFC 9101 §4: Verify and extract claims from a JWT-Secured Authorization Request (JAR).
///
/// - Public clients (`token_endpoint_auth_method = "none"`): accepted without signature
///   verification (no client secret available).
/// - `client_secret_basic` / `client_secret_post` / `client_secret_jwt`: HS256 with
///   the client_secret.
/// - `private_key_jwt`: RS256 with the client's registered inline JWKS.
///
/// Returns the decoded JWT claims on success.
fn process_jar(
    client: &oauth2_core::Client,
    jar_jwt: &str,
    authorization_endpoint_url: &str,
    resolved_jwks: Option<&serde_json::Value>,
) -> Result<serde_json::Value, OAuth2Error> {
    use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};

    let parts: Vec<&str> = jar_jwt.splitn(3, '.').collect();
    if parts.len() < 3 {
        return Err(OAuth2Error::invalid_request(
            "JAR request is not a valid JWT (expected header.payload.signature)",
        ));
    }

    match client.token_endpoint_auth_method.as_str() {
        // Public clients: the JWS may be structurally unsigned (alg=none +
        // empty signature). D4: unsigned request objects are rejected by
        // default and only accepted when the client explicitly opts in via
        // `allow_unsigned_request_object` (or server policy). Without this
        // gate, an attacker could submit any JWT-shaped string and the server
        // would blindly extract payload claims — a signature-bypass primitive.
        "none" => {
            // Verify the JOSE header explicitly declares alg=none.
            let header_bytes = general_purpose::URL_SAFE_NO_PAD
                .decode(parts[0])
                .or_else(|_| general_purpose::URL_SAFE.decode(parts[0]))
                .map_err(|_| {
                    OAuth2Error::invalid_request("JAR JWT header is not valid base64url")
                })?;
            let header: serde_json::Value = serde_json::from_slice(&header_bytes)
                .map_err(|_| OAuth2Error::invalid_request("JAR JWT header is not valid JSON"))?;
            let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("");
            if alg != "none" {
                return Err(OAuth2Error::invalid_request(
                    "JAR from public client must use alg=none; signed JARs require a \
                     confidential client authentication method",
                ));
            }
            // RFC 7515 §6: with alg=none, the JWS signature MUST be the empty string.
            if !parts[2].is_empty() {
                return Err(OAuth2Error::invalid_request(
                    "JAR with alg=none must have an empty signature",
                ));
            }
            // D4 (decision): unsigned request objects are rejected by default.
            // The client (or server policy) must explicitly opt in.
            if !client.allow_unsigned_request_object {
                return Err(OAuth2Error::invalid_request_object(
                    "Unsigned (alg=none) request objects are not allowed for this \
                     client; enable allow_unsigned_request_object to opt in",
                ));
            }

            let payload_bytes = general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .or_else(|_| general_purpose::URL_SAFE.decode(parts[1]))
                .map_err(|_| {
                    OAuth2Error::invalid_request("JAR JWT payload is not valid base64url")
                })?;
            let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
                .map_err(|_| OAuth2Error::invalid_request("JAR JWT payload is not valid JSON"))?;
            Ok(claims)
        }
        // Shared-secret clients: verify HS256 with client_secret.
        "client_secret_basic" | "client_secret_post" | "client_secret_jwt" => {
            let secret_key = client
                .symmetric_key()
                .filter(|key| !key.is_empty())
                .ok_or_else(|| {
                    OAuth2Error::invalid_request(
                        "JAR HS256 verification unavailable: no usable shared-secret key material",
                    )
                })?;
            let key = DecodingKey::from_secret(&secret_key);
            let mut validation = Validation::new(Algorithm::HS256);
            validation.set_audience(&[authorization_endpoint_url]);
            validation.set_required_spec_claims(&["exp", "iss"]);
            let data = decode::<serde_json::Value>(jar_jwt, &key, &validation).map_err(|e| {
                OAuth2Error::invalid_request(&format!("JAR HS256 verification failed: {e}"))
            })?;
            let iss = data
                .claims
                .get("iss")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if iss != client.client_id {
                return Err(OAuth2Error::invalid_request(
                    "JAR 'iss' claim must equal client_id",
                ));
            }
            Ok(data.claims)
        }
        // Asymmetric-key clients: verify RS256/PS256/ES256 with the client's
        // registered JWKS (D5).
        "private_key_jwt" => {
            let header = jsonwebtoken::decode_header(jar_jwt)
                .map_err(|_| OAuth2Error::invalid_request("JAR JWT header is malformed"))?;
            let (expected_kty, validation_alg) = match header.alg {
                Algorithm::RS256 => ("RSA", Algorithm::RS256),
                Algorithm::PS256 => ("RSA", Algorithm::PS256),
                Algorithm::ES256 => ("EC", Algorithm::ES256),
                _ => {
                    return Err(OAuth2Error::invalid_request(
                        "private_key_jwt JAR requires RS256, PS256 or ES256 algorithm",
                    ))
                }
            };
            // JWKS must have been pre-resolved by the caller via resolve_client_jwks().
            let jwks = resolved_jwks.ok_or_else(|| {
                OAuth2Error::invalid_request(
                    "JAR requires client to have jwks or jwks_uri registered",
                )
            })?;
            let keys = jwks
                .get("keys")
                .and_then(|v| v.as_array())
                .ok_or_else(|| OAuth2Error::invalid_request("Client JWKS missing 'keys' array"))?;
            let key_json = if let Some(kid) = &header.kid {
                keys.iter()
                    .find(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid))
                    .ok_or_else(|| {
                        OAuth2Error::invalid_request("No matching kid in client JWKS for JAR")
                    })?
            } else {
                keys.iter()
                    .find(|k| k.get("kty").and_then(|v| v.as_str()) == Some(expected_kty))
                    .ok_or_else(|| {
                        OAuth2Error::invalid_request("No matching key found in client JWKS for JAR")
                    })?
            };

            // Enforce kty/alg consistency (D5).
            let kty = key_json.get("kty").and_then(|v| v.as_str()).unwrap_or("");
            if kty != expected_kty {
                return Err(OAuth2Error::invalid_request(&format!(
                    "Client JWKS key type '{kty}' does not match the '{expected_kty}' \
                     required by the {validation_alg:?} algorithm"
                )));
            }
            if let Some(declared_alg) = key_json.get("alg").and_then(|v| v.as_str()) {
                let matches = match declared_alg {
                    "RS256" => validation_alg == Algorithm::RS256,
                    "PS256" => validation_alg == Algorithm::PS256,
                    "ES256" => validation_alg == Algorithm::ES256,
                    _ => false,
                };
                if !matches {
                    return Err(OAuth2Error::invalid_request(&format!(
                        "Client JWKS key 'alg' '{declared_alg}' is inconsistent with the \
                         {validation_alg:?} algorithm"
                    )));
                }
            }

            let dk = match validation_alg {
                Algorithm::ES256 => {
                    let x = key_json.get("x").and_then(|v| v.as_str()).ok_or_else(|| {
                        OAuth2Error::invalid_request("JWKS EC key missing 'x' component")
                    })?;
                    let y = key_json.get("y").and_then(|v| v.as_str()).ok_or_else(|| {
                        OAuth2Error::invalid_request("JWKS EC key missing 'y' component")
                    })?;
                    DecodingKey::from_ec_components(x, y).map_err(|_| {
                        OAuth2Error::invalid_request("Failed to construct EC key from client JWKS")
                    })?
                }
                _ => {
                    let n = key_json.get("n").and_then(|v| v.as_str()).ok_or_else(|| {
                        OAuth2Error::invalid_request("JWKS RSA key missing 'n' component")
                    })?;
                    let e = key_json.get("e").and_then(|v| v.as_str()).ok_or_else(|| {
                        OAuth2Error::invalid_request("JWKS RSA key missing 'e' component")
                    })?;
                    DecodingKey::from_rsa_components(n, e).map_err(|_| {
                        OAuth2Error::invalid_request("Failed to construct RSA key from client JWKS")
                    })?
                }
            };
            let mut validation = Validation::new(validation_alg);
            validation.set_audience(&[authorization_endpoint_url]);
            validation.set_required_spec_claims(&["exp", "iss"]);
            let data = decode::<serde_json::Value>(jar_jwt, &dk, &validation).map_err(|e| {
                OAuth2Error::invalid_request(&format!(
                    "JAR {validation_alg:?} verification failed: {e}"
                ))
            })?;
            let iss = data
                .claims
                .get("iss")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if iss != client.client_id {
                return Err(OAuth2Error::invalid_request(
                    "JAR 'iss' claim must equal client_id",
                ));
            }
            Ok(data.claims)
        }
        other => Err(OAuth2Error::invalid_request(&format!(
            "Unsupported token_endpoint_auth_method '{other}' for JAR signing"
        ))),
    }
}

/// RFC 9207 §2: Build an error redirect response with `iss` parameter.
/// Used for errors that occur after redirect_uri validation (RFC 9700 §4.1).
fn build_authorize_error_redirect(
    error_code: &str,
    error_description: &str,
    redirect_uri: &str,
    state: Option<&str>,
    issuer: &str,
    response_mode: &str,
) -> Result<HttpResponse, OAuth2Error> {
    if response_mode == "form_post" {
        let mut params: Vec<(&str, &str)> = vec![
            ("error", error_code),
            ("error_description", error_description),
            ("iss", issuer),
        ];
        if let Some(s) = state {
            params.push(("state", s));
        }
        return Ok(auth_response_security_headers(form_post_response(
            redirect_uri,
            &params,
        )));
    }

    if response_mode == "fragment" {
        use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
        let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
        let mut frag_parts = vec![
            format!("error={}", enc(error_code)),
            format!("error_description={}", enc(error_description)),
            format!("iss={}", enc(issuer)),
        ];
        if let Some(s) = state {
            frag_parts.push(format!("state={}", enc(s)));
        }
        let location = format!("{}#{}", redirect_uri, frag_parts.join("&"));
        return Ok(auth_response_security_headers(
            HttpResponse::Found()
                .append_header(("Location", location))
                .finish(),
        ));
    }

    // Default: query mode
    let mut url = Url::parse(redirect_uri)
        .map_err(|_| OAuth2Error::invalid_request("Invalid redirect_uri"))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("error", error_code);
        qp.append_pair("error_description", error_description);
        if let Some(s) = state {
            qp.append_pair("state", s);
        }
        qp.append_pair("iss", issuer);
    }
    Ok(auth_response_security_headers(
        HttpResponse::Found()
            .append_header(("Location", url.to_string()))
            .finish(),
    ))
}

/// OAuth2 authorize endpoint
/// Initiates the authorization code flow, with PAR (RFC 9126),
/// resource indicators (RFC 8707), and form_post response mode support.
#[allow(clippy::too_many_arguments)]
pub async fn authorize(
    req: HttpRequest,
    query: web::Query<AuthorizeQuery>,
    session: Session,
    auth_actor: web::Data<Addr<AuthActor>>,
    client_actor: web::Data<Addr<ClientActor>>,
    metrics: web::Data<Metrics>,
    oidc_config: web::Data<OidcConfig>,
    jwks_cache: Option<web::Data<JwksCache>>,
    // Phase 7 (agent / A2A OAuth): Client ID Metadata Document resolution.
    // Optional so the inline test `App` builders that predate it keep working.
    cimd: Option<web::Data<CimdFetcher>>,
    agent_config: Option<web::Data<oauth2_config::AgentConfig>>,
    // Optional so inline test `App` builders without storage keep working.
    storage: Option<web::Data<DynStorage>>,
) -> Result<HttpResponse, OAuth2Error> {
    // OAuch: reject duplicate parameters (prevents ambiguous parsing).
    ensure_no_duplicate_query_params(&req)?;

    // --- PAR resolution (RFC 9126 §4) ---
    // If request_uri is present, fetch the stored request and merge its params.
    let (
        eff_redirect_uri,
        eff_scope,
        eff_code_challenge,
        eff_code_challenge_method,
        eff_nonce,
        eff_resource,
        eff_state,
        eff_authorization_details,
        eff_claims,
        eff_acr_values,
        eff_requested_actor,
    ) = if let Some(ref request_uri) = query.request_uri {
        let entry = auth_actor
            .send(GetPARRequest {
                request_uri: request_uri.clone(),
            })
            .await
            .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
            .ok_or_else(|| OAuth2Error::invalid_request("Unknown or expired request_uri"))?;
        if entry.client_id != query.client_id {
            return Err(OAuth2Error::invalid_client(
                "request_uri client_id mismatch",
            ));
        }
        let get = |k: &str| -> Option<String> { entry.params.get(k).cloned() };
        (
            get("redirect_uri").or_else(|| query.redirect_uri.clone()),
            get("scope").or_else(|| query.scope.clone()),
            get("code_challenge").or_else(|| query.code_challenge.clone()),
            get("code_challenge_method").or_else(|| query.code_challenge_method.clone()),
            get("nonce").or_else(|| query.nonce.clone()),
            get("resource").or_else(|| query.resource.clone()),
            get("state").or_else(|| query.state.clone()),
            get("authorization_details").or_else(|| query.authorization_details.clone()),
            get("claims").or_else(|| query.claims.clone()),
            get("acr_values").or_else(|| query.acr_values.clone()),
            get("requested_actor").or_else(|| query.requested_actor.clone()),
        )
    } else {
        (
            query.redirect_uri.clone(),
            query.scope.clone(),
            query.code_challenge.clone(),
            query.code_challenge_method.clone(),
            query.nonce.clone(),
            query.resource.clone(),
            query.state.clone(),
            query.authorization_details.clone(),
            query.claims.clone(),
            query.acr_values.clone(),
            query.requested_actor.clone(),
        )
    };

    // redirect_uri is required (supplied directly or via PAR). When a JAR
    // `request` parameter is present the redirect_uri may be carried inside
    // the unsigned/signed request object, so the missing-outer-parameter check
    // is deferred until after `process_jar()` has overlayed the JWT payload
    // (an invalid request object must surface as `invalid_request_object`,
    // not the generic missing-`redirect_uri` `invalid_request`).
    let redirect_uri = match eff_redirect_uri {
        Some(uri) => Some(uri),
        None if query.request.is_none() && query.request_uri.is_none() => {
            return Err(OAuth2Error::invalid_request("Missing redirect_uri"))
        }
        None => None,
    };

    // Authorization Code (RFC 6749 §4.1) and OIDC Hybrid Code/ID-Token (OIDC Core §3.3)
    // flows are supported.  When a JAR `request` parameter is present the response_type
    // may be overridden by the JWT payload; the effective value is re-validated after
    // JAR processing below.
    // Validate client and redirect_uri to prevent open redirect / code exfiltration.
    let agent: oauth2_config::AgentConfig = agent_config
        .map(|c| c.get_ref().clone())
        .unwrap_or_default();
    let client = resolve_client(
        &query.client_id,
        client_actor.get_ref(),
        cimd.as_ref().map(|d| d.get_ref()),
        &agent,
    )
    .await?;

    if !client.supports_grant_type("authorization_code") {
        return Err(OAuth2Error::unauthorized_client(
            "Client is not allowed to use authorization_code",
        ));
    }

    // RFC 9700 §4.7: per-client `require_state` enforcement. When the
    // client has opted in, the `state` parameter is mandatory on the
    // authorization request. PKCE already covers the CSRF case on its
    // own; this flag is a defense-in-depth layer for clients that also
    // bind their user-agent session to `state` on the redirect.
    // Checked before JAR overlay — a client that requires state must
    // carry it on the outer request too, not just in the JAR payload.
    if client.require_state && query.state.is_none() {
        return Err(OAuth2Error::invalid_request(
            "state parameter is required for this client (RFC 9700 §4.7)",
        ));
    }

    // RFC 9101 §4: If a JAR `request` parameter is present, verify its signature and
    // overlay the JWT payload claims on top of the current effective parameters.
    // JAR claims take precedence over the corresponding query-string parameters.
    let (
        redirect_uri,
        eff_scope,
        eff_code_challenge,
        eff_code_challenge_method,
        eff_nonce,
        eff_resource,
        eff_state,
        eff_authorization_details,
        eff_claims,
        eff_acr_values,
        is_hybrid,
        jar_response_mode,
    ) = if let Some(ref jar_jwt) = query.request {
        // Pre-resolve JWKS for private_key_jwt clients (may fetch from jwks_uri).
        let jar_jwks =
            resolve_client_jwks(&client, jwks_cache.as_ref().map(|d| d.as_ref())).await?;
        let jar_claims = process_jar(
            &client,
            jar_jwt,
            &format!("{}/oauth/authorize", oidc_config.issuer),
            jar_jwks.as_ref(),
        )?;
        let jar_str = |k: &str, fallback: Option<String>| -> Option<String> {
            jar_claims
                .get(k)
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .or(fallback)
        };
        let jar_rt = jar_claims
            .get("response_type")
            .and_then(|v| v.as_str())
            .or(query.response_type.as_deref())
            .unwrap_or("");
        let hybrid = jar_rt == "code id_token";
        if jar_rt != "code" && !hybrid {
            return Err(OAuth2Error::invalid_request(
                "Unsupported response_type in JAR; supported values: code, code id_token",
            ));
        }
        let jar_redirect_uri = jar_claims
            .get("redirect_uri")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| redirect_uri.clone().unwrap_or_default());
        (
            jar_redirect_uri,
            jar_str("scope", eff_scope),
            jar_str("code_challenge", eff_code_challenge),
            jar_str("code_challenge_method", eff_code_challenge_method),
            jar_str("nonce", eff_nonce),
            jar_str("resource", eff_resource),
            jar_str("state", eff_state),
            jar_str("authorization_details", eff_authorization_details),
            jar_str("claims", eff_claims),
            jar_str("acr_values", eff_acr_values),
            hybrid,
            jar_claims
                .get("response_mode")
                .and_then(|v| v.as_str())
                .map(str::to_owned),
        )
    } else {
        let hybrid = query.response_type.as_deref() == Some("code id_token");
        let redirect_uri = redirect_uri.unwrap_or_else(|| "".to_string());
        (
            redirect_uri,
            eff_scope,
            eff_code_challenge,
            eff_code_challenge_method,
            eff_nonce,
            eff_resource,
            eff_state,
            eff_authorization_details,
            eff_claims,
            eff_acr_values,
            hybrid,
            None::<String>,
        )
    };

    // After the JAR overlay, the effective redirect_uri must be present.
    if redirect_uri.is_empty() {
        return Err(OAuth2Error::invalid_request("Missing redirect_uri"));
    }

    if !client.validate_redirect_uri(&redirect_uri) {
        return Err(OAuth2Error::invalid_request("Invalid redirect_uri"));
    }

    // Determine and validate response_mode.
    // OIDC Core §3.3.2.3: default response_mode for hybrid flows is "fragment".
    let default_response_mode = if is_hybrid { "fragment" } else { "query" };
    let response_mode = jar_response_mode
        .as_deref()
        .or(query.response_mode.as_deref())
        .unwrap_or(default_response_mode);
    // RFC 9207 §2: After redirect_uri validation, errors must be delivered via redirect.
    // However, response_mode validation is an exception because we need a valid mode to
    // know HOW to redirect. Invalid response_mode remains a 400 error.
    if !matches!(response_mode, "query" | "form_post" | "fragment") {
        return Err(OAuth2Error::invalid_request(
            "Unsupported response_mode; supported values: query, form_post, fragment",
        ));
    }

    // RFC 6749 §4.1.2.1: once `client_id` and `redirect_uri` have validated,
    // request errors are returned on the redirect URI (with `iss`, RFC 9207 §2)
    // rather than as a direct 400. With a JAR `request` the effective
    // response_type was already validated above.
    let redirect_error = |code: &str, description: &str| {
        build_authorize_error_redirect(
            code,
            description,
            &redirect_uri,
            eff_state.as_deref(),
            &oidc_config.issuer,
            response_mode,
        )
    };

    if query.request.is_none() {
        match query.response_type.as_deref() {
            None | Some("") => return redirect_error("invalid_request", "Missing response_type"),
            Some("code") | Some("code id_token") => {}
            Some(_) => {
                return redirect_error(
                    "unsupported_response_type",
                    "Unsupported response_type; supported values: code, code id_token",
                )
            }
        }
    }

    // Require PKCE (S256 only). This follows OAuth 2.0 Security BCP guidance;
    // RFC 7636 §4.4.1 reports a missing or unsupported challenge as
    // `invalid_request` on the redirect URI.
    let code_challenge = match eff_code_challenge {
        Some(c) if !c.trim().is_empty() => c,
        Some(_) => return redirect_error("invalid_request", "code_challenge must not be empty"),
        None => return redirect_error("invalid_request", "Missing code_challenge"),
    };
    let code_challenge_method = match eff_code_challenge_method {
        Some(m) => m,
        None => return redirect_error("invalid_request", "Missing code_challenge_method"),
    };
    if code_challenge_method != "S256" {
        return redirect_error(
            "invalid_request",
            "Only S256 code_challenge_method is supported",
        );
    }

    // --- draft-oauth-ai-agents-on-behalf-of-user: named-agent consent ---
    // `requested_actor` names the agent the user is being asked to let act on
    // their behalf. The feature is opt-in: with `obo_enabled` off the
    // parameter is an unrecognised one and RFC 6749 §3.1 requires it to be
    // ignored. When on, it MUST name a registered client — resolved here,
    // before the login gate, so an unknown agent never prompts the user.
    //
    // Resolved through the same entry point as the requesting client, so an
    // agent named by a Client ID Metadata Document URL is recognised too. The
    // actor is only read here, never materialized: nothing is issued against
    // it at this point, and the row (if any) is the agent's own to create when
    // it authenticates at the token endpoint.
    let requested_actor: Option<oauth2_core::Client> = match eff_requested_actor
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty() && agent.obo_enabled)
    {
        None => None,
        Some(actor_id) => {
            match resolve_client(
                actor_id,
                client_actor.get_ref(),
                cimd.as_ref().map(|d| d.get_ref()),
                &agent,
            )
            .await
            {
                Ok(actor_client) => Some(actor_client),
                Err(_) => {
                    return build_authorize_error_redirect(
                        "invalid_request",
                        "unknown requested_actor",
                        &redirect_uri,
                        eff_state.as_deref(),
                        &oidc_config.issuer,
                        response_mode,
                    );
                }
            }
        }
    };

    // --- User authentication gate ---
    // OIDC Core §3.1.2.1: handle `prompt` parameter (space-delimited list).
    let prompt_values: Vec<&str> = query
        .prompt
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .collect();

    // OIDC Core §3.1.2.1: "none" MUST NOT be combined with other prompt values.
    let has_none = prompt_values.contains(&"none");
    let has_login = prompt_values.contains(&"login");
    let has_consent = prompt_values.contains(&"consent");
    let has_select_account = prompt_values.contains(&"select_account");
    if has_none && prompt_values.len() > 1 {
        return Err(OAuth2Error::invalid_request(
            "prompt value 'none' must not be combined with other values",
        ));
    }

    // Check if there is an authenticated session.
    let mut user_id: Option<String> = session.get("user_id").unwrap_or(None);

    // The session cookie cannot be revoked server-side, so confirm the user
    // still exists and is enabled; otherwise treat the session as absent.
    if let (Some(uid), Some(store)) = (user_id.as_deref(), storage.as_ref()) {
        if crate::handlers::session_user::load_active_user(store.get_ref(), uid)
            .await?
            .is_none()
        {
            user_id = None;
        }
    }

    // prompt=none: the AS must NOT display any UI. If not authenticated, return error.
    if has_none {
        match user_id {
            Some(_) => { /* session exists; continue below */ }
            None => {
                // OIDC Core §3.1.2.6: return login_required error via the redirect channel.
                if response_mode == "form_post" {
                    let iss = oidc_config.issuer.as_str();
                    let mut params: Vec<(&str, &str)> = vec![
                        ("error", "login_required"),
                        (
                            "error_description",
                            "User is not authenticated and prompt=none was requested",
                        ),
                        ("iss", iss),
                    ];
                    if let Some(ref s) = eff_state {
                        params.push(("state", s.as_str()));
                    }
                    return Ok(auth_response_security_headers(form_post_response(
                        &redirect_uri,
                        &params,
                    )));
                }
                let mut url = Url::parse(&redirect_uri)
                    .map_err(|_| OAuth2Error::invalid_request("Invalid redirect_uri"))?;
                {
                    let mut qp = url.query_pairs_mut();
                    qp.append_pair("error", "login_required");
                    qp.append_pair(
                        "error_description",
                        "User is not authenticated and prompt=none was requested",
                    );
                    if let Some(ref state) = eff_state {
                        qp.append_pair("state", state);
                    }
                    qp.append_pair("iss", &oidc_config.issuer);
                }
                return Ok(auth_response_security_headers(
                    HttpResponse::Found()
                        .append_header(("Location", url.to_string()))
                        .finish(),
                ));
            }
        }
    }

    // prompt=login: force re-authentication even if already authenticated.
    let force_login = has_login;

    // prompt=select_account: force account selection (treated like force_login since
    // this server supports only single-account sessions).
    let force_login = force_login || has_select_account;

    // max_age: if the user's auth_time is too old, force re-authentication.
    let auth_expired = if let Some(max_age) = query.max_age {
        let auth_time: Option<i64> = session.get("auth_time").unwrap_or(None);
        match auth_time {
            Some(at) => {
                let now = chrono::Utc::now().timestamp();
                now > at + max_age as i64
            }
            None => true, // No auth_time recorded → treat as expired.
        }
    } else {
        false
    };

    let user_id = match user_id {
        Some(uid) if !force_login && !auth_expired => uid,
        _ => {
            // Persist the full authorize URL so we can replay after login.
            let return_to = format!("/oauth/authorize?{}", req.query_string());
            session
                .insert("return_to", &return_to)
                .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?;
            // Timestamp the pending redirect so login_submit can reject a stale
            // return_to left over from an abandoned (possibly attacker-initiated)
            // authorization request instead of silently replaying it.
            session
                .insert("return_to_ts", chrono::Utc::now().timestamp())
                .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?;

            // OIDC Core §3.1.2.1: forward login_hint to the login form
            // so the username field can be pre-filled for the user.
            if let Some(ref hint) = query.login_hint {
                let _ = session.insert("login_hint", hint);
            }

            // Name the requesting client on the login page. A CIMD client is
            // shown with the host its metadata came from, so two agents
            // claiming the same name are distinguishable.
            let _ = session.insert(
                "client_display",
                crate::handlers::client_resolver::client_display_name(&client),
            );

            // Named-agent consent: tell the user, on the login page, which
            // agent the client wants to act for them. Always written (or
            // cleared) so a prompt left over from an abandoned authorization
            // request is never shown against an unrelated one. Both parties
            // are named the same way the requesting client is, since either
            // may have been resolved from a metadata document.
            match requested_actor {
                Some(ref actor_client) => {
                    let _ = session.insert(
                        "requested_actor_display",
                        format!(
                            "{} wants {} to access your account on your behalf.",
                            crate::handlers::client_resolver::client_display_name(&client),
                            crate::handlers::client_resolver::client_display_name(actor_client),
                        ),
                    );
                }
                None => {
                    session.remove("requested_actor_display");
                }
            }

            // Clear session so the login form is shown.
            if force_login || auth_expired {
                session.remove("user_id");
                session.remove("authenticated");
            }

            return Ok(auth_response_security_headers(
                HttpResponse::Found()
                    .append_header(("Location", "/auth/login"))
                    .finish(),
            ));
        }
    };

    let scope = eff_scope.unwrap_or_else(|| "read".to_string());

    // Enforce that requested scopes are within the client's allowed scope set.
    // RFC 9207 §2: After redirect_uri validation, errors must be delivered via redirect.
    if let Err(e) = validate_scope_subset(&scope, &client.scope) {
        return build_authorize_error_redirect(
            &e.error,
            e.error_description.as_deref().unwrap_or(""),
            &redirect_uri,
            eff_state.as_deref(),
            &oidc_config.issuer,
            response_mode,
        );
    }

    // OIDC Core §3.1.2.1: prompt=consent requires the OP to prompt for consent.
    // Since this server auto-approves first-party consent, we return
    // consent_required when prompt=none is set (already handled above) or when
    // prompt=consent is set but no consent UX is available.
    // For prompt=consent: if the session already has recorded consent for this
    // client+scope combination, we could skip; for now, we return consent_required
    // to signal that consent was explicitly requested but cannot be displayed.
    if has_consent {
        // Check if consent was already granted in session for this client + scope.
        let consent_key = format!("consent:{}:{}", client.client_id, scope);
        let prior_consent: Option<bool> = session.get(&consent_key).unwrap_or(None);
        if prior_consent != Some(true) {
            // Record consent in session (auto-approve for server-side clients).
            // In a full implementation this would redirect to a consent screen.
            let _ = session.insert(&consent_key, true);
        }
    }

    // RFC 9470 §4: Step-Up Authentication.
    // If `acr_values` was requested, check whether the session satisfies the required ACR.
    // If not, return `insufficient_user_authentication` via the redirect channel.
    if let Some(ref acr_values) = eff_acr_values {
        let session_acr: Option<String> = session.get("acr").unwrap_or(None);
        let required: Vec<&str> = acr_values.split_whitespace().collect();
        let satisfied = session_acr
            .as_deref()
            .map(|session_val| required.contains(&session_val))
            .unwrap_or(false);
        if !satisfied {
            let mut url = Url::parse(&redirect_uri)
                .map_err(|_| OAuth2Error::invalid_request("Invalid redirect_uri"))?;
            {
                let mut qp = url.query_pairs_mut();
                qp.append_pair("error", "insufficient_user_authentication");
                qp.append_pair(
                    "error_description",
                    "Authentication Context Class does not satisfy acr_values",
                );
                if let Some(ref s) = eff_state {
                    qp.append_pair("state", s.as_str());
                }
                qp.append_pair("iss", &oidc_config.issuer);
            }
            return Ok(auth_response_security_headers(
                HttpResponse::Found()
                    .append_header(("Location", url.to_string()))
                    .finish(),
            ));
        }
    }

    // The request has now cleared redirect_uri, PKCE and user authentication,
    // so a CIMD client may be persisted — the authorization code below carries
    // a foreign key to `clients(client_id)`.
    materialize_cimd_client(&client, client_actor.get_ref(), &agent).await?;

    let auth_code = auth_actor
        .send(CreateAuthorizationCode {
            client_id: client.client_id.clone(),
            user_id,
            redirect_uri: redirect_uri.clone(),
            scope,
            code_challenge: Some(code_challenge),
            code_challenge_method: Some(code_challenge_method),
            nonce: eff_nonce,
            resource: eff_resource,
            authorization_details: eff_authorization_details,
            claims_request: eff_claims,
            requested_actor: requested_actor.map(|c| c.client_id),
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    metrics.oauth_authorization_codes_issued.inc();

    // OIDC Hybrid §3.3: for `code id_token` flows, issue an id_token at the authorize
    // endpoint.  The id_token carries `c_hash` computed from the authorization code.
    let id_token_opt: Option<String> =
        if is_hybrid && auth_code.scope.split_whitespace().any(|s| s == "openid") {
            let mut id_claims = IdTokenClaims::new(
                &oidc_config.issuer,
                auth_code.user_id.clone(),
                auth_code.client_id.clone(),
                3600,
                None,
            );
            id_claims.nonce = auth_code.nonce.clone();
            // c_hash: OIDC Core §3.3.2.11 — base64url(left-half(SHA-256(ascii(code)))).
            {
                use sha2::{Digest, Sha256};
                let hash = Sha256::digest(auth_code.code.as_bytes());
                id_claims.c_hash = Some(general_purpose::URL_SAFE_NO_PAD.encode(&hash[..16]));
            }
            let encoded = if oidc_config.id_token_alg.eq_ignore_ascii_case("RS256") {
                let pem = oidc_config
                    .id_token_private_key_pem
                    .as_deref()
                    .ok_or_else(|| {
                        OAuth2Error::new(
                            "server_error",
                            Some("RS256 configured but private key is missing"),
                        )
                    })?;
                id_claims
                    .encode_rs256(pem, oidc_config.id_token_kid.as_deref())
                    .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
            } else {
                id_claims
                    .encode(&oidc_config.jwt_secret)
                    .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
            };
            Some(encoded)
        } else {
            None
        };

    // Deliver authorization response according to response_mode.
    if response_mode == "form_post" {
        let code_str = auth_code.code.as_str();
        let iss_str = oidc_config.issuer.as_str();
        let mut params: Vec<(&str, &str)> = vec![("code", code_str), ("iss", iss_str)];
        if let Some(ref s) = eff_state {
            params.push(("state", s.as_str()));
        }
        if let Some(ref it) = id_token_opt {
            params.push(("id_token", it.as_str()));
        }
        return Ok(auth_response_security_headers(no_store_headers(
            form_post_response(&redirect_uri, &params),
        )));
    }

    if response_mode == "fragment" {
        // RFC 9101 / OIDC Core §3.3.2.5: deliver response parameters in the URL fragment.
        use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
        let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
        let mut frag_parts = vec![
            format!("code={}", enc(&auth_code.code)),
            format!("iss={}", enc(&oidc_config.issuer)),
        ];
        if let Some(ref state) = eff_state {
            frag_parts.push(format!("state={}", enc(state)));
        }
        if let Some(ref id_token) = id_token_opt {
            frag_parts.push(format!("id_token={}", enc(id_token)));
        }
        let location = format!("{}#{}", redirect_uri, frag_parts.join("&"));
        return Ok(auth_response_security_headers(no_store_headers(
            HttpResponse::Found()
                .append_header(("Location", location))
                .finish(),
        )));
    }

    // Default: redirect with query parameters.
    let mut url = Url::parse(&redirect_uri)
        .map_err(|_| OAuth2Error::invalid_request("Invalid redirect_uri"))?;
    if url.fragment().is_some() {
        return Err(OAuth2Error::invalid_request(
            "redirect_uri must not contain a fragment",
        ));
    }
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("code", &auth_code.code);
        if let Some(ref state) = eff_state {
            qp.append_pair("state", state);
        }
        // RFC 9207: include the issuer identifier to prevent mix-up attacks.
        qp.append_pair("iss", &oidc_config.issuer);
        if let Some(ref id_token) = id_token_opt {
            qp.append_pair("id_token", id_token);
        }
    }

    Ok(auth_response_security_headers(no_store_headers(
        HttpResponse::Found()
            .append_header(("Location", url.to_string()))
            .finish(),
    )))
}

#[derive(Debug, Deserialize)]
pub struct TokenRequest {
    pub(crate) grant_type: String,
    pub(crate) code: Option<String>,
    pub(crate) redirect_uri: Option<String>,
    pub(crate) client_id: String,
    pub(crate) client_secret: Option<String>,
    pub(crate) refresh_token: Option<String>,
    #[allow(dead_code)] // OAuth2 password grant, intentionally disabled by default
    pub(crate) username: Option<String>,
    #[allow(dead_code)] // OAuth2 password grant, intentionally disabled by default
    pub(crate) password: Option<String>,
    pub(crate) scope: Option<String>,
    pub(crate) code_verifier: Option<String>,
    pub(crate) device_code: Option<String>,
    /// RFC 7521 §4.2: assertion type (e.g.
    /// `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`).
    pub(crate) client_assertion_type: Option<String>,
    /// RFC 7521 §4.2: the assertion itself (a JWT).
    pub(crate) client_assertion: Option<String>,
    /// RFC 8707 §2: resource server URIs for the requested access token
    /// audience. The parameter may be repeated, so every occurrence is kept.
    pub(crate) resource: Vec<String>,
    /// RFC 7523 §2.1: the JWT authorization-grant assertion.
    pub(crate) assertion: Option<String>,
    // RFC 8693 (Token Exchange) fields ---
    /// RFC 8693 §2.1: logical names of the target services. Like `resource`,
    /// the parameter may be repeated.
    pub(crate) audience: Vec<String>,
    /// `urn:ietf:params:oauth:token-type:access_token` or similar.
    pub(crate) subject_token: Option<String>,
    pub(crate) subject_token_type: Option<String>,
    pub(crate) actor_token: Option<String>,
    pub(crate) actor_token_type: Option<String>,
    pub(crate) requested_token_type: Option<String>,
    /// RFC 9396: Rich Authorization Request (JSON array string).
    pub(crate) authorization_details: Option<String>,
    // draft-ietf-oauth-transaction-tokens fields ---
    /// Transaction context (`tctx`) proposed by the requester, as a JSON object.
    pub(crate) request_details: Option<String>,
    /// Request context (`rctx`) proposed by the requester, as a JSON object.
    pub(crate) request_context: Option<String>,
    /// draft-liu-oauth-a2a-profile: declared purpose of the transaction.
    pub(crate) purp: Option<String>,
    /// `draft-rosomakho-oauth-txn-challenge-00`: handle for a pending
    /// transaction authorization being polled.
    pub(crate) transaction_authorization_id: Option<String>,
}

/// JWT Bearer assertion type per RFC 7523 §2.2.
const JWT_BEARER_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Process-wide replay guard for JWT client assertions (RFC 7523 §3 /
/// RFC 9700 §2.5). Lazily initialized on first use; see
/// `crates/oauth2-actix/src/security/jti_replay.rs` for semantics. This is
/// intentionally a process-wide singleton so every code path that validates
/// a client assertion shares one view of seen `(client_id, jti)` pairs
/// without having to thread the guard through every handler signature.
fn jti_replay_guard() -> &'static crate::security::jti_replay::JtiReplayGuard {
    use std::sync::OnceLock;
    static GUARD: OnceLock<crate::security::jti_replay::JtiReplayGuard> = OnceLock::new();
    GUARD.get_or_init(crate::security::jti_replay::JtiReplayGuard::new)
}

/// Test-only: simulate a fresh process by discarding all in-memory replay state.
#[doc(hidden)]
pub fn reset_jti_replay_guard_for_tests() {
    jti_replay_guard().clear();
}

/// Validate a JWT client assertion (RFC 7523 §3).
///
/// Supports both `client_secret_jwt` (HMAC / HS256) and `private_key_jwt`
/// (RSA / RS256) depending on `client.token_endpoint_auth_method`.
///
/// After signature + `aud` + `iss` + `sub` validation, the assertion's
/// `jti` is recorded in the process-wide replay guard (RFC 7523 §3 /
/// RFC 9700 §2.5). A second presentation of the same `(client_id, jti)`
/// within the assertion's validity window is rejected with `invalid_client`.
async fn validate_jwt_client_assertion(
    client: &oauth2_core::Client,
    assertion: &str,
    token_endpoint_url: &str,
    issuer: &str,
    resolved_jwks: Option<&serde_json::Value>,
    storage: Option<&dyn oauth2_ports::Storage>,
) -> Result<(), OAuth2Error> {
    use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};

    let header = jsonwebtoken::decode_header(assertion)
        .map_err(|_| OAuth2Error::invalid_client("Malformed client_assertion JWT"))?;

    match client.token_endpoint_auth_method.as_str() {
        "client_secret_jwt" => {
            if header.alg != Algorithm::HS256 {
                return Err(OAuth2Error::invalid_client(
                    "client_secret_jwt requires HS256 algorithm",
                ));
            }
            let secret_key = client
                .symmetric_key()
                .filter(|key| !key.is_empty())
                .ok_or_else(|| {
                    OAuth2Error::invalid_client(
                        "client_secret_jwt unavailable: no usable shared-secret key material",
                    )
                })?;
            let key = DecodingKey::from_secret(&secret_key);
            let mut validation = Validation::new(Algorithm::HS256);
            // `aud` MUST contain the token endpoint URL (RFC 7523 §3). RFC
            // 7523bis additionally allows the issuer identifier of the
            // authorization server; both are compared as exact strings.
            validation.set_audience(&[token_endpoint_url, issuer]);
            validation.set_required_spec_claims(&["exp", "sub", "iss", "aud"]);
            let data = decode::<serde_json::Value>(assertion, &key, &validation).map_err(|e| {
                OAuth2Error::invalid_client(&format!("client_secret_jwt validation failed: {e}"))
            })?;
            // `iss` and `sub` MUST equal the client_id (RFC 7523 §3)
            let claims = data.claims;
            let iss = claims.get("iss").and_then(|v| v.as_str()).unwrap_or("");
            let sub = claims.get("sub").and_then(|v| v.as_str()).unwrap_or("");
            if iss != client.client_id || sub != client.client_id {
                return Err(OAuth2Error::invalid_client(
                    "JWT iss/sub must equal client_id",
                ));
            }
            validate_assertion_lifetime(&claims)?;
            enforce_jti_replay(&client.client_id, &claims)?;
            enforce_jti_replay_persistent(&client.client_id, &claims, storage).await?;
            Ok(())
        }
        "private_key_jwt" => {
            // D5 (decision): accept RS256, PS256 and ES256. The signature
            // algorithm is selected by the client JWK's `kty`/`alg`, and the
            // two must be consistent (RSA→RS256/PS256, EC→ES256).
            let alg = match header.alg {
                Algorithm::RS256 | Algorithm::PS256 => {
                    if header.alg == Algorithm::RS256 {
                        Some(("RSA", Algorithm::RS256))
                    } else {
                        Some(("RSA", Algorithm::PS256))
                    }
                }
                Algorithm::ES256 => Some(("EC", Algorithm::ES256)),
                _ => {
                    return Err(OAuth2Error::invalid_client(
                        "private_key_jwt requires RS256, PS256 or ES256 algorithm",
                    ))
                }
            };
            let (expected_kty, validation_alg) = alg.expect("checked above");
            // JWKS must have been pre-resolved by the caller via resolve_client_jwks().
            let jwks = resolved_jwks.ok_or_else(|| {
                OAuth2Error::invalid_client(
                    "Client must register jwks or jwks_uri for private_key_jwt",
                )
            })?;
            let keys = jwks
                .get("keys")
                .and_then(|v| v.as_array())
                .ok_or_else(|| OAuth2Error::invalid_client("Client JWKS missing 'keys' array"))?;

            // Find matching key by kid (or the first key of the expected type).
            let key_json = if let Some(kid) = &header.kid {
                keys.iter()
                    .find(|k| k.get("kid").and_then(|v| v.as_str()) == Some(kid))
                    .ok_or_else(|| OAuth2Error::invalid_client("No matching kid in client JWKS"))?
            } else {
                keys.iter()
                    .find(|k| k.get("kty").and_then(|v| v.as_str()) == Some(expected_kty))
                    .ok_or_else(|| {
                        OAuth2Error::invalid_client("No matching key found in client JWKS")
                    })?
            };

            // D5: enforce kty/alg consistency. A JWK whose `kty` disagrees with
            // the signing algorithm (or whose declared `alg` is a different
            // asymmetric type) is rejected rather than silently coerced.
            let kty = key_json.get("kty").and_then(|v| v.as_str()).unwrap_or("");
            if kty != expected_kty {
                return Err(OAuth2Error::invalid_client(&format!(
                    "Client JWKS key type '{kty}' does not match the '{expected_kty}' \
                     required by the {validation_alg:?} algorithm"
                )));
            }
            if let Some(declared_alg) = key_json.get("alg").and_then(|v| v.as_str()) {
                let matches = match declared_alg {
                    "RS256" => validation_alg == Algorithm::RS256,
                    "PS256" => validation_alg == Algorithm::PS256,
                    "ES256" => validation_alg == Algorithm::ES256,
                    _ => false,
                };
                if !matches {
                    return Err(OAuth2Error::invalid_client(&format!(
                        "Client JWKS key 'alg' '{declared_alg}' is inconsistent with the \
                         {validation_alg:?} algorithm"
                    )));
                }
            }

            let decoding_key = match validation_alg {
                Algorithm::ES256 => {
                    let x = key_json.get("x").and_then(|v| v.as_str()).ok_or_else(|| {
                        OAuth2Error::invalid_client("JWKS EC key missing 'x' component")
                    })?;
                    let y = key_json.get("y").and_then(|v| v.as_str()).ok_or_else(|| {
                        OAuth2Error::invalid_client("JWKS EC key missing 'y' component")
                    })?;
                    DecodingKey::from_ec_components(x, y).map_err(|_| {
                        OAuth2Error::invalid_client("Failed to construct EC key from client JWKS")
                    })?
                }
                _ => {
                    let n = key_json.get("n").and_then(|v| v.as_str()).ok_or_else(|| {
                        OAuth2Error::invalid_client("JWKS RSA key missing 'n' component")
                    })?;
                    let e = key_json.get("e").and_then(|v| v.as_str()).ok_or_else(|| {
                        OAuth2Error::invalid_client("JWKS RSA key missing 'e' component")
                    })?;
                    DecodingKey::from_rsa_components(n, e).map_err(|_| {
                        OAuth2Error::invalid_client("Failed to construct RSA key from client JWKS")
                    })?
                }
            };
            let mut validation = Validation::new(validation_alg);
            // RFC 7523 §3 / RFC 7523bis: token endpoint URL or issuer.
            validation.set_audience(&[token_endpoint_url, issuer]);
            validation.set_required_spec_claims(&["exp", "sub", "iss", "aud"]);
            let data = decode::<serde_json::Value>(assertion, &decoding_key, &validation).map_err(
                |e| OAuth2Error::invalid_client(&format!("private_key_jwt validation failed: {e}")),
            )?;
            let claims = data.claims;
            let iss = claims.get("iss").and_then(|v| v.as_str()).unwrap_or("");
            let sub = claims.get("sub").and_then(|v| v.as_str()).unwrap_or("");
            if iss != client.client_id || sub != client.client_id {
                return Err(OAuth2Error::invalid_client(
                    "JWT iss/sub must equal client_id",
                ));
            }
            validate_assertion_lifetime(&claims)?;
            enforce_jti_replay(&client.client_id, &claims)?;
            enforce_jti_replay_persistent(&client.client_id, &claims, storage).await?;
            Ok(())
        }
        _ => Err(OAuth2Error::invalid_client(
            "Client is not configured for JWT authentication",
        )),
    }
}

/// RFC 7523 §3 item 4 (RFC 9700 §2.5): reject assertions whose `exp` is
/// further ahead than the replay-retention window, and assertions whose
/// `iat` makes their lifetime unreasonably long. Without this bound the
/// guard could forget a `jti` while the assertion is still acceptable.
fn validate_assertion_lifetime(claims: &serde_json::Value) -> Result<(), OAuth2Error> {
    use crate::security::jti_replay::MAX_ASSERTION_LIFETIME_SECS;

    let exp = claims
        .get("exp")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| OAuth2Error::invalid_client("client_assertion missing exp claim"))?;
    let now = chrono::Utc::now().timestamp();
    if exp > now + MAX_ASSERTION_LIFETIME_SECS as i64 {
        return Err(OAuth2Error::invalid_client(
            "client_assertion exp is too far in the future",
        ));
    }
    if let Some(iat) = claims.get("iat").and_then(|v| v.as_i64()) {
        if iat > now + 60 {
            return Err(OAuth2Error::invalid_client(
                "client_assertion iat is in the future",
            ));
        }
        // Bound the full lifetime as well, so an old `iat` cannot smuggle in
        // an assertion whose absolute expiry happens to be near the limit.
        if exp.saturating_sub(iat) > MAX_ASSERTION_LIFETIME_SECS as i64 {
            return Err(OAuth2Error::invalid_client(
                "client_assertion lifetime is too long",
            ));
        }
    }
    Ok(())
}

/// Shared-state replay check for client assertions (RFC 7523 §3 item 7).
///
/// Reuses the storage-backed `dpop_jtis` table with a namespaced key so that
/// a restart or a second AS instance sees ids consumed by its peers. The
/// in-process guard remains the fast first line; this closes the gap the
/// in-memory map cannot cover. When no storage backend is wired (older test
/// Apps), the in-process guard is the only check.
async fn enforce_jti_replay_persistent(
    client_id: &str,
    claims: &serde_json::Value,
    storage: Option<&dyn oauth2_ports::Storage>,
) -> Result<(), OAuth2Error> {
    let Some(storage) = storage else {
        return Ok(());
    };
    let jti = claims.get("jti").and_then(|v| v.as_str()).ok_or_else(|| {
        OAuth2Error::invalid_client("client_assertion missing required jti claim")
    })?;
    let exp = claims
        .get("exp")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| OAuth2Error::invalid_client("client_assertion missing exp claim"))?;
    let key = format!("assertion:{client_id}\0{jti}");
    let expires_at = chrono::DateTime::<chrono::Utc>::from_timestamp(exp, 0)
        .ok_or_else(|| OAuth2Error::invalid_client("client_assertion exp is out of range"))?;
    if storage.dpop_jti_check_and_insert(&key, expires_at).await? {
        Ok(())
    } else {
        tracing::warn!(
            client_id = %client_id,
            "client_assertion jti replay detected by shared replay store"
        );
        Err(OAuth2Error::invalid_client(
            "client_assertion jti has already been used",
        ))
    }
}

/// RFC 7523 §3 / RFC 9700 §2.5: extract `jti` + `exp` from the validated
/// client-assertion claims and record them in the process-wide replay
/// guard. Returns `invalid_client` if the `(client_id, jti)` pair has
/// already been observed within the assertion's validity window, or if
/// the assertion is missing a `jti` (required by RFC 7523 §3 when the
/// AS enforces replay detection).
pub(crate) fn enforce_jti_replay(
    subject: &str,
    claims: &serde_json::Value,
) -> Result<(), OAuth2Error> {
    let jti = claims.get("jti").and_then(|v| v.as_str()).ok_or_else(|| {
        OAuth2Error::invalid_client("client_assertion missing required jti claim (RFC 7523 §3)")
    })?;
    let exp = claims
        .get("exp")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| OAuth2Error::invalid_client("client_assertion missing exp claim"))?;
    // `exp` has already been checked by `jsonwebtoken::decode` so we know
    // it is in the future; convert to a TTL for the replay guard.
    let now = chrono::Utc::now().timestamp();
    let remaining_secs = (exp - now).max(0) as u64;
    let ttl = std::time::Duration::from_secs(remaining_secs);

    use crate::security::jti_replay::ObserveResult;
    match jti_replay_guard().observe(subject, jti, ttl) {
        ObserveResult::Fresh => Ok(()),
        ObserveResult::CapacityExhausted => Err(OAuth2Error::invalid_client(
            "client_assertion replay guard is at capacity; retry later",
        )),
        ObserveResult::Replay => {
            tracing::warn!(
                subject = %subject,
                jti = %jti,
                "RFC 7523 §3: rejected replayed assertion jti"
            );
            Err(OAuth2Error::invalid_client(
                "client_assertion jti has already been used",
            ))
        }
    }
}

/// OAuth2 token endpoint
/// Exchanges authorization code for access token
#[allow(clippy::too_many_arguments)]
pub async fn token(
    req: HttpRequest,
    body: web::Bytes,
    token_actor: web::Data<TokenActorPool>,
    client_actor: web::Data<Addr<ClientActor>>,
    auth_actor: web::Data<Addr<AuthActor>>,
    storage: Option<web::Data<DynStorage>>,
    metrics: web::Data<Metrics>,
    oidc_config: web::Data<OidcConfig>,
    invalid_client_limiter: Option<
        web::Data<crate::middleware::rate_limit::InvalidClientRateLimiter>,
    >,
    jwks_cache: Option<web::Data<JwksCache>>,
    dpop_replay_store: Option<web::Data<DpopReplayStore>>,
    dpop_nonce_issuer: Option<web::Data<DpopNonceIssuer>>,
    // Phase 7 (agent / A2A OAuth): optional so the many inline test `App`
    // builders that predate it keep working; falls back to defaults.
    agent_config: Option<web::Data<oauth2_config::AgentConfig>>,
    keyset: Option<web::Data<std::sync::Arc<tokio::sync::RwLock<KeySet>>>>,
    cimd: Option<web::Data<CimdFetcher>>,
    // Conformance mode only (absent otherwise): global DPoP-nonce toggle.
    conformance_controls: Option<web::Data<crate::handlers::conformance::ConformanceControls>>,
) -> Result<HttpResponse, OAuth2Error> {
    // OAuch: reject duplicate parameters (prevents parser differentials / smuggling).
    ensure_no_duplicate_query_params(&req)?;
    // Phase 7 (agent / A2A OAuth): settings for every client lookup below.
    let agent: oauth2_config::AgentConfig = agent_config
        .map(|c| c.get_ref().clone())
        .unwrap_or_default();
    let form_map = parse_form_no_dupes(&body)?;

    // Support confidential client auth via either:
    // - client_secret_post (body)
    // - client_secret_basic (Authorization header)
    let basic = parse_client_basic_auth(&req)?;
    let basic_client_id = basic.as_ref().map(|(id, _)| id.clone());
    let basic_client_secret = basic.as_ref().map(|(_, s)| s.clone());

    let body_client_id = form_map.get("client_id").cloned();
    let body_client_secret = form_map.get("client_secret").cloned();

    reject_multiple_client_auth_methods(
        basic.is_some(),
        body_client_secret.is_some(),
        form_map.get("client_assertion").is_some(),
    )?;

    // If both are present, require they match to avoid ambiguous credentials.
    if let (Some(ref body_id), Some(ref basic_id)) = (&body_client_id, &basic_client_id) {
        if body_id != basic_id {
            return Err(OAuth2Error::invalid_request(
                "client_id mismatch between body and Basic auth",
            ));
        }
    }
    if let (Some(ref body_secret), Some(ref basic_secret)) =
        (&body_client_secret, &basic_client_secret)
    {
        if body_secret != basic_secret {
            // Treat secret mismatches as invalid_client to avoid information leaks.
            return Err(OAuth2Error::invalid_client(
                "client_secret mismatch between body and Basic auth",
            ));
        }
    }

    // Read grant_type first: RFC 6749 §5.2 treats a token request with no
    // client authentication as `invalid_client` (401). For the grants that
    // require a confidential client (client_credentials, refresh_token), a
    // missing `client_id` must therefore surface as `invalid_client`, not the
    // generic `invalid_request` (400). Allow the identifier to be absent so the
    // per-grant handlers produce the correct error from `resolve_client` /
    // `authenticate_confidential_client`; every other grant still requires one.
    let grant_type = form_map
        .get("grant_type")
        .cloned()
        .ok_or_else(|| OAuth2Error::invalid_request("Missing grant_type"))?;
    let auth_error_is_invalid_client =
        grant_type == "client_credentials" || grant_type == "refresh_token";

    let client_id = body_client_id
        .or(basic_client_id)
        .or_else(|| form_map.get("client_id").cloned());
    let client_id = match client_id {
        Some(id) => id,
        None if auth_error_is_invalid_client => String::new(),
        None => return Err(OAuth2Error::invalid_request("Missing client_id")),
    };
    // Collapse the spellings of a metadata-document URL to one identifier, so
    // client authentication, rate limiting and the rows written below all key
    // on the same string the authorization code was issued against.
    let client_id =
        canonical_cimd_client_id(&client_id, cimd.as_ref().map(|d| d.get_ref()), &agent);
    let client_secret = body_client_secret.or(basic_client_secret);

    let client_assertion_type = form_map.get("client_assertion_type").cloned();
    let client_assertion = form_map.get("client_assertion").cloned();

    let form = TokenRequest {
        grant_type,
        code: form_map.get("code").cloned(),
        redirect_uri: form_map.get("redirect_uri").cloned(),
        client_id,
        client_secret,
        refresh_token: form_map.get("refresh_token").cloned(),
        username: form_map.get("username").cloned(),
        password: form_map.get("password").cloned(),
        scope: form_map.get("scope").cloned(),
        code_verifier: form_map.get("code_verifier").cloned(),
        device_code: form_map.get("device_code").cloned(),
        client_assertion_type,
        client_assertion,
        resource: form_map.all("resource"),
        audience: form_map.all("audience"),
        assertion: form_map.get("assertion").cloned(),
        subject_token: form_map.get("subject_token").cloned(),
        subject_token_type: form_map.get("subject_token_type").cloned(),
        actor_token: form_map.get("actor_token").cloned(),
        actor_token_type: form_map.get("actor_token_type").cloned(),
        requested_token_type: form_map.get("requested_token_type").cloned(),
        authorization_details: form_map.get("authorization_details").cloned(),
        request_details: form_map.get("request_details").cloned(),
        request_context: form_map.get("request_context").cloned(),
        purp: form_map.get("purp").cloned(),
        transaction_authorization_id: form_map.get("transaction_authorization_id").cloned(),
    };

    // RFC 9449: DPoP — fully validate the DPoP proof and extract JWK Thumbprint.
    let dpop_validated = if let Some(dpop_header) = req.headers().get("DPoP") {
        let dpop_str = dpop_header
            .to_str()
            .map_err(|_| OAuth2Error::invalid_request("DPoP header is not valid UTF-8"))?;
        let method = req.method().as_str();
        // Build the token endpoint URL for `htu` validation. Scoped so the
        // `connection_info()` Ref is released before the await below.
        let token_url = {
            let conn_info = req.connection_info();
            build_request_url_bounded(conn_info.scheme(), conn_info.host(), req.path())?
        };
        let store_ref = dpop_replay_store.as_ref().map(|d| d.as_ref());
        let default_store;
        let replay_store = match store_ref {
            Some(s) => s,
            None => {
                default_store = DpopReplayStore::new();
                &default_store
            }
        };
        // `expected_ath = None`: the token endpoint issues the access token,
        // so no token accompanies the proof (RFC 9449 §7.1 applies to
        // protected-resource / introspection requests).
        Some(validate_dpop_proof(dpop_str, method, &token_url, replay_store, None).await?)
    } else {
        None
    };
    let dpop_jkt: Option<String> = dpop_validated.as_ref().map(|v| v.jkt.clone());

    // RFC 9449 §§8, 9: per-client nonce enforcement. When the calling
    // client has `dpop_nonce_required = true`, the DPoP proof must carry
    // a fresh server-issued `nonce`; otherwise we respond with
    // `error: use_dpop_nonce` and a `DPoP-Nonce` header so the client can
    // retry. Skipped when no proof is presented (DPoP itself is optional).
    if let (Some(validated), Some(issuer_data)) = (&dpop_validated, &dpop_nonce_issuer) {
        let issuer = issuer_data.as_ref();
        let lookup = resolve_client(
            &form.client_id,
            client_actor.get_ref(),
            cimd.as_ref().map(|d| d.get_ref()),
            &agent,
        )
        .await;
        if let Ok(client) = lookup {
            if client.dpop_nonce_required
                || crate::handlers::conformance::dpop_nonce_forced(conformance_controls.as_ref())
            {
                match enforce_dpop_nonce(validated, issuer) {
                    Ok(()) => {}
                    Err(e) if e.error == "use_dpop_nonce" => {
                        return Ok(use_dpop_nonce_response(
                            issuer,
                            e.error_description.as_deref(),
                        ));
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        // If lookup returned an error (unknown client), fall through —
        // the per-grant handler will produce the proper `invalid_client`.
    }

    // RFC 8705: mTLS certificate-bound tokens — trust the reverse proxy thumbprint header.
    let mtls_thumbprint: Option<String> = req
        .headers()
        .get("X-Client-Cert-Thumbprint")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // RFC 8705 §2.1: Subject DN from the client certificate (X-SSL-Client-S-DN header).
    let mtls_subject_dn: Option<String> = req
        .headers()
        .get("X-SSL-Client-S-DN")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // RFC 8705 §2.1.2: subjectAltName values from the client certificate,
    // forwarded by the reverse proxy for the SAN-based auth methods.
    let mtls_san_uri: Option<String> = req
        .headers()
        .get("X-SSL-Client-SAN-URI")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let mtls_san_dns: Option<String> = req
        .headers()
        .get("X-SSL-Client-SAN-DNS")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Build the `cnf` claim if any binding material is present.
    let cnf_claim: Option<serde_json::Value> = match (&dpop_jkt, &mtls_thumbprint) {
        (Some(jkt), _) => Some(serde_json::json!({ "jkt": jkt })),
        (None, Some(tb)) => Some(serde_json::json!({ "x5t#S256": tb })),
        _ => None,
    };

    // Parse RAR authorization_details from form if present.
    let rar_details: Option<serde_json::Value> = if let Some(ref ad) = form.authorization_details {
        match serde_json::from_str(ad) {
            Ok(v) => Some(v),
            Err(_) => {
                return Err(OAuth2Error::invalid_request(
                    "authorization_details is not valid JSON",
                ))
            }
        }
    } else {
        None
    };

    // Capture client_id before form is moved into grant handlers.
    // Used to key the invalid_client penalty bucket (keyed by client_id rather
    // than IP so it works correctly behind any proxy/Istio topology).
    let client_id_for_rate_limit = form.client_id.clone();

    // Clone metrics for the failure-inspection wrapper below. Each grant
    // handler still owns its own `web::Data<Metrics>` for success paths
    // (`oauth_token_issued_total.inc()`).
    let metrics_for_failure = metrics.clone();
    let result = match form.grant_type.as_str() {
        "authorization_code" => {
            handle_authorization_code_grant(
                form,
                cnf_claim,
                rar_details,
                token_actor,
                client_actor,
                auth_actor,
                storage.clone(),
                metrics,
                oidc_config,
                keyset.clone(),
                jwks_cache.clone(),
                mtls_thumbprint.as_deref(),
                mtls_subject_dn.as_deref(),
                mtls_san_uri.as_deref(),
                mtls_san_dns.as_deref(),
                cimd.clone(),
                agent.clone(),
            )
            .await
        }
        "client_credentials" => {
            handle_client_credentials_grant(
                form,
                cnf_claim,
                rar_details,
                token_actor,
                client_actor,
                metrics,
                oidc_config,
                agent.clone(),
                jwks_cache.clone(),
                mtls_thumbprint.as_deref(),
                mtls_subject_dn.as_deref(),
                mtls_san_uri.as_deref(),
                mtls_san_dns.as_deref(),
                cimd.clone(),
                storage.clone(),
            )
            .await
        }
        "refresh_token" => {
            handle_refresh_token_grant(
                form,
                token_actor,
                client_actor,
                metrics,
                oidc_config,
                jwks_cache.clone(),
                mtls_thumbprint.as_deref(),
                mtls_subject_dn.as_deref(),
                mtls_san_uri.as_deref(),
                mtls_san_dns.as_deref(),
                cimd.clone(),
                agent.clone(),
                storage.clone(),
            )
            .await
        }
        DEVICE_CODE_GRANT_TYPE | "device_code" => {
            let storage = storage.ok_or_else(|| {
                OAuth2Error::new(
                    "server_error",
                    Some("Storage backend not configured for device_code grant"),
                )
            })?;
            handle_device_code_grant(
                form,
                token_actor,
                client_actor,
                storage,
                metrics,
                oidc_config,
                jwks_cache.clone(),
                mtls_thumbprint.as_deref(),
                mtls_subject_dn.as_deref(),
                mtls_san_uri.as_deref(),
                mtls_san_dns.as_deref(),
                cimd.clone(),
                agent.clone(),
            )
            .await
        }
        oauth2_core::token_types::GRANT_JWT_BEARER => {
            let storage = storage.clone().ok_or_else(|| {
                OAuth2Error::new(
                    "server_error",
                    Some("Storage backend not configured for the jwt-bearer grant"),
                )
            })?;
            crate::handlers::jwt_bearer::handle_jwt_bearer_grant(
                form,
                cnf_claim,
                rar_details,
                token_actor,
                client_actor,
                storage,
                metrics,
                oidc_config,
                agent.clone(),
                jwks_cache.clone(),
                mtls_thumbprint.as_deref(),
                mtls_subject_dn.as_deref(),
                mtls_san_uri.as_deref(),
                mtls_san_dns.as_deref(),
                cimd.clone(),
            )
            .await
        }
        oauth2_core::token_types::GRANT_TRANSACTION_AUTHORIZATION => {
            let storage = storage.clone().ok_or_else(|| {
                OAuth2Error::new(
                    "server_error",
                    Some("Storage backend not configured for the transaction-authorization grant"),
                )
            })?;
            crate::handlers::transaction_authorization::handle_transaction_authorization_grant(
                form,
                cnf_claim,
                token_actor,
                client_actor,
                storage,
                metrics,
                oidc_config,
                agent.clone(),
                jwks_cache.clone(),
                mtls_thumbprint.as_deref(),
                mtls_subject_dn.as_deref(),
                mtls_san_uri.as_deref(),
                mtls_san_dns.as_deref(),
                cimd.clone(),
            )
            .await
        }
        TOKEN_EXCHANGE_GRANT_TYPE => {
            let storage = storage.ok_or_else(|| {
                OAuth2Error::new(
                    "server_error",
                    Some("Storage backend not configured for token-exchange grant"),
                )
            })?;
            crate::handlers::token_exchange::exchange(
                form,
                cnf_claim,
                dpop_jkt.is_some(),
                token_actor,
                client_actor,
                storage.get_ref().clone(),
                metrics,
                oidc_config,
                agent.clone(),
                keyset,
                jwks_cache,
                mtls_thumbprint.as_deref(),
                mtls_subject_dn.as_deref(),
                mtls_san_uri.as_deref(),
                mtls_san_dns.as_deref(),
                cimd.clone(),
            )
            .await
        }
        // Password grant is intentionally disabled by default
        // (OAuth 2.0 Security BCP).
        "password" => Err(OAuth2Error::unsupported_grant_type("Grant type disabled")),
        _ => Err(OAuth2Error::unsupported_grant_type(&format!(
            "Grant type '{}' not supported",
            form.grant_type
        ))),
    };

    // Count authentication-style failures (bad client secret, bad code, bad
    // refresh token, PKCE mismatch, etc.). Skip shape-level errors like
    // `invalid_request` / `unsupported_grant_type` — those are not auth
    // failures and would drown out real signal on the dashboard.
    if let Err(ref err) = result {
        if matches!(err.error.as_str(), "invalid_client" | "invalid_grant") {
            metrics_for_failure.oauth_failed_authentications.inc();
        }
    }

    // RFC 9700 §2.5: record invalid_client failures in the penalty bucket.
    // Keyed by client_id (not peer IP) so this works correctly behind any
    // proxy or service mesh topology. Once the per-client_id budget is
    // exhausted, return 429 to block credential stuffing without leaking
    // whether credentials are valid.
    if let Err(ref err) = result {
        if err.error == "invalid_client" {
            if let Some(ref limiter) = invalid_client_limiter {
                match limiter.0.check(&client_id_for_rate_limit).await {
                    Ok(rl) if !rl.allowed => {
                        let retry_after = rl.retry_after.map(|d| d.as_secs().max(1)).unwrap_or(1);
                        tracing::warn!(
                            client_id = %client_id_for_rate_limit,
                            "Invalid-client rate limit exceeded on token endpoint"
                        );
                        return Err(OAuth2Error::too_many_requests(&format!(
                            "Too many failed authentication attempts. Retry after {retry_after}s."
                        )));
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Invalid-client rate limiter error, failing open");
                    }
                    _ => {}
                }
            }
        }
    }

    result
}

#[allow(clippy::too_many_arguments)]
async fn handle_device_code_grant(
    req: TokenRequest,
    token_actor: web::Data<TokenActorPool>,
    client_actor: web::Data<Addr<ClientActor>>,
    storage: web::Data<DynStorage>,
    metrics: web::Data<Metrics>,
    oidc_config: web::Data<OidcConfig>,
    jwks_cache: Option<web::Data<JwksCache>>,
    mtls_thumbprint: Option<&str>,
    mtls_subject_dn: Option<&str>,
    mtls_san_uri: Option<&str>,
    mtls_san_dns: Option<&str>,
    cimd: Option<web::Data<CimdFetcher>>,
    agent: oauth2_config::AgentConfig,
) -> Result<HttpResponse, OAuth2Error> {
    let device_code = req
        .device_code
        .clone()
        .ok_or_else(|| OAuth2Error::invalid_request("Missing device_code"))?;

    let client = resolve_client(
        &req.client_id,
        client_actor.get_ref(),
        cimd.as_ref().map(|d| d.get_ref()),
        &agent,
    )
    .await?;

    // Device code grant requires confidential clients.
    if client.is_public() {
        return Err(OAuth2Error::invalid_client(
            "Public clients cannot use the device_code grant",
        ));
    }
    let token_endpoint_url = format!("{}/oauth/token", oidc_config.issuer.trim_end_matches('/'));
    let resolved_jwks =
        resolve_client_jwks(&client, jwks_cache.as_ref().map(|d| d.as_ref())).await?;
    authenticate_confidential_client(
        &client,
        &ClientCredentials::from(&req),
        &token_endpoint_url,
        &oidc_config.issuer,
        resolved_jwks.as_ref(),
        mtls_thumbprint,
        mtls_subject_dn,
        mtls_san_uri,
        mtls_san_dns,
        Some(storage.get_ref().as_ref()),
    )
    .await?;

    if !client.supports_grant_type(DEVICE_CODE_GRANT_TYPE)
        && !client.supports_grant_type("device_code")
    {
        return Err(OAuth2Error::unauthorized_client(
            "Client is not allowed to use device_code grant",
        ));
    }

    let device_auth = storage
        .get_device_authorization_by_device_code(&device_code)
        .await?
        .ok_or_else(|| OAuth2Error::invalid_grant("Invalid device_code"))?;

    if device_auth.client_id != req.client_id {
        return Err(OAuth2Error::invalid_grant(
            "device_code does not belong to this client",
        ));
    }
    if device_auth.used {
        return Err(OAuth2Error::invalid_grant("device_code already used"));
    }
    if device_auth.is_expired() {
        return Err(OAuth2Error::new(
            "expired_token",
            Some("device_code expired"),
        ));
    }
    if device_auth.denied {
        // RFC 8628 §3.5 / RFC 6749 §5.2: token-endpoint errors, including
        // access_denied, are HTTP 400 (the shared OAuth2Error mapping uses 403
        // for access_denied, which is right for non-token-endpoint callers).
        return Ok(HttpResponse::BadRequest().json(OAuth2Error::access_denied(
            "End-user denied device authorization",
        )));
    }

    // RFC 8628 §3.5: track polls per device code using the server clock.
    // A poll sooner than the current interval returns `slow_down` and grows
    // that code's interval by five seconds. The stored interval is never
    // reset, so a client that keeps polling fast keeps paying the penalty.
    let now = chrono::Utc::now();
    let too_fast = device_auth.is_polling_too_fast(now);
    let effective_interval = if too_fast {
        device_auth.slow_down_interval()
    } else {
        device_auth.interval_seconds
    };
    storage
        .set_device_authorization_poll_state(&device_code, now, effective_interval)
        .await?;
    if too_fast {
        return Err(OAuth2Error::slow_down(&format!(
            "Poll interval increased to {effective_interval} seconds"
        )));
    }

    if !device_auth.approved {
        return Err(OAuth2Error::new(
            "authorization_pending",
            Some("End-user authorization is pending"),
        ));
    }

    // The device code exists, belongs to this client and is approved, so a
    // CIMD client may now be persisted — before the token below, which
    // references `clients(client_id)`. Deferring to here keeps a caller who
    // only guesses device codes from writing rows at all.
    materialize_cimd_client(&client, client_actor.get_ref(), &agent).await?;

    let user_id = device_auth
        .user_id
        .clone()
        .ok_or_else(|| OAuth2Error::invalid_grant("Approved device authorization missing user"))?;

    let include_refresh = client.supports_grant_type("refresh_token");
    let token = token_actor
        .route(&req.client_id)
        .send(CreateToken {
            user_id: Some(user_id.clone()),
            client_id: req.client_id.clone(),
            scope: device_auth.scope.clone(),
            include_refresh,
            token_family: None,
            resources: Vec::new(),
            cnf: None,
            authorization_details: None,
            act: None,
            ttl_override_secs: None,
            sub_profile: None,
            txn: None,
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    storage.mark_device_authorization_used(&device_code).await?;

    metrics.oauth_token_issued_total.inc();

    let mut response = TokenResponse::from(token.clone());
    if device_auth.scope.split_whitespace().any(|s| s == "openid") {
        let mut id_claims = IdTokenClaims::new(
            &oidc_config.issuer,
            user_id.clone(),
            req.client_id,
            3600,
            Some(&token.access_token),
        );

        // OIDC Core §5.4: populate email/preferred_username when requested scope grants it.
        let scope_set: std::collections::HashSet<&str> =
            device_auth.scope.split_whitespace().collect();
        if (scope_set.contains("email") || scope_set.contains("profile")) && !user_id.is_empty() {
            match storage.get_user_by_id(&user_id).await {
                Ok(Some(user)) => {
                    if scope_set.contains("email") {
                        id_claims.email = Some(user.email.clone());
                    }
                    if scope_set.contains("profile") {
                        id_claims.preferred_username = Some(user.username.clone());
                    }
                }
                Ok(None) => {
                    tracing::warn!(user_id = %user_id, "User not found when populating id_token claims");
                }
                Err(e) => {
                    tracing::error!(user_id = %user_id, error = %e, "Failed to fetch user for id_token claims");
                }
            }
        }

        let id_token = if oidc_config.id_token_alg.eq_ignore_ascii_case("RS256") {
            let pem = oidc_config
                .id_token_private_key_pem
                .as_deref()
                .ok_or_else(|| {
                    OAuth2Error::new("server_error", Some("RS256 configured but key missing"))
                })?;
            id_claims
                .encode_rs256(pem, oidc_config.id_token_kid.as_deref())
                .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
        } else {
            id_claims
                .encode(&oidc_config.jwt_secret)
                .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
        };

        response = response.with_id_token(id_token);
    }

    Ok(no_store_headers(HttpResponse::Ok().json(response)))
}

/// `draft-oauth-ai-agents-on-behalf-of-user`: validate the `actor_token` that
/// a code issued with `requested_actor` must be redeemed with, and build the
/// `act` claim for the token about to be issued.
///
/// Returns `Ok(None)` when the code names no agent (or the feature is off),
/// in which case no delegation is recorded — an `act` claim is only ever
/// emitted against a validated basis.
#[allow(clippy::too_many_arguments)]
async fn resolve_named_actor(
    auth_code: &oauth2_core::AuthorizationCode,
    req: &TokenRequest,
    agent: &oauth2_config::AgentConfig,
    token_actor: &web::Data<TokenActorPool>,
    storage: Option<&DynStorage>,
    oidc_config: &OidcConfig,
    keyset: Option<&std::sync::Arc<tokio::sync::RwLock<KeySet>>>,
) -> Result<Option<serde_json::Value>, OAuth2Error> {
    let actor_id = match auth_code
        .requested_actor
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty() && agent.obo_enabled)
    {
        Some(actor_id) => actor_id,
        None => return Ok(None),
    };

    let actor_token = req
        .actor_token
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            OAuth2Error::invalid_request(
                "actor_token is required for a code issued with requested_actor",
            )
        })?;
    let actor_token_type = req
        .actor_token_type
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            OAuth2Error::invalid_request("actor_token_type is required when actor_token is present")
        })?;
    if !matches!(
        actor_token_type,
        oauth2_core::token_types::ACCESS_TOKEN | oauth2_core::token_types::JWT
    ) {
        return Err(OAuth2Error::invalid_request(
            "actor_token_type must be an access-token or jwt token type",
        ));
    }

    let storage = storage.ok_or_else(|| {
        OAuth2Error::new(
            "server_error",
            Some("Storage backend not configured for named-agent consent"),
        )
    })?;
    let keyset_snapshot = match keyset {
        Some(ks) => Some(ks.read().await.clone()),
        None => None,
    };

    let resolved = crate::handlers::token_exchange::resolve_token(
        actor_token,
        actor_token_type,
        "actor",
        token_actor,
        &req.client_id,
        storage,
        oidc_config,
        keyset_snapshot.as_ref(),
        None,
        false,
    )
    .await?;

    // The consent the user gave names one agent; only that agent may collect
    // the token it authorized.
    if resolved.client_id.as_deref() != Some(actor_id) {
        return Err(OAuth2Error::invalid_grant(
            "actor_token was not issued to the requested_actor",
        ));
    }

    Ok(Some(
        oauth2_core::models::actor::Actor::new(actor_id, &oidc_config.issuer)
            .with_profile(SUB_PROFILE_AI_AGENT)
            .to_value(),
    ))
}

/// RFC 9700 §2.1.5: when a presented code turns out to be a replay (it exists
/// and is already `used`), cascade-revoke every token minted from it.
async fn revoke_replayed_code_family(
    auth_actor: &Addr<AuthActor>,
    token_actor: &TokenActorPool,
    client_id: &str,
    code: &str,
) -> Result<(), OAuth2Error> {
    if let Ok(Some(stale)) = auth_actor
        .send(crate::actors::LookupAuthorizationCode {
            code: code.to_string(),
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
    {
        if stale.used {
            if let Some(family) = stale.token_family.clone() {
                tracing::warn!(
                    client_id = %client_id,
                    token_family = %family,
                    "RFC 9700 §2.1.5: authorization-code replay detected — cascade-revoking token family"
                );
                let _ = token_actor
                    .route(client_id)
                    .send(crate::actors::RevokeTokenFamily {
                        family,
                        span: tracing::Span::current(),
                    })
                    .await;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_authorization_code_grant(
    req: TokenRequest,
    cnf_claim: Option<serde_json::Value>,
    rar_details: Option<serde_json::Value>,
    token_actor: web::Data<TokenActorPool>,
    client_actor: web::Data<Addr<ClientActor>>,
    auth_actor: web::Data<Addr<AuthActor>>,
    storage: Option<web::Data<DynStorage>>,
    metrics: web::Data<Metrics>,
    oidc_config: web::Data<OidcConfig>,
    keyset: Option<web::Data<std::sync::Arc<tokio::sync::RwLock<KeySet>>>>,
    jwks_cache: Option<web::Data<JwksCache>>,
    mtls_thumbprint: Option<&str>,
    mtls_subject_dn: Option<&str>,
    mtls_san_uri: Option<&str>,
    mtls_san_dns: Option<&str>,
    cimd: Option<web::Data<CimdFetcher>>,
    agent: oauth2_config::AgentConfig,
) -> Result<HttpResponse, OAuth2Error> {
    let code = req
        .code
        .clone()
        .ok_or_else(|| OAuth2Error::invalid_request("Missing code"))?;

    if matches!(req.redirect_uri.as_deref(), Some("")) {
        return Err(OAuth2Error::invalid_request(
            "redirect_uri must not be empty",
        ));
    }

    // Validate authorization code
    let auth_code = match auth_actor
        .send(ValidateAuthorizationCode {
            code: code.clone(),
            client_id: req.client_id.clone(),
            redirect_uri: req.redirect_uri.clone(),
            code_verifier: req.code_verifier.clone(),
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
    {
        Ok(code) => code,
        Err(validation_err) => {
            // RFC 9700 §2.1.5: on authorization-code replay the AS MUST
            // revoke every token issued from that code. A *replay* is
            // specifically a code that exists and is already `used` —
            // distinct from an expired or never-issued code, which we
            // ignore here. Fetch the raw record (bypassing `is_valid`)
            // and, if we find a used entry carrying a `token_family`,
            // cascade-revoke the entire lineage via the TokenActor.
            revoke_replayed_code_family(&auth_actor, &token_actor, &req.client_id, &code).await?;
            return Err(validation_err);
        }
    };

    // Validate client grant permissions + authenticate if required.
    let client = resolve_client(
        &req.client_id,
        client_actor.get_ref(),
        cimd.as_ref().map(|d| d.get_ref()),
        &agent,
    )
    .await?;

    if !client.supports_grant_type("authorization_code") {
        return Err(OAuth2Error::unauthorized_client(
            "Client is not allowed to use authorization_code",
        ));
    }

    // RFC 6749 §2.3 / RFC 7591: public clients (token_endpoint_auth_method=none)
    // authenticate via PKCE only — no client secret is required or expected.
    if client.is_public() {
        // Public clients MUST NOT present a secret.
        if req
            .client_secret
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false)
        {
            return Err(OAuth2Error::invalid_client(
                "Public clients must not present a client_secret",
            ));
        }
    } else {
        let token_endpoint_url =
            format!("{}/oauth/token", oidc_config.issuer.trim_end_matches('/'));
        let resolved_jwks =
            resolve_client_jwks(&client, jwks_cache.as_ref().map(|d| d.as_ref())).await?;
        authenticate_confidential_client(
            &client,
            &ClientCredentials::from(&req),
            &token_endpoint_url,
            &oidc_config.issuer,
            resolved_jwks.as_ref(),
            mtls_thumbprint,
            mtls_subject_dn,
            mtls_san_uri,
            mtls_san_dns,
            storage.as_ref().map(|d| d.get_ref().as_ref()),
        )
        .await?;
    }

    // The authorization code was validated against this `client_id` above and
    // the client has authenticated (or is a public client redeeming its own
    // PKCE-bound code), so a CIMD client may now be persisted — before the
    // token rows below, which reference `clients(client_id)`.
    materialize_cimd_client(&client, client_actor.get_ref(), &agent).await?;

    // --- draft-oauth-ai-agents-on-behalf-of-user: named-agent consent ---
    // A code issued with `requested_actor` only redeems against proof that the
    // named agent is really the party collecting the token: an `actor_token`
    // issued to exactly that client. Checked before the code is burned so a
    // malformed request does not cost the user a valid code.
    let act_claim = resolve_named_actor(
        &auth_code,
        &req,
        &agent,
        &token_actor,
        storage.as_ref().map(|d| d.get_ref()),
        &oidc_config,
        keyset.as_ref().map(|d| d.get_ref()),
    )
    .await?;

    // Only consume (burn) the authorization code after we've authenticated/authorized the client.
    // This prevents invalid_client errors from exhausting valid codes.
    //
    // The consume is one atomic conditional write: exactly one concurrent
    // request wins. A loser is a replay (RFC 6749 §4.1.2 / RFC 9700 §2.1.5).
    let consumed = auth_actor
        .send(MarkAuthorizationCodeUsed {
            code: code.clone(),
            user_id: Some(auth_code.user_id.clone()),
            client_id: Some(auth_code.client_id.clone()),
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;
    if !consumed {
        revoke_replayed_code_family(&auth_actor, &token_actor, &req.client_id, &code).await?;
        return Err(OAuth2Error::invalid_grant(
            "Authorization code has already been used",
        ));
    }

    // Create token — only include a refresh token when the client is authorized
    // to use the refresh_token grant and the `offline_access` scope was requested
    // (or the client explicitly supports refresh_token without scope restriction).
    let include_refresh = client.supports_grant_type("refresh_token");
    // RFC 9700 §2.1.5: adopt the auth-code's token_family so every token
    // derived from this grant shares a lineage that can be cascade-revoked
    // on code replay. Fall back to a fresh UUID for legacy codes issued
    // before migration V18 rolled out.
    // The family is attached even when no refresh token is issued, so a code
    // replay can still revoke the access token minted from it
    // (RFC 6749 §4.1.2).
    let token_family = Some(
        auth_code
            .token_family
            .clone()
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
    );

    // RFC 9396: prefer `authorization_details` from the token request over what
    // was stored in the auth code (token request wins if both are present).
    let eff_auth_details = rar_details.or_else(|| {
        auth_code
            .authorization_details
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
    });

    let token = token_actor
        .route(&auth_code.client_id)
        .send(CreateToken {
            user_id: Some(auth_code.user_id.clone()),
            client_id: auth_code.client_id.clone(),
            scope: auth_code.scope.clone(),
            include_refresh,
            token_family,
            resources: auth_code.resource.clone().into_iter().collect(),
            cnf: cnf_claim.clone(),
            authorization_details: eff_auth_details,
            act: act_claim,
            ttl_override_secs: None,
            sub_profile: None,
            txn: None,
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    metrics.oauth_token_issued_total.inc();

    let mut response =
        apply_dpop_token_type(TokenResponse::from(token.clone()), cnf_claim.as_ref());

    // Generate OIDC id_token when `openid` scope was requested
    if auth_code.scope.split_whitespace().any(|s| s == "openid") {
        let mut id_claims = IdTokenClaims::new(
            &oidc_config.issuer,
            auth_code.user_id.clone(),
            auth_code.client_id,
            3600, // same lifetime as access token
            Some(&token.access_token),
        );
        id_claims.nonce = auth_code.nonce.clone();
        // Compute c_hash: left half of SHA-256 of the authorization code, base64url-encoded
        // (OIDC Core §3.3.2.11)
        {
            use sha2::{Digest, Sha256};
            let hash = Sha256::digest(auth_code.code.as_bytes());
            id_claims.c_hash = Some(general_purpose::URL_SAFE_NO_PAD.encode(&hash[..16]));
        }

        // OIDC Core §5.4: include email/preferred_username in the id_token when
        // the corresponding scopes were requested. This lets oauth2-proxy (and
        // other RP libraries) read the email claim directly from the id_token
        // without a round-trip to the userinfo endpoint.
        let scope_set: std::collections::HashSet<&str> =
            auth_code.scope.split_whitespace().collect();
        if (scope_set.contains("email") || scope_set.contains("profile"))
            && !auth_code.user_id.is_empty()
        {
            if let Some(ref store) = storage {
                match store.get_user_by_id(&auth_code.user_id).await {
                    Ok(Some(user)) => {
                        if scope_set.contains("email") {
                            id_claims.email = Some(user.email.clone());
                        }
                        if scope_set.contains("profile") {
                            id_claims.preferred_username = Some(user.username.clone());
                        }
                    }
                    Ok(None) => {
                        tracing::warn!(
                            user_id = %auth_code.user_id,
                            "User not found when populating id_token claims"
                        );
                    }
                    Err(e) => {
                        tracing::error!(
                            user_id = %auth_code.user_id,
                            error = %e,
                            "Failed to fetch user for id_token claims"
                        );
                    }
                }
            }
        }

        let id_token = if oidc_config.id_token_alg.eq_ignore_ascii_case("RS256") {
            let pem = oidc_config
                .id_token_private_key_pem
                .as_deref()
                .ok_or_else(|| {
                    OAuth2Error::new("server_error", Some("RS256 configured but key missing"))
                })?;
            id_claims
                .encode_rs256(pem, oidc_config.id_token_kid.as_deref())
                .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
        } else {
            id_claims
                .encode(&oidc_config.jwt_secret)
                .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
        };
        response = response.with_id_token(id_token);
    }

    Ok(no_store_headers(HttpResponse::Ok().json(response)))
}

#[allow(clippy::too_many_arguments)]
async fn handle_client_credentials_grant(
    req: TokenRequest,
    cnf_claim: Option<serde_json::Value>,
    rar_details: Option<serde_json::Value>,
    token_actor: web::Data<TokenActorPool>,
    client_actor: web::Data<Addr<ClientActor>>,
    metrics: web::Data<Metrics>,
    oidc_config: web::Data<OidcConfig>,
    agent: oauth2_config::AgentConfig,
    jwks_cache: Option<web::Data<JwksCache>>,
    mtls_thumbprint: Option<&str>,
    mtls_subject_dn: Option<&str>,
    mtls_san_uri: Option<&str>,
    mtls_san_dns: Option<&str>,
    cimd: Option<web::Data<CimdFetcher>>,
    storage: Option<web::Data<DynStorage>>,
) -> Result<HttpResponse, OAuth2Error> {
    // Validate client exists + grant permissions.
    let client = resolve_client(
        &req.client_id,
        client_actor.get_ref(),
        cimd.as_ref().map(|d| d.get_ref()),
        &agent,
    )
    .await?;

    if !client.supports_grant_type("client_credentials") {
        return Err(OAuth2Error::unauthorized_client(
            "Client is not allowed to use client_credentials",
        ));
    }

    // client_credentials requires confidential clients.
    if client.is_public() {
        return Err(OAuth2Error::invalid_client(
            "Public clients cannot use the client_credentials grant",
        ));
    }

    // Validate client credentials (required for this grant).
    let token_endpoint_url = format!("{}/oauth/token", oidc_config.issuer.trim_end_matches('/'));
    let resolved_jwks =
        resolve_client_jwks(&client, jwks_cache.as_ref().map(|d| d.as_ref())).await?;
    authenticate_confidential_client(
        &client,
        &ClientCredentials::from(&req),
        &token_endpoint_url,
        &oidc_config.issuer,
        resolved_jwks.as_ref(),
        mtls_thumbprint,
        mtls_subject_dn,
        mtls_san_uri,
        mtls_san_dns,
        storage.as_ref().map(|d| d.get_ref().as_ref()),
    )
    .await?;

    // Client authentication succeeded; a CIMD client may now be persisted so
    // the rows issued below satisfy the foreign key on `clients(client_id)`.
    materialize_cimd_client(&client, client_actor.get_ref(), &agent).await?;

    let scope = req.scope.unwrap_or_else(|| "read".to_string());

    validate_scope_subset(&scope, &client.scope)?;

    // Phase 7 (agent/A2A OAuth): a client that is an AI agent gets the
    // `ai_agent` sub_profile and, when configured, a shorter access-token
    // lifetime than ordinary service clients.
    let (sub_profile, ttl_override_secs) = if client.is_ai_agent() {
        (
            Some(SUB_PROFILE_AI_AGENT.to_string()),
            agent.ai_agent_access_token_ttl_secs,
        )
    } else {
        (None, None)
    };

    // RFC 8707 §2: validate resource indicators before they reach the token
    // actor, where they would otherwise become the access token's `aud`.
    let resources =
        validate_resource_indicators(&req.resource, storage.as_ref().map(|d| d.get_ref())).await?;

    // Create token (no user, client-only)
    let token = token_actor
        .route(&req.client_id)
        .send(CreateToken {
            user_id: None,
            client_id: req.client_id,
            scope,
            include_refresh: false,
            token_family: None,
            resources,
            cnf: cnf_claim.clone(),
            authorization_details: rar_details,
            act: None,
            ttl_override_secs,
            sub_profile,
            txn: None,
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    metrics.oauth_token_issued_total.inc();

    Ok(no_store_headers(HttpResponse::Ok().json(
        apply_dpop_token_type(TokenResponse::from(token), cnf_claim.as_ref()),
    )))
}

/// RFC 6749 §6 — Refresh Token Grant
///
/// Exchanges a valid, non-revoked refresh token for a fresh access + refresh token pair.
/// Supports optional scope down-scoping: the requested scope must be a subset of the
/// original scope bound to the refresh token.
#[allow(clippy::too_many_arguments)]
async fn handle_refresh_token_grant(
    req: TokenRequest,
    token_actor: web::Data<TokenActorPool>,
    client_actor: web::Data<Addr<ClientActor>>,
    metrics: web::Data<Metrics>,
    oidc_config: web::Data<OidcConfig>,
    jwks_cache: Option<web::Data<JwksCache>>,
    mtls_thumbprint: Option<&str>,
    mtls_subject_dn: Option<&str>,
    mtls_san_uri: Option<&str>,
    mtls_san_dns: Option<&str>,
    cimd: Option<web::Data<CimdFetcher>>,
    agent: oauth2_config::AgentConfig,
    storage: Option<web::Data<DynStorage>>,
) -> Result<HttpResponse, OAuth2Error> {
    let refresh_token_str = req
        .refresh_token
        .clone()
        .ok_or_else(|| OAuth2Error::invalid_request("Missing refresh_token"))?;

    // Authenticate the client.
    let client = resolve_client(
        &req.client_id,
        client_actor.get_ref(),
        cimd.as_ref().map(|d| d.get_ref()),
        &agent,
    )
    .await?;

    // Public clients skip secret check; others use the unified authenticator.
    if !client.is_public() {
        let token_endpoint_url =
            format!("{}/oauth/token", oidc_config.issuer.trim_end_matches('/'));
        let resolved_jwks =
            resolve_client_jwks(&client, jwks_cache.as_ref().map(|d| d.as_ref())).await?;
        authenticate_confidential_client(
            &client,
            &ClientCredentials::from(&req),
            &token_endpoint_url,
            &oidc_config.issuer,
            resolved_jwks.as_ref(),
            mtls_thumbprint,
            mtls_subject_dn,
            mtls_san_uri,
            mtls_san_dns,
            storage.as_ref().map(|d| d.get_ref().as_ref()),
        )
        .await?;
    }

    // Verify the client is authorized to use the refresh_token grant type.
    if !client.supports_grant_type("refresh_token") {
        return Err(OAuth2Error::unauthorized_client(
            "Client is not allowed to use refresh_token",
        ));
    }

    // Look up the refresh token via the actor (DB round-trip).
    let old_token = token_actor
        .route(&req.client_id)
        .send(ValidateRefreshToken {
            refresh_token: refresh_token_str,
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    // The refresh token must belong to the authenticating client.
    if old_token.client_id != req.client_id {
        return Err(OAuth2Error::invalid_grant(
            "Refresh token does not belong to this client",
        ));
    }

    // Only now may a CIMD client be persisted. A public client presents no
    // credential here, so anything earlier would let an unauthenticated caller
    // write a `clients` row (and exhaust the registry cap) by naming a
    // document URL with a junk refresh token. Holding a genuine refresh token
    // means the row already exists, so this degrades to a document refresh —
    // and it still precedes the token rows written below.
    materialize_cimd_client(&client, client_actor.get_ref(), &agent).await?;

    // Determine scope: if the request includes a scope, it must be a subset of the
    // original token's scope. If omitted, inherit the original scope.
    let scope = match req.scope {
        Some(ref requested) => {
            validate_scope_subset(requested, &old_token.scope)?;
            requested.clone()
        }
        None => old_token.scope.clone(),
    };

    // RFC 8707 §2.2: the refreshed token's audiences must stay within the
    // original grant's. If the request omits `resource`, inherit the original
    // set. The old token's resource is persisted, so the restriction survives
    // restarts and earlier rotations.
    let original_resources = old_token.resources();
    let resources = validate_refresh_resources(
        validate_resource_indicators(&req.resource, storage.as_ref().map(|d| d.get_ref())).await?,
        &original_resources,
    )?;

    // Propagate the token family UUID so replay detection can revoke the entire chain.
    // On first rotation the old token has no family yet — start a new one and persist
    // it onto the old token record BEFORE revoking so that a later replay of the
    // revoked token can still look up the family and revoke the new token.
    let family = match old_token.token_family.clone() {
        Some(f) => f,
        None => {
            let new_family = uuid::Uuid::new_v4().to_string();
            // Best-effort: set the family on the old token so replay detection works.
            let _ = token_actor
                .route(&req.client_id)
                .send(crate::actors::SetTokenFamily {
                    access_token: old_token.access_token.clone(),
                    family: new_family.clone(),
                    span: tracing::Span::current(),
                })
                .await;
            new_family
        }
    };

    let req_client_id = req.client_id.clone();
    let family_for_revoke = family.clone();

    // RFC 9449 §5: preserve the DPoP / mTLS `cnf` binding from the original token.
    // The stored access token is only a verifier (not a JWT), so the binding
    // comes from the persisted `cnf` column, which is written for every issued
    // token alongside the claim.
    let old_cnf = old_token.cnf_value();

    // Mint new access + refresh token pair.
    //
    // RFC 8707 §2.2: the client MAY include `resource` on refresh. We pass it
    // straight through so the rotated access token is audience-restricted to
    // the requested resource server. Strict "subset of originally authorized
    // resources" enforcement requires persisting the resource set on the Token
    // record (pending follow-up; tracked under Phase 6.3).
    let token = token_actor
        .route(&req.client_id)
        .send(CreateToken {
            user_id: old_token.user_id.clone(),
            client_id: req.client_id,
            scope,
            include_refresh: true,
            token_family: Some(family),
            resources,
            cnf: old_cnf.clone(),
            authorization_details: None,
            // Phase 7 (7.C.4): a rotated token represents the same delegation
            // as the one it replaces, so the recorded `act` chain carries over.
            act: old_token.actor(),
            ttl_override_secs: None,
            sub_profile: None,
            txn: None,
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    // Atomically consume the old refresh token AFTER minting the replacement
    // (RFC 9700 §4.14.2). Exactly one concurrent request wins this conditional
    // write. Every loser runs after the winner's consume, hence after the
    // winner minted its pair, so the family revocation below also kills the
    // winner's new tokens: concurrent use of one refresh token leaves the whole
    // family inactive and only the winner (whose pair is already revoked)
    // sees a 200.
    let consumed = match token_actor
        .route(&req_client_id)
        .send(crate::actors::ConsumeRefreshToken {
            refresh_token: old_token.refresh_token.clone().unwrap_or_default(),
            access_token: old_token.access_token.clone(),
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
    {
        Ok(c) => c,
        Err(e) => {
            // Do not leave a live replacement pair behind a failed consume.
            let _ = token_actor
                .route(&req_client_id)
                .send(crate::actors::RevokeTokenFamily {
                    family: family_for_revoke.clone(),
                    span: tracing::Span::current(),
                })
                .await;
            return Err(e);
        }
    };
    if !consumed {
        tracing::warn!(
            client_id = %req_client_id,
            token_family = %family_for_revoke,
            "RFC 9700 §4.14.2: concurrent refresh-token reuse detected — revoking token family"
        );
        let _ = token_actor
            .route(&req_client_id)
            .send(crate::actors::RevokeTokenFamily {
                family: family_for_revoke,
                span: tracing::Span::current(),
            })
            .await;
        return Err(OAuth2Error::invalid_grant(
            "Refresh token has already been used (replay detected)",
        ));
    }

    metrics.oauth_token_issued_total.inc();

    Ok(no_store_headers(HttpResponse::Ok().json(
        apply_dpop_token_type(TokenResponse::from(token), old_cnf.as_ref()),
    )))
}

/// RFC 9126: Pushed Authorization Requests (PAR) endpoint.
///
/// Clients POST their authorization request parameters to this endpoint and receive
/// a `request_uri` (valid for 60 s) to pass to the `/oauth/authorize` endpoint.
/// This prevents the authorization parameters from being exposed in the browser URL.
pub async fn par(
    req: HttpRequest,
    body: web::Bytes,
    auth_actor: web::Data<Addr<AuthActor>>,
    client_actor: web::Data<Addr<ClientActor>>,
    jwks_cache: Option<web::Data<JwksCache>>,
    cimd: Option<web::Data<CimdFetcher>>,
    agent_config: Option<web::Data<oauth2_config::AgentConfig>>,
) -> Result<HttpResponse, OAuth2Error> {
    // Parse the application/x-www-form-urlencoded body.
    let raw = String::from_utf8(body.to_vec())
        .map_err(|_| OAuth2Error::invalid_request("Invalid PAR request body encoding"))?;

    // Reject duplicate parameters (RFC 6749 §3.1: parameters must not appear more than once).
    let mut params: HashMap<String, String> = HashMap::new();
    for (k, v) in form_urlencoded::parse(raw.as_bytes()) {
        if params.insert(k.to_string(), v.to_string()).is_some() {
            return Err(OAuth2Error::invalid_request(
                "Duplicate parameter in PAR request",
            ));
        }
    }

    // Required params must be present.
    let client_id = params
        .get("client_id")
        .cloned()
        .ok_or_else(|| OAuth2Error::invalid_request("Missing client_id in PAR request"))?;

    if !params.contains_key("response_type") {
        return Err(OAuth2Error::invalid_request(
            "Missing response_type in PAR request",
        ));
    }

    // Authenticate the client before storing any params.
    let agent: oauth2_config::AgentConfig = agent_config
        .map(|c| c.get_ref().clone())
        .unwrap_or_default();
    let client = resolve_client(
        &client_id,
        client_actor.get_ref(),
        cimd.as_ref().map(|d| d.get_ref()),
        &agent,
    )
    .await?;

    // Authenticate confidential clients; public clients are identified by client_id only.
    if !client.is_public() {
        // This endpoint has no OidcConfig of its own, so the issuer is derived
        // from the same Host header the endpoint URL is built from.
        let (token_endpoint_url, par_issuer) = {
            let host = req
                .headers()
                .get(actix_web::http::header::HOST)
                .and_then(|h| h.to_str().ok())
                .unwrap_or("localhost");
            (
                format!("https://{host}/oauth/par"),
                format!("https://{host}"),
            )
        };
        let secret_from_body = params.get("client_secret").cloned();
        let basic_creds = parse_client_basic_auth(&req).unwrap_or(None);
        let basic_secret = basic_creds.as_ref().map(|(_, s)| s.as_str()).unwrap_or("");

        let presented_secret = if !basic_secret.is_empty() {
            Some(basic_secret.to_string())
        } else if let Some(ref s) = secret_from_body {
            if s.is_empty() {
                None
            } else {
                Some(s.clone())
            }
        } else {
            None
        };

        match presented_secret {
            Some(secret) => {
                if !client.verify_secret(&secret) {
                    return Err(OAuth2Error::invalid_client("Invalid client_secret in PAR"));
                }
            }
            None => {
                let assertion_type = params.get("client_assertion_type").cloned();
                let assertion = params.get("client_assertion").cloned();
                if let (Some(atype), Some(aval)) = (assertion_type, assertion) {
                    if atype == JWT_BEARER_ASSERTION_TYPE {
                        let resolved_jwks =
                            resolve_client_jwks(&client, jwks_cache.as_ref().map(|d| d.as_ref()))
                                .await?;
                        validate_jwt_client_assertion(
                            &client,
                            &aval,
                            &token_endpoint_url,
                            &par_issuer,
                            resolved_jwks.as_ref(),
                            None, // PAR handlers are built without shared replay storage
                        )
                        .await?;
                    } else {
                        return Err(OAuth2Error::invalid_client(
                            "Unsupported client_assertion_type",
                        ));
                    }
                } else {
                    return Err(OAuth2Error::invalid_client(
                        "Missing client authentication in PAR request",
                    ));
                }
            }
        }
    }

    // Store the PAR params and get back a request_uri.
    let request_uri = auth_actor
        .send(StorePARRequest { client_id, params })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    // RFC 9126 §2.2: respond 201 Created with request_uri and expires_in.
    Ok(HttpResponse::Created().json(serde_json::json!({
        "request_uri": request_uri,
        "expires_in": 60
    })))
}

#[cfg(test)]
mod client_auth_tests {
    use super::*;
    use actix_web::test::TestRequest;

    fn basic_header(userinfo: &str) -> String {
        format!("Basic {}", general_purpose::STANDARD.encode(userinfo))
    }

    /// RFC 6749 §2.3.1: id and secret are form-urlencoded before Basic encoding,
    /// so `+` is a space and `%2B` is a literal plus.
    #[test]
    fn basic_auth_decodes_form_urlencoding() {
        // Secret `p@ss:w+rd %` (contract fixture client-enc).
        let req = TestRequest::default()
            .insert_header((
                "Authorization",
                basic_header("client-enc:p%40ss%3Aw%2Brd+%25"),
            ))
            .to_http_request();
        let (id, secret) = parse_client_basic_auth(&req).unwrap().unwrap();
        assert_eq!(id, "client-enc");
        assert_eq!(secret, "p@ss:w+rd %");
    }

    #[test]
    fn basic_auth_plus_in_secret_is_a_space() {
        let req = TestRequest::default()
            .insert_header(("Authorization", basic_header("c:a+b")))
            .to_http_request();
        let (_, secret) = parse_client_basic_auth(&req).unwrap().unwrap();
        assert_eq!(secret, "a b");
    }

    /// RFC 6749 §2.3: more than one client authentication method is rejected
    /// as `invalid_request` (§5.2).
    #[test]
    fn multiple_client_auth_methods_are_rejected() {
        let err = reject_multiple_client_auth_methods(true, true, false).unwrap_err();
        assert_eq!(err.error, "invalid_request");
        let err = reject_multiple_client_auth_methods(true, false, true).unwrap_err();
        assert_eq!(err.error, "invalid_request");
    }

    #[test]
    fn single_client_auth_method_is_accepted() {
        assert!(reject_multiple_client_auth_methods(true, false, false).is_ok());
        assert!(reject_multiple_client_auth_methods(false, true, false).is_ok());
        assert!(reject_multiple_client_auth_methods(false, false, true).is_ok());
        assert!(reject_multiple_client_auth_methods(false, false, false).is_ok());
    }

    #[test]
    fn client_secret_matches_rejects_empty_stored_or_presented_secret() {
        let mut empty = oauth2_core::Client::new(
            "public-client".to_string(),
            String::new(),
            vec![],
            vec![],
            String::new(),
            "public".to_string(),
        );
        assert!(!client_secret_matches(&empty, ""));
        assert!(!client_secret_matches(&empty, "anything"));

        empty.client_secret = "real-secret".to_string();
        assert!(!client_secret_matches(&empty, ""));
        // A legacy plaintext record is not a usable credential after cutover.
        assert!(!client_secret_matches(&empty, "real-secret"));

        // A v1 at-rest record verifies the presented raw secret, and still
        // rejects empty or incorrect presentations.
        let stored = empty.for_storage();
        assert!(!client_secret_matches(&stored, ""));
        assert!(!client_secret_matches(&stored, "wrong-secret"));
        assert!(client_secret_matches(&stored, "real-secret"));
    }
}
