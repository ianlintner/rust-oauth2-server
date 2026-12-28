use actix::Addr;
use actix_web::{web, HttpRequest, HttpResponse, Result};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header as JwtHeader};
use serde::{Deserialize, Serialize};

use crate::actors::{
    ClientActor, GetClient, LookupToken, RevokeToken, TokenActorPool, ValidateToken,
    ValidateTokenStateless,
};
use crate::handlers::dpop::{build_request_url_bounded, validate_dpop_proof, DpopReplayStore};
use crate::handlers::jwks_cache::JwksCache;
use crate::handlers::oauth::{
    authenticate_confidential_client, parse_client_basic_auth, reject_multiple_client_auth_methods,
    resolve_client_jwks, ClientCredentials,
};
use crate::handlers::txn_token::{verify_txn_token, TXN_TOKEN_TYP};
use crate::handlers::wellknown::OidcConfig;
use oauth2_config::Config;
use oauth2_core::models::key_set::{Algorithm as KeyAlgorithm, KeySet};
use oauth2_core::{Claims, IntrospectionResponse, OAuth2Error};
use oauth2_observability::Metrics;

fn no_store_headers(mut response: HttpResponse) -> HttpResponse {
    response.headers_mut().insert(
        actix_web::http::header::CACHE_CONTROL,
        "no-store".parse().unwrap(),
    );
    response
        .headers_mut()
        .insert(actix_web::http::header::PRAGMA, "no-cache".parse().unwrap());
    response
}

/// RFC 9701 §4 media type carried by JWT-form introspection responses.
const INTROSPECTION_JWT_MEDIA_TYPE: &str = "application/token-introspection+jwt";

/// Parse a media range's quality weight (`;q=` parameter, default 1.0).
/// Returns `None` when a `q=0` (explicitly unacceptable) is present.
fn media_range_q(params: std::str::Split<'_, char>) -> Option<f32> {
    let mut q = 1.0_f32;
    for param in params {
        let param = param.trim();
        if let Some(value) = param
            .strip_prefix("q=")
            .or_else(|| param.strip_prefix("Q="))
        {
            let parsed = value.trim().parse::<f32>().unwrap_or(1.0);
            if parsed <= 0.0 {
                return None;
            }
            q = parsed;
        }
    }
    Some(q)
}

/// Whether the caller explicitly prefers the JWT introspection form.
///
/// RFC 9110 §12.5.1: `Accept` is a comma-separated list of media ranges, each
/// optionally qualified with `;q=<weight>` (0 = unacceptable). This negotiates
/// the `application/token-introspection+jwt` media type *by parsed media range
/// and relative quality value*, rather than a case-sensitive substring search.
///
/// The JWT form is selected only when it is the *preferred* supported
/// representation: the `application/token-introspection+jwt` range must carry
/// a weight strictly greater than the `application/json` range. This honours
/// `application/json;q=1, application/token-introspection+jwt;q=0.1` → JSON,
/// and `q=0` on the JWT range → JSON, while a different casing still matches
/// (media-type comparison is case-insensitive per RFC 9110 §8.3.1).
fn accepts_jwt_introspection(req: &HttpRequest) -> bool {
    const JSON_MEDIA_TYPE: &str = "application/json";

    let Some(header) = req
        .headers()
        .get(actix_web::http::header::ACCEPT)
        .and_then(|h| h.to_str().ok())
    else {
        // No Accept header: default to the JSON form.
        return false;
    };

    // Three-way state per representation: explicitly named (with a weight),
    // explicitly forbidden (`q=0`), or absent (falls back to `*/*`). The
    // forbidden state is *sticky*: an explicit `q=0` must not be overridden by
    // a later `*/*` range (RFC 9110 §12.5.1 — 0 means "not acceptable").
    #[derive(Clone, Copy, PartialEq)]
    enum State {
        Absent,
        Forbidden,
        Weight(f32),
    }

    let mut jwt_state = State::Absent;
    let mut json_state = State::Absent;
    let mut any_q: Option<f32> = None;

    for range in header.split(',') {
        let mut parts = range.split(';');
        let media_type = parts.next().unwrap_or("").trim();
        let q = media_range_q(parts);
        if media_type.eq_ignore_ascii_case(INTROSPECTION_JWT_MEDIA_TYPE) {
            jwt_state = match q {
                None => State::Forbidden,
                Some(w) => State::Weight(w),
            };
        } else if media_type.eq_ignore_ascii_case(JSON_MEDIA_TYPE) {
            json_state = match q {
                None => State::Forbidden,
                Some(w) => State::Weight(w),
            };
        } else if media_type == "*/*" {
            any_q = q.or(any_q);
        }
    }

    // Resolve the effective quality of each representation. An explicit range
    // wins over `*/*`; a forbidden (`q=0`) range stays forbidden rather than
    // being replaced by the `*/*` weight.
    let jwt_q = match jwt_state {
        State::Weight(w) => Some(w),
        State::Forbidden => None, // sticky: not overridden by */*
        State::Absent => any_q,
    };
    let json_q = match json_state {
        State::Weight(w) => Some(w),
        State::Forbidden => None, // sticky: not overridden by */*
        State::Absent => any_q,
    };

    match (jwt_q, json_q) {
        // JWT named and JSON not named (or vice versa): the named one wins if
        // acceptable; otherwise fall back to the unnamed (still-defaulted) one.
        (Some(j), None) => j > 0.0,
        (None, Some(_)) => false,
        (None, None) => false,
        (Some(j), Some(x)) => j > x,
    }
}

/// Whether the presented token carries the transaction-token JOSE `typ`.
/// Header-only: the signature is checked by [`verify_txn_token`].
fn is_transaction_token(raw: &str) -> bool {
    jsonwebtoken::decode_header(raw)
        .ok()
        .and_then(|header| header.typ)
        .as_deref()
        == Some(TXN_TOKEN_TYP)
}

/// An `IntrospectionResponse` describing an inactive (unknown, expired, revoked,
/// or wrong-audience) token. Every optional field is `None`, so serializing it
/// yields exactly `{"active": false}` (RFC 9701 §5) — both in the JSON form and
/// as the `token_introspection` claim of the JWT form.
fn inactive_introspection() -> IntrospectionResponse {
    IntrospectionResponse {
        active: false,
        scope: None,
        client_id: None,
        username: None,
        token_type: None,
        exp: None,
        iat: None,
        nbf: None,
        sub: None,
        aud: None,
        jti: None,
        iss: None,
        cnf: None,
        act: None,
        txn: None,
        purp: None,
        req_wl: None,
    }
}

/// Whether an introspection authentication failure is the "no credentials at
/// all" case (as opposed to wrong credentials or a disabled/public client).
/// Only the missing-auth case is refused with 400 under RFC 9701; wrong
/// credentials keep the RFC 6749 `invalid_client` 401.
fn caller_err_is_missing_auth(err: &OAuth2Error) -> bool {
    err.error == "invalid_client"
        && err
            .error_description
            .as_deref()
            .is_some_and(|d| d.contains("Missing client authentication"))
}

/// Resolve the effective audience of an introspected token, used both to
/// *authorize* the caller (RFC 9701 §3/§5: only the token audience may receive
/// a signed `active:true`) and to *serialize* the `aud` claim of the
/// introspection response. Both must agree, or an opaque resource-bound token
/// would be authorized against its resource URI while being serialized under
/// its `client_id`.
///
/// Priority: the token's JWT `aud` claim (RFC 8707 redirects it to resource
/// URIs when resource indicators were used), then its persisted `resources()`
/// (opaque tokens carry no JWT claims), then its `client_id`.
fn resolved_introspection_audience(
    claims: Option<&Claims>,
    resources: &[String],
    client_id: &str,
) -> Vec<String> {
    claims
        .map(|c| c.aud.clone())
        .filter(|a| !a.is_empty())
        .or_else(|| (!resources.is_empty()).then(|| resources.to_vec()))
        .unwrap_or_else(|| vec![client_id.to_string()])
}

/// Whether an authenticated caller is authorized to receive a signed
/// `active:true` introspection JWT for the token: its `client_id` must appear
/// in the token's resolved audience (RFC 9701 §3/§5). The plain JSON form
/// (RFC 7662 §2.1) keeps the existing client-ownership check instead.
fn caller_is_authorized_for_introspection(
    caller_client_id: &str,
    token_client_id: &str,
    audience: &[String],
    accepts_jwt: bool,
) -> bool {
    if accepts_jwt {
        audience.iter().any(|a| a == caller_client_id)
    } else {
        caller_client_id == token_client_id
    }
}

fn spiffe_trust_domain_matches(san: &str, trust_domain: &str) -> bool {
    let san = san.trim();
    if san.is_empty() {
        return false;
    }
    if san == trust_domain {
        return true;
    }
    let Ok(san_url) = url::Url::parse(san) else {
        return false;
    };
    if san_url.scheme() != "spiffe" {
        return false;
    }
    let domain_host = url::Url::parse(trust_domain)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_else(|| trust_domain.to_ascii_lowercase());
    san_url
        .host_str()
        .is_some_and(|h| h.eq_ignore_ascii_case(&domain_host))
}

/// Authorize an authenticated caller to introspect a transaction token.
/// Anonymous callers (only permitted when `public_introspection` is on and no
/// RFC 9701 signing key is active) receive the PII-scrubbed response separately.
fn caller_authorized_for_txn_token(
    caller: &oauth2_core::Client,
    claims: &crate::handlers::txn_token::TxnTokenClaims,
) -> bool {
    if caller.client_id == claims.aud {
        return true;
    }
    let asymmetric = matches!(
        caller.token_endpoint_auth_method.as_str(),
        "private_key_jwt"
            | "tls_client_auth"
            | "tls_client_auth_san_uri"
            | "tls_client_auth_san_dns"
            | "self_signed_tls_client_auth"
    );
    if !asymmetric {
        return false;
    }
    caller.client_id == claims.req_wl
        || spiffe_trust_domain_matches(&caller.tls_client_auth_san, &claims.aud)
}

/// Authenticate the caller of the introspection or revocation endpoint using
/// the same registered method as the token endpoint (RFC 7662 §2.1, RFC 7009
/// §2.1, RFC 6749 §2.3).
///
/// `require_auth=false` (introspection with `public_introspection` on) allows
/// an anonymous caller. `allow_public_client_id_only=true` (revocation) lets a
/// public client identify itself by `client_id` alone, as RFC 7009 §2.1
/// permits. Public clients cannot authenticate at introspection: that would
/// turn the endpoint into an unauthenticated validity oracle.
#[allow(clippy::too_many_arguments)]
async fn authenticate_client(
    req: &HttpRequest,
    form_client_id: Option<&str>,
    form_client_secret: Option<&str>,
    form_assertion_type: Option<&str>,
    form_assertion: Option<&str>,
    client_actor: &web::Data<Addr<ClientActor>>,
    jwks_cache: Option<&web::Data<JwksCache>>,
    issuer: &str,
    require_auth: bool,
    allow_public_client_id_only: bool,
) -> Result<Option<oauth2_core::Client>, OAuth2Error> {
    let basic = parse_client_basic_auth(req)?;
    let basic_client_id = basic.as_ref().map(|(client_id, _)| client_id.as_str());
    let basic_client_secret = basic
        .as_ref()
        .map(|(_, client_secret)| client_secret.as_str());

    // RFC 6749 §2.3: one authentication method per request.
    reject_multiple_client_auth_methods(
        basic.is_some(),
        form_client_secret.is_some(),
        form_assertion.is_some(),
    )?;

    if let (Some(body_id), Some(basic_id)) = (form_client_id, basic_client_id) {
        if body_id != basic_id {
            return Err(OAuth2Error::invalid_request(
                "client_id mismatch between body and Basic auth",
            ));
        }
    }

    if let (Some(body_secret), Some(basic_secret)) = (form_client_secret, basic_client_secret) {
        if body_secret != basic_secret {
            return Err(OAuth2Error::invalid_client(
                "client_secret mismatch between body and Basic auth",
            ));
        }
    }

    let client_id = form_client_id.or(basic_client_id);
    let client_secret = form_client_secret.or(basic_client_secret);

    // No credentials at all: anonymous introspection, or a missing
    // identification on revocation.
    if client_id.is_none()
        && client_secret.is_none()
        && form_assertion.is_none()
        && form_assertion_type.is_none()
    {
        return if require_auth {
            Err(OAuth2Error::invalid_client("Missing client authentication"))
        } else {
            Ok(None)
        };
    }

    let client_id = client_id.ok_or_else(|| OAuth2Error::invalid_request("Missing client_id"))?;
    let client = client_actor
        .send(GetClient {
            client_id: client_id.to_string(),
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    if !client.enabled {
        return Err(OAuth2Error::invalid_client("Invalid client credentials"));
    }

    // Public clients: revocation accepts client_id alone; introspection never
    // treats a public client as an authenticated caller. An empty form secret
    // must not count as authentication (CWE-287).
    if client.is_public() {
        if allow_public_client_id_only
            && client_secret.is_none()
            && form_assertion.is_none()
            && form_assertion_type.is_none()
        {
            return Ok(Some(client));
        }
        return Err(OAuth2Error::invalid_client(
            "Public clients cannot authenticate at this endpoint",
        ));
    }

    // mTLS is deliberately not supported here: the proxy headers it relies on
    // are not trustworthy yet (see RFC_CONFORMANCE_AUDIT.md, G1). Enabling it
    // here would widen that weakness to two more endpoints.
    if matches!(
        client.token_endpoint_auth_method.as_str(),
        "tls_client_auth"
            | "tls_client_auth_san_uri"
            | "tls_client_auth_san_dns"
            | "self_signed_tls_client_auth"
    ) {
        return Err(OAuth2Error::invalid_client(
            "mTLS client authentication is not supported on this endpoint",
        ));
    }

    // Delegate to the token endpoint's single authentication implementation
    // so the registered method is honoured everywhere.
    let credentials = ClientCredentials {
        client_secret: client_secret.map(str::to_string),
        client_assertion_type: form_assertion_type.map(str::to_string),
        client_assertion: form_assertion.map(str::to_string),
    };
    let resolved_jwks = resolve_client_jwks(&client, jwks_cache.map(|d| d.get_ref())).await?;
    let token_endpoint_url = format!("{}/oauth/token", issuer.trim_end_matches('/'));
    authenticate_confidential_client(
        &client,
        &credentials,
        &token_endpoint_url,
        issuer,
        resolved_jwks.as_ref(),
        None, // mTLS methods are rejected above
        None,
        None,
        None,
        None, // persistent replay check is wired at the token endpoint
    )
    .await?;

    Ok(Some(client))
}

#[derive(Debug, Deserialize)]
pub struct IntrospectRequest {
    token: String,
    #[allow(dead_code)] // OAuth2 spec field, can be used for optimization
    token_type_hint: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
}

/// JWT payload for RFC 9701 token introspection JWT responses.
/// The `token_introspection` claim carries the normalised introspection object.
#[derive(Serialize)]
struct IntrospectionJwtClaims<'a> {
    iss: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<String>,
    iat: i64,
    token_introspection: &'a IntrospectionResponse,
}

/// Build the introspection endpoint's response body: the standard JSON form, or
/// — when `accepts_jwt` is set — a signed JWT (RFC 9701).
///
/// RFC 9701 §5 requires the JWT to be signed with an asymmetric algorithm so a
/// recipient can verify it against the published JWKS. We sign with the current
/// RS256 key from the `KeySet` (carrying its `kid`) and never fall back to
/// HS256: a shared secret cannot be verified from the public JWKS. If the
/// caller asked for the JWT form but no asymmetric key is available, the
/// request is refused with HTTP 406 Not Acceptable (RFC 9701 §4) rather than
/// silently downgraded to an unsigned JSON body — a silent downgrade would let
/// a caller mistake an unverifiable response for a signed one.
async fn build_introspection_response(
    response: &IntrospectionResponse,
    accepts_jwt: bool,
    caller_client_id: Option<&str>,
    keyset: Option<&std::sync::Arc<tokio::sync::RwLock<KeySet>>>,
    oidc_config: Option<&OidcConfig>,
) -> Result<HttpResponse, OAuth2Error> {
    if !accepts_jwt {
        return Ok(no_store_headers(HttpResponse::Ok().json(response)));
    }

    let iss = oidc_config.map(|c| c.issuer.as_str()).unwrap_or("");
    let iat = chrono::Utc::now().timestamp();
    let aud = caller_client_id.map(|s| s.to_string());
    let jwt_claims = IntrospectionJwtClaims {
        iss,
        aud,
        iat,
        token_introspection: response,
    };

    // Resolve the current asymmetric signing key. HS256 is deliberately not a
    // fallback (see doc comment above).
    let signing_key = match keyset {
        Some(ks) => {
            let guard = ks.read().await;
            guard.current_for_alg(KeyAlgorithm::RS256).cloned()
        }
        None => None,
    };

    match signing_key {
        Some(key) => {
            let algorithm = match key.algorithm {
                KeyAlgorithm::RS256 => Algorithm::RS256,
                KeyAlgorithm::HS256 => {
                    // Should be unreachable: we only select RS256 above, but
                    // fail closed rather than emitting an HS-signed JWT.
                    tracing::warn!("introspection signing key is HS256; rejecting JWT request");
                    return Err(OAuth2Error::new(
                        "server_error",
                        Some("no asymmetric introspection signing key available"),
                    ));
                }
            };
            let encoding_key = EncodingKey::from_rsa_pem(&key.key_material)
                .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?;
            let mut header = JwtHeader::new(algorithm);
            header.typ = Some("token-introspection+jwt".to_string());
            header.kid = Some(key.kid);
            match encode(&header, &jwt_claims, &encoding_key) {
                Ok(jwt) => Ok(no_store_headers(
                    HttpResponse::Ok()
                        .content_type("application/token-introspection+jwt")
                        .body(jwt),
                )),
                Err(e) => Err(OAuth2Error::new("server_error", Some(&e.to_string()))),
            }
        }
        None => {
            // No asymmetric key: the requested JWT form cannot be produced or
            // verified. Refuse explicitly (RFC 9701 §4) rather than return an
            // unverifiable representation.
            tracing::warn!(
                "introspection JWT requested but no asymmetric signing key available; returning 406"
            );
            Ok(no_store_headers(
                HttpResponse::NotAcceptable().json(serde_json::json!({
                    "error": "not_acceptable",
                    "error_description": "the requested token-introspection+jwt form is not available"
                })),
            ))
        }
    }
}

/// Token introspection endpoint
/// Returns information about a token
#[allow(clippy::too_many_arguments)]
pub async fn introspect(
    req: HttpRequest,
    form: web::Form<IntrospectRequest>,
    token_actor: web::Data<TokenActorPool>,
    client_actor: web::Data<Addr<ClientActor>>,
    jwt_secret: web::Data<String>,
    stateless: web::Data<bool>,
    metrics: web::Data<Metrics>,
    config: Option<web::Data<Config>>,
    oidc_config: Option<web::Data<OidcConfig>>,
    dpop_replay_store: Option<web::Data<DpopReplayStore>>,
    // Phase 7 (agent / A2A OAuth): optional so the inline test `App` builders
    // that predate them keep working.
    agent_config: Option<web::Data<oauth2_config::AgentConfig>>,
    keyset: Option<web::Data<std::sync::Arc<tokio::sync::RwLock<KeySet>>>>,
    jwks_cache: Option<web::Data<JwksCache>>,
) -> Result<HttpResponse, OAuth2Error> {
    let opaque_access_tokens = config
        .as_ref()
        .map(|cfg| cfg.jwt.access_tokens_opaque)
        .unwrap_or(false);
    let public_introspection = config
        .as_ref()
        .map(|cfg| cfg.jwt.public_introspection)
        .unwrap_or(false);

    // RFC 9701 §4: the caller requests a JWT response with
    // `Accept: application/token-introspection+jwt`. RFC 9701 §5 says an AS
    // that does not authenticate the caller MUST refuse with HTTP 400 (to
    // prevent downgrade to RFC 7662 behaviour); the plain JSON form keeps the
    // RFC 7662 refusal (401 `invalid_client`), which token-lifecycle pins.
    let accepts_jwt = accepts_jwt_introspection(&req);
    let keyset_snapshot = match keyset.as_ref() {
        Some(ks) => Some(ks.read().await.clone()),
        None => None,
    };
    let rfc9701_signing_active = keyset_snapshot
        .as_ref()
        .is_some_and(|ks| ks.current_for_alg(KeyAlgorithm::RS256).is_some());

    let caller = match authenticate_client(
        &req,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
        form.client_assertion_type.as_deref(),
        form.client_assertion.as_deref(),
        &client_actor,
        jwks_cache.as_ref(),
        oidc_config
            .as_ref()
            .map(|c| c.issuer.as_str())
            .unwrap_or("http://localhost"),
        // RFC 9701 §8.2: once RFC 9701 signing is active (a current asymmetric
        // signing key is published) or the caller requests the JWT form,
        // authentication is REQUIRED even if `public_introspection` is on.
        !public_introspection || accepts_jwt || rfc9701_signing_active,
        false,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            if err.error == "invalid_client" {
                metrics.oauth_failed_authentications.inc();
            }
            // RFC 9701 §5: an unauthenticated caller requesting the JWT form is
            // refused with 400, not 401 (which stays for the plain JSON form
            // and for wrong credentials).
            if accepts_jwt && caller_err_is_missing_auth(&err) {
                return Err(OAuth2Error::invalid_request(
                    "RFC 9701: the caller of a JWT introspection request must be authenticated",
                ));
            }
            return Err(err);
        }
    };

    // draft-ietf-oauth-transaction-tokens: a transaction token is never
    // persisted, so neither the storage nor the stateless path can resolve
    // one. Its own signature is the whole of its authentication.
    if agent_config
        .as_ref()
        .is_some_and(|agent| agent.txn_tokens_enabled)
        && is_transaction_token(&form.token)
    {
        let oidc = oidc_config.as_ref().ok_or_else(|| {
            OAuth2Error::new(
                "server_error",
                Some("transaction token introspection requires the OIDC configuration"),
            )
        })?;
        // RFC 7662 §5 / RFC 9700 §2.5, as on the storage-backed path below:
        // the identity the token asserts (`sub`, and the delegation chain that
        // names it) is withheld from callers who did not authenticate. The
        // non-PII lifecycle and transaction fields are returned only to
        // callers authorized for this trust domain / workload (when authenticated).
        let expected_trust_domain = agent_config
            .as_ref()
            .and_then(|agent| agent.trust_domain.as_deref());
        let is_authenticated_caller = caller.is_some();
        let response = match verify_txn_token(
            &form.token,
            keyset_snapshot.as_ref(),
            &oidc.jwt_secret,
            &oidc.issuer,
            expected_trust_domain,
        ) {
            Ok(claims)
                if caller
                    .as_ref()
                    .is_none_or(|c| caller_authorized_for_txn_token(c, &claims)) =>
            {
                IntrospectionResponse {
                    active: true,
                    scope: Some(claims.scope),
                    client_id: None,
                    username: None,
                    // draft-ietf-oauth-transaction-tokens §6.2: a txn token is
                    // never presented as an HTTP credential.
                    token_type: Some("N_A".to_string()),
                    exp: Some(claims.exp),
                    iat: Some(claims.iat),
                    nbf: Some(claims.iat),
                    sub: is_authenticated_caller.then_some(claims.sub),
                    aud: Some(vec![claims.aud]),
                    jti: None,
                    iss: Some(claims.iss),
                    cnf: None,
                    act: claims.act.filter(|_| is_authenticated_caller),
                    txn: Some(claims.txn),
                    purp: claims.purp,
                    req_wl: Some(claims.req_wl),
                }
            }
            _ => inactive_introspection(),
        };

        // Both outcomes go through the negotiated response builder so a
        // `Accept: application/token-introspection+jwt` request receives a
        // signed JWT (RFC 9701) rather than an unsigned JSON body.
        return build_introspection_response(
            &response,
            accepts_jwt,
            caller.as_ref().map(|c| c.client_id.as_str()),
            keyset.as_ref().map(|d| d.get_ref()),
            oidc_config.as_ref().map(|d| d.get_ref()),
        )
        .await;
    }

    let token_prefix = form.token.chars().take(20).collect::<String>();
    tracing::info!(
        token_len = form.token.len(),
        token_prefix = %token_prefix,
        stateless = **stateless,
        opaque_access_tokens,
        "Token introspection requested"
    );

    let use_stateless_validation = **stateless && !opaque_access_tokens;

    // Fast path: validate token purely from JWT claims (no DB lookup).
    let token_result = if use_stateless_validation {
        token_actor
            .route(&form.token)
            .send(ValidateTokenStateless {
                token: form.token.clone(),
                span: tracing::Span::current(),
            })
            .await
            .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
    } else {
        // Standard path: full DB-backed validation with caching.
        token_actor
            .route(&form.token)
            .send(ValidateToken {
                token: form.token.clone(),
                span: tracing::Span::current(),
            })
            .await
            .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?
    };

    match token_result {
        Ok(token) => {
            // Decode JWT claims to surface them in the introspection response.
            // We must use the unverified decode path because production
            // tokens may be signed with RS256 (see OidcConfig) while the
            // server-side `jwt_secret` is only the HS256 fallback — signature
            // verification would fail and we'd miss the real `jti`/`iss`/etc.
            // The token was already authenticated via the preceding storage
            // lookup, so skipping signature verification here is safe.
            let claims = Claims::decode_unverified(&token.access_token)
                .or_else(|| Claims::decode(&token.access_token, &jwt_secret).ok());

            // Authorization of the caller is format-dependent:
            //  - RFC 9701 §3/§5 (the JWT form) is oriented toward resource
            //    servers: a signed `active:true` result MUST only be returned to
            //    a caller that is the token's *audience* (`aud` claim). A
            //    resource indicator (RFC 8707) redirects `aud` to the resource
            //    server URI, so the issuer (`client_id`) is NOT the audience and
            //    must not receive a signed active result for such a token.
            //  - RFC 7662 §2.1 (the plain JSON form) only requires "some form of
            //    authorization"; the existing client-ownership check (the caller
            //    must be the token's issuer) is retained so Phase-7 JSON
            //    introspection behaviour is unchanged.
            //
            // The resolved audience is computed once and reused by both the
            // authorization check and the `aud` serialization below, so they
            // cannot diverge (e.g. authorizing an opaque resource-bound token
            // against its resource URI while serializing `client_id`).
            let resources = token.resources();
            let resolved_audience =
                resolved_introspection_audience(claims.as_ref(), &resources, &token.client_id);
            if let Some(caller) = caller.as_ref() {
                let authorized = caller_is_authorized_for_introspection(
                    &caller.client_id,
                    &token.client_id,
                    &resolved_audience,
                    accepts_jwt,
                );

                if !authorized {
                    if accepts_jwt {
                        tracing::warn!(
                            caller_client_id = %caller.client_id,
                            token_client_id = %token.client_id,
                            token_prefix = %token_prefix,
                            "Authenticated caller is not in the token audience; returning inactive"
                        );
                    } else {
                        tracing::warn!(
                            caller_client_id = %caller.client_id,
                            token_client_id = %token.client_id,
                            token_prefix = %token_prefix,
                            "Authenticated caller attempted to introspect a token owned by another client"
                        );
                    }
                    return build_introspection_response(
                        &inactive_introspection(),
                        accepts_jwt,
                        Some(caller.client_id.as_str()),
                        keyset.as_ref().map(|d| d.get_ref()),
                        oidc_config.as_ref().map(|d| d.get_ref()),
                    )
                    .await;
                }
            }

            // RFC 9449 §7.1: DPoP-bound token introspection requires validating
            // the DPoP proof and matching the JWK thumbprint against the token's cnf.jkt.
            if let Some(ref claims_inner) = claims {
                if let Some(ref cnf) = claims_inner.cnf {
                    if let Some(ref token_jkt) = cnf.get("jkt").and_then(|v| v.as_str()) {
                        // Token is DPoP-bound; validate the DPoP proof.
                        if let Some(dpop_header) = req.headers().get("DPoP") {
                            let dpop_str = dpop_header.to_str().map_err(|_| {
                                OAuth2Error::invalid_request("DPoP header is not valid UTF-8")
                            })?;
                            let method = req.method().as_str();
                            // Scoped so the `connection_info()` Ref is
                            // released before the await below.
                            let introspect_url = {
                                let conn_info = req.connection_info();
                                build_request_url_bounded(
                                    conn_info.scheme(),
                                    conn_info.host(),
                                    req.path(),
                                )?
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
                            // RFC 9449 §7.1: the proof accompanies an access
                            // token, so `ath` is REQUIRED and must hash to the
                            // exact token presented for introspection.
                            match validate_dpop_proof(
                                dpop_str,
                                method,
                                &introspect_url,
                                replay_store,
                                Some(&form.token),
                            )
                            .await
                            {
                                Ok(validated) => {
                                    // Verify the proof's JWK thumbprint matches the token's cnf.jkt.
                                    let proof_jkt = validated.jkt;
                                    if proof_jkt != *token_jkt {
                                        tracing::warn!(
                                            token_jkt = %token_jkt,
                                            proof_jkt = %proof_jkt,
                                            token_prefix = %token_prefix,
                                            "DPoP proof JWK thumbprint does not match token cnf.jkt"
                                        );
                                        return build_introspection_response(
                                            &inactive_introspection(),
                                            accepts_jwt,
                                            caller.as_ref().map(|c| c.client_id.as_str()),
                                            keyset.as_ref().map(|d| d.get_ref()),
                                            oidc_config.as_ref().map(|d| d.get_ref()),
                                        )
                                        .await;
                                    }
                                }
                                Err(_) => {
                                    // Invalid DPoP proof for a DPoP-bound token → return inactive.
                                    tracing::warn!(
                                        token_prefix = %token_prefix,
                                        "Invalid DPoP proof for DPoP-bound token during introspection"
                                    );
                                    return build_introspection_response(
                                        &inactive_introspection(),
                                        accepts_jwt,
                                        caller.as_ref().map(|c| c.client_id.as_str()),
                                        keyset.as_ref().map(|d| d.get_ref()),
                                        oidc_config.as_ref().map(|d| d.get_ref()),
                                    )
                                    .await;
                                }
                            }
                        } else {
                            // Token is DPoP-bound but no DPoP header provided → return inactive.
                            tracing::warn!(
                                token_prefix = %token_prefix,
                                token_jkt = %token_jkt,
                                "DPoP-bound token introspected without DPoP header"
                            );
                            return build_introspection_response(
                                &inactive_introspection(),
                                accepts_jwt,
                                caller.as_ref().map(|c| c.client_id.as_str()),
                                keyset.as_ref().map(|d| d.get_ref()),
                                oidc_config.as_ref().map(|d| d.get_ref()),
                            )
                            .await;
                        }
                    }
                }
            }

            if !token.is_valid() {
                return build_introspection_response(
                    &inactive_introspection(),
                    accepts_jwt,
                    caller.as_ref().map(|c| c.client_id.as_str()),
                    keyset.as_ref().map(|d| d.get_ref()),
                    oidc_config.as_ref().map(|d| d.get_ref()),
                )
                .await;
            }

            let active = true;
            let user_id = token.user_id.clone();
            let scope = token.scope.clone();
            let client_id = token.client_id.clone();
            // Prefer the JWT `cnf` claim (source of truth for JWT access tokens);
            // fall back to the value persisted on the token row (needed for opaque
            // access tokens, which have no JWT payload to decode). Resolved once so
            // the DPoP `token_type` and the response's `cnf` always agree.
            let resolved_cnf: Option<serde_json::Value> = claims
                .as_ref()
                .and_then(|c| c.cnf.clone())
                .or_else(|| token.cnf_value());
            // RFC 9449 §6.2: a DPoP-bound token introspects as `token_type: DPoP`,
            // not the `Bearer` stored for every access token row.
            let has_jkt = resolved_cnf
                .as_ref()
                .and_then(|v| v.get("jkt"))
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty());
            let token_type = if has_jkt {
                "DPoP".to_string()
            } else {
                token.token_type.clone()
            };

            // RFC 7662 §5 / RFC 9700 §2.5: limit PII returned to callers who
            // do not own the token. The cross-client case is already rejected
            // above with `inactive`. The remaining ambiguous case is the
            // anonymous / public-introspection path: resource servers that
            // validate bearer tokens without client credentials should not
            // receive the token subject's identity (username, sub). They
            // still need the non-PII lifecycle fields (active, scope, exp,
            // iat, nbf, aud, iss, token_type) plus client_id and jti for
            // correlation.
            let is_authenticated_owner = caller.is_some();

            let response = IntrospectionResponse {
                active,
                scope: Some(scope),
                client_id: Some(client_id.clone()),
                username: if is_authenticated_owner {
                    user_id.clone()
                } else {
                    None
                },
                token_type: Some(token_type),
                exp: claims
                    .as_ref()
                    .map(|c| c.exp)
                    .or(Some(token.expires_at.timestamp())),
                iat: claims
                    .as_ref()
                    .map(|c| c.iat)
                    .or(Some(token.created_at.timestamp())),
                // nbf mirrors iat (token is valid from issuance; no future-dated tokens)
                nbf: claims
                    .as_ref()
                    .map(|c| c.iat)
                    .or(Some(token.created_at.timestamp())),
                sub: if is_authenticated_owner {
                    claims.as_ref().map(|c| c.sub.clone()).or(user_id)
                } else {
                    None
                },
                aud: Some(resolved_audience.clone()),
                jti: claims
                    .as_ref()
                    .map(|c| c.jti.clone())
                    .or(Some(token.id.clone())),
                iss: claims
                    .as_ref()
                    .map(|c| c.iss.clone())
                    .or_else(|| oidc_config.as_ref().map(|c| c.issuer.clone())),
                // Prefer the JWT `cnf`/`act` claims (source of truth for JWT
                // access tokens); fall back to the values persisted on the
                // token row (needed for opaque access tokens, which have no
                // JWT payload to decode).
                cnf: resolved_cnf,
                // `act` names the delegating agent, so it is PII on the same
                // footing as `sub`/`username`: only the authenticated owner
                // sees it (the transaction-token path below already gates it).
                act: claims
                    .as_ref()
                    .and_then(|c| c.act.clone())
                    .or_else(|| token.actor())
                    .filter(|_| is_authenticated_owner),
                // draft-ietf-oauth-transaction-tokens §7: surfaced only when
                // the JWT actually carries them.
                txn: claims.as_ref().and_then(|c| c.txn.clone()),
                purp: claims.as_ref().and_then(|c| c.purp.clone()),
                req_wl: claims.as_ref().and_then(|c| c.req_wl.clone()),
            };

            // RFC 9701: if the caller explicitly accepts token-introspection+jwt,
            // wrap the response in a signed JWT instead of returning plain JSON.
            build_introspection_response(
                &response,
                accepts_jwt,
                caller.as_ref().map(|c| c.client_id.as_str()),
                keyset.as_ref().map(|d| d.get_ref()),
                oidc_config.as_ref().map(|d| d.get_ref()),
            )
            .await
        }
        Err(err) => {
            if err.error == "server_error" {
                tracing::error!(
                    error = %err,
                    token_len = form.token.len(),
                    token_prefix = %token_prefix,
                    "Token introspection failed with server error"
                );
                return Err(err);
            }
            tracing::warn!(
                error = %err,
                token_len = form.token.len(),
                token_prefix = %token_prefix,
                "Token introspection failed; returning inactive"
            );
            // RFC 9701 §5: an inactive token is also wrapped in the JWT form
            // when the caller requested it, with `token_introspection`
            // = `{"active": false}` only.
            build_introspection_response(
                &inactive_introspection(),
                accepts_jwt,
                caller.as_ref().map(|c| c.client_id.as_str()),
                keyset.as_ref().map(|d| d.get_ref()),
                oidc_config.as_ref().map(|d| d.get_ref()),
            )
            .await
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    token: String,
    #[allow(dead_code)] // OAuth2 spec field, can be used for optimization
    token_type_hint: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
}

/// Token revocation endpoint
/// Revokes an access or refresh token
pub async fn revoke(
    req: HttpRequest,
    form: web::Form<RevokeRequest>,
    token_actor: web::Data<TokenActorPool>,
    client_actor: web::Data<Addr<ClientActor>>,
    metrics: web::Data<Metrics>,
    // Optional so existing inline `App` builders keep working.
    oidc_config: Option<web::Data<OidcConfig>>,
    jwks_cache: Option<web::Data<JwksCache>>,
) -> Result<HttpResponse, OAuth2Error> {
    let caller = match authenticate_client(
        &req,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
        form.client_assertion_type.as_deref(),
        form.client_assertion.as_deref(),
        &client_actor,
        jwks_cache.as_ref(),
        oidc_config
            .as_ref()
            .map(|c| c.issuer.as_str())
            .unwrap_or("http://localhost"),
        true,
        true,
    )
    .await
    {
        Ok(c) => c.expect("client auth is required for token revocation"),
        Err(err) => {
            if err.error == "invalid_client" {
                metrics.oauth_failed_authentications.inc();
            }
            return Err(err);
        }
    };

    // RFC 7009 §4.1.2: if token_type_hint is unrecognized or the token isn't
    // found under the hinted type, the server MUST extend its search across
    // all supported token types. We ignore the hint for ordering (try access
    // first, then refresh) because both lookups are cheap and correct.
    let by_access = token_actor
        .route(&form.token)
        .send(LookupToken {
            token: form.token.clone(),
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    let token = if by_access.is_some() {
        by_access
    } else {
        token_actor
            .route(&form.token)
            .send(crate::actors::LookupRefreshToken {
                refresh_token: form.token.clone(),
                span: tracing::Span::current(),
            })
            .await
            .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??
    };

    match token {
        Some(token) if token.client_id == caller.client_id => {
            token_actor
                .route(&form.token)
                .send(RevokeToken {
                    token: form.token.clone(),
                    span: tracing::Span::current(),
                })
                .await
                .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;
            metrics.oauth_token_revoked_total.inc();
        }
        Some(_token) => {
            // RFC 7009 §2.1: a client may only revoke a token it owns. Revoking
            // another client's token is refused and the token stays active. The
            // reference SUT answers 200 here; we raise a 400 instead.
            tracing::warn!(
                caller_client_id = %caller.client_id,
                "Authenticated caller attempted to revoke a token owned by another client"
            );
            return Err(OAuth2Error::invalid_request(
                "Token was not issued to this client",
            ));
        }
        None => {
            // Token not found in storage. RFC 7009 §2.2 requires 200 OK
            // regardless, but still forward to RevokeToken so that any
            // stale entry in a local/distributed cache is evicted. The
            // underlying db.revoke_token() is idempotent.
            tracing::debug!(
                token_type_hint = ?form.token_type_hint,
                "Revocation request for token not found in storage; evicting caches"
            );
            let _ = token_actor
                .route(&form.token)
                .send(RevokeToken {
                    token: form.token.clone(),
                    span: tracing::Span::current(),
                })
                .await;
        }
    }

    Ok(no_store_headers(HttpResponse::Ok().finish()))
}
