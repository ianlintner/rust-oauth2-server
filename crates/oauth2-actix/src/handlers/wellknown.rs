use std::sync::Arc;

use actix_web::{web, HttpRequest, HttpResponse, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::PrivateKey as RsaPrivateKey;
use serde_json::json;
use tokio::sync::RwLock;

use crate::actors::{TokenActorPool, ValidateToken};
use oauth2_core::models::key_set::{Algorithm as KeyAlgorithm, KeySet};
use oauth2_ports::DynStorage;

/// Shared OIDC / server configuration injected as `web::Data<OidcConfig>`.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// The public issuer URL (e.g. `https://oauth.example.com`).
    pub issuer: String,
    /// The HMAC secret used for signing JWTs (HS256).
    pub jwt_secret: String,

    /// Signing algorithm used for OIDC id_tokens (e.g. `HS256` or `RS256`).
    pub id_token_alg: String,
    /// Optional key id for the OIDC signing key.
    pub id_token_kid: Option<String>,
    /// Optional RSA private key PEM used for RS256 id_token signing.
    /// When present and `id_token_alg` is RS256, the JWKS endpoint will publish
    /// the corresponding public key.
    pub id_token_private_key_pem: Option<String>,
}

/// OAuth2 / OIDC discovery endpoint
/// Returns server metadata according to RFC 8414 + OpenID Connect Discovery 1.0
pub async fn openid_configuration(
    oidc: web::Data<OidcConfig>,
    config: Option<web::Data<oauth2_config::Config>>,
    agent: Option<web::Data<oauth2_config::AgentConfig>>,
    storage: Option<web::Data<DynStorage>>,
    keyset: Option<web::Data<Arc<RwLock<KeySet>>>>,
) -> Result<HttpResponse> {
    let base = oidc.issuer.trim_end_matches('/');
    let public_introspection = config
        .as_ref()
        .map(|cfg| cfg.jwt.public_introspection)
        .unwrap_or(false);
    let agent = agent.as_deref().cloned().unwrap_or_default();

    // RFC 8725 §3.1: advertise only the algorithm actually used to sign ID
    // tokens. HMAC is listed only when explicitly configured (backwards
    // compatibility); the default and conformance paths use RS256.
    let id_token_algs = if oidc.id_token_alg.eq_ignore_ascii_case("RS256") {
        ["RS256"]
    } else {
        ["HS256"]
    };

    // RFC 9701 §7 (SHOULD): advertise the algorithms the AS can use to sign
    // introspection-JWT responses. The endpoint signs only with the current
    // asymmetric key (see `handlers::token::build_introspection_response`), so
    // this is non-empty exactly when a current RS256 key is present. When it is
    // absent the endpoint serves the plain JSON form instead, and we advertise
    // nothing rather than an algorithm we would not sign with.
    let introspection_signing_algs: Vec<&str> = match keyset.as_ref() {
        Some(ks) => {
            let guard = ks.read().await;
            if guard.current_for_alg(KeyAlgorithm::RS256).is_some() {
                vec!["RS256"]
            } else {
                Vec::new()
            }
        }
        // No KeySet wired (e.g. legacy inline test apps): the signer cannot
        // produce a verifiable introspection JWT without a current asymmetric
        // key, so advertise nothing rather than an algorithm we would not sign
        // with (mirrors build_introspection_response's 406 refusal).
        None => Vec::new(),
    };
    // RFC 9701 §8.2: once a current asymmetric introspection signing key is
    // published, every introspection request MUST be authenticated, even if
    // `public_introspection` is set. Legacy anonymous JSON (`none`) is only
    // advertised when `public_introspection` is on and no signing key is active.
    let introspection_auth_methods =
        if public_introspection && introspection_signing_algs.is_empty() {
            vec!["none", "client_secret_basic", "client_secret_post"]
        } else {
            vec!["client_secret_basic", "client_secret_post"]
        };

    // RFC 8693 token-exchange + agent/A2A (Phase 7) grant types.
    let mut grant_types_supported: Vec<&str> = vec![
        "authorization_code",
        "client_credentials",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:token-exchange",
        oauth2_core::token_types::GRANT_JWT_BEARER,
    ];
    if agent.tac_enabled {
        grant_types_supported.push(oauth2_core::token_types::GRANT_TRANSACTION_AUTHORIZATION);
    }

    // RFC 9396 RAR: union of the static "openid" type and every registered
    // resource's supported authorization_details types.
    let mut authorization_details_types_supported: Vec<String> = vec!["openid".to_string()];
    if let Some(storage) = &storage {
        if let Ok(resources) = storage.list_resources().await {
            for resource in resources {
                for ty in resource.authorization_details_types_vec() {
                    if !authorization_details_types_supported.contains(&ty) {
                        authorization_details_types_supported.push(ty);
                    }
                }
            }
        }
    }

    let mut config = json!({
        "issuer": base,
        "authorization_endpoint": format!("{}/oauth/authorize", base),
        "token_endpoint": format!("{}/oauth/token", base),
        "end_session_endpoint": format!("{}/oauth/logout", base),
        "introspection_endpoint": format!("{}/oauth/introspect", base),
        "introspection_endpoint_auth_methods_supported": introspection_auth_methods,
        "revocation_endpoint": format!("{}/oauth/revoke", base),
        "revocation_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post"
        ],
        "token_introspection_endpoint": format!("{}/oauth/introspect", base),
        "token_revocation_endpoint": format!("{}/oauth/revoke", base),
        "userinfo_endpoint": format!("{}/oauth/userinfo", base),
        "device_authorization_endpoint": format!("{}/oauth/device_authorization", base),
        "jwks_uri": format!("{}/.well-known/jwks.json", base),
        "registration_endpoint": format!("{}/connect/register", base),
        "scopes_supported": ["openid", "profile", "email", "read", "write", "admin"],
        "response_types_supported": ["code", "code id_token"],
        "grant_types_supported": grant_types_supported,
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": id_token_algs,
        "introspection_signing_alg_values_supported": introspection_signing_algs,
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
            "client_secret_jwt",
            "private_key_jwt",
            "tls_client_auth",
            "self_signed_tls_client_auth",
            "tls_client_auth_san_uri",
            "tls_client_auth_san_dns",
            "none"
        ],
        // D5 (decision): the algorithms accepted for `private_key_jwt` client
        // assertions, published verbatim (RFC 8414 §2 /
        // OIDC Discovery §2 `token_endpoint_auth_signing_alg_values_supported`).
        "token_endpoint_auth_signing_alg_values_supported": ["RS256", "PS256", "ES256"],
        "claims_supported": [
            "sub", "iss", "aud", "exp", "iat", "nonce", "at_hash", "c_hash",
            "email", "preferred_username", "acr", "amr", "auth_time"
        ],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "prompt_values_supported": ["none", "login", "consent", "select_account"],
        // OIDC Session Management 1.0
        "check_session_iframe": format!("{}/oauth/check_session", base),
        // OIDC Back-Channel Logout 1.0
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
        // OIDC Front-Channel Logout 1.0
        "frontchannel_logout_supported": true,
        "frontchannel_logout_session_supported": true,
        // RFC 9198: Form Post Response Mode / RFC 9101: JAR fragment mode
        "response_modes_supported": ["query", "form_post", "fragment"],
        // RFC 9126: Pushed Authorization Requests
        "pushed_authorization_request_endpoint": format!("{}/oauth/par", base),
        "require_pushed_authorization_requests": false,
        // RFC 9101: JWT-Secured Authorization Requests (JAR)
        "request_parameter_supported": true,
        "request_uri_parameter_supported": true,
        // RFC 8725 §3.2: HS256 request objects are still verified for
        // secret clients (legacy compatibility), but HMAC is not advertised.
        // D4: unsigned (alg=none) request objects are rejected by default, so
        // `none` is not advertised either. D5 adds PS256 for
        // `private_key_jwt` request objects.
        "request_object_signing_alg_values_supported": ["RS256", "PS256", "ES256"],
        // RFC 8707: Resource Indicators
        "resource_indicators_supported": true,
        "service_documentation": format!("{}/docs", base),
        // RFC 9449: DPoP
        "dpop_signing_alg_values_supported": ["ES256", "RS256"],
        // RFC 8705: mTLS client certificate bound access tokens
        "tls_client_certificate_bound_access_tokens": true,
        // RFC 8705 §5: mTLS endpoint aliases. This deployment terminates mTLS
        // at the same endpoints, so the aliases mirror the primary URLs.
        "mtls_endpoint_aliases": {
            "token_endpoint": format!("{}/oauth/token", base),
            "introspection_endpoint": format!("{}/oauth/introspect", base),
            "revocation_endpoint": format!("{}/oauth/revoke", base)
        },
        // RFC 9396: Rich Authorization Requests
        "authorization_details_types_supported": authorization_details_types_supported,
        // RFC 9470: Step-Up Authentication
        "acr_values_supported": [
            "urn:mace:incommon:iap:silver",
            "urn:mace:incommon:iap:bronze"
        ]
    });

    // Phase 7 agent / A2A OAuth capabilities: only advertised when enabled.
    if agent.cimd_enabled {
        config["client_id_metadata_document_supported"] = json!(true);
    }
    if agent.id_jag_enabled {
        config["identity_chaining_requested_token_types_supported"] = json!([
            oauth2_core::token_types::JWT,
            oauth2_core::token_types::ID_JAG,
        ]);
        config["authorization_grant_profiles_supported"] =
            json!(["urn:ietf:params:oauth:grant-profile:id-jag"]);
    }
    if agent.tac_enabled {
        config["transaction_authorization_endpoint"] =
            json!(format!("{}/oauth/transaction_authorization", base));
    }
    if agent.obo_enabled {
        config["requested_actor_parameter_supported"] = json!(true);
    }
    if agent.txn_tokens_enabled {
        config["transaction_token_supported"] = json!(true);
    }

    Ok(HttpResponse::Ok().json(config))
}

/// JWKS endpoint.
///
/// Returns all active RS256 keys from the KeySet.
/// HS256 keys are NOT included (shared secrets must not be published).
pub async fn jwks(
    keyset: web::Data<Arc<RwLock<KeySet>>>,
    oidc: web::Data<OidcConfig>,
) -> Result<HttpResponse> {
    let ks = keyset.read().await;
    let mut jwk_entries = Vec::new();

    for key in ks.active_keys() {
        if key.algorithm != KeyAlgorithm::RS256 {
            continue;
        }

        // Parse the PEM to extract RSA public key components
        let pem_str = std::str::from_utf8(&key.key_material)
            .map_err(|_| actix_web::error::ErrorInternalServerError("Invalid key encoding"))?;

        let private_key = RsaPrivateKey::from_pkcs8_pem(pem_str)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem_str))
            .map_err(|_| {
                actix_web::error::ErrorInternalServerError("Invalid RSA private key PEM")
            })?;
        let public_key = private_key.to_public_key();
        let n = URL_SAFE_NO_PAD.encode(oauth2_core::models::key_set::rsa_component_bytes(
            public_key.n().as_ref(),
        ));
        let e = URL_SAFE_NO_PAD.encode(oauth2_core::models::key_set::rsa_component_bytes(
            public_key.e(),
        ));

        jwk_entries.push(json!({
            "kid": &key.kid,
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "n": n,
            "e": e,
        }));
    }

    // Fallback: if no RS256 keys in KeySet, try OidcConfig (backward compat during migration)
    if jwk_entries.is_empty() && oidc.id_token_alg.eq_ignore_ascii_case("RS256") {
        if let Some(pem) = oidc
            .id_token_private_key_pem
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let private_key = RsaPrivateKey::from_pkcs8_pem(pem)
                .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
                .map_err(|_| {
                    actix_web::error::ErrorInternalServerError("Invalid RSA private key PEM")
                })?;
            let public_key = private_key.to_public_key();
            let n = URL_SAFE_NO_PAD.encode(oauth2_core::models::key_set::rsa_component_bytes(
                public_key.n().as_ref(),
            ));
            let e = URL_SAFE_NO_PAD.encode(oauth2_core::models::key_set::rsa_component_bytes(
                public_key.e(),
            ));
            let mut jwk = json!({
                "kty": "RSA", "use": "sig", "alg": "RS256", "n": n, "e": e,
            });
            if let Some(kid) = oidc
                .id_token_kid
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                jwk["kid"] = json!(kid);
            }
            jwk_entries.push(jwk);
        }
    }

    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "public, max-age=3600"))
        .json(json!({ "keys": jwk_entries })))
}

/// OIDC UserInfo endpoint – returns claims about the authenticated user.
///
/// RFC 9449 §7.1: when the access token is DPoP-bound (`cnf.jkt`), the token is
/// presented with the `DPoP` authentication scheme and accompanied by a `DPoP`
/// proof whose `ath` hashes the token and whose key thumbprint matches `jkt`.
pub async fn userinfo(
    req: HttpRequest,
    token_actor: web::Data<TokenActorPool>,
    oidc: web::Data<OidcConfig>,
    storage: Option<web::Data<DynStorage>>,
    dpop_replay_store: Option<web::Data<crate::handlers::dpop::DpopReplayStore>>,
    dpop_nonce_issuer: Option<web::Data<crate::handlers::dpop_nonce::DpopNonceIssuer>>,
    conformance: Option<web::Data<crate::handlers::conformance::ConformanceControls>>,
) -> Result<HttpResponse> {
    // Extract the access token from the Authorization header, accepting both
    // the `Bearer` and `DPoP` schemes (ASCII case-insensitive, RFC 9110 §11.1).
    // `scheme` is `"dpop"` or `"bearer"` (lowercased); anything else is ignored.
    let (scheme, token_str) = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            let rest = rest.trim();
            if rest.is_empty() {
                return None;
            }
            match scheme.to_ascii_lowercase().as_str() {
                "bearer" => Some(("bearer", rest.to_string())),
                "dpop" => Some(("dpop", rest.to_string())),
                _ => None,
            }
        })
        .map(|(s, t)| (Some(s), t))
        .unwrap_or((None, String::new()));

    let token_str = match scheme {
        Some(_) => token_str,
        None => {
            return Ok(HttpResponse::Unauthorized()
                .insert_header((
                    "WWW-Authenticate",
                    crate::security::bearer_challenge::bearer_challenge(&oidc.issuer, None),
                ))
                .json(
                    json!({"error": "invalid_token", "error_description": "Missing access token"}),
                ));
        }
    };
    let scheme_is_dpop = matches!(scheme, Some("dpop"));

    let token_result = token_actor
        .route(&token_str)
        .send(ValidateToken {
            token: token_str.clone(),
            span: tracing::Span::current(),
        })
        .await
        .map_err(actix_web::error::ErrorInternalServerError)?;

    match token_result {
        Ok(token) => {
            // RFC 9449 §7.1: resource-endpoint enforcement for DPoP-bound tokens.
            // `ath` must hash the presented token, the proof must be signed by the
            // key whose thumbprint is `cnf.jkt`, and it must be presented with the
            // `DPoP` scheme. Non-DPoP tokens (no `cnf.jkt`) keep the Bearer path.
            let expected_jkt: Option<String> = token
                .cnf_value()
                .and_then(|c| c.get("jkt").and_then(|v| v.as_str()).map(str::to_string))
                .filter(|s| !s.is_empty());
            let mut dpop_nonce_value: Option<String> = None;
            if let Some(expected_jkt) = expected_jkt {
                // Every failure below is a §7.1 invalid_token (or use_dpop_nonce)
                // 401 carrying a `DPoP` challenge.
                let dpop_challenge = |error: &str| {
                    format!("DPoP error=\"{error}\", resource_metadata=\"{}/.well-known/oauth-protected-resource\"", oidc.issuer.trim_end_matches('/'))
                };
                let invalid_dpop_token = || {
                    HttpResponse::Unauthorized()
                        .insert_header(("WWW-Authenticate", dpop_challenge("invalid_token")))
                        .json(json!({
                            "error": "invalid_token",
                            "error_description": "DPoP proof validation failed"
                        }))
                };
                if !scheme_is_dpop {
                    return Ok(invalid_dpop_token());
                }
                let dpop_str = match crate::handlers::dpop::single_dpop_header(&req) {
                    Ok(Some(v)) => v,
                    Ok(None) => return Ok(invalid_dpop_token()),
                    Err(_) => return Ok(invalid_dpop_token()),
                };
                let method = req.method().as_str();
                let htu = format!("{}/oauth/userinfo", oidc.issuer.trim_end_matches('/'));
                let replay_store = dpop_replay_store
                    .as_ref()
                    .map(|d| d.as_ref())
                    .unwrap_or_else(|| crate::handlers::dpop::DpopReplayStore::shared_fallback());
                let validated = match crate::handlers::dpop::validate_dpop_proof(
                    &dpop_str,
                    method,
                    &htu,
                    replay_store,
                    Some(&token_str),
                )
                .await
                {
                    Ok(v) => v,
                    Err(_) => return Ok(invalid_dpop_token()),
                };
                // Constant-time thumbprint comparison against the token's `jkt`.
                use subtle::ConstantTimeEq as _;
                if validated.jkt.as_bytes().ct_eq(expected_jkt.as_bytes()).unwrap_u8() != 1 {
                    return Ok(invalid_dpop_token());
                }
                // RFC 9449 §§7.1, 8: nonce policy — forced by conformance
                // `dpop-nonce-mode`, or the token's client `dpop_nonce_required`.
                // Fail closed: a failed policy lookup must not silently drop a
                // required nonce, and a required nonce with no issuer wired
                // cannot be answered (§8 says the AS MUST use `use_dpop_nonce`).
                let client = match &storage {
                    Some(s) => match s.get_client(&token.client_id).await {
                        Ok(c) => c,
                        Err(_) => {
                            tracing::error!(
                                client_id = %token.client_id,
                                "DPoP client policy lookup failed for /oauth/userinfo"
                            );
                            return Ok(invalid_dpop_token());
                        }
                    },
                    None => None,
                };
                let nonce_required = crate::handlers::conformance::dpop_nonce_forced(
                    conformance.as_ref(),
                ) || client.as_ref().is_some_and(|c| c.dpop_nonce_required);
                if nonce_required {
                    let Some(issuer) = dpop_nonce_issuer.as_deref() else {
                        tracing::error!(
                            "DPoP nonce enforcement required but no nonce issuer is configured"
                        );
                        return Ok(invalid_dpop_token());
                    };
                    // RFC 9449 §8: when a request needs a nonce the AS answers
                    // with `error: use_dpop_nonce` and a fresh `DPoP-Nonce`.
                    // On this resource endpoint the challenge also carries the
                    // `DPoP` scheme in `WWW-Authenticate` (like `invalid_token`
                    // above) and `Cache-Control: no-store` so the nonce is not
                    // cached. The token endpoint answers the same condition
                    // with `400` (see `oauth::token` / `use_dpop_nonce_response`).
                    match crate::handlers::dpop::enforce_dpop_nonce(&validated, issuer) {
                        Ok(()) => dpop_nonce_value = Some(issuer.issue()),
                        Err(_) => {
                            return Ok(HttpResponse::Unauthorized()
                                .insert_header(("WWW-Authenticate", dpop_challenge("use_dpop_nonce")))
                                .insert_header(("DPoP-Nonce", issuer.issue()))
                                .insert_header(("Cache-Control", "no-store"))
                                .json(json!({
                                    "error": "use_dpop_nonce",
                                    "error_description": "DPoP proof requires a server-issued nonce"
                                })));
                        }
                    }
                }
            }

            // RFC 8705 §3: enforce client-certificate confirmation (`cnf.x5t#S256`)
            // when the access token is sender-constrained to an mTLS certificate.
            if let Some(expected_x5t) = token
                .cnf_value()
                .and_then(|c| c.get("x5t#S256").and_then(|v| v.as_str()).map(str::to_string))
            {
                let presented_x5t = req
                    .headers()
                    .get("X-Client-Cert-Thumbprint")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if presented_x5t != Some(expected_x5t.as_str()) {
                    return Ok(HttpResponse::Unauthorized()
                        .insert_header((
                            "WWW-Authenticate",
                            crate::security::bearer_challenge::bearer_challenge(
                                &oidc.issuer,
                                Some("invalid_token"),
                            ),
                        ))
                        .json(json!({
                            "error": "invalid_token",
                            "error_description": "Client certificate thumbprint mismatch or missing"
                        })));
                }
            }

            let Some(subject) = token.user_id.clone() else {
                return Ok(HttpResponse::Unauthorized()
                    .insert_header((
                        "WWW-Authenticate",
                        crate::security::bearer_challenge::bearer_challenge(
                            &oidc.issuer,
                            Some("invalid_token"),
                        ),
                    ))
                    .json(json!({
                        "error": "invalid_token",
                        "error_description": "Access token does not represent an authenticated user"
                    })));
            };

            let scopes: Vec<&str> = token.scope.split_whitespace().collect();

            // Look up real user claims from storage when available.
            let user = if let Some(ref storage) = storage {
                storage.get_user_by_id(&subject).await.ok().flatten()
            } else {
                None
            };

            let mut response = serde_json::Map::new();
            response.insert("sub".into(), json!(subject));
            response.insert("iss".into(), json!(oidc.issuer));
            response.insert("aud".into(), json!(token.client_id));

            // Scope-gated claims (OIDC Core §5.4)
            // Only include claims when we have real user data — never return placeholders.
            if let Some(ref u) = user {
                if scopes.contains(&"email") {
                    response.insert("email".into(), json!(u.email));
                }

                if scopes.contains(&"profile") {
                    response.insert("preferred_username".into(), json!(u.username));
                }
            }

            let mut http_response =
                HttpResponse::Ok().json(serde_json::Value::Object(response));
            if let Some(nonce) = dpop_nonce_value {
                http_response.headers_mut().insert(
                    actix_web::http::header::HeaderName::from_static("dpop-nonce"),
                    actix_web::http::header::HeaderValue::from_str(&nonce)
                        .expect("issued DPoP nonce is base64url ASCII"),
                );
                http_response.headers_mut().insert(
                    actix_web::http::header::CACHE_CONTROL,
                    actix_web::http::header::HeaderValue::from_static("no-store"),
                );
            }
            Ok(http_response)
        }
        Err(_) => Ok(HttpResponse::Unauthorized()
            .insert_header((
                "WWW-Authenticate",
                crate::security::bearer_challenge::bearer_challenge(
                    &oidc.issuer,
                    Some("invalid_token"),
                ),
            ))
            .json(json!({"error": "invalid_token", "error_description": "Invalid or expired access token"}))),
    }
}

/// RFC 9728: OAuth 2.0 Protected Resource Metadata endpoint.
///
/// Advertises the resource server's capabilities so clients can discover
/// accepted token types, required token binding, and authorization servers.
pub async fn protected_resource_metadata(oidc: web::Data<OidcConfig>) -> Result<HttpResponse> {
    let base = oidc.issuer.trim_end_matches('/');
    let metadata = json!({
        "resource": base,
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        // RFC 9449: announce DPoP support
        "dpop_signing_alg_values_supported": ["ES256", "RS256"],
        // RFC 8705: mTLS token binding is supported
        "tls_client_certificate_bound_access_tokens": true,
        "token_introspection_endpoint": format!("{}/oauth/introspect", base),
        "jwks_uri": format!("{}/.well-known/jwks.json", base),
        "scopes_supported": ["openid", "profile", "email", "read", "write", "admin"]
    });
    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "public, max-age=3600"))
        .json(metadata))
}

/// RFC 9728: per-resource Protected Resource Metadata endpoint.
///
/// Looks up a registered `ProtectedResource` by id and advertises its
/// specific scopes, supported `authorization_details` types, and (when
/// configured) the JWKS URI used to validate transaction confirmation
/// challenges (draft-rosomakho-oauth-txn-challenge).
pub async fn protected_resource_metadata_for_resource(
    oidc: web::Data<OidcConfig>,
    storage: Option<web::Data<DynStorage>>,
    path: web::Path<String>,
) -> Result<HttpResponse> {
    let id = path.into_inner();
    let base = oidc.issuer.trim_end_matches('/');

    let resource = match &storage {
        Some(storage) => storage.get_resource_by_id(&id).await.ok().flatten(),
        None => None,
    };

    let Some(resource) = resource else {
        return Ok(HttpResponse::NotFound().json(json!({"error": "not_found"})));
    };

    let mut metadata = json!({
        "resource": resource.resource_uri,
        "authorization_servers": [base],
        "scopes_supported": resource.scopes_vec(),
        "bearer_methods_supported": ["header"],
        // RFC 9449: announce DPoP support
        "dpop_signing_alg_values_supported": ["ES256", "RS256"],
        // RFC 8705: mTLS token binding is supported
        "tls_client_certificate_bound_access_tokens": true,
        // RFC 9396: Rich Authorization Requests
        "authorization_details_types_supported": resource.authorization_details_types_vec(),
        "resource_name": resource.name,
    });

    if !resource.txn_challenge_jwks_uri.trim().is_empty() {
        metadata["txn_challenge_jwks_uri"] = json!(resource.txn_challenge_jwks_uri);
        metadata["txn_challenge_signing_alg_values_supported"] = json!(["RS256", "ES256"]);
    }

    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "public, max-age=3600"))
        .json(metadata))
}

/// Token Status List endpoint (draft-ietf-oauth-status-list).
///
/// Returns a compact status list for active tokens. This is a minimal
/// placeholder implementation that advertises support without issuing
/// actual status list JWTs (full implementation requires a status list registry).
pub async fn token_status_list(oidc: web::Data<OidcConfig>) -> Result<HttpResponse> {
    let base = oidc.issuer.trim_end_matches('/');
    // Minimal status list response: all tokens are valid (bits = all-zeros bit array).
    // In production this would be generated from the revocation store.
    let response = json!({
        "status_list": {
            "bits": 1,
            "lst": "eNrb2FgAAQABAAE"  // base64url of a minimal all-valid bit array
        },
        "issuer": base,
        "status_list_uri": format!("{}/.well-known/oauth-authorization-server/status", base)
    });
    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .json(response))
}
