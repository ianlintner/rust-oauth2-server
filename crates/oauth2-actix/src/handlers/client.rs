use actix::Addr;
use actix_web::{web, HttpRequest, HttpResponse, Result};
use jsonwebtoken::{decode, Validation};
use serde_json::Value;

use crate::actors::{ClientActor, DeleteClient, GetClient, RegisterClient, UpdateClient};
use oauth2_core::{ClientCredentials, ClientRegistration, ClientRegistrationResponse, OAuth2Error};
use oauth2_ports::DynStorage;

use crate::handlers::jwks_cache::JwksCache;
use crate::handlers::jwt_bearer::{select_key, ALLOWED_ALGS};
use crate::handlers::wellknown::OidcConfig;

pub(crate) fn validate_redirect_uri(uri: &str) -> Result<(), OAuth2Error> {
    if uri.is_empty() {
        return Err(OAuth2Error::invalid_request(
            "redirect_uri must not be empty",
        ));
    }

    // No trimming: a leading/trailing space or an embedded control can be
    // used to smuggle a dangerous scheme past a case/prefix check. Reject C0
    // controls, DEL and every whitespace character (including TAB, NBSP and
    // line separators) anywhere in the value.
    if uri.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(OAuth2Error::invalid_request(
            "redirect_uri contains invalid characters",
        ));
    }

    // OAuth 2.0 requires redirection URIs to be absolute and MUST NOT include
    // fragments (RFC 6749 §3.1.2).
    if uri.contains('#') {
        return Err(OAuth2Error::invalid_request(
            "redirect_uri must not contain a fragment",
        ));
    }

    // Explicit denylist in addition to the scheme allow-list below: these
    // schemes are never valid redirect targets even if the allow-list is
    // widened later.
    const DANGEROUS_SCHEMES: [&str; 6] =
        ["javascript", "data", "vbscript", "file", "blob", "about"];

    let parsed = url::Url::parse(uri)
        .map_err(|_| OAuth2Error::invalid_request("redirect_uri must be an absolute URI"))?;
    // url::Url silently normalises lax forms such as `https:app.example/cb`
    // or `https:\\host\cb`. Reject those specifically: the raw string is what
    // gets stored and later exact-matched, so normalising at parse time but
    // storing the raw value would be misleading. Ordinary canonicalisation
    // (expanded IPv6, default port removal) is fine and must stay accepted.
    // Only hierarchical web schemes have a `//` requirement; private-use
    // custom schemes (RFC 8252 §7.1) are free-form after the colon.
    if matches!(parsed.scheme(), "http" | "https") {
        let rest = uri.split_once(':').map(|(_, r)| r).unwrap_or("");
        if !rest.starts_with("//") || rest.contains('\\') {
            return Err(OAuth2Error::invalid_request(
                "redirect_uri must use a canonical //-form after the scheme",
            ));
        }
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if DANGEROUS_SCHEMES.contains(&scheme.as_str()) {
        return Err(OAuth2Error::invalid_request(
            "redirect_uri uses a disallowed URI scheme",
        ));
    }

    match scheme.as_str() {
        "https" => Ok(()),
        // RFC 8252 §7.3 / RFC 9700 §4.1: plain HTTP is only safe for a
        // loopback redirect, where the secret never crosses the network.
        "http" => {
            let loopback = match parsed.host() {
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(ip)) => ip.octets()[0] == 127,
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if loopback {
                Ok(())
            } else {
                Err(OAuth2Error::invalid_request(
                    "http redirect_uri is only allowed for loopback hosts",
                ))
            }
        }
        // RFC 8252 §7.1 private-use schemes are reverse-domain names (a
        // scheme containing a dot, e.g. `com.example.app`), claimed by native
        // apps via OS registration. The repo's RFC compliance suite registers
        // `com.example.app://oauth/callback`, so these must remain usable.
        // They are not hierarchical URLs, so no host-based checks apply; the
        // dangerous schemes stay excluded above.
        _ if scheme.contains('.') => Ok(()),
        _ => Err(OAuth2Error::invalid_request(
            "redirect_uri uses a disallowed URI scheme",
        )),
    }
}

/// Validate both OIDC logout URIs on a registration request.
fn validate_logout_uris(reg: &ClientRegistration) -> Result<(), OAuth2Error> {
    if let Some(uri) = reg.frontchannel_logout_uri.as_deref() {
        if !uri.is_empty() {
            validate_logout_uri(uri)?;
        }
    }
    if let Some(uri) = reg.backchannel_logout_uri.as_deref() {
        if !uri.is_empty() {
            validate_logout_uri(uri)?;
        }
    }
    Ok(())
}

/// OIDC Front-Channel Logout §2 / Back-Channel Logout §2.2: logout URIs must
/// be absolute HTTPS URLs (HTTP only for loopback), with no fragment. Reuse the
/// strict `redirect_uri` validator so the scheme/control-character policy stays
/// in one place; logout URIs are fetched/rendered as web URLs, so the
/// private-use native-app schemes that redirect_uri permits are not applicable.
pub(crate) fn validate_logout_uri(uri: &str) -> Result<(), OAuth2Error> {
    validate_redirect_uri(uri)?;
    // `Url::parse` percent-encodes quotes/angle brackets, so the raw value
    // would otherwise be stored verbatim and could surprise consumers that
    // do not serialise through `Url` (e.g. JSON-driven admin UIs).
    if uri.contains(['<', '>', '"', '\'']) {
        return Err(OAuth2Error::invalid_request(
            "logout_uri contains invalid characters",
        ));
    }
    let parsed = url::Url::parse(uri)
        .map_err(|_| OAuth2Error::invalid_request("logout_uri must be an absolute URI"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(OAuth2Error::invalid_request(
            "logout_uri must use http or https",
        ));
    }
    Ok(())
}

pub(crate) fn validate_grant_types(grant_types: &[String]) -> Result<(), OAuth2Error> {
    // Keep registration honest: only allow grant types that the server actually supports.
    // (prevents clients from registering for unsupported grants like implicit).
    const SUPPORTED: [&str; 4] = [
        "authorization_code",
        "client_credentials",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
    ];

    if grant_types.is_empty() {
        return Err(OAuth2Error::invalid_request(
            "grant_types must not be empty",
        ));
    }

    for gt in grant_types {
        if !SUPPORTED.contains(&gt.as_str()) {
            return Err(OAuth2Error::invalid_request(
                "unsupported or disabled grant_type in registration",
            ));
        }
    }

    Ok(())
}

/// Supported `token_endpoint_auth_method` values.
const SUPPORTED_AUTH_METHODS: [&str; 9] = [
    "client_secret_basic",
    "client_secret_post",
    "client_secret_jwt",
    "private_key_jwt",
    "none",
    "tls_client_auth",
    "self_signed_tls_client_auth",
    "tls_client_auth_san_uri",
    "tls_client_auth_san_dns",
];

/// RFC 8705 §2.1.2: auth methods that bind the client to a certificate
/// `subjectAltName` and therefore require a registered `tls_client_auth_san`.
const SAN_AUTH_METHODS: [&str; 2] = ["tls_client_auth_san_uri", "tls_client_auth_san_dns"];

/// `true` if `method` is a supported `token_endpoint_auth_method` (RFC 7591 §2).
pub(crate) fn is_supported_auth_method(method: &str) -> bool {
    SUPPORTED_AUTH_METHODS.contains(&method)
}

/// Methods that authenticate with a stored shared secret.
pub(crate) fn is_secret_auth_method(method: &str) -> bool {
    matches!(
        method,
        "client_secret_basic" | "client_secret_post" | "client_secret_jwt"
    )
}

fn validate_token_endpoint_auth_method(
    method: &str,
    grant_types: &[String],
) -> Result<(), OAuth2Error> {
    if !SUPPORTED_AUTH_METHODS.contains(&method) {
        return Err(OAuth2Error::invalid_request(
            "unsupported token_endpoint_auth_method",
        ));
    }
    // Public clients (`none`) may only use authorization_code (with PKCE).
    if method == "none" {
        let non_pkce: Vec<&str> = grant_types
            .iter()
            .filter(|g| g.as_str() != "authorization_code" && g.as_str() != "refresh_token")
            .map(String::as_str)
            .collect();
        if !non_pkce.is_empty() {
            return Err(OAuth2Error::invalid_request(
                "public clients (token_endpoint_auth_method=none) \
                 may only use authorization_code and refresh_token",
            ));
        }
    }
    // private_key_jwt requires jwks or jwks_uri — validated at a higher level
    Ok(())
}

/// Parse the dynamic-registration enable flag. Defaults to `false` (disabled)
/// for any absent or non-`"true"` value, so open registration is opt-in.
fn parse_registration_enabled(val: Option<&str>) -> bool {
    val.and_then(|v| v.parse::<bool>().ok()).unwrap_or(false)
}

/// Whether the public RFC 7591 `POST /connect/register` endpoint is enabled.
/// Controlled by `OAUTH2_DYNAMIC_REGISTRATION_ENABLED` (trusted env var).
fn dynamic_registration_enabled() -> bool {
    parse_registration_enabled(
        std::env::var("OAUTH2_DYNAMIC_REGISTRATION_ENABLED")
            .ok()
            .as_deref(),
    )
}

/// Scopes that confer elevated authority and must never be self-assigned via
/// the public RFC 7591 registration or RFC 7592 update endpoints. Operators can
/// still grant them deliberately through the admin endpoint.
const PRIVILEGED_SCOPES: &[&str] = &["admin", "write"];

/// True if any space-delimited token in `scope` is a privileged scope
/// (case-insensitive, exact-token match — `"administrator"` does not match).
pub(crate) fn scope_contains_privileged(scope: &str) -> bool {
    scope
        .split_whitespace()
        .any(|s| PRIVILEGED_SCOPES.iter().any(|p| p.eq_ignore_ascii_case(s)))
}

/// Preserve well-formed JSON with wrongly typed fields for RFC 7591 §3.2.2.
/// Try the typed object first so duplicate fields are not silently collapsed.
#[derive(serde::Deserialize)]
#[serde(untagged)]
pub enum RegistrationInput {
    Parsed(Box<ClientRegistration>),
    Invalid(Value),
}

/// Dynamic registration and authenticated updates only, not admin registration.
async fn validate_registration(
    input: RegistrationInput,
    storage: Option<web::Data<DynStorage>>,
    jwks_cache: Option<web::Data<JwksCache>>,
) -> Result<ClientRegistration, OAuth2Error> {
    let mut reg = match input {
        RegistrationInput::Parsed(reg) => *reg,
        RegistrationInput::Invalid(raw) => {
            let bad_redirect = raw.get("redirect_uris").is_some_and(|uris| {
                uris.as_array()
                    .is_none_or(|list| list.is_empty() || list.iter().any(|uri| !uri.is_string()))
            });
            let code = if bad_redirect {
                "invalid_redirect_uri"
            } else {
                "invalid_client_metadata"
            };
            return Err(OAuth2Error::new(
                code,
                Some("Invalid registration metadata"),
            ));
        }
    };
    // Self-service cannot set delegation trust or self-assert attested fields.
    // Apply verified statements before defaults and validate what will be stored.
    reg.allowed_actors = None;
    clear_self_asserted_software_metadata(&mut reg);
    apply_software_statement(
        &mut reg,
        storage.as_ref().map(|d| d.as_ref()),
        jwks_cache.as_ref().map(|d| d.as_ref()),
    )
    .await?;
    normalise_registration(&mut reg);
    let invalid_metadata = |err: OAuth2Error| {
        OAuth2Error::new("invalid_client_metadata", err.error_description.as_deref())
    };
    validate_grant_types(&reg.grant_types).map_err(invalid_metadata)?;
    validate_token_endpoint_auth_method(&reg.token_endpoint_auth_method, &reg.grant_types)
        .map_err(invalid_metadata)?;

    if scope_contains_privileged(&reg.scope) {
        return Err(OAuth2Error::new(
            "invalid_client_metadata",
            Some("requested scope includes a privileged scope that may not be self-registered"),
        ));
    }

    if reg.redirect_uris.is_empty() {
        return Err(OAuth2Error::new(
            "invalid_redirect_uri",
            Some("redirect_uris must not be empty"),
        ));
    }
    for uri in &reg.redirect_uris {
        validate_redirect_uri(uri).map_err(|err| {
            OAuth2Error::new("invalid_redirect_uri", err.error_description.as_deref())
        })?;
    }
    validate_logout_uris(&reg).map_err(invalid_metadata)?;

    // private_key_jwt requires a JWKS or JWKS URI
    if reg.token_endpoint_auth_method == "private_key_jwt"
        && reg.jwks.is_none()
        && reg.jwks_uri.as_deref().is_none_or(str::is_empty)
    {
        return Err(OAuth2Error::new(
            "invalid_client_metadata",
            Some("private_key_jwt requires jwks or jwks_uri"),
        ));
    }

    // jwks and jwks_uri are mutually exclusive (RFC 7591 §2)
    if reg.jwks.is_some() && reg.jwks_uri.as_deref().is_some_and(|u| !u.is_empty()) {
        return Err(OAuth2Error::new(
            "invalid_client_metadata",
            Some("jwks and jwks_uri are mutually exclusive"),
        ));
    }

    validate_san_auth_method(&reg).map_err(invalid_metadata)?;
    Ok(reg)
}

/// RFC 8705 §2.1.2: a client registering for SAN-based mTLS authentication is
/// useless (and unauthenticatable) without the SAN value to compare against,
/// so require it up front rather than failing at the token endpoint.
fn validate_san_auth_method(reg: &ClientRegistration) -> Result<(), OAuth2Error> {
    if SAN_AUTH_METHODS.contains(&reg.token_endpoint_auth_method.as_str())
        && reg
            .tls_client_auth_san
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
    {
        return Err(OAuth2Error::invalid_request(
            "tls_client_auth_san is required for \
             tls_client_auth_san_uri / tls_client_auth_san_dns",
        ));
    }
    Ok(())
}

/// Normalise a `ClientRegistration`, filling in RFC 7591 defaults.
fn normalise_registration(reg: &mut ClientRegistration) {
    if reg.grant_types.is_empty() {
        reg.grant_types = vec!["authorization_code".to_string()];
    }
    if reg.response_types.is_empty() {
        reg.response_types = vec!["code".to_string()];
    }
    if reg.scope.trim().is_empty() {
        reg.scope = "openid".to_string();
    }
}

// ---------------------------------------------------------------------------
// RFC 7591 §2.3 software statements
// ---------------------------------------------------------------------------

fn invalid_software_statement(detail: &str) -> OAuth2Error {
    OAuth2Error::new("invalid_software_statement", Some(detail))
}

/// Phase 7 (agent/A2A OAuth): `software_id` and `software_version` decide
/// whether a client is treated as an AI agent — which selects the `ai_agent`
/// `sub_profile` and the (shorter) AI-agent access-token TTL. A caller who can
/// set them freely could either claim agent status or shed the TTL cap by
/// dropping the `agent:` prefix, so on the self-service paths they are accepted
/// only from a verified `software_statement`. Body-supplied values are cleared
/// before [`apply_software_statement`] merges the attested ones back in.
///
/// The admin registration endpoint is exempt: an operator setting these
/// deliberately is the intended way to register an agent without a statement.
fn clear_self_asserted_software_metadata(reg: &mut ClientRegistration) {
    reg.software_id = None;
    reg.software_version = None;
}

/// RFC 7591 §2.3 — verify `software_statement` and fold its claims into the
/// registration request.
///
/// The statement must be a JWT whose `iss` names an enabled `TrustedIssuer`;
/// the signature is checked against that issuer's published JWKS. Every
/// client-metadata claim the statement carries overrides the corresponding
/// value in the request body, as RFC 7591 §2.3 requires.
async fn apply_software_statement(
    reg: &mut ClientRegistration,
    storage: Option<&DynStorage>,
    jwks_cache: Option<&JwksCache>,
) -> Result<(), OAuth2Error> {
    let statement = match reg.software_statement.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => return Ok(()),
    };

    let storage = storage.ok_or_else(|| {
        OAuth2Error::new(
            "server_error",
            Some("Storage backend not configured; cannot verify software statements"),
        )
    })?;

    let header = jsonwebtoken::decode_header(&statement)
        .map_err(|_| invalid_software_statement("software_statement is not a JWT"))?;
    if !ALLOWED_ALGS.contains(&header.alg) {
        return Err(invalid_software_statement(
            "software_statement uses an unsupported signature algorithm",
        ));
    }

    // `iss` is read from the unverified payload only to select the key; the
    // signature check below is what makes it trustworthy.
    let iss = decode_unverified_iss(&statement)?;
    let trusted = storage
        .get_trusted_issuer(&iss)
        .await?
        .filter(|ti| ti.enabled)
        .ok_or_else(|| {
            invalid_software_statement("software_statement iss is not a trusted issuer")
        })?;

    let cache = jwks_cache.ok_or_else(|| {
        OAuth2Error::new(
            "server_error",
            Some("JWKS cache is not configured; cannot verify software statements"),
        )
    })?;
    let jwks = cache.fetch(trusted.jwks_uri.trim()).await.map_err(|e| {
        invalid_software_statement(&format!(
            "could not fetch the trusted issuer's JWKS: {}",
            e.error_description.as_deref().unwrap_or(&e.error)
        ))
    })?;
    let key = select_key(&jwks, &header).map_err(|e| {
        invalid_software_statement(e.error_description.as_deref().unwrap_or(&e.error))
    })?;

    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[iss.as_str()]);
    // RFC 7591 §2.3 leaves `aud` and `exp` optional; `exp` is still honoured
    // when the statement carries one.
    validation.set_required_spec_claims(&["iss"]);
    validation.validate_aud = false;

    let claims = decode::<Value>(&statement, &key, &validation)
        .map_err(|e| {
            invalid_software_statement(&format!("software_statement validation failed: {e}"))
        })?
        .claims;

    merge_software_statement_claims(reg, &claims);
    Ok(())
}

/// Read the `iss` claim from a JWT payload without verifying the signature.
fn decode_unverified_iss(token: &str) -> Result<String, OAuth2Error> {
    use base64::{engine::general_purpose, Engine as _};
    let payload = token
        .split('.')
        .nth(1)
        .ok_or_else(|| invalid_software_statement("software_statement is not a JWT"))?;
    let bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| invalid_software_statement("software_statement payload is not base64url"))?;
    let claims: Value = serde_json::from_slice(&bytes)
        .map_err(|_| invalid_software_statement("software_statement payload is not JSON"))?;
    claims
        .get("iss")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| invalid_software_statement("software_statement is missing the iss claim"))
}

/// RFC 7591 §2.3: claims present in a verified software statement override the
/// corresponding request-body values. Claims the statement omits are left alone.
fn merge_software_statement_claims(reg: &mut ClientRegistration, claims: &Value) {
    let string_claim = |name: &str| claims.get(name).and_then(Value::as_str).map(str::to_string);
    let string_list = |name: &str| {
        claims.get(name).and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<Vec<String>>()
        })
    };

    if let Some(v) = string_claim("software_id") {
        reg.software_id = Some(v);
    }
    if let Some(v) = string_claim("software_version") {
        reg.software_version = Some(v);
    }
    if let Some(v) = string_claim("client_name") {
        reg.client_name = v;
    }
    if let Some(v) = string_list("redirect_uris") {
        reg.redirect_uris = v;
    }
    if let Some(v) = string_list("grant_types") {
        reg.grant_types = v;
    }
    if let Some(v) = string_claim("scope") {
        reg.scope = v;
    }
    if let Some(v) = string_claim("token_endpoint_auth_method") {
        reg.token_endpoint_auth_method = v;
    }
    // `jwks` and `jwks_uri` stay mutually exclusive (RFC 7591 §2): whichever
    // the statement asserts replaces both request-body values.
    if let Some(v) = claims.get("jwks") {
        reg.jwks = Some(v.clone());
        reg.jwks_uri = None;
    } else if let Some(v) = string_claim("jwks_uri") {
        reg.jwks_uri = Some(v);
        reg.jwks = None;
    }
}

// ---------------------------------------------------------------------------
// Admin registration endpoint (legacy, unchanged API contract)
// ---------------------------------------------------------------------------

/// Register a new OAuth2 client (admin endpoint — `POST /admin/clients/register`).
pub async fn register_client(
    mut registration: web::Json<ClientRegistration>,
    client_actor: web::Data<Addr<ClientActor>>,
    storage: Option<web::Data<DynStorage>>,
    jwks_cache: Option<web::Data<JwksCache>>,
) -> Result<HttpResponse, OAuth2Error> {
    // RFC 7591 §2.3: a verified software statement overrides the request body,
    // so apply it before any validation runs.
    apply_software_statement(
        &mut registration,
        storage.as_ref().map(|d| d.as_ref()),
        jwks_cache.as_ref().map(|d| d.as_ref()),
    )
    .await?;

    let reg: &ClientRegistration = &registration;
    validate_grant_types(&reg.grant_types)?;
    validate_token_endpoint_auth_method(&reg.token_endpoint_auth_method, &reg.grant_types)?;

    if reg.redirect_uris.is_empty() {
        return Err(OAuth2Error::invalid_request(
            "redirect_uris must not be empty",
        ));
    }
    for uri in &reg.redirect_uris {
        validate_redirect_uri(uri)?;
    }
    validate_logout_uris(reg)?;

    if reg.scope.trim().is_empty() {
        return Err(OAuth2Error::invalid_request("scope must not be empty"));
    }

    validate_san_auth_method(reg)?;

    let client = client_actor
        .send(RegisterClient {
            registration: registration.into_inner(),
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    let credentials = ClientCredentials {
        client_id: client.client_id,
        client_secret: client.client_secret,
    };

    Ok(HttpResponse::Created().json(credentials))
}

// ---------------------------------------------------------------------------
// RFC 7591 Dynamic Client Registration
// ---------------------------------------------------------------------------

/// `POST /connect/register` — RFC 7591 §3.1 client registration.
pub async fn dynamic_register(
    input: web::Json<RegistrationInput>,
    client_actor: web::Data<Addr<ClientActor>>,
    oidc_config: web::Data<OidcConfig>,
    storage: Option<web::Data<DynStorage>>,
    jwks_cache: Option<web::Data<JwksCache>>,
) -> Result<HttpResponse, OAuth2Error> {
    if !dynamic_registration_enabled() {
        return Err(OAuth2Error::access_denied(
            "Dynamic client registration is disabled",
        ));
    }
    let registration = validate_registration(input.into_inner(), storage, jwks_cache).await?;

    let client = client_actor
        .send(RegisterClient {
            registration,
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    let resp = ClientRegistrationResponse::from_client(&client, &oidc_config.issuer);
    Ok(HttpResponse::Created().json(resp))
}

// ---------------------------------------------------------------------------
// RFC 7592 Client Configuration Endpoint (read / update / delete)
// ---------------------------------------------------------------------------

enum RegistrationAuthError {
    Unauthorized(Box<HttpResponse>),
    Other(OAuth2Error),
}

fn registration_unauthorized_response(
    req: &HttpRequest,
    error_param: Option<&str>,
    err: OAuth2Error,
) -> RegistrationAuthError {
    let issuer = req
        .app_data::<web::Data<OidcConfig>>()
        .map(|oidc| oidc.issuer.as_str());
    let challenge =
        crate::security::bearer_challenge::bearer_challenge_optional(issuer, error_param);
    RegistrationAuthError::Unauthorized(Box::new(
        HttpResponse::Unauthorized()
            .insert_header(("WWW-Authenticate", challenge))
            .json(err),
    ))
}

/// Extract and validate the `Bearer <registration_access_token>` from
/// the request, returning the `Client` it belongs to.
async fn authenticate_registration_token(
    req: &HttpRequest,
    client_id: &str,
    client_actor: &Addr<ClientActor>,
) -> Result<oauth2_core::Client, RegistrationAuthError> {
    let token = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            registration_unauthorized_response(
                req,
                None,
                OAuth2Error::invalid_client("Missing registration_access_token"),
            )
        })?;

    let client = match client_actor
        .send(GetClient {
            client_id: client_id.to_string(),
            span: tracing::Span::current(),
        })
        .await
    {
        Ok(Ok(client)) => client,
        Ok(Err(err)) if err.error == "invalid_client" => {
            return Err(registration_unauthorized_response(
                req,
                Some("invalid_token"),
                err,
            ));
        }
        Ok(Err(err)) => return Err(RegistrationAuthError::Other(err)),
        Err(e) => {
            return Err(RegistrationAuthError::Other(OAuth2Error::new(
                "server_error",
                Some(&e.to_string()),
            )));
        }
    };

    if client.registration_access_token.is_empty() {
        return Err(registration_unauthorized_response(
            req,
            Some("invalid_token"),
            OAuth2Error::invalid_client("Client has no registration_access_token"),
        ));
    }

    // Constant-time comparison against the stored verifier; a legacy
    // plaintext value never matches.
    if !oauth2_core::at_rest::verify_bearer(token, &client.registration_access_token) {
        return Err(registration_unauthorized_response(
            req,
            Some("invalid_token"),
            OAuth2Error::invalid_client("Invalid registration_access_token"),
        ));
    }

    Ok(client)
}

/// `GET /connect/register/{client_id}` — RFC 7592 §2.1 read client configuration.
pub async fn read_client_configuration(
    req: HttpRequest,
    path: web::Path<String>,
    client_actor: web::Data<Addr<ClientActor>>,
    oidc_config: web::Data<OidcConfig>,
) -> Result<HttpResponse, OAuth2Error> {
    let client_id = path.into_inner();
    let client = match authenticate_registration_token(&req, &client_id, &client_actor).await {
        Ok(c) => c,
        Err(RegistrationAuthError::Unauthorized(resp)) => return Ok(*resp),
        Err(RegistrationAuthError::Other(err)) => return Err(err),
    };

    let mut resp = ClientRegistrationResponse::from_client(&client, &oidc_config.issuer);
    resp.registration_access_token = presented_registration_token(&req);
    Ok(HttpResponse::Ok().json(resp))
}

/// The bearer the caller just authenticated with (the stored value is only a
/// verifier, so RFC 7592 responses echo what was presented).
fn presented_registration_token(req: &HttpRequest) -> String {
    req.headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// `PUT /connect/register/{client_id}` — RFC 7592 §2.2 update client.
pub async fn update_client_configuration(
    req: HttpRequest,
    path: web::Path<String>,
    input: web::Json<RegistrationInput>,
    client_actor: web::Data<Addr<ClientActor>>,
    oidc_config: web::Data<OidcConfig>,
    storage: Option<web::Data<DynStorage>>,
    jwks_cache: Option<web::Data<JwksCache>>,
) -> Result<HttpResponse, OAuth2Error> {
    let client_id = path.into_inner();
    let mut client = match authenticate_registration_token(&req, &client_id, &client_actor).await {
        Ok(c) => c,
        Err(RegistrationAuthError::Unauthorized(resp)) => return Ok(*resp),
        Err(RegistrationAuthError::Other(err)) => return Err(err),
    };

    let body = validate_registration(input.into_inner(), storage, jwks_cache).await?;

    // Apply updated fields
    client.name = body.client_name.clone();
    client.redirect_uris = serde_json::to_string(&body.redirect_uris).unwrap_or_default();
    client.grant_types = serde_json::to_string(&body.grant_types).unwrap_or_default();
    client.scope = body.scope.clone();
    client.token_endpoint_auth_method = body.token_endpoint_auth_method.clone();
    // Never leave a secret-based client with an empty secret (it is returned
    // in the response below, as for any confidential client). This generated
    // value is persisted through the actor's explicit rotation path.
    let new_client_secret = if is_secret_auth_method(&client.token_endpoint_auth_method)
        && client.client_secret.is_empty()
    {
        let secret = uuid::Uuid::new_v4().to_string().replace('-', "");
        client.client_secret = secret.clone();
        Some(secret)
    } else {
        None
    };
    client.response_types = serde_json::to_string(&body.response_types).unwrap_or_default();
    client.contacts = serde_json::to_string(&body.contacts).unwrap_or_default();
    client.logo_uri = body.logo_uri.clone().unwrap_or_default();
    client.client_uri = body.client_uri.clone().unwrap_or_default();
    client.policy_uri = body.policy_uri.clone().unwrap_or_default();
    client.tos_uri = body.tos_uri.clone().unwrap_or_default();
    client.jwks = body
        .jwks
        .as_ref()
        .map(|v| serde_json::to_string(v).unwrap_or_default())
        .unwrap_or_default();
    client.jwks_uri = body.jwks_uri.clone().unwrap_or_default();
    client.backchannel_logout_uri = body.backchannel_logout_uri.clone().unwrap_or_default();
    client.backchannel_logout_session_required =
        body.backchannel_logout_session_required.unwrap_or(false);
    client.frontchannel_logout_uri = body.frontchannel_logout_uri.clone().unwrap_or_default();
    client.frontchannel_logout_session_required =
        body.frontchannel_logout_session_required.unwrap_or(false);
    client.post_logout_redirect_uris = body
        .post_logout_redirect_uris
        .as_ref()
        .map(|v| serde_json::to_string(v).unwrap_or_default())
        .unwrap_or_default();
    client.tls_client_certificate_subject_dn = body
        .tls_client_certificate_subject_dn
        .clone()
        .unwrap_or_default();
    client.tls_client_auth_san = body.tls_client_auth_san.clone().unwrap_or_default();
    // Only a verified software statement can reach these (the body copies were
    // cleared above), and an update that carries no statement must leave the
    // stored values alone — silently wiping `software_id` would drop a client
    // out of AI-agent status and out from under the agent TTL cap.
    if let Some(id) = body.software_id.clone() {
        client.software_id = id;
    }
    if let Some(version) = body.software_version.clone() {
        client.software_version = version;
    }
    client.updated_at = chrono::Utc::now();

    let updated = match resolve_update_client_result(
        &req,
        client_actor
            .send(UpdateClient {
                client,
                new_client_secret: new_client_secret.clone(),
                span: tracing::Span::current(),
            })
            .await,
    ) {
        Ok(updated) => updated,
        Err(RegistrationAuthError::Unauthorized(resp)) => return Ok(*resp),
        Err(RegistrationAuthError::Other(err)) => return Err(err),
    };

    let mut resp = ClientRegistrationResponse::from_client(&updated, &oidc_config.issuer);
    // The stored record holds a verifier (protected at rest), not a usable
    // secret. Echo the freshly generated raw value once, exactly as on
    // creation/regeneration.
    if let Some(secret) = new_client_secret {
        resp.client_secret = Some(secret);
    }
    resp.registration_access_token = presented_registration_token(&req);
    Ok(HttpResponse::Ok().json(resp))
}

fn resolve_update_client_result(
    req: &HttpRequest,
    res: Result<Result<oauth2_core::Client, OAuth2Error>, actix::MailboxError>,
) -> Result<oauth2_core::Client, RegistrationAuthError> {
    match res {
        Ok(Ok(updated)) => Ok(updated),
        Ok(Err(err)) if err.error == "invalid_client" => Err(registration_unauthorized_response(
            req,
            Some("invalid_token"),
            err,
        )),
        Ok(Err(err)) => Err(RegistrationAuthError::Other(err)),
        Err(e) => Err(RegistrationAuthError::Other(OAuth2Error::new(
            "server_error",
            Some(&e.to_string()),
        ))),
    }
}

/// `DELETE /connect/register/{client_id}` — RFC 7592 §2.3 delete client.
pub async fn delete_client_configuration(
    req: HttpRequest,
    path: web::Path<String>,
    client_actor: web::Data<Addr<ClientActor>>,
) -> Result<HttpResponse, OAuth2Error> {
    let client_id = path.into_inner();
    let _client = match authenticate_registration_token(&req, &client_id, &client_actor).await {
        Ok(c) => c,
        Err(RegistrationAuthError::Unauthorized(resp)) => return Ok(*resp),
        Err(RegistrationAuthError::Other(err)) => return Err(err),
    };

    client_actor
        .send(DeleteClient {
            client_id,
            span: tracing::Span::current(),
        })
        .await
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))??;

    Ok(HttpResponse::NoContent().finish())
}

#[cfg(test)]
mod registration_security_tests {
    use super::*;

    #[test]
    fn registration_disabled_by_default() {
        assert!(!parse_registration_enabled(None));
    }

    #[test]
    fn registration_enabled_only_for_true() {
        assert!(parse_registration_enabled(Some("true")));
        assert!(!parse_registration_enabled(Some("false")));
        assert!(!parse_registration_enabled(Some("1")));
        assert!(!parse_registration_enabled(Some("garbage")));
    }

    #[test]
    fn rejects_privileged_scopes() {
        assert!(scope_contains_privileged("openid admin"));
        assert!(scope_contains_privileged("write"));
        assert!(scope_contains_privileged("ADMIN")); // case-insensitive
    }

    #[test]
    fn allows_normal_scopes() {
        assert!(!scope_contains_privileged("openid profile email read"));
        assert!(!scope_contains_privileged("")); // empty handled elsewhere
        assert!(!scope_contains_privileged("administrator")); // not an exact token match
    }
}

#[cfg(test)]
mod redirect_uri_validation_tests {
    use super::{validate_logout_uri, validate_redirect_uri};

    fn rejected(uri: &str) {
        assert!(
            validate_redirect_uri(uri).is_err(),
            "expected redirect_uri to be rejected: {uri:?}"
        );
    }

    fn accepted(uri: &str) {
        assert!(
            validate_redirect_uri(uri).is_ok(),
            "expected redirect_uri to be accepted: {uri:?}"
        );
    }

    #[test]
    fn rejects_dangerous_schemes() {
        for uri in [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "vbscript:msgbox(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "blob:https://app.example/uuid",
            "about:blank",
            "javascript://app.example/%0aalert(1)",
        ] {
            rejected(uri);
        }
    }

    #[test]
    fn rejects_obfuscated_schemes_with_controls_or_whitespace() {
        for uri in [
            "java\tscript:alert(1)",
            " javascript:alert(1)",
            "java\nscript:alert(1)",
            "java\rscript:alert(1)",
            "javascript\u{0000}:alert(1)",
            "javascript:\u{007f}alert(1)",
            "java script:alert(1)",
        ] {
            rejected(uri);
        }
    }

    #[test]
    fn rejects_controls_and_whitespace_anywhere() {
        for uri in [
            "https://app.example/cb\t",
            "https://app.example/cb ",
            "https://app.example/cb\u{0000}",
            "https://app.example/cb\u{007f}",
            "https://app.example/\tcb",
            "https://app.example/c b",
            "https://app.example/cb\nextra",
            "https://app.example/cb\rextra",
        ] {
            rejected(uri);
        }
    }

    #[test]
    fn rejects_non_canonical_uris() {
        // url::Url normalises these, but the raw string is stored and later
        // matched exactly, so accepting them would be misleading.
        for uri in ["https:app.example/cb", "https:\\\\app.example\\cb"] {
            rejected(uri);
        }
    }

    #[test]
    fn rejects_non_absolute_or_fragmented_uris() {
        for uri in [
            "/callback",
            "app.example/cb",
            "not a uri",
            "https://app.example/cb#frag",
            "",
        ] {
            rejected(uri);
        }
    }

    #[test]
    fn rejects_non_loopback_http() {
        for uri in [
            "http://evil.example/cb",
            "http://192.168.1.10/cb",
            "http://[::2]/cb",
            "http://user@localhost.example/cb",
        ] {
            rejected(uri);
        }
    }

    #[test]
    fn accepts_private_use_reverse_dns_schemes() {
        // RFC 8252 §7.1: native apps claim reverse-domain custom schemes.
        // The repo's compliance suite registers `com.example.app://…`.
        for uri in [
            "com.example.app://oauth/callback",
            "io.example.app:/callback",
        ] {
            accepted(uri);
        }
    }

    #[test]
    fn accepts_https_and_loopback_http() {
        for uri in [
            "https://app.example/cb",
            "http://localhost:3000/callback",
            "http://127.0.0.1/cb",
            "http://127.42.1.5/cb",
            "http://[::1]:8080/cb",
            "http://[0:0:0:0:0:0:0:1]/cb",
        ] {
            accepted(uri);
        }
    }

    async fn reg_with_logout_uris(
        front: Option<&str>,
        back: Option<&str>,
    ) -> Result<oauth2_core::ClientRegistration, oauth2_core::OAuth2Error> {
        let mut value = serde_json::json!({
            "client_name": "rp",
            "redirect_uris": ["https://rp.example/cb"],
            "grant_types": ["authorization_code"],
            "scope": "openid",
            "token_endpoint_auth_method": "client_secret_basic",
        });
        if let Some(front) = front {
            value["frontchannel_logout_uri"] = serde_json::json!(front);
        }
        if let Some(back) = back {
            value["backchannel_logout_uri"] = serde_json::json!(back);
        }
        let input = serde_json::from_value(value).expect("valid registration fixture");
        super::validate_registration(input, None, None).await
    }

    #[actix_web::test]
    async fn registration_rejects_unsafe_logout_uris() {
        for bad in [
            "javascript:alert(document.domain)//",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "http://evil.example/logout",
            "https://rp.example/logout#frag",
            "https://rp.example/logout\"><script>alert(1)</script>",
            "https:rp.example/logout",
        ] {
            assert!(
                reg_with_logout_uris(Some(bad), None).await.is_err(),
                "frontchannel_logout_uri must be rejected: {bad:?}"
            );
            assert!(
                reg_with_logout_uris(None, Some(bad)).await.is_err(),
                "backchannel_logout_uri must be rejected: {bad:?}"
            );
        }
    }

    #[actix_web::test]
    async fn registration_accepts_valid_logout_uris() {
        for good in [
            "https://rp.example/frontchannel",
            "http://localhost:3000/frontchannel",
            "http://127.0.0.1:8080/backchannel",
        ] {
            assert!(
                validate_logout_uri(good).is_ok(),
                "logout URI must be accepted: {good:?}"
            );
        }
        assert!(reg_with_logout_uris(None, None).await.is_ok());
    }

    #[test]
    fn update_client_invalid_client_emits_rfc9728_bearer_challenge() {
        let oidc = super::OidcConfig {
            issuer: "https://auth.example.test".to_string(),
            jwt_secret: "test-secret".to_string(),
            id_token_alg: "HS256".to_string(),
            id_token_kid: None,
            id_token_private_key_pem: None,
        };
        let req = actix_web::test::TestRequest::put()
            .uri("/connect/register/c1")
            .insert_header(("Host", "attacker.example"))
            .app_data(actix_web::web::Data::new(oidc))
            .to_http_request();

        match super::resolve_update_client_result(
            &req,
            Ok(Err(super::OAuth2Error::invalid_client("Client not found"))),
        ) {
            Err(super::RegistrationAuthError::Unauthorized(resp)) => {
                assert_eq!(resp.status(), actix_web::http::StatusCode::UNAUTHORIZED);
                let header = resp
                    .headers()
                    .get("www-authenticate")
                    .expect("WWW-Authenticate header must be present")
                    .to_str()
                    .expect("ASCII header");
                assert!(header.starts_with("Bearer "), "got: {header}");
                assert!(
                    header.contains(
                        "resource_metadata=\"https://auth.example.test/.well-known/oauth-protected-resource\""
                    ),
                    "got: {header}"
                );
                assert!(header.contains("error=\"invalid_token\""), "got: {header}");
                assert!(!header.contains("attacker.example"), "got: {header}");
            }
            Err(super::RegistrationAuthError::Other(err)) => {
                panic!("expected Unauthorized response, got Other({err:?})")
            }
            Ok(_) => panic!("expected Unauthorized response, got Ok"),
        }
    }
}
