//! Wave 4 OAuth2/OIDC compliance tests.
//!
//! Covers: DPoP (RFC 9449), mTLS (RFC 8705), Token Exchange (RFC 8693),
//! RAR (RFC 9396), Step-Up Auth (RFC 9470), Protected Resource Metadata (RFC 9728),
//! Token Status List (draft), OIDC Claims Request (OIDC Core §5.5).
//!
//! These tests verify that the discovery document and new well-known endpoints
//! advertise the correct Wave 4 capabilities.

use actix::Actor;
use actix_web::{test, web, App};
use serde_json::Value;

use oauth2_actix::actors::TokenActorPool;
use oauth2_actix::handlers::wellknown::OidcConfig;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn oidc_config() -> OidcConfig {
    OidcConfig {
        issuer: "https://auth.example.test".to_string(),
        jwt_secret: "test_jwt_secret".to_string(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    }
}

macro_rules! discovery_app {
    ($oidc_config:expr) => {
        test::init_service(
            App::new().app_data(web::Data::new($oidc_config)).service(
                web::scope("/.well-known")
                    .route(
                        "/openid-configuration",
                        web::get().to(oauth2_actix::handlers::wellknown::openid_configuration),
                    )
                    .route(
                        "/oauth-protected-resource",
                        web::get()
                            .to(oauth2_actix::handlers::wellknown::protected_resource_metadata),
                    )
                    .route(
                        "/oauth-authorization-server/status",
                        web::get().to(oauth2_actix::handlers::wellknown::token_status_list),
                    ),
            ),
        )
        .await
    };
}

async fn discovery_body(oidc_config: OidcConfig) -> Value {
    let app = discovery_app!(oidc_config);
    let req = test::TestRequest::get()
        .uri("/.well-known/openid-configuration")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200, "discovery endpoint must return 200");
    test::read_body_json(resp).await
}

// ---------------------------------------------------------------------------
// 4.1 DPoP — RFC 9449
// ---------------------------------------------------------------------------

/// RFC 9449 §5: Discovery document MUST advertise `dpop_signing_alg_values_supported`.
///
/// @rfc 9449
/// @section 5
/// @requirement Discovery metadata must advertise `dpop_signing_alg_values_supported`.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/rfc9449#section-5
#[actix_web::test]
async fn wave4_rfc9449_dpop_signing_alg_values_supported_advertised() {
    let body = discovery_body(oidc_config()).await;
    let algs = body["dpop_signing_alg_values_supported"]
        .as_array()
        .expect("dpop_signing_alg_values_supported must be an array");
    assert!(
        !algs.is_empty(),
        "dpop_signing_alg_values_supported must not be empty"
    );
    // ES256 is required by RFC 9449 §5
    assert!(
        algs.iter().any(|v| v.as_str() == Some("ES256")),
        "ES256 must be advertised in dpop_signing_alg_values_supported"
    );
}

// ---------------------------------------------------------------------------
// 4.2 mTLS — RFC 8705
// ---------------------------------------------------------------------------

/// RFC 8705 §3: Discovery document MUST advertise
/// `tls_client_certificate_bound_access_tokens: true`.
///
/// @rfc 8705
/// @section 3
/// @requirement Discovery metadata must advertise `tls_client_certificate_bound_access_tokens: true`.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/rfc8705#section-3
#[actix_web::test]
async fn wave4_rfc8705_mtls_advertised_in_discovery() {
    let body = discovery_body(oidc_config()).await;
    assert_eq!(
        body["tls_client_certificate_bound_access_tokens"].as_bool(),
        Some(true),
        "tls_client_certificate_bound_access_tokens must be true"
    );
}

// ---------------------------------------------------------------------------
// 4.3 Token Exchange — RFC 8693
// ---------------------------------------------------------------------------

/// RFC 8693 §2.1: Token Exchange grant type MUST appear in
/// `grant_types_supported`.
///
/// @rfc 8693
/// @section 2.1
/// @requirement Discovery metadata must include `urn:ietf:params:oauth:grant-type:token-exchange` in grant_types_supported.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/rfc8693#section-2.1
#[actix_web::test]
async fn wave4_rfc8693_token_exchange_grant_type_in_discovery() {
    let body = discovery_body(oidc_config()).await;
    let grants = body["grant_types_supported"]
        .as_array()
        .expect("grant_types_supported must be an array");
    assert!(
        grants
            .iter()
            .any(|v| v.as_str() == Some("urn:ietf:params:oauth:grant-type:token-exchange")),
        "urn:ietf:params:oauth:grant-type:token-exchange must appear in grant_types_supported"
    );
}

// ---------------------------------------------------------------------------
// 4.4 RAR — RFC 9396
// ---------------------------------------------------------------------------

/// RFC 9396 §7: Discovery document MUST advertise
/// `authorization_details_types_supported`.
///
/// @rfc 9396
/// @section 7
/// @requirement Discovery metadata must advertise `authorization_details_types_supported`.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/rfc9396#section-7
#[actix_web::test]
async fn wave4_rfc9396_rar_advertised_in_discovery() {
    let body = discovery_body(oidc_config()).await;
    let types = body["authorization_details_types_supported"]
        .as_array()
        .expect("authorization_details_types_supported must be an array");
    assert!(
        !types.is_empty(),
        "authorization_details_types_supported must not be empty"
    );
}

// ---------------------------------------------------------------------------
// 4.5 Step-Up Authentication — RFC 9470
// ---------------------------------------------------------------------------

/// RFC 9470 §4: Discovery document MUST advertise `acr_values_supported`.
///
/// @rfc 9470
/// @section 4
/// @requirement Discovery metadata must advertise `acr_values_supported`.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/rfc9470#section-4
#[actix_web::test]
async fn wave4_rfc9470_acr_values_supported_advertised() {
    let body = discovery_body(oidc_config()).await;
    let values = body["acr_values_supported"]
        .as_array()
        .expect("acr_values_supported must be an array");
    assert!(!values.is_empty(), "acr_values_supported must not be empty");
}

// ---------------------------------------------------------------------------
// 4.6 Protected Resource Metadata — RFC 9728
// ---------------------------------------------------------------------------

/// RFC 9728 §3: GET /.well-known/oauth-protected-resource MUST return 200.
///
/// @rfc 9728
/// @section 3
/// @requirement /.well-known/oauth-protected-resource must return 200.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/rfc9728#section-3
#[actix_web::test]
async fn wave4_rfc9728_protected_resource_metadata_returns_200() {
    let app = discovery_app!(oidc_config());
    let req = test::TestRequest::get()
        .uri("/.well-known/oauth-protected-resource")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status(),
        200,
        "/.well-known/oauth-protected-resource must return 200"
    );
}

/// RFC 9728 §3: Protected resource metadata MUST include a `resource` field.
///
/// @rfc 9728
/// @section 3
/// @requirement Protected resource metadata must include a `resource` field.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/rfc9728#section-3
#[actix_web::test]
async fn wave4_rfc9728_protected_resource_metadata_has_resource_field() {
    let app = discovery_app!(oidc_config());
    let req = test::TestRequest::get()
        .uri("/.well-known/oauth-protected-resource")
        .to_request();
    let resp = test::call_service(&app, req).await;
    let body: Value = test::read_body_json(resp).await;
    assert!(
        body["resource"].as_str().is_some(),
        "protected resource metadata must include a `resource` field"
    );
}

/// RFC 9728 §3: Protected resource metadata MUST include
/// `authorization_servers`.
///
/// @rfc 9728
/// @section 3
/// @requirement Protected resource metadata must include an `authorization_servers` array.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/rfc9728#section-3
#[actix_web::test]
async fn wave4_rfc9728_protected_resource_metadata_has_authorization_servers() {
    let app = discovery_app!(oidc_config());
    let req = test::TestRequest::get()
        .uri("/.well-known/oauth-protected-resource")
        .to_request();
    let resp = test::call_service(&app, req).await;
    let body: Value = test::read_body_json(resp).await;
    let servers = body["authorization_servers"]
        .as_array()
        .expect("protected resource metadata must include authorization_servers");
    assert!(
        !servers.is_empty(),
        "authorization_servers must not be empty"
    );
}

// ---------------------------------------------------------------------------
// 4.7 Token Status List — draft-ietf-oauth-status-list
// ---------------------------------------------------------------------------

/// Token Status List: GET /.well-known/oauth-authorization-server/status MUST
/// return 200.
///
/// @rfc draft-ietf-oauth-status-list
/// @section 5
/// @requirement Token Status List discovery endpoint must return 200.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list
#[actix_web::test]
async fn wave4_token_status_list_returns_200() {
    let app = discovery_app!(oidc_config());
    let req = test::TestRequest::get()
        .uri("/.well-known/oauth-authorization-server/status")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status(),
        200,
        "/.well-known/oauth-authorization-server/status must return 200"
    );
}

/// Token Status List: Response must be valid JSON.
///
/// @rfc draft-ietf-oauth-status-list
/// @section 5
/// @requirement Token Status List response must be valid JSON.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list
#[actix_web::test]
async fn wave4_token_status_list_returns_valid_json() {
    let app = discovery_app!(oidc_config());
    let req = test::TestRequest::get()
        .uri("/.well-known/oauth-authorization-server/status")
        .to_request();
    let resp = test::call_service(&app, req).await;
    let _body: Value = test::read_body_json(resp).await;
    // If we get here without panic, the response body is valid JSON.
}

// ---------------------------------------------------------------------------
// 4.8 OIDC Claims Request — OIDC Core §5.5
// ---------------------------------------------------------------------------

/// OIDC Core §5.5: Discovery document MUST include `acr` and `auth_time` in
/// `claims_supported` to advertise support for Claims Request parameter.
///
/// @rfc oidc-core-1.0
/// @section 5.5
/// @requirement Discovery `claims_supported` must advertise `acr` and `auth_time` to indicate Claims Request support.
/// @level MUST
/// @url https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter
#[actix_web::test]
async fn wave4_oidc_claims_request_acr_auth_time_in_claims_supported() {
    let body = discovery_body(oidc_config()).await;
    let claims = body["claims_supported"]
        .as_array()
        .expect("claims_supported must be an array");
    let claim_strs: Vec<&str> = claims.iter().filter_map(|v| v.as_str()).collect();

    assert!(
        claim_strs.contains(&"acr"),
        "claims_supported must include `acr` for Claims Request support"
    );
    assert!(
        claim_strs.contains(&"auth_time"),
        "claims_supported must include `auth_time` for Claims Request support"
    );
    assert!(
        claim_strs.contains(&"amr"),
        "claims_supported must include `amr` for Claims Request support"
    );
}

// ---------------------------------------------------------------------------
// RFC 9728 §5.1 — resource_metadata in the WWW-Authenticate challenge
// ---------------------------------------------------------------------------

async fn token_pool(config: &OidcConfig) -> TokenActorPool {
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("create storage");
    storage.init().await.expect("init storage");
    let actor = oauth2_actix::actors::TokenActor::new(
        storage,
        config.jwt_secret.clone(),
        config.issuer.clone(),
    )
    .start();
    TokenActorPool::new(vec![actor])
}

macro_rules! userinfo_app {
    ($pool:expr, $config:expr) => {
        test::init_service(
            App::new()
                .app_data(web::Data::new($pool))
                .app_data(web::Data::new($config))
                .service(web::scope("/oauth").route(
                    "/userinfo",
                    web::get().to(oauth2_actix::handlers::wellknown::userinfo),
                )),
        )
        .await
    };
}

fn assert_resource_metadata_challenge(value: &str, issuer: &str) {
    assert!(
        value.starts_with("Bearer"),
        "WWW-Authenticate must use the Bearer scheme, got: {value}"
    );
    let expected = format!(
        "resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
        issuer.trim_end_matches('/')
    );
    assert!(
        value.contains(&expected),
        "WWW-Authenticate must carry {expected}, got: {value}"
    );
}

/// RFC 9728 §5.1: A 401 from a protected resource must point the client at
/// its Protected Resource Metadata document via `resource_metadata`.
///
/// @rfc 9728
/// @section 5.1
/// @requirement 401 challenges include resource_metadata built from the issuer.
/// @level MUST
/// @url https://datatracker.ietf.org/doc/html/rfc9728#section-5.1
#[actix_web::test]
async fn wave4_rfc9728_missing_token_challenge_has_resource_metadata() {
    let config = oidc_config();
    let app = userinfo_app!(token_pool(&config).await, config.clone());
    let resp = test::call_service(
        &app,
        test::TestRequest::get().uri("/oauth/userinfo").to_request(),
    )
    .await;
    assert_eq!(resp.status(), 401);
    let value = resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header must be present")
        .to_str()
        .expect("header must be ASCII");
    assert_resource_metadata_challenge(value, &config.issuer);
}

/// RFC 9728 §5.1 + RFC 6750 §3.1: an invalid token keeps `error=invalid_token`
/// in the challenge while adding `resource_metadata`.
///
/// @rfc 9728
/// @section 5.1
#[actix_web::test]
async fn wave4_rfc9728_invalid_token_challenge_has_resource_metadata() {
    let config = oidc_config();
    let app = userinfo_app!(token_pool(&config).await, config.clone());
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/oauth/userinfo")
            .insert_header(("Authorization", "Bearer not-a-real-token"))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 401);
    let value = resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header must be present")
        .to_str()
        .expect("header must be ASCII");
    assert_resource_metadata_challenge(value, &config.issuer);
    assert!(
        value.contains("error=\"invalid_token\""),
        "invalid-token challenge must keep error=invalid_token, got: {value}"
    );
}

/// RFC 9728 §5.1: the challenge URL comes from the configured issuer, never
/// from the request's Host header.
#[actix_web::test]
async fn wave4_rfc9728_challenge_ignores_request_host() {
    let config = oidc_config();
    let app = userinfo_app!(token_pool(&config).await, config.clone());
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/oauth/userinfo")
            .insert_header(("Host", "attacker.example"))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 401);
    let value = resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header must be present")
        .to_str()
        .expect("header must be ASCII");
    assert_resource_metadata_challenge(value, &config.issuer);
    assert!(
        !value.contains("attacker.example"),
        "challenge must not use the request Host header, got: {value}"
    );
}

#[actix_web::test]
async fn wave4_rfc9728_events_ingest_challenges_have_resource_metadata() {
    let oidc = oidc_config();
    let mut cfg = oauth2_config::Config::default();
    cfg.events.public_ingest = false;
    cfg.events.ingest_bearer_token = Some("expected-events-token".to_string());

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(oidc.clone()))
            .app_data(web::Data::new(
                oauth2_actix::handlers::events::IdempotencyStore::new(
                    std::time::Duration::from_secs(60),
                ),
            ))
            .app_data(web::Data::new(cfg))
            .service(web::scope("/events").route(
                "/ingest",
                web::post().to(oauth2_actix::handlers::events::ingest),
            )),
    )
    .await;

    let event = oauth2_events::AuthEvent::new(
        oauth2_events::EventType::TokenCreated,
        oauth2_events::EventSeverity::Info,
        Some("user_123".to_string()),
        Some("client_events".to_string()),
    );
    let envelope = oauth2_events::EventEnvelope::from_current_span(event, "compliance_wave4");

    // Missing Bearer token: resource_metadata present, error param omitted.
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/events/ingest")
            .insert_header(("Host", "attacker.example"))
            .set_json(&envelope)
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 401);
    let value = resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header must be present")
        .to_str()
        .expect("header must be ASCII");
    assert_resource_metadata_challenge(value, &oidc.issuer);
    assert!(
        !value.contains("error="),
        "missing-token challenge must omit error, got: {value}"
    );
    assert!(!value.contains("attacker.example"));

    // Invalid Bearer token: error="invalid_token" + resource_metadata.
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/events/ingest")
            .insert_header(("Authorization", "Bearer wrong-events-token"))
            .set_json(&envelope)
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 401);
    let value = resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header must be present")
        .to_str()
        .expect("header must be ASCII");
    assert_resource_metadata_challenge(value, &oidc.issuer);
    assert!(value.contains("error=\"invalid_token\""), "got: {value}");
}

#[actix_web::test]
async fn wave4_rfc9728_admin_guard_invalid_bearer_has_resource_metadata() {
    let oidc = oidc_config();
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("create storage");
    storage.init().await.expect("init storage");
    let dyn_storage: oauth2_ports::storage::DynStorage = storage;

    let session_key = actix_web::cookie::Key::generate();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(oidc.clone()))
            .app_data(web::Data::new(dyn_storage))
            .wrap(actix_session::SessionMiddleware::new(
                actix_session::storage::CookieSessionStore::default(),
                session_key,
            ))
            .service(
                web::scope("/admin")
                    .wrap(oauth2_actix::middleware::admin_guard::AdminGuard)
                    .route(
                        "/ping",
                        web::get().to(|| async { actix_web::HttpResponse::Ok().finish() }),
                    ),
            ),
    )
    .await;

    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/admin/ping")
            .insert_header(("Host", "attacker.example"))
            .insert_header(("Authorization", "Bearer bogus-admin-token"))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 401);
    let value = resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header must be present")
        .to_str()
        .expect("header must be ASCII");
    assert_resource_metadata_challenge(value, &oidc.issuer);
    assert!(value.contains("error=\"invalid_token\""), "got: {value}");
    assert!(!value.contains("attacker.example"));
}

#[actix_web::test]
async fn wave4_rfc9728_client_registration_mgmt_challenges_have_resource_metadata() {
    let oidc = oidc_config();
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("create storage");
    storage.init().await.expect("init storage");
    let mut existing = oauth2_core::Client::new(
        "registered-client".to_string(),
        "secret".to_string(),
        vec!["https://client.example/cb".to_string()],
        vec!["authorization_code".to_string()],
        "openid".to_string(),
        "Registered Client".to_string(),
    );
    existing.registration_access_token =
        oauth2_core::at_rest::hash_bearer("real-registration-token");
    storage
        .save_client(&existing)
        .await
        .expect("seed registered client");
    let client_actor = oauth2_actix::actors::ClientActor::new(storage).start();

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(oidc.clone()))
            .app_data(web::Data::new(client_actor))
            .service(
                web::scope("/connect")
                    .route(
                        "/register/{client_id}",
                        web::get().to(oauth2_actix::handlers::client::read_client_configuration),
                    )
                    .route(
                        "/register/{client_id}",
                        web::put().to(oauth2_actix::handlers::client::update_client_configuration),
                    )
                    .route(
                        "/register/{client_id}",
                        web::delete()
                            .to(oauth2_actix::handlers::client::delete_client_configuration),
                    ),
            ),
    )
    .await;

    // Missing token on GET, PUT, DELETE -> 401 with resource_metadata and no error=.
    let missing_reqs = [
        test::TestRequest::get()
            .uri("/connect/register/some-client")
            .insert_header(("Host", "attacker.example"))
            .to_request(),
        test::TestRequest::put()
            .uri("/connect/register/some-client")
            .insert_header(("Host", "attacker.example"))
            .set_json(serde_json::json!({
                "client_name": "updated-client",
                "redirect_uris": ["https://client.example/cb"]
            }))
            .to_request(),
        test::TestRequest::delete()
            .uri("/connect/register/some-client")
            .insert_header(("Host", "attacker.example"))
            .to_request(),
    ];
    for req in missing_reqs {
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 401);
        let value = resp
            .headers()
            .get("www-authenticate")
            .expect("WWW-Authenticate header must be present")
            .to_str()
            .expect("header must be ASCII");
        assert_resource_metadata_challenge(value, &oidc.issuer);
        assert!(
            !value.contains("error="),
            "missing-token must omit error, got: {value}"
        );
        assert!(!value.contains("attacker.example"));
    }

    // Invalid token on GET, PUT, DELETE -> 401 with error="invalid_token" + resource_metadata.
    let invalid_reqs = [
        test::TestRequest::get()
            .uri("/connect/register/some-client")
            .insert_header(("Authorization", "Bearer wrong-rat"))
            .to_request(),
        test::TestRequest::put()
            .uri("/connect/register/some-client")
            .insert_header(("Authorization", "Bearer wrong-rat"))
            .set_json(serde_json::json!({
                "client_name": "updated-client",
                "redirect_uris": ["https://client.example/cb"]
            }))
            .to_request(),
        test::TestRequest::delete()
            .uri("/connect/register/some-client")
            .insert_header(("Authorization", "Bearer wrong-rat"))
            .to_request(),
        test::TestRequest::get()
            .uri("/connect/register/registered-client")
            .insert_header(("Authorization", "Bearer wrong-rat"))
            .to_request(),
        test::TestRequest::put()
            .uri("/connect/register/registered-client")
            .insert_header(("Authorization", "Bearer wrong-rat"))
            .set_json(serde_json::json!({
                "client_name": "updated-client",
                "redirect_uris": ["https://client.example/cb"]
            }))
            .to_request(),
        test::TestRequest::delete()
            .uri("/connect/register/registered-client")
            .insert_header(("Authorization", "Bearer wrong-rat"))
            .to_request(),
    ];
    for req in invalid_reqs {
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 401);
        let value = resp
            .headers()
            .get("www-authenticate")
            .expect("WWW-Authenticate header must be present")
            .to_str()
            .expect("header must be ASCII");
        assert_resource_metadata_challenge(value, &oidc.issuer);
        assert!(value.contains("error=\"invalid_token\""), "got: {value}");
    }
}

/// RFC 9728 §5.1 + RFC 6750 §3.1: a token without a user subject (such as a
/// client_credentials token) rejected at `/oauth/userinfo` keeps
/// `error="invalid_token"` and includes `resource_metadata` from `OidcConfig.issuer`.
#[actix_web::test]
async fn wave4_rfc9728_subjectless_token_challenge_has_resource_metadata() {
    let config = oidc_config();
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("create storage");
    storage.init().await.expect("init storage");
    let client = oauth2_core::Client::new(
        "cc-client".to_string(),
        "secret".to_string(),
        vec!["https://unused.example/cb".to_string()],
        vec!["client_credentials".to_string()],
        "openid".to_string(),
        "CC Client".to_string(),
    );
    storage.save_client(&client).await.expect("save client");
    let actor = oauth2_actix::actors::TokenActor::new(
        storage,
        config.jwt_secret.clone(),
        config.issuer.clone(),
    )
    .start();
    let pool = TokenActorPool::new(vec![actor]);
    let token = pool
        .route("cc-client")
        .send(oauth2_actix::actors::CreateToken {
            user_id: None,
            client_id: "cc-client".to_string(),
            scope: "openid".to_string(),
            include_refresh: false,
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
        .expect("send create token")
        .expect("create token");
    let app = userinfo_app!(pool, config.clone());
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/oauth/userinfo")
            .insert_header(("Host", "attacker.example"))
            .insert_header(("Authorization", format!("Bearer {}", token.access_token)))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 401);
    let value = resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header must be present")
        .to_str()
        .expect("header must be ASCII");
    assert_resource_metadata_challenge(value, &config.issuer);
    assert!(value.contains("error=\"invalid_token\""), "got: {value}");
    assert!(!value.contains("attacker.example"));
}

/// RFC 9728 §5.1 + RFC 8705 §3 + RFC 6750 §3.1: an access token whose
/// `cnf.x5t#S256` does not match the presented client certificate thumbprint
/// must produce a 401 challenge carrying both `error="invalid_token"` and
/// `resource_metadata` derived from `OidcConfig.issuer` (never the Host header).
#[actix_web::test]
async fn wave4_rfc9728_mtls_thumbprint_mismatch_challenge_has_resource_metadata() {
    let config = oidc_config();
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("create storage");
    storage.init().await.expect("init storage");
    let client = oauth2_core::Client::new(
        "mtls-client".to_string(),
        "secret".to_string(),
        vec!["https://unused.example/cb".to_string()],
        vec!["authorization_code".to_string()],
        "openid".to_string(),
        "mTLS Client".to_string(),
    );
    storage.save_client(&client).await.expect("save client");
    let user = oauth2_core::User::new(
        "user-wave4".to_string(),
        "hash".to_string(),
        "user-wave4@example.test".to_string(),
    );
    storage.save_user(&user).await.expect("save user");
    let user_id = user.id.clone();
    let actor = oauth2_actix::actors::TokenActor::new(
        storage,
        config.jwt_secret.clone(),
        config.issuer.clone(),
    )
    .start();
    let pool = TokenActorPool::new(vec![actor]);
    let token = pool
        .route("mtls-client")
        .send(oauth2_actix::actors::CreateToken {
            user_id: Some(user_id),
            client_id: "mtls-client".to_string(),
            scope: "openid".to_string(),
            include_refresh: false,
            token_family: None,
            resources: Vec::new(),
            cnf: Some(serde_json::json!({"x5t#S256": "expected-thumbprint"})),
            authorization_details: None,
            act: None,
            ttl_override_secs: None,
            sub_profile: None,
            txn: None,
            span: tracing::Span::current(),
        })
        .await
        .expect("send create token")
        .expect("create token");
    let app = userinfo_app!(pool, config.clone());

    // Present a different certificate thumbprint and a spoofed Host.
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/oauth/userinfo")
            .insert_header(("Host", "attacker.example"))
            .insert_header(("Authorization", format!("Bearer {}", token.access_token)))
            .insert_header(("X-Client-Cert-Thumbprint", "different-thumbprint"))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 401, "thumbprint mismatch must be rejected");
    let value = resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header must be present")
        .to_str()
        .expect("header must be ASCII");
    assert_resource_metadata_challenge(value, &config.issuer);
    assert!(value.contains("error=\"invalid_token\""), "got: {value}");
    assert!(!value.contains("attacker.example"));

    // The same holds when no client certificate is presented at all.
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/oauth/userinfo")
            .insert_header(("Host", "attacker.example"))
            .insert_header(("Authorization", format!("Bearer {}", token.access_token)))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 401, "missing client cert must be rejected");
    let value = resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header must be present")
        .to_str()
        .expect("header must be ASCII");
    assert_resource_metadata_challenge(value, &config.issuer);
    assert!(value.contains("error=\"invalid_token\""), "got: {value}");
    assert!(!value.contains("attacker.example"));
}

// Exercise the real endpoints with one issuer distinct from the test request host.
mod request_validation {
    use super::*;
    use actix_web::test::TestRequest as Req;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use oauth2_actix::{
        actors::{AuthActor, ClientActor, TokenActor},
        handlers::oauth,
    };
    use oauth2_core::Client;
    use oauth2_observability::Metrics;
    use serde_json::json;

    const CLIENT: &str = "request-validation";
    const SECRET: &str = "test-only-secret-for-request-validation";
    const CALLBACK: &str = "https://client.example/cb";
    const ASSERTION: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    async fn setup() -> impl FnOnce(&mut web::ServiceConfig) {
        oauth2_core::at_rest::init_at_rest_key("test-at-rest-key");
        let db = oauth2_storage_factory::create_storage("sqlite::memory:")
            .await
            .unwrap();
        db.init().await.unwrap();
        let mut client = Client::new(
            CLIENT.into(),
            SECRET.into(),
            vec![CALLBACK.into()],
            vec!["client_credentials".into(), "authorization_code".into()],
            "read".into(),
            "test".into(),
        );
        client.token_endpoint_auth_method = "client_secret_jwt".into();
        db.save_client(&client).await.unwrap();
        let oidc = oidc_config();
        let actor = TokenActor::new(db.clone(), oidc.jwt_secret.clone(), oidc.issuer.clone());
        move |cfg| {
            cfg.app_data(web::Data::new(TokenActorPool::new(vec![actor.start()])))
                .app_data(web::Data::new(ClientActor::new(db.clone()).start()))
                .app_data(web::Data::new(AuthActor::new(db.clone()).start()))
                .app_data(web::Data::new(db))
                .app_data(web::Data::new(oidc))
                .app_data(web::Data::new(Metrics::new().unwrap()))
                .route("/oauth/token", web::post().to(oauth::token))
                .route("/oauth/par", web::post().to(oauth::par))
                .route("/oauth/authorize", web::get().to(oauth::authorize));
        }
    }

    fn signed(mut claims: Value) -> (String, String) {
        let now = chrono::Utc::now().timestamp();
        claims["iss"] = json!(CLIENT);
        claims["exp"] = json!(now + 120);
        claims["iat"] = json!(now);
        let jti = uuid::Uuid::new_v4().to_string();
        claims["jti"] = json!(jti);
        let key = EncodingKey::from_secret(SECRET.as_bytes());
        let jwt = encode(&Header::new(Algorithm::HS256), &claims, &key).unwrap();
        (jwt, jti)
    }

    #[actix_web::test]
    async fn par_rejects_request_uri_before_client_lookup() {
        let app = test::init_service(App::new().configure(setup().await)).await;
        let form = json!({"client_id":"unknown", "response_type":"code", "request_uri":""});
        let req = Req::post().uri("/oauth/par").set_form(form).to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 400);
        let err: Value = test::read_body_json(resp).await;
        assert_eq!(err["error"], "invalid_request");
        let message = "request_uri parameter is not allowed at the PAR endpoint";
        assert_eq!(err["error_description"], message);
    }

    #[actix_web::test]
    async fn only_par_accepts_the_par_audience() {
        let app = test::init_service(App::new().configure(setup().await)).await;
        let issuer = oidc_config().issuer;
        for (path, suffix, expected) in [
            ("/oauth/par", "", 201),
            ("/oauth/par", "/oauth/token", 201),
            ("/oauth/par", "/oauth/par", 201),
            ("/oauth/token", "", 200),
            ("/oauth/token", "/oauth/token", 200),
            ("/oauth/token", "/oauth/par", 401),
        ] {
            let aud = format!("{issuer}{suffix}");
            let (jwt, jti) = signed(json!({"sub":CLIENT, "aud":aud}));
            let mut form = json!({"client_id":CLIENT, "client_assertion_type":ASSERTION, "client_assertion":jwt});
            if expected == 201 {
                form["response_type"] = json!("code");
                form["redirect_uri"] = json!(CALLBACK);
            } else {
                form["grant_type"] = json!("client_credentials");
            }
            let req = Req::post().uri(path).set_form(form).to_request();
            let resp = test::call_service(&app, req).await;
            assert_eq!(resp.status(), expected, "{path} audience {aud}");
            if expected == 201 {
                // Accepted assertions must already be recorded in the shared store.
                type Db = web::Data<oauth2_ports::DynStorage>;
                let db = resp.request().app_data::<Db>().unwrap();
                let key = format!("assertion:{CLIENT}\0{jti}");
                let expiry = chrono::Utc::now() + chrono::Duration::minutes(2);
                assert!(!db.dpop_jti_check_and_insert(&key, expiry).await.unwrap());
            }
            let body: Value = test::read_body_json(resp).await;
            match expected {
                401 => assert_eq!(body["error"], "invalid_client"),
                201 => assert!(body["request_uri"].is_string()),
                _ => assert!(body["access_token"].is_string()),
            }
        }
        let mut form = json!({"client_id":CLIENT, "client_secret":SECRET, "response_type":"code", "redirect_uri":CALLBACK});
        for (status, error) in [(401, "invalid_client"), (400, "invalid_request")] {
            if status == 400 {
                form["client_assertion_type"] = json!(ASSERTION);
                form["client_assertion"] = json!(signed(json!({"sub":CLIENT,"aud":issuer})).0);
            }
            let req = Req::post().uri("/oauth/par").set_form(&form).to_request();
            let resp = test::call_service(&app, req).await;
            assert_eq!(resp.status(), status);
            let err: Value = test::read_body_json(resp).await;
            assert_eq!(err["error"], error);
        }
    }

    #[actix_web::test]
    async fn jar_client_id_must_match_the_outer_client() {
        let app = test::init_service(App::new().configure(setup().await)).await;
        for id in [json!(CLIENT), json!("other"), json!(42), Value::Null] {
            let expected = if id == CLIENT { 302 } else { 400 };
            let (jwt, _) = signed(json!({
                "client_id": id, "aud": format!("{}/oauth/authorize", oidc_config().issuer),
                "response_type": "code", "scope": "read", "redirect_uri": CALLBACK,
                "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256"
            }));
            let params = format!("client_id={CLIENT}&response_type=code&state=s&request={jwt}");
            let uri = format!("/oauth/authorize?{params}");
            let req = Req::get().uri(&uri).to_request();
            let resp = test::call_service(&app, req).await;
            assert_eq!(resp.status(), expected, "client_id {id}");
            if expected == 400 {
                let err: Value = test::read_body_json(resp).await;
                assert_eq!(err["error"], "invalid_request_object");
                let message = "JAR 'client_id' claim must equal client_id";
                assert_eq!(err["error_description"], message);
            }
        }
    }
}
