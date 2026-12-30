//! RFC 9701 — JWT Response for OAuth Token Introspection.
//!
//! These tests pin the *corrected* behavior required by epic R-10 ticket 1:
//!   - introspection JWTs are signed with the current asymmetric (RS256) key
//!     and carry its `kid`, so they verify end-to-end against the published
//!     JWKS (discovery → jwks_uri → key selected by `kid` → signature + claim
//!     validation);
//!   - inactive / unknown / wrong-audience tokens are wrapped in a JWT whose
//!     `token_introspection` is exactly `{"active": false}` when the caller
//!     requested `application/token-introspection+jwt`;
//!   - an unauthenticated caller requesting the JWT form is refused with 400;
//!   - a JWT request without an available asymmetric signing key is refused with
//!     406 (no silent downgrade to an unsigned JSON body);
//!   - `Accept` negotiation honours media ranges and `q` values;
//!   - AS metadata advertises `introspection_signing_alg_values_supported`.

use actix::Actor;
use actix_web::{
    http::header::{ACCEPT, CONTENT_TYPE},
    test, web, App,
};

use oauth2_actix::actors::{CreateToken, TokenActorPool};
use oauth2_actix::handlers::wellknown::OidcConfig;
use oauth2_core::models::key_set::{Algorithm as KeyAlgorithm, KeySet, SigningKey};
use oauth2_core::{Client, IntrospectionResponse};
use oauth2_observability::Metrics;
use rsa::pkcs1::EncodeRsaPrivateKey;
use std::sync::Arc;
use tokio::sync::RwLock;

const ISSUER: &str = "https://auth.example.test";
const RS256_KID: &str = "seed-rs256";

/// Generate an RS256 signing key and return the private-key PEM.
fn generate_rs256_key() -> String {
    let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("gen rsa");
    private
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("encode PEM")
        .to_string()
}

fn basic_auth(client_id: &str, secret: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")))
}

/// Fetch the published JWKS document by first resolving it through the AS
/// discovery document (RFC 8414 §3): GET the `openid-configuration` /
/// `oauth-authorization-server` metadata, read `jwks_uri`, then GET that URI.
/// This exercises the discovery step a recipient performs rather than
/// hard-coding the JWKS path.
macro_rules! fetch_jwks {
    ($app:expr) => {{
        let meta = test::call_service(
            &$app,
            test::TestRequest::get()
                .uri("/.well-known/oauth-authorization-server")
                .to_request(),
        )
        .await;
        assert_eq!(meta.status(), 200, "discovery endpoint must return 200");
        let meta_body: serde_json::Value = test::read_body_json(meta).await;
        let jwks_uri = meta_body["jwks_uri"]
            .as_str()
            .expect("discovery document must advertise jwks_uri")
            .to_string();
        // `jwks_uri` is an absolute URL; the inline test app only serves paths,
        // so strip the scheme+authority and request the path.
        let path = jwks_uri.strip_prefix(ISSUER).unwrap_or(&jwks_uri);
        let resp = test::call_service(&$app, test::TestRequest::get().uri(path).to_request()).await;
        assert_eq!(resp.status(), 200, "jwks endpoint must return 200");
        let jwks: serde_json::Value = test::read_body_json(resp).await;
        jwks
    }};
}

/// Build the introspection app inline (matches the repo's everywhere-inline
/// pattern; returning `impl Service` from a helper is awkward with actix).
///
/// Wires both `/oauth/introspect` and the AS metadata + JWKS endpoints so tests
/// can verify a JWT end-to-end: fetch discovery, resolve the `jwks_uri`, select
/// the key by `kid`, then check the signature and mandatory claims.
macro_rules! introspect_app {
    ($ctx:expr) => {{
        test::init_service(
            App::new()
                .app_data(web::Data::new($ctx.token_pool.clone()))
                .app_data(web::Data::new($ctx.client_actor.clone()))
                .app_data(web::Data::new($ctx.auth_actor.clone()))
                .app_data(web::Data::new($ctx.jwt_secret.clone()))
                .app_data(web::Data::new($ctx.metrics.clone()))
                .app_data(web::Data::new($ctx.oidc_config.clone()))
                .app_data(web::Data::new($ctx.keyset.clone()))
                .app_data(web::Data::new(false)) // stateless
                .service(web::scope("/oauth").route(
                    "/introspect",
                    web::post().to(oauth2_actix::handlers::token::introspect),
                ))
                .service(
                    web::scope("/.well-known")
                        .route(
                            "/oauth-authorization-server",
                            web::get().to(oauth2_actix::handlers::wellknown::openid_configuration),
                        )
                        .route(
                            "/jwks.json",
                            web::get().to(oauth2_actix::handlers::wellknown::jwks),
                        ),
                ),
        )
        .await
    }};
}

/// Shared context: storage + actors + a KeySet holding one current RS256 key.
struct Ctx {
    keyset: Arc<RwLock<KeySet>>,
    token_pool: TokenActorPool,
    client_actor: actix::Addr<oauth2_actix::actors::ClientActor>,
    auth_actor: actix::Addr<oauth2_actix::actors::AuthActor>,
    jwt_secret: String,
    metrics: Metrics,
    oidc_config: OidcConfig,
}

async fn setup(clients: Vec<Client>) -> Ctx {
    setup_with_opaque(clients, false).await
}

/// Build the shared context; `opaque` makes the token actor issue opaque
/// (non-JWT) access tokens, so introspection has no `aud` claim to decode and
/// must fall back to the persisted resource indicators (RFC 8707).
async fn setup_with_opaque(clients: Vec<Client>, opaque: bool) -> Ctx {
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("create storage");
    storage.init().await.expect("init storage");
    for client in &clients {
        storage.save_client(client).await.expect("save client");
    }

    let jwt_secret = "rfc9701_test_jwt_secret_at_least_32_chars".to_string();
    let metrics = Metrics::new().expect("metrics");
    let token_actor = oauth2_actix::actors::TokenActor::new(
        storage.clone(),
        jwt_secret.clone(),
        ISSUER.to_string(),
    )
    .with_access_tokens_opaque(opaque)
    .start();
    let token_pool = TokenActorPool::new(vec![token_actor]);
    let client_actor = oauth2_actix::actors::ClientActor::new(storage.clone()).start();
    let auth_actor = oauth2_actix::actors::AuthActor::new(storage).start();

    let pem = generate_rs256_key();

    let mut ks = KeySet::new();
    ks.add(SigningKey {
        kid: RS256_KID.to_string(),
        algorithm: KeyAlgorithm::RS256,
        key_material: pem.as_bytes().to_vec(),
        is_current: true,
        created_at: chrono::Utc::now(),
        expires_at: None,
    });
    let keyset = Arc::new(RwLock::new(ks));

    let oidc_config = OidcConfig {
        issuer: ISSUER.to_string(),
        jwt_secret: jwt_secret.clone(),
        // The RS256 signing key lives in the KeySet, matching conformance mode.
        id_token_alg: "RS256".to_string(),
        id_token_kid: Some(RS256_KID.to_string()),
        id_token_private_key_pem: Some(pem.clone()),
    };

    Ctx {
        keyset,
        token_pool,
        client_actor,
        auth_actor,
        jwt_secret,
        metrics,
        oidc_config,
    }
}

async fn issue_token(ctx: &Ctx, client_id: &str) -> String {
    issue_token_for_resources(ctx, client_id, Vec::new()).await
}

async fn issue_token_for_resources(ctx: &Ctx, client_id: &str, resources: Vec<String>) -> String {
    issue_with_binding(ctx, client_id, resources, None).await
}

async fn issue_with_binding(
    ctx: &Ctx,
    client_id: &str,
    resources: Vec<String>,
    cnf: Option<serde_json::Value>,
) -> String {
    let token = ctx
        .token_pool
        .route(client_id)
        .send(CreateToken {
            user_id: None,
            client_id: client_id.to_string(),
            scope: "read".to_string(),
            include_refresh: false,
            token_family: None,
            resources,
            cnf,
            authorization_details: None,
            act: None,
            ttl_override_secs: None,
            sub_profile: None,
            txn: None,
            span: tracing::Span::current(),
        })
        .await
        .expect("send")
        .expect("create token");
    token.access_token
}

/// Verify a compact JWS body end-to-end against a published JWKS document: the
/// key is selected by `kid`, the RS256 signature is checked, and the mandatory
/// top-level claims (iss, aud, iat) are validated. Returns the decoded claims.
fn verify_via_jwks(jwks: &serde_json::Value, jwt: &str, expected_aud: &str) -> serde_json::Value {
    let header = jsonwebtoken::decode_header(jwt).expect("valid JWT header");
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    assert_eq!(header.typ.as_deref(), Some("token-introspection+jwt"));
    let kid = header.kid.as_deref().expect("JWT must carry a kid");

    let key = jwks["keys"]
        .as_array()
        .expect("jwks must have a keys array")
        .iter()
        .find(|k| k["kid"].as_str() == Some(kid))
        .unwrap_or_else(|| panic!("jwks must contain kid {kid}: {jwks}"));
    assert_eq!(key["kty"].as_str(), Some("RSA"));
    assert_eq!(key["alg"].as_str(), Some("RS256"));
    let n = key["n"].as_str().expect("n component");
    let e = key["e"].as_str().expect("e component");
    let decoding_key =
        jsonwebtoken::DecodingKey::from_rsa_components(n, e).expect("rsa key from jwks");

    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_audience(&[expected_aud]);
    validation.set_issuer(&[ISSUER]);
    // RFC 9701 §4 defines the introspection JWT payload as iss, aud, iat and
    // token_introspection — exp is NOT required, so we assert `iat`'s presence
    // explicitly below rather than via the required-claims set.
    validation.validate_exp = false;
    validation.set_required_spec_claims(&["iat"]);

    let decoded = jsonwebtoken::decode::<serde_json::Value>(jwt, &decoding_key, &validation)
        .expect("JWT must verify against the published JWKS key");
    assert_eq!(decoded.claims["iss"].as_str(), Some(ISSUER));
    assert_eq!(decoded.claims["aud"].as_str(), Some(expected_aud));
    assert!(
        decoded.claims["iat"].as_i64().is_some(),
        "iat must be a number: {}",
        decoded.claims
    );
    decoded.claims
}

// ---------------------------------------------------------------------------
// RED tests
// ---------------------------------------------------------------------------

/// The introspection JWT is signed RS256 with the current key's `kid`, and its
/// signature verifies against the published JWKS public key.
#[actix_web::test]
async fn jwt_is_asymmetric_signed_with_kid_and_verifies() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;
    let app = introspect_app!(ctx);

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let body = test::read_body(resp).await;
    let jwt = std::str::from_utf8(&body).expect("utf8");

    let jwks = fetch_jwks!(app);
    let claims = verify_via_jwks(&jwks, jwt, "client-cc");
    assert_eq!(
        claims["token_introspection"]["active"].as_bool(),
        Some(true)
    );
}

/// The resource server authenticates as the audience, not as the DPoP key holder.
#[actix_web::test]
async fn signed_dpop_introspection_requires_audience_not_client_key() {
    let client = |id: &str| {
        Client::new(
            id.into(),
            "test-only-secret".into(),
            vec![],
            vec!["client_credentials".into()],
            "read".into(),
            id.into(),
        )
    };
    let ctx = setup(vec![client("owner"), client("resource")]).await;
    let at = issue_with_binding(
        &ctx,
        "owner",
        vec!["resource".into()],
        Some(serde_json::json!({"jkt":"test-thumbprint"})),
    )
    .await;
    let app = introspect_app!(ctx);
    let jwks = fetch_jwks!(app);
    for caller in ["owner", "resource"] {
        let req = test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth(caller, "test-only-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
        let body = test::read_body(resp).await;
        let claims = verify_via_jwks(&jwks, std::str::from_utf8(&body).unwrap(), caller);
        let ti = &claims["token_introspection"];
        if caller == "resource" {
            assert_eq!(ti["active"], true);
            assert_eq!(ti["token_type"], "DPoP");
            assert_eq!(ti["cnf"]["jkt"], "test-thumbprint");
        } else {
            assert_eq!(ti, &serde_json::json!({"active": false}));
        }
    }
}

/// An unknown token yields a JWT whose `token_introspection` is exactly
/// `{"active": false}` (RFC 9701 §5), and that JWT verifies end-to-end.
#[actix_web::test]
async fn unknown_token_yields_active_false_jwt() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let app = introspect_app!(ctx);

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", "not-a-real-token-9701")])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("application/token-introspection+jwt"),
        "Content-Type must be application/token-introspection+jwt, got {ct}"
    );

    let body = test::read_body(resp).await;
    let jwt = std::str::from_utf8(&body).expect("utf8");

    let jwks = fetch_jwks!(app);
    let claims = verify_via_jwks(&jwks, jwt, "client-cc");
    let ti = &claims["token_introspection"];
    assert_eq!(ti, &serde_json::json!({"active": false}));
}

/// A caller that is not in the token's audience gets a JWT with
/// `token_introspection` = `{"active": false}` (RFC 9701 §3 + §5).
#[actix_web::test]
async fn wrong_audience_yields_active_false_jwt() {
    let owner = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let caller = Client::new(
        "client-a".to_string(),
        "test-only-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "a".to_string(),
    );
    let ctx = setup(vec![owner, caller]).await;
    let at = issue_token(&ctx, "client-cc").await;
    let app = introspect_app!(ctx);

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-a", "test-only-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let body = test::read_body(resp).await;
    let jwt = std::str::from_utf8(&body).expect("utf8");

    let jwks = fetch_jwks!(app);
    let claims = verify_via_jwks(&jwks, jwt, "client-a");
    let ti = &claims["token_introspection"];
    assert_eq!(ti, &serde_json::json!({"active": false}));
}

/// A resource indicator (RFC 8707) redirects the token audience to the
/// resource-server URI, so the *issuing* client must not receive a signed
/// `active:true` for such a token; only the audience (resource server) may.
/// This is the exact scenario from the RFC 9701 review finding.
#[actix_web::test]
async fn resource_bound_token_jwt_only_audience_sees_active() {
    let owner = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let rs = Client::new(
        "https://resource.example.com/api/v2".to_string(),
        "test-only-rs-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "rs".to_string(),
    );
    let ctx = setup(vec![owner, rs]).await;
    let at = issue_token_for_resources(
        &ctx,
        "client-cc",
        vec!["https://resource.example.com/api/v2".to_string()],
    )
    .await;
    let app = introspect_app!(ctx);

    // The issuing client is NOT the audience -> active:false.
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let jwt = std::str::from_utf8(&test::read_body(resp).await)
        .expect("utf8")
        .to_string();
    let jwks = fetch_jwks!(app);
    let claims = verify_via_jwks(&jwks, &jwt, "client-cc");
    assert_eq!(
        &claims["token_introspection"],
        &serde_json::json!({"active": false})
    );

    // The resource server (client_id == the token audience) sees active:true.
    // Note: Basic auth cannot carry a URL client_id (its `:` would be split as
    // the credential separator), so the resource server authenticates with
    // `client_id`/`client_secret` form fields instead.
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .set_form([
                ("client_id", "https://resource.example.com/api/v2"),
                ("client_secret", "test-only-rs-secret"),
                ("token", at.as_str()),
            ])
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let jwt = std::str::from_utf8(&test::read_body(resp).await)
        .expect("utf8")
        .to_string();
    let claims = verify_via_jwks(&jwks, &jwt, "https://resource.example.com/api/v2");
    let ti = claims["token_introspection"].clone();
    assert_eq!(ti["active"], serde_json::json!(true));
}

/// An unauthenticated caller requesting the JWT form is refused with 400.
#[actix_web::test]
async fn anonymous_jwt_caller_gets_400() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;
    let app = introspect_app!(ctx);

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 400);
}

/// The non-JWT JSON form of an unknown token stays `{"active": false}` (the
/// cross-client / inactive JSON scenarios must not regress).
#[actix_web::test]
async fn unknown_token_json_form_unchanged() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let app = introspect_app!(ctx);

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", "not-a-real-token-9701")])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("application/json"),
        "non-JWT request must return JSON, got {ct}"
    );
    let body: IntrospectionResponse = test::read_body_json(resp).await;
    assert!(!body.active);
    assert!(body.client_id.is_none());
    assert!(body.scope.is_none());
    assert!(body.sub.is_none());
}

/// AS metadata advertises `introspection_signing_alg_values_supported`.
#[actix_web::test]
async fn metadata_advertises_introspection_signing_algs() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(ctx.token_pool.clone()))
            .app_data(web::Data::new(ctx.client_actor.clone()))
            .app_data(web::Data::new(ctx.auth_actor.clone()))
            .app_data(web::Data::new(ctx.jwt_secret.clone()))
            .app_data(web::Data::new(ctx.metrics.clone()))
            .app_data(web::Data::new(ctx.oidc_config.clone()))
            .app_data(web::Data::new(ctx.keyset.clone()))
            .app_data(web::Data::new(false)) // stateless
            .service(web::scope("/.well-known").route(
                "/oauth-authorization-server",
                web::get().to(oauth2_actix::handlers::wellknown::openid_configuration),
            )),
    )
    .await;

    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/.well-known/oauth-authorization-server")
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let algs = body
        .get("introspection_signing_alg_values_supported")
        .and_then(|v| v.as_array())
        .expect("introspection_signing_alg_values_supported must be an array");
    assert!(!algs.is_empty());
    assert!(algs.iter().any(|a| a.as_str() == Some("RS256")));
}

// ---------------------------------------------------------------------------
// Review-fix regression tests
// ---------------------------------------------------------------------------

/// `Accept: application/token-introspection+jwt;q=0` must NOT trigger the JWT
/// form: the caller explicitly rates it unacceptable, so the JSON form wins.
#[actix_web::test]
async fn accept_q_zero_falls_back_to_json() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;
    let app = introspect_app!(ctx);

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt;q=0"))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("application/json"),
        "q=0 must fall back to JSON, got {ct}"
    );
}

/// A `q=0` on the JWT range is *sticky* against `*/*`: an explicit
/// `application/token-introspection+jwt;q=0` must not be overridden by a later
/// `*/*;q=0.5` range (RFC 9110 §12.5.1 — 0 means "not acceptable"). This is the
/// round-3 finding: the old code replaced the forbidden weight with the `*/*`
/// weight via `Option::or`, selecting the JWT form even though the caller had
/// explicitly excluded it.
#[actix_web::test]
async fn accept_q_zero_is_sticky_against_wildcard() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;
    let app = introspect_app!(ctx);

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((
                ACCEPT,
                "application/token-introspection+jwt;q=0, */*;q=0.5, application/json;q=0.1",
            ))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("application/json"),
        "q=0 on the JWT range must stay forbidden despite */*, got {ct}"
    );
}

/// Media-type comparison is case-insensitive: an uppercase `Application/...`
/// spelling still selects the JWT form.
#[actix_web::test]
async fn accept_media_type_is_case_insensitive() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;
    let app = introspect_app!(ctx);

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "Application/Token-Introspection+JWT"))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("application/token-introspection+jwt"),
        "case-insensitive Accept must select JWT, got {ct}"
    );
}

/// A JWT request on an app with no asymmetric signing key is refused with 406
/// (RFC 9701 §4): never a silent downgrade to an unsigned JSON body.
#[actix_web::test]
async fn jwt_request_without_key_returns_406() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;
    // Build the app WITHOUT the KeySet, so the signer has no asymmetric key.
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(ctx.token_pool.clone()))
            .app_data(web::Data::new(ctx.client_actor.clone()))
            .app_data(web::Data::new(ctx.auth_actor.clone()))
            .app_data(web::Data::new(ctx.jwt_secret.clone()))
            .app_data(web::Data::new(ctx.metrics.clone()))
            .app_data(web::Data::new(ctx.oidc_config.clone()))
            .app_data(web::Data::new(false)) // stateless
            .service(web::scope("/oauth").route(
                "/introspect",
                web::post().to(oauth2_actix::handlers::token::introspect),
            )),
    )
    .await;

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 406);
}

/// RFC 9110 §12.5.1 relative preference: when the caller rates JSON higher
/// than the JWT form, the JSON form must win — not merely "any positive JWT
/// weight". `application/json;q=1, application/token-introspection+jwt;q=0.1`
/// must yield JSON.
#[actix_web::test]
async fn accept_relative_preference_prefers_json() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;
    let app = introspect_app!(ctx);

    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((
                ACCEPT,
                "application/json;q=1, application/token-introspection+jwt;q=0.1",
            ))
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("application/json"),
        "JSON preferred by q must win, got {ct}"
    );
}

/// Finding 2 regression (opaque resource-bound token): the inner `aud` of the
/// signed introspection JWT must equal the resource URI that the caller was
/// authorized against — never fall back to the issuing `client_id`. An opaque
/// token has no JWT `aud` claim to decode, so the resolved audience must come
/// from the persisted resource indicators instead.
#[actix_web::test]
async fn opaque_resource_bound_token_inner_aud_is_resource_uri() {
    let owner = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let rs = Client::new(
        "https://resource.example.com/api/v2".to_string(),
        "test-only-rs-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "rs".to_string(),
    );
    let ctx = setup_with_opaque(vec![owner, rs], true).await;
    let at = issue_token_for_resources(
        &ctx,
        "client-cc",
        vec!["https://resource.example.com/api/v2".to_string()],
    )
    .await;
    let app = introspect_app!(ctx);

    // The resource server is the audience; it must see active:true with the
    // inner `aud` equal to its own resource URI (not client-cc).
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .set_form([
                ("client_id", "https://resource.example.com/api/v2"),
                ("client_secret", "test-only-rs-secret"),
                ("token", at.as_str()),
            ])
            .to_request(),
    )
    .await;

    assert_eq!(resp.status(), 200);
    let jwt = std::str::from_utf8(&test::read_body(resp).await)
        .expect("utf8")
        .to_string();
    let jwks = fetch_jwks!(app);
    let claims = verify_via_jwks(&jwks, &jwt, "https://resource.example.com/api/v2");
    let ti = &claims["token_introspection"];
    assert_eq!(ti["active"], serde_json::json!(true));
    assert_eq!(
        ti["aud"],
        serde_json::json!("https://resource.example.com/api/v2"),
        "inner aud must be the resource URI, not the issuing client_id"
    );
}

/// Regression for the round-4 CI failure: with a signing key present (the
/// conformance-mode default, `seed-rs256`) and `public_introspection` off, an
/// anonymous caller of the *JSON* form must still be refused with **401
/// `invalid_client`** — exactly as the stable `token-lifecycle` scenario
/// `introspection.caller-authentication` pins — while an anonymous caller who
/// explicitly requests the JWT form (`Accept: application/token-introspection+jwt`)
/// is refused with **400** per RFC 9701 §5 (the `resource` scenario
/// `unauthenticated-caller-400`). The 401 vs 400 split keyed off `accepts_jwt`,
/// not the mere presence of a signing key, which is what distinguishes the two
/// profiles.
#[actix_web::test]
async fn anonymous_json_is_401_invalid_client_when_signing_key_present() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;

    let app = introspect_app!(ctx);

    // Anonymous JSON request (no Accept header) → 401 invalid_client, even
    // though the signing key is present (RFC 7662 §2.1 / token-lifecycle).
    let json_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(json_resp.status(), 401);
    let body: serde_json::Value = test::read_body_json(json_resp).await;
    assert_eq!(body["error"], serde_json::json!("invalid_client"));

    // Anonymous JWT request → 400 (RFC 9701 §5 / resource profile).
    let jwt_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(jwt_resp.status(), 400);
}

/// RFC 9701 §8.2: once a current asymmetric signing key is published (so
/// RFC 9701 is active), `public_introspection = true` MUST NOT permit anonymous
/// requests — anonymous JSON receives 401 `invalid_client`, anonymous JWT
/// receives 400 `invalid_request`, and discovery omits `none` from
/// `introspection_endpoint_auth_methods_supported`.
#[actix_web::test]
async fn public_mode_requires_auth_when_signing_key_is_present() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;

    let mut config = oauth2_config::Config::default();
    config.jwt.public_introspection = true;

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(ctx.token_pool.clone()))
            .app_data(web::Data::new(ctx.client_actor.clone()))
            .app_data(web::Data::new(ctx.auth_actor.clone()))
            .app_data(web::Data::new(ctx.jwt_secret.clone()))
            .app_data(web::Data::new(ctx.metrics.clone()))
            .app_data(web::Data::new(ctx.oidc_config.clone()))
            .app_data(web::Data::new(ctx.keyset.clone())) // RFC 9701 signing key present
            .app_data(web::Data::new(false)) // stateless
            .app_data(web::Data::new(config)) // public_introspection = true
            .service(web::scope("/oauth").route(
                "/introspect",
                web::post().to(oauth2_actix::handlers::token::introspect),
            ))
            .service(web::scope("/.well-known").route(
                "/oauth-authorization-server",
                web::get().to(oauth2_actix::handlers::wellknown::openid_configuration),
            )),
    )
    .await;

    // Anonymous JSON request → 401 invalid_client (RFC 9701 §8.2 overrides public_introspection).
    let json_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(json_resp.status(), 401);
    let body: serde_json::Value = test::read_body_json(json_resp).await;
    assert_eq!(body["error"], serde_json::json!("invalid_client"));

    // Anonymous JWT request → 400 invalid_request.
    let jwt_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(jwt_resp.status(), 400);

    // Invalid credentials → 401 invalid_client.
    let bad_auth_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header(("Authorization", basic_auth("client-cc", "wrong-secret")))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(bad_auth_resp.status(), 401);
    let bad_body: serde_json::Value = test::read_body_json(bad_auth_resp).await;
    assert_eq!(bad_body["error"], serde_json::json!("invalid_client"));

    // Authenticated JSON request → 200 active:true.
    let auth_json_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((
                "Authorization",
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(auth_json_resp.status(), 200);
    let auth_json_body: serde_json::Value = test::read_body_json(auth_json_resp).await;
    assert_eq!(auth_json_body["active"], serde_json::json!(true));

    // Authenticated JWT request → 200 signed token-introspection+jwt.
    let auth_jwt_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((
                "Authorization",
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(auth_jwt_resp.status(), 200);
    assert_eq!(
        auth_jwt_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/token-introspection+jwt")
    );

    // Discovery must not advertise `none` when an asymmetric signing key is active.
    let meta_resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/.well-known/oauth-authorization-server")
            .to_request(),
    )
    .await;
    assert_eq!(meta_resp.status(), 200);
    let meta: serde_json::Value = test::read_body_json(meta_resp).await;
    let auth_methods = meta["introspection_endpoint_auth_methods_supported"]
        .as_array()
        .expect("auth methods array");
    assert!(
        !auth_methods.iter().any(|m| m == "none"),
        "discovery must omit `none` when RS256 signing key is active: {meta}"
    );
}

/// The legacy anonymous JSON mode only remains available when RFC 9701 is NOT
/// active — i.e. `public_introspection` on and no asymmetric signing key wired
/// (discovery then advertises no `introspection_signing_alg_values_supported`
/// and lists `none` as an introspection auth method). In that configuration an
/// anonymous JSON request still returns the PII-scrubbed 200.
#[actix_web::test]
async fn public_mode_anonymous_json_stays_200_without_signing_key() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;

    let mut config = oauth2_config::Config::default();
    config.jwt.public_introspection = true;

    // No KeySet wired: RFC 9701 signing is inactive, so the legacy anonymous
    // JSON behaviour is preserved.
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(ctx.token_pool.clone()))
            .app_data(web::Data::new(ctx.client_actor.clone()))
            .app_data(web::Data::new(ctx.auth_actor.clone()))
            .app_data(web::Data::new(ctx.jwt_secret.clone()))
            .app_data(web::Data::new(ctx.metrics.clone()))
            .app_data(web::Data::new(ctx.oidc_config.clone()))
            .app_data(web::Data::new(false)) // stateless
            .app_data(web::Data::new(config)) // public_introspection = true
            .service(web::scope("/oauth").route(
                "/introspect",
                web::post().to(oauth2_actix::handlers::token::introspect),
            )),
    )
    .await;

    let json_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(json_resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(json_resp).await;
    assert_eq!(body["active"], serde_json::json!(true));
}

#[actix_web::test]
async fn expired_token_introspection_returns_minimal_inactive_without_claims() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;

    let stateless_storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("mem storage");
    stateless_storage.init().await.expect("init storage");
    let stateless_actor = oauth2_actix::actors::TokenActor::new(
        stateless_storage,
        ctx.jwt_secret.clone(),
        ISSUER.to_string(),
    )
    .with_keyset(ctx.keyset.clone())
    .start();
    let stateless_pool = TokenActorPool::new(vec![stateless_actor]);

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(stateless_pool))
            .app_data(web::Data::new(ctx.client_actor.clone()))
            .app_data(web::Data::new(ctx.auth_actor.clone()))
            .app_data(web::Data::new(ctx.jwt_secret.clone()))
            .app_data(web::Data::new(ctx.metrics.clone()))
            .app_data(web::Data::new(ctx.oidc_config.clone()))
            .app_data(web::Data::new(ctx.keyset.clone()))
            .app_data(web::Data::new(true)) // stateless = true
            .service(web::scope("/oauth").route(
                "/introspect",
                web::post().to(oauth2_actix::handlers::token::introspect),
            ))
            .service(
                web::scope("/.well-known")
                    .route(
                        "/oauth-authorization-server",
                        web::get().to(oauth2_actix::handlers::wellknown::openid_configuration),
                    )
                    .route(
                        "/jwks.json",
                        web::get().to(oauth2_actix::handlers::wellknown::jwks),
                    ),
            ),
    )
    .await;

    // Issue a JWT access token that expired 10s ago: within jsonwebtoken's 60s
    // leeway so ValidateTokenStateless returns Ok(token), exercising the
    // handler's final `!token.is_valid()` boundary (RFC 9701 §5).
    let mut claims = oauth2_core::models::token::Claims::new(
        "alice".to_string(),
        "client-cc".to_string(),
        "read".to_string(),
        -10,
        ISSUER,
    );
    claims.iat = claims.exp - 60;
    let signing_key = ctx
        .keyset
        .read()
        .await
        .current_for_alg(KeyAlgorithm::RS256)
        .expect("rs256 key")
        .clone();
    let expired_token = claims
        .encode_with_key(&signing_key)
        .expect("encode expired jwt");

    let json_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((
                "Authorization",
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", expired_token.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(json_resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(json_resp).await;
    assert_eq!(body, serde_json::json!({ "active": false }));

    let jwt_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((
                "Authorization",
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .insert_header((ACCEPT, "application/token-introspection+jwt"))
            .set_form([("token", expired_token.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(jwt_resp.status(), 200);
    let jwt = std::str::from_utf8(&test::read_body(jwt_resp).await)
        .expect("utf8")
        .to_string();
    let jwks = fetch_jwks!(app);
    let verified = verify_via_jwks(&jwks, &jwt, "client-cc");
    assert_eq!(
        verified["token_introspection"],
        serde_json::json!({ "active": false })
    );
}

#[actix_web::test]
async fn transient_server_error_propagates_500_instead_of_inactive() {
    let client = Client::new(
        "client-cc".to_string(),
        "test-only-cc-secret".to_string(),
        vec![],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "cc".to_string(),
    );
    let ctx = setup(vec![client]).await;
    let at = issue_token(&ctx, "client-cc").await;

    // Hold a write lock on the actor's separate keyset so ValidateTokenStateless
    // hits `keyset lock contended` (`server_error`) without deadlocking the
    // handler's own keyset read.
    let actor_ks = Arc::new(RwLock::new(ctx.keyset.read().await.clone()));
    let actor_storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("mem storage");
    actor_storage.init().await.expect("init storage");
    let contended_actor = oauth2_actix::actors::TokenActor::new(
        actor_storage,
        ctx.jwt_secret.clone(),
        ISSUER.to_string(),
    )
    .with_keyset(actor_ks.clone())
    .start();
    let contended_pool = TokenActorPool::new(vec![contended_actor]);
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(contended_pool))
            .app_data(web::Data::new(ctx.client_actor.clone()))
            .app_data(web::Data::new(ctx.auth_actor.clone()))
            .app_data(web::Data::new(ctx.jwt_secret.clone()))
            .app_data(web::Data::new(ctx.metrics.clone()))
            .app_data(web::Data::new(ctx.oidc_config.clone()))
            .app_data(web::Data::new(ctx.keyset.clone()))
            .app_data(web::Data::new(true))
            .service(web::scope("/oauth").route(
                "/introspect",
                web::post().to(oauth2_actix::handlers::token::introspect),
            )),
    )
    .await;

    let _guard = actor_ks.write().await;
    let resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/oauth/introspect")
            .insert_header((
                "Authorization",
                basic_auth("client-cc", "test-only-cc-secret"),
            ))
            .set_form([("token", at.as_str())])
            .to_request(),
    )
    .await;
    assert_eq!(
        resp.status(),
        500,
        "transient server_error must not become 200 inactive"
    );
}
