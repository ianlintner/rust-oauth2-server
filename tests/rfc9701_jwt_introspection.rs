//! RFC 9701 — JWT Response for OAuth Token Introspection.
//!
//! These tests pin the *corrected* behavior required by epic R-10 ticket 1:
//!   - introspection JWTs are signed with the current asymmetric (RS256) key
//!     and carry its `kid`, so they verify against the published JWKS;
//!   - inactive / unknown / wrong-audience tokens are wrapped in a JWT whose
//!     `token_introspection` is exactly `{"active": false}` when the caller
//!     requested `application/token-introspection+jwt`;
//!   - an unauthenticated caller requesting the JWT form is refused with 400;
//!   - AS metadata advertises `introspection_signing_alg_values_supported`.

use actix::Actor;
use actix_web::{
    http::header::{ACCEPT, CONTENT_TYPE},
    test, web, App,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use oauth2_actix::actors::{CreateToken, TokenActorPool};
use oauth2_actix::handlers::wellknown::OidcConfig;
use oauth2_core::models::key_set::{Algorithm as KeyAlgorithm, KeySet, SigningKey};
use oauth2_core::{Client, IntrospectionResponse};
use oauth2_observability::Metrics;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use std::sync::Arc;
use tokio::sync::RwLock;

const ISSUER: &str = "https://auth.example.test";
const RS256_KID: &str = "seed-rs256";

/// Generate an RS256 signing key and return (private PEM, public key).
fn generate_rs256_key() -> (String, rsa::PublicKey) {
    let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("gen rsa");
    let public = rsa::PublicKey::from(&private);
    let pem = private
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("encode PEM")
        .to_string();
    (pem, public)
}

fn basic_auth(client_id: &str, secret: &str) -> String {
    use base64::engine::general_purpose::STANDARD;
    format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")))
}

/// Build the introspection app inline (matches the repo's everywhere-inline
/// pattern; returning `impl Service` from a helper is awkward with actix).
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
                )),
        )
        .await
    }};
}

/// Shared context: storage + actors + a KeySet holding one current RS256 key.
struct Ctx {
    public: rsa::PublicKey,
    keyset: Arc<RwLock<KeySet>>,
    token_pool: TokenActorPool,
    client_actor: actix::Addr<oauth2_actix::actors::ClientActor>,
    auth_actor: actix::Addr<oauth2_actix::actors::AuthActor>,
    jwt_secret: String,
    metrics: Metrics,
    oidc_config: OidcConfig,
}

async fn setup(clients: Vec<Client>) -> Ctx {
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
    .start();
    let token_pool = TokenActorPool::new(vec![token_actor]);
    let client_actor = oauth2_actix::actors::ClientActor::new(storage.clone()).start();
    let auth_actor = oauth2_actix::actors::AuthActor::new(storage).start();

    let (pem, public) = generate_rs256_key();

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
        public,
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
    let token = ctx
        .token_pool
        .route(client_id)
        .send(CreateToken {
            user_id: None,
            client_id: client_id.to_string(),
            scope: "read".to_string(),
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
        .expect("send")
        .expect("create token");
    token.access_token
}

/// Decode a compact JWS body into (header, claims) without signature validation.
fn decode_jwt(jwt: &str) -> (jsonwebtoken::Header, serde_json::Value) {
    let header = jsonwebtoken::decode_header(jwt).expect("valid JWT header");
    let mut parts = jwt.split('.');
    let _ = parts.next();
    let payload = parts.next().expect("payload");
    let decoded = URL_SAFE_NO_PAD.decode(payload).expect("decode payload");
    let claims: serde_json::Value = serde_json::from_slice(&decoded).expect("parse claims");
    (header, claims)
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

    let (header, _claims) = decode_jwt(jwt);
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    assert_eq!(header.kid.as_deref(), Some(RS256_KID));
    assert_eq!(header.typ.as_deref(), Some("token-introspection+jwt"));

    // Verify the signature against the JWKS public key (RFC 9701 §5).
    let n = URL_SAFE_NO_PAD.encode(oauth2_core::models::key_set::rsa_component_bytes(
        ctx.public.n().as_ref(),
    ));
    let e = URL_SAFE_NO_PAD.encode(oauth2_core::models::key_set::rsa_component_bytes(
        ctx.public.e(),
    ));
    let decoding_key = jsonwebtoken::DecodingKey::from_rsa_components(&n, &e).expect("rsa key");
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.validate_aud = false;
    validation.validate_exp = false;
    validation.set_required_spec_claims::<String>(&[]);
    let decoded = jsonwebtoken::decode::<serde_json::Value>(jwt, &decoding_key, &validation)
        .expect("verifies against JWKS public key");
    assert_eq!(
        decoded.claims["token_introspection"]["active"].as_bool(),
        Some(true)
    );
}

/// An unknown token yields a JWT whose `token_introspection` is exactly
/// `{"active": false}` (RFC 9701 §5).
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
    let (_header, claims) = decode_jwt(jwt);
    let ti = &claims["token_introspection"];
    assert_eq!(ti, &serde_json::json!({"active": false}));
}

/// A caller introspecting another client's token gets a JWT with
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
    let (_header, claims) = decode_jwt(jwt);
    let ti = &claims["token_introspection"];
    assert_eq!(ti, &serde_json::json!({"active": false}));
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
