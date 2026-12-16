//! RFC 8705 mTLS sender-constrained access token enforcement tests.
//!
//! Verifies that access tokens bound with `cnf.x5t#S256` succeed on
//! `/oauth/userinfo` only when the request carries the matching
//! `X-Client-Cert-Thumbprint` header, and are rejected with 401
//! `invalid_token` when the thumbprint is missing or differs.

use std::sync::Arc;

use actix::Actor;
use actix_web::{test, web, App};
use base64::{engine::general_purpose, Engine as _};
use tokio::sync::RwLock;

use oauth2_actix::actors::{AuthActor, ClientActor, TokenActor, TokenActorPool};
use oauth2_actix::handlers::jwks_cache::JwksCache;
use oauth2_actix::handlers::oauth;
use oauth2_actix::handlers::wellknown::{self, OidcConfig};
use oauth2_core::models::key_set::KeySet;
use oauth2_core::{AuthorizationCode, Client, User};
use oauth2_observability::Metrics;

const TEST_ISSUER: &str = "https://auth.example.com";
const TEST_JWT_SECRET: &str = "test-jwt-secret-for-mtls-binding-tests-only-32-chars-minimum";

#[actix_web::test]
async fn userinfo_enforces_cnf_x5t_s256_binding() {
    oauth2_core::at_rest::init_at_rest_key("test-at-rest-key");
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .unwrap();
    storage.init().await.unwrap();

    let mut mtls_client = Client::new(
        "client-mtls".to_string(),
        String::new(),
        vec!["https://client.example/callback".to_string()],
        vec![
            "authorization_code".to_string(),
            "client_credentials".to_string(),
        ],
        "openid read".to_string(),
        "mTLS Client".to_string(),
    );
    mtls_client.token_endpoint_auth_method = "tls_client_auth".to_string();
    mtls_client.tls_client_certificate_subject_dn =
        "CN=client-mtls,O=oauth2-conformance".to_string();
    storage.save_client(&mtls_client).await.unwrap();

    let mut regular_client = Client::new(
        "client-a".to_string(),
        "secret-a".to_string(),
        vec!["https://client.example/callback".to_string()],
        vec!["authorization_code".to_string()],
        "openid read".to_string(),
        "Regular Client".to_string(),
    );
    regular_client.token_endpoint_auth_method = "client_secret_basic".to_string();
    storage.save_client(&regular_client).await.unwrap();

    let user = User::new(
        "alice".to_string(),
        "$argon2id$v=19$m=19456,t=2,p=1$notused$notused".to_string(),
        "alice@conformance.invalid".to_string(),
    );
    let user_id = user.id.clone();
    storage.save_user(&user).await.unwrap();

    // Pre-issue two authorization codes: one for client-mtls, one for client-a.
    let code_mtls = "code-mtls-binding-test-1".to_string();
    let auth_code_mtls = AuthorizationCode::new(
        code_mtls.clone(),
        "client-mtls".to_string(),
        user_id.clone(),
        "https://client.example/callback".to_string(),
        "openid".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    storage
        .save_authorization_code(&auth_code_mtls)
        .await
        .unwrap();

    let code_plain = "code-plain-binding-test-2".to_string();
    let auth_code_plain = AuthorizationCode::new(
        code_plain.clone(),
        "client-a".to_string(),
        user_id,
        "https://client.example/callback".to_string(),
        "openid".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    storage
        .save_authorization_code(&auth_code_plain)
        .await
        .unwrap();

    let metrics = Metrics::new().expect("metrics");
    let oidc_config = OidcConfig {
        issuer: TEST_ISSUER.to_string(),
        jwt_secret: TEST_JWT_SECRET.to_string(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };
    let keyset = Arc::new(RwLock::new(KeySet::default()));
    let jwks_cache = Arc::new(RwLock::new(JwksCache::default()));

    let token_actor = TokenActorPool::new(vec![TokenActor::new(
        storage.clone(),
        TEST_JWT_SECRET.to_string(),
        TEST_ISSUER.to_string(),
    )
    .start()]);
    let client_actor = ClientActor::new(storage.clone()).start();
    let auth_actor = AuthActor::new(storage.clone()).start();

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token_actor))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(storage.clone()))
            .app_data(web::Data::new(TEST_JWT_SECRET.to_string()))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(keyset))
            .app_data(web::Data::new(jwks_cache))
            .app_data(web::Data::new(false))
            .service(
                web::scope("/oauth")
                    .route("/token", web::post().to(oauth::token))
                    .route("/userinfo", web::get().to(wellknown::userinfo)),
            ),
    )
    .await;

    // 1. Exchange code for mTLS-bound token with cert A.
    let thumb_a = "thumbprint-cert-a-aaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let thumb_b = "thumbprint-cert-b-bbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let dn = "CN=client-mtls,O=oauth2-conformance";

    let token_req = test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .insert_header(("X-Client-Cert-Thumbprint", thumb_a))
        .insert_header(("X-SSL-Client-S-DN", dn))
        .set_payload(format!(
            "grant_type=authorization_code&client_id=client-mtls&code={code_mtls}&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback"
        ))
        .to_request();
    let token_resp = test::call_service(&app, token_req).await;
    assert_eq!(token_resp.status(), 200);
    let token_json: serde_json::Value = test::read_body_json(token_resp).await;
    let bound_at = token_json["access_token"].as_str().unwrap().to_string();

    // 2. UserInfo with matching cert A succeeds (200).
    let ok_req = test::TestRequest::get()
        .uri("/oauth/userinfo")
        .insert_header(("Authorization", format!("Bearer {bound_at}")))
        .insert_header(("X-Client-Cert-Thumbprint", thumb_a))
        .to_request();
    let ok_resp = test::call_service(&app, ok_req).await;
    assert_eq!(ok_resp.status(), 200);

    // 3. UserInfo with different cert B MUST fail (401 invalid_token).
    let mismatch_req = test::TestRequest::get()
        .uri("/oauth/userinfo")
        .insert_header(("Authorization", format!("Bearer {bound_at}")))
        .insert_header(("X-Client-Cert-Thumbprint", thumb_b))
        .to_request();
    let mismatch_resp = test::call_service(&app, mismatch_req).await;
    assert_eq!(
        mismatch_resp.status(),
        401,
        "certificate-bound token presented over a different certificate must be rejected"
    );
    let err_json: serde_json::Value = test::read_body_json(mismatch_resp).await;
    assert_eq!(err_json["error"], "invalid_token");

    // 4. UserInfo with NO client certificate MUST also fail (401 invalid_token).
    let missing_cert_req = test::TestRequest::get()
        .uri("/oauth/userinfo")
        .insert_header(("Authorization", format!("Bearer {bound_at}")))
        .to_request();
    let missing_cert_resp = test::call_service(&app, missing_cert_req).await;
    assert_eq!(
        missing_cert_resp.status(),
        401,
        "certificate-bound token presented without a client certificate must be rejected"
    );

    // 5. Plain Bearer token (no cnf) still succeeds without X-Client-Cert-Thumbprint.
    let basic = general_purpose::STANDARD.encode("client-a:secret-a");
    let plain_token_req = test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .insert_header(("Authorization", format!("Basic {basic}")))
        .set_payload(format!(
            "grant_type=authorization_code&code={code_plain}&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback"
        ))
        .to_request();
    let plain_token_resp = test::call_service(&app, plain_token_req).await;
    assert_eq!(plain_token_resp.status(), 200);
    let plain_json: serde_json::Value = test::read_body_json(plain_token_resp).await;
    let plain_at = plain_json["access_token"].as_str().unwrap();

    let plain_userinfo_req = test::TestRequest::get()
        .uri("/oauth/userinfo")
        .insert_header(("Authorization", format!("Bearer {plain_at}")))
        .to_request();
    let plain_userinfo_resp = test::call_service(&app, plain_userinfo_req).await;
    assert_eq!(plain_userinfo_resp.status(), 200);
}
