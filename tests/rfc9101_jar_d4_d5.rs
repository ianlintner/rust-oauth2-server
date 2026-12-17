//! D4 / D5 regression tests (Epic R-10).
//!
//! D4 (reject unsigned JAR by default) and D5 (PS256/ES256 for
//! `private_key_jwt`) applied to JAR processing and the token endpoint's
//! client-assertion validation.
//!
//! D4: an `alg=none` request object is rejected by default (`invalid_request_object`),
//! unless the client opts in via `allow_unsigned_request_object`. Signed
//! RS256/PS256/ES256 request objects still verify.
//!
//! D5: `private_key_jwt` accepts RS256, PS256 and ES256 (key `kty`/`alg`
//! consistency enforced); HS*/`none` assertions are rejected. Discovery
//! publishes `token_endpoint_auth_signing_alg_values_supported`.

use actix::{Actor, Addr};
use actix_web::{test, web, App};
use std::sync::Arc;
use tokio::sync::RwLock;

use oauth2_actix::actors::TokenActorPool;
use oauth2_actix::handlers::wellknown::OidcConfig;
use oauth2_core::{Client, OAuth2Error, User};
use oauth2_observability::Metrics;

const ISSUER: &str = "http://localhost";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn setup_clients(
    clients: Vec<Client>,
) -> (
    TokenActorPool,
    Addr<oauth2_actix::actors::ClientActor>,
    Addr<oauth2_actix::actors::AuthActor>,
    String,
    Metrics,
    OidcConfig,
) {
    oauth2_core::at_rest::init_at_rest_key("test-at-rest-key");
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("create storage");
    storage.init().await.expect("init");

    for client in clients {
        storage.save_client(&client).await.expect("save client");
    }

    let now = chrono::Utc::now();
    let user = User {
        id: "user_d4d5".to_string(),
        username: "user_d4d5".to_string(),
        password_hash: "unused".to_string(),
        email: "user_d4d5@example.test".to_string(),
        enabled: true,
        role: "user".to_string(),
        created_at: now,
        updated_at: now,
    };
    storage.save_user(&user).await.expect("save user");

    let jwt_secret = "test_jwt_secret".to_string();
    let metrics = Metrics::new().expect("metrics");

    let token_actor = oauth2_actix::actors::TokenActor::new(
        storage.clone(),
        jwt_secret.clone(),
        ISSUER.to_string(),
    )
    .start();
    let token_pool = TokenActorPool::new(vec![token_actor]);
    let client_actor = oauth2_actix::actors::ClientActor::new(storage.clone()).start();
    let auth_actor = oauth2_actix::actors::AuthActor::new(storage.clone()).start();

    let oidc_config = OidcConfig {
        issuer: ISSUER.to_string(),
        jwt_secret: jwt_secret.clone(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };

    (
        token_pool,
        client_actor,
        auth_actor,
        jwt_secret,
        metrics,
        oidc_config,
    )
}

/// Build an unsigned (alg=none) JAR — empty signature part.
fn make_unsigned_jar(claims: serde_json::Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let header_json = r#"{"alg":"none","typ":"JWT"}"#;
    let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap().as_slice());
    format!("{header_b64}.{payload_b64}.")
}

// ---------------------------------------------------------------------------
// D4: unsigned JAR rejected by default, accepted on opt-in
// ---------------------------------------------------------------------------

/// D4: an `alg=none` request object is rejected by default, surfacing
/// `invalid_request_object` (not the generic missing-`redirect_uri`
/// `invalid_request`).
#[actix_web::test]
async fn d4_unsigned_jar_rejected_by_default() {
    let mut client = Client::new(
        "client_d4_reject".to_string(),
        "".to_string(),
        vec!["https://cb.example/cb".to_string()],
        vec!["authorization_code".to_string()],
        "openid read".to_string(),
        "test".to_string(),
    );
    client.token_endpoint_auth_method = "none".to_string();
    // allow_unsigned_request_object stays false (default).

    let (token_pool, client_actor, auth_actor, jwt_secret, metrics, oidc_config) =
        setup_clients(vec![client]).await;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/authorize",
                web::get().to(oauth2_actix::handlers::oauth::authorize),
            )),
    )
    .await;

    let jar = make_unsigned_jar(serde_json::json!({
        "redirect_uri": "https://cb.example/cb",
        "scope": "openid read",
    }));

    // NOTE: no outer `redirect_uri` — carried only inside the JAR. The request
    // object must be rejected for its `alg=none` signature before the missing
    // outer `redirect_uri` check fires.
    let req = test::TestRequest::get()
        .uri(&format!(
            "/oauth/authorize?response_type=code&client_id=client_d4_reject&request={jar}"
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(
        resp.status(),
        400,
        "unsigned JAR must be rejected by default"
    );
    let body: OAuth2Error = test::read_body_json(resp).await;
    assert_eq!(
        body.error, "invalid_request_object",
        "must surface invalid_request_object, not invalid_request"
    );
}

/// D4: the same unsigned JAR is accepted when the client opts in via
/// `allow_unsigned_request_object`.
#[actix_web::test]
async fn d4_unsigned_jar_accepted_when_opted_in() {
    let mut client = Client::new(
        "client_d4_optin".to_string(),
        "".to_string(),
        vec!["https://cb.example/cb".to_string()],
        vec!["authorization_code".to_string()],
        "openid read".to_string(),
        "test".to_string(),
    );
    client.token_endpoint_auth_method = "none".to_string();
    client.allow_unsigned_request_object = true;

    let (token_pool, client_actor, auth_actor, jwt_secret, metrics, oidc_config) =
        setup_clients(vec![client]).await;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/authorize",
                web::get().to(oauth2_actix::handlers::oauth::authorize),
            )),
    )
    .await;

    let jar = make_unsigned_jar(serde_json::json!({
        "redirect_uri": "https://cb.example/cb",
        "scope": "openid read",
    }));

    let req = test::TestRequest::get()
        .uri(&format!(
            "/oauth/authorize?response_type=code&client_id=client_d4_optin\
             &redirect_uri=https%3A%2F%2Fcb.example%2Fcb&scope=read&request={jar}"
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    // With a valid opted-in unsigned JAR, authorize proceeds (redirect to
    // login/consent — never a 400 invalid_request_object).
    assert_ne!(
        resp.status(),
        400,
        "opted-in unsigned JAR must not be rejected"
    );
}

// ---------------------------------------------------------------------------
// D5: private_key_jwt accepts RS256 / PS256 / ES256
// ---------------------------------------------------------------------------

/// Build a `private_key_jwt` client with the given JWKS.
fn pkj_client(client_id: &str, jwks: serde_json::Value) -> Client {
    let mut client = Client::new(
        client_id.to_string(),
        "placeholder_secret_not_used!!!".to_string(),
        vec!["https://app.example/cb".to_string()],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "pkj client".to_string(),
    );
    client.token_endpoint_auth_method = "private_key_jwt".to_string();
    client.jwks = serde_json::to_string(&jwks).unwrap();
    client
}

/// Standard `private_key_jwt` assertion claims.
fn assertion_claims(client_id: &str) -> serde_json::Value {
    let now = chrono::Utc::now().timestamp();
    serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": format!("{ISSUER}/oauth/token"),
        "exp": now + 300,
        "iat": now,
        "jti": uuid::Uuid::new_v4().to_string(),
    })
}

/// Build an RSA assertion (RS256 or PS256), signed with the given private key.
fn rsa_assertion(
    alg: jsonwebtoken::Algorithm,
    kid: &str,
    private_key: &rsa::PrivateKey,
    client_id: &str,
) -> String {
    use rsa::pkcs8::EncodePrivateKey;

    let claims = assertion_claims(client_id);
    let pem = private_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .expect("encode PEM");
    let encoding_key =
        jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).expect("encoding key from PEM");
    let mut header = jsonwebtoken::Header::new(alg);
    header.kid = Some(kid.to_string());
    jsonwebtoken::encode(&header, &claims, &encoding_key).expect("encode JWT")
}

/// Build an ES256 assertion signed with a P-256 private key.
fn es256_assertion(kid: &str, signing_key: &p256::ecdsa::SigningKey, client_id: &str) -> String {
    use p256::pkcs8::EncodePrivateKey;

    let claims = assertion_claims(client_id);
    let der = signing_key.to_pkcs8_der().expect("pkcs8 der");
    let encoding_key = jsonwebtoken::EncodingKey::from_ec_der(der.as_bytes());
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(kid.to_string());
    jsonwebtoken::encode(&header, &claims, &encoding_key).expect("encode JWT")
}

/// D5: `private_key_jwt` accepts a PS256 client assertion.
#[actix_web::test]
async fn d5_private_key_jwt_ps256_accepted() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use rsa::traits::PublicKeyParts;

    let private_key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("gen RSA");
    let public_key = private_key.to_public_key();
    let n = URL_SAFE_NO_PAD.encode(public_key.n_bytes().as_ref());
    let e = URL_SAFE_NO_PAD.encode(public_key.e_bytes().as_ref());
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "ps256-kid",
            "use": "sig",
            "alg": "PS256",
            "n": n,
            "e": e,
        }]
    });
    let client = pkj_client("client_ps256", jwks);
    let (token_pool, client_actor, auth_actor, jwt_secret, metrics, oidc_config) =
        setup_clients(vec![client]).await;
    let keyset = Arc::new(RwLock::new(oauth2_core::models::key_set::KeySet::default()));
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(keyset))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            )),
    )
    .await;

    let assertion = rsa_assertion(
        jsonwebtoken::Algorithm::PS256,
        "ps256-kid",
        &private_key,
        "client_ps256",
    );
    let form_body = format!(
        "grant_type=client_credentials&client_id=client_ps256\
         &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion={assertion}&scope=read"
    );
    let req = test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form_body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200, "PS256 private_key_jwt must be accepted");
}

/// D5: `private_key_jwt` accepts an ES256 client assertion (P-256 key).
#[actix_web::test]
async fn d5_private_key_jwt_es256_accepted() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let signing_key = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let verifying_key = signing_key.verifying_key();
    let encoded = verifying_key.to_encoded_point(false);
    let x = URL_SAFE_NO_PAD.encode(encoded.x().expect("x coord"));
    let y = URL_SAFE_NO_PAD.encode(encoded.y().expect("y coord"));

    let jwks = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "kid": "es256-kid",
            "use": "sig",
            "alg": "ES256",
            "crv": "P-256",
            "x": x,
            "y": y,
        }]
    });
    let client = pkj_client("client_es256", jwks);
    let (token_pool, client_actor, auth_actor, jwt_secret, metrics, oidc_config) =
        setup_clients(vec![client]).await;
    let keyset = Arc::new(RwLock::new(oauth2_core::models::key_set::KeySet::default()));
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(keyset))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            )),
    )
    .await;

    let assertion = es256_assertion("es256-kid", &signing_key, "client_es256");
    let form_body = format!(
        "grant_type=client_credentials&client_id=client_es256\
         &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion={assertion}&scope=read"
    );
    let req = test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form_body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200, "ES256 private_key_jwt must be accepted");
}

/// D5: `private_key_jwt` rejects an HS256 (symmetric) client assertion.
#[actix_web::test]
async fn d5_private_key_jwt_rejects_hs256() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use rsa::traits::PublicKeyParts;

    // Register the client with an RSA JWKS (so it's a valid private_key_jwt
    // client), but sign the assertion with HS256 using a shared secret — the
    // algorithm must be rejected by the allow-list.
    let private_key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("gen RSA");
    let public_key = private_key.to_public_key();
    let n = URL_SAFE_NO_PAD.encode(public_key.n_bytes().as_ref());
    let e = URL_SAFE_NO_PAD.encode(public_key.e_bytes().as_ref());
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "rsa-kid",
            "use": "sig",
            "alg": "RS256",
            "n": n,
            "e": e,
        }]
    });
    let client = pkj_client("client_hs256", jwks);
    let (token_pool, client_actor, auth_actor, jwt_secret, metrics, oidc_config) =
        setup_clients(vec![client]).await;
    let keyset = Arc::new(RwLock::new(oauth2_core::models::key_set::KeySet::default()));
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(keyset))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            )),
    )
    .await;

    let claims = assertion_claims("client_hs256");
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
    header.kid = Some("rsa-kid".to_string());
    let assertion = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(b"a-shared-secret-that-is-long-enough"),
    )
    .expect("encode HS256");

    let form_body = format!(
        "grant_type=client_credentials&client_id=client_hs256\
         &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion={assertion}&scope=read"
    );
    let req = test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form_body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 401, "HS256 private_key_jwt must be rejected");
    let body: OAuth2Error = test::read_body_json(resp).await;
    assert_eq!(body.error, "invalid_client");
}

/// D5: `private_key_jwt` rejects an unsigned (`alg=none`) client assertion.
#[actix_web::test]
async fn d5_private_key_jwt_rejects_none() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use rsa::traits::PublicKeyParts;

    let private_key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("gen RSA");
    let public_key = private_key.to_public_key();
    let n = URL_SAFE_NO_PAD.encode(public_key.n_bytes().as_ref());
    let e = URL_SAFE_NO_PAD.encode(public_key.e_bytes().as_ref());
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "rsa-kid",
            "use": "sig",
            "alg": "RS256",
            "n": n,
            "e": e,
        }]
    });
    let client = pkj_client("client_alg_none", jwks);
    let (token_pool, client_actor, auth_actor, jwt_secret, metrics, oidc_config) =
        setup_clients(vec![client]).await;
    let keyset = Arc::new(RwLock::new(oauth2_core::models::key_set::KeySet::default()));
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(keyset))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            )),
    )
    .await;

    let claims = assertion_claims("client_alg_none");
    // alg=none → empty signature part.
    let header_b64 = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#.as_bytes());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap().as_slice());
    let assertion = format!("{header_b64}.{payload_b64}.");

    let form_body = format!(
        "grant_type=client_credentials&client_id=client_alg_none\
         &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion={assertion}&scope=read"
    );
    let req = test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form_body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status(),
        401,
        "alg=none private_key_jwt must be rejected"
    );
    let body: OAuth2Error = test::read_body_json(resp).await;
    assert_eq!(body.error, "invalid_client");
}

/// D5: kty/alg mismatch (RSA key with an ES256 assertion) is rejected.
#[actix_web::test]
async fn d5_private_key_jwt_rejects_kty_alg_mismatch() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use rsa::traits::PublicKeyParts;

    // Client's JWKS carries an RSA key, but the assertion header says ES256.
    let private_key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("gen RSA");
    let public_key = private_key.to_public_key();
    let n = URL_SAFE_NO_PAD.encode(public_key.n_bytes().as_ref());
    let e = URL_SAFE_NO_PAD.encode(public_key.e_bytes().as_ref());
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "rsa-kid",
            "use": "sig",
            "alg": "RS256",
            "n": n,
            "e": e,
        }]
    });
    let client = pkj_client("client_kty_mismatch", jwks);
    let (token_pool, client_actor, auth_actor, jwt_secret, metrics, oidc_config) =
        setup_clients(vec![client]).await;
    let keyset = Arc::new(RwLock::new(oauth2_core::models::key_set::KeySet::default()));
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(keyset))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            )),
    )
    .await;

    // Sign with an unrelated EC key but present ES256 in the header.
    use p256::pkcs8::EncodePrivateKey;
    let signing_key = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let claims = assertion_claims("client_kty_mismatch");
    let der = signing_key.to_pkcs8_der().expect("pkcs8 der");
    let encoding_key = jsonwebtoken::EncodingKey::from_ec_der(der.as_bytes());
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("rsa-kid".to_string());
    let assertion = jsonwebtoken::encode(&header, &claims, &encoding_key).expect("encode");

    let form_body = format!(
        "grant_type=client_credentials&client_id=client_kty_mismatch\
         &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion={assertion}&scope=read"
    );
    let req = test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form_body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 401, "kty/alg mismatch must be rejected");
    let body: OAuth2Error = test::read_body_json(resp).await;
    assert_eq!(body.error, "invalid_client");
}

/// D5: discovery publishes `token_endpoint_auth_signing_alg_values_supported`
/// with exactly {RS256, PS256, ES256}.
#[actix_web::test]
async fn d5_discovery_publishes_assertion_alg_values() {
    let oidc_config = OidcConfig {
        issuer: ISSUER.to_string(),
        jwt_secret: "test_jwt_secret".to_string(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };
    let app = test::init_service(App::new().app_data(web::Data::new(oidc_config)).service(
        web::scope("/.well-known").route(
            "/openid-configuration",
            web::get().to(oauth2_actix::handlers::wellknown::openid_configuration),
        ),
    ))
    .await;

    let req = test::TestRequest::get()
        .uri("/.well-known/openid-configuration")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;

    let algs = body
        .get("token_endpoint_auth_signing_alg_values_supported")
        .and_then(|v| v.as_array())
        .expect("token_endpoint_auth_signing_alg_values_supported must be an array");
    let algs: Vec<&str> = algs.iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(algs, vec!["RS256", "PS256", "ES256"]);

    // `none` must not appear, and HS* must not be advertised for
    // private_key_jwt client assertions.
    assert!(!algs.contains(&"none"));
    assert!(!algs.contains(&"HS256"));
}
