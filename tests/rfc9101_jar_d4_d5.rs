//! D4 / D5 regression tests (Epic R-10).
//!
//! D4 (reject unsigned JAR by default) and D5 (PS256/ES256 for
//! `private_key_jwt`) applied to JAR processing and the token endpoint's
//! client-assertion validation.
//!
//! D4: an `alg=none` request object is rejected by default (`invalid_request_object`),
//! unless an operator enables `allow_unsigned_request_object` for a public client. Signed
//! RS256/PS256/ES256 request objects still verify.
//!
//! D5: `private_key_jwt` accepts RS256, PS256 and ES256 (key `kty`/`alg`
//! consistency enforced); HS*/`none` assertions are rejected. Discovery
//! publishes `token_endpoint_auth_signing_alg_values_supported`.

use actix::{Actor, Addr};
use actix_session::SessionExt;
use actix_web::{dev::Service, test, web, App};
use jsonwebtoken::{encode, jwk::Jwk, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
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
    assert_unsigned_rejected(client).await;
}

#[actix_web::test]
async fn confidential_clients_reject_unsigned_jar_even_with_opt_in() {
    for method in [
        "client_secret_basic",
        "client_secret_post",
        "client_secret_jwt",
        "private_key_jwt",
    ] {
        let mut client = Client::new(
            "client_d4_reject".into(),
            uuid::Uuid::new_v4().to_string(),
            vec!["https://cb.example/cb".into()],
            vec!["authorization_code".into()],
            "openid read".into(),
            "test".into(),
        );
        client.token_endpoint_auth_method = method.into();
        client.allow_unsigned_request_object = true;
        let jwk = Jwk::from_encoding_key(&es256_key(), Algorithm::ES256).unwrap();
        client.jwks = json!({"keys": [jwk]}).to_string();
        assert_unsigned_rejected(client).await;
    }
}

#[actix_web::test]
async fn unsigned_jar_without_registered_private_key_is_an_invalid_request_object() {
    let mut client = pkj_client("unconfigured", json!({}));
    client.jwks.clear();
    let jar = make_unsigned_jar(jar_claims(&client.client_id, "https://app.example/cb"));
    check_jar(client, &jar, false).await;
}

async fn assert_unsigned_rejected(client: Client) {
    let jar = make_unsigned_jar(jar_claims(&client.client_id, "https://cb.example/cb"));
    check_jar(client, &jar, false).await;
}

fn jar_claims(client_id: &str, redirect_uri: &str) -> Value {
    json!({
        "iss": client_id, "client_id": client_id, "aud": format!("{ISSUER}/oauth/authorize"),
        "exp": chrono::Utc::now().timestamp() + 300,
        "response_type": "code", "redirect_uri": redirect_uri, "scope": "read",
        "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "code_challenge_method": "S256",
    })
}

async fn check_jar(client: Client, jar: &str, accepted: bool) {
    let client_id = client.client_id.clone();
    let (token_pool, client_actor, auth_actor, jwt_secret, metrics, oidc_config) =
        setup_clients(vec![client]).await;
    let app = test::init_service(
        App::new()
            .wrap_fn(|req, svc| {
                req.get_session().insert("user_id", "user_d4d5").unwrap();
                svc.call(req)
            })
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

    // The redirect URI and PKCE parameters are carried only inside the JAR.
    let req = test::TestRequest::get()
        .uri(&format!(
            "/oauth/authorize?response_type=code&client_id={client_id}&request={jar}"
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    if accepted {
        assert_eq!(resp.status(), 302);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location
                .split(['?', '&'])
                .any(|p| p.strip_prefix("code=").is_some_and(|s| !s.is_empty())),
            "expected code redirect: {location}"
        );
        assert!(!location.contains("error="));
    } else {
        assert_eq!(resp.status(), 400);
        let body: OAuth2Error = test::read_body_json(resp).await;
        assert_eq!(body.error, "invalid_request_object");
    }
}

/// D4: the same unsigned JAR is accepted when the operator enables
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
    let jar = make_unsigned_jar(jar_claims(&client.client_id, "https://cb.example/cb"));
    check_jar(client, &jar, true).await;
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
        vec![
            "client_credentials".to_string(),
            "authorization_code".to_string(),
        ],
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

fn es256_key() -> jsonwebtoken::EncodingKey {
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    let pair =
        EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("generate P-256 key");
    let der = pair.to_pkcs8v1().expect("encode PKCS#8");
    jsonwebtoken::EncodingKey::from_ec_der(der.as_ref())
}

/// Build an ES256 assertion signed with a P-256 private key.
fn es256_assertion(kid: &str, signing_key: &jsonwebtoken::EncodingKey, client_id: &str) -> String {
    let claims = assertion_claims(client_id);
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(kid.to_string());
    jsonwebtoken::encode(&header, &claims, signing_key).expect("encode JWT")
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
    let assertion = rsa_assertion(Algorithm::PS256, "ps256-kid", &private_key, "client_ps256");
    check_assertion(client, &assertion, true).await;
}

async fn check_assertion(client: Client, assertion: &str, accepted: bool) {
    let client_id = client.client_id.clone();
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

    let form_body = format!(
        "grant_type=client_credentials&client_id={client_id}\
         &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion={assertion}&scope=read"
    );
    let req = test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(form_body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    if accepted {
        assert_eq!(resp.status(), 200);
    } else {
        assert_eq!(resp.status(), 401);
        let body: OAuth2Error = test::read_body_json(resp).await;
        assert_eq!(body.error, "invalid_client");
    }
}

fn rsa_key() -> EncodingKey {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
    EncodingKey::from_rsa_der(key.to_pkcs1_der().unwrap().as_bytes())
}

#[actix_web::test]
async fn signed_jar_requires_valid_signature_for_each_supported_algorithm() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let rsa = rsa_key();
    let ec = es256_key();
    for (alg, key) in [
        (Algorithm::RS256, &rsa),
        (Algorithm::PS256, &rsa),
        (Algorithm::ES256, &ec),
    ] {
        let jwk = Jwk::from_encoding_key(key, alg).unwrap();
        let client = pkj_client("signed", json!({"keys": [jwk]}));
        let jar = encode(
            &Header::new(alg),
            &jar_claims("signed", "https://app.example/cb"),
            key,
        )
        .unwrap();
        check_jar(client.clone(), &jar, true).await;

        let (input, signature) = jar.rsplit_once('.').unwrap();
        let mut bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
        bytes[0] ^= 1;
        let tampered = format!("{input}.{}", URL_SAFE_NO_PAD.encode(bytes));
        check_jar(client, &tampered, false).await;
    }
}

// Sign valid inputs for each endpoint. Only the registered metadata varies.
async fn check_jwk(header: &Header, key: &EncodingKey, keys: Value, accepted: bool) {
    let client = pkj_client("metadata", json!({"keys": keys}));
    let assertion = encode(header, &assertion_claims("metadata"), key).unwrap();
    let jar = encode(
        header,
        &jar_claims("metadata", "https://app.example/cb"),
        key,
    )
    .unwrap();
    check_jar(client.clone(), &jar, accepted).await;
    check_assertion(client, &assertion, accepted).await;
}

#[actix_web::test]
async fn jwk_es256_requires_p256() {
    let key = es256_key();
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("ec".into());
    let mut jwk = json!(Jwk::from_encoding_key(&key, header.alg).unwrap());
    jwk["kid"] = json!("ec");
    for crv in ["P-384", "secp256k1"] {
        jwk["crv"] = json!(crv);
        check_jwk(&header, &key, json!([jwk]), false).await;
    }
    jwk.as_object_mut().unwrap().remove("crv");
    check_jwk(&header, &key, json!([jwk]), false).await;
}

#[actix_web::test]
async fn jwk_use_must_allow_signatures() {
    let key = es256_key();
    let header = Header::new(Algorithm::ES256);
    let mut jwk = json!(Jwk::from_encoding_key(&key, header.alg).unwrap());
    for usage in [json!("enc"), json!(false), Value::Null] {
        jwk["use"] = usage;
        check_jwk(&header, &key, json!([jwk]), false).await;
    }
}

#[actix_web::test]
async fn jwk_alg_must_be_absent_or_a_matching_string() {
    let key = rsa_key();
    let header = Header::new(Algorithm::PS256);
    let mut jwk = json!(Jwk::from_encoding_key(&key, header.alg).unwrap());
    for alg in [json!(42), Value::Null, json!("RS256")] {
        jwk["alg"] = alg;
        check_jwk(&header, &key, json!([jwk]), false).await;
    }
    jwk.as_object_mut().unwrap().remove("alg");
    check_jwk(&header, &key, json!([jwk]), true).await;
}

#[actix_web::test]
async fn jwk_kidless_selection_skips_incompatible_rsa_keys() {
    let key = rsa_key();
    let mut header = Header::new(Algorithm::PS256);
    let mut signing = json!(Jwk::from_encoding_key(&key, header.alg).unwrap());
    signing["kid"] = json!("signing");
    signing["use"] = json!("sig");
    let mut other = json!(Jwk::from_encoding_key(&rsa_key(), Algorithm::RS256).unwrap());
    other["kid"] = json!("other");
    check_jwk(&header, &key, json!([other, signing]), true).await;
    other["alg"] = json!("PS256");
    other["use"] = json!("enc");
    check_jwk(&header, &key, json!([other, signing]), true).await;
    header.kid = Some("other".into());
    check_jwk(&header, &key, json!([other, signing]), false).await;
}

/// D5: `private_key_jwt` accepts an ES256 client assertion (P-256 key).
#[actix_web::test]
async fn d5_private_key_jwt_es256_accepted() {
    let signing_key = es256_key();
    let mut jwk =
        jsonwebtoken::jwk::Jwk::from_encoding_key(&signing_key, jsonwebtoken::Algorithm::ES256)
            .expect("derive public P-256 JWK");
    jwk.common.key_id = Some("es256-kid".to_string());
    jwk.common.public_key_use = Some(jsonwebtoken::jwk::PublicKeyUse::Signature);
    let jwks = serde_json::json!({"keys": [jwk]});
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
    let assertion = es256_assertion("rsa-kid", &es256_key(), "client_kty_mismatch");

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

/// Neither discovery document should advertise `none` or HMAC for either use.
#[actix_web::test]
async fn d5_discovery_publishes_assertion_and_request_object_alg_values() {
    let oidc_config = OidcConfig {
        issuer: ISSUER.to_string(),
        jwt_secret: "test_jwt_secret".to_string(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };
    use oauth2_actix::handlers::wellknown::openid_configuration;
    let app = test::init_service(
        App::new().app_data(web::Data::new(oidc_config)).service(
            web::scope("/.well-known")
                .route("/openid-configuration", web::get().to(openid_configuration))
                .route(
                    "/oauth-authorization-server",
                    web::get().to(openid_configuration),
                ),
        ),
    )
    .await;

    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        let req = test::TestRequest::get().uri(path).to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = test::read_body_json(resp).await;
        for field in [
            "token_endpoint_auth_signing_alg_values_supported",
            "request_object_signing_alg_values_supported",
        ] {
            assert_eq!(
                body[field],
                serde_json::json!(["RS256", "PS256", "ES256"]),
                "{path}: {field}"
            );
        }
    }
}
