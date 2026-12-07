//! RFC 7523 §3 / RFC 9700 §2.5 — client-assertion replay detection must
//! survive an AS restart. The in-memory `(client_id, jti)` guard alone forgets
//! everything on restart; a storage-backed check closes that gap.

use actix::Actor;
use actix_web::{test, web, App};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use oauth2_actix::actors::TokenActorPool;
use oauth2_actix::handlers::wellknown::OidcConfig;
use oauth2_core::Client;
use oauth2_observability::Metrics;
use oauth2_ports::DynStorage;

const ISSUER: &str = "https://auth.example.com";
const CLIENT_SECRET: &str = "replay_secret_for_hmac_jwt_1234";
const AT_REST_KEY: &str = "replay_test_at_rest_key_at_least_32_chars";

fn db_path(name: &str) -> String {
    let dir = std::env::var("TMPDIR").unwrap_or_else(|_| ".".to_string());
    std::path::Path::new(&dir)
        .join(format!("oauth2_client_assertion_replay_{name}.db"))
        .to_string_lossy()
        .to_string()
}

/// At-rest format v1 needs the process key installed before the client is
/// written so the HMAC secret is sealed and recoverable for client_secret_jwt.
fn init_at_rest_key() {
    let _ = oauth2_core::at_rest::init_at_rest_key(AT_REST_KEY);
}

async fn setup(db_path: &str, save_client: bool) -> DynStorage {
    init_at_rest_key();
    let storage = oauth2_storage_factory::create_storage(&format!("sqlite:{db_path}"))
        .await
        .expect("create storage");
    storage.init().await.expect("init");

    if save_client {
        let mut client = Client::new(
            "replay_client".to_string(),
            CLIENT_SECRET.to_string(),
            vec!["https://app.example/cb".to_string()],
            vec!["client_credentials".to_string()],
            "read".to_string(),
            "Replay Client".to_string(),
        );
        client.token_endpoint_auth_method = "client_secret_jwt".to_string();
        storage.save_client(&client).await.expect("save client");

        let stored = storage
            .get_client("replay_client")
            .await
            .expect("read client")
            .expect("stored client");
        assert!(
            stored.verify_secret(CLIENT_SECRET),
            "stored client secret must be a valid at-rest record"
        );
        assert_eq!(
            stored.symmetric_key().as_deref(),
            Some(CLIENT_SECRET.as_bytes()),
            "client_secret_jwt needs recoverable sealed key material"
        );
    }
    storage
}

fn assertion(jti: &str) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": "replay_client",
        "sub": "replay_client",
        "aud": format!("{ISSUER}/oauth/token"),
        "exp": now + 300,
        "iat": now,
        "jti": jti,
    });
    let key = EncodingKey::from_secret(b"replay_secret_for_hmac_jwt_1234");
    encode(&Header::new(Algorithm::HS256), &claims, &key).expect("encode assertion")
}

fn post_assertion(body: String) -> actix_web::test::TestRequest {
    test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("Content-Type", "application/x-www-form-urlencoded"))
        .set_payload(body)
}

fn token_body(assertion: &str) -> String {
    format!(
        "grant_type=client_credentials&client_id=replay_client\
         &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
         &client_assertion={assertion}&scope=read"
    )
}

#[actix_web::test]
async fn legacy_plaintext_client_secret_cannot_authenticate() {
    let path = db_path("legacy");
    let _ = std::fs::remove_file(&path);
    let token = assertion("legacy-jti");
    let jwt_secret = "replay_test_jwt_secret_at_least_32_chars".to_string();

    let storage = oauth2_storage_factory::create_storage(&format!("sqlite:{path}"))
        .await
        .expect("create storage");
    storage.init().await.expect("init");
    let mut client = Client::new(
        "replay_client".to_string(),
        CLIENT_SECRET.to_string(),
        vec!["https://app.example/cb".to_string()],
        vec!["client_credentials".to_string()],
        "read".to_string(),
        "Legacy Replay Client".to_string(),
    );
    client.token_endpoint_auth_method = "client_secret_jwt".to_string();
    storage.save_client(&client).await.expect("save client");
    // Simulate a pre-cutover row written directly: no at-rest record, so no
    // symmetric key material and no valid verifier.
    let raw = sqlx::SqlitePool::connect(&format!("sqlite:{path}"))
        .await
        .expect("connect raw sqlite");
    sqlx::query("UPDATE clients SET client_secret = ? WHERE client_id = 'replay_client'")
        .bind(CLIENT_SECRET)
        .execute(&raw)
        .await
        .expect("write legacy plaintext");

    let stored = storage
        .get_client("replay_client")
        .await
        .expect("read client")
        .expect("stored client");
    assert!(!stored.verify_secret(CLIENT_SECRET));
    assert!(stored.symmetric_key().is_none());

    let token_actor = oauth2_actix::actors::TokenActor::new(
        storage.clone(),
        jwt_secret.clone(),
        ISSUER.to_string(),
    )
    .start();
    let oidc_config = OidcConfig {
        issuer: ISSUER.to_string(),
        jwt_secret: jwt_secret.clone(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(TokenActorPool::new(vec![token_actor])))
            .app_data(web::Data::new(
                oauth2_actix::actors::ClientActor::new(storage.clone()).start(),
            ))
            .app_data(web::Data::new(
                oauth2_actix::actors::AuthActor::new(storage.clone()).start(),
            ))
            .app_data(web::Data::new(storage))
            .app_data(web::Data::new(jwt_secret.clone()))
            .app_data(web::Data::new(Metrics::new().expect("metrics")))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(std::sync::Arc::new(
                tokio::sync::RwLock::new(oauth2_core::models::key_set::KeySet::default()),
            )))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            )),
    )
    .await;

    assert_eq!(
        test::call_service(&app, post_assertion(token_body(&token)).to_request())
            .await
            .status(),
        401,
        "legacy plaintext client secret must not authenticate"
    );
    let _ = std::fs::remove_file(&path);
}

#[actix_web::test]
async fn client_assertion_replay_rejected_for_full_lifetime() {
    let path = db_path("lifetime");
    let _ = std::fs::remove_file(&path);
    let now = chrono::Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": "replay_client",
        "sub": "replay_client",
        "aud": format!("{ISSUER}/oauth/token"),
        "exp": now + 300,
        "iat": now,
        "jti": "full-lifetime-jti",
    });
    let key = EncodingKey::from_secret(b"replay_secret_for_hmac_jwt_1234");
    let token = encode(&Header::new(Algorithm::HS256), &claims, &key).expect("encode assertion");
    let jwt_secret = "replay_test_jwt_secret_at_least_32_chars".to_string();

    let storage = setup(&path, true).await;
    let token_actor = oauth2_actix::actors::TokenActor::new(
        storage.clone(),
        jwt_secret.clone(),
        ISSUER.to_string(),
    )
    .start();
    let oidc_config = OidcConfig {
        issuer: ISSUER.to_string(),
        jwt_secret: jwt_secret.clone(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(TokenActorPool::new(vec![token_actor])))
            .app_data(web::Data::new(
                oauth2_actix::actors::ClientActor::new(storage.clone()).start(),
            ))
            .app_data(web::Data::new(
                oauth2_actix::actors::AuthActor::new(storage.clone()).start(),
            ))
            .app_data(web::Data::new(storage))
            .app_data(web::Data::new(jwt_secret.clone()))
            .app_data(web::Data::new(Metrics::new().expect("metrics")))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(std::sync::Arc::new(
                tokio::sync::RwLock::new(oauth2_core::models::key_set::KeySet::default()),
            )))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            )),
    )
    .await;

    assert_eq!(
        test::call_service(&app, post_assertion(token_body(&token)).to_request())
            .await
            .status(),
        200,
        "first use at max lifetime succeeds"
    );
    // Discard the in-memory view so this checks the shared store alone.
    oauth2_actix::handlers::oauth::reset_jti_replay_guard_for_tests();
    assert_eq!(
        test::call_service(&app, post_assertion(token_body(&token)).to_request())
            .await
            .status(),
        401,
        "replay before exp must be rejected even after the guard resets"
    );
    let _ = std::fs::remove_file(&path);
}

#[actix_web::test]
async fn client_assertion_replay_detected_across_actor_restart() {
    let path = db_path("restart");
    let _ = std::fs::remove_file(&path);
    let jti = "restart-replay-jti-1";
    let token = assertion(jti);
    let jwt_secret = "replay_test_jwt_secret_at_least_32_chars".to_string();

    // --- First AS instance -------------------------------------------------
    {
        let storage = setup(&path, true).await;
        let token_actor = oauth2_actix::actors::TokenActor::new(
            storage.clone(),
            jwt_secret.clone(),
            ISSUER.to_string(),
        )
        .start();
        let oidc_config = OidcConfig {
            issuer: ISSUER.to_string(),
            jwt_secret: jwt_secret.clone(),
            id_token_alg: "HS256".to_string(),
            id_token_kid: None,
            id_token_private_key_pem: None,
        };
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(TokenActorPool::new(vec![token_actor])))
                .app_data(web::Data::new(
                    oauth2_actix::actors::ClientActor::new(storage.clone()).start(),
                ))
                .app_data(web::Data::new(
                    oauth2_actix::actors::AuthActor::new(storage.clone()).start(),
                ))
                .app_data(web::Data::new(storage))
                .app_data(web::Data::new(jwt_secret.clone()))
                .app_data(web::Data::new(Metrics::new().expect("metrics")))
                .app_data(web::Data::new(oidc_config))
                .app_data(web::Data::new(std::sync::Arc::new(
                    tokio::sync::RwLock::new(oauth2_core::models::key_set::KeySet::default()),
                )))
                .app_data(web::Data::new(false))
                .service(web::scope("/oauth").route(
                    "/token",
                    web::post().to(oauth2_actix::handlers::oauth::token),
                )),
        )
        .await;
        let resp = test::call_service(&app, post_assertion(token_body(&token)).to_request()).await;
        assert_eq!(resp.status(), 200, "first use succeeds");
    }

    // Simulate a fresh process: the in-memory guard forgets everything.
    oauth2_actix::handlers::oauth::reset_jti_replay_guard_for_tests();

    // --- Rebuilt AS instance against the same DB ---------------------------
    {
        let storage = setup(&path, false).await;
        let token_actor = oauth2_actix::actors::TokenActor::new(
            storage.clone(),
            jwt_secret.clone(),
            ISSUER.to_string(),
        )
        .start();
        let oidc_config = OidcConfig {
            issuer: ISSUER.to_string(),
            jwt_secret: jwt_secret.clone(),
            id_token_alg: "HS256".to_string(),
            id_token_kid: None,
            id_token_private_key_pem: None,
        };
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(TokenActorPool::new(vec![token_actor])))
                .app_data(web::Data::new(
                    oauth2_actix::actors::ClientActor::new(storage.clone()).start(),
                ))
                .app_data(web::Data::new(
                    oauth2_actix::actors::AuthActor::new(storage.clone()).start(),
                ))
                .app_data(web::Data::new(storage))
                .app_data(web::Data::new(jwt_secret.clone()))
                .app_data(web::Data::new(Metrics::new().expect("metrics")))
                .app_data(web::Data::new(oidc_config))
                .app_data(web::Data::new(std::sync::Arc::new(
                    tokio::sync::RwLock::new(oauth2_core::models::key_set::KeySet::default()),
                )))
                .app_data(web::Data::new(false))
                .service(web::scope("/oauth").route(
                    "/token",
                    web::post().to(oauth2_actix::handlers::oauth::token),
                )),
        )
        .await;
        let resp = test::call_service(&app, post_assertion(token_body(&token)).to_request()).await;
        assert_eq!(resp.status(), 401, "replay after restart must be rejected");
    }

    let _ = std::fs::remove_file(&path);
}
