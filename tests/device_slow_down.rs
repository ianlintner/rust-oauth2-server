//! RFC 8628 §3.5: `slow_down` on polling faster than the advertised interval.
//!
//! RED-first tests for R-10 ticket 5. Uses the real server clock; the tests
//! move `last_polled_at` backwards through storage rather than sleeping.

use actix::{Actor, Addr};
use actix_web::{test, web, App};
use chrono::{Duration, Utc};
use oauth2_actix::actors::TokenActorPool;
use oauth2_actix::handlers::wellknown::OidcConfig;
use oauth2_core::{Client, OAuth2Error};
use oauth2_observability::Metrics;
use oauth2_ports::DynStorage;

async fn setup() -> (
    TokenActorPool,
    Addr<oauth2_actix::actors::ClientActor>,
    Addr<oauth2_actix::actors::AuthActor>,
    DynStorage,
    String,
    Metrics,
    OidcConfig,
) {
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("create storage");
    storage.init().await.expect("init storage");
    let client = Client::new(
        "device_client".to_string(),
        "device_secret".to_string(),
        vec!["https://unused.example/cb".to_string()],
        vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
        "read".to_string(),
        "device client".to_string(),
    );
    storage.save_client(&client).await.expect("save client");

    let jwt_secret = "test_jwt_secret".to_string();
    let token_actor = oauth2_actix::actors::TokenActor::new(
        storage.clone(),
        jwt_secret.clone(),
        "http://localhost".to_string(),
    )
    .start();
    (
        TokenActorPool::new(vec![token_actor]),
        oauth2_actix::actors::ClientActor::new(storage.clone()).start(),
        oauth2_actix::actors::AuthActor::new(storage.clone()).start(),
        storage,
        jwt_secret,
        Metrics::new().expect("metrics"),
        OidcConfig {
            issuer: "http://localhost".to_string(),
            jwt_secret: "test_jwt_secret".to_string(),
            id_token_alg: "HS256".to_string(),
            id_token_kid: None,
            id_token_private_key_pem: None,
        },
    )
}

// `test::init_service` returns an opaque type whose request parameter is not
// nameable from an integration test, so keep the calls inline via macros.
macro_rules! init_device {
    ($app:expr) => {{
        let resp = test::call_service(
            &$app,
            test::TestRequest::post()
                .uri("/oauth/device_authorization")
                .set_form([
                    ("client_id", "device_client"),
                    ("client_secret", "device_secret"),
                    ("scope", "read"),
                ])
                .to_request(),
        )
        .await;
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = test::read_body_json(resp).await;
        body["device_code"].as_str().unwrap().to_string()
    }};
}

macro_rules! poll {
    ($app:expr, $device_code:expr) => {{
        let resp = test::call_service(
            &$app,
            test::TestRequest::post()
                .uri("/oauth/token")
                .set_form([
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("client_id", "device_client"),
                    ("client_secret", "device_secret"),
                    ("device_code", $device_code.as_str()),
                ])
                .to_request(),
        )
        .await;
        let status = resp.status().as_u16();
        let body: OAuth2Error = test::read_body_json(resp).await;
        (status, body)
    }};
}

#[actix_web::test]
async fn fast_polling_returns_slow_down_and_persists_increased_interval() {
    let (token, client_actor, auth_actor, storage, jwt_secret, metrics, oidc) = setup().await;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(storage.clone()))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc))
            .app_data(web::Data::new(false))
            .service(
                web::scope("/oauth")
                    .route(
                        "/device_authorization",
                        web::post().to(oauth2_actix::handlers::device::device_authorization),
                    )
                    .route(
                        "/token",
                        web::post().to(oauth2_actix::handlers::oauth::token),
                    ),
            ),
    )
    .await;

    let device_code = init_device!(app);
    let (status, err) = poll!(app, device_code);
    assert_eq!(status, 400);
    assert_eq!(err.error, "authorization_pending");

    let (status, err) = poll!(app, device_code);
    assert_eq!(status, 400, "RFC 8628 §3.5 slow_down is an HTTP 400");
    assert_eq!(err.error, "slow_down");

    let record = storage
        .get_device_authorization_by_device_code(&device_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.interval_seconds, 10, "interval grows by 5 seconds");
    assert!(record.last_polled_at.is_some());
}

#[actix_web::test]
async fn polling_after_escalated_interval_returns_normal_response() {
    let (token, client_actor, auth_actor, storage, jwt_secret, metrics, oidc) = setup().await;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(storage.clone()))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc))
            .app_data(web::Data::new(false))
            .service(
                web::scope("/oauth")
                    .route(
                        "/device_authorization",
                        web::post().to(oauth2_actix::handlers::device::device_authorization),
                    )
                    .route(
                        "/token",
                        web::post().to(oauth2_actix::handlers::oauth::token),
                    ),
            ),
    )
    .await;

    let device_code = init_device!(app);
    let (_, err) = poll!(app, device_code);
    assert_eq!(err.error, "authorization_pending");
    let (_, err) = poll!(app, device_code);
    assert_eq!(err.error, "slow_down");

    // Move the stored poll timestamp back 9 seconds: still inside the new
    // 10-second interval, so expect another slow_down and a further increase.
    storage
        .set_device_authorization_poll_state(&device_code, Utc::now() - Duration::seconds(9), 10)
        .await
        .unwrap();
    let (_, err) = poll!(app, device_code);
    assert_eq!(err.error, "slow_down");
    let record = storage
        .get_device_authorization_by_device_code(&device_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.interval_seconds, 15);

    // Now move it back exactly past the escalated interval.
    storage
        .set_device_authorization_poll_state(&device_code, Utc::now() - Duration::seconds(16), 15)
        .await
        .unwrap();
    let (_, err) = poll!(app, device_code);
    assert_eq!(err.error, "authorization_pending");
    let record = storage
        .get_device_authorization_by_device_code(&device_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.interval_seconds, 15, "interval is not reset");
}
