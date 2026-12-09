//! Integration tests asserting the Prometheus metrics are actually wired:
//! - `MetricsMiddleware` emits the `status_class`-labelled request counter and
//!   observes the request-duration histogram.
//! - Admin handlers increment the counters they own (token revoke, authz code).
//! - Login + token endpoints bump `oauth_failed_authentications` on every
//!   real auth failure (bad password, unknown user, bad client_secret, bad
//!   refresh_token).
//!
//! Admin dashboard charts depend on all of these being populated.

use std::sync::Arc;
use std::time::{Duration, Instant};

use actix::Actor;
use actix_session::{storage::CookieSessionStore, Session, SessionMiddleware};
use actix_web::{cookie::Key, test, web, App, HttpResponse};
use tokio::sync::RwLock;

use oauth2_actix::actors::TokenActorPool;
use oauth2_actix::handlers::admin;
use oauth2_actix::handlers::login::hash_password;
use oauth2_actix::handlers::wellknown::OidcConfig;
use oauth2_core::{Client, Token, User};
use oauth2_observability::{actix::MetricsMiddleware, encode_prometheus_text, Metrics};
use oauth2_ports::DynStorage;

// ---------------------------------------------------------------------------
// Shared fixtures / helpers
// ---------------------------------------------------------------------------

async fn setup_storage() -> DynStorage {
    // Unique file-backed SQLite per test. `sqlite::memory:` creates a fresh
    // database per connection, which breaks the pool's multi-connection model.
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let url = format!("sqlite://{}", tmp.path().display());
    std::mem::forget(tmp);
    let storage = oauth2_storage_factory::create_storage(&url)
        .await
        .expect("create storage");
    storage.init().await.expect("init");
    storage
}

async fn ok_handler() -> HttpResponse {
    HttpResponse::Ok().body("ok")
}

async fn not_found_handler() -> HttpResponse {
    HttpResponse::NotFound().body("not found")
}

async fn metrics_dump(metrics: web::Data<Metrics>) -> HttpResponse {
    let body = encode_prometheus_text(&metrics.registry).expect("encode");
    HttpResponse::Ok().body(body)
}

/// Parse the trailing numeric value from a Prometheus text-format line like
/// `name{labels} 3` or `name 3`.
fn parse_value(line: &str) -> f64 {
    line.rsplit_once(' ')
        .and_then(|(_, v)| v.trim().parse::<f64>().ok())
        .unwrap_or(0.0)
}

fn read_counter(body: &str, name: &str) -> u64 {
    for line in body.lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix(name) {
            let rest = rest.trim_start();
            if let Some(value) = rest.split_whitespace().next() {
                let parsed: f64 = value.parse().unwrap_or(0.0);
                return parsed as u64;
            }
        }
    }
    0
}

fn s256(verifier: &str) -> String {
    use base64::{engine::general_purpose, Engine as _};
    use sha2::{Digest, Sha256};
    general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

async fn test_set_session(session: Session) -> HttpResponse {
    session.insert("user_id", "user_metrics").unwrap();
    session.insert("authenticated", true).unwrap();
    HttpResponse::Ok().finish()
}

fn extract_session_cookie(
    resp: &actix_web::dev::ServiceResponse<impl actix_web::body::MessageBody>,
) -> String {
    resp.response()
        .headers()
        .get(actix_web::http::header::SET_COOKIE)
        .and_then(|h| h.to_str().ok())
        .expect("session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

// ---------------------------------------------------------------------------
// HTTP middleware: status_class counter + duration histogram (PR #184)
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn metrics_middleware_emits_status_class_counter_and_duration_histogram() {
    let metrics = Metrics::new().expect("metrics");

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(metrics.clone()))
            .wrap(MetricsMiddleware::new(metrics.clone()))
            .route("/ok", web::get().to(ok_handler))
            .route("/missing", web::get().to(not_found_handler))
            .route("/metrics", web::get().to(metrics_dump)),
    )
    .await;

    for _ in 0..3 {
        let req = test::TestRequest::get().uri("/ok").to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
    }

    for _ in 0..2 {
        let req = test::TestRequest::get().uri("/missing").to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 404);
    }

    let req = test::TestRequest::get().uri("/metrics").to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body = test::read_body(resp).await;
    let body = std::str::from_utf8(&body).expect("utf8 metrics body");

    assert!(
        body.lines().any(|l| l
            .starts_with("oauth2_server_http_requests_by_class_total{status_class=\"2xx\"}")
            && parse_value(l) > 0.0),
        "expected 2xx status_class counter > 0\n{body}"
    );
    assert!(
        body.lines().any(|l| l
            .starts_with("oauth2_server_http_requests_by_class_total{status_class=\"4xx\"}")
            && parse_value(l) > 0.0),
        "expected 4xx status_class counter > 0\n{body}"
    );

    let inf_line = body
        .lines()
        .find(|l| l.starts_with("oauth2_server_http_request_duration_seconds_bucket{le=\"+Inf\"}"))
        .unwrap_or_else(|| panic!("expected +Inf bucket line\n{body}"));
    assert!(
        parse_value(inf_line) > 0.0,
        "expected +Inf bucket > 0, got: {inf_line}"
    );
}

// ---------------------------------------------------------------------------
// Admin token revoke counter (PR #192)
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn admin_revoke_token_increments_prometheus_counter() {
    let storage = setup_storage().await;
    let metrics = Metrics::new().expect("metrics");

    let user = User::new(
        "metrics-user".to_string(),
        "$argon2id$unused".to_string(),
        "metrics-user@test.example".to_string(),
    );
    storage.save_user(&user).await.expect("save user");
    let client = Client::new(
        "client-metrics".to_string(),
        "secret".to_string(),
        vec!["https://example.com/cb".to_string()],
        vec!["authorization_code".to_string()],
        "read".to_string(),
        "Metrics Client".to_string(),
    );
    storage.save_client(&client).await.expect("save client");

    let token = Token::new(
        "access-metrics-wire".to_string(),
        None,
        client.client_id.clone(),
        Some(user.id.clone()),
        "read".to_string(),
        3600,
        None,
    );
    storage.save_token(&token).await.expect("save token");

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(storage.clone()))
            .app_data(web::Data::new(metrics))
            .route(
                "/admin/api/tokens/{id}/revoke",
                web::post().to(admin::admin_revoke_token),
            )
            .route("/metrics", web::get().to(admin::system_metrics)),
    )
    .await;

    let baseline = test::TestRequest::get().uri("/metrics").to_request();
    let baseline_body = test::call_and_read_body(&app, baseline).await;
    let baseline_text = std::str::from_utf8(&baseline_body).unwrap();
    assert!(
        baseline_text.contains("oauth2_server_oauth_token_revoked_total 0"),
        "baseline metrics missing revoked counter line: {baseline_text}"
    );

    let req = test::TestRequest::post()
        .uri(&format!("/admin/api/tokens/{}/revoke", token.id))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["message"], "Token revoked");
    assert!(
        storage
            .get_token_by_access_token(&token.access_token)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    for id in [&token.id, "nonexistent-token-id", &token.access_token] {
        let req = test::TestRequest::post()
            .uri(&format!("/admin/api/tokens/{id}/revoke"))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 404);
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(body["error"], "token not found or already revoked");
    }

    let after = test::TestRequest::get().uri("/metrics").to_request();
    let after_body = test::call_and_read_body(&app, after).await;
    let after_text = std::str::from_utf8(&after_body).unwrap();

    let line = after_text
        .lines()
        .find(|l| l.starts_with("oauth2_server_oauth_token_revoked_total "))
        .expect("revoked_total line present");
    let value: u64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("numeric counter value");
    assert_eq!(value, 1, "only a successful revocation should be counted");
}

// ---------------------------------------------------------------------------
// Authorization code issued counter (PR #189)
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn authorize_increments_authorization_codes_issued_counter() {
    const ISSUER: &str = "https://auth.example.com";

    let client = Client::new(
        "client_metrics".to_string(),
        "secret_metrics".to_string(),
        vec!["https://app.example/cb".to_string()],
        vec!["authorization_code".to_string()],
        "read".to_string(),
        "test".to_string(),
    );

    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .expect("create storage");
    storage.init().await.expect("init");
    storage.save_client(&client).await.expect("save client");

    let now = chrono::Utc::now();
    let user = User {
        id: "user_metrics".to_string(),
        username: "user_metrics".to_string(),
        password_hash: "unused".to_string(),
        email: "user_metrics@example.test".to_string(),
        enabled: true,
        role: "user".to_string(),
        created_at: now,
        updated_at: now,
    };
    storage.save_user(&user).await.expect("save user");

    let jwt_secret = "metrics_test_jwt_secret_at_least_32_chars".to_string();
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

    let oidc_config = OidcConfig {
        issuer: ISSUER.to_string(),
        jwt_secret: jwt_secret.clone(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };

    let keyset = Arc::new(RwLock::new(oauth2_core::models::key_set::KeySet::default()));

    let app = test::init_service(
        App::new()
            .wrap(SessionMiddleware::new(
                CookieSessionStore::default(),
                Key::generate(),
            ))
            .route("/test/login", web::get().to(test_set_session))
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(keyset))
            .app_data(web::Data::new(false))
            .service(web::scope("/oauth").route(
                "/authorize",
                web::get().to(oauth2_actix::handlers::oauth::authorize),
            ))
            .route(
                "/metrics",
                web::get().to(oauth2_actix::handlers::admin::system_metrics),
            ),
    )
    .await;

    let login_resp = test::call_service(
        &app,
        test::TestRequest::get().uri("/test/login").to_request(),
    )
    .await;
    let cookie = extract_session_cookie(&login_resp);

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = s256(verifier);

    let req = test::TestRequest::get()
        .uri(&format!(
            "/oauth/authorize?response_type=code&client_id=client_metrics\
             &redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=read\
             &code_challenge={challenge}&code_challenge_method=S256&state=abc"
        ))
        .insert_header(("Cookie", cookie.as_str()))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 302, "authorize must redirect on success");

    let metrics_resp =
        test::call_service(&app, test::TestRequest::get().uri("/metrics").to_request()).await;
    assert_eq!(metrics_resp.status(), 200);
    let body_bytes = test::read_body(metrics_resp).await;
    let body = std::str::from_utf8(&body_bytes).expect("utf8 metrics body");

    let line = body
        .lines()
        .find(|l| {
            !l.starts_with('#') && l.starts_with("oauth2_server_oauth_authorization_codes_issued ")
        })
        .unwrap_or_else(|| {
            panic!(
                "metric `oauth2_server_oauth_authorization_codes_issued` missing in /metrics output:\n{body}"
            )
        });
    let value: f64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("could not parse metric value from line: {line}"));
    assert!(
        value >= 1.0,
        "expected oauth_authorization_codes_issued >= 1 after successful authorize, got {value}"
    );
}

// ---------------------------------------------------------------------------
// Failed authentications counter (PR #191)
// ---------------------------------------------------------------------------

#[actix_web::test]
async fn login_bad_password_increments_failed_authentications() {
    let storage = setup_storage().await;

    let mut user = User::new(
        "alice".to_string(),
        hash_password("correct-horse-battery-staple").expect("hash password"),
        "alice@example.test".to_string(),
    );
    user.enabled = true;
    storage.save_user(&user).await.expect("save user");

    let metrics = Metrics::new().expect("metrics");

    let app = test::init_service(
        App::new()
            .wrap(SessionMiddleware::new(
                CookieSessionStore::default(),
                Key::generate(),
            ))
            .app_data(web::Data::new(storage.clone()))
            .app_data(web::Data::new(metrics.clone()))
            .route(
                "/auth/login",
                web::post().to(oauth2_actix::handlers::login::login_submit),
            )
            .route(
                "/metrics",
                web::get().to(oauth2_actix::handlers::admin::system_metrics),
            ),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/auth/login")
        .set_form([("username", "alice"), ("password", "wrong")])
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 303); // RFC 9700 §4.11

    let req = test::TestRequest::get().uri("/metrics").to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let body = test::read_body(resp).await;
    let text = std::str::from_utf8(&body).expect("utf-8 metrics body");
    assert_eq!(
        read_counter(text, "oauth2_server_oauth_failed_authentications"),
        1,
        "bad password should bump oauth_failed_authentications.\n--- metrics ---\n{text}"
    );
}

#[actix_web::test]
async fn login_unknown_user_increments_failed_authentications() {
    let storage = setup_storage().await;
    let metrics = Metrics::new().expect("metrics");

    let app = test::init_service(
        App::new()
            .wrap(SessionMiddleware::new(
                CookieSessionStore::default(),
                Key::generate(),
            ))
            .app_data(web::Data::new(storage.clone()))
            .app_data(web::Data::new(metrics.clone()))
            .route(
                "/auth/login",
                web::post().to(oauth2_actix::handlers::login::login_submit),
            )
            .route(
                "/metrics",
                web::get().to(oauth2_actix::handlers::admin::system_metrics),
            ),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/auth/login")
        .set_form([("username", "nobody"), ("password", "whatever")])
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 303); // RFC 9700 §4.11

    let req = test::TestRequest::get().uri("/metrics").to_request();
    let resp = test::call_service(&app, req).await;
    let body = test::read_body(resp).await;
    let text = std::str::from_utf8(&body).expect("utf-8");
    assert_eq!(
        read_counter(text, "oauth2_server_oauth_failed_authentications"),
        1
    );
}

/// POST a login and evaluate to `(status, Location, elapsed)`.
macro_rules! timed_login {
    ($app:expr, $username:expr, $password:expr) => {{
        let req = test::TestRequest::post()
            .uri("/auth/login")
            .set_form([("username", $username), ("password", $password)])
            .to_request();
        let start = Instant::now();
        let resp = test::call_service($app, req).await;
        let elapsed = start.elapsed();
        let location = resp
            .headers()
            .get("Location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        (resp.status().as_u16(), location, elapsed)
    }};
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

/// Storage with an enabled user `alice` and a disabled user `dave`.
async fn login_timing_storage() -> DynStorage {
    oauth2_actix::handlers::login::init_login_timing();
    let storage = setup_storage().await;
    // Runtime-generated secret: no hard-coded credential literal in the test.
    let password = uuid::Uuid::new_v4().to_string();
    // `erin`/`frank`: enabled, hash parses as PHC but Argon2 cannot verify it
    // (no digest; unsupported algorithm).
    let unusable = [
        ("erin", "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzYWx0"),
        (
            "frank",
            "$scrypt$ln=15,r=8,p=1$c29tZXNhbHRzYWx0$aGFzaGhhc2hoYXNo",
        ),
    ];
    for (name, hash) in unusable {
        let user = User::new(
            name.to_string(),
            hash.to_string(),
            format!("{name}@example.test"),
        );
        storage.save_user(&user).await.expect("save user");
    }
    for (name, enabled) in [("alice", true), ("dave", false)] {
        let mut user = User::new(
            name.to_string(),
            hash_password(&password).expect("hash password"),
            format!("{name}@example.test"),
        );
        user.enabled = enabled;
        storage.save_user(&user).await.expect("save user");
    }
    storage
}

/// Median over 5 failed logins for `username`. No warm-up request: the dummy
/// hash is initialised up front, as at server startup.
macro_rules! failure_median {
    ($app:expr, $username:expr) => {{
        let mut samples = Vec::new();
        for _ in 0..5 {
            let (status, location, elapsed) = timed_login!($app, $username, "wrong-password");
            assert_eq!(status, 303);
            assert_eq!(location, "/auth/login?error=invalid_credentials");
            samples.push(elapsed);
        }
        median(samples)
    }};
}

// Deliberately no `LoginRateLimiter` registered: it must not interfere.
macro_rules! login_timing_app {
    ($storage:expr) => {
        test::init_service(
            App::new()
                .wrap(SessionMiddleware::new(
                    CookieSessionStore::default(),
                    Key::generate(),
                ))
                .app_data(web::Data::new($storage))
                .app_data(web::Data::new(Metrics::new().expect("metrics")))
                .route(
                    "/auth/login",
                    web::post().to(oauth2_actix::handlers::login::login_submit),
                ),
        )
        .await
    };
}

/// Assert the timing-equivalence property deterministically: every failed
/// login must perform exactly one Argon2 verification, regardless of whether
/// the account exists, is enabled, or has a usable hash (CWE-204/208).
///
/// Wall-clock ratios are additionally enforced in normal builds, but skipped
/// under tarpaulin: ptrace instrumentation makes the ratio noisy (the sibling
/// `erin` path is instrumented identically yet passes), and shared CI runners
/// add scheduling jitter. The work-count assertion below is instrumented too,
/// so it still catches any real asymmetry in coverage runs.
#[allow(unexpected_cfgs)] // `tarpaulin` cfg is set by cargo-tarpaulin, not Cargo features
macro_rules! assert_equal_login_work {
    ($app:expr, $username:expr, $other:expr) => {{
        let username: &str = $username;
        let other_before = oauth2_actix::handlers::login::argon2_verifications();
        let other_failure = failure_median!($app, $other);
        let other_work = oauth2_actix::handlers::login::argon2_verifications() - other_before;
        let this_before = oauth2_actix::handlers::login::argon2_verifications();
        let this_failure = failure_median!($app, $username);
        let this_work = oauth2_actix::handlers::login::argon2_verifications() - this_before;
        assert_eq!(
            other_work, 5,
            "each wrong-password attempt must perform exactly one Argon2 verify"
        );
        assert_eq!(
            this_work, 5,
            "{username} failure must perform exactly one Argon2 verify per attempt"
        );
        #[cfg(not(tarpaulin))]
        assert!(
            this_failure * 2 >= other_failure,
            "{username} failure ({this_failure:?}) is much faster than wrong-password failure ({other_failure:?})"
        );
        #[cfg(tarpaulin)]
        let _ = (this_failure, other_failure);
    }};
}

#[actix_web::test]
async fn login_failure_does_equal_work_for_unknown_and_known_users() {
    let app = login_timing_app!(login_timing_storage().await);
    assert_equal_login_work!(&app, "nobody", "alice");
}

#[actix_web::test]
async fn login_failure_does_equal_work_for_disabled_user() {
    let app = login_timing_app!(login_timing_storage().await);
    assert_equal_login_work!(&app, "dave", "alice");
}

#[actix_web::test]
async fn login_failure_does_equal_work_for_unusable_stored_hash() {
    let app = login_timing_app!(login_timing_storage().await);
    for name in ["erin", "frank"] {
        assert_equal_login_work!(&app, name, "alice");
    }
}

#[actix_web::test]
async fn login_failure_responses_are_identical() {
    let app = login_timing_app!(login_timing_storage().await);
    let mut seen = Vec::new();
    for name in ["nobody", "dave", "alice", "erin", "frank"] {
        let (status, location, _) = timed_login!(&app, name, "wrong-password");
        seen.push((status, location));
    }
    assert_eq!(
        seen[0],
        (303, "/auth/login?error=invalid_credentials".to_string())
    );
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:?}");
}

#[actix_web::test]
async fn token_bad_client_secret_increments_failed_authentications() {
    let storage = setup_storage().await;

    let client = Client::new(
        "client_metrics_wiring".to_string(),
        "correct_secret".to_string(),
        vec!["https://good.example/cb".to_string()],
        vec!["refresh_token".to_string()],
        "read".to_string(),
        "metrics wiring test".to_string(),
    );
    storage.save_client(&client).await.expect("save client");

    let jwt_secret = "test_jwt_secret".to_string();
    let metrics = Metrics::new().expect("metrics");

    let token_actor = oauth2_actix::actors::TokenActor::new(
        storage.clone(),
        jwt_secret.clone(),
        "http://localhost".to_string(),
    )
    .start();
    let token_pool = TokenActorPool::new(vec![token_actor]);
    let client_actor = oauth2_actix::actors::ClientActor::new(storage.clone()).start();
    let auth_actor = oauth2_actix::actors::AuthActor::new(storage.clone()).start();

    let oidc_config = OidcConfig {
        issuer: "http://localhost".to_string(),
        jwt_secret: jwt_secret.clone(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(storage.clone()))
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret.clone()))
            .app_data(web::Data::new(metrics.clone()))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(false))
            .route(
                "/oauth/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            )
            .route(
                "/metrics",
                web::get().to(oauth2_actix::handlers::admin::system_metrics),
            ),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/oauth/token")
        .set_form([
            ("grant_type", "refresh_token"),
            ("client_id", "client_metrics_wiring"),
            ("client_secret", "wrong_secret"),
            ("refresh_token", "does-not-matter"),
        ])
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), actix_web::http::StatusCode::UNAUTHORIZED);

    let req = test::TestRequest::get().uri("/metrics").to_request();
    let resp = test::call_service(&app, req).await;
    let body = test::read_body(resp).await;
    let text = std::str::from_utf8(&body).expect("utf-8");
    assert_eq!(
        read_counter(text, "oauth2_server_oauth_failed_authentications"),
        1,
        "bad client_secret should bump oauth_failed_authentications.\n--- metrics ---\n{text}"
    );
}

#[actix_web::test]
async fn token_bad_refresh_token_increments_failed_authentications() {
    let storage = setup_storage().await;

    let client = Client::new(
        "client_metrics_grant".to_string(),
        "correct_secret".to_string(),
        vec!["https://good.example/cb".to_string()],
        vec!["refresh_token".to_string()],
        "read".to_string(),
        "metrics grant test".to_string(),
    );
    storage.save_client(&client).await.expect("save client");

    let jwt_secret = "test_jwt_secret".to_string();
    let metrics = Metrics::new().expect("metrics");

    let token_actor = oauth2_actix::actors::TokenActor::new(
        storage.clone(),
        jwt_secret.clone(),
        "http://localhost".to_string(),
    )
    .start();
    let token_pool = TokenActorPool::new(vec![token_actor]);
    let client_actor = oauth2_actix::actors::ClientActor::new(storage.clone()).start();
    let auth_actor = oauth2_actix::actors::AuthActor::new(storage.clone()).start();

    let oidc_config = OidcConfig {
        issuer: "http://localhost".to_string(),
        jwt_secret: jwt_secret.clone(),
        id_token_alg: "HS256".to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };

    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(storage.clone()))
            .app_data(web::Data::new(token_pool))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret.clone()))
            .app_data(web::Data::new(metrics.clone()))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(false))
            .route(
                "/oauth/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            )
            .route(
                "/metrics",
                web::get().to(oauth2_actix::handlers::admin::system_metrics),
            ),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/oauth/token")
        .set_form([
            ("grant_type", "refresh_token"),
            ("client_id", "client_metrics_grant"),
            ("client_secret", "correct_secret"),
            ("refresh_token", "definitely-not-a-real-token"),
        ])
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), actix_web::http::StatusCode::BAD_REQUEST);

    let req = test::TestRequest::get().uri("/metrics").to_request();
    let resp = test::call_service(&app, req).await;
    let body = test::read_body(resp).await;
    let text = std::str::from_utf8(&body).expect("utf-8");
    assert_eq!(
        read_counter(text, "oauth2_server_oauth_failed_authentications"),
        1,
        "bad refresh_token should bump oauth_failed_authentications.\n--- metrics ---\n{text}"
    );
}
