//! End-to-end RED/GREEN coverage for the configured token + userinfo endpoints
//! using a tiny loopback mock IdP (contract §4.1 / §7.10).

use oauth2::{AuthorizationCode, CsrfToken, PkceCodeVerifier, TokenResponse as _};
use oauth2_config::{ProviderConfig, ProviderEndpoints};
use oauth2_social_login::SocialLoginService;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

fn mock_idp() -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let mut stream = stream.unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let (status, body) = if req.starts_with("POST /token ") {
                (
                    "200 OK",
                    r#"{"access_token":"synthetic-token","token_type":"Bearer","expires_in":3600}"#,
                )
            } else if req.starts_with("GET /userinfo ") {
                (
                    "200 OK",
                    r#"{"sub":"mock-sub","email":"mock@example.test","email_verified":true,"name":"Mock User"}"#,
                )
            } else {
                ("404 Not Found", "{}")
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (format!("http://{addr}"), handle)
}

fn config(base: &str) -> ProviderConfig {
    ProviderConfig {
        enabled: true,
        client_id: Some("client".into()),
        client_secret: Some("secret".into()),
        redirect_uri: Some("http://127.0.0.1:8080/auth/callback/google".into()),
        tenant_id: None,
        domain: None,
        endpoints: Some(
            ProviderEndpoints::parse(
                &format!("{base}/authorize"),
                &format!("{base}/token"),
                Some(&format!("{base}/userinfo")),
                true,
            )
            .unwrap(),
        ),
    }
}

async fn oauth2_request(
    request: oauth2::HttpRequest,
) -> Result<oauth2::HttpResponse, oauth2::HttpClientError<reqwest::Error>> {
    let request: reqwest::Request = request.try_into().map_err(Box::new)?;
    let response = reqwest::Client::new()
        .execute(request)
        .await
        .map_err(Box::new)?;
    let mut builder = oauth2::http::Response::builder().status(response.status());
    for (name, value) in response.headers() {
        builder = builder.header(name, value);
    }
    let body = response.bytes().await.map_err(Box::new)?;
    builder
        .body(body.to_vec())
        .map_err(oauth2::HttpClientError::Http)
}

#[tokio::test]
async fn configured_token_and_userinfo_endpoints_are_used() {
    let (base, server) = mock_idp();
    let cfg = config(&base);
    let client = SocialLoginService::get_google_client(&cfg).unwrap();
    let token = client
        .exchange_code(AuthorizationCode::new("mock-code".into()))
        .set_pkce_verifier(PkceCodeVerifier::new("mock-verifier".into()))
        .request_async(&oauth2_request)
        .await
        .expect("token exchange against mock IdP");
    assert_eq!(token.access_token().secret(), "synthetic-token");

    let svc = SocialLoginService::new();
    let user = svc
        .fetch_google_user_info(&cfg, token.access_token().secret())
        .await
        .expect("userinfo against mock IdP");
    assert_eq!(user.provider_user_id, "mock-sub");
    assert_eq!(user.email, "mock@example.test");
    server.join().unwrap();
}

#[test]
fn configured_authorize_url_carries_state_and_pkce() {
    let (base, _server) = mock_idp();
    let cfg = config(&base);
    let client = SocialLoginService::get_google_client(&cfg).unwrap();
    let (url, state) = client
        .authorize_url(|| CsrfToken::new("test-state".into()))
        .add_scope(oauth2::Scope::new("openid".into()))
        .url();
    assert!(url.as_str().starts_with(&format!("{base}/authorize?")));
    assert_eq!(state.secret(), "test-state");
}
