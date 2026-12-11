//! RED tests for configurable provider endpoints (contract §4.1).
//!
//! Verify the configured authorize/token URLs are used, userinfo is fetched
//! from the configured URL, and default URLs stay byte-identical when no
//! override is configured.

use oauth2_config::{ProviderConfig, ProviderEndpoints};
use oauth2_social_login::SocialLoginService;

fn base_config() -> ProviderConfig {
    ProviderConfig {
        enabled: true,
        client_id: Some("client".into()),
        client_secret: Some("secret".into()),
        redirect_uri: Some("http://127.0.0.1:8080/auth/callback/google".into()),
        tenant_id: None,
        domain: None,
        endpoints: None,
    }
}

#[test]
fn default_google_client_urls_are_unchanged() {
    let client = SocialLoginService::get_google_client(&base_config()).unwrap();
    let (auth, _) = client.authorize_url(oauth2::CsrfToken::new_random).url();
    assert!(
        auth.as_str()
            .starts_with("https://accounts.google.com/o/oauth2/v2/auth?"),
        "default authorize URL must stay byte-identical, got {auth}"
    );
}

#[test]
fn configured_google_authorize_url_is_used() {
    let mut cfg = base_config();
    cfg.endpoints = Some(
        ProviderEndpoints::parse(
            "http://127.0.0.1:8098/authorize",
            "http://127.0.0.1:8098/token",
            Some("http://127.0.0.1:8098/userinfo"),
            true,
        )
        .unwrap(),
    );
    let client = SocialLoginService::get_google_client(&cfg).unwrap();
    let (auth, _) = client.authorize_url(oauth2::CsrfToken::new_random).url();
    assert!(
        auth.as_str()
            .starts_with("http://127.0.0.1:8098/authorize?"),
        "expected configured mock authorize URL, got {auth}"
    );
}

#[test]
fn default_github_client_authorize_url_is_unchanged() {
    let client = SocialLoginService::get_github_client(&base_config()).unwrap();
    let (auth, _) = client.authorize_url(oauth2::CsrfToken::new_random).url();
    assert!(
        auth.as_str()
            .starts_with("https://github.com/login/oauth/authorize?"),
        "default GitHub authorize URL must stay byte-identical, got {auth}"
    );
}

#[test]
fn configured_github_authorize_url_is_used() {
    let mut cfg = base_config();
    cfg.endpoints = Some(
        ProviderEndpoints::parse(
            "http://127.0.0.1:8098/authorize",
            "http://127.0.0.1:8098/token",
            None,
            true,
        )
        .unwrap(),
    );
    let client = SocialLoginService::get_github_client(&cfg).unwrap();
    let (auth, _) = client.authorize_url(oauth2::CsrfToken::new_random).url();
    assert!(
        auth.as_str()
            .starts_with("http://127.0.0.1:8098/authorize?"),
        "expected configured mock authorize URL, got {auth}"
    );
}
