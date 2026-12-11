//! RED regression tests for the independent review findings on PR #527.

use oauth2_config::{ProviderConfig, ProviderEndpoints};
use oauth2_social_login::SocialLoginService;

fn base_config() -> ProviderConfig {
    ProviderConfig {
        enabled: true,
        client_id: Some("client".into()),
        client_secret: Some("secret".into()),
        redirect_uri: Some("http://127.0.0.1:8080/auth/callback/github".into()),
        tenant_id: None,
        domain: None,
        endpoints: None,
    }
}

#[test]
fn github_emails_url_uses_explicit_emails_endpoint() {
    // `.replace("/userinfo", ...)` broke when userinfo had no such literal and
    // rewrote hosts containing it, sending the bearer token to the wrong host.
    let cfg = ProviderConfig {
        endpoints: Some(ProviderEndpoints {
            authorize_url: "https://ghe.example.test/login/oauth/authorize".into(),
            token_url: "https://ghe.example.test/login/oauth/access_token".into(),
            userinfo_url: Some("https://ghe.example.test/api/v3/user".into()),
            emails_url: None,
        }),
        ..base_config()
    };
    assert_eq!(
        SocialLoginService::github_emails_url(&cfg, "https://api.github.com/user/emails"),
        "https://api.github.com/user/emails"
    );
}

#[test]
fn github_emails_url_honours_configured_emails_endpoint() {
    let cfg = ProviderConfig {
        endpoints: Some(ProviderEndpoints {
            authorize_url: "http://127.0.0.1:8098/authorize".into(),
            token_url: "http://127.0.0.1:8098/token".into(),
            userinfo_url: Some("http://127.0.0.1:8098/userinfo".into()),
            emails_url: Some("http://127.0.0.1:8098/user/emails".into()),
        }),
        ..base_config()
    };
    assert_eq!(
        SocialLoginService::github_emails_url(&cfg, "https://api.github.com/user/emails"),
        "http://127.0.0.1:8098/user/emails"
    );
}

#[test]
fn github_custom_origin_without_emails_endpoint_fails_closed() {
    // A custom GitHub origin with no explicit emails endpoint must not silently
    // send the bearer token to public api.github.com.
    let cfg = ProviderConfig {
        endpoints: Some(ProviderEndpoints {
            authorize_url: "https://ghe.example.test/login/oauth/authorize".into(),
            token_url: "https://ghe.example.test/login/oauth/access_token".into(),
            userinfo_url: Some("https://ghe.example.test/api/v3/user".into()),
            emails_url: None,
        }),
        ..base_config()
    };
    assert!(
        SocialLoginService::github_emails_url_checked(&cfg, "https://api.github.com/user/emails")
            .is_err(),
        "custom GitHub origin without emails_url must fail closed"
    );
    // Unmodified GitHub configuration still uses the public default.
    assert_eq!(
        SocialLoginService::github_emails_url_checked(
            &base_config(),
            "https://api.github.com/user/emails"
        )
        .unwrap(),
        "https://api.github.com/user/emails"
    );
}

#[test]
fn github_emails_url_default_is_byte_identical() {
    assert_eq!(
        SocialLoginService::github_emails_url(&base_config(), "https://api.github.com/user/emails"),
        "https://api.github.com/user/emails"
    );
}
