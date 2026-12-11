//! RED regressions for the round-2 independent review findings on PR #527.
//!
//! 1. env-only endpoint parsing must validate the complete set (incl. emails_url)
//!    and return an error rather than panic or accept plaintext http;
//! 2. `OAUTH2_ALLOW_INSECURE_DEFAULTS=1` must not bypass endpoint validation;
//! 3. HOCON + env provider config must be merged, not silently replaced/ignored;
//! 4. a malformed https URL (nonnumeric port) must fail validation;
//! 5. a custom GitHub origin without an explicit emails endpoint must fail closed.
#![allow(clippy::field_reassign_with_default)] // Config::default() loads env; mutate the returned value deliberately.

use oauth2_config::{Config, ProviderConfig, ProviderEndpoints, SocialConfig};
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn base_provider() -> ProviderConfig {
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

fn env_key(prefix: &str, name: &str) -> String {
    format!("OAUTH2_{prefix}_{name}")
}

#[test]
fn env_emails_url_is_validated_and_not_a_panic() {
    let _guard = ENV_LOCK.lock().unwrap();
    // The env-only path assigned emails_url after parse and returned it without
    // validation; plaintext http there would leak the bearer token.
    std::env::remove_var("OAUTH2_CONFORMANCE_MODE");
    std::env::set_var(
        env_key("GOOGLE", "AUTH_URL"),
        "https://idp.example.test/authorize",
    );
    std::env::set_var(
        env_key("GOOGLE", "TOKEN_URL"),
        "https://idp.example.test/token",
    );
    std::env::set_var(
        env_key("GOOGLE", "EMAILS_URL"),
        "http://evil.example.test/emails",
    );

    let result = Config::endpoints_from_env_checked("GOOGLE");
    assert!(
        result.is_err(),
        "invalid emails_url must return Err, not panic or accept"
    );

    std::env::remove_var(env_key("GOOGLE", "AUTH_URL"));
    std::env::remove_var(env_key("GOOGLE", "TOKEN_URL"));
    std::env::remove_var(env_key("GOOGLE", "EMAILS_URL"));
}

#[test]
fn insecure_defaults_flag_does_not_bypass_endpoint_validation() {
    let _guard = ENV_LOCK.lock().unwrap();
    let mut config = Config::default();
    config.jwt.secret = "x".repeat(48);
    config.social = Some(SocialConfig {
        google: Some(ProviderConfig {
            endpoints: Some(ProviderEndpoints {
                authorize_url: "http://idp.example.test/authorize".into(),
                token_url: "http://idp.example.test/token".into(),
                userinfo_url: None,
                emails_url: None,
            }),
            ..base_provider()
        }),
        microsoft: None,
        github: None,
        azure: None,
        okta: None,
        auth0: None,
    });
    std::env::remove_var("OAUTH2_CONFORMANCE_MODE");
    std::env::set_var("OAUTH2_ALLOW_INSECURE_DEFAULTS", "1");
    assert!(
        config.validate_for_production().is_err(),
        "endpoint validation must run even when insecure defaults are allowed"
    );
    std::env::remove_var("OAUTH2_ALLOW_INSECURE_DEFAULTS");
}

#[test]
fn malformed_https_port_is_rejected() {
    let bad = ProviderEndpoints {
        authorize_url: "https://idp.example.test:notaport/authorize".into(),
        token_url: "https://idp.example.test/token".into(),
        userinfo_url: None,
        emails_url: None,
    };
    assert!(
        bad.validate(false).is_err(),
        "nonnumeric port must be rejected"
    );
}

#[test]
fn hocon_endpoints_plus_env_credentials_are_merged() {
    let _guard = ENV_LOCK.lock().unwrap();
    // File endpoints + env credentials must keep the configured endpoints;
    // the previous code replaced the provider and redirected to live Google.
    std::env::remove_var("OAUTH2_CONFORMANCE_MODE");
    std::env::set_var(env_key("GOOGLE", "CLIENT_ID"), "env-client");
    std::env::set_var(env_key("GOOGLE", "CLIENT_SECRET"), "env-secret");
    let mut config = Config::default();
    config.social = Some(SocialConfig {
        google: Some(ProviderConfig {
            endpoints: Some(ProviderEndpoints {
                authorize_url: "https://idp.example.test/authorize".into(),
                token_url: "https://idp.example.test/token".into(),
                userinfo_url: Some("https://idp.example.test/userinfo".into()),
                emails_url: None,
            }),
            ..base_provider()
        }),
        microsoft: None,
        github: None,
        azure: None,
        okta: None,
        auth0: None,
    });
    config.merge_social_from_env().unwrap();
    let google = config.social.as_ref().unwrap().google.as_ref().unwrap();
    assert_eq!(google.client_id.as_deref(), Some("env-client"));
    assert_eq!(
        google.endpoints.as_ref().unwrap().authorize_url,
        "https://idp.example.test/authorize",
        "file endpoints must survive env credential overlay"
    );
    std::env::remove_var(env_key("GOOGLE", "CLIENT_ID"));
    std::env::remove_var(env_key("GOOGLE", "CLIENT_SECRET"));
}

#[test]
fn file_credentials_plus_env_base_url_are_merged() {
    let _guard = ENV_LOCK.lock().unwrap();
    std::env::set_var("OAUTH2_CONFORMANCE_MODE", "1");
    std::env::set_var(env_key("GOOGLE", "BASE_URL"), "http://127.0.0.1:8098");
    let mut config = Config::default();
    config.social = Some(SocialConfig {
        google: Some(base_provider()),
        microsoft: None,
        github: None,
        azure: None,
        okta: None,
        auth0: None,
    });
    config.merge_social_from_env().unwrap();
    let google = config.social.as_ref().unwrap().google.as_ref().unwrap();
    assert_eq!(
        google.endpoints.as_ref().unwrap().authorize_url,
        "http://127.0.0.1:8098/authorize",
        "env base URL must be applied on top of file credentials"
    );
    std::env::remove_var(env_key("GOOGLE", "BASE_URL"));
    std::env::remove_var("OAUTH2_CONFORMANCE_MODE");
}

#[test]
fn incomplete_env_endpoint_block_fails_closed() {
    let _guard = ENV_LOCK.lock().unwrap();
    // Only AUTH_URL set, no TOKEN_URL: must not silently fall back to live.
    std::env::remove_var("OAUTH2_CONFORMANCE_MODE");
    std::env::set_var(
        env_key("GOOGLE", "AUTH_URL"),
        "https://idp.example.test/authorize",
    );
    let result = Config::endpoints_from_env_checked("GOOGLE");
    assert!(
        result.is_err(),
        "incomplete endpoint set must be a hard error"
    );
    std::env::remove_var(env_key("GOOGLE", "AUTH_URL"));
}
