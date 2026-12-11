//! RED tests for provider endpoint overrides (R-06 ticket 3/3).
//!
//! Contract `docs/operations-profile.md` §4.1: provider endpoints SHOULD be
//! configurable by base URL so conformance runs can use a loopback mock IdP.
//! Security rules: https everywhere outside conformance/test; loopback http
//! allowed only there; no credentials, fragments or token-endpoint query.

use oauth2_config::{ProviderConfig, ProviderEndpoints};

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
fn default_provider_config_has_no_endpoint_override() {
    let cfg = base_config();
    assert!(cfg.endpoints.is_none());
    // Deserializing an absent endpoints field must not invent an override.
    let cfg2: ProviderConfig = serde_json::from_str(
        r#"{"enabled":true,"client_id":"client","client_secret":"secret","redirect_uri":"http://127.0.0.1:8080/auth/callback/google"}"#,
    )
    .unwrap();
    assert!(cfg2.endpoints.is_none());
}

#[test]
fn loopback_http_endpoint_is_valid_in_conformance() {
    let e = ProviderEndpoints::parse(
        "http://127.0.0.1:8098/authorize",
        "http://127.0.0.1:8098/token",
        Some("http://127.0.0.1:8098/userinfo"),
        true,
    )
    .expect("loopback http in conformance");
    assert_eq!(e.authorize_url, "http://127.0.0.1:8098/authorize");
    assert_eq!(e.token_url, "http://127.0.0.1:8098/token");
    assert_eq!(
        e.userinfo_url.as_deref(),
        Some("http://127.0.0.1:8098/userinfo")
    );
}

#[test]
fn insecure_override_is_rejected_outside_conformance() {
    assert!(
        ProviderEndpoints::parse(
            "http://127.0.0.1:8098/authorize",
            "http://127.0.0.1:8098/token",
            None,
            false,
        )
        .is_err(),
        "plain http must be rejected outside conformance/test"
    );
}

#[test]
fn unsafe_overrides_are_rejected_even_in_conformance() {
    let bad = [
        (
            "ftp://127.0.0.1:8098/authorize",
            "https://example.test/token",
        ),
        (
            "https://user:pass@example.test/authorize",
            "https://example.test/token",
        ),
        (
            "https://example.test/authorize#frag",
            "https://example.test/token",
        ),
        (
            "https://example.test/authorize",
            "https://example.test/token?code=steal",
        ),
        (
            "http://example.test/authorize",
            "https://example.test/token",
        ),
        ("not a url", "https://example.test/token"),
    ];
    for (authorize, token) in bad {
        assert!(
            ProviderEndpoints::parse(authorize, token, None, true).is_err(),
            "must reject authorize={authorize} token={token}"
        );
    }
}

#[test]
fn https_override_is_valid_in_all_modes() {
    let e = ProviderEndpoints::parse(
        "https://idp.example.test/authorize",
        "https://idp.example.test/token",
        Some("https://idp.example.test/userinfo"),
        false,
    )
    .expect("https override in production");
    assert_eq!(e.authorize_url, "https://idp.example.test/authorize");
}

#[test]
fn base_url_override_joins_provider_paths() {
    let e = ProviderEndpoints::from_base("http://127.0.0.1:8098", "google", true)
        .expect("loopback base in conformance");
    assert_eq!(e.authorize_url, "http://127.0.0.1:8098/authorize");
    assert_eq!(e.token_url, "http://127.0.0.1:8098/token");
    assert_eq!(
        e.userinfo_url.as_deref(),
        Some("http://127.0.0.1:8098/userinfo")
    );
}

#[test]
fn spoofed_127_host_is_rejected_even_in_conformance() {
    // Regression for the independent review finding: `host.starts_with("127.")`
    // accepted attacker-controlled DNS names such as 127.evil.example.
    let e = ProviderEndpoints::parse(
        "http://127.evil.example:8098/authorize",
        "http://127.evil.example:8098/token",
        None,
        true,
    );
    assert!(
        e.is_err(),
        "a DNS name starting with 127. is not loopback; got {e:?}"
    );
    // Genuine IPv4 loopback with an explicit port remains valid.
    assert!(ProviderEndpoints::parse(
        "http://127.0.0.1:8098/authorize",
        "http://127.0.0.1:8098/token",
        None,
        true,
    )
    .is_ok());
    // IPv6 loopback bracket syntax also remains valid.
    assert!(ProviderEndpoints::parse(
        "http://[::1]:8098/authorize",
        "http://[::1]:8098/token",
        None,
        true,
    )
    .is_ok());
}

#[test]
fn revalidating_an_override_detects_insecure_config_file_endpoints() {
    // Regression for the independent review finding: endpoints set in HOCON
    // bypassed `parse`/`from_base`, so plain http reached production untouched.
    // `validate` must be callable on a deserialized `ProviderEndpoints`.
    let bad = ProviderEndpoints {
        authorize_url: "http://idp.example.test/authorize".into(),
        token_url: "http://idp.example.test/token".into(),
        userinfo_url: Some("https://idp.example.test/userinfo".into()),
        emails_url: None,
    };
    assert!(
        bad.validate(false).is_err(),
        "revalidating a plain-http override outside conformance must fail"
    );
    assert!(
        bad.validate(true).is_err(),
        "plain http on a non-loopback host must fail even in conformance"
    );
    let good = ProviderEndpoints {
        authorize_url: "http://127.0.0.1:8098/authorize".into(),
        token_url: "http://127.0.0.1:8098/token".into(),
        userinfo_url: None,
        emails_url: None,
    };
    assert!(good.validate(true).is_ok());
    assert!(good.validate(false).is_err());
}

#[test]
fn config_file_endpoint_validation_is_applied_at_startup() {
    // A HOCON-style config (serde_json here, same deserializer) with an
    // insecure override must be rejected by `Config::validate_for_production`.
    use oauth2_config::Config;
    let mut config = Config::default();
    config.jwt.secret = "x".repeat(48);
    config.social = Some(oauth2_config::SocialConfig {
        google: Some(base_config()),
        microsoft: None,
        github: None,
        azure: None,
        okta: None,
        auth0: None,
    });
    if let Some(ref mut social) = config.social {
        social.google.as_mut().unwrap().endpoints = Some(ProviderEndpoints {
            authorize_url: "http://idp.example.test/authorize".into(),
            token_url: "http://idp.example.test/token".into(),
            userinfo_url: None,
            emails_url: None,
        });
    }
    std::env::remove_var("OAUTH2_ALLOW_INSECURE_DEFAULTS");
    assert!(
        config.validate_for_production().is_err(),
        "insecure config-file endpoints must fail startup validation"
    );
}
