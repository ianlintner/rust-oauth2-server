//! RED regressions for round-3 independent review finding on PR #527:
//! startup must fail closed on invalid/incomplete social endpoint overrides
//! instead of swallowing config errors and booting with live-provider defaults.

use std::sync::Mutex;

static STARTUP_ENV_LOCK: Mutex<()> = Mutex::new(());

fn lock_env() -> std::sync::MutexGuard<'static, ()> {
    STARTUP_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn env_key(prefix: &str, name: &str) -> String {
    format!("OAUTH2_{prefix}_{name}")
}

fn clear_provider_env(prefix: &str) {
    for name in [
        "BASE_URL",
        "AUTH_URL",
        "TOKEN_URL",
        "USERINFO_URL",
        "EMAILS_URL",
        "CLIENT_ID",
        "CLIENT_SECRET",
        "REDIRECT_URI",
        "TENANT_ID",
        "DOMAIN",
    ] {
        std::env::remove_var(env_key(prefix, name));
    }
}

fn clear_all_provider_env() {
    for prefix in ["GOOGLE", "MICROSOFT", "GITHUB", "AZURE", "OKTA", "AUTH0"] {
        clear_provider_env(prefix);
    }
    std::env::remove_var("OAUTH2_CONFORMANCE_MODE");
}

/// Env-only startup with a malformed endpoint override must return Err rather
/// than returning a Config with social:None and booting healthy to Google.
#[test]
fn load_for_startup_rejects_invalid_env_endpoint_override() {
    let _guard = lock_env();
    clear_all_provider_env();
    std::env::set_var(
        env_key("GOOGLE", "AUTH_URL"),
        "https://idp.example.test/authorize",
    );
    std::env::set_var(env_key("GOOGLE", "TOKEN_URL"), "not a url");

    let result = oauth2_config::Config::load_for_startup();
    assert!(
        result.is_err(),
        "startup must fail closed on an invalid env endpoint override"
    );

    clear_all_provider_env();
}

/// A bad env override must not silently discard a valid application.conf.
/// The helper must report the error instead of falling back to env-only config.
#[test]
fn load_for_startup_propagates_hocon_failure_when_file_exists() {
    let _guard = lock_env();
    clear_all_provider_env();
    let dir = std::env::temp_dir().join(format!("oauth2-startup-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("application.conf");
    std::fs::write(&conf, "oauth2 { this is not = valid hocon }").unwrap();
    let old_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&dir).unwrap();

    let result = oauth2_config::Config::load_for_startup();
    std::env::set_current_dir(old_cwd).unwrap();
    assert!(
        result.is_err(),
        "existing but invalid application.conf must abort startup"
    );
    let _ = std::fs::remove_file(&conf);
    let _ = std::fs::remove_dir(&dir);
    clear_all_provider_env();
}

/// Startup config must contain the merged social section, so the server never
/// reaches the env-only SocialLoginConfig::from_env fallback when a config file
/// or endpoint env vars were supplied.
#[test]
fn load_for_startup_merges_social_env_into_config() {
    let _guard = lock_env();
    clear_all_provider_env();
    std::env::set_var(env_key("GOOGLE", "CLIENT_ID"), "client");
    std::env::set_var(env_key("GOOGLE", "CLIENT_SECRET"), "secret");
    std::env::set_var(env_key("GOOGLE", "BASE_URL"), "https://idp.example.test");

    let config = oauth2_config::Config::load_for_startup().expect("valid startup config must load");
    let endpoints = config
        .social
        .as_ref()
        .and_then(|s| s.google.as_ref())
        .and_then(|p| p.endpoints.as_ref())
        .expect("startup config must carry the env endpoint override");
    assert_eq!(
        endpoints.authorize_url,
        "https://idp.example.test/authorize"
    );

    clear_all_provider_env();
}
