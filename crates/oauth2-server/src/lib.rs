use actix::Actor;
use actix_cors::Cors;
use actix_files::Files;
use actix_session::{config::PersistentSession, storage::CookieSessionStore, SessionMiddleware};
use actix_web::body::MessageBody;
use actix_web::cookie::{time::Duration as CookieDuration, SameSite};
use actix_web::dev::{Service as _, ServiceRequest, ServiceResponse};
use actix_web::middleware::Condition;
use actix_web::{cookie::Key, middleware as actix_middleware, web, App, HttpResponse, HttpServer};
use oauth2_core::models::key_set::{Algorithm as KeyAlgorithm, KeySet, SigningKey};
#[cfg(feature = "redis-cache")]
use oauth2_observability::TracedRedis;
use oauth2_openapi::ApiDoc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing_actix_web::{DefaultRootSpanBuilder, RootSpanBuilder, TracingLogger};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

pub mod conformance;
pub mod conformance_mtls;

/// Public development sentinel, not a production credential (CodeQL #580).
/// [`validate_seed_password_for_production`] rejects this value before hashing,
/// whether supplied explicitly or used for a missing `OAUTH2_SEED_PASSWORD`,
/// unless the operator opts into `OAUTH2_ALLOW_INSECURE_DEFAULTS=1`.
pub const INSECURE_DEFAULT_SEED_PASSWORD: &str = "changeme";

/// Default `Content-Security-Policy` header applied to every response.
///
/// RFC 9700 §4.2.4: authorization pages MUST NOT load third-party resources.
/// Every fetch directive (`default-src`, `script-src`, `style-src`,
/// `font-src`, `img-src`, `connect-src`, …) must therefore list only
/// same-origin/inline sources — never an external URL or a wildcard. The
/// `noThirdPartyFetch` semantic check in the oauth2-conformance runner fails
/// closed on any non-`'self'`/keyword/`data:`/`blob:` source, so keep this
/// value free of `http(s)://` origins.
pub const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Redact the `user:password@` userinfo from a database URL so it is safe
/// to emit in logs. Leaves the scheme, host, port, path, and query intact.
pub fn redact_db_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let after_scheme = scheme_end + 3;
    let rest = &url[after_scheme..];
    let Some(at_pos) = rest.find('@') else {
        return url.to_string();
    };
    // Only treat `@` as userinfo terminator if it precedes any path/query
    // separator — otherwise it is a bare `@` inside the path/query.
    let host_terminators = ['/', '?', '#'];
    if rest[..at_pos].contains(host_terminators) {
        return url.to_string();
    }
    format!("{}://***@{}", &url[..scheme_end], &rest[at_pos + 1..])
}

/// Which of the two anti-abuse rate limiters should be active, given the
/// configured `rate_limit` block and whether conformance mode is on.
///
/// Rate limiting is an anti-abuse heuristic, not RFC protocol semantics. In
/// conformance mode the SUT must exercise deterministic negative scenarios
/// (`wrong-client-secret`, `wrong-secret`, …) exactly as the reference does,
/// without its own heuristics tripping. Every request originates from one
/// client and the seed data is process-local, so the per-IP and per-client
/// buckets would otherwise accumulate across the `core` and `token-lifecycle`
/// profiles run back-to-back in one server process and turn the expected
/// 401 (invalid_client) / 302 (authorize redirect) into a mis-specified 429.
/// Production rate limiting is untouched: this only suppresses the limiters
/// while the conformance seed is applied.
pub(crate) fn rate_limit_enablement(
    conformance_active: bool,
    rl: &oauth2_config::RateLimitConfig,
) -> RateLimitEnablement {
    if conformance_active {
        return RateLimitEnablement {
            ip: false,
            invalid_client: false,
        };
    }
    RateLimitEnablement {
        ip: rl.enabled,
        invalid_client: rl.invalid_client_max_requests > 0,
    }
}

/// Whether the IP and `invalid_client` rate limiters are switched on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateLimitEnablement {
    pub(crate) ip: bool,
    pub(crate) invalid_client: bool,
}

#[cfg(test)]
mod redact_db_url_tests {
    use super::redact_db_url;

    #[test]
    fn redacts_mongo_password() {
        let got =
            redact_db_url("mongodb://user:s3cret@host.example.com:10255/?ssl=true&appName=foo");
        assert_eq!(
            got,
            "mongodb://***@host.example.com:10255/?ssl=true&appName=foo"
        );
    }

    #[test]
    fn redacts_postgres_password() {
        assert_eq!(
            redact_db_url("postgres://user:pw@db:5432/app"),
            "postgres://***@db:5432/app"
        );
    }

    #[test]
    fn leaves_url_without_userinfo_unchanged() {
        assert_eq!(
            redact_db_url("sqlite:///tmp/test.db"),
            "sqlite:///tmp/test.db"
        );
        assert_eq!(redact_db_url("sqlite::memory:"), "sqlite::memory:");
    }

    #[test]
    fn does_not_treat_at_in_path_as_userinfo() {
        assert_eq!(
            redact_db_url("sqlite:///tmp/foo@bar.db"),
            "sqlite:///tmp/foo@bar.db"
        );
    }
}

#[cfg(test)]
mod rate_limit_enablement_tests {
    use super::rate_limit_enablement;
    use oauth2_config::RateLimitConfig;

    fn rl(enabled: bool, invalid_client_max_requests: u32) -> RateLimitConfig {
        RateLimitConfig {
            enabled,
            max_requests: 100,
            window_secs: 60,
            backend: "in_memory".to_string(),
            redis_url: None,
            invalid_client_max_requests,
        }
    }

    #[test]
    fn conformance_mode_suppresses_both_rate_limiters() {
        // In conformance mode the per-IP and per-client buckets are disabled so
        // the deterministic negative scenarios (`wrong-client-secret`,
        // `wrong-secret`, …) run back-to-back across the `core` and
        // `token-lifecycle` profiles return the expected 401/302 instead of an
        // accumulated 429.
        let e = rate_limit_enablement(true, &rl(true, 5));
        assert!(!e.ip, "IP rate limiting must be off in conformance mode");
        assert!(
            !e.invalid_client,
            "invalid_client penalty bucket must be off in conformance mode"
        );
    }

    #[test]
    fn production_rate_limiting_is_unchanged() {
        let e = rate_limit_enablement(false, &rl(true, 5));
        assert!(
            e.ip,
            "IP rate limiting follows config when not in conformance"
        );
        assert!(
            e.invalid_client,
            "invalid_client penalty bucket follows config when not in conformance"
        );

        let e = rate_limit_enablement(false, &rl(false, 0));
        assert!(!e.ip);
        assert!(!e.invalid_client);
    }
}

#[cfg(test)]
mod csp_tests {
    use super::DEFAULT_CSP;

    /// Fetch directives the oauth2-conformance runner's `noThirdPartyFetch`
    /// check inspects (mirrors `runner/src/matchers.ts`).
    const FETCH_DIRECTIVES: [&str; 12] = [
        "default-src",
        "script-src",
        "style-src",
        "img-src",
        "font-src",
        "connect-src",
        "object-src",
        "media-src",
        "frame-src",
        "child-src",
        "worker-src",
        "manifest-src",
    ];

    /// Benign (non-network) sources accepted by `noThirdPartyFetch`.
    const BENIGN: [&str; 6] = [
        "'self'",
        "'none'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "data:",
        "blob:",
    ];

    fn third_party_sources(csp: &str) -> Vec<String> {
        let mut offenders = Vec::new();
        for directive in csp.split(';') {
            let parts: Vec<&str> = directive.split_whitespace().collect();
            if parts.is_empty() || !FETCH_DIRECTIVES.contains(&parts[0]) {
                continue;
            }
            for source in &parts[1..] {
                if !BENIGN.contains(source) {
                    offenders.push(format!("{} {}", parts[0], source));
                }
            }
        }
        offenders
    }

    /// RFC 9700 §4.2.4 + the contract `noThirdPartyFetch` matcher: no fetch
    /// directive may name an external URL or a wildcard source. This mirrors
    /// `scenarios/hardening/holes/no-third-party-content-on-auth-pages.yaml`.
    #[test]
    fn default_csp_has_no_third_party_fetch_sources() {
        let offenders = third_party_sources(DEFAULT_CSP);
        assert!(
            offenders.is_empty(),
            "third-party sources in CSP: {}",
            offenders.join(", ")
        );
    }
}

/// Rejects the well-known insecure default seed password unless
/// `OAUTH2_ALLOW_INSECURE_DEFAULTS=1` is set in the environment.
pub fn validate_seed_password_for_production(password: &str) -> Result<(), String> {
    if std::env::var("OAUTH2_ALLOW_INSECURE_DEFAULTS").as_deref() == Ok("1") {
        return Ok(());
    }
    if password == INSECURE_DEFAULT_SEED_PASSWORD {
        return Err(
            "OAUTH2_SEED_PASSWORD must be explicitly set for production. \
            Set it to a strong random password. \
            Set OAUTH2_ALLOW_INSECURE_DEFAULTS=1 to suppress this in test environments."
                .to_string(),
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct OtelRootSpanBuilder;

impl RootSpanBuilder for OtelRootSpanBuilder {
    fn on_request_start(request: &ServiceRequest) -> tracing::Span {
        // Declare both `trace_id` and `span_id` fields up-front so the
        // `annotate_span_with_trace_ids` helper can `Span::record` them from
        // the active OpenTelemetry context. A field must be declared at span
        // creation time or `record` silently no-ops.
        let span = tracing_actix_web::root_span!(
            request,
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty
        );
        oauth2_observability::annotate_span_with_trace_ids(&span);
        span
    }

    fn on_request_end<B: MessageBody>(
        span: tracing::Span,
        outcome: &Result<ServiceResponse<B>, actix_web::Error>,
    ) {
        DefaultRootSpanBuilder::on_request_end(span, outcome);
    }
}

// Helper function to parse event types from configuration strings
fn parse_event_types(event_type_strings: &[String]) -> Vec<oauth2_events::EventType> {
    use oauth2_events::EventType;

    event_type_strings
        .iter()
        .filter_map(|s| match s.as_str() {
            "authorization_code_created" => Some(EventType::AuthorizationCodeCreated),
            "authorization_code_validated" => Some(EventType::AuthorizationCodeValidated),
            "authorization_code_expired" => Some(EventType::AuthorizationCodeExpired),
            "token_created" => Some(EventType::TokenCreated),
            "token_validated" => Some(EventType::TokenValidated),
            "token_revoked" => Some(EventType::TokenRevoked),
            "token_expired" => Some(EventType::TokenExpired),
            "client_registered" => Some(EventType::ClientRegistered),
            "client_validated" => Some(EventType::ClientValidated),
            "client_deleted" => Some(EventType::ClientDeleted),
            "user_authenticated" => Some(EventType::UserAuthenticated),
            "user_authentication_failed" => Some(EventType::UserAuthenticationFailed),
            "user_logout" => Some(EventType::UserLogout),
            _ => {
                tracing::warn!("Unknown event type in config: {}", s);
                None
            }
        })
        .collect()
}

#[cfg(feature = "redis-cache")]
type CacheRedisManager = Option<TracedRedis>;
#[cfg(not(feature = "redis-cache"))]
type CacheRedisManager = Option<()>;

#[cfg(feature = "redis-cache")]
async fn build_cache_redis_manager(config: &oauth2_config::Config) -> CacheRedisManager {
    let redis_url = config
        .cache
        .as_ref()
        .and_then(|cache| cache.redis_url.as_deref())
        .map(str::trim)
        .filter(|url| !url.is_empty());

    match redis_url {
        Some(url) => match redis::Client::open(url) {
            Ok(client) => match redis::aio::ConnectionManager::new(client).await {
                Ok(conn) => {
                    tracing::info!("Redis L2 cache enabled for client/token actors");
                    Some(TracedRedis::from_url(conn, url))
                }
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "Failed to initialize Redis L2 cache; falling back to in-process caches only"
                    );
                    None
                }
            },
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "Invalid Redis L2 cache URL; falling back to in-process caches only"
                );
                None
            }
        },
        None => None,
    }
}

#[cfg(not(feature = "redis-cache"))]
async fn build_cache_redis_manager(config: &oauth2_config::Config) -> CacheRedisManager {
    let redis_url = config
        .cache
        .as_ref()
        .and_then(|cache| cache.redis_url.as_deref())
        .map(str::trim)
        .filter(|url| !url.is_empty());

    if redis_url.is_some() {
        tracing::warn!(
            "OAUTH2_CACHE_REDIS_URL configured but feature `redis-cache` is not enabled; using in-process caches only"
        );
    }

    None
}

#[cfg(feature = "redis-cache")]
fn attach_token_cache(
    actor: oauth2_actix::actors::TokenActor,
    cache_redis: &CacheRedisManager,
) -> oauth2_actix::actors::TokenActor {
    if let Some(conn) = cache_redis.clone() {
        actor.with_redis(conn)
    } else {
        actor
    }
}

#[cfg(not(feature = "redis-cache"))]
fn attach_token_cache(
    actor: oauth2_actix::actors::TokenActor,
    _cache_redis: &CacheRedisManager,
) -> oauth2_actix::actors::TokenActor {
    actor
}

#[cfg(feature = "redis-cache")]
fn attach_client_cache(
    actor: oauth2_actix::actors::ClientActor,
    cache_redis: &CacheRedisManager,
) -> oauth2_actix::actors::ClientActor {
    if let Some(conn) = cache_redis.clone() {
        actor.with_redis(conn)
    } else {
        actor
    }
}

#[cfg(not(feature = "redis-cache"))]
fn attach_client_cache(
    actor: oauth2_actix::actors::ClientActor,
    _cache_redis: &CacheRedisManager,
) -> oauth2_actix::actors::ClientActor {
    actor
}

/// Read the conformance-mode switch from the process environment. Returns the
/// parsed seed when the mode is on; `Ok(None)` when it is off (the default).
/// Refuses (fail closed) on a bad switch value, a production-looking
/// environment or database, or an unreadable/invalid seed.
fn conformance_seed_from_env(
    config: &oauth2_config::Config,
) -> std::io::Result<Option<conformance::Seed>> {
    let get = |k: &str| std::env::var(k).ok();
    let invalid = |e: String| {
        tracing::error!("FATAL: {e}");
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
    };
    let Some(path) = conformance::mode_from_env(get).map_err(invalid)? else {
        return Ok(None);
    };
    conformance::check_not_production(
        get,
        &config.database.url,
        config.database.read_url.as_deref(),
    )
    .map_err(invalid)?;
    conformance::Seed::load(&path).map(Some).map_err(invalid)
}

pub async fn run() -> std::io::Result<()> {
    // Load configuration first so telemetry can honor the configured service
    // name / endpoint. Fail closed on invalid config files or provider
    // endpoint overrides: never fall back to live provider URLs at startup.
    let mut config = oauth2_config::Config::load_for_startup().map_err(|e| {
        tracing::error!("FATAL: configuration load failed: {e}");
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Configuration: {e}"),
        )
    })?;

    // Initialize telemetry and tracing. `TelemetryConfig.service_name` wins
    // when set, otherwise fall back to the historical literal. Sampler + batch
    // processor knobs are converted into the observability crate's runtime
    // wiring type (`TelemetryInit`) here so `oauth2-observability` does not
    // need to depend on `oauth2-config`.
    let service_name = config
        .telemetry
        .service_name
        .as_deref()
        .unwrap_or("oauth2_server");
    let telemetry_init = oauth2_observability::TelemetryInit {
        sampler: match config.telemetry.sampler {
            oauth2_config::SamplerKind::ParentBasedAlwaysOn => {
                oauth2_observability::SamplerKind::ParentBasedAlwaysOn
            }
            oauth2_config::SamplerKind::TraceIdRatio { ratio } => {
                oauth2_observability::SamplerKind::TraceIdRatio { ratio }
            }
            oauth2_config::SamplerKind::AlwaysOff => oauth2_observability::SamplerKind::AlwaysOff,
        },
        batch_max_queue: config.telemetry.batch_max_queue,
        batch_scheduled_delay_ms: config.telemetry.batch_scheduled_delay_ms,
    };
    oauth2_observability::init_telemetry(service_name, &telemetry_init).unwrap_or_else(|e| {
        eprintln!("Failed to initialize telemetry: {}", e);
        // Fall back to basic logging
        env_logger::init_from_env(env_logger::Env::new().default_filter_or("info"));
    });

    tracing::info!("Starting OAuth2 Server...");

    if std::env::var("OAUTH2_DEBUG_CONFIG").ok().as_deref() == Some("1") {
        if let Ok(cfg_json) = serde_json::to_string_pretty(&config.sanitized()) {
            tracing::info!(config = %cfg_json, "Loaded configuration (sanitized)");
        }
    }

    // Validate configuration for production — fail startup if misconfigured.
    // Set OAUTH2_ALLOW_INSECURE_DEFAULTS=1 to skip in test/dev environments.
    if let Err(e) = config.validate_for_production() {
        tracing::error!("FATAL: insecure configuration detected: {}", e);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Insecure configuration: {e}"),
        ));
    }

    tracing::info!("Configuration loaded");

    // Conformance test mode (off by default). Every failure here aborts
    // startup: the guard and the seed parse run before any storage is opened.
    let conformance_seed = conformance_seed_from_env(&config)?;
    let (conformance_mtls_listener, mtls_proxy_secret) = if let Some(seed) = &conformance_seed {
        // The seeded issuer is authoritative for `iss` and discovery.
        config.server.public_url = Some(seed.issuer.clone());
        tracing::warn!(
            "CONFORMANCE MODE ENABLED: seeded test credentials are active; never run this in production"
        );
        let invalid = |e: String| {
            tracing::error!("FATAL: {e}");
            std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
        };
        if let Some(mtls_cfg) =
            conformance_mtls::config_from_env(|k| std::env::var(k).ok(), seed).map_err(invalid)?
        {
            let token = conformance_mtls::generate_proxy_token().map_err(invalid)?;
            let listener =
                conformance_mtls::MtlsListener::bind(&mtls_cfg, token.clone()).map_err(invalid)?;
            (Some(listener), Some(Arc::new(token)))
        } else {
            (None, None)
        }
    } else {
        if std::env::var(conformance_mtls::MTLS_ADDR_ENV)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            tracing::warn!(
                "{} is set but {} is off; conformance mTLS listener is ignored",
                conformance_mtls::MTLS_ADDR_ENV,
                conformance::MODE_ENV
            );
        }
        (None, None)
    };

    // Load social login configuration from the already-merged HOCON+env
    // startup config. Env-only fallback must also be checked so a bad override
    // aborts startup rather than silently redirecting to a live provider.
    let social_config = if let Some(ref social) = config.social {
        Arc::new(oauth2_social_login::SocialLoginConfig::from_config_social(
            social,
        ))
    } else {
        Arc::new(
            oauth2_social_login::SocialLoginConfig::from_env_checked().map_err(|e| {
                tracing::error!("FATAL: invalid social login configuration: {e}");
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Social config: {e}"),
                )
            })?,
        )
    };
    tracing::info!("Social login configuration loaded");

    // Initialize metrics
    let metrics = oauth2_observability::Metrics::new().expect("Failed to initialize metrics");
    tracing::info!("Metrics initialized");

    // At-rest credential protection (storage format v1): seals client-secret
    // key material under a key derived from the JWT secret. Must precede any
    // client write (including seeding).
    oauth2_core::at_rest::init_at_rest_key(&config.jwt.secret);

    // Initialize storage backend (SQLx by default, optional MongoDB)
    tracing::info!(
        database_url = %redact_db_url(&config.database.url),
        max_connections = config.database.max_connections,
        min_connections = config.database.min_connections,
        acquire_timeout_secs = config.database.acquire_timeout_secs,
        "Connecting to storage backend"
    );
    #[cfg(feature = "sqlx")]
    let storage = {
        let pool_config = oauth2_storage_factory::sqlx::PoolConfig {
            max_connections: config.database.max_connections,
            min_connections: config.database.min_connections,
            acquire_timeout: std::time::Duration::from_secs(config.database.acquire_timeout_secs),
            idle_timeout: std::time::Duration::from_secs(config.database.idle_timeout_secs),
        };
        oauth2_storage_factory::create_storage_with_pool_config(
            &config.database.url,
            Some(pool_config),
            config.database.read_url.as_deref(),
        )
        .await
        .expect("Failed to create storage backend")
    };
    #[cfg(not(feature = "sqlx"))]
    let storage =
        oauth2_storage_factory::create_storage_with_pool_config(&config.database.url, None, None)
            .await
            .expect("Failed to create storage backend");

    storage
        .init()
        .await
        .expect("Failed to initialize storage backend");
    tracing::info!("Storage backend initialized");

    // In conformance mode the seed replaces the default admin: only seeded
    // identities exist, and the seed must be fully applied before binding.
    let conformance_applied = match &conformance_seed {
        Some(seed) => {
            let applied = conformance::apply(seed, &storage).await.map_err(|e| {
                tracing::error!("FATAL: conformance seed failed: {e}");
                std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
            })?;
            tracing::info!(
                clients = applied.clients,
                users = applied.users,
                "Conformance seed applied"
            );
            Some(applied)
        }
        None => None,
    };

    // Pre-compute the dummy Argon2 hash used to equalise failed-login timing so
    // the first failed login does not pay for generating it.
    oauth2_actix::handlers::login::init_login_timing();

    // Seed a default admin user if none exists yet.
    // In production, change the password immediately or use OAUTH2_SEED_PASSWORD env var.
    if conformance_applied.is_none() {
        use oauth2_core::User;

        let seed_username =
            std::env::var("OAUTH2_SEED_USERNAME").unwrap_or_else(|_| "admin".to_string());
        let seed_password = std::env::var("OAUTH2_SEED_PASSWORD")
            .unwrap_or_else(|_| INSECURE_DEFAULT_SEED_PASSWORD.to_string());
        let seed_email =
            std::env::var("OAUTH2_SEED_EMAIL").unwrap_or_else(|_| "admin@example.com".to_string());

        validate_seed_password_for_production(&seed_password).map_err(|e| {
            tracing::error!("{}", e);
            std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
        })?;

        match storage.get_user_by_username(&seed_username).await {
            Ok(None) => {
                let hash = oauth2_actix::handlers::login::hash_password(&seed_password)
                    .expect("Failed to hash seed password");
                let mut user = User::new(seed_username.clone(), hash, seed_email);
                user.role = "admin".to_string();
                storage
                    .save_user(&user)
                    .await
                    .expect("Failed to save seed user");
                tracing::info!(
                    username = %seed_username,
                    user_id = %user.id,
                    "Seeded default user (change password in production!)"
                );
            }
            Ok(Some(_)) => {
                tracing::debug!(username = %seed_username, "Seed user already exists, skipping");
            }
            Err(e) => {
                tracing::warn!("Could not check for seed user: {e}");
            }
        }
    }

    let jwt_secret = config.jwt.secret.clone();

    // Load session key from environment or generate a new one
    // In production, OAUTH2_SESSION_KEY should be set to a persistent value
    let session_key = if let Ok(key_str) = std::env::var("OAUTH2_SESSION_KEY") {
        if key_str.len() < 64 {
            panic!("OAUTH2_SESSION_KEY must be at least 64 characters (128 hex digits)");
        }
        let key_bytes =
            hex::decode(&key_str).expect("OAUTH2_SESSION_KEY must be valid hexadecimal");
        Key::try_from(&key_bytes[..]).expect("OAUTH2_SESSION_KEY must be exactly 64 bytes")
    } else if let Some(key_str) = config
        .session
        .as_ref()
        .and_then(|session| session.key.as_ref())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        if key_str.len() < 64 {
            panic!("OAUTH2_SESSION_KEY must be at least 64 characters (128 hex digits)");
        }
        let key_bytes =
            hex::decode(&key_str).expect("OAUTH2_SESSION_KEY must be valid hexadecimal");
        Key::try_from(&key_bytes[..]).expect("OAUTH2_SESSION_KEY must be exactly 64 bytes")
    } else {
        tracing::warn!("OAUTH2_SESSION_KEY not set. Generating random key. Sessions will not persist across restarts!");
        Key::generate()
    };

    // Optional Redis L2 cache — must be built before recent_events_store so we can attach it.
    let cache_redis_manager = build_cache_redis_manager(&config).await;

    // Ring-buffer of recent events for the admin dashboard events page.
    // Constructed here so the event bridge plugin can hold a clone.
    // When Redis is available, push/snapshot go through Redis so all replicas share the view.
    let recent_events_store = {
        let store = oauth2_actix::handlers::events::RecentEventsStore::new(500);
        #[cfg(feature = "redis-cache")]
        let store = if let Some(conn) = cache_redis_manager.clone() {
            tracing::info!("RecentEventsStore backed by Redis (cross-replica visibility)");
            store.with_redis(conn)
        } else {
            store
        };
        store
    };

    // Bridge: forwards every event published through the actor bus into RecentEventsStore
    // so the admin Events page shows OAuth flow events (token issued, revoked, etc.).
    struct RecentEventsPlugin(oauth2_actix::handlers::events::RecentEventsStore);

    #[async_trait::async_trait]
    impl oauth2_events::EventPlugin for RecentEventsPlugin {
        async fn emit(&self, envelope: &oauth2_events::EventEnvelope) -> Result<(), String> {
            if let Ok(json) = serde_json::to_value(envelope) {
                self.0.push(json).await;
            }
            Ok(())
        }

        fn name(&self) -> &str {
            "recent_events_store"
        }
    }

    // Initialize event system first
    let event_actor = if config.events.enabled {
        use oauth2_events::{ConsoleEventLogger, EventFilter, InMemoryEventLogger};

        // Parse event filter from config
        let filter = match config.events.filter_mode.as_str() {
            "include" => {
                let event_types = parse_event_types(&config.events.event_types);
                EventFilter::include_only(event_types)
            }
            "exclude" => {
                let event_types = parse_event_types(&config.events.event_types);
                EventFilter::exclude_events(event_types)
            }
            _ => EventFilter::allow_all(),
        };

        // Create plugins based on backend config
        let plugins: Vec<Arc<dyn oauth2_events::EventPlugin>> = match config.events.backend.as_str()
        {
            "console" => vec![
                Arc::new(ConsoleEventLogger::new()),
                Arc::new(RecentEventsPlugin(recent_events_store.clone())),
            ],
            "in_memory" => vec![
                Arc::new(InMemoryEventLogger::new(1000)),
                Arc::new(RecentEventsPlugin(recent_events_store.clone())),
            ],
            "both" => vec![
                Arc::new(InMemoryEventLogger::new(1000)),
                Arc::new(ConsoleEventLogger::new()),
                Arc::new(RecentEventsPlugin(recent_events_store.clone())),
            ],
            "redis" | "redis_streams" => {
                #[cfg(feature = "events-redis")]
                {
                    let url = config
                        .events
                        .redis_url
                        .clone()
                        .unwrap_or_else(|| "redis://127.0.0.1:6379".to_string());

                    let stream = config
                        .events
                        .redis_stream
                        .clone()
                        .unwrap_or_else(oauth2_events::default_stream_name);

                    let maxlen = config
                        .events
                        .redis_maxlen
                        .or_else(oauth2_events::default_maxlen);

                    match oauth2_events::RedisStreamsEventPublisher::connect(&url, stream, maxlen)
                        .await
                    {
                        Ok(p) => vec![
                            Arc::new(p),
                            Arc::new(RecentEventsPlugin(recent_events_store.clone())),
                        ],
                        Err(e) => {
                            tracing::warn!(error = %e, "Redis event backend init failed; falling back to in_memory");
                            vec![
                                Arc::new(InMemoryEventLogger::new(1000)),
                                Arc::new(RecentEventsPlugin(recent_events_store.clone())),
                            ]
                        }
                    }
                }
                #[cfg(not(feature = "events-redis"))]
                {
                    tracing::warn!(
                        "Event backend '{}' requested but feature 'events-redis' is not enabled; falling back to in_memory",
                        config.events.backend
                    );
                    vec![Arc::new(InMemoryEventLogger::new(1000))]
                }
            }
            "kafka" => {
                #[cfg(feature = "events-kafka")]
                {
                    let brokers = config
                        .events
                        .kafka_brokers
                        .clone()
                        .unwrap_or_else(|| "127.0.0.1:9092".to_string());
                    let topic = config
                        .events
                        .kafka_topic
                        .clone()
                        .unwrap_or_else(|| "oauth2_events".to_string());

                    match oauth2_events::KafkaEventPublisher::new(
                        &brokers,
                        topic,
                        config.events.kafka_client_id.clone(),
                    ) {
                        Ok(p) => vec![
                            Arc::new(p),
                            Arc::new(RecentEventsPlugin(recent_events_store.clone())),
                        ],
                        Err(e) => {
                            tracing::warn!(error = %e, "Kafka event backend init failed; falling back to in_memory");
                            vec![
                                Arc::new(InMemoryEventLogger::new(1000)),
                                Arc::new(RecentEventsPlugin(recent_events_store.clone())),
                            ]
                        }
                    }
                }
                #[cfg(not(feature = "events-kafka"))]
                {
                    tracing::warn!(
                        "Event backend '{}' requested but feature 'events-kafka' is not enabled; falling back to in_memory",
                        config.events.backend
                    );
                    vec![Arc::new(InMemoryEventLogger::new(1000))]
                }
            }
            "rabbit" | "rabbitmq" => {
                #[cfg(feature = "events-rabbit")]
                {
                    let url = config
                        .events
                        .rabbit_url
                        .clone()
                        .unwrap_or_else(|| "amqp://127.0.0.1:5672/%2f".to_string());
                    let exchange = config
                        .events
                        .rabbit_exchange
                        .clone()
                        .unwrap_or_else(|| "oauth2.events".to_string());
                    let routing_key = config
                        .events
                        .rabbit_routing_key
                        .clone()
                        .unwrap_or_else(|| "oauth2.event".to_string());

                    match oauth2_events::RabbitEventPublisher::connect(&url, exchange, routing_key)
                        .await
                    {
                        Ok(p) => vec![
                            Arc::new(p),
                            Arc::new(RecentEventsPlugin(recent_events_store.clone())),
                        ],
                        Err(e) => {
                            tracing::warn!(error = %e, "Rabbit event backend init failed; falling back to in_memory");
                            vec![
                                Arc::new(InMemoryEventLogger::new(1000)),
                                Arc::new(RecentEventsPlugin(recent_events_store.clone())),
                            ]
                        }
                    }
                }
                #[cfg(not(feature = "events-rabbit"))]
                {
                    tracing::warn!(
                        "Event backend '{}' requested but feature 'events-rabbit' is not enabled; falling back to in_memory",
                        config.events.backend
                    );
                    vec![Arc::new(InMemoryEventLogger::new(1000))]
                }
            }
            _ => {
                tracing::warn!(
                    "Unknown event backend: {}, using in_memory",
                    config.events.backend
                );
                vec![Arc::new(InMemoryEventLogger::new(1000))]
            }
        };

        let actor = oauth2_events::event_actor::EventActor::new(plugins, filter).start();
        tracing::info!("Event system initialized");
        Some(actor)
    } else {
        tracing::info!("Event system disabled");
        None
    };

    // Wrap the actor-backed event system behind the stable EventBus contract.
    let event_bus = event_actor.as_ref().map(|addr| {
        let bus = oauth2_events::ActixEventBus::new(addr.clone());
        oauth2_events::EventBusHandle::new(Arc::new(bus))
    });

    // Best-effort Phase 1 in-memory idempotency cache for ingest.
    let ingest_idempotency =
        oauth2_actix::handlers::events::IdempotencyStore::new(Duration::from_secs(5 * 60))
            // Explicitly set to default to make it configurable without changing call sites.
            .with_max_entries(100_000);

    // --- Rate limiting ---
    // Suppressed in conformance mode: anti-abuse heuristics must not turn
    // deterministic negative scenarios into 429s across the back-to-back
    // `core` + `token-lifecycle` profiles (see `rate_limit_enablement`).
    let rate_limiter: Option<Arc<dyn oauth2_ratelimit::RateLimiter>> = {
        let rl_config = config.rate_limit.clone().unwrap_or_default();
        if rate_limit_enablement(conformance_applied.is_some(), &rl_config).ip {
            tracing::info!(
                max_requests = rl_config.max_requests,
                window_secs = rl_config.window_secs,
                backend = %rl_config.backend,
                "Rate limiting enabled"
            );
            let limiter: Arc<dyn oauth2_ratelimit::RateLimiter> = match rl_config.backend.as_str() {
                "in_memory" => Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                    rl_config.max_requests,
                    rl_config.window_secs,
                )),
                "redis" => {
                    #[cfg(feature = "redis-rate-limit")]
                    {
                        let redis_url = rl_config
                            .redis_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|url| !url.is_empty());

                        if let Some(redis_url) = redis_url {
                            match oauth2_ratelimit::redis::RedisRateLimiter::new(
                                redis_url,
                                rl_config.max_requests,
                                rl_config.window_secs,
                            )
                            .await
                            {
                                Ok(limiter) => {
                                    tracing::info!("Redis rate limiting backend enabled");
                                    Arc::new(limiter)
                                }
                                Err(error) => {
                                    tracing::warn!(
                                        error = %error,
                                        "Failed to initialize Redis rate limiter; falling back to in_memory"
                                    );
                                    Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                                        rl_config.max_requests,
                                        rl_config.window_secs,
                                    ))
                                }
                            }
                        } else {
                            tracing::warn!(
                                "Redis rate limiting backend requested but OAUTH2_RATE_LIMIT_REDIS_URL is not set; falling back to in_memory"
                            );
                            Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                                rl_config.max_requests,
                                rl_config.window_secs,
                            ))
                        }
                    }
                    #[cfg(not(feature = "redis-rate-limit"))]
                    {
                        tracing::warn!(
                            "Redis rate limiting backend requested but feature `redis-rate-limit` is not enabled; falling back to in_memory"
                        );
                        Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                            rl_config.max_requests,
                            rl_config.window_secs,
                        ))
                    }
                }
                other => {
                    tracing::warn!(
                        backend = %other,
                        "Unknown rate limiting backend; falling back to in_memory"
                    );
                    Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                        rl_config.max_requests,
                        rl_config.window_secs,
                    ))
                }
            };
            Some(limiter)
        } else {
            tracing::info!("Rate limiting disabled");
            None
        }
    };

    // --- Invalid-client penalty bucket (RFC 9700 §2.5) ---
    //
    // Keyed by `client_id` (not IP) so it works correctly behind any proxy
    // topology (Istio, ALB, NGINX). Counts only `invalid_client` failures on
    // the token endpoint; when exhausted the handler returns 429 instead of
    // leaking that credentials are wrong (blocks credential stuffing).
    //
    // Independent of `rate_limit.enabled` — active whenever
    // `invalid_client_max_requests > 0`, regardless of IP rate limit config.
    let invalid_client_limiter: Option<Arc<dyn oauth2_ratelimit::RateLimiter>> = {
        let rl_config = config.rate_limit.clone().unwrap_or_default();
        if rate_limit_enablement(conformance_applied.is_some(), &rl_config).invalid_client {
            let limiter: Arc<dyn oauth2_ratelimit::RateLimiter> = match rl_config.backend.as_str() {
                "redis" if rl_config.enabled => {
                    #[cfg(feature = "redis-rate-limit")]
                    {
                        let redis_url = rl_config
                            .redis_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|url| !url.is_empty());
                        if let Some(redis_url) = redis_url {
                            match oauth2_ratelimit::redis::RedisRateLimiter::new(
                                redis_url,
                                rl_config.invalid_client_max_requests,
                                rl_config.window_secs,
                            )
                            .await
                            {
                                Ok(l) => Arc::new(l),
                                Err(_) => {
                                    Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                                        rl_config.invalid_client_max_requests,
                                        rl_config.window_secs,
                                    ))
                                }
                            }
                        } else {
                            Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                                rl_config.invalid_client_max_requests,
                                rl_config.window_secs,
                            ))
                        }
                    }
                    #[cfg(not(feature = "redis-rate-limit"))]
                    Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                        rl_config.invalid_client_max_requests,
                        rl_config.window_secs,
                    ))
                }
                _ => Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                    rl_config.invalid_client_max_requests,
                    rl_config.window_secs,
                )),
            };
            tracing::info!(
                invalid_client_max_requests = rl_config.invalid_client_max_requests,
                window_secs = rl_config.window_secs,
                "Invalid-client rate limit bucket enabled (keyed by client_id)"
            );
            Some(limiter)
        } else {
            None
        }
    };

    // --- Resilience (back-pressure, bulkheads, circuit breaker) ---
    let resilience_concurrency: Option<Arc<oauth2_resilience::ConcurrencyLimiter>>;
    let resilience_bulkheads: Option<Arc<oauth2_resilience::BulkheadRegistry>>;
    let resilience_circuit_breaker: Option<Arc<oauth2_resilience::CircuitBreaker>>;

    if let Some(ref res_cfg) = config.resilience {
        if res_cfg.enabled {
            // Back-pressure
            resilience_concurrency = res_cfg.back_pressure.as_ref().map(|bp| {
                tracing::info!(
                    max_concurrent = bp.max_concurrent,
                    "Resilience: back-pressure enabled"
                );
                Arc::new(oauth2_resilience::ConcurrencyLimiter::new(
                    bp.max_concurrent,
                ))
            });

            // Bulkheads
            if !res_cfg.bulkheads.is_empty() {
                let bulkhead_cfgs: Vec<oauth2_resilience::BulkheadConfig> = res_cfg
                    .bulkheads
                    .iter()
                    .map(|e| {
                        tracing::info!(
                            name = %e.name,
                            path_prefix = %e.path_prefix,
                            max_concurrent = e.max_concurrent,
                            "Resilience: bulkhead configured"
                        );
                        oauth2_resilience::BulkheadConfig {
                            name: e.name.clone(),
                            path_prefix: e.path_prefix.clone(),
                            max_concurrent: e.max_concurrent,
                        }
                    })
                    .collect();
                resilience_bulkheads = Some(Arc::new(
                    oauth2_resilience::BulkheadRegistry::from_configs(bulkhead_cfgs),
                ));
            } else {
                resilience_bulkheads = None;
            }

            // Circuit breaker
            let cb_cfg = res_cfg.circuit_breaker.clone().unwrap_or_default();
            tracing::info!(
                failure_threshold = cb_cfg.failure_threshold,
                success_threshold = cb_cfg.success_threshold,
                open_secs = cb_cfg.open_secs,
                "Resilience: circuit breaker enabled"
            );
            resilience_circuit_breaker = Some(Arc::new(oauth2_resilience::CircuitBreaker::new(
                "global",
                oauth2_resilience::CircuitBreakerConfig {
                    failure_threshold: cb_cfg.failure_threshold,
                    success_threshold: cb_cfg.success_threshold,
                    open_duration: std::time::Duration::from_secs(cb_cfg.open_secs),
                    half_open_max_probes: cb_cfg.half_open_max_probes,
                },
            )));
        } else {
            tracing::info!("Resilience middleware disabled");
            resilience_concurrency = None;
            resilience_bulkheads = None;
            resilience_circuit_breaker = None;
        }
    } else {
        resilience_concurrency = None;
        resilience_bulkheads = None;
        resilience_circuit_breaker = None;
    }

    // Build OIDC configuration for discovery + id_token generation.
    // Normalize: strip trailing slashes so `iss` is consistent everywhere
    // (authorization response, JWT claims, discovery metadata).
    let issuer = config
        .server
        .public_url
        .clone()
        .or_else(|| config.server.public_base_url.clone())
        .unwrap_or_else(|| format!("http://{}:{}", config.server.host, config.server.port))
        .trim_end_matches('/')
        .to_string();

    // Optional: RS256 id_token signing (recommended for OIDC clients like oauth2-proxy).
    // We accept the PEM either as a literal with newlines, or with \n escapes.
    // In conformance mode the seed generates an RS256 signing key and
    // publishes it in JWKS. Reuse that key for ID tokens so discovery can
    // advertise RS256 truthfully without requiring a configured PEM. An
    // explicit OAUTH2_ID_TOKEN_ALG override (including HS256) always wins.
    let mut id_token_private_key_pem = std::env::var("OAUTH2_ID_TOKEN_PRIVATE_KEY_PEM")
        .ok()
        .map(|s| s.replace("\\n", "\n"))
        .filter(|s| !s.trim().is_empty());
    let mut id_token_kid = std::env::var("OAUTH2_ID_TOKEN_KID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let explicit_id_token_alg = std::env::var("OAUTH2_ID_TOKEN_ALG")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if explicit_id_token_alg.is_none() {
        if let Some(applied) = &conformance_applied {
            if let Some(key) = applied
                .signing_keys
                .iter()
                .find(|k| k.algorithm == KeyAlgorithm::RS256 && k.is_current && k.is_active())
            {
                id_token_private_key_pem =
                    Some(String::from_utf8_lossy(&key.key_material).into_owned());
                id_token_kid = Some(key.kid.clone());
            }
        }
    }
    let id_token_alg = explicit_id_token_alg.unwrap_or_else(|| {
        if id_token_private_key_pem.is_some() {
            "RS256".to_string()
        } else {
            "HS256".to_string()
        }
    });
    let oidc_config = oauth2_actix::handlers::wellknown::OidcConfig {
        issuer: issuer.clone(),
        jwt_secret: jwt_secret.clone(),
        id_token_alg,
        id_token_kid: id_token_kid.clone(),
        id_token_private_key_pem: id_token_private_key_pem.clone(),
    };
    tracing::info!(issuer = %issuer, "OIDC issuer configured");

    // --- JWT KeySet ---
    let keyset = {
        let mut ks = KeySet::new();

        // Seed HS256 key from JWT secret
        ks.add(SigningKey {
            kid: "hs256-initial".to_string(),
            algorithm: KeyAlgorithm::HS256,
            key_material: config.jwt.secret.as_bytes().to_vec(),
            is_current: true,
            created_at: chrono::Utc::now(),
            expires_at: None,
        });

        // Seed RS256 key if configured (reuse already-parsed PEM with \n handling)
        if let Some(ref pem) = id_token_private_key_pem {
            let kid = id_token_kid
                .clone()
                .unwrap_or_else(|| "rs256-initial".to_string());
            ks.add(SigningKey {
                kid,
                algorithm: KeyAlgorithm::RS256,
                key_material: pem.as_bytes().to_vec(),
                is_current: true,
                created_at: chrono::Utc::now(),
                expires_at: None,
            });
        }

        if let Some(applied) = &conformance_applied {
            conformance::install_signing_keys(&mut ks, &applied.signing_keys);
        }

        Arc::new(RwLock::new(ks))
    };

    // Start actors with event system and enlarged mailboxes (default is 16,
    // which becomes a bottleneck above ~1 000 req/s per instance).
    const ACTOR_MAILBOX_CAPACITY: usize = 256;

    // Build a pool of TokenActor shards for parallelism.
    // When `token_actor_shards == 1` (default), this behaves identically
    // to a single actor.
    let shard_count = config
        .cache
        .as_ref()
        .map(|c| c.token_actor_shards.max(1))
        .unwrap_or(1);
    let token_pool = {
        let mut shards = Vec::with_capacity(shard_count);
        let access_ttl = config.jwt.access_token_ttl_secs as i64;
        let refresh_ttl = config.jwt.refresh_token_ttl_secs as i64;
        for _ in 0..shard_count {
            let shard = if let Some(ref event_bus) = event_bus {
                let eb = event_bus.clone();
                #[allow(clippy::clone_on_copy)]
                // Option<()> when redis-cache off; real clone otherwise
                let cache_redis = cache_redis_manager.clone();
                actix::Actor::create(|ctx| {
                    ctx.set_mailbox_capacity(ACTOR_MAILBOX_CAPACITY);
                    let actor = oauth2_actix::actors::TokenActor::with_events(
                        storage.clone(),
                        jwt_secret.clone(),
                        issuer.clone(),
                        eb,
                    )
                    .with_keyset(keyset.clone())
                    .with_access_tokens_opaque(config.jwt.access_tokens_opaque)
                    .with_token_ttls(access_ttl, refresh_ttl);
                    attach_token_cache(actor, &cache_redis)
                })
            } else {
                #[allow(clippy::clone_on_copy)]
                // Option<()> when redis-cache off; real clone otherwise
                let cache_redis = cache_redis_manager.clone();
                actix::Actor::create(|ctx| {
                    ctx.set_mailbox_capacity(ACTOR_MAILBOX_CAPACITY);
                    let actor = oauth2_actix::actors::TokenActor::new(
                        storage.clone(),
                        jwt_secret.clone(),
                        issuer.clone(),
                    )
                    .with_keyset(keyset.clone())
                    .with_access_tokens_opaque(config.jwt.access_tokens_opaque)
                    .with_token_ttls(access_ttl, refresh_ttl);
                    attach_token_cache(actor, &cache_redis)
                })
            };
            shards.push(shard);
        }
        oauth2_actix::actors::TokenActorPool::new(shards)
    };
    tracing::info!(shards = shard_count, "TokenActorPool started");

    let client_actor = if let Some(ref event_bus) = event_bus {
        #[allow(clippy::clone_on_copy)] // Option<()> when redis-cache off; real clone otherwise
        let cache_redis = cache_redis_manager.clone();
        actix::Actor::create(|ctx| {
            ctx.set_mailbox_capacity(ACTOR_MAILBOX_CAPACITY);
            let actor =
                oauth2_actix::actors::ClientActor::with_events(storage.clone(), event_bus.clone());
            attach_client_cache(actor, &cache_redis)
        })
    } else {
        #[allow(clippy::clone_on_copy)] // Option<()> when redis-cache off; real clone otherwise
        let cache_redis = cache_redis_manager.clone();
        actix::Actor::create(|ctx| {
            ctx.set_mailbox_capacity(ACTOR_MAILBOX_CAPACITY);
            let actor = oauth2_actix::actors::ClientActor::new(storage.clone());
            attach_client_cache(actor, &cache_redis)
        })
    };

    let auth_code_ttl = config.jwt.authorization_code_ttl_secs as i64;
    let auth_actor = if let Some(ref event_bus) = event_bus {
        actix::Actor::create(|ctx| {
            ctx.set_mailbox_capacity(ACTOR_MAILBOX_CAPACITY);
            oauth2_actix::actors::AuthActor::with_events(storage.clone(), event_bus.clone())
                .with_auth_code_ttl(auth_code_ttl)
        })
    } else {
        actix::Actor::create(|ctx| {
            ctx.set_mailbox_capacity(ACTOR_MAILBOX_CAPACITY);
            oauth2_actix::actors::AuthActor::new(storage.clone()).with_auth_code_ttl(auth_code_ttl)
        })
    };

    tracing::info!("Actors started");

    // OpenAPI documentation
    let openapi = ApiDoc::openapi();

    let bind_addr = format!("{}:{}", config.server.host, config.server.port);
    tracing::info!("Starting server at http://{}", bind_addr);
    tracing::info!("Login page available at http://{}/auth/login", bind_addr);
    tracing::info!("Swagger UI available at http://{}/swagger-ui", bind_addr);
    tracing::info!("Admin dashboard at http://{}/admin", bind_addr);
    tracing::info!("Metrics endpoint at http://{}/metrics", bind_addr);

    let conformance_readiness = conformance_applied.as_ref().map(|a| a.readiness());
    // SUT interface v2 controls: exist only in conformance mode and are shared
    // (one `Arc`) across all worker threads so a toggle is process-wide.
    let conformance_controls = conformance_applied.as_ref().map(|_| {
        let controls =
            web::Data::new(oauth2_actix::handlers::conformance::ConformanceControls::default());
        // §7.10: advertise only when an enabled provider that actually consumes
        // endpoints has a validated override. `SocialLoginConfig` is the single
        // effective configuration used by the handlers, so derive from it rather
        // than re-reading raw env vars or counting unused/dangling overrides.
        let has_override = social_config.has_effective_endpoint_override();
        controls.set_provider_base_url_configurable(has_override);
        if let Some(ref listener) = conformance_mtls_listener {
            controls.set_mtls_base_url(Some(listener.base_url.clone()));
        }
        controls
    });
    let dpop_nonce_issuer =
        web::Data::new(oauth2_actix::handlers::dpop_nonce::DpopNonceIssuer::from_env());
    let server_config = config.server.clone();
    let app_config = config.clone();
    let key_rotation_grace_hours = oauth2_actix::handlers::admin_keys::KeyRotationGraceHours(
        config.jwt.key_rotation_grace_hours,
    );

    let mtls_proxy_secret_for_server = mtls_proxy_secret.clone();

    // Start HTTP server
    let mut server = HttpServer::new(move || {
        let mtls_proxy_secret_for_app = mtls_proxy_secret_for_server.clone();
        let cors = {
            let origins = server_config.allowed_origins.clone();
            let mut cors_builder = Cors::default()
                .allow_any_method()
                .allow_any_header()
                .max_age(3600);
            if origins.is_empty() {
                cors_builder
            } else if origins.iter().any(|o| o == "*") {
                cors_builder.allow_any_origin().send_wildcard()
            } else {
                for origin in &origins {
                    cors_builder = cors_builder.allowed_origin(origin);
                }
                cors_builder
            }
        };

        // Rate limiting middleware. When disabled, rate_limiter is None and
        // Condition::new(false, ...) ensures the middleware is never invoked.
        // The dummy InMemoryRateLimiter below is only constructed in the
        // disabled path for type unification and does NOT get called.
        let rl_middleware = {
            let (enabled, limiter) = match rate_limiter.clone() {
                Some(l) => (true, l),
                None => (
                    false,
                    Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(1, 1))
                        as Arc<dyn oauth2_ratelimit::RateLimiter>,
                ),
            };
            Condition::new(
                enabled,
                oauth2_actix::middleware::rate_limit::RateLimitMiddleware::new(
                    limiter,
                    vec!["/health".into(), "/ready".into(), "/metrics".into()],
                    server_config.trust_proxy_headers,
                ),
            )
        };

        // Resilience middleware (back-pressure + bulkheads + circuit breaker).
        // When all three are None the middleware still registers but is a no-op
        // for every request (exempt paths skip even the no-op checks).
        let resilience_mw = oauth2_actix::middleware::resilience::ResilienceMiddleware::new(
            resilience_concurrency.clone(),
            resilience_bulkheads.clone(),
            resilience_circuit_breaker.clone(),
            Arc::new(metrics.clone()),
            vec!["/health".into(), "/ready".into(), "/metrics".into()],
        );

        // Actix middleware execution order: the **last** `.wrap()` is the
        // outermost layer (runs first on incoming requests).  We want:
        //   resilience (outermost) → rate-limiting → session → logging → …
        // so resilience_mw is registered last.
        let mut app = App::new()
            .wrap(
                actix_middleware::DefaultHeaders::new()
                    .add(("X-Frame-Options", "DENY"))
                    .add(("X-Content-Type-Options", "nosniff"))
                    .add(("Referrer-Policy", "no-referrer"))
                    // HSTS (RFC 6797): forces browsers to upgrade HTTP to HTTPS
                    // for this host for 1 year. `includeSubDomains` protects
                    // sibling hosts. `preload` is opt-in — operators submit
                    // their host to hstspreload.org separately; we advertise
                    // readiness by default.
                    .add((
                        "Strict-Transport-Security",
                        "max-age=31536000; includeSubDomains",
                    ))
                    // CSP (RFC 9700 §4.2.4): authorization pages must not
                    // load third-party resources. `script-src`/`style-src`
                    // retain 'unsafe-inline' because the templates still use
                    // inline `<script>`/`<style>` blocks; `script-src` also
                    // retains 'unsafe-eval' for sites that need it. No
                    // external URL or wildcard may appear in any fetch
                    // directive — see `DEFAULT_CSP`.
                    .add(("Content-Security-Policy", DEFAULT_CSP)),
            )
            .wrap(cors)
            .wrap(oauth2_observability::actix::MetricsMiddleware::new(
                metrics.clone(),
            ))
            .wrap(actix_middleware::Compress::default())
            .wrap(actix_middleware::Logger::default())
            .wrap(TracingLogger::<OtelRootSpanBuilder>::new())
            // Session cookie hardening (W2-H5):
            //   - `Secure` is enabled unless `OAUTH2_ALLOW_INSECURE_DEFAULTS=1`
            //     (matches the same env convention used by `validate_for_production()`
            //     and the seed-password check). Production deployments MUST leave
            //     the variable unset so the cookie is never sent over plaintext HTTP.
            //   - `HttpOnly` blocks `document.cookie` access from JavaScript.
            //   - `SameSite=Lax` is required because the OAuth authorize redirect
            //     returns via a top-level navigation; `Strict` would drop the
            //     session on return and break the login flow.
            //   - Persistent session TTL = 12h; browsers expire the cookie even
            //     when the tab stays open.
            .wrap(
                SessionMiddleware::builder(
                    CookieSessionStore::default(),
                    session_key.clone(),
                )
                .cookie_secure(
                    std::env::var("OAUTH2_ALLOW_INSECURE_DEFAULTS").as_deref() != Ok("1"),
                )
                .cookie_http_only(true)
                .cookie_same_site(SameSite::Lax)
                .session_lifecycle(
                    PersistentSession::default().session_ttl(CookieDuration::hours(12)),
                )
                .build(),
            )
            .wrap(rl_middleware)
            // IP denylist check runs before rate limiting so that
            // denylisted IPs don't consume rate-limit quota.
            .wrap(oauth2_actix::middleware::denylist::DenylistGuard)
            // Resilience is next-outermost. Tripped circuit / full concurrency
            // pool → 503 on the cheapest path, before rate-limiting, session,
            // or logging run.
            .wrap(resilience_mw)
            // RFC 9700 §2.6: outermost layer — reject plain HTTP before any
            // other processing when `server.enforce_https = true`. No-op
            // when disabled (the dev default).
            .wrap(oauth2_actix::middleware::https_redirect::HttpsRedirect::new(
                config.server.enforce_https,
                config.server.trust_proxy_headers,
            ))
            // When conformance mTLS proxy is active, strip client-cert headers on requests
            // that did not pass through the local TLS-terminating mTLS listener.
            .wrap_fn(move |mut req, srv| {
                if let Some(ref secret) = mtls_proxy_secret_for_app {
                    let valid = req
                        .headers()
                        .get(conformance_mtls::INTERNAL_PROXY_TOKEN_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v == secret.as_str());
                    req.headers_mut().remove(actix_web::http::header::HeaderName::from_static(
                        conformance_mtls::INTERNAL_PROXY_TOKEN_HEADER,
                    ));
                    if !valid {
                        for hdr in conformance_mtls::CLIENT_CERT_HEADER_NAMES {
                            req.headers_mut()
                                .remove(actix_web::http::header::HeaderName::from_static(hdr));
                        }
                    }
                }
                srv.call(req)
            })
            // Shared state
            .app_data(web::Data::new(token_pool.clone()))
            .app_data(web::Data::new(client_actor.clone()))
            .app_data(web::Data::new(auth_actor.clone()))
            .app_data(web::Data::new(jwt_secret.clone()))
            .app_data(web::Data::new(storage.clone()))
            .app_data(web::Data::new(metrics.clone()))
            .app_data(web::Data::new(social_config.clone()))
            .app_data(web::Data::new(oauth2_social_login::SocialLoginService::new()))
            // Server/public URL settings (used by well-known discovery and other URL builders)
            .app_data(web::Data::new(server_config.clone()))
            .app_data(web::Data::new(app_config.clone()))
            .app_data(web::Data::new(oidc_config.clone()))
            .app_data(web::Data::new(keyset.clone()))
            // Phase 7 (agent / A2A OAuth) feature flags and delegation limits.
            .app_data(web::Data::new(app_config.agent.clone()))
            .app_data(web::Data::new(key_rotation_grace_hours))
            // Stateless JWT validation flag (skips DB lookup during introspection)
            .app_data(web::Data::new(app_config.jwt.stateless_validation));

        // Phase 7 (agent / A2A OAuth): Client ID Metadata Document fetcher.
        // Registered only when the feature is on, so a URL `client_id` is
        // rejected outright while CIMD is disabled.
        if app_config.agent.cimd_enabled {
            app = app.app_data(web::Data::new(
                oauth2_actix::handlers::cimd::CimdFetcher::new(
                    app_config.agent.cimd_allowed_hosts.clone(),
                    app_config.agent.cimd_denied_hosts.clone(),
                ),
            ));
        }

        // Login rate-limiter (W2-H1): per-IP and per-username credential-stuffing
        // protection.  Registered as optional app_data so tests that don't supply
        // it can still compile without needing a real limiter instance.
        app = app.app_data(web::Data::new(
            oauth2_actix::handlers::login::LoginRateLimiter::default(),
        ));

        // Conformance readiness detail: present only in conformance mode.
        if let Some(readiness) = &conformance_readiness {
            app = app.app_data(web::Data::new(readiness.clone()));
        }
        if let Some(controls) = &conformance_controls {
            app = app.app_data(controls.clone());
        }

        // Trust proxy headers flag — shared with rate limit middleware and login handler.
        app = app.app_data(web::Data::new(server_config.trust_proxy_headers));

        // Shared, best-effort in-memory idempotency cache for event ingest.
        app = app.app_data(web::Data::new(ingest_idempotency.clone()));

        // Recent events ring-buffer for admin dashboard.
        app = app.app_data(web::Data::new(recent_events_store.clone()));

        // Add event actor if enabled
        if let Some(ref event_actor) = event_actor {
            app = app.app_data(web::Data::new(event_actor.clone()));
        }

        // Add event bus handle if enabled
        if let Some(ref event_bus) = event_bus {
            app = app.app_data(web::Data::new(event_bus.clone()));
        }

        // Invalid-client penalty bucket (RFC 9700 §2.5)
        if let Some(ref ic_limiter) = invalid_client_limiter {
            app = app.app_data(web::Data::new(
                oauth2_actix::middleware::rate_limit::InvalidClientRateLimiter(ic_limiter.clone()),
            ));
        }

        // JWKS URI TTL cache — shared across all requests so keys are not
        // re-fetched on every token request.
        app = app.app_data(web::Data::new(
            oauth2_actix::handlers::jwks_cache::JwksCache::new(),
        ));

        // RFC 9449: DPoP proof replay store — prevents `jti` reuse within the
        // acceptance window. Storage-backed so replay detection also holds
        // across restarts and across AS instances sharing one database.
        app = app.app_data(web::Data::new(
            oauth2_actix::handlers::dpop::DpopReplayStore::with_storage(storage.clone()),
        ));

        // RFC 9449 §§8, 9: DPoP nonce issuer. Stateless time-bucketed HMAC
        // so it works across multiple AS instances without shared state.
        // Operators set `OAUTH2_DPOP_NONCE_SECRET` (32 bytes) explicitly
        // for multi-instance deploys; otherwise we generate a per-process
        // secret at startup, which forces clients to refresh on restart.
        // Built once outside the per-worker factory: otherwise every worker
        // would draw its own random secret and reject nonces issued by a peer.
        app = app.app_data(dpop_nonce_issuer.clone());

        app
            // Root route
            .route(
                "/",
                web::get().to(|| async {
                    HttpResponse::Found()
                        .append_header(("Location", "/profile"))
                        .finish()
                }),
            )
            // Authentication routes
            .service(
                web::scope("/auth")
                    .route(
                        "/login",
                        web::get().to(oauth2_actix::handlers::login::login_page),
                    )
                    .route(
                        "/login",
                        web::post().to(oauth2_actix::handlers::login::login_submit),
                    )
                    .route(
                        "/logout",
                        web::post().to(oauth2_social_login::handlers::auth::logout),
                    )
                    .route(
                        "/success",
                        web::get().to(oauth2_social_login::handlers::auth::auth_success),
                    )
                    .service(
                        web::scope("/login")
                            .route(
                                "/google",
                                web::get().to(oauth2_social_login::handlers::auth::google_login),
                            )
                            .route(
                                "/microsoft",
                                web::get().to(oauth2_social_login::handlers::auth::microsoft_login),
                            )
                            .route(
                                "/github",
                                web::get().to(oauth2_social_login::handlers::auth::github_login),
                            )
                            .route(
                                "/azure",
                                web::get().to(oauth2_social_login::handlers::auth::azure_login),
                            )
                            // NOTE: Okta and Auth0 handlers not yet implemented - buttons should be hidden in UI
                            // or implement proper handlers in handlers::auth module
                            .route(
                                "/okta",
                                web::get().to(|| async {
                                    actix_web::HttpResponse::ServiceUnavailable()
                                        .body("Okta login not yet implemented")
                                }),
                            )
                            .route(
                                "/auth0",
                                web::get().to(|| async {
                                    actix_web::HttpResponse::ServiceUnavailable()
                                        .body("Auth0 login not yet implemented")
                                }),
                            ),
                    )
                    .route(
                        "/callback/{provider}",
                        web::get().to(oauth2_social_login::handlers::auth::auth_callback),
                    ),
            )
            // OAuth2 endpoints
            .service(
                web::scope("/oauth")
                    .route(
                        "/authorize",
                        web::get().to(oauth2_actix::handlers::oauth::authorize),
                    )
                    .route(
                        "/par",
                        web::post().to(oauth2_actix::handlers::oauth::par),
                    )
                    .route(
                        "/token",
                        web::post().to(oauth2_actix::handlers::oauth::token),
                    )
                    .route(
                        "/logout",
                        web::get().to(oauth2_actix::handlers::oidc_logout::logout),
                    )
                    .route(
                        "/device_authorization",
                        web::post().to(oauth2_actix::handlers::device::device_authorization),
                    )
                    .route(
                        "/device/verify",
                        web::get().to(oauth2_actix::handlers::device::verify_page),
                    )
                    .route(
                        "/device/verify",
                        web::post().to(oauth2_actix::handlers::device::verify_submit),
                    )
                    // draft-rosomakho-oauth-txn-challenge-00: transaction
                    // authorization challenge. The approval page needs the
                    // session, which the app-wide SessionMiddleware provides
                    // (same as `/oauth/device/verify`).
                    .route(
                        "/transaction_authorization",
                        web::post().to(
                            oauth2_actix::handlers::transaction_authorization::transaction_authorization,
                        ),
                    )
                    .route(
                        "/transaction_authorization/approve",
                        web::get().to(
                            oauth2_actix::handlers::transaction_authorization::approve_page,
                        ),
                    )
                    .route(
                        "/transaction_authorization/approve",
                        web::post().to(
                            oauth2_actix::handlers::transaction_authorization::approve_submit,
                        ),
                    )
                    .route(
                        "/introspect",
                        web::post().to(oauth2_actix::handlers::token::introspect),
                    )
                    .route(
                        "/revoke",
                        web::post().to(oauth2_actix::handlers::token::revoke),
                    )
                    .route(
                        "/userinfo",
                        web::get().to(oauth2_actix::handlers::wellknown::userinfo),
                    )
                    .route(
                        "/userinfo",
                        web::post().to(oauth2_actix::handlers::wellknown::userinfo),
                    )
                    // OIDC Session Management 1.0: check_session_iframe
                    .route(
                        "/check_session",
                        web::get().to(oauth2_actix::handlers::session::check_session_iframe),
                    ),
            )
            // Well-known endpoints
            .service(
                web::scope("/.well-known")
                    .route(
                        "/openid-configuration",
                        web::get().to(oauth2_actix::handlers::wellknown::openid_configuration),
                    )
                    // RFC 8414 §3: authorization server metadata MUST also be served at this path.
                    .route(
                        "/oauth-authorization-server",
                        web::get().to(oauth2_actix::handlers::wellknown::openid_configuration),
                    )
                    .route(
                        "/jwks.json",
                        web::get().to(oauth2_actix::handlers::wellknown::jwks),
                    )
                    // RFC 9728: Protected Resource Metadata
                    .route(
                        "/oauth-protected-resource",
                        web::get().to(oauth2_actix::handlers::wellknown::protected_resource_metadata),
                    )
                    // RFC 9728: per-resource Protected Resource Metadata (agent/A2A OAuth)
                    .route(
                        "/oauth-protected-resource/{id}",
                        web::get().to(
                            oauth2_actix::handlers::wellknown::protected_resource_metadata_for_resource,
                        ),
                    )
                    // Token Status List (draft-ietf-oauth-status-list)
                    .route(
                        "/oauth-authorization-server/status",
                        web::get().to(oauth2_actix::handlers::wellknown::token_status_list),
                    ),
            )
            // RFC 7591 / RFC 7592: Dynamic Client Registration & Management
            .service(
                web::scope("/connect")
                    .route(
                        "/register",
                        web::post().to(oauth2_actix::handlers::client::dynamic_register),
                    )
                    .route(
                        "/register/{client_id}",
                        web::get().to(oauth2_actix::handlers::client::read_client_configuration),
                    )
                    .route(
                        "/register/{client_id}",
                        web::put().to(oauth2_actix::handlers::client::update_client_configuration),
                    )
                    .route(
                        "/register/{client_id}",
                        web::delete().to(oauth2_actix::handlers::client::delete_client_configuration),
                    ),
            )
            // Admin endpoints (protected by AdminGuard middleware)
            .service(
                web::scope("/admin")
                    .wrap(oauth2_actix::middleware::admin_guard::AdminGuard)
                    // SPA page routes — all return the same dashboard HTML
                    .route("", web::get().to(admin_dashboard))
                    .route("/clients", web::get().to(admin_dashboard))
                    .route("/tokens", web::get().to(admin_dashboard))
                    .route("/users", web::get().to(admin_dashboard))
                    .route("/device", web::get().to(admin_dashboard))
                    .route("/keys", web::get().to(admin_dashboard))
                    .route("/metrics", web::get().to(admin_dashboard))
                    .route("/events", web::get().to(admin_dashboard))
                    .route("/denylist", web::get().to(admin_dashboard))
                    .route("/audit", web::get().to(admin_dashboard))
                    .route(
                        "/clients/register",
                        web::post().to(oauth2_actix::handlers::client::register_client),
                    )
                    // Protected resources registry (RFC 8707 / RFC 9728, agent/A2A OAuth)
                    .route(
                        "/resources",
                        web::get().to(oauth2_actix::handlers::admin_resources::list_resources),
                    )
                    .route(
                        "/resources",
                        web::post().to(oauth2_actix::handlers::admin_resources::create_resource),
                    )
                    .route(
                        "/resources/{id}",
                        web::delete().to(oauth2_actix::handlers::admin_resources::delete_resource),
                    )
                    // Trusted issuers registry (RFC 7523 JWT bearer grants / agent-A2A OAuth)
                    .route(
                        "/trusted-issuers",
                        web::get()
                            .to(oauth2_actix::handlers::admin_trusted_issuers::list_trusted_issuers),
                    )
                    .route(
                        "/trusted-issuers",
                        web::post().to(
                            oauth2_actix::handlers::admin_trusted_issuers::create_trusted_issuer,
                        ),
                    )
                    .route(
                        "/trusted-issuers/{id}",
                        web::delete().to(
                            oauth2_actix::handlers::admin_trusted_issuers::delete_trusted_issuer,
                        ),
                    )
                    .service(
                        web::scope("/api")
                            .route(
                                "/dashboard",
                                web::get().to(oauth2_actix::handlers::admin::dashboard),
                            )
                            .route(
                                "/capabilities",
                                web::get().to(oauth2_actix::handlers::admin::capabilities),
                            )
                            // Clients
                            .route(
                                "/clients",
                                web::get().to(oauth2_actix::handlers::admin::list_clients),
                            )
                            .route(
                                "/clients",
                                web::post().to(oauth2_actix::handlers::admin_extra::create_client),
                            )
                            .route(
                                "/clients/{id}",
                                web::get().to(oauth2_actix::handlers::admin::get_client),
                            )
                            .route(
                                "/clients/{id}",
                                web::put().to(oauth2_actix::handlers::admin_extra::update_client),
                            )
                            .route(
                                "/clients/{id}",
                                web::delete().to(oauth2_actix::handlers::admin::delete_client),
                            )
                            .route(
                                "/clients/{id}/enabled",
                                web::post()
                                    .to(oauth2_actix::handlers::admin_extra::set_client_enabled),
                            )
                            .route(
                                "/clients/{id}/regenerate-secret",
                                web::post()
                                    .to(oauth2_actix::handlers::admin_extra::regenerate_client_secret),
                            )
                            // Tokens
                            .route(
                                "/tokens",
                                web::get().to(oauth2_actix::handlers::admin::list_tokens),
                            )
                            .route(
                                "/tokens/{id}",
                                web::get().to(oauth2_actix::handlers::admin::get_token),
                            )
                            .route(
                                "/tokens/{id}/revoke",
                                web::post().to(oauth2_actix::handlers::admin::admin_revoke_token),
                            )
                            .route(
                                "/tokens/revoke-by-user",
                                web::post()
                                    .to(oauth2_actix::handlers::admin_extra::bulk_revoke_by_user),
                            )
                            .route(
                                "/tokens/revoke-by-client",
                                web::post()
                                    .to(oauth2_actix::handlers::admin_extra::bulk_revoke_by_client),
                            )
                            // Users
                            .route(
                                "/users",
                                web::get().to(oauth2_actix::handlers::admin::list_users),
                            )
                            .route(
                                "/users",
                                web::post().to(oauth2_actix::handlers::admin_extra::create_user),
                            )
                            .route(
                                "/users/{id}",
                                web::get().to(oauth2_actix::handlers::admin::get_user),
                            )
                            .route(
                                "/users/{id}",
                                web::put().to(oauth2_actix::handlers::admin_extra::update_user),
                            )
                            .route(
                                "/users/{id}",
                                web::delete().to(oauth2_actix::handlers::admin_extra::delete_user),
                            )
                            .route(
                                "/users/{id}/enabled",
                                web::post()
                                    .to(oauth2_actix::handlers::admin_extra::set_user_enabled),
                            )
                            .route(
                                "/users/{id}/role",
                                web::post()
                                    .to(oauth2_actix::handlers::admin_extra::set_user_role),
                            )
                            .route(
                                "/users/{id}/password",
                                web::post()
                                    .to(oauth2_actix::handlers::admin_extra::reset_user_password),
                            )
                            // Denylist
                            .route(
                                "/denylist",
                                web::get().to(oauth2_actix::handlers::admin_extra::list_denylist),
                            )
                            .route(
                                "/denylist",
                                web::post().to(oauth2_actix::handlers::admin_extra::add_denylist),
                            )
                            .route(
                                "/denylist/{id}",
                                web::delete()
                                    .to(oauth2_actix::handlers::admin_extra::remove_denylist),
                            )
                            // Audit log
                            .route(
                                "/audit",
                                web::get().to(oauth2_actix::handlers::admin_extra::list_audit_log),
                            )
                            // Device authorizations
                            .route(
                                "/device",
                                web::get().to(oauth2_actix::handlers::admin::list_device_authorizations),
                            )
                            .route(
                                "/device/{code}/expire",
                                web::post().to(oauth2_actix::handlers::admin::expire_device_code),
                            )
                            // JWT keys
                            .service(
                                web::scope("/keys")
                                    .route("/rotate", web::post().to(oauth2_actix::handlers::admin_keys::rotate_key))
                                    .route("", web::get().to(oauth2_actix::handlers::admin_keys::list_keys))
                            )
                            // Recent events (admin)
                            .route(
                                "/events/recent",
                                web::get().to(oauth2_actix::handlers::events::recent_events),
                            ),
                    ),
            )
            // User profile page (landing page for non-admin users)
            .route(
                "/profile",
                web::get().to(oauth2_actix::handlers::profile::profile_page),
            )
            // Error page
            .route("/error", web::get().to(error_page))
            // Observability endpoints
            .route(
                "/health",
                web::get().to(oauth2_actix::handlers::admin::health),
            )
            .route(
                "/ready",
                web::get().to(oauth2_actix::handlers::admin::readiness),
            )
            .route(
                "/metrics",
                web::get().to(oauth2_actix::handlers::admin::system_metrics),
            )
            // Conformance SUT interface v2 (contract section 7): registered
            // only when conformance mode is on; otherwise these are 404s.
            .configure(|cfg| {
                if conformance_controls.is_some() {
                    cfg.service(
                        web::scope("/conformance")
                            .route(
                                "/capabilities",
                                web::get().to(oauth2_actix::handlers::conformance::capabilities),
                            )
                            .route(
                                "/dpop-nonce",
                                web::post()
                                    .to(oauth2_actix::handlers::conformance::set_dpop_nonce),
                            )
                            .route(
                                "/storage-fault",
                                web::post()
                                    .to(oauth2_actix::handlers::conformance::set_storage_fault),
                            )
                            .route(
                                "/clock",
                                web::post()
                                    .to(oauth2_actix::handlers::conformance::advance_clock),
                            ),
                    );
                }
            })
            // Eventing endpoints
            .service(
                web::scope("/events")
                    .route(
                        "/ingest",
                        web::post().to(oauth2_actix::handlers::events::ingest),
                    )
                    .route(
                        "/health",
                        web::get().to(oauth2_actix::handlers::events::health),
                    ),
            )
            // Swagger UI
            .service(
                SwaggerUi::new("/swagger-ui/{_:.*}").url("/api-docs/openapi.json", openapi.clone()),
            )
            // Static files
            .service(Files::new("/static", "./static"))
    })
    // Prevent idle connections from consuming file descriptors indefinitely.
    .keep_alive(std::time::Duration::from_secs(75))
    // Cap how long we wait for request headers after accepting a connection.
    .client_request_timeout(std::time::Duration::from_secs(30))
    // Cap how long we wait for the client to disconnect after sending a response.
    .client_disconnect_timeout(std::time::Duration::from_secs(5))
    // Increase the listen backlog in high-traffic deployments so that the OS
    // can queue more incoming TCP connections while the server is busy.
    .backlog(2048);

    if let Some(workers) = config.server.workers {
        tracing::info!(workers, "HTTP worker override configured");
        server = server.workers(workers);
    }

    let bound_server = server.bind(&bind_addr)?;
    if let Some(mtls_listener) = conformance_mtls_listener {
        let upstream_addr = bound_server
            .addrs()
            .first()
            .map(|addr| {
                let ip = match addr.ip() {
                    std::net::IpAddr::V4(v4) if v4.is_unspecified() => {
                        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                    }
                    std::net::IpAddr::V6(v6) if v6.is_unspecified() => {
                        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                    }
                    other => other,
                };
                std::net::SocketAddr::new(ip, addr.port()).to_string()
            })
            .unwrap_or_else(|| bind_addr.clone());
        tracing::info!(
            mtls_addr = %mtls_listener.local_addr,
            mtls_base_url = %mtls_listener.base_url,
            upstream_addr = %upstream_addr,
            "Conformance RFC 8705 mTLS listener ready"
        );
        actix_web::rt::spawn(mtls_listener.serve(upstream_addr));
    }
    let server = bound_server.run();

    server.await?;

    // Shutdown telemetry
    oauth2_observability::shutdown_telemetry();

    Ok(())
}

// Admin dashboard HTML page
async fn admin_dashboard() -> HttpResponse {
    let html = std::fs::read_to_string("templates/admin_dashboard.html")
        .unwrap_or_else(|_| r#"
            <!DOCTYPE html>
            <html>
            <head><title>Admin Dashboard</title></head>
            <body>
                <h1>OAuth2 Server Admin Dashboard</h1>
                <p>Dashboard template not found. Please ensure templates/admin_dashboard.html exists.</p>
                <ul>
                    <li><a href=\"/swagger-ui\">API Documentation</a></li>
                    <li><a href=\"/metrics\">Prometheus Metrics</a></li>
                    <li><a href=\"/health\">Health Check</a></li>
                </ul>
            </body>
            </html>
        "#
        .to_string());

    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html)
}

// Error page
async fn error_page() -> HttpResponse {
    let html = std::fs::read_to_string("templates/error.html").unwrap_or_else(|_| {
        r#"
            <!DOCTYPE html>
            <html>
            <head><title>Error</title></head>
            <body>
                <h1>Error</h1>
                <p>An error occurred.</p>
                <a href=\"/\">Go back</a>
            </body>
            </html>
        "#
        .to_string()
    });

    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html)
}
