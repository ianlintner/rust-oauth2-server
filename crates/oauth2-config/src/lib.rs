use hocon::HoconLoader;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The well-known insecure JWT secret used as a fallback when `OAUTH2_JWT_SECRET`
/// is not set. Detected by `validate_for_production()` to prevent accidental
/// use in production deployments.
pub const INSECURE_DEFAULT_JWT_SECRET: &str =
    "insecure-default-for-testing-only-change-in-production";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub jwt: JwtConfig,
    pub events: EventConfig,
    #[serde(default)]
    pub social: Option<SocialConfig>,
    #[serde(default)]
    pub session: Option<SessionConfig>,
    #[serde(default)]
    pub debug: Option<DebugConfig>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default)]
    pub cache: Option<CacheConfig>,
    #[serde(default)]
    pub resilience: Option<ResilienceConfig>,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub agent: AgentConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    /// Optional explicit worker count for the Actix HTTP server.
    /// When unset, Actix chooses a sensible default based on available CPUs.
    #[serde(default)]
    pub workers: Option<usize>,
    /// Optional externally-visible base URL (scheme + host + optional path prefix).
    ///
    /// When set, this is used for issuer / endpoint URLs in discovery docs (e.g. OIDC well-known)
    /// so the server can run behind a reverse proxy or local tunnel.
    #[serde(default)]
    pub public_base_url: Option<String>,

    /// Whether to trust proxy-provided headers (e.g. Forwarded / X-Forwarded-*).
    ///
    /// Default is false for safety. Enable only when running behind a trusted proxy.
    #[serde(default)]
    pub trust_proxy_headers: bool,
    /// Public issuer URL for OIDC discovery. Falls back to `http://{host}:{port}`.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Allowlist of origins permitted to make cross-origin requests.
    /// When empty, CORS is fail-closed (all cross-origin requests are denied).
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// RFC 9700 §2.6: when `true`, application-layer middleware rejects
    /// plain-HTTP requests with an HTTP 308 redirect to the matching
    /// `https://` URL. Safe to enable behind TLS-terminating reverse proxies
    /// that set `X-Forwarded-Proto`; requires `trust_proxy_headers = true`
    /// for the header to be honored. Defaults to `false` so development
    /// setups keep working without TLS.
    #[serde(default)]
    pub enforce_https: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DatabaseConfig {
    pub url: String,
    /// Optional read-replica URL for routing read queries.
    #[serde(default)]
    pub read_url: Option<String>,
    /// Maximum number of connections in the pool (default: 10).
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// Minimum number of idle connections maintained in the pool (default: 1).
    #[serde(default = "default_min_connections")]
    pub min_connections: u32,
    /// Connection acquire timeout in seconds (default: 30).
    #[serde(default = "default_acquire_timeout_secs")]
    pub acquire_timeout_secs: u64,
    /// Maximum connection idle duration in seconds before being closed (default: 600).
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
}

fn default_max_connections() -> u32 {
    std::env::var("OAUTH2_DATABASE_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(50)
}
fn default_min_connections() -> u32 {
    std::env::var("OAUTH2_DATABASE_MIN_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}
fn default_acquire_timeout_secs() -> u64 {
    std::env::var("OAUTH2_DATABASE_ACQUIRE_TIMEOUT_SECS")
        .ok()
        .or_else(|| std::env::var("OAUTH2_DATABASE_CONNECT_TIMEOUT").ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(30)
}
fn default_idle_timeout_secs() -> u64 {
    std::env::var("OAUTH2_DATABASE_IDLE_TIMEOUT_SECS")
        .ok()
        .or_else(|| std::env::var("OAUTH2_DATABASE_IDLE_TIMEOUT").ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(600)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JwtConfig {
    pub secret: String,
    #[serde(default = "default_grace_hours")]
    pub key_rotation_grace_hours: u64,
    /// Enable stateless JWT-only token validation (skip DB lookup).
    /// Trades revocation checking for higher throughput.
    #[serde(default)]
    pub stateless_validation: bool,
    /// Allow anonymous callers to use the introspection endpoint.
    /// Default is false so introspection is authenticated unless explicitly opened.
    #[serde(default)]
    pub public_introspection: bool,
    /// Issue opaque (reference-style) access tokens instead of JWT access tokens.
    /// Refresh tokens remain JWT-backed for rotation/replay checks.
    #[serde(default)]
    pub access_tokens_opaque: bool,
    /// Access token lifetime, in seconds. RFC 9700 §2.3 recommends short
    /// access-token lifetimes compensated by refresh rotation.
    #[serde(default = "default_access_token_ttl_secs")]
    pub access_token_ttl_secs: u64,
    /// Refresh token lifetime, in seconds. Defaults to 30 days.
    #[serde(default = "default_refresh_token_ttl_secs")]
    pub refresh_token_ttl_secs: u64,
    /// Authorization-code lifetime, in seconds. RFC 6749 §4.1.2 caps at
    /// 10 minutes; RFC 9700 §2.1.5 encourages even shorter windows.
    #[serde(default = "default_authorization_code_ttl_secs")]
    pub authorization_code_ttl_secs: u64,
}

fn default_grace_hours() -> u64 {
    24
}

fn default_access_token_ttl_secs() -> u64 {
    std::env::var("OAUTH2_ACCESS_TOKEN_TTL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3600)
}

fn default_refresh_token_ttl_secs() -> u64 {
    std::env::var("OAUTH2_REFRESH_TOKEN_TTL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_592_000) // 30 days
}

fn default_authorization_code_ttl_secs() -> u64 {
    std::env::var("OAUTH2_AUTHORIZATION_CODE_TTL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(600) // 10 minutes — RFC 6749 §4.1.2 max
}

/// Configuration for distributed caching (Redis L2 behind in-process LRU).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CacheConfig {
    /// Redis URL for the shared L2 cache tier.
    #[serde(default)]
    pub redis_url: Option<String>,
    /// Number of TokenActor shards for parallelism (default: 1 = no sharding).
    #[serde(default = "default_token_actor_shards")]
    pub token_actor_shards: usize,
}

fn default_token_actor_shards() -> usize {
    1
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            redis_url: None,
            token_actor_shards: default_token_actor_shards(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EventConfig {
    pub enabled: bool,
    pub backend: String,
    pub filter_mode: String,
    #[serde(default)]
    pub event_types: Vec<String>,
    /// Allow unauthenticated callers to POST external event envelopes.
    /// Default is false so `/events/ingest` requires a bearer secret unless explicitly opened.
    #[serde(default)]
    pub public_ingest: bool,
    /// Shared bearer token for `/events/ingest` when `public_ingest` is false.
    #[serde(skip_serializing)]
    pub ingest_bearer_token: Option<String>,

    // Nested backend-specific settings
    #[serde(default)]
    pub redis: Option<RedisConfig>,
    #[serde(default)]
    pub kafka: Option<KafkaConfig>,
    #[serde(default)]
    pub rabbit: Option<RabbitConfig>,

    // Legacy flat fields for backward compatibility
    #[serde(skip_serializing)]
    pub redis_url: Option<String>,
    #[serde(skip_serializing)]
    pub redis_stream: Option<String>,
    #[serde(skip_serializing)]
    pub redis_maxlen: Option<usize>,
    #[serde(skip_serializing)]
    pub kafka_brokers: Option<String>,
    #[serde(skip_serializing)]
    pub kafka_topic: Option<String>,
    #[serde(skip_serializing)]
    pub kafka_client_id: Option<String>,
    #[serde(skip_serializing)]
    pub rabbit_url: Option<String>,
    #[serde(skip_serializing)]
    pub rabbit_exchange: Option<String>,
    #[serde(skip_serializing)]
    pub rabbit_routing_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RedisConfig {
    pub url: String,
    pub stream: String,
    pub maxlen: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct KafkaConfig {
    pub brokers: String,
    pub topic: String,
    pub client_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RabbitConfig {
    pub url: String,
    pub exchange: String,
    pub routing_key: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SocialConfig {
    #[serde(default)]
    pub google: Option<ProviderConfig>,
    #[serde(default)]
    pub microsoft: Option<ProviderConfig>,
    #[serde(default)]
    pub github: Option<ProviderConfig>,
    #[serde(default)]
    pub azure: Option<ProviderConfig>,
    #[serde(default)]
    pub okta: Option<ProviderConfig>,
    #[serde(default)]
    pub auth0: Option<ProviderConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderEndpoints {
    pub authorize_url: String,
    pub token_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub emails_url: Option<String>,
}

impl ProviderEndpoints {
    /// Validate absolute http(s) endpoints. `https` is required outside
    /// conformance/test; plain `http` is accepted only for loopback hosts on an
    /// explicit port (contract §7.10 runner-owned mock IdP). Credentials,
    /// fragments and a query on the token endpoint are always refused.
    pub fn parse(
        authorize_url: &str,
        token_url: &str,
        userinfo_url: Option<&str>,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        let authorize = Self::validate_url(authorize_url, "authorize_url", allow_loopback_http)?;
        let token = Self::validate_url(token_url, "token_url", allow_loopback_http)?;
        if token.contains('?') {
            return Err("token_url must not carry a query string".to_string());
        }
        let userinfo = match userinfo_url {
            Some(u) => Some(Self::validate_url(u, "userinfo_url", allow_loopback_http)?),
            None => None,
        };
        Ok(Self {
            authorize_url: authorize,
            token_url: token,
            userinfo_url: userinfo,
            emails_url: None,
        })
    }

    /// Derive the endpoints from a provider origin using the mock IdP's
    /// canonical paths (`/authorize`, `/token`, `/userinfo`, `/user/emails`).
    pub fn from_base(
        origin: &str,
        _provider: &str,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        let base = Self::validate_url(origin, "provider_base_url", allow_loopback_http)?;
        let base = base.trim_end_matches('/');
        let mut endpoints = Self::parse(
            &format!("{base}/authorize"),
            &format!("{base}/token"),
            Some(&format!("{base}/userinfo")),
            allow_loopback_http,
        )?;
        endpoints.emails_url = Some(format!("{base}/user/emails"));
        Ok(endpoints)
    }

    fn validate_url(raw: &str, name: &str, allow_loopback_http: bool) -> Result<String, String> {
        let parsed = url::Url::parse(raw)
            .map_err(|e| format!("{name} must be an absolute http(s) URL: {e}"))?;
        let scheme = parsed.scheme();
        if scheme != "https" && !(scheme == "http" && allow_loopback_http) {
            return Err(format!(
                "{name} must use https (loopback http only in conformance/test)"
            ));
        }
        if parsed.username() != "" || parsed.password().is_some() {
            return Err(format!("{name} must not carry credentials"));
        }
        if raw.contains('#') {
            return Err(format!("{name} must not carry a fragment"));
        }
        if parsed.query().is_some() && name == "token_url" {
            return Err(format!("{name} must not carry a query string"));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| format!("{name} has an invalid host"))?;
        if host.is_empty() || host.contains(' ') {
            return Err(format!("{name} has an invalid host"));
        }
        if scheme == "http" {
            // Parse a real IP instead of a string prefix: `127.evil.example`
            // is an attacker-controlled DNS name, not loopback.
            let is_loopback = host.eq_ignore_ascii_case("localhost")
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            let has_port = parsed.port().is_some();
            if !is_loopback || !has_port {
                return Err(format!("{name} loopback http requires an explicit port"));
            }
        }
        Ok(raw.to_string())
    }

    /// Revalidate an already-deserialised endpoint set. Config-file overrides
    /// bypass `parse`/`from_base`, so startup validation must call this before
    /// any client secret, code or token is sent to the configured URLs.
    pub fn validate(&self, allow_loopback_http: bool) -> Result<(), String> {
        Self::validate_url(&self.authorize_url, "authorize_url", allow_loopback_http)?;
        Self::validate_url(&self.token_url, "token_url", allow_loopback_http)?;
        if self.token_url.contains('?') {
            return Err("token_url must not carry a query string".to_string());
        }
        if let Some(userinfo) = &self.userinfo_url {
            Self::validate_url(userinfo, "userinfo_url", allow_loopback_http)?;
        }
        if let Some(emails) = &self.emails_url {
            Self::validate_url(emails, "emails_url", allow_loopback_http)?;
        }
        Ok(())
    }

    /// True when any endpoint uses plain http (only valid in conformance/test).
    pub fn uses_insecure_http(&self) -> bool {
        [self.authorize_url.as_str(), self.token_url.as_str()]
            .into_iter()
            .chain(self.userinfo_url.as_deref())
            .chain(self.emails_url.as_deref())
            .any(|u| u.starts_with("http://"))
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProviderConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Explicit provider endpoint overrides (contract §4.1 / §7.10). When
    /// absent, the provider's real public endpoints are used unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<ProviderEndpoints>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SessionConfig {
    pub key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DebugConfig {
    pub config: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RateLimitConfig {
    /// IP-based global rate limiter applied by middleware to all routes.
    /// Requires correct proxy IP extraction — leave `false` behind load balancers
    /// until `trust_proxy_headers` or `externalTrafficPolicy: Local` is configured.
    #[serde(default = "default_rate_limit_enabled")]
    pub enabled: bool,
    #[serde(default = "default_max_requests")]
    pub max_requests: u32,
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_rate_limit_backend")]
    pub backend: String,
    #[serde(default)]
    pub redis_url: Option<String>,
    /// Max `invalid_client` failures per `client_id` per window before returning 429.
    /// Protects `/oauth/token` from credential-stuffing (RFC 9700 §2.5).
    /// Keyed by `client_id` so it works correctly behind any proxy topology.
    /// Independent of `enabled` — active whenever `invalid_client_max_requests > 0`.
    #[serde(default = "default_invalid_client_max_requests")]
    pub invalid_client_max_requests: u32,
}

fn default_rate_limit_enabled() -> bool {
    false
}
fn default_max_requests() -> u32 {
    100
}
fn default_window_secs() -> u64 {
    60
}
fn default_rate_limit_backend() -> String {
    "in_memory".to_string()
}
fn default_invalid_client_max_requests() -> u32 {
    5
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: default_rate_limit_enabled(),
            max_requests: default_max_requests(),
            window_secs: default_window_secs(),
            backend: default_rate_limit_backend(),
            redis_url: None,
            invalid_client_max_requests: default_invalid_client_max_requests(),
        }
    }
}

/// Top-level resilience configuration.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ResilienceConfig {
    /// When `false` (default) the middleware is a no-op.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    #[serde(default)]
    pub back_pressure: Option<BackPressureConfig>,
    /// Per-route-group concurrency limits (bulkheads).
    #[serde(default)]
    pub bulkheads: Vec<BulkheadEntry>,
}

/// Circuit-breaker configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures before opening.
    #[serde(default = "default_cb_failure_threshold")]
    pub failure_threshold: u32,
    /// Consecutive successes in half-open before closing.
    #[serde(default = "default_cb_success_threshold")]
    pub success_threshold: u32,
    /// Seconds the circuit remains open before probing.
    #[serde(default = "default_cb_open_secs")]
    pub open_secs: u64,
    /// Maximum concurrent probes in half-open state.
    #[serde(default = "default_cb_half_open_max_probes")]
    pub half_open_max_probes: u32,
}

fn default_cb_failure_threshold() -> u32 {
    5
}
fn default_cb_success_threshold() -> u32 {
    2
}
fn default_cb_open_secs() -> u64 {
    30
}
fn default_cb_half_open_max_probes() -> u32 {
    3
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: default_cb_failure_threshold(),
            success_threshold: default_cb_success_threshold(),
            open_secs: default_cb_open_secs(),
            half_open_max_probes: default_cb_half_open_max_probes(),
        }
    }
}

/// Global (server-wide) concurrency / back-pressure configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackPressureConfig {
    /// Maximum number of simultaneously active requests.
    #[serde(default = "default_bp_max_concurrent")]
    pub max_concurrent: u32,
}

fn default_bp_max_concurrent() -> u32 {
    1000
}

impl Default for BackPressureConfig {
    fn default() -> Self {
        Self {
            max_concurrent: default_bp_max_concurrent(),
        }
    }
}

/// A single bulkhead entry (name + path prefix + concurrency limit).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BulkheadEntry {
    pub name: String,
    pub path_prefix: String,
    #[serde(default = "default_bulkhead_max_concurrent")]
    pub max_concurrent: u32,
}

fn default_bulkhead_max_concurrent() -> u32 {
    200
}

/// OpenTelemetry / tracing configuration.
///
/// All fields are optional and default to today's behavior so enabling
/// this section is a no-op until downstream waves consume the fields.
/// Fields other than `otlp_endpoint` and `service_name` are reserved for
/// Wave 2.1 (sampler + batcher wiring) and currently unused.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct TelemetryConfig {
    /// OTLP collector endpoint (e.g. `http://otel-collector:4317`).
    /// When unset, the SDK falls back to `OTEL_EXPORTER_OTLP_ENDPOINT` /
    /// `OAUTH2_OTLP_ENDPOINT` env vars, preserving existing behavior.
    pub otlp_endpoint: Option<String>,
    /// Service name reported to the OTLP collector. Falls back to the
    /// literal service name passed to `init_telemetry()` when `None`.
    pub service_name: Option<String>,
    /// Sampler configuration. Consumed by Wave 2.1.
    pub sampler: SamplerKind,
    /// Maximum queue length for the batch span processor. Consumed by Wave 2.1.
    #[serde(default = "default_batch_max_queue")]
    pub batch_max_queue: usize,
    /// Scheduled delay between batch flushes, in milliseconds. Consumed by Wave 2.1.
    #[serde(default = "default_batch_scheduled_delay_ms")]
    pub batch_scheduled_delay_ms: u64,
}

fn default_batch_max_queue() -> usize {
    2048
}

fn default_batch_scheduled_delay_ms() -> u64 {
    5000
}

/// Sampling strategy for OpenTelemetry traces.
///
/// Serialized as a tagged union so config files can write e.g.
/// `telemetry { sampler { kind = "trace_id_ratio", ratio = 0.1 } }`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum SamplerKind {
    #[default]
    ParentBasedAlwaysOn,
    TraceIdRatio {
        ratio: f64,
    },
    AlwaysOff,
}

/// Configuration for agent / A2A (agent-to-agent) OAuth features (Phase 7).
///
/// All boolean feature flags default to `false` except `max_delegation_depth`,
/// which defaults to `4` (a nonzero cap so delegation is bounded even before
/// the feature is explicitly configured). Discovery should advertise a
/// capability only when its corresponding flag is enabled.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AgentConfig {
    /// Maximum number of hops in an actor-delegation chain (`act` nesting depth).
    #[serde(default = "default_max_delegation_depth")]
    pub max_delegation_depth: usize,
    /// Trust domain used to validate agent identities. `OAUTH2_TRUST_DOMAIN`.
    #[serde(default)]
    pub trust_domain: Option<String>,
    /// Enable Client ID Metadata Document (CIMD) resolution. `OAUTH2_CIMD_ENABLED`.
    #[serde(default)]
    pub cimd_enabled: bool,
    /// Allowlist of hosts CIMD may fetch from; empty means any public host is
    /// allowed. `OAUTH2_CIMD_ALLOWED_HOSTS` (comma-separated).
    #[serde(default)]
    pub cimd_allowed_hosts: Vec<String>,
    /// Denylist of hosts CIMD must never fetch from.
    /// `OAUTH2_CIMD_DENIED_HOSTS` (comma-separated).
    #[serde(default)]
    pub cimd_denied_hosts: Vec<String>,
    /// Upper bound on client rows materialized from metadata documents.
    /// A CIMD `client_id` is attacker-chosen, so the registry is capped and
    /// fails closed once full. `OAUTH2_CIMD_MAX_CLIENTS` (default 1000).
    #[serde(default = "default_cimd_max_clients")]
    pub cimd_max_clients: usize,
    /// Enable the on-behalf-of (OBO) delegation grant. `OAUTH2_AGENT_OBO_ENABLED`.
    #[serde(default)]
    pub obo_enabled: bool,
    /// Enable the A2A (agent-to-agent) profile. `OAUTH2_A2A_PROFILE_ENABLED`.
    #[serde(default)]
    pub a2a_profile_enabled: bool,
    /// Transaction token lifetime, in seconds. `OAUTH2_TXN_TOKEN_TTL_SECS`.
    #[serde(default = "default_txn_token_ttl_secs")]
    pub txn_token_ttl_secs: u64,
    /// Enable transaction tokens. `OAUTH2_TXN_TOKENS_ENABLED`.
    #[serde(default)]
    pub txn_tokens_enabled: bool,
    /// Enable trusted-actor claims (TAC). `OAUTH2_TAC_ENABLED`.
    #[serde(default)]
    pub tac_enabled: bool,
    /// Enable ID-JAG issuance and acceptance. `OAUTH2_ID_JAG_ENABLED`.
    #[serde(default)]
    pub id_jag_enabled: bool,
    /// Issuer URLs this server may mint delegated grants for.
    /// `OAUTH2_CHAINING_TARGETS` (comma-separated).
    #[serde(default)]
    pub chaining_targets: Vec<String>,
    /// Optional access-token TTL override for AI-agent tokens, in seconds.
    /// `OAUTH2_AI_AGENT_ACCESS_TOKEN_TTL_SECS`. Consumed by a later task.
    #[serde(default)]
    pub ai_agent_access_token_ttl_secs: Option<u64>,
}

fn default_max_delegation_depth() -> usize {
    std::env::var("OAUTH2_MAX_DELEGATION_DEPTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4)
}

fn default_cimd_max_clients() -> usize {
    std::env::var("OAUTH2_CIMD_MAX_CLIENTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
}

fn default_txn_token_ttl_secs() -> u64 {
    std::env::var("OAUTH2_TXN_TOKEN_TTL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300)
}

/// Parse a boolean feature-flag value. Recognizes `1`, `true`, `yes`
/// case-insensitively (after trimming whitespace); anything else is `false`.
fn parse_bool_flag(raw: &str) -> bool {
    matches!(raw.trim().to_lowercase().as_str(), "1" | "true" | "yes")
}

/// Parse a comma-separated list, trimming whitespace and dropping empty entries.
fn parse_csv_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn env_bool_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| parse_bool_flag(&v))
        .unwrap_or(false)
}

fn env_csv_list(name: &str) -> Vec<String> {
    std::env::var(name)
        .map(|v| parse_csv_list(&v))
        .unwrap_or_default()
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            max_delegation_depth: default_max_delegation_depth(),
            trust_domain: std::env::var("OAUTH2_TRUST_DOMAIN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            cimd_enabled: env_bool_flag("OAUTH2_CIMD_ENABLED"),
            cimd_allowed_hosts: env_csv_list("OAUTH2_CIMD_ALLOWED_HOSTS"),
            cimd_denied_hosts: env_csv_list("OAUTH2_CIMD_DENIED_HOSTS"),
            cimd_max_clients: default_cimd_max_clients(),
            obo_enabled: env_bool_flag("OAUTH2_AGENT_OBO_ENABLED"),
            a2a_profile_enabled: env_bool_flag("OAUTH2_A2A_PROFILE_ENABLED"),
            txn_token_ttl_secs: default_txn_token_ttl_secs(),
            txn_tokens_enabled: env_bool_flag("OAUTH2_TXN_TOKENS_ENABLED"),
            tac_enabled: env_bool_flag("OAUTH2_TAC_ENABLED"),
            id_jag_enabled: env_bool_flag("OAUTH2_ID_JAG_ENABLED"),
            chaining_targets: env_csv_list("OAUTH2_CHAINING_TARGETS"),
            ai_agent_access_token_ttl_secs: std::env::var("OAUTH2_AI_AGENT_ACCESS_TOKEN_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok()),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        // Try to load from HOCON file first, fall back to environment variables
        Self::from_hocon().unwrap_or_else(|e| {
            tracing::warn!(
                "Failed to load HOCON config: {}. Falling back to environment variables.",
                e
            );
            Self::from_env_fallback()
        })
    }
}

impl Config {
    /// Load configuration for server startup, with fail-closed semantics for
    /// provider endpoint overrides.
    ///
    /// Unlike `Config::default()` (which logs and swallows HOCON errors for
    /// backwards compatibility), this path propagates a parse error whenever
    /// `application.conf` exists, and always merges/validates social endpoint
    /// env overrides before returning. Silently falling back to the live
    /// provider URLs after a bad override is never acceptable at startup.
    pub fn load_for_startup() -> Result<Self, String> {
        let mut config = match Self::from_hocon() {
            Ok(config) => config,
            Err(e) if Path::new("application.conf").exists() => {
                return Err(format!("invalid application.conf: {e}"));
            }
            Err(_) => Self::from_env_fallback(),
        };
        config.merge_social_from_env()?;
        Ok(config)
    }

    /// Load configuration from HOCON file with environment variable substitution
    pub fn from_hocon() -> Result<Self, String> {
        Self::from_hocon_path("application.conf")
    }

    /// Load configuration from a specific HOCON file path
    pub fn from_hocon_path<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let path = path.as_ref();

        if !path.exists() {
            return Err(format!("Configuration file not found: {}", path.display()));
        }

        let mut config: Config = HoconLoader::new()
            .load_file(path)
            .map_err(|e| format!("Failed to load HOCON file: {}", e))?
            .resolve()
            .map_err(|e| format!("Failed to parse and resolve HOCON: {}", e))?;

        // Post-process to maintain backward compatibility with flat event config
        config.normalize_event_config();
        config.normalize_server_config();
        config.overlay_telemetry_env();

        // Handle OAUTH2_EVENTS_TYPES environment variable if set
        // HOCON doesn't support array substitution from env vars directly
        if let Ok(event_types_str) = std::env::var("OAUTH2_EVENTS_TYPES") {
            config.events.event_types = event_types_str
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }

        // Handle social provider configuration from environment variables
        config.load_social_from_env()?;

        // Handle OAUTH2_ALLOWED_ORIGINS environment variable if set
        // HOCON doesn't support array substitution from env vars directly
        if let Ok(val) = std::env::var("OAUTH2_ALLOWED_ORIGINS") {
            if !val.trim().is_empty() {
                config.server.allowed_origins = val
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }

        Ok(config)
    }

    /// Legacy method for loading from environment variables only
    #[allow(dead_code)]
    pub fn from_env() -> Result<Self, config::ConfigError> {
        let config = config::Config::builder()
            .add_source(config::Environment::with_prefix("OAUTH2"))
            .build()?;

        config.try_deserialize()
    }

    /// Fallback configuration from environment variables (old behavior)
    fn from_env_fallback() -> Self {
        let mut config = Self {
            server: ServerConfig {
                host: std::env::var("OAUTH2_SERVER_HOST")
                    .unwrap_or_else(|_| "127.0.0.1".to_string()),
                port: std::env::var("OAUTH2_SERVER_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(8080),
                workers: std::env::var("OAUTH2_SERVER_WORKERS")
                    .ok()
                    .and_then(|w| w.parse::<usize>().ok())
                    .filter(|w| *w > 0),
                public_base_url: std::env::var("OAUTH2_SERVER_PUBLIC_BASE_URL")
                    .ok()
                    .or_else(|| std::env::var("OAUTH2_PUBLIC_BASE_URL").ok())
                    // Alias for compatibility with docs/tools that already use OAUTH2_BASE_URL
                    .or_else(|| std::env::var("OAUTH2_BASE_URL").ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                trust_proxy_headers: std::env::var("OAUTH2_SERVER_TRUST_PROXY_HEADERS")
                    .ok()
                    .or_else(|| std::env::var("OAUTH2_TRUST_PROXY_HEADERS").ok())
                    .and_then(|v| v.parse::<bool>().ok())
                    .unwrap_or(false),
                public_url: std::env::var("OAUTH2_PUBLIC_URL")
                    .ok()
                    .or_else(|| std::env::var("OAUTH2_ISSUER_URL").ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                allowed_origins: vec![],
                enforce_https: std::env::var("OAUTH2_SERVER_ENFORCE_HTTPS")
                    .ok()
                    .or_else(|| std::env::var("OAUTH2_ENFORCE_HTTPS").ok())
                    .and_then(|v| v.parse::<bool>().ok())
                    .unwrap_or(false),
            },
            database: DatabaseConfig {
                url: std::env::var("OAUTH2_DATABASE_URL")
                    .unwrap_or_else(|_| "sqlite:oauth2.db?mode=rwc".to_string()),
                read_url: std::env::var("OAUTH2_DATABASE_READ_URL").ok(),
                max_connections: default_max_connections(),
                min_connections: default_min_connections(),
                acquire_timeout_secs: default_acquire_timeout_secs(),
                idle_timeout_secs: default_idle_timeout_secs(),
            },
            jwt: JwtConfig {
                secret: std::env::var("OAUTH2_JWT_SECRET").unwrap_or_else(|_| {
                    eprintln!("WARNING: OAUTH2_JWT_SECRET not set. Using insecure default for testing only!");
                    eprintln!("NEVER use this in production! Set OAUTH2_JWT_SECRET environment variable.");
                    INSECURE_DEFAULT_JWT_SECRET.to_string()
                }),
                key_rotation_grace_hours: std::env::var("OAUTH2_JWT_KEY_ROTATION_GRACE_HOURS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(24),
                stateless_validation: std::env::var("OAUTH2_JWT_STATELESS_VALIDATION")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(false),
                public_introspection: std::env::var("OAUTH2_PUBLIC_INTROSPECTION")
                    .ok()
                    .or_else(|| std::env::var("OAUTH2_INTROSPECTION_PUBLIC").ok())
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(false),
                access_tokens_opaque: std::env::var("OAUTH2_ACCESS_TOKENS_OPAQUE")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(false),
                access_token_ttl_secs: default_access_token_ttl_secs(),
                refresh_token_ttl_secs: default_refresh_token_ttl_secs(),
                authorization_code_ttl_secs: default_authorization_code_ttl_secs(),
            },
            events: EventConfig {
                enabled: std::env::var("OAUTH2_EVENTS_ENABLED")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(true),
                backend: std::env::var("OAUTH2_EVENTS_BACKEND")
                    .unwrap_or_else(|_| "in_memory".to_string()),
                filter_mode: std::env::var("OAUTH2_EVENTS_FILTER_MODE")
                    .unwrap_or_else(|_| "allow_all".to_string()),
                event_types: std::env::var("OAUTH2_EVENTS_TYPES")
                    .unwrap_or_default()
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                public_ingest: std::env::var("OAUTH2_EVENTS_PUBLIC_INGEST")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(false),
                ingest_bearer_token: std::env::var("OAUTH2_EVENTS_INGEST_BEARER_TOKEN")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                redis: None,
                kafka: None,
                rabbit: None,
                redis_url: std::env::var("OAUTH2_EVENTS_REDIS_URL").ok(),
                redis_stream: std::env::var("OAUTH2_EVENTS_REDIS_STREAM").ok(),
                redis_maxlen: std::env::var("OAUTH2_EVENTS_REDIS_MAXLEN")
                    .ok()
                    .and_then(|v| v.parse().ok()),
                kafka_brokers: std::env::var("OAUTH2_EVENTS_KAFKA_BROKERS").ok(),
                kafka_topic: std::env::var("OAUTH2_EVENTS_KAFKA_TOPIC").ok(),
                kafka_client_id: std::env::var("OAUTH2_EVENTS_KAFKA_CLIENT_ID").ok(),
                rabbit_url: std::env::var("OAUTH2_EVENTS_RABBIT_URL").ok(),
                rabbit_exchange: std::env::var("OAUTH2_EVENTS_RABBIT_EXCHANGE").ok(),
                rabbit_routing_key: std::env::var("OAUTH2_EVENTS_RABBIT_ROUTING_KEY").ok(),
            },
            rate_limit: Some(RateLimitConfig {
                enabled: std::env::var("OAUTH2_RATE_LIMIT_ENABLED")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(false),
                max_requests: std::env::var("OAUTH2_RATE_LIMIT_MAX_REQUESTS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(100),
                window_secs: std::env::var("OAUTH2_RATE_LIMIT_WINDOW_SECS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(60),
                backend: std::env::var("OAUTH2_RATE_LIMIT_BACKEND")
                    .unwrap_or_else(|_| "in_memory".to_string()),
                redis_url: std::env::var("OAUTH2_RATE_LIMIT_REDIS_URL").ok(),
                invalid_client_max_requests: std::env::var(
                    "OAUTH2_RATE_LIMIT_INVALID_CLIENT_MAX_REQUESTS",
                )
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5),
            }),
            social: None,
            session: None,
            debug: None,
            cache: Some(CacheConfig {
                redis_url: std::env::var("OAUTH2_CACHE_REDIS_URL").ok(),
                token_actor_shards: std::env::var("OAUTH2_TOKEN_ACTOR_SHARDS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1),
            }),
            resilience: Self::resilience_from_env(),
            telemetry: Self::telemetry_from_env(),
            agent: AgentConfig::default(),
        };

        config.normalize_event_config();
        config.normalize_server_config();

        if let Ok(val) = std::env::var("OAUTH2_ALLOWED_ORIGINS") {
            if !val.trim().is_empty() {
                config.server.allowed_origins = val
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }

        config
    }

    /// Normalize event config to support both nested and flat structures
    fn normalize_event_config(&mut self) {
        // If nested redis config exists, populate flat fields for backward compatibility
        if let Some(ref redis) = self.events.redis {
            if self.events.redis_url.is_none() {
                self.events.redis_url = Some(redis.url.clone());
            }
            if self.events.redis_stream.is_none() {
                self.events.redis_stream = Some(redis.stream.clone());
            }
            if self.events.redis_maxlen.is_none() {
                self.events.redis_maxlen = redis.maxlen;
            }
        }

        // If nested kafka config exists, populate flat fields for backward compatibility
        if let Some(ref kafka) = self.events.kafka {
            if self.events.kafka_brokers.is_none() {
                self.events.kafka_brokers = Some(kafka.brokers.clone());
            }
            if self.events.kafka_topic.is_none() {
                self.events.kafka_topic = Some(kafka.topic.clone());
            }
            if self.events.kafka_client_id.is_none() {
                self.events.kafka_client_id = kafka.client_id.clone();
            }
        }

        // If nested rabbit config exists, populate flat fields for backward compatibility
        if let Some(ref rabbit) = self.events.rabbit {
            if self.events.rabbit_url.is_none() {
                self.events.rabbit_url = Some(rabbit.url.clone());
            }
            if self.events.rabbit_exchange.is_none() {
                self.events.rabbit_exchange = Some(rabbit.exchange.clone());
            }
            if self.events.rabbit_routing_key.is_none() {
                self.events.rabbit_routing_key = Some(rabbit.routing_key.clone());
            }
        }
    }

    /// Normalize server URL aliases so docs and config examples can use the
    /// externally-visible base URL name without breaking OIDC discovery.
    fn normalize_server_config(&mut self) {
        let public_base_url = self
            .server
            .public_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let public_url = self
            .server
            .public_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        self.server.public_base_url = public_base_url;
        self.server.public_url = public_url.or_else(|| self.server.public_base_url.clone());
    }

    /// Load social provider configurations from environment variables.
    /// Public wrapper for startup so env overrides are merged with file config.
    pub fn merge_social_from_env(&mut self) -> Result<(), String> {
        self.load_social_from_env()
    }

    /// Load social provider configurations from environment variables
    fn load_social_from_env(&mut self) -> Result<(), String> {
        if self.social.is_none() {
            self.social = Some(SocialConfig {
                google: None,
                microsoft: None,
                github: None,
                azure: None,
                okta: None,
                auth0: None,
            });
        }
        if let Some(ref mut social) = self.social {
            Self::load_provider_from_env(&mut social.google, "GOOGLE")?;
            Self::load_provider_from_env(&mut social.microsoft, "MICROSOFT")?;
            Self::load_provider_from_env(&mut social.github, "GITHUB")?;
            Self::load_provider_from_env(&mut social.azure, "AZURE")?;
            Self::load_provider_from_env(&mut social.okta, "OKTA")?;
            Self::load_provider_from_env(&mut social.auth0, "AUTH0")?;
        }
        Ok(())
    }

    /// Load a single provider configuration from environment variables.
    /// Env fields overlay file fields instead of replacing the provider; an
    /// incomplete endpoint override is a hard error, never a live-provider fallback.
    fn load_provider_from_env(
        provider: &mut Option<ProviderConfig>,
        prefix: &str,
    ) -> Result<(), String> {
        let get = |suffix: &str| {
            std::env::var(format!("OAUTH2_{}_{}", prefix, suffix))
                .ok()
                .filter(|v| !v.trim().is_empty())
        };
        let env_client_id = get("CLIENT_ID");
        let env_client_secret = get("CLIENT_SECRET");
        let endpoints = Self::endpoints_from_env_checked(prefix)?;
        let has_env = env_client_id.is_some()
            || env_client_secret.is_some()
            || get("REDIRECT_URI").is_some()
            || get("TENANT_ID").is_some()
            || get("DOMAIN").is_some()
            || endpoints.is_some();
        if !has_env {
            return Ok(());
        }
        let base = provider.take().unwrap_or(ProviderConfig {
            enabled: false,
            client_id: None,
            client_secret: None,
            redirect_uri: None,
            tenant_id: None,
            domain: None,
            endpoints: None,
        });
        let client_id = env_client_id.or(base.client_id);
        let client_secret = env_client_secret.or(base.client_secret);
        let enabled = base.enabled || (client_id.is_some() && client_secret.is_some());
        *provider = Some(ProviderConfig {
            enabled,
            client_id,
            client_secret,
            redirect_uri: get("REDIRECT_URI").or(base.redirect_uri).or_else(|| {
                Some(format!(
                    "http://localhost:8080/auth/callback/{}",
                    prefix.to_lowercase()
                ))
            }),
            tenant_id: get("TENANT_ID").or(base.tenant_id),
            domain: get("DOMAIN").or(base.domain),
            endpoints: endpoints.or(base.endpoints),
        });
        Ok(())
    }

    /// True only in explicit conformance mode. `OAUTH2_ENV=test` alone must not
    /// enable plain http: that would silently relax production-like test runs.
    /// Both the "1" and "true" spellings are accepted, matching conformance.rs.
    pub fn loopback_http_allowed() -> bool {
        matches!(
            std::env::var("OAUTH2_CONFORMANCE_MODE").as_deref(),
            Ok("1" | "true")
        )
    }

    /// Read provider endpoint overrides from `OAUTH2_<P>_{AUTH,TOKEN,USERINFO,EMAILS}_URL`
    /// or a single `OAUTH2_<P>_BASE_URL`. Invalid overrides are a hard error:
    /// silently ignoring them could send a code to a live provider mid-run.
    /// This is the single implementation used by both config crates.
    /// The complete endpoint set (including `emails_url`) is validated before return.
    pub fn endpoints_from_env_checked(prefix: &str) -> Result<Option<ProviderEndpoints>, String> {
        let allow_http = Self::loopback_http_allowed();
        let get = |suffix: &str| {
            std::env::var(format!("OAUTH2_{}_{}", prefix, suffix))
                .ok()
                .filter(|v| !v.trim().is_empty())
        };
        let authorize = get("AUTH_URL");
        let token = get("TOKEN_URL");
        let userinfo = get("USERINFO_URL");
        let emails = get("EMAILS_URL");
        let base = get("BASE_URL");
        if authorize.is_none()
            && token.is_none()
            && userinfo.is_none()
            && emails.is_none()
            && base.is_none()
        {
            return Ok(None);
        }
        let endpoints = if let Some(base) = base {
            ProviderEndpoints::from_base(&base, &prefix.to_lowercase(), allow_http)?
        } else {
            // An incomplete explicit endpoint block is a hard error: never fall
            // back to a live provider mid-run.
            let authorize = authorize.ok_or_else(|| format!("{prefix}_AUTH_URL is required"))?;
            let token = token.ok_or_else(|| format!("{prefix}_TOKEN_URL is required"))?;
            let mut e =
                ProviderEndpoints::parse(&authorize, &token, userinfo.as_deref(), allow_http)?;
            e.emails_url = emails;
            e
        };
        endpoints.validate(allow_http)?;
        Ok(Some(endpoints))
    }

    /// Legacy wrapper kept for API compatibility. Invalid env overrides are
    /// still rejected with a clear message instead of a bare panic.
    pub fn endpoints_from_env(prefix: &str) -> Option<ProviderEndpoints> {
        match Self::endpoints_from_env_checked(prefix) {
            Ok(e) => e,
            Err(e) => {
                tracing::error!("invalid provider endpoint override for {prefix}: {e}");
                None
            }
        }
    }

    /// Validate configuration for production use.
    ///
    /// Returns `Ok(())` if:
    /// - JWT secret is not the insecure default and is ≥32 bytes, OR
    /// - `OAUTH2_ALLOW_INSECURE_DEFAULTS=1` is explicitly set (test/dev opt-in).
    ///
    /// **Warning**: The opt-in flag bypasses ALL validation, including the minimum
    /// length check. It is intended solely for test and local development environments.
    pub fn validate_for_production(&self) -> Result<(), String> {
        // Endpoint overrides must be validated unconditionally: the insecure
        // defaults opt-in bypasses JWT checks only, never URL safety.
        // Env overrides are validated in `endpoints_from_env_checked`;
        // config-file overrides bypass that parser and are revalidated here.
        if let Some(ref social) = self.social {
            for (name, provider) in [
                ("google", &social.google),
                ("microsoft", &social.microsoft),
                ("github", &social.github),
                ("azure", &social.azure),
                ("okta", &social.okta),
                ("auth0", &social.auth0),
            ] {
                if let Some(endpoints) = provider.as_ref().and_then(|p| p.endpoints.as_ref()) {
                    endpoints
                        .validate(Self::loopback_http_allowed())
                        .map_err(|e| format!("social.{name}: {e}"))?;
                }
            }
        }

        // Allow test/dev environments to skip JWT validation via explicit opt-in.
        if std::env::var("OAUTH2_ALLOW_INSECURE_DEFAULTS").as_deref() == Ok("1") {
            return Ok(());
        }

        // Check JWT secret is not the default
        if self.jwt.secret == INSECURE_DEFAULT_JWT_SECRET {
            return Err("OAUTH2_JWT_SECRET must be explicitly set for production. \
                Generate a secure random string (minimum 32 characters). \
                Set OAUTH2_ALLOW_INSECURE_DEFAULTS=1 to suppress this in test environments."
                .to_string());
        }

        // Check JWT secret length (measured in bytes, which is correct for HMAC keys)
        if self.jwt.secret.len() < 32 {
            return Err(format!(
                "OAUTH2_JWT_SECRET must be at least 32 bytes long (current: {} bytes)",
                self.jwt.secret.len()
            ));
        }

        Ok(())
    }

    /// Produce a version safe to log (secrets masked).
    pub fn sanitized(&self) -> Self {
        let mut clone = self.clone();
        clone.jwt.secret = "***MASKED***".to_string();

        // Sanitize social provider secrets
        if let Some(ref mut social) = clone.social {
            Self::sanitize_provider(&mut social.google);
            Self::sanitize_provider(&mut social.microsoft);
            Self::sanitize_provider(&mut social.github);
            Self::sanitize_provider(&mut social.azure);
            Self::sanitize_provider(&mut social.okta);
            Self::sanitize_provider(&mut social.auth0);
        }

        clone
    }

    fn sanitize_provider(provider: &mut Option<ProviderConfig>) {
        if let Some(ref mut p) = provider {
            if let Some(ref mut secret) = p.client_secret {
                *secret = "***MASKED***".to_string();
            }
        }
    }

    /// Build a `ResilienceConfig` from environment variables.
    ///
    /// Returns `None` when `OAUTH2_RESILIENCE_ENABLED` is absent or `false`.
    /// In that case, all other `OAUTH2_RESILIENCE_*` variables are intentionally
    /// ignored — resilience is entirely disabled and the middleware is a no-op.
    /// To activate resilience, set `OAUTH2_RESILIENCE_ENABLED=true`; the
    /// remaining variables then control the individual sub-features.
    ///
    /// Each sub-feature (back-pressure, circuit breaker) can be independently
    /// disabled by setting `OAUTH2_RESILIENCE_BP_ENABLED=false` or
    /// `OAUTH2_RESILIENCE_CB_ENABLED=false`.
    fn resilience_from_env() -> Option<ResilienceConfig> {
        let enabled = std::env::var("OAUTH2_RESILIENCE_ENABLED")
            .ok()
            .and_then(|v| v.parse::<bool>().ok())
            .unwrap_or(false);

        if !enabled {
            return None;
        }

        // Back-pressure — disabled when OAUTH2_RESILIENCE_BP_ENABLED=false.
        let bp_enabled = std::env::var("OAUTH2_RESILIENCE_BP_ENABLED")
            .ok()
            .and_then(|v| v.parse::<bool>().ok())
            .unwrap_or(true);
        let back_pressure = if bp_enabled {
            Some(BackPressureConfig {
                max_concurrent: std::env::var("OAUTH2_RESILIENCE_MAX_CONCURRENT")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(default_bp_max_concurrent),
            })
        } else {
            None
        };

        // Circuit breaker — disabled when OAUTH2_RESILIENCE_CB_ENABLED=false.
        let cb_enabled = std::env::var("OAUTH2_RESILIENCE_CB_ENABLED")
            .ok()
            .and_then(|v| v.parse::<bool>().ok())
            .unwrap_or(true);
        let circuit_breaker = if cb_enabled {
            Some(CircuitBreakerConfig {
                failure_threshold: std::env::var("OAUTH2_RESILIENCE_CB_FAILURE_THRESHOLD")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(default_cb_failure_threshold),
                success_threshold: std::env::var("OAUTH2_RESILIENCE_CB_SUCCESS_THRESHOLD")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(default_cb_success_threshold),
                open_secs: std::env::var("OAUTH2_RESILIENCE_CB_OPEN_SECS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(default_cb_open_secs),
                half_open_max_probes: std::env::var("OAUTH2_RESILIENCE_CB_HALF_OPEN_MAX_PROBES")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(default_cb_half_open_max_probes),
            })
        } else {
            None
        };

        Some(ResilienceConfig {
            enabled,
            circuit_breaker,
            back_pressure,
            bulkheads: vec![],
        })
    }

    /// Read `TelemetryConfig` from env vars. Preserves legacy behavior:
    /// `OAUTH2_OTLP_ENDPOINT` is honored as an alias for
    /// `OTEL_EXPORTER_OTLP_ENDPOINT`.
    fn telemetry_from_env() -> TelemetryConfig {
        let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
            .ok()
            .or_else(|| std::env::var("OAUTH2_OTLP_ENDPOINT").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let service_name = std::env::var("OTEL_SERVICE_NAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        TelemetryConfig {
            otlp_endpoint,
            service_name,
            sampler: SamplerKind::default(),
            batch_max_queue: default_batch_max_queue(),
            batch_scheduled_delay_ms: default_batch_scheduled_delay_ms(),
        }
    }

    /// Overlay telemetry env vars onto a HOCON-loaded `TelemetryConfig`.
    /// Env vars win when set; HOCON values win otherwise.
    fn overlay_telemetry_env(&mut self) {
        if self.telemetry.otlp_endpoint.is_none() {
            self.telemetry.otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                .ok()
                .or_else(|| std::env::var("OAUTH2_OTLP_ENDPOINT").ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
        if self.telemetry.service_name.is_none() {
            self.telemetry.service_name = std::env::var("OTEL_SERVICE_NAME")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Config;
    use std::fs;

    #[test]
    fn loads_distributed_scaling_settings_from_hocon() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config_path = tempdir.path().join("application.conf");

        fs::write(
            &config_path,
            r#"
server {
    host = "127.0.0.1"
    port = 8080
    workers = 8
}

database {
    url = "postgresql://primary.example.internal:5432/oauth2"
    read_url = "postgresql://replica.example.internal:5432/oauth2"
    max_connections = 75
    min_connections = 5
    acquire_timeout_secs = 12
    idle_timeout_secs = 240
}

jwt {
    secret = "test-jwt-secret-for-ci-only-do-not-use-in-production-32chars"
    key_rotation_grace_hours = 24
    stateless_validation = true
}

events {
    enabled = false
    backend = "in_memory"
    filter_mode = "allow_all"
}

cache {
    redis_url = "redis://redis.internal:6379"
    token_actor_shards = 8
}
                        "#,
        )
        .expect("write config");

        let config = Config::from_hocon_path(&config_path).expect("load config");

        assert_eq!(
            config.database.read_url.as_deref(),
            Some("postgresql://replica.example.internal:5432/oauth2")
        );
        assert_eq!(config.database.max_connections, 75);
        assert_eq!(config.database.min_connections, 5);
        assert_eq!(config.database.acquire_timeout_secs, 12);
        assert_eq!(config.database.idle_timeout_secs, 240);
        assert_eq!(config.server.workers, Some(8));
        assert!(config.jwt.stateless_validation);

        let cache = config.cache.expect("cache config");
        assert_eq!(
            cache.redis_url.as_deref(),
            Some("redis://redis.internal:6379")
        );
        assert_eq!(cache.token_actor_shards, 8);
    }

    #[test]
    fn public_base_url_alias_populates_public_url() {
        let tempdir = tempfile::tempdir().expect("tempdir");
        let config_path = tempdir.path().join("application.conf");

        fs::write(
            &config_path,
            r#"
        server {
            host = "127.0.0.1"
            port = 8080
            public_base_url = "https://auth.example.com"
        }

        database {
            url = "sqlite:oauth2.db?mode=rwc"
        }

        jwt {
            secret = "test-jwt-secret-for-ci-only-do-not-use-in-production-32chars"
        }

        events {
            enabled = false
            backend = "in_memory"
            filter_mode = "allow_all"
        }
                    "#,
        )
        .expect("write config");

        let config = Config::from_hocon_path(&config_path).expect("load config");

        assert_eq!(
            config.server.public_base_url.as_deref(),
            Some("https://auth.example.com")
        );
        assert_eq!(
            config.server.public_url.as_deref(),
            Some("https://auth.example.com")
        );
    }

    // --- AgentConfig ---------------------------------------------------
    //
    // `AgentConfig::default()` reads several `OAUTH2_*` env vars, and Rust
    // tests run in parallel by default, so every test that sets/reads these
    // vars serializes on `AGENT_ENV_MUTEX` and clears them before and after
    // to avoid bleeding state into other tests in this file.

    use super::AgentConfig;
    use std::sync::Mutex;

    static AGENT_ENV_MUTEX: Mutex<()> = Mutex::new(());

    const AGENT_ENV_VARS: &[&str] = &[
        "OAUTH2_MAX_DELEGATION_DEPTH",
        "OAUTH2_TRUST_DOMAIN",
        "OAUTH2_CIMD_ENABLED",
        "OAUTH2_CIMD_ALLOWED_HOSTS",
        "OAUTH2_CIMD_DENIED_HOSTS",
        "OAUTH2_AGENT_OBO_ENABLED",
        "OAUTH2_A2A_PROFILE_ENABLED",
        "OAUTH2_TXN_TOKEN_TTL_SECS",
        "OAUTH2_TXN_TOKENS_ENABLED",
        "OAUTH2_TAC_ENABLED",
        "OAUTH2_ID_JAG_ENABLED",
        "OAUTH2_CHAINING_TARGETS",
        "OAUTH2_AI_AGENT_ACCESS_TOKEN_TTL_SECS",
    ];

    fn clear_agent_env_vars() {
        for name in AGENT_ENV_VARS {
            std::env::remove_var(name);
        }
    }

    #[test]
    fn parse_bool_flag_matches_1_true_yes_case_insensitively() {
        assert!(super::parse_bool_flag("1"));
        assert!(super::parse_bool_flag("true"));
        assert!(super::parse_bool_flag("True"));
        assert!(super::parse_bool_flag("YES"));
        assert!(super::parse_bool_flag(" yes "));
        assert!(!super::parse_bool_flag("0"));
        assert!(!super::parse_bool_flag("false"));
        assert!(!super::parse_bool_flag(""));
        assert!(!super::parse_bool_flag("on"));
        assert!(!super::parse_bool_flag("maybe"));
    }

    #[test]
    fn parse_csv_list_trims_and_drops_empty_entries() {
        assert_eq!(
            super::parse_csv_list(" a, b ,,c "),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
        assert!(super::parse_csv_list("").is_empty());
        assert!(super::parse_csv_list("   ").is_empty());
        assert!(super::parse_csv_list(",,").is_empty());
    }

    #[test]
    fn agent_config_defaults_when_env_unset() {
        let _guard = AGENT_ENV_MUTEX.lock().unwrap();
        clear_agent_env_vars();

        let agent = AgentConfig::default();

        assert_eq!(agent.max_delegation_depth, 4);
        assert_eq!(agent.trust_domain, None);
        assert!(!agent.cimd_enabled);
        assert!(agent.cimd_allowed_hosts.is_empty());
        assert!(agent.cimd_denied_hosts.is_empty());
        assert!(!agent.obo_enabled);
        assert!(!agent.a2a_profile_enabled);
        assert_eq!(agent.txn_token_ttl_secs, 300);
        assert!(!agent.txn_tokens_enabled);
        assert!(!agent.tac_enabled);
        assert!(!agent.id_jag_enabled);
        assert!(agent.chaining_targets.is_empty());
        assert_eq!(agent.ai_agent_access_token_ttl_secs, None);

        clear_agent_env_vars();
    }

    #[test]
    fn agent_config_reads_overrides_from_env() {
        let _guard = AGENT_ENV_MUTEX.lock().unwrap();
        clear_agent_env_vars();

        std::env::set_var("OAUTH2_MAX_DELEGATION_DEPTH", "7");
        std::env::set_var("OAUTH2_TRUST_DOMAIN", "example.com");
        std::env::set_var("OAUTH2_CIMD_ENABLED", "TRUE");
        std::env::set_var("OAUTH2_CIMD_ALLOWED_HOSTS", "a.example.com, b.example.com");
        std::env::set_var("OAUTH2_CIMD_DENIED_HOSTS", "evil.example.com");
        std::env::set_var("OAUTH2_AGENT_OBO_ENABLED", "yes");
        std::env::set_var("OAUTH2_A2A_PROFILE_ENABLED", "1");
        std::env::set_var("OAUTH2_TXN_TOKEN_TTL_SECS", "600");
        std::env::set_var("OAUTH2_TXN_TOKENS_ENABLED", "true");
        std::env::set_var("OAUTH2_TAC_ENABLED", "Yes");
        std::env::set_var("OAUTH2_ID_JAG_ENABLED", "1");
        std::env::set_var(
            "OAUTH2_CHAINING_TARGETS",
            "https://a.example, https://b.example",
        );
        std::env::set_var("OAUTH2_AI_AGENT_ACCESS_TOKEN_TTL_SECS", "120");

        let agent = AgentConfig::default();

        assert_eq!(agent.max_delegation_depth, 7);
        assert_eq!(agent.trust_domain.as_deref(), Some("example.com"));
        assert!(agent.cimd_enabled);
        assert_eq!(
            agent.cimd_allowed_hosts,
            vec!["a.example.com".to_string(), "b.example.com".to_string()]
        );
        assert_eq!(
            agent.cimd_denied_hosts,
            vec!["evil.example.com".to_string()]
        );
        assert!(agent.obo_enabled);
        assert!(agent.a2a_profile_enabled);
        assert_eq!(agent.txn_token_ttl_secs, 600);
        assert!(agent.txn_tokens_enabled);
        assert!(agent.tac_enabled);
        assert!(agent.id_jag_enabled);
        assert_eq!(
            agent.chaining_targets,
            vec![
                "https://a.example".to_string(),
                "https://b.example".to_string()
            ]
        );
        assert_eq!(agent.ai_agent_access_token_ttl_secs, Some(120));

        clear_agent_env_vars();
    }

    #[test]
    fn agent_config_bool_env_rejects_unrecognized_values() {
        let _guard = AGENT_ENV_MUTEX.lock().unwrap();
        clear_agent_env_vars();

        std::env::set_var("OAUTH2_CIMD_ENABLED", "on");
        let agent = AgentConfig::default();
        assert!(!agent.cimd_enabled);

        clear_agent_env_vars();
    }

    #[test]
    fn from_env_fallback_populates_agent_defaults() {
        let _guard = AGENT_ENV_MUTEX.lock().unwrap();
        clear_agent_env_vars();

        let config = Config::from_env_fallback();
        assert_eq!(config.agent.max_delegation_depth, 4);
        assert_eq!(config.agent.txn_token_ttl_secs, 300);

        clear_agent_env_vars();
    }

    #[test]
    fn hocon_config_without_agent_section_uses_agent_env_defaults() {
        let _guard = AGENT_ENV_MUTEX.lock().unwrap();
        clear_agent_env_vars();

        let tempdir = tempfile::tempdir().expect("tempdir");
        let config_path = tempdir.path().join("application.conf");

        fs::write(
            &config_path,
            r#"
server {
    host = "127.0.0.1"
    port = 8080
}

database {
    url = "sqlite:oauth2.db?mode=rwc"
}

jwt {
    secret = "test-jwt-secret-for-ci-only-do-not-use-in-production-32chars"
}

events {
    enabled = false
    backend = "in_memory"
    filter_mode = "allow_all"
}
                    "#,
        )
        .expect("write config");

        let config = Config::from_hocon_path(&config_path).expect("load config");

        assert_eq!(config.agent.max_delegation_depth, 4);
        assert_eq!(config.agent.txn_token_ttl_secs, 300);
        assert!(!config.agent.cimd_enabled);
        assert!(config.agent.chaining_targets.is_empty());

        clear_agent_env_vars();
    }
}
