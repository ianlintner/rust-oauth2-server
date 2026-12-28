//! Username/password login handlers for the OAuth2 authorization code flow.
//!
//! The authorize endpoint redirects unauthenticated users here. After
//! successful credential verification the user is redirected back to
//! `/oauth/authorize` with the original query string so the authorization
//! code grant can complete.

use std::sync::Arc;

use actix_session::Session;
use actix_web::{web, HttpRequest, HttpResponse};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use serde::Deserialize;

use oauth2_core::utils::redirect::is_safe_redirect;
use oauth2_observability::Metrics;
use oauth2_ports::DynStorage;
use oauth2_ratelimit::RateLimiter;

/// The `sid` of this login session. A session from before `sid` existed, or
/// from a social login, gets one the first time an app signs in through it.
pub(crate) fn ensure_session_id(session: &Session) -> String {
    if let Ok(Some(sid)) = session.get::<String>("session_id") {
        return sid;
    }
    let sid = uuid::Uuid::new_v4().to_string();
    let _ = session.insert("session_id", &sid);
    sid
}

/// Call after `session.renew()` with the user who just signed in. `sid` and
/// `session_clients` belong to the signed-in user, not to the login form: a
/// re-login by the same user (prompt=login, max_age, select_account) keeps
/// both, so earlier apps are still notified at logout; a different user (or a
/// session without them) gets a fresh sid and an empty list. Both login paths
/// (password and social) must call this.
pub fn start_session_for_user(session: &Session, previous_user: Option<&str>, user_id: &str) {
    let same_user = previous_user == Some(user_id)
        && matches!(session.get::<String>("session_id"), Ok(Some(_)));
    if !same_user {
        let _ = session.insert("session_id", uuid::Uuid::new_v4().to_string());
        let _ = session.insert("session_clients", Vec::<String>::new());
    }
}

/// How long a pending `return_to` saved by the authorize endpoint stays valid.
/// After this window a login no longer replays the stored authorize URL.
const RETURN_TO_MAX_AGE_SECS: i64 = 600;

fn extract_client_ip(req: &HttpRequest, trust_proxy_headers: bool) -> String {
    // Only trust proxy-provided client IP headers when explicitly configured.
    // Otherwise, an attacker can spoof X-Forwarded-For and evade per-IP
    // login rate limiting.
    if trust_proxy_headers {
        if let Some(forwarded) = req.headers().get("X-Forwarded-For") {
            if let Ok(value) = forwarded.to_str() {
                if let Some(first) = value.split(',').next() {
                    return first.trim().to_string();
                }
            }
        }
    }
    req.peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Rate-limit login attempts (W2-H1).
///
/// Keyed by IP and by username independently. Hitting either bucket rejects
/// the attempt with a redirect to `/auth/login?error=too_many_attempts`.
/// Defaults are tuned for credential-stuffing: 10 attempts per 15 minutes —
/// the legitimate user never reaches this unless they've forgotten their
/// password many times.
///
/// Uses an in-memory backend; acceptable for a single-node deployment but
/// multi-node production should front this with a shared Redis limiter.
pub struct LoginRateLimiter {
    inner: Arc<dyn RateLimiter>,
}

impl LoginRateLimiter {
    /// Construct with default credential-stuffing limits (10 attempts / 15 min).
    pub fn new() -> Self {
        Self::with_limits(10, 15 * 60)
    }

    pub fn with_limits(max_requests: u32, window_secs: u64) -> Self {
        Self {
            inner: Arc::new(oauth2_ratelimit::in_memory::InMemoryRateLimiter::new(
                max_requests,
                window_secs,
            )),
        }
    }

    /// Returns `Err(retry_after_seconds)` when the request should be rejected.
    pub async fn check(&self, ip: &str, username: &str) -> Result<(), u64> {
        for key in [format!("login:ip:{ip}"), format!("login:user:{username}")] {
            let res = self.inner.check(&key).await.map_err(|_| 60u64)?;
            if !res.allowed {
                let retry = res.retry_after.map(|d| d.as_secs()).unwrap_or(60);
                return Err(retry.max(1));
            }
        }
        Ok(())
    }
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// Query parameters accepted by `GET /auth/login`.
#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    /// Optional error key shown to the user (e.g. `invalid_credentials`).
    pub error: Option<String>,
}

/// Form body submitted by `POST /auth/login`.
#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
}

/// Serve the login page.
///
/// If `?error=…` is present the page will display an alert banner.
pub async fn login_page(
    query: web::Query<LoginQuery>,
    session: Session,
) -> actix_web::Result<HttpResponse> {
    let mut html = std::fs::read_to_string("templates/login.html")
        .unwrap_or_else(|_| include_str!("../../../../templates/login.html").to_string());

    // `draft-oauth-ai-agents-on-behalf-of-user`: when the pending authorization
    // request named an agent to act for the user, say so before they sign in.
    // Written by the authorize handler; cleared once the login succeeds.
    let requested_actor_display: Option<String> =
        session.get("requested_actor_display").unwrap_or(None);
    if let Some(prompt) = requested_actor_display {
        let prompt_html = format!(
            r#"<div class="bg-amber-50 border border-amber-300 text-amber-800 dark:bg-amber-900/30 dark:border-amber-800/70 dark:text-amber-200 px-4 py-3 rounded-lg mb-4" role="status">
                <span>{}</span>
            </div>"#,
            html_escape(&prompt)
        );
        html = html.replace("<!--ACTOR_PROMPT-->", &prompt_html);
    }

    // Inject a server-side error banner when the query string contains `?error=…`
    if let Some(ref error) = query.error {
        let message = match error.as_str() {
            "invalid_credentials" => "Invalid username or password. Please try again.",
            "login_required" => "Please log in to continue.",
            "too_many_attempts" => {
                "Too many login attempts. Please wait a few minutes and try again."
            }
            _ => "An error occurred. Please try again.",
        };
        let error_html = format!(
            r#"<div class="bg-red-50 border border-red-300 text-red-700 dark:bg-red-900/30 dark:border-red-800/70 dark:text-red-300 px-4 py-3 rounded-lg mb-4" role="alert">
                <div class="flex items-center">
                    <svg class="w-5 h-5 mr-2 shrink-0" fill="currentColor" viewBox="0 0 20 20">
                        <path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z" clip-rule="evenodd"/>
                    </svg>
                    <span>{}</span>
                </div>
            </div>"#,
            html_escape(message)
        );
        html = html.replace("<!--SERVER_ERROR-->", &error_html);
    }

    // Name the client that sent the user here, as recorded by the authorize
    // endpoint. A client identified by a metadata-document URL is shown with
    // its host, e.g. "Example MCP Client (app.example.com)".
    let client_display: Option<String> = session.get("client_display").unwrap_or(None);
    if let Some(name) = client_display.as_deref().filter(|n| !n.is_empty()) {
        let prompt_html = format!(
            r#"<p class="text-sm text-slate-600 dark:text-slate-300 mb-4 text-center">Sign in to continue to <span class="font-semibold">{}</span></p>"#,
            html_escape(name)
        );
        html = html.replace("<!--CLIENT_PROMPT-->", &prompt_html);
    }

    Ok(HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html))
}

/// Validate credentials and establish an authenticated session.
///
/// On success the user is redirected to the pending `/oauth/authorize` URL
/// (stored in the session by the authorize handler) or to `/auth/success`.
///
/// On failure the user is redirected back to `GET /auth/login?error=…`.
pub async fn login_submit(
    req: HttpRequest,
    session: Session,
    form: web::Form<LoginForm>,
    storage: web::Data<DynStorage>,
    metrics: web::Data<Metrics>,
    rate_limiter: Option<web::Data<LoginRateLimiter>>,
    trust_proxy_headers: Option<web::Data<bool>>,
) -> actix_web::Result<HttpResponse> {
    // Rate-limit by IP and by username to block credential-stuffing.
    // Check on every attempt — not just failures — to prevent evasion via
    // unknown usernames (which return early but would skip token consumption).
    if let Some(limiter) = rate_limiter {
        let trust_proxy = trust_proxy_headers.map(|d| **d).unwrap_or(false);
        let ip = extract_client_ip(&req, trust_proxy);
        // Err(retry_after_secs): request blocked (or backend error mapped to 60s).
        // Ok(()): allowed — continue.
        if let Err(retry_after) = limiter.check(&ip, &form.username).await {
            tracing::warn!(
                client_ip = %ip,
                retry_after_secs = retry_after,
                "Login rate limit exceeded"
            );
            return Ok(HttpResponse::SeeOther()
                .append_header(("Location", "/auth/login?error=too_many_attempts"))
                .append_header(("Retry-After", retry_after.to_string()))
                .finish());
        }
    }

    // Look up user by username
    let user = storage
        .get_user_by_username(&form.username)
        .await
        .map_err(|e| {
            tracing::error!("Storage error during login: {e}");
            actix_web::error::ErrorInternalServerError("Internal error")
        })?;

    // Every attempt performs exactly one Argon2 verification so failure timing
    // does not reveal whether the account exists, is enabled, or has a usable
    // hash (CWE-204/208). Unknown, disabled and unparseable-hash accounts are
    // verified against a process-wide dummy hash of identical cost.
    let usable = user.as_ref().filter(|u| u.enabled).and_then(|u| {
        match PasswordHash::new(&u.password_hash) {
            // Argon2 rejects a digest-less hash or a non-Argon2 algorithm as a
            // plain mismatch without doing any hashing, so treat both as unusable.
            Ok(h) if h.hash.is_none() || !h.algorithm.as_str().starts_with("argon2") => {
                tracing::error!("Unusable password hash for user {}", u.id);
                None
            }
            Ok(h) => Some(h),
            Err(e) => {
                tracing::error!("Invalid password hash format for user {}: {e}", u.id);
                None
            }
        }
    });
    if let Some(u) = user.as_ref().filter(|u| !u.enabled) {
        // Log internally for operational visibility only.
        tracing::info!(user_id = %u.id, "Login attempt against disabled account");
    }
    let argon2 = Argon2::default();
    let verified = match usable {
        Some(h) => match verify_password_counted(&argon2, form.password.as_bytes(), &h) {
            Ok(()) => true,
            // Plain mismatch: the full Argon2 computation already ran.
            Err(argon2::password_hash::Error::PasswordInvalid) => false,
            // A syntactically valid PHC string that Argon2 cannot use (missing
            // digest, unsupported algorithm/params) fails before any hashing
            // work, so pay the cost against the dummy instead.
            Err(e) => {
                tracing::error!("Stored password hash unusable for verification: {e}");
                let _ = verify_password_counted(
                    &argon2,
                    form.password.as_bytes(),
                    &dummy_password_hash(),
                );
                false
            }
        },
        None => {
            let _ =
                verify_password_counted(&argon2, form.password.as_bytes(), &dummy_password_hash());
            false
        }
    };

    let user = match user {
        Some(u) if verified => u,
        _ => {
            metrics.oauth_failed_authentications.inc();
            return Ok(HttpResponse::SeeOther()
                .append_header(("Location", "/auth/login?error=invalid_credentials"))
                .finish());
        }
    };

    // --- Credentials valid — establish session ---
    // Who was signed in before `renew()` drops the old keys.
    let previous_user: Option<String> = session.get("user_id").unwrap_or(None);
    session.renew(); // Rotate session ID to prevent session fixation attacks
    session
        .insert("user_id", &user.id)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    session
        .insert("authenticated", true)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    session
        .insert("username", &user.username)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    session
        .insert("email", &user.email)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    session
        .insert("role", &user.role)
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    // OIDC Core §2: auth_time — time at which the user authentication occurred.
    // Used by `max_age` enforcement in the authorize handler.
    session
        .insert("auth_time", chrono::Utc::now().timestamp())
        .map_err(|e| actix_web::error::ErrorInternalServerError(e.to_string()))?;
    // OIDC Back-Channel Logout §2.2: one random session id (`sid`) per login,
    // echoed on ID tokens and logout tokens. `session_clients` tracks the RPs
    // that obtained an authorization code in this browser session. A re-login
    // by the same user keeps both; a different user gets a fresh sid and list.
    start_session_for_user(&session, previous_user.as_deref(), &user.id);

    tracing::info!(user_id = %user.id, username = %user.username, "User authenticated successfully");

    // Redirect to the OAuth authorize URL that was saved before the login redirect,
    // or fall back to the success page.
    let return_to: Option<String> = session.get("return_to")?;
    let return_to_ts: Option<i64> = session.get("return_to_ts").unwrap_or(None);
    session.remove("return_to");
    session.remove("return_to_ts");
    // The pending authorization request is consumed; don't name its client on
    // a later, unrelated visit to the login page.
    session.remove("client_display");
    // The named-agent consent prompt is bound to the pending authorization
    // request; it must not linger on a later, unrelated login page.
    session.remove("requested_actor_display");

    // Only honor return_to when it was stamped by a recent authorize redirect.
    // A stale (or unstamped) value from an abandoned authorization request must
    // not be replayed on a later unrelated login (login-CSRF hardening).
    let fresh = return_to_ts
        .is_some_and(|ts| chrono::Utc::now().timestamp() - ts <= RETURN_TO_MAX_AGE_SECS);

    // Only allow safe relative redirects; anything else falls back to /profile.
    let redirect_url = return_to
        .filter(|_| fresh)
        .filter(|u| is_safe_redirect(u))
        .unwrap_or_else(|| "/profile".to_string());

    // RFC 9700 §4.11: use HTTP 303 (See Other) after a credential POST so
    // that the user-agent unambiguously switches to GET and does not replay
    // the form body to the redirect target.
    Ok(HttpResponse::SeeOther()
        .append_header(("Location", redirect_url))
        .finish())
}

/// Argon2 hash of a random value, computed once per process with the same
/// parameters as real hashes. Used to equalise failed-login work.
fn dummy_password_hash() -> PasswordHash {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let s = DUMMY.get_or_init(|| {
        hash_password(&uuid::Uuid::new_v4().to_string()).expect("hash dummy password")
    });
    PasswordHash::new(s).expect("dummy hash is valid")
}

thread_local! {
    /// Argon2 verifications performed by `login_submit` on this thread since
    /// process start. Every login attempt — success or failure, known or
    /// unknown user — must perform exactly one. Tests use this to assert the
    /// timing-equivalence property deterministically; wall-clock ratios are
    /// unreliable under ptrace coverage instrumentation and on shared CI
    /// runners. Thread-local keeps concurrent tests from perturbing each
    /// other's counts (actix-web test services poll on the calling thread).
    static ARGON2_VERIFICATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Total Argon2 verifications performed by the login handler on this thread.
pub fn argon2_verifications() -> u64 {
    ARGON2_VERIFICATIONS.with(|c| c.get())
}

/// Perform one counted Argon2 verification.
///
/// Keeping the increment inside this helper guarantees that the count tracks
/// real work: every code path in `login_submit` goes through it.
fn verify_password_counted(
    argon2: &Argon2<'_>,
    password: &[u8],
    hash: &PasswordHash,
) -> Result<(), argon2::password_hash::Error> {
    ARGON2_VERIFICATIONS.with(|c| c.set(c.get() + 1));
    argon2.verify_password(password, hash)
}

/// Compute the dummy hash now so the first failed login does not also pay for
/// generating it. Call once at startup before serving requests.
pub fn init_login_timing() {
    let _ = dummy_password_hash();
}

/// Hash a plaintext password using Argon2id.
///
/// This is exposed so the server crate can seed users at startup.
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    use argon2::PasswordHasher;

    // Argon2 0.6 generates a fresh salt with the OS RNG and propagates RNG errors.
    let hash = Argon2::default().hash_password(password.as_bytes())?;
    Ok(hash.to_string())
}

/// Minimal HTML entity escaping to prevent XSS in server-injected content.
pub(crate) fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
