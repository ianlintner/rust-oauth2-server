use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use actix::prelude::*;
use oauth2_events::{AuthEvent, EventBusHandle, EventEnvelope, EventSeverity, EventType};
use oauth2_observability::annotate_span_with_trace_ids;
use oauth2_ports::DynStorage;
use rand::{Rng, SeedableRng};
use tracing::Instrument;
use uuid::Uuid;

use oauth2_core::{AuthorizationCode, OAuth2Error};

/// PAR (RFC 9126) request store entry.
#[derive(Debug, Clone)]
pub struct PAREntry {
    pub client_id: String,
    pub params: std::collections::HashMap<String, String>,
    pub created_at: DateTime<Utc>,
}

pub struct AuthActor {
    db: DynStorage,
    event_bus: Option<EventBusHandle>,
    /// RFC 9126: in-memory store of pushed authorization requests.
    /// Key = `request_uri` (urn:ietf:params:oauth:request-uri:{uuid}).
    par_store: Arc<Mutex<HashMap<String, PAREntry>>>,
    /// Authorization code lifetime in seconds (RFC 6749 §4.1.2 / RFC 9700 §2.1.5).
    auth_code_ttl_secs: i64,
}

/// Default authorization code lifetime: 10 minutes (RFC 6749 §4.1.2 max).
const DEFAULT_AUTH_CODE_TTL_SECS: i64 = 600;

impl AuthActor {
    pub fn new(db: DynStorage) -> Self {
        Self {
            db,
            event_bus: None,
            par_store: Arc::new(Mutex::new(HashMap::new())),
            auth_code_ttl_secs: DEFAULT_AUTH_CODE_TTL_SECS,
        }
    }

    pub fn with_events(db: DynStorage, event_bus: EventBusHandle) -> Self {
        Self {
            db,
            event_bus: Some(event_bus),
            par_store: Arc::new(Mutex::new(HashMap::new())),
            auth_code_ttl_secs: DEFAULT_AUTH_CODE_TTL_SECS,
        }
    }

    /// Configure the authorization-code lifetime. Values > 600 are clamped
    /// to the RFC 6749 §4.1.2 maximum inside `AuthorizationCode::new_with_ttl`.
    pub fn with_auth_code_ttl(mut self, ttl_secs: i64) -> Self {
        self.auth_code_ttl_secs = ttl_secs;
        self
    }

    /// PAR TTL: pushed requests expire after 60 seconds (RFC 9126 §2.2).
    const PAR_TTL_SECS: u64 = 60;
}

impl Actor for AuthActor {
    type Context = Context<Self>;
}

#[derive(Message)]
#[rtype(result = "Result<AuthorizationCode, OAuth2Error>")]
pub struct CreateAuthorizationCode {
    pub client_id: String,
    pub user_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    /// RFC 8707: resource indicator URI (optional).
    pub resource: Option<String>,
    /// RFC 9396: Rich Authorization Request details (JSON string).
    pub authorization_details: Option<String>,
    /// OIDC Core §5.5: JSON-encoded claims request parameter.
    pub claims_request: Option<String>,
    /// `draft-oauth-ai-agents-on-behalf-of-user`: client_id of the agent the
    /// user consented to act on their behalf. The token endpoint requires a
    /// matching `actor_token` before it will honour the code.
    pub requested_actor: Option<String>,
    /// OIDC Back-Channel Logout 1.0 §2.2: browser session id (`sid`) the code
    /// was issued in — copied onto the ID token at redemption.
    pub sid: Option<String>,
    /// OIDC Core §3.1.2.1: session authentication time (unix seconds),
    /// copied onto the ID token at hybrid minting and at code redemption.
    pub auth_time: Option<i64>,
    pub span: tracing::Span,
}

/// RFC 9126: store a pushed authorization request.
#[derive(Message)]
#[rtype(result = "Result<String, OAuth2Error>")]
pub struct StorePARRequest {
    pub client_id: String,
    pub params: std::collections::HashMap<String, String>,
}

/// RFC 9126: retrieve a pushed authorization request by request_uri.
#[derive(Message)]
#[rtype(result = "Option<PAREntry>")]
pub struct GetPARRequest {
    pub request_uri: String,
}

impl Handler<CreateAuthorizationCode> for AuthActor {
    type Result = ResponseFuture<Result<AuthorizationCode, OAuth2Error>>;

    fn handle(&mut self, msg: CreateAuthorizationCode, _: &mut Self::Context) -> Self::Result {
        let db = self.db.clone();
        let event_bus = self.event_bus.clone();
        let auth_code_ttl_secs = self.auth_code_ttl_secs;

        let parent_span = msg.span.clone();
        let actor_span = tracing::info_span!(
            parent: &parent_span,
            "actor.auth.create_authorization_code",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            client_id = %msg.client_id,
            user_id = %msg.user_id
        );
        annotate_span_with_trace_ids(&actor_span);

        Box::pin(
            async move {
                let code = generate_code();
                let mut auth_code = AuthorizationCode::new_with_ttl(
                    code,
                    msg.client_id.clone(),
                    msg.user_id.clone(),
                    msg.redirect_uri.clone(),
                    msg.scope.clone(),
                    msg.code_challenge,
                    msg.code_challenge_method,
                    msg.nonce,
                    msg.resource,
                    msg.authorization_details,
                    msg.claims_request,
                    auth_code_ttl_secs,
                );
                auth_code.requested_actor = msg.requested_actor;
                auth_code.sid = msg.sid;
                auth_code.auth_time = msg.auth_time;

                db.save_authorization_code(&auth_code).await?;

                // Emit event
                if let Some(event_bus) = event_bus {
                    let event = AuthEvent::new(
                        EventType::AuthorizationCodeCreated,
                        EventSeverity::Info,
                        Some(msg.user_id.clone()),
                        Some(msg.client_id.clone()),
                    )
                    .with_metadata("scope", msg.scope)
                    .with_metadata("redirect_uri", msg.redirect_uri);

                    let envelope = EventEnvelope::from_current_span(event, "oauth2_server");
                    event_bus.publish_best_effort(envelope);
                }

                Ok(auth_code)
            }
            .instrument(actor_span),
        )
    }
}

#[derive(Message)]
#[rtype(result = "Result<AuthorizationCode, OAuth2Error>")]
pub struct ValidateAuthorizationCode {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub span: tracing::Span,
}

#[derive(Message)]
#[rtype(result = "Result<bool, OAuth2Error>")]
pub struct MarkAuthorizationCodeUsed {
    pub code: String,
    /// Optional user/client IDs carried from the preceding ValidateAuthorizationCode
    /// call so we can emit a rich event without re-fetching from the database.
    pub user_id: Option<String>,
    pub client_id: Option<String>,
    pub span: tracing::Span,
}

/// RFC 9700 §2.1.5: fetch an authorization code by its value WITHOUT
/// enforcing `is_valid()`. Used by the replay-detection path in the
/// token handler to recover the stored `token_family` so the entire
/// token lineage can be cascade-revoked.
#[derive(Message)]
#[rtype(result = "Result<Option<AuthorizationCode>, OAuth2Error>")]
pub struct LookupAuthorizationCode {
    pub code: String,
    pub span: tracing::Span,
}

impl Handler<LookupAuthorizationCode> for AuthActor {
    type Result = ResponseFuture<Result<Option<AuthorizationCode>, OAuth2Error>>;

    fn handle(&mut self, msg: LookupAuthorizationCode, _: &mut Self::Context) -> Self::Result {
        let db = self.db.clone();
        let code_prefix = msg.code.chars().take(12).collect::<String>();
        let actor_span = tracing::info_span!(
            parent: &msg.span,
            "actor.auth.lookup_authorization_code",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            code_prefix = %code_prefix,
            code_len = msg.code.len()
        );
        annotate_span_with_trace_ids(&actor_span);

        Box::pin(async move { db.get_authorization_code(&msg.code).await }.instrument(actor_span))
    }
}

impl Handler<ValidateAuthorizationCode> for AuthActor {
    type Result = ResponseFuture<Result<AuthorizationCode, OAuth2Error>>;

    fn handle(&mut self, msg: ValidateAuthorizationCode, _: &mut Self::Context) -> Self::Result {
        let db = self.db.clone();
        let event_bus = self.event_bus.clone();

        let parent_span = msg.span.clone();
        let code_prefix = msg.code.chars().take(12).collect::<String>();
        let actor_span = tracing::info_span!(
            parent: &parent_span,
            "actor.auth.validate_authorization_code",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            client_id = %msg.client_id,
            code_prefix = %code_prefix,
            code_len = msg.code.len()
        );
        annotate_span_with_trace_ids(&actor_span);

        Box::pin(
            async move {
                let auth_code = db
                    .get_authorization_code(&msg.code)
                    .await?
                    .ok_or_else(|| OAuth2Error::invalid_grant("Authorization code not found"))?;

                if !auth_code.is_valid() {
                    // Emit expired event
                    if let Some(event_bus) = &event_bus {
                        let event = AuthEvent::new(
                            EventType::AuthorizationCodeExpired,
                            EventSeverity::Warning,
                            Some(auth_code.user_id.clone()),
                            Some(auth_code.client_id.clone()),
                        );
                        let envelope = EventEnvelope::from_current_span(event, "oauth2_server");
                        event_bus.publish_best_effort(envelope);
                    }

                    return Err(OAuth2Error::invalid_grant(
                        "Authorization code is expired or used",
                    ));
                }

                if auth_code.client_id != msg.client_id {
                    return Err(OAuth2Error::invalid_grant("Client ID mismatch"));
                }

                // OAuth 2.1 removes redirect_uri from the authorization_code token request.
                // For backward compatibility (OAuth 2.0 clients), we still accept it and
                // enforce it when provided.
                if let Some(redirect_uri) = msg.redirect_uri {
                    if auth_code.redirect_uri != redirect_uri {
                        return Err(OAuth2Error::invalid_grant("Redirect URI mismatch"));
                    }
                }

                // Validate PKCE if present
                if let Some(challenge) = &auth_code.code_challenge {
                    let verifier = msg
                        .code_verifier
                        .ok_or_else(|| OAuth2Error::invalid_grant("Code verifier required"))?;

                    let method = auth_code.code_challenge_method.as_deref().unwrap_or("S256");
                    if !validate_pkce(challenge, &verifier, method) {
                        return Err(OAuth2Error::invalid_grant("Invalid code verifier"));
                    }
                }

                Ok(auth_code)
            }
            .instrument(actor_span),
        )
    }
}

impl Handler<MarkAuthorizationCodeUsed> for AuthActor {
    type Result = ResponseFuture<Result<bool, OAuth2Error>>;

    fn handle(&mut self, msg: MarkAuthorizationCodeUsed, _: &mut Self::Context) -> Self::Result {
        let db = self.db.clone();
        let event_bus = self.event_bus.clone();

        let parent_span = msg.span.clone();
        let code_prefix = msg.code.chars().take(12).collect::<String>();
        let actor_span = tracing::info_span!(
            parent: &parent_span,
            "actor.auth.mark_authorization_code_used",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            code_prefix = %code_prefix,
            code_len = msg.code.len()
        );
        annotate_span_with_trace_ids(&actor_span);

        Box::pin(
            async move {
                // The authorization code was already fetched and validated by
                // ValidateAuthorizationCode, so we skip the redundant DB lookup
                // and go straight to marking it used.
                // Atomic conditional write: only one concurrent caller wins.
                if !db.mark_authorization_code_used(&msg.code).await? {
                    return Ok(false);
                }

                // Emit validated/consumed event using the IDs carried in the message.
                if let Some(event_bus) = event_bus {
                    let event = AuthEvent::new(
                        EventType::AuthorizationCodeValidated,
                        EventSeverity::Info,
                        msg.user_id,
                        msg.client_id,
                    );
                    let envelope = EventEnvelope::from_current_span(event, "oauth2_server");
                    event_bus.publish_best_effort(envelope);
                }

                Ok(true)
            }
            .instrument(actor_span),
        )
    }
}

impl Handler<StorePARRequest> for AuthActor {
    type Result = Result<String, OAuth2Error>;

    fn handle(&mut self, msg: StorePARRequest, _: &mut Self::Context) -> Self::Result {
        let request_uri = format!("urn:ietf:params:oauth:request-uri:{}", Uuid::new_v4());
        let entry = PAREntry {
            client_id: msg.client_id,
            params: msg.params,
            created_at: oauth2_core::clock::now(),
        };
        let mut store = self.par_store.lock().unwrap();
        // Evict expired entries on each store operation.
        let ttl = Self::PAR_TTL_SECS;
        store.retain(|_, v| (oauth2_core::clock::now() - v.created_at).num_seconds() < ttl as i64);
        store.insert(request_uri.clone(), entry);
        Ok(request_uri)
    }
}

impl Handler<GetPARRequest> for AuthActor {
    type Result = Option<PAREntry>;

    fn handle(&mut self, msg: GetPARRequest, _: &mut Self::Context) -> Self::Result {
        let mut store = self.par_store.lock().unwrap();
        let ttl = Self::PAR_TTL_SECS;
        store.retain(|_, v| (oauth2_core::clock::now() - v.created_at).num_seconds() < ttl as i64);
        store.remove(&msg.request_uri)
    }
}

fn generate_code() -> String {
    let mut rng = rand::rngs::StdRng::from_os_rng();
    let code: String = (0..32)
        .map(|_| {
            let idx = rng.random_range(0..62);
            match idx {
                0..=25 => (b'a' + idx) as char,
                26..=51 => (b'A' + (idx - 26)) as char,
                _ => (b'0' + (idx - 52)) as char,
            }
        })
        .collect();
    code
}

fn validate_pkce(challenge: &str, verifier: &str, method: &str) -> bool {
    // RFC 7636: code_verifier length MUST be between 43 and 128 characters.
    // We validate this early so short verifiers can't be used to weaken PKCE.
    if verifier.len() < 43 || verifier.len() > 128 {
        return false;
    }

    match method {
        // Only S256 is supported (OAuth 2.0 Security BCP guidance).
        "S256" => {
            use base64::{engine::general_purpose, Engine as _};
            use sha2::{Digest, Sha256};

            let mut hasher = Sha256::new();
            hasher.update(verifier.as_bytes());
            let result = hasher.finalize();
            let encoded = general_purpose::URL_SAFE_NO_PAD.encode(result);
            challenge == encoded
        }
        _ => false,
    }
}
