use actix::prelude::*;
use lru::LruCache;
use oauth2_events::{AuthEvent, EventBusHandle, EventEnvelope, EventSeverity, EventType};
use oauth2_observability::annotate_span_with_trace_ids;
use oauth2_ports::DynStorage;
use rand::{Rng, SeedableRng};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::Instrument;

use oauth2_core::{Client, ClientRegistration, OAuth2Error};

const CLIENT_CACHE_MAX_ENTRIES: usize = 10_000;
const CLIENT_CACHE_TTL_SECS: u64 = 300; // 5 minutes
#[cfg(feature = "redis-cache")]
const REDIS_CLIENT_PREFIX: &str = "oauth2:client:";

struct CachedClient {
    client: Client,
    inserted_at: Instant,
}

/// Optional Redis connection for L2 caching behind the in-process LRU.
#[cfg(feature = "redis-cache")]
type ClientRedisConn = Option<oauth2_observability::TracedRedis>;
#[cfg(not(feature = "redis-cache"))]
type ClientRedisConn = ();

pub struct ClientActor {
    db: DynStorage,
    event_bus: Option<EventBusHandle>,
    cache: LruCache<String, CachedClient>,
    cache_ttl: Duration,
    #[allow(dead_code)]
    redis: ClientRedisConn,
    /// Bumped by every invalidation. A lookup records the value before it
    /// reads storage and may only fill a cache while it is unchanged, so a
    /// read that began before a change can never re-cache the old record.
    epoch: Arc<AtomicU64>,
    /// Clients whose Redis entry could not be deleted. Redis is not read or
    /// written for them until a delete succeeds.
    #[cfg(feature = "redis-cache")]
    redis_dirty: Arc<RedisDirty>,
}

/// Set of client ids whose Redis entry is not known to be gone.
#[cfg(feature = "redis-cache")]
#[derive(Default)]
struct RedisDirty(std::sync::Mutex<std::collections::HashSet<String>>);

#[cfg(feature = "redis-cache")]
impl RedisDirty {
    fn mark(&self, client_id: &str) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(client_id.to_string());
    }
    fn clear(&self, client_id: &str) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(client_id);
    }
    fn contains(&self, client_id: &str) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(client_id)
    }
}

/// Delete the Redis entry, tracking failure in `dirty`.
#[cfg(feature = "redis-cache")]
async fn redis_delete(
    conn: &mut oauth2_observability::TracedRedis,
    dirty: &RedisDirty,
    client_id: &str,
) -> bool {
    let key = format!("{}{}", REDIS_CLIENT_PREFIX, client_id);
    match conn.del(&key).await {
        Ok(()) => {
            dirty.clear(client_id);
            true
        }
        Err(e) => {
            tracing::warn!(error = %e, "Failed to delete client from Redis cache; bypassing Redis for this client");
            dirty.mark(client_id);
            false
        }
    }
}

/// Whether Redis may be used for `client_id`. A client whose delete failed is
/// retried here and skipped until the delete goes through.
#[cfg(feature = "redis-cache")]
async fn redis_usable(
    conn: &mut oauth2_observability::TracedRedis,
    dirty: &RedisDirty,
    client_id: &str,
) -> bool {
    !dirty.contains(client_id) || redis_delete(conn, dirty, client_id).await
}

/// Read the client from Redis, if usable and present.
#[cfg(feature = "redis-cache")]
async fn redis_read(
    conn: &mut oauth2_observability::TracedRedis,
    dirty: &RedisDirty,
    client_id: &str,
) -> Option<Client> {
    if !redis_usable(conn, dirty, client_id).await {
        return None;
    }
    let key = format!("{}{}", REDIS_CLIENT_PREFIX, client_id);
    let json: Option<String> = conn.get(&key).await.ok().flatten();
    serde_json::from_str::<Client>(&json?).ok()
}

/// Write the client to Redis unless an invalidation happened since the
/// lookup began (`epoch` no longer equals `captured`). The epoch is checked
/// again after the write: an invalidation that deleted the key before our
/// SET landed bumped the epoch first, so we delete again.
#[cfg(feature = "redis-cache")]
async fn redis_fill(
    conn: &mut oauth2_observability::TracedRedis,
    dirty: &RedisDirty,
    epoch: &AtomicU64,
    captured: u64,
    client: &Client,
    ttl_secs: u64,
) {
    if epoch.load(Ordering::SeqCst) != captured
        || !redis_usable(conn, dirty, &client.client_id).await
    {
        return;
    }
    let key = format!("{}{}", REDIS_CLIENT_PREFIX, client.client_id);
    if let Ok(json) = serde_json::to_string(client) {
        let _: Result<(), _> = conn.set_ex(&key, json, ttl_secs).await;
    }
    if epoch.load(Ordering::SeqCst) != captured {
        redis_delete(conn, dirty, &client.client_id).await;
    }
}

impl ClientActor {
    pub fn new(db: DynStorage) -> Self {
        Self {
            db,
            event_bus: None,
            cache: LruCache::new(NonZeroUsize::new(CLIENT_CACHE_MAX_ENTRIES).expect("non-zero")),
            cache_ttl: Duration::from_secs(CLIENT_CACHE_TTL_SECS),
            redis: Default::default(),
            epoch: Arc::new(AtomicU64::new(0)),
            #[cfg(feature = "redis-cache")]
            redis_dirty: Default::default(),
        }
    }

    pub fn with_events(db: DynStorage, event_bus: EventBusHandle) -> Self {
        Self {
            db,
            event_bus: Some(event_bus),
            cache: LruCache::new(NonZeroUsize::new(CLIENT_CACHE_MAX_ENTRIES).expect("non-zero")),
            cache_ttl: Duration::from_secs(CLIENT_CACHE_TTL_SECS),
            redis: Default::default(),
            epoch: Arc::new(AtomicU64::new(0)),
            #[cfg(feature = "redis-cache")]
            redis_dirty: Default::default(),
        }
    }

    /// Attach a Redis connection manager for L2 caching. The handle is
    /// wrapped in [`oauth2_observability::TracedRedis`] so each Redis command
    /// emits an OTel-semconv `redis.command` child span.
    #[cfg(feature = "redis-cache")]
    pub fn with_redis(mut self, conn: oauth2_observability::TracedRedis) -> Self {
        self.redis = Some(conn);
        self
    }

    fn get_cached_client(&mut self, client_id: &str) -> Option<Client> {
        let ttl = self.cache_ttl;
        let entry = self.cache.get(client_id);
        match entry {
            Some(cached) if cached.inserted_at.elapsed() < ttl => Some(cached.client.clone()),
            Some(_) => {
                // Expired — evict eagerly.
                self.cache.pop(client_id);
                None
            }
            None => None,
        }
    }

    fn insert_cached_client(&mut self, client: Client) {
        // Callers pass records already in at-rest form (loaded from storage
        // or Redis) or protect them first. Never re-protect here: that would
        // turn rejected legacy values into valid verifiers.
        self.cache.put(
            client.client_id.clone(),
            CachedClient {
                client,
                inserted_at: Instant::now(),
            },
        );
    }
}

impl Actor for ClientActor {
    type Context = Context<Self>;
}

/// Drop every cached copy of a client (in-process entry and, when configured,
/// the Redis entry). Send this *after* the storage write that changed or
/// removed the client so a lookup in between cannot re-cache the old row.
#[derive(Message)]
#[rtype(result = "()")]
pub struct InvalidateClient {
    pub client_id: String,
}

impl Handler<InvalidateClient> for ClientActor {
    type Result = ResponseFuture<()>;

    fn handle(&mut self, msg: InvalidateClient, _: &mut Self::Context) -> Self::Result {
        // Bump first, then evict: fills that started earlier are now stale and
        // are refused, in the L1 handler and in `redis_fill`.
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.cache.pop(&msg.client_id);
        #[cfg(feature = "redis-cache")]
        let redis_conn = self.redis.clone();
        #[cfg(feature = "redis-cache")]
        let dirty = self.redis_dirty.clone();
        Box::pin(async move {
            #[cfg(feature = "redis-cache")]
            if let Some(mut conn) = redis_conn {
                redis_delete(&mut conn, &dirty, &msg.client_id).await;
            }
            #[cfg(not(feature = "redis-cache"))]
            let _ = msg;
        })
    }
}

#[derive(Message)]
#[rtype(result = "Result<Client, OAuth2Error>")]
pub struct RegisterClient {
    pub registration: ClientRegistration,
    pub span: tracing::Span,
}

/// Internal message to insert a client into the LRU cache from an async context.
#[derive(Message)]
#[rtype(result = "()")]
pub struct CacheClient {
    pub client: Client,
    /// Invalidation epoch observed before `client` was read from storage.
    pub epoch: u64,
}

impl Handler<CacheClient> for ClientActor {
    type Result = ();

    fn handle(&mut self, msg: CacheClient, _: &mut Self::Context) {
        if msg.epoch == self.epoch.load(Ordering::SeqCst) {
            self.insert_cached_client(msg.client);
        }
    }
}

impl Handler<RegisterClient> for ClientActor {
    type Result = ResponseFuture<Result<Client, OAuth2Error>>;

    fn handle(&mut self, msg: RegisterClient, ctx: &mut Self::Context) -> Self::Result {
        let db = self.db.clone();
        let event_bus = self.event_bus.clone();
        let self_addr = ctx.address();
        let epoch = self.epoch.load(Ordering::SeqCst);

        let parent_span = msg.span.clone();
        let actor_span = tracing::info_span!(
            parent: &parent_span,
            "actor.client.register",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            client_name = %msg.registration.client_name,
            scope = %msg.registration.scope
        );
        annotate_span_with_trace_ids(&actor_span);

        Box::pin(
            async move {
                // Generate client credentials.
                // Public clients (`token_endpoint_auth_method == "none"`) receive a
                // placeholder secret that is never checked; they authenticate via PKCE.
                let client_id = format!("client_{}", uuid::Uuid::new_v4());
                let is_public = msg.registration.token_endpoint_auth_method == "none";
                let client_secret = if is_public {
                    String::new()
                } else {
                    generate_secret()
                };

                let mut client = Client::new(
                    client_id.clone(),
                    client_secret,
                    msg.registration.redirect_uris,
                    msg.registration.grant_types,
                    msg.registration.scope.clone(),
                    msg.registration.client_name.clone(),
                );
                client.token_endpoint_auth_method =
                    msg.registration.token_endpoint_auth_method.clone();

                // RFC 7591 metadata fields
                if !msg.registration.response_types.is_empty() {
                    client.response_types =
                        serde_json::to_string(&msg.registration.response_types).unwrap_or_default();
                }
                if !msg.registration.contacts.is_empty() {
                    client.contacts =
                        serde_json::to_string(&msg.registration.contacts).unwrap_or_default();
                }
                if let Some(ref uri) = msg.registration.logo_uri {
                    client.logo_uri = uri.clone();
                }
                if let Some(ref uri) = msg.registration.client_uri {
                    client.client_uri = uri.clone();
                }
                if let Some(ref uri) = msg.registration.policy_uri {
                    client.policy_uri = uri.clone();
                }
                if let Some(ref uri) = msg.registration.tos_uri {
                    client.tos_uri = uri.clone();
                }
                if let Some(ref jwks_val) = msg.registration.jwks {
                    client.jwks = serde_json::to_string(jwks_val).unwrap_or_default();
                }
                if let Some(ref uri) = msg.registration.jwks_uri {
                    client.jwks_uri = uri.clone();
                }

                // OIDC logout metadata
                if let Some(ref uri) = msg.registration.backchannel_logout_uri {
                    client.backchannel_logout_uri = uri.clone();
                }
                if let Some(val) = msg.registration.backchannel_logout_session_required {
                    client.backchannel_logout_session_required = val;
                }
                if let Some(ref uri) = msg.registration.frontchannel_logout_uri {
                    client.frontchannel_logout_uri = uri.clone();
                }
                if let Some(val) = msg.registration.frontchannel_logout_session_required {
                    client.frontchannel_logout_session_required = val;
                }
                if let Some(ref uris) = msg.registration.post_logout_redirect_uris {
                    client.post_logout_redirect_uris =
                        serde_json::to_string(uris).unwrap_or_default();
                }
                // RFC 8705 §2.1.2: TLS client certificate subject DN
                client.tls_client_certificate_subject_dn = msg
                    .registration
                    .tls_client_certificate_subject_dn
                    .clone()
                    .unwrap_or_default();

                // Phase 7 (agent/A2A OAuth): actor allow-list. Only the admin
                // registration path (`register_client`) populates this field
                // on `msg.registration`; the public RFC 7591 dynamic
                // registration handler clears it before sending this message.
                if let Some(ref actors) = msg.registration.allowed_actors {
                    client.allowed_actors =
                        serde_json::to_string(actors).unwrap_or_else(|_| "[]".to_string());
                }

                // RFC 8705 §2.1.2 / RFC 7591 §2: workload-identity metadata.
                if let Some(ref san) = msg.registration.tls_client_auth_san {
                    client.tls_client_auth_san = san.clone();
                }
                if let Some(ref id) = msg.registration.software_id {
                    client.software_id = id.clone();
                }
                if let Some(ref version) = msg.registration.software_version {
                    client.software_version = version.clone();
                }

                // Generate a registration_access_token for RFC 7591 §3.2
                client.registration_access_token = generate_secret_of_length(48);

                db.save_client(&client).await?;

                // Send back to actor for LRU cache insertion. `client` still
                // holds the raw secret for the one-time response; cache only
                // the at-rest form.
                let _ = self_addr.try_send(CacheClient {
                    client: client.for_storage(),
                    epoch,
                });

                // Emit event
                if let Some(event_bus) = event_bus {
                    let event = AuthEvent::new(
                        EventType::ClientRegistered,
                        EventSeverity::Info,
                        None,
                        Some(client_id),
                    )
                    .with_metadata("client_name", msg.registration.client_name)
                    .with_metadata("scope", msg.registration.scope);

                    let envelope = EventEnvelope::from_current_span(event, "oauth2_server");
                    event_bus.publish_best_effort(envelope);
                }

                Ok(client)
            }
            .instrument(actor_span),
        )
    }
}

#[derive(Message)]
#[rtype(result = "Result<Client, OAuth2Error>")]
pub struct GetClient {
    pub client_id: String,
    pub span: tracing::Span,
}

impl Handler<GetClient> for ClientActor {
    type Result = ResponseFuture<Result<Client, OAuth2Error>>;

    fn handle(&mut self, msg: GetClient, ctx: &mut Self::Context) -> Self::Result {
        let db = self.db.clone();
        let requested_client_id = msg.client_id.clone();

        let parent_span = msg.span.clone();
        let actor_span = tracing::info_span!(
            parent: &parent_span,
            "actor.client.get",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            client_id = %msg.client_id
        );
        annotate_span_with_trace_ids(&actor_span);

        // Check the LRU cache synchronously before going async.
        let cached = self.get_cached_client(&requested_client_id);
        let self_addr = ctx.address();
        let epoch = self.epoch.load(Ordering::SeqCst);
        #[cfg(feature = "redis-cache")]
        let epoch_shared = self.epoch.clone();
        #[cfg(feature = "redis-cache")]
        let dirty = self.redis_dirty.clone();

        #[cfg(feature = "redis-cache")]
        let redis_conn = self.redis.clone();
        #[cfg(feature = "redis-cache")]
        let cache_ttl_secs = self.cache_ttl.as_secs().max(1);

        Box::pin(
            async move {
                if let Some(client) = cached {
                    tracing::debug!(cache = "hit", layer = "L1", "Client found in cache");
                    return Ok(client);
                }

                // L2: Check Redis cache.
                #[cfg(feature = "redis-cache")]
                if let Some(ref mut conn) = redis_conn.clone() {
                    if let Some(client) = redis_read(conn, &dirty, &requested_client_id).await {
                        tracing::debug!(cache = "hit", layer = "L2", "Client found in Redis cache");
                        let _ = self_addr.try_send(CacheClient {
                            client: client.clone(),
                            epoch,
                        });
                        return Ok(client);
                    }
                }

                let client = db
                    .get_client(&requested_client_id)
                    .await?
                    .ok_or_else(|| OAuth2Error::invalid_client("Client not found"))?;

                // Write to Redis L2.
                #[cfg(feature = "redis-cache")]
                if let Some(ref mut conn) = redis_conn.clone() {
                    redis_fill(conn, &dirty, &epoch_shared, epoch, &client, cache_ttl_secs).await;
                }

                let _ = self_addr.try_send(CacheClient {
                    client: client.clone(),
                    epoch,
                });

                Ok(client)
            }
            .instrument(actor_span),
        )
    }
}

#[derive(Message)]
#[rtype(result = "Result<bool, OAuth2Error>")]
pub struct ValidateClient {
    pub client_id: String,
    pub client_secret: String,
    pub span: tracing::Span,
}

impl Handler<ValidateClient> for ClientActor {
    type Result = ResponseFuture<Result<bool, OAuth2Error>>;

    fn handle(&mut self, msg: ValidateClient, ctx: &mut Self::Context) -> Self::Result {
        let db = self.db.clone();
        let event_bus = self.event_bus.clone();
        let requested_client_id = msg.client_id.clone();
        let presented_secret = msg.client_secret.clone();

        let parent_span = msg.span.clone();
        let actor_span = tracing::info_span!(
            parent: &parent_span,
            "actor.client.validate",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            client_id = %msg.client_id
        );
        annotate_span_with_trace_ids(&actor_span);

        // Check the LRU cache synchronously.
        let cached = self.get_cached_client(&requested_client_id);
        let self_addr = ctx.address();
        let epoch = self.epoch.load(Ordering::SeqCst);
        #[cfg(feature = "redis-cache")]
        let epoch_shared = self.epoch.clone();
        #[cfg(feature = "redis-cache")]
        let dirty = self.redis_dirty.clone();

        #[cfg(feature = "redis-cache")]
        let redis_conn = self.redis.clone();
        #[cfg(feature = "redis-cache")]
        let cache_ttl_secs = self.cache_ttl.as_secs().max(1);

        Box::pin(
            async move {
                let client = if let Some(client) = cached {
                    tracing::debug!(
                        cache = "hit",
                        layer = "L1",
                        "Client found in validation cache"
                    );
                    client
                } else {
                    // L2: Check Redis cache.
                    #[allow(unused_mut)]
                    let mut from_redis = None;
                    #[cfg(feature = "redis-cache")]
                    if let Some(ref mut conn) = redis_conn.clone() {
                        if let Some(client) = redis_read(conn, &dirty, &requested_client_id).await {
                            tracing::debug!(
                                cache = "hit",
                                layer = "L2",
                                "Client found in Redis validation cache"
                            );
                            let _ = self_addr.try_send(CacheClient {
                                client: client.clone(),
                                epoch,
                            });
                            from_redis = Some(client);
                        }
                    }

                    if let Some(client) = from_redis {
                        client
                    } else {
                        let fetched = db
                            .get_client(&requested_client_id)
                            .await?
                            .ok_or_else(|| OAuth2Error::invalid_client("Client not found"))?;

                        // Write to Redis L2.
                        #[cfg(feature = "redis-cache")]
                        if let Some(ref mut conn) = redis_conn.clone() {
                            redis_fill(
                                conn,
                                &dirty,
                                &epoch_shared,
                                epoch,
                                &fetched,
                                cache_ttl_secs,
                            )
                            .await;
                        }

                        let _ = self_addr.try_send(CacheClient {
                            client: fetched.clone(),
                            epoch,
                        });
                        fetched
                    }
                };

                // Use constant-time comparison to prevent timing attacks.
                // Stored v1 records are verified in constant time; legacy
                // plaintext and empty secrets never match.
                let secret_match = client.verify_secret(&presented_secret);

                // Emit event
                if let Some(event_bus) = event_bus {
                    let event = AuthEvent::new(
                        EventType::ClientValidated,
                        EventSeverity::Info,
                        None,
                        Some(requested_client_id),
                    )
                    .with_metadata("success", if secret_match { "true" } else { "false" });

                    let envelope = EventEnvelope::from_current_span(event, "oauth2_server");
                    event_bus.publish_best_effort(envelope);
                }

                Ok(secret_match)
            }
            .instrument(actor_span),
        )
    }
}

// ---------------------------------------------------------------------------
// UpdateClient — RFC 7592 client update
// ---------------------------------------------------------------------------

#[derive(Message)]
#[rtype(result = "Result<Client, OAuth2Error>")]
pub struct UpdateClient {
    pub client: Client,
    /// A freshly generated secret that must be persisted through the explicit
    /// rotation path (`set_client_secret`), because `update_client_metadata`
    /// deliberately never writes credential columns.
    pub new_client_secret: Option<String>,
    pub span: tracing::Span,
}

impl Handler<UpdateClient> for ClientActor {
    type Result = ResponseFuture<Result<Client, OAuth2Error>>;

    fn handle(&mut self, msg: UpdateClient, ctx: &mut Self::Context) -> Self::Result {
        let db = self.db.clone();
        let self_addr = ctx.address();
        let epoch_shared = self.epoch.clone();

        let parent_span = msg.span.clone();
        let actor_span = tracing::info_span!(
            parent: &parent_span,
            "actor.client.update",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            client_id = %msg.client.client_id
        );
        annotate_span_with_trace_ids(&actor_span);

        Box::pin(
            async move {
                // The caller's copy may come from the cache and be stale, so
                // the write leaves `client_secret` and `enabled` out of the
                // statement instead of copying them from an earlier read.
                db.update_client_metadata(&msg.client).await?;

                // A switch to a secret-based auth method with no existing
                // secret needs a fresh credential. `update_client_metadata`
                // deliberately never writes credential columns (so stale
                // snapshots cannot undo a rotation); persist this one via the
                // explicit rotation path, which protects it at rest.
                if let Some(secret) = msg.new_client_secret.as_deref() {
                    db.set_client_secret(&msg.client.client_id, secret).await?;
                }

                // Invalidate first: a lookup that read storage before this
                // write can no longer fill a stale verifier into the cache.
                self_addr
                    .send(InvalidateClient {
                        client_id: msg.client.client_id.clone(),
                    })
                    .await
                    .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?;

                // Cache the authoritative post-write record rather than the
                // caller's possibly stale snapshot; a read replica could still
                // hold a pre-rotation verifier.
                let epoch = epoch_shared.load(Ordering::SeqCst);
                if let Some(stored) = db.get_client_authoritative(&msg.client.client_id).await? {
                    let _ = self_addr.try_send(CacheClient {
                        client: stored,
                        epoch,
                    });
                }

                db.get_client(&msg.client.client_id)
                    .await?
                    .ok_or_else(|| OAuth2Error::invalid_client("Client not found"))
            }
            .instrument(actor_span),
        )
    }
}

// ---------------------------------------------------------------------------
// DeleteClient — RFC 7592 client deletion
// ---------------------------------------------------------------------------

#[derive(Message)]
#[rtype(result = "Result<(), OAuth2Error>")]
pub struct DeleteClient {
    pub client_id: String,
    pub span: tracing::Span,
}

impl Handler<DeleteClient> for ClientActor {
    type Result = ResponseFuture<Result<(), OAuth2Error>>;

    fn handle(&mut self, msg: DeleteClient, ctx: &mut Self::Context) -> Self::Result {
        let db = self.db.clone();
        let client_id = msg.client_id.clone();

        let parent_span = msg.span.clone();
        let actor_span = tracing::info_span!(
            parent: &parent_span,
            "actor.client.delete",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            client_id = %msg.client_id
        );
        annotate_span_with_trace_ids(&actor_span);

        let self_addr = ctx.address();

        Box::pin(
            async move {
                db.delete_client(&client_id).await?;
                self_addr
                    .send(InvalidateClient { client_id })
                    .await
                    .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))?;
                Ok(())
            }
            .instrument(actor_span),
        )
    }
}

// ---------------------------------------------------------------------------
// MaterializeCimdClient — persist a client described by a metadata document
// ---------------------------------------------------------------------------

/// Store (or refresh) the `clients` row for a client resolved from a Client ID
/// Metadata Document.
///
/// `tokens`, `authorization_codes` and `device_authorizations` all carry a
/// foreign key to `clients(client_id)`, so a CIMD client that exists only as a
/// fetched document cannot be granted anything. The document stays
/// authoritative — the row is rewritten whenever it drifts from the document —
/// and only a row this mechanism created itself (`cimd_managed`, no client
/// secret) is ever overwritten, so a metadata document can never take over a
/// client that was registered by an operator or through RFC 7591.
///
/// `max_clients` caps how many `cimd_managed` rows may exist. The `client_id`
/// is attacker-chosen, so a *new* row is refused once the registry is full;
/// refreshing rows that already exist keeps working.
#[derive(Message)]
#[rtype(result = "Result<(), OAuth2Error>")]
pub struct MaterializeCimdClient {
    pub client: Client,
    pub max_clients: usize,
    pub span: tracing::Span,
}

/// Compare the stored row against the document on the fields the document owns.
///
/// Deliberately excludes everything an operator controls (`enabled`,
/// `allowed_actors`, `dpop_nonce_required`, …) — those are not the document's
/// to change, so drift in them must not trigger a rewrite.
fn cimd_row_matches(stored: &Client, doc: &Client) -> bool {
    stored.redirect_uris == doc.redirect_uris
        && stored.grant_types == doc.grant_types
        && stored.scope == doc.scope
        && stored.name == doc.name
        && stored.token_endpoint_auth_method == doc.token_endpoint_auth_method
        && stored.response_types == doc.response_types
        && stored.jwks == doc.jwks
        && stored.jwks_uri == doc.jwks_uri
        && stored.client_uri == doc.client_uri
        && stored.logo_uri == doc.logo_uri
        && stored.cimd_managed
}

/// Carry operator-owned state from the stored row onto the document-derived
/// client, so refreshing from the document never reverts an operator decision.
fn preserve_operator_state(doc: &mut Client, existing: &Client) {
    doc.id = existing.id.clone();
    doc.enabled = existing.enabled;
    doc.allowed_actors = existing.allowed_actors.clone();
    doc.dpop_nonce_required = existing.dpop_nonce_required;
    doc.registration_access_token = existing.registration_access_token.clone();
    doc.require_state = existing.require_state;
    doc.allow_unsigned_request_object = existing.allow_unsigned_request_object;
    doc.tls_client_auth_san = existing.tls_client_auth_san.clone();
    doc.tls_client_certificate_subject_dn = existing.tls_client_certificate_subject_dn.clone();
    doc.software_id = existing.software_id.clone();
    doc.software_version = existing.software_version.clone();
}

impl Handler<MaterializeCimdClient> for ClientActor {
    type Result = ResponseFuture<Result<(), OAuth2Error>>;

    fn handle(&mut self, msg: MaterializeCimdClient, ctx: &mut Self::Context) -> Self::Result {
        // Steady state: the LRU already holds a row matching the document, so
        // no database round-trip happens on the hot path.
        if let Some(cached) = self.get_cached_client(&msg.client.client_id) {
            if cimd_row_matches(&cached, &msg.client) {
                return Box::pin(async { Ok(()) });
            }
        }

        let db = self.db.clone();
        let self_addr = ctx.address();
        let epoch = self.epoch.load(Ordering::SeqCst);

        let parent_span = msg.span.clone();
        let actor_span = tracing::info_span!(
            parent: &parent_span,
            "actor.client.materialize_cimd",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            client_id = %msg.client.client_id
        );
        annotate_span_with_trace_ids(&actor_span);

        let max_clients = msg.max_clients;

        Box::pin(
            async move {
                let mut client = msg.client;
                client.cimd_managed = true;

                match db.get_client(&client.client_id).await? {
                    Some(existing) => {
                        // A metadata document must never take over a client
                        // an operator (or dynamic registration) already put in
                        // the table — whether it holds a secret or is a public
                        // client whose `client_id` happens to be an https URL.
                        if !existing.client_secret.is_empty() || !existing.cimd_managed {
                            return Err(OAuth2Error::invalid_client(
                                "client_id is already registered",
                            ));
                        }
                        preserve_operator_state(&mut client, &existing);
                        if cimd_row_matches(&existing, &client) {
                            let _ = self_addr.try_send(CacheClient { client, epoch });
                            return Ok(());
                        }
                        db.update_client(&client).await?;
                    }
                    None => {
                        if max_clients > 0 && db.count_cimd_clients().await? >= max_clients as u64 {
                            tracing::warn!(
                                client_id = %client.client_id,
                                max_clients,
                                "CIMD client registry is full; refusing a new client"
                            );
                            return Err(OAuth2Error::invalid_client(
                                "client metadata registry is full",
                            ));
                        }
                        // A concurrent request may have inserted the same row
                        // between the lookup and here; that is the outcome we
                        // wanted, so adopt it instead of failing the request.
                        if let Err(e) = db.save_client(&client).await {
                            match db.get_client(&client.client_id).await? {
                                Some(existing) => {
                                    preserve_operator_state(&mut client, &existing);
                                }
                                None => return Err(e),
                            }
                        }
                    }
                }

                let _ = self_addr.try_send(CacheClient {
                    client: client.clone(),
                    epoch,
                });
                Ok(())
            }
            .instrument(actor_span),
        )
    }
}

fn generate_secret() -> String {
    generate_secret_of_length(32)
}

fn generate_secret_of_length(len: usize) -> String {
    let mut rng = rand::rngs::StdRng::from_os_rng();
    (0..len)
        .map(|_| {
            let idx = rng.random_range(0..62);
            match idx {
                0..=25 => (b'a' + idx) as char,
                26..=51 => (b'A' + (idx - 26)) as char,
                _ => (b'0' + (idx - 52)) as char,
            }
        })
        .collect()
}

#[test]
fn cimd_refresh_preserves_unsigned_request_object_policy() {
    let mut doc = Client::new(
        "https://client.example/metadata".into(),
        String::new(),
        vec![],
        vec!["authorization_code".into()],
        "read".into(),
        "client".into(),
    );
    doc.token_endpoint_auth_method = "none".into();
    doc.cimd_managed = true;
    let mut existing = doc.clone();
    existing.allow_unsigned_request_object = true;

    preserve_operator_state(&mut doc, &existing);
    assert!(doc.allow_unsigned_request_object);
}

#[cfg(all(test, feature = "redis-cache"))]
mod redis_dirty_tests {
    use super::RedisDirty;

    #[test]
    fn mark_then_clear_tracks_per_client() {
        let dirty = RedisDirty::default();
        assert!(!dirty.contains("a"));
        dirty.mark("a");
        assert!(dirty.contains("a"));
        assert!(!dirty.contains("b"));
        dirty.clear("a");
        assert!(!dirty.contains("a"));
    }
}
