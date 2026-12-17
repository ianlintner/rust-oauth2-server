//! Storage format v1: credentials are persisted as verifiers, not raw values.
//! Synthetic, ephemeral records only.

#[cfg(feature = "redis-cache")]
mod fake_redis;

use oauth2_core::at_rest::{self, BEARER_PREFIX, CLIENT_SECRET_PREFIX};
use oauth2_core::{AuthorizationCode, Client, DeviceAuthorization, Token};
use oauth2_ports::DynStorage;
use sqlx::Row;

async fn setup() -> (DynStorage, sqlx::SqlitePool, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}?mode=rwc", dir.path().join("t.db").display());
    let storage = oauth2_storage_factory::create_storage(&url).await.unwrap();
    storage.init().await.unwrap();
    let raw = sqlx::SqlitePool::connect(&url).await.unwrap();
    (storage, raw, dir)
}

fn client(id: &str, secret: &str) -> Client {
    Client::new(
        id.to_string(),
        secret.to_string(),
        vec!["https://example.test/cb".to_string()],
        vec!["authorization_code".to_string()],
        "read".to_string(),
        format!("synthetic {id}"),
    )
}

async fn column(raw: &sqlx::SqlitePool, sql: &str) -> Vec<String> {
    sqlx::query(sql)
        .fetch_all(raw)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<String, _>(0))
        .collect()
}

#[actix_web::test]
async fn client_secret_is_stored_as_record_and_verifies() {
    let (storage, raw, _d) = setup().await;
    let mut c = client("c-hash", "synthetic-secret-value");
    c.registration_access_token = "synthetic-reg-token".to_string();
    storage.save_client(&c).await.unwrap();

    let secrets = column(&raw, "SELECT client_secret FROM clients").await;
    assert!(secrets[0].starts_with(CLIENT_SECRET_PREFIX));
    assert!(!secrets[0].contains("synthetic-secret-value"));
    let regs = column(&raw, "SELECT registration_access_token FROM clients").await;
    assert!(regs[0].starts_with(BEARER_PREFIX));
    assert!(!regs[0].contains("synthetic-reg-token"));

    let got = storage.get_client("c-hash").await.unwrap().unwrap();
    assert!(got.verify_secret("synthetic-secret-value"));
    assert!(!got.verify_secret("wrong"));
    // Re-saving a client read back from storage does not double-protect.
    storage.update_client(&got).await.unwrap();
    let got2 = storage.get_client("c-hash").await.unwrap().unwrap();
    assert!(got2.verify_secret("synthetic-secret-value"));
    assert!(at_rest::verify_bearer(
        "synthetic-reg-token",
        &got2.registration_access_token
    ));
}

#[actix_web::test]
async fn client_secret_rotation_replaces_verifier() {
    let (storage, raw, _d) = setup().await;
    storage
        .save_client(&client("c-rot", "old-secret"))
        .await
        .unwrap();
    storage
        .set_client_secret("c-rot", "new-secret")
        .await
        .unwrap();
    let got = storage.get_client("c-rot").await.unwrap().unwrap();
    assert!(got.verify_secret("new-secret"));
    assert!(!got.verify_secret("old-secret"));
    let secrets = column(&raw, "SELECT client_secret FROM clients").await;
    assert!(!secrets[0].contains("new-secret"));
}

#[actix_web::test]
async fn tokens_are_stored_hashed_and_lookups_use_raw_values() {
    let (storage, raw, _d) = setup().await;
    storage.save_client(&client("c1", "s")).await.unwrap();
    let t = Token::new(
        "synthetic-access".to_string(),
        Some("synthetic-refresh".to_string()),
        "c1".to_string(),
        None,
        "read".to_string(),
        3600,
        Some("fam".to_string()),
    );
    storage.save_token(&t).await.unwrap();

    let a = column(&raw, "SELECT access_token FROM tokens").await;
    let r = column(&raw, "SELECT refresh_token FROM tokens").await;
    assert!(a[0].starts_with(BEARER_PREFIX) && !a[0].contains("synthetic"));
    assert!(r[0].starts_with(BEARER_PREFIX) && !r[0].contains("synthetic"));

    let by_access = storage
        .get_token_by_access_token("synthetic-access")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_access.access_token, "synthetic-access");
    let by_refresh = storage
        .get_token_by_refresh_token("synthetic-refresh")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_refresh.id, t.id);

    // The stored verifier is not itself a credential.
    assert!(storage
        .get_token_by_access_token(&a[0])
        .await
        .unwrap()
        .is_none());
    assert!(storage
        .get_token_by_refresh_token(&r[0])
        .await
        .unwrap()
        .is_none());
}

#[actix_web::test]
async fn token_revocation_by_raw_value_hits_both_credentials() {
    let (storage, _raw, _d) = setup().await;
    storage.save_client(&client("c1", "s")).await.unwrap();
    let t = Token::new(
        "acc-rev".to_string(),
        Some("ref-rev".to_string()),
        "c1".to_string(),
        None,
        "read".to_string(),
        3600,
        None,
    );
    storage.save_token(&t).await.unwrap();
    storage.revoke_token("ref-rev").await.unwrap();
    let got = storage
        .get_token_by_access_token("acc-rev")
        .await
        .unwrap()
        .unwrap();
    assert!(got.revoked);
}

#[actix_web::test]
async fn legacy_plaintext_rows_are_not_accepted() {
    let (storage, raw, _d) = setup().await;
    // Simulate a pre-cutover row written directly (synthetic).
    storage.save_client(&client("c-legacy", "x")).await.unwrap();
    sqlx::query("UPDATE clients SET client_secret = 'legacy-plain' WHERE client_id = 'c-legacy'")
        .execute(&raw)
        .await
        .unwrap();
    let got = storage.get_client("c-legacy").await.unwrap().unwrap();
    assert!(!got.verify_secret("legacy-plain"));
    assert!(got.symmetric_key().is_none());

    let t = Token::new(
        "a".into(),
        Some("r".into()),
        "c-legacy".into(),
        None,
        "s".into(),
        60,
        None,
    );
    storage.save_token(&t).await.unwrap();
    sqlx::query("UPDATE tokens SET access_token = 'legacy-raw-access'")
        .execute(&raw)
        .await
        .unwrap();
    assert!(storage
        .get_token_by_access_token("legacy-raw-access")
        .await
        .unwrap()
        .is_none());
}

#[actix_web::test]
async fn authorization_and_device_codes_are_hashed() {
    let (storage, raw, _d) = setup().await;
    storage.save_client(&client("c1", "s")).await.unwrap();
    let user = oauth2_core::User::new("u1".into(), "$argon2id$x".into(), "u1@test.example".into());
    storage.save_user(&user).await.unwrap();
    let code = AuthorizationCode::new(
        "synthetic-code".into(),
        "c1".into(),
        user.id.clone(),
        "https://example.test/cb".into(),
        "read".into(),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    storage.save_authorization_code(&code).await.unwrap();
    let stored = column(&raw, "SELECT code FROM authorization_codes").await;
    assert!(stored[0].starts_with(BEARER_PREFIX) && !stored[0].contains("synthetic"));
    let got = storage
        .get_authorization_code("synthetic-code")
        .await
        .unwrap()
        .unwrap();
    assert!(!got.used);
    storage
        .mark_authorization_code_used("synthetic-code")
        .await
        .unwrap();
    assert!(
        storage
            .get_authorization_code("synthetic-code")
            .await
            .unwrap()
            .unwrap()
            .used
    );
    assert!(storage
        .get_authorization_code(&stored[0])
        .await
        .unwrap()
        .is_none());

    let dev = DeviceAuthorization::new(
        "synthetic-device".into(),
        "ABCD-EFGH".into(),
        "c1".into(),
        "read".into(),
        600,
        5,
    );
    storage.save_device_authorization(&dev).await.unwrap();
    let stored = column(&raw, "SELECT device_code FROM device_authorizations").await;
    assert!(stored[0].starts_with(BEARER_PREFIX) && !stored[0].contains("synthetic"));
    assert!(storage
        .get_device_authorization_by_device_code("synthetic-device")
        .await
        .unwrap()
        .is_some());
    storage
        .mark_device_authorization_used("synthetic-device")
        .await
        .unwrap();
    assert!(
        storage
            .get_device_authorization_by_device_code("synthetic-device")
            .await
            .unwrap()
            .unwrap()
            .used
    );
}

#[test]
fn symmetric_key_material_is_sealed_and_recoverable_only_with_key() {
    at_rest::init_at_rest_key("synthetic-server-key");
    let rec = at_rest::seal_client_secret("synthetic-hmac-secret");
    assert!(!rec.contains("synthetic-hmac-secret"));
    assert!(at_rest::verify_client_secret("synthetic-hmac-secret", &rec));
    // Only assert recovery if this process owns the key (first init wins).
    if let Some(k) = oauth2_core::at_rest::client_secret_key(&rec) {
        assert_eq!(k, b"synthetic-hmac-secret");
    }
}

#[actix_web::test]
async fn refresh_rotation_evicts_warm_validation_cache() {
    use actix::Actor;
    use oauth2_actix::actors::token_actor::{RevokeToken, TokenActor, ValidateToken};

    let (storage, _raw, _d) = setup().await;
    storage.save_client(&client("c1", "s")).await.unwrap();
    let t = Token::new(
        "warm-access".to_string(),
        Some("warm-refresh".to_string()),
        "c1".to_string(),
        None,
        "read".to_string(),
        3600,
        None,
    );
    storage.save_token(&t).await.unwrap();
    let actor = TokenActor::new(
        storage.clone(),
        "synthetic-jwt-secret".into(),
        "http://localhost".into(),
    )
    .start();

    let validate = |raw: &str| ValidateToken {
        token: raw.to_string(),
        span: tracing::Span::none(),
    };
    // Warm the L1 cache with the raw access token.
    assert!(actor.send(validate("warm-access")).await.unwrap().is_ok());

    // Rotation path: the old token is loaded from storage (access token is a
    // verifier there) and revoked by that value.
    let old = storage
        .get_token_by_refresh_token("warm-refresh")
        .await
        .unwrap()
        .unwrap();
    assert!(at_rest::is_bearer_verifier(&old.access_token));
    actor
        .send(RevokeToken {
            token: old.access_token.clone(),
            span: tracing::Span::none(),
        })
        .await
        .unwrap()
        .unwrap();

    // Immediately invalid, not after cache TTL.
    let res = actor.send(validate("warm-access")).await.unwrap();
    assert!(res.map(|t| t.revoked).unwrap_or(true));
}

/// A stored verifier (`h1$…`) must never be accepted as a bearer, even when
/// the legitimate raw token has warmed the L1/L2 cache. Read/insert keys hash
/// unconditionally; only eviction maps a verifier back to the raw token's key.
#[actix_web::test]
async fn stored_verifier_is_not_accepted_as_bearer_when_cache_is_warm() {
    use actix::Actor;
    use oauth2_actix::actors::token_actor::{TokenActor, ValidateToken};

    let (storage, _raw, _d) = setup().await;
    storage.save_client(&client("c1", "s")).await.unwrap();
    let t = Token::new(
        "verifier-access".to_string(),
        Some("verifier-refresh".to_string()),
        "c1".to_string(),
        None,
        "read".to_string(),
        3600,
        None,
    );
    storage.save_token(&t).await.unwrap();
    let actor = TokenActor::new(
        storage.clone(),
        "synthetic-jwt-secret".into(),
        "http://localhost".into(),
    )
    .start();

    let validate = |raw: &str| ValidateToken {
        token: raw.to_string(),
        span: tracing::Span::none(),
    };

    // Read the verifier the way the database stores it.
    let stored = storage
        .get_token_by_refresh_token("verifier-refresh")
        .await
        .unwrap()
        .unwrap();
    let verifier = stored.access_token.clone();
    assert!(at_rest::is_bearer_verifier(&verifier));
    assert_ne!(verifier, "verifier-access");

    // Cold: the verifier is not a credential.
    assert!(actor.send(validate(&verifier)).await.unwrap().is_err());

    // Warm both caches with the legitimate raw token.
    assert!(actor
        .send(validate("verifier-access"))
        .await
        .unwrap()
        .is_ok());
    // Let the cache-insert message (sent back to the actor) land.
    let _ = actor.send(validate("verifier-access")).await.unwrap();

    // Warm: presenting the stored verifier must still fail.
    let res = actor.send(validate(&verifier)).await.unwrap();
    assert!(
        res.is_err(),
        "stored verifier was accepted as a bearer while the cache was warm"
    );
}

#[actix_web::test]
async fn legacy_client_secret_and_marker_stay_rejected_after_cache_warming() {
    use actix::Actor;
    use oauth2_actix::actors::{ClientActor, GetClient, ValidateClient};

    let (storage, raw, _d) = setup().await;
    storage.save_client(&client("c-warm", "x")).await.unwrap();
    storage.save_client(&client("c-mark", "x")).await.unwrap();
    sqlx::query("UPDATE clients SET client_secret = 'legacy-plain' WHERE client_id = 'c-warm'")
        .execute(&raw)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE clients SET client_secret = 'legacy-invalidated' WHERE client_id = 'c-mark'",
    )
    .execute(&raw)
    .await
    .unwrap();

    let actor = ClientActor::new(storage).start();
    for (id, presented) in [("c-warm", "legacy-plain"), ("c-mark", "legacy-invalidated")] {
        // Run twice so the second pass is served from the warm cache.
        for _ in 0..2 {
            let fetched = actor
                .send(GetClient {
                    client_id: id.to_string(),
                    span: tracing::Span::none(),
                })
                .await
                .unwrap()
                .unwrap();
            assert!(!fetched.verify_secret(presented), "{id} verifies via cache");
            let valid = actor
                .send(ValidateClient {
                    client_id: id.to_string(),
                    client_secret: presented.to_string(),
                    span: tracing::Span::none(),
                })
                .await
                .unwrap();
            assert!(!matches!(valid, Ok(true)), "{id} accepted after warming");
        }
    }
}

#[test]
fn cutover_marker_is_never_sealed_into_a_secret() {
    let m = at_rest::LEGACY_INVALIDATED_MARKER;
    assert_eq!(at_rest::protect_client_secret(m), m);
    assert!(!at_rest::verify_client_secret(m, m));
}

#[actix_web::test]
async fn metadata_update_never_seals_legacy_client_credentials() {
    let (storage, raw, _d) = setup().await;
    storage
        .save_client(&client("c-legacy-upd", "synthetic-new"))
        .await
        .unwrap();
    // Simulate a pre-cutover row: unprefixed secret and registration token.
    sqlx::query(
        "UPDATE clients SET client_secret = 'legacy-plain', \
         registration_access_token = 'legacy-reg' WHERE client_id = 'c-legacy-upd'",
    )
    .execute(&raw)
    .await
    .unwrap();

    let mut got = storage.get_client("c-legacy-upd").await.unwrap().unwrap();
    assert!(!got.verify_secret("legacy-plain"));
    got.name = "renamed".to_string();
    storage.update_client(&got).await.unwrap();

    let after = storage.get_client("c-legacy-upd").await.unwrap().unwrap();
    assert_eq!(after.name, "renamed");
    assert!(!after.verify_secret("legacy-plain"));
    assert!(!after.verify_secret(at_rest::LEGACY_INVALIDATED_MARKER));
    assert!(!at_rest::verify_bearer(
        "legacy-reg",
        &after.registration_access_token
    ));
    assert!(!after.registration_access_token.starts_with(BEARER_PREFIX));

    // Explicit rotation still works after an update.
    storage
        .set_client_secret("c-legacy-upd", "rotated")
        .await
        .unwrap();
    let rotated = storage.get_client("c-legacy-upd").await.unwrap().unwrap();
    assert!(rotated.verify_secret("rotated"));
}

#[actix_web::test]
async fn stale_metadata_update_does_not_undo_secret_rotation() {
    let (storage, _raw, _d) = setup().await;
    storage
        .save_client(&client("c-stale-upd", "synthetic-old"))
        .await
        .unwrap();

    // Snapshot read before the rotation.
    let mut snapshot = storage.get_client("c-stale-upd").await.unwrap().unwrap();
    assert!(snapshot.verify_secret("synthetic-old"));

    storage
        .set_client_secret("c-stale-upd", "synthetic-rotated")
        .await
        .unwrap();

    snapshot.name = "renamed-from-stale-snapshot".to_string();
    storage.update_client(&snapshot).await.unwrap();

    let after = storage.get_client("c-stale-upd").await.unwrap().unwrap();
    assert_eq!(after.name, "renamed-from-stale-snapshot");
    assert!(after.verify_secret("synthetic-rotated"));
    assert!(!after.verify_secret("synthetic-old"));
}

#[actix_web::test]
async fn update_client_cache_ignores_lagging_read_replica_after_rotation() {
    use actix::Actor;
    use oauth2_actix::actors::{ClientActor, UpdateClient, ValidateClient};
    use oauth2_ports::Storage;
    use oauth2_storage_sqlx::{PoolConfig, SqlxStorage};
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let primary = dir.path().join("primary.db");
    let replica = dir.path().join("replica.db");
    let url = |p: &std::path::Path| format!("sqlite:{}?mode=rwc", p.display());

    // Seed the primary, then freeze a copy as the "lagging replica".
    let seed = SqlxStorage::new(&url(&primary)).await.unwrap();
    seed.init().await.unwrap();
    seed.save_client(&client("c-lag", "synthetic-old"))
        .await
        .unwrap();
    drop(seed);
    std::fs::copy(&primary, &replica).unwrap();

    let storage: DynStorage = Arc::new(
        SqlxStorage::with_read_replica(&url(&primary), &url(&replica), PoolConfig::default())
            .await
            .unwrap(),
    );

    // Rotate on the primary only. The replica still holds the old verifier.
    storage
        .set_client_secret("c-lag", "synthetic-rotated")
        .await
        .unwrap();
    let via_replica = storage.get_client("c-lag").await.unwrap().unwrap();
    assert!(
        via_replica.verify_secret("synthetic-old"),
        "test setup: replica must be stale"
    );

    // Metadata update through the actor refreshes the validation cache.
    let actor = ClientActor::new(storage.clone()).start();
    let mut snapshot = via_replica;
    snapshot.name = "renamed".to_string();
    actor
        .send(UpdateClient {
            client: snapshot,
            new_client_secret: None,
            span: tracing::Span::none(),
        })
        .await
        .unwrap()
        .unwrap();

    for _ in 0..2 {
        let new_ok = actor
            .send(ValidateClient {
                client_id: "c-lag".to_string(),
                client_secret: "synthetic-rotated".to_string(),
                span: tracing::Span::none(),
            })
            .await
            .unwrap();
        assert!(matches!(new_ok, Ok(true)), "rotated secret must validate");
        let old_ok = actor
            .send(ValidateClient {
                client_id: "c-lag".to_string(),
                client_secret: "synthetic-old".to_string(),
                span: tracing::Span::none(),
            })
            .await
            .unwrap();
        assert!(
            !matches!(old_ok, Ok(true)),
            "old secret accepted from stale cache"
        );
    }
}

#[cfg(feature = "redis-cache")]
mod redis_cache_eviction {
    use super::*;
    use actix::Actor;
    use oauth2_actix::actors::token_actor::{
        ConsumeRefreshToken, RevokeToken, TokenActor, ValidateToken,
    };
    use oauth2_observability::TracedRedis;

    #[actix_web::test]
    async fn refresh_rotation_evicts_hashed_redis_entry() {
        let (storage, _raw, _dir) = setup().await;
        storage.save_client(&client("c-redis", "s")).await.unwrap();
        let token = Token::new(
            "redis-access".to_string(),
            Some("redis-refresh".to_string()),
            "c-redis".to_string(),
            None,
            "read".to_string(),
            3600,
            None,
        );
        storage.save_token(&token).await.unwrap();

        let (url, store, shutdown) = crate::fake_redis::start().await;
        let client = redis::Client::open(url.as_str()).unwrap();
        let manager = redis::aio::ConnectionManager::new(client).await.unwrap();
        let redis = TracedRedis::from_url(manager, &url);
        let actor = TokenActor::new(
            storage.clone(),
            "synthetic-jwt-secret".into(),
            "http://localhost".into(),
        )
        .with_redis(redis)
        .start();

        // Warm the Redis L2 entry the way ValidateToken does: hashed key.
        let hashed_key = format!("oauth2:token:{}", at_rest::hash_bearer("redis-access"));
        let mut cached = token.clone();
        cached.revoked = false;
        store
            .values
            .lock()
            .unwrap()
            .insert(hashed_key.clone(), serde_json::to_string(&cached).unwrap());

        let consumed = actor
            .send(ConsumeRefreshToken {
                refresh_token: "redis-refresh".to_string(),
                access_token: "redis-access".to_string(),
                span: tracing::Span::none(),
            })
            .await
            .unwrap()
            .unwrap();
        assert!(consumed);

        assert!(
            store.values.lock().unwrap().get(&hashed_key).is_none(),
            "rotation left the hashed Redis token entry in place"
        );
        // And no raw-bearer-keyed entry was ever written by the eviction path.
        let raw_key = "oauth2:token:redis-access".to_string();
        assert!(store.values.lock().unwrap().get(&raw_key).is_none());

        // The SQL row is revoked, so a fresh lookup after cache miss is denied.
        let result = actor
            .send(ValidateToken {
                token: "redis-access".to_string(),
                span: tracing::Span::none(),
            })
            .await
            .unwrap();
        assert!(result.is_err(), "rotated access token still validates");
        let _ = shutdown.send(());
    }

    /// Revoking a refresh token must evict the linked access token from L2,
    /// even when the revoke credential itself was never cached.
    #[actix_web::test]
    async fn revoke_refresh_token_evicts_hashed_redis_access_entry() {
        let (storage, _raw, _dir) = setup().await;
        storage.save_client(&client("c-revoke", "s")).await.unwrap();
        let token = Token::new(
            "revoke-access".to_string(),
            Some("revoke-refresh".to_string()),
            "c-revoke".to_string(),
            None,
            "read".to_string(),
            3600,
            Some("family-revoke".to_string()),
        );
        storage.save_token(&token).await.unwrap();

        let (url, store, shutdown) = crate::fake_redis::start().await;
        let redis_client = redis::Client::open(url.as_str()).unwrap();
        let manager = redis::aio::ConnectionManager::new(redis_client)
            .await
            .unwrap();
        let redis = TracedRedis::from_url(manager, &url);
        let actor = TokenActor::new(
            storage.clone(),
            "synthetic-jwt-secret".into(),
            "http://localhost".into(),
        )
        .with_redis(redis)
        .start();

        // Warm L1 + L2 with the access token.
        assert!(actor
            .send(ValidateToken {
                token: "revoke-access".to_string(),
                span: tracing::Span::none(),
            })
            .await
            .unwrap()
            .is_ok());
        let hashed_key = format!("oauth2:token:{}", at_rest::hash_bearer("revoke-access"));
        assert!(store.values.lock().unwrap().contains_key(&hashed_key));

        actor
            .send(RevokeToken {
                token: "revoke-refresh".to_string(),
                span: tracing::Span::none(),
            })
            .await
            .unwrap()
            .unwrap();

        assert!(
            store.values.lock().unwrap().get(&hashed_key).is_none(),
            "revoke left the access token's Redis entry in place"
        );
        let result = actor
            .send(ValidateToken {
                token: "revoke-access".to_string(),
                span: tracing::Span::none(),
            })
            .await
            .unwrap();
        assert!(result.is_err(), "revoked access token still validates");
        let _ = shutdown.send(());
    }
}

/// A Redis L2 entry written by *another instance* (so it is absent from this
/// process's L1 LRU, or has already been evicted from the LRU) must still be
/// DELed on revoke. The eviction key is derived from the resolved token's
/// stored verifier, not from the local L1 drain, so cross-instance entries
/// are covered.
#[cfg(feature = "redis-cache")]
#[actix_web::test]
async fn revoke_evicts_cross_instance_redis_entry_absent_from_l1() {
    use actix::Actor;
    use oauth2_actix::actors::token_actor::{RevokeToken, TokenActor};
    use oauth2_observability::TracedRedis;

    let (storage, _raw, _dir) = setup().await;
    storage
        .save_client(&client("c-xinstance", "s"))
        .await
        .unwrap();
    let token = Token::new(
        "xinstance-access".to_string(),
        Some("xinstance-refresh".to_string()),
        "c-xinstance".to_string(),
        None,
        "read".to_string(),
        3600,
        Some("family-xinstance".to_string()),
    );
    storage.save_token(&token).await.unwrap();

    let (url, store, shutdown) = crate::fake_redis::start().await;
    let redis_client = redis::Client::open(url.as_str()).unwrap();
    let manager = redis::aio::ConnectionManager::new(redis_client)
        .await
        .unwrap();
    let redis = TracedRedis::from_url(manager, &url);
    let actor = TokenActor::new(
        storage.clone(),
        "synthetic-jwt-secret".into(),
        "http://localhost".into(),
    )
    .with_redis(redis)
    .start();

    // Simulate another process having warmed the *shared* Redis L2, keyed by
    // the access token's verifier, while this process's L1 never saw it.
    let hashed_key = format!("oauth2:token:{}", at_rest::hash_bearer("xinstance-access"));
    store
        .values
        .lock()
        .unwrap()
        .insert(hashed_key.clone(), serde_json::to_string(&token).unwrap());

    // Revoke the refresh token on this instance; it must DEL the L2 entry
    // even though it is not in this instance's L1.
    actor
        .send(RevokeToken {
            token: "xinstance-refresh".to_string(),
            span: tracing::Span::none(),
        })
        .await
        .unwrap()
        .unwrap();

    assert!(
        store.values.lock().unwrap().get(&hashed_key).is_none(),
        "cross-instance Redis entry survived a revoke that never saw it in L1"
    );
    let _ = shutdown.send(());
}

/// Revoking one token in a family must invalidate every sibling token in the
/// L1 cache (the DB cascade alone cannot evict in-process entries).
#[actix_web::test]
async fn revoke_refresh_token_evicts_cached_family_siblings() {
    use actix::Actor;
    use oauth2_actix::actors::token_actor::{RevokeToken, TokenActor, ValidateToken};

    let (storage, _raw, _dir) = setup().await;
    storage.save_client(&client("c-family", "s")).await.unwrap();
    let family = "family-siblings".to_string();
    let t1 = Token::new(
        "family-access-1".to_string(),
        Some("family-refresh-1".to_string()),
        "c-family".to_string(),
        None,
        "read".to_string(),
        3600,
        Some(family.clone()),
    );
    let mut t2 = Token::new(
        "family-access-2".to_string(),
        Some("family-refresh-2".to_string()),
        "c-family".to_string(),
        None,
        "read".to_string(),
        3600,
        Some(family),
    );
    t2.id = uuid::Uuid::new_v4().to_string();
    storage.save_token(&t1).await.unwrap();
    storage.save_token(&t2).await.unwrap();

    let actor = TokenActor::new(
        storage.clone(),
        "synthetic-jwt-secret".into(),
        "http://localhost".into(),
    )
    .start();
    let validate = |raw: &str| ValidateToken {
        token: raw.to_string(),
        span: tracing::Span::none(),
    };
    // Warm L1 with both sibling access tokens.
    assert!(actor
        .send(validate("family-access-1"))
        .await
        .unwrap()
        .is_ok());
    assert!(actor
        .send(validate("family-access-2"))
        .await
        .unwrap()
        .is_ok());

    actor
        .send(RevokeToken {
            token: "family-refresh-1".to_string(),
            span: tracing::Span::none(),
        })
        .await
        .unwrap()
        .unwrap();

    // Both cached siblings must now fail validation immediately.
    for raw in ["family-access-1", "family-access-2"] {
        let res = actor.send(validate(raw)).await.unwrap();
        assert!(res.is_err(), "cached sibling {raw} still validates");
    }
}

/// With `token_actor_shards > 1`, a revocation routed to one shard must still
/// evict a token warmed on a *different* shard (introspection routes on the
/// access token, revocation routes on the refresh token). Verify the pool
/// broadcasts the precise cache eviction to every shard.
#[actix_web::test]
async fn revoke_refresh_token_evicts_access_token_on_another_shard() {
    use actix::Actor;
    use oauth2_actix::actors::token_actor::{RevokeToken, TokenActor, ValidateToken};
    use oauth2_actix::actors::TokenActorPool;

    let (storage, _raw, _dir) = setup().await;
    storage.save_client(&client("c-shards", "s")).await.unwrap();
    let token = Token::new(
        "shard-access".to_string(),
        Some("shard-refresh".to_string()),
        "c-shards".to_string(),
        None,
        "read".to_string(),
        3600,
        Some("shard-family".to_string()),
    );
    storage.save_token(&token).await.unwrap();

    // Two independent shards sharing the same storage/Redis-less cache.
    let mk = || {
        TokenActor::new(
            storage.clone(),
            "synthetic-jwt-secret".into(),
            "http://localhost".into(),
        )
        .start()
    };
    let pool = TokenActorPool::new(vec![mk(), mk()]);

    // Pick an access token and its refresh token; the two must hash to
    // *different* shards, otherwise the regression is not exercised.
    let access = "shard-access";
    let refresh = "shard-refresh";
    let a = pool.route(access).clone();
    let r = pool.route(refresh).clone();
    assert_ne!(
        a, r,
        "test setup: access and refresh must route to different shards"
    );

    // Warm the access token's shard via the same route the introspection
    // handler uses (the raw access token).
    assert!(pool
        .route(access)
        .send(ValidateToken {
            token: access.to_string(),
            span: tracing::Span::none(),
        })
        .await
        .unwrap()
        .is_ok());

    // Revoke the refresh token on its shard (the revoke handler routes on the
    // presented refresh token).
    pool.route(refresh)
        .send(RevokeToken {
            token: refresh.to_string(),
            span: tracing::Span::none(),
        })
        .await
        .unwrap()
        .unwrap();

    // The access token must no longer validate on its own shard, even though
    // the revocation landed on the other shard.
    let res: Result<oauth2_core::Token, oauth2_core::OAuth2Error> = pool
        .route(access)
        .send(ValidateToken {
            token: access.to_string(),
            span: tracing::Span::none(),
        })
        .await
        .unwrap();
    assert!(
        res.is_err(),
        "access token still validates on shard {access:?} after cross-shard revoke"
    );
}
