//! Isolate process-wide clock advances from the other integration binaries.
use actix::Actor;
use oauth2_actix::actors::{TokenActor, ValidateRefreshToken};
use oauth2_actix::handlers::dpop::DpopReplayStore;
use oauth2_core::{clock, Claims, Client, ListQuery, Token, TransactionAuthorization};
use oauth2_ports::DynStorage;
use std::time::Duration;

static CLOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
struct ResetClock;
impl Drop for ResetClock {
    fn drop(&mut self) {
        clock::reset();
    }
}

const SECRET: &str = "synthetic-test-only-signing-secret";
const ISSUER: &str = "https://issuer.example";

async fn storage() -> DynStorage {
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .unwrap();
    storage.init().await.unwrap();
    storage
        .save_client(&Client::new(
            "clock".into(),
            "synthetic".into(),
            vec![],
            vec!["refresh_token".into()],
            "read".into(),
            "Clock".into(),
        ))
        .await
        .unwrap();
    storage
}

#[actix_web::test]
async fn refresh_secret_path_validates_own_exp_and_audience() {
    let _lock = CLOCK.lock().await;
    let _reset = ResetClock;
    let db = storage().await;
    let actor = TokenActor::new(db.clone(), SECRET.into(), ISSUER.into()).start();
    let validate = |refresh_token: String| {
        actor.send(ValidateRefreshToken {
            refresh_token,
            span: tracing::Span::current(),
        })
    };
    for aud in ["other", "clock"] {
        let rt = Claims::new("subject".into(), aud.into(), "read".into(), 120, ISSUER)
            .encode_refresh(SECRET)
            .unwrap();
        let row = Token::new(
            aud.into(),
            Some(rt.clone()),
            "clock".into(),
            None,
            "read".into(),
            3600,
            None,
        );
        db.save_token(&row).await.unwrap();
        assert_eq!(validate(rt.clone()).await.unwrap().is_ok(), aud == "clock");
        if aud == "clock" {
            clock::advance(200);
            assert!(row.is_valid());
            let err = validate(rt).await.unwrap().unwrap_err();
            assert_eq!(err.error, "invalid_grant");
        }
    }
}

#[actix_web::test]
async fn sql_token_status_count_and_page_use_the_same_advanced_time() {
    let _lock = CLOCK.lock().await;
    let _reset = ResetClock;
    let db = storage().await;
    let row = Token::new(
        "status".into(),
        None,
        "clock".into(),
        None,
        "read".into(),
        120,
        None,
    );
    db.save_token(&row).await.unwrap();
    for elapsed in [0, 200] {
        clock::advance(elapsed);
        for (status, expected) in [
            ("active", elapsed == 0),
            ("expired", elapsed > 0),
            ("revoked", false),
            ("all", true),
        ] {
            let q = ListQuery {
                status: Some(status.into()),
                ..Default::default()
            };
            let page = db.list_tokens_page(&q).await.unwrap();
            assert_eq!(
                page.total,
                u64::from(expected),
                "status {status} after {elapsed}"
            );
            assert_eq!(page.items.len(), usize::from(expected));
        }
    }
}

#[actix_web::test]
async fn transaction_and_local_and_shared_proof_windows_age_after_advances() {
    let _lock = CLOCK.lock().await;
    let _reset = ResetClock;
    clock::advance(500);
    let pending = TransactionAuthorization::new(
        "clock".into(),
        "resource".into(),
        "txn".into(),
        "[]".into(),
        120,
    );
    let store = DpopReplayStore::with_storage(storage().await);
    let ttl = Duration::from_secs(120);
    store.check_and_insert("test-jti", ttl).await.unwrap();
    assert!(!pending.is_expired());
    clock::advance(60);
    assert!(store.check_and_insert("test-jti", ttl).await.is_err());
    assert!((1..=60).contains(&pending.expires_in()));
    clock::advance(61);
    assert!(pending.is_expired());
    assert_eq!(pending.expires_in(), 0);
    store.check_and_insert("test-jti", ttl).await.unwrap();
}
