//! RFC 9449 §§8, 9 — DPoP server-issued nonce enforcement.
//!
//! Closes Phase 6.2 enforcement gap. Per-client opt-in via
//! `Client.dpop_nonce_required`; when enabled the AS rejects DPoP proofs
//! lacking a valid nonce with `error: use_dpop_nonce` and an accompanying
//! `DPoP-Nonce` response header.

use actix_web::body::MessageBody;
use oauth2_actix::handlers::dpop::{enforce_dpop_nonce, DpopValidated};
use oauth2_actix::handlers::dpop_nonce::{use_dpop_nonce_response, DpopNonceIssuer};

fn issuer() -> DpopNonceIssuer {
    DpopNonceIssuer::new([0x55u8; 32], 300)
}

fn validated_with(nonce: Option<String>) -> DpopValidated {
    DpopValidated {
        jkt: "fake-jkt-thumbprint".to_string(),
        nonce,
    }
}

/// Vector 1: client with `dpop_nonce_required=true`, proof without `nonce`
/// → `use_dpop_nonce`.
#[test]
fn missing_nonce_returns_use_dpop_nonce() {
    let issuer = issuer();
    let validated = validated_with(None);
    let err = enforce_dpop_nonce(&validated, &issuer)
        .expect_err("missing nonce must be rejected when issuer is in use");
    assert_eq!(err.error, "use_dpop_nonce");
}

/// Vector 2: retry with the issued nonce → success.
#[test]
fn valid_nonce_accepted() {
    let issuer = issuer();
    let nonce = issuer.issue();
    let validated = validated_with(Some(nonce));
    enforce_dpop_nonce(&validated, &issuer).expect("freshly issued nonce verifies");
}

/// Vector 3: forged nonce (well-formed, unissued; signature mismatch) →
/// `use_dpop_nonce` (RFC 9449 §8: any nonce the AS did not issue is answered
/// with `use_dpop_nonce` plus a fresh `DPoP-Nonce` header so the client can
/// retry). A malformed string nonce takes the same path.
#[test]
fn forged_nonce_returns_use_dpop_nonce() {
    use base64::{engine::general_purpose, Engine as _};
    let issuer = issuer();
    let nonce = issuer.issue();
    let mut bytes = general_purpose::URL_SAFE_NO_PAD.decode(&nonce).unwrap();
    bytes[10] ^= 0x01; // flip a bit in the HMAC tag
    let forged = general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
    for candidate in [
        forged,
        "AAECAwQFBgcICQoLDA0ODw".to_string(),
        "AAAA".to_string(),
    ] {
        let validated = validated_with(Some(candidate.clone()));
        let err = enforce_dpop_nonce(&validated, &issuer)
            .expect_err("a nonce the server did not issue must be rejected");
        assert_eq!(err.error, "use_dpop_nonce", "nonce {candidate}");
    }
}

/// Vector 4: nonce from a clearly stale bucket (3 lifetimes ago) →
/// `use_dpop_nonce` (so client retries with a fresh nonce).
#[test]
fn stale_nonce_returns_use_dpop_nonce() {
    let issuer = DpopNonceIssuer::new([0x77u8; 32], 1); // 1-second buckets
    let nonce = issuer.issue();
    // Sleep past the grace window: current + previous bucket only.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let validated = validated_with(Some(nonce));

    let err = enforce_dpop_nonce(&validated, &issuer).expect_err("stale nonce rejected");
    assert_eq!(
        err.error, "use_dpop_nonce",
        "stale-but-correctly-signed nonce should re-issue, not look forged"
    );
}

/// Vector 5: `use_dpop_nonce_response` carries the `DPoP-Nonce` header
/// and a parseable JSON error body.
#[actix_web::test]
async fn use_dpop_nonce_response_includes_header_and_body() {
    let issuer = issuer();
    let resp = use_dpop_nonce_response(&issuer, Some("hint"));

    assert_eq!(resp.status(), actix_web::http::StatusCode::BAD_REQUEST);
    let chal = resp.headers().get("WWW-Authenticate").expect("challenge");
    assert_eq!(chal, "DPoP error=\"use_dpop_nonce\"");
    let header = resp.headers().get("DPoP-Nonce").expect("DPoP-Nonce");
    let nonce = header.to_str().unwrap().to_string();
    // The header value must verify against the same issuer.
    issuer
        .verify(&nonce)
        .expect("DPoP-Nonce header value must be a valid issued nonce");

    let body_bytes = resp
        .into_body()
        .try_into_bytes()
        .expect("body should be readable in-memory");
    let body: serde_json::Value = serde_json::from_slice(&body_bytes).expect("body must be JSON");
    assert_eq!(body["error"], "use_dpop_nonce");
    assert_eq!(body["error_description"], "hint");
}

/// Vector 6: previous-bucket nonce still verifies (grace window).
#[test]
fn previous_bucket_nonce_within_grace() {
    let issuer = DpopNonceIssuer::new([0x33u8; 32], 300);
    // Issuing right now puts us in the current bucket. The internal API
    // accepts current and current-1; we cover that path explicitly in
    // `dpop_nonce::tests::previous_bucket_accepted_current_plus_one_rejected`.
    // Here we just confirm the public path round-trips a fresh nonce.
    let nonce = issuer.issue();
    let validated = validated_with(Some(nonce));
    enforce_dpop_nonce(&validated, &issuer).expect("fresh nonce verifies");
}

/// RFC 9449 §4.3 step 7: a proof whose `jwk` header carries private-key
/// material (`"d"` etc.) is rejected as `invalid_dpop_proof`.
#[actix_web::test]
async fn jwk_with_private_member_is_rejected() {
    use base64::{engine::general_purpose, Engine as _};
    use oauth2_actix::handlers::dpop::{validate_dpop_proof, DpopReplayStore};
    let hdr = r#"{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA","d":"AA"}}"#;
    let proof = format!("{}.e30.sig", general_purpose::URL_SAFE_NO_PAD.encode(hdr));
    let store = DpopReplayStore::new();
    let err = validate_dpop_proof(
        &proof,
        "POST",
        "https://as.example/oauth/token",
        &store,
        None,
    )
    .await
    .expect_err("private jwk member must be rejected");
    assert_eq!(err.error, "invalid_dpop_proof");
    assert!(err
        .error_description
        .unwrap_or_default()
        .contains("private"));
}

/// RFC 9449 §4.3 step 1: more than one `DPoP` request header is rejected.
#[actix_web::test]
async fn duplicate_dpop_headers_are_rejected() {
    use actix_web::test::TestRequest;
    use oauth2_actix::handlers::dpop::single_dpop_header;
    let req = TestRequest::default()
        .append_header(("DPoP", "a.b.c"))
        .append_header(("DPoP", "d.e.f"))
        .to_http_request();
    let err = single_dpop_header(&req).expect_err("two DPoP headers must fail");
    assert_eq!(err.error, "invalid_dpop_proof");
    let one = TestRequest::default()
        .insert_header(("DPoP", "a.b.c"))
        .to_http_request();
    assert_eq!(single_dpop_header(&one).unwrap().as_deref(), Some("a.b.c"));
}

/// `DpopNonceIssuer::from_env()` returns a working issuer even when no
/// env vars are set (per-process random secret path).
#[test]
fn from_env_default_works() {
    let issuer = DpopNonceIssuer::from_env();
    let nonce = issuer.issue();
    issuer.verify(&nonce).expect("from_env issuer round-trips");
}
