//! RFC 9449 §§4.3, 8, 9 — DPoP proof & server-issued nonce enforcement.

use actix_web::body::MessageBody;
use base64::{engine::general_purpose, Engine as _};
use oauth2_actix::handlers::dpop::{
    enforce_dpop_nonce, single_dpop_header, validate_dpop_proof, DpopReplayStore, DpopValidated,
};
use oauth2_actix::handlers::dpop_nonce::{use_dpop_nonce_response, DpopNonceIssuer};

const TOKEN_URL: &str = "https://as.example/oauth/token";

fn random_secret() -> [u8; 32] {
    std::array::from_fn(|_| getrandom::u32().expect("OS RNG") as u8)
}

fn issuer() -> DpopNonceIssuer {
    DpopNonceIssuer::new(random_secret(), 300)
}

fn validated_with(nonce: Option<String>) -> DpopValidated {
    DpopValidated {
        jkt: "fake-jkt-thumbprint".to_string(),
        nonce,
    }
}

async fn reject_proof(proof: &str) -> oauth2_core::OAuth2Error {
    let store = DpopReplayStore::new();
    validate_dpop_proof(proof, "POST", TOKEN_URL, &store, None)
        .await
        .expect_err("proof must be rejected")
}

fn rsa_test_key() -> &'static (String, String, String) {
    use oauth2_core::models::key_set::RsaComponentBytes;
    use rsa::{pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
    static KEY: std::sync::OnceLock<(String, String, String)> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let sk = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let pk = rsa::PublicKey::from(&sk);
        let pem = sk.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).unwrap();
        let n = general_purpose::URL_SAFE_NO_PAD.encode(pk.n().to_bytes_be());
        let e = general_purpose::URL_SAFE_NO_PAD.encode(pk.e().to_bytes_be());
        (pem.to_string(), n, e)
    })
}

fn sign_raw_rs256(hdr: &serde_json::Value, claims: &serde_json::Value) -> String {
    let (pem, _, _) = rsa_test_key();
    let h = general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(hdr).unwrap());
    let p = general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let input = format!("{h}.{p}");
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
    let sig =
        jsonwebtoken::crypto::sign(input.as_bytes(), &key, jsonwebtoken::Algorithm::RS256).unwrap();
    format!("{input}.{sig}")
}

#[test]
fn missing_valid_stale_and_forged_nonces() {
    let iss = issuer();
    let err = enforce_dpop_nonce(&validated_with(None), &iss).unwrap_err();
    assert_eq!(err.error, "use_dpop_nonce");
    enforce_dpop_nonce(&validated_with(Some(iss.issue())), &iss).expect("fresh");

    let mut bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(iss.issue())
        .unwrap();
    bytes[10] ^= 0x01;
    let forged = general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
    for c in [forged, "AAECAwQFBgcICQoLDA0ODw".into(), "AAAA".into()] {
        let e = enforce_dpop_nonce(&validated_with(Some(c.clone())), &iss).unwrap_err();
        assert_eq!(e.error, "use_dpop_nonce", "nonce {c}");
    }

    let short = DpopNonceIssuer::new(random_secret(), 1);
    let stale = short.issue();
    std::thread::sleep(std::time::Duration::from_secs(3));
    let se = enforce_dpop_nonce(&validated_with(Some(stale)), &short).unwrap_err();
    assert_eq!(se.error, "use_dpop_nonce");
}

#[actix_web::test]
async fn use_dpop_nonce_response_includes_header_and_body() {
    let iss = issuer();
    let resp = use_dpop_nonce_response(&iss, Some("hint"));
    assert_eq!(resp.status(), actix_web::http::StatusCode::BAD_REQUEST);
    let www = resp.headers().get("WWW-Authenticate").unwrap();
    assert_eq!(www, "DPoP error=\"use_dpop_nonce\"");
    let nonce = resp.headers().get("DPoP-Nonce").unwrap().to_str().unwrap();
    iss.verify(nonce).expect("header nonce must verify");
    let raw = resp.into_body().try_into_bytes().unwrap();
    let body: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(body["error"], "use_dpop_nonce");
    assert_eq!(body["error_description"], "hint");
    let env_iss = DpopNonceIssuer::from_env();
    env_iss.verify(&env_iss.issue()).expect("from_env");
}

#[actix_web::test]
async fn jwk_with_private_member_and_duplicate_headers_rejected() {
    use actix_web::test::TestRequest;
    let hdr = r#"{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA","d":"AA"}}"#;
    let proof = format!("{}.e30.sig", general_purpose::URL_SAFE_NO_PAD.encode(hdr));
    let err = reject_proof(&proof).await;
    assert_eq!(err.error, "invalid_dpop_proof");
    assert!(err
        .error_description
        .unwrap_or_default()
        .contains("private"));

    let dup = TestRequest::default()
        .append_header(("DPoP", "a.b.c"))
        .append_header(("DPoP", "d.e.f"))
        .to_http_request();
    assert_eq!(
        single_dpop_header(&dup).unwrap_err().error,
        "invalid_dpop_proof"
    );
    let one = TestRequest::default()
        .insert_header(("DPoP", "a.b.c"))
        .to_http_request();
    assert_eq!(single_dpop_header(&one).unwrap().as_deref(), Some("a.b.c"));
}

#[actix_web::test]
async fn mixed_family_jwk_and_curve_mismatch_rejected() {
    let (_, n, e) = rsa_test_key();
    let now = chrono::Utc::now().timestamp();
    let claims = serde_json::json!({"htm": "POST", "htu": TOKEN_URL, "iat": now, "jti": "mix-1"});
    let ec_with_rsa = serde_json::json!({
        "typ": "dpop+jwt", "alg": "RS256",
        "jwk": {"kty": "EC", "crv": "P-256", "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM", "n": n, "e": e}
    });
    assert_eq!(
        reject_proof(&sign_raw_rs256(&ec_with_rsa, &claims))
            .await
            .error,
        "invalid_dpop_proof"
    );
    for hdr in [
        serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": {"kty": "RSA", "n": n, "e": e}}),
        serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": {"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"}}),
    ] {
        let h = general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
        assert_eq!(
            reject_proof(&format!("{h}.e30.sig")).await.error,
            "invalid_dpop_proof"
        );
    }
}

#[actix_web::test]
async fn null_nonce_and_iat_overflow_rejected() {
    let (_, n, e) = rsa_test_key();
    let now = chrono::Utc::now().timestamp();
    let hdr = serde_json::json!({"typ": "dpop+jwt", "alg": "RS256", "jwk": {"kty": "RSA", "n": n, "e": e}});
    for claims in [
        serde_json::json!({"htm": "POST", "htu": TOKEN_URL, "iat": now, "jti": "n-null", "nonce": null}),
        serde_json::json!({"htm": "POST", "htu": TOKEN_URL, "iat": i64::MIN, "jti": "iat-min"}),
        serde_json::json!({"htm": "POST", "htu": TOKEN_URL, "iat": i64::MAX, "jti": "iat-max"}),
    ] {
        assert_eq!(
            reject_proof(&sign_raw_rs256(&hdr, &claims)).await.error,
            "invalid_dpop_proof"
        );
    }
}
