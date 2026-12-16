//! RFC 8725 §3.2 — algorithm allow-list in discovery, and the local
//! SHA/SHOULD policy of generating 3072-bit RSA signing keys.
//!
//! Scenarios: `hardening/jwt-bcp/alg-allow-list` and
//! `hardening/key-strength/rsa-3072-default` (contract 213597e).

use actix_web::{test as actix_test, web, App};
use oauth2_actix::handlers::{
    admin_keys::{rotate_key, KeyRotationGraceHours},
    wellknown::{openid_configuration, OidcConfig},
};
use oauth2_core::models::key_set::{Algorithm, KeySet, SigningKey};
use rsa::traits::PublicKeyParts;
use std::sync::Arc;
use tokio::sync::RwLock;

fn oidc_config(id_token_alg: &str) -> OidcConfig {
    OidcConfig {
        issuer: "https://auth.example.test".to_string(),
        jwt_secret: "test_jwt_secret".to_string(),
        id_token_alg: id_token_alg.to_string(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    }
}

macro_rules! app {
    ($oidc_config:expr) => {
        actix_test::init_service(
            App::new().app_data(web::Data::new($oidc_config)).service(
                web::scope("/.well-known")
                    .route("/openid-configuration", web::get().to(openid_configuration)),
            ),
        )
        .await
    };
}

async fn metadata(id_token_alg: &str) -> serde_json::Value {
    let app = app!(oidc_config(id_token_alg));
    let resp = actix_test::call_service(
        &app,
        actix_test::TestRequest::get()
            .uri("/.well-known/openid-configuration")
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 200);
    actix_test::read_body_json(resp).await
}

fn assert_no_weak_algs(body: &serde_json::Value, member: &str, allow_hs256: bool) {
    let algs = body[member]
        .as_array()
        .unwrap_or_else(|| panic!("{member} must be an array"));
    for alg in algs {
        let alg = alg.as_str().expect("algorithm must be a string");
        assert!(
            !matches!(alg, "none" | "HS384" | "HS512"),
            "{member} must not advertise {alg} (RFC 8725 §3.1)"
        );
        assert!(
            allow_hs256 || alg != "HS256",
            "{member} must not advertise HS256 (RFC 8725 §3.1)"
        );
    }
}

#[actix_web::test]
async fn discovery_alg_allow_list_excludes_none_and_hmac() {
    for id_token_alg in ["RS256", "HS256"] {
        let body = metadata(id_token_alg).await;
        for member in [
            "id_token_signing_alg_values_supported",
            "request_object_signing_alg_values_supported",
            "dpop_signing_alg_values_supported",
        ] {
            let allow_hs256 =
                member == "id_token_signing_alg_values_supported" && id_token_alg == "HS256";
            assert_no_weak_algs(&body, member, allow_hs256);
        }
    }
}

#[actix_web::test]
async fn discovery_advertises_exactly_the_configured_id_token_alg() {
    let body = metadata("RS256").await;
    assert_eq!(
        body["id_token_signing_alg_values_supported"],
        serde_json::json!(["RS256"]),
        "RS256 config must advertise RS256 only"
    );

    // Explicit HS256 is kept for backwards compatibility and is advertised
    // truthfully: the handler signs with the shared secret in that mode.
    let body = metadata("HS256").await;
    assert_eq!(
        body["id_token_signing_alg_values_supported"],
        serde_json::json!(["HS256"]),
        "explicit HS256 config must not claim an asymmetric signature"
    );
}

/// Drive the admin rotation endpoint end to end and inspect the modulus of
/// the key it publishes through the resulting keyset.
#[actix_web::test]
async fn admin_rsa_rotation_generates_at_least_3072_bit_keys() {
    let keyset = Arc::new(RwLock::new(KeySet::new()));
    let app = actix_test::init_service(
        App::new()
            .app_data(web::Data::new(keyset.clone()))
            .app_data(web::Data::new(KeyRotationGraceHours(24)))
            .route("/admin/api/keys/rotate", web::post().to(rotate_key)),
    )
    .await;

    let resp = actix_test::call_service(
        &app,
        actix_test::TestRequest::post()
            .uri("/admin/api/keys/rotate")
            .set_json(serde_json::json!({ "algorithm": "RS256" }))
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), 200);

    let ks = keyset.read().await;
    let key: &SigningKey = ks
        .current_for_alg(Algorithm::RS256)
        .expect("rotated RS256 key must be current");
    let private: rsa::PrivateKey = rsa::pkcs8::DecodePrivateKey::from_pkcs8_pem(
        std::str::from_utf8(&key.key_material).expect("key material is PEM"),
    )
    .expect("valid PKCS#8 RSA private key");
    let modulus_bits = private.n().bit_width();
    assert!(
        modulus_bits >= 3072,
        "new RSA signing keys must be at least 3072 bits, got {modulus_bits}"
    );
}

/// The JWKS exponent/modulus helpers must expose the full 3072-bit modulus.
#[test]
fn jwks_exposes_full_3072_bit_modulus() {
    use oauth2_core::models::key_set::rsa_component_bytes;

    let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 3072).unwrap();
    let modulus_bytes = rsa_component_bytes(private.n().as_ref());
    assert!(
        modulus_bytes.len() >= 384,
        "JWKS modulus must expose the full 3072-bit key"
    );
}
