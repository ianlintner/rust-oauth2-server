/// RFC 9449 DPoP Proof Validation — `typ: "dpop+jwt"` header, JWT signature
/// against the embedded JWK (RS256 / ES256), `htm`/`htu` binding, `iat`
/// freshness window (±5 minutes), and `jti` replay prevention via
/// `DpopReplayStore`.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose, Engine as _};
use oauth2_core::OAuth2Error;
use oauth2_ports::DynStorage;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::handlers::dpop_nonce::DpopNonceIssuer;

/// DPoP proof replay store (RFC 9449 §11.1).
///
/// Two backings:
/// - in-memory (the default): a `jti` -> expiry map, scoped to this process;
/// - storage-backed: the `jti` is persisted via `Storage::dpop_jti_check_and_insert`,
///   so replays are detected across restarts and across AS instances sharing
///   one database.
#[derive(Clone, Default)]
pub struct DpopReplayStore {
    memory: Arc<ReplayWindow>,
    storage: Option<DynStorage>,
}

/// Hard cap on in-memory `jti` entries (bounds growth from arbitrary `jti`s).
const MAX_REPLAY_ENTRIES: usize = 100_000;

/// Independent, bounded windows for DPoP proofs and JWT assertions. Both
/// use elapsed time locally; only the shared SQL store uses UTC deadlines.
#[derive(Default)]
pub(crate) struct ReplayWindow(Mutex<HashMap<String, std::time::Instant>>);

impl ReplayWindow {
    pub(crate) fn observe(
        &self,
        key: &str,
        ttl: Duration,
    ) -> crate::security::jti_replay::ObserveResult {
        use crate::security::jti_replay::ObserveResult;
        let Ok(mut store) = self.0.lock() else {
            return ObserveResult::CapacityExhausted;
        };
        let now = oauth2_core::clock::monotonic_now();
        store.retain(|_, exp| *exp > now);
        if store.contains_key(key) {
            return ObserveResult::Replay;
        }
        let Some(expiry) = now.checked_add(ttl) else {
            return ObserveResult::CapacityExhausted;
        };
        if store.len() >= MAX_REPLAY_ENTRIES {
            return ObserveResult::CapacityExhausted;
        }
        store.insert(key.to_owned(), expiry);
        ObserveResult::Fresh
    }

    pub(crate) fn clear(&self) {
        self.0.lock().expect("replay mutex poisoned").clear();
    }
}

impl DpopReplayStore {
    /// In-memory store, scoped to this process.
    pub fn new() -> Self {
        Self::default()
    }

    /// Process-wide in-memory store for inline `App` builders (tests only; the
    /// server always registers a storage-backed store).
    pub fn shared_fallback() -> &'static DpopReplayStore {
        static SHARED: std::sync::OnceLock<DpopReplayStore> = std::sync::OnceLock::new();
        SHARED.get_or_init(DpopReplayStore::new)
    }

    /// Store backed by persistent storage, shared across instances.
    pub fn with_storage(storage: DynStorage) -> Self {
        Self {
            memory: Arc::default(),
            storage: Some(storage),
        }
    }

    /// Check the `jti` and record it if fresh, keeping the record for `ttl`.
    /// Returns `Err(invalid_dpop_proof)` if the `jti` has already been seen.
    ///
    /// The in-memory map is *always* consulted, so it stays a per-process floor
    /// even when the configured backend does not persist proofs (the trait
    /// method `Storage::dpop_jti_check_and_insert` defaults to accepting every
    /// `jti`). With storage configured the proof is fresh only if BOTH agree.
    pub async fn check_and_insert(&self, jti: &str, ttl: Duration) -> Result<(), OAuth2Error> {
        use crate::security::jti_replay::ObserveResult;
        match self.memory.observe(jti, ttl) {
            ObserveResult::Fresh => (),
            ObserveResult::Replay => return Err(replay_error()),
            ObserveResult::CapacityExhausted => {
                return Err(OAuth2Error::new(
                    "server_error",
                    Some("DPoP replay store unavailable or full"),
                ))
            }
        }
        if let Some(storage) = &self.storage {
            let expires_at = chrono::Duration::from_std(ttl)
                .ok()
                .and_then(|ttl| oauth2_core::clock::now().checked_add_signed(ttl))
                .ok_or_else(|| {
                    OAuth2Error::new("server_error", Some("Invalid DPoP replay lifetime"))
                })?;
            if !storage.dpop_jti_check_and_insert(jti, expires_at).await? {
                return Err(replay_error());
            }
        }

        Ok(())
    }
}

fn replay_error() -> OAuth2Error {
    OAuth2Error::new(
        "invalid_dpop_proof",
        Some("DPoP proof jti has already been used (replay)"),
    )
}

/// Acceptance window for DPoP `iat` claim (±300 seconds per RFC 9449 §4.3).
const DPOP_IAT_SKEW_SECS: i64 = 300;

/// Maximum reasonable Host header length: 253 chars per RFC 1035 + room for `:port`.
const MAX_HOST_LEN: usize = 270;
/// Maximum reasonable URL path length for OAuth endpoints.
const MAX_PATH_LEN: usize = 2048;
/// Maximum reasonable URL scheme length (`https` is 5).
const MAX_SCHEME_LEN: usize = 16;

/// Build the request URL used as DPoP `htu` from `connection_info()` parts,
/// rejecting suspiciously large inputs to prevent uncontrolled-allocation issues
/// from a hostile reverse proxy or Host header.
///
/// Returns `Err(OAuth2Error::invalid_request(...))` if any component exceeds
/// its bound. The returned string is the concatenation `scheme://host{path}`.
pub fn build_request_url_bounded(
    scheme: &str,
    host: &str,
    path: &str,
) -> Result<String, OAuth2Error> {
    if scheme.len() > MAX_SCHEME_LEN {
        return Err(OAuth2Error::invalid_request("Request scheme is too long"));
    }
    if host.len() > MAX_HOST_LEN {
        return Err(OAuth2Error::invalid_request(
            "Request Host header is too long",
        ));
    }
    if path.len() > MAX_PATH_LEN {
        return Err(OAuth2Error::invalid_request("Request path is too long"));
    }
    // Fixed upper bound on the result size: scheme + "://" + host + path,
    // each of which has been validated above. Using a constant capacity
    // keeps the allocation size independent of any user-controlled length
    // (defends against `rust/uncontrolled-allocation-size`).
    const MAX_URL_LEN: usize = MAX_SCHEME_LEN + 3 + MAX_HOST_LEN + MAX_PATH_LEN;
    let mut out = String::with_capacity(MAX_URL_LEN);
    out.push_str(scheme);
    out.push_str("://");
    out.push_str(host);
    out.push_str(path);
    Ok(out)
}

/// Reject explicit JSON `null` for `nonce` (only an omitted claim is `None`).
fn reject_null<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Debug, Deserialize)]
struct DpopClaims {
    htm: String,
    htu: String,
    iat: i64,
    jti: String,
    /// RFC 9449 §8.1 — server-issued nonce. Optional in the proof; only
    /// enforced when the client has `dpop_nonce_required = true`.
    #[serde(default, deserialize_with = "reject_null")]
    nonce: Option<String>,
    /// RFC 9449 §4.2 — hash of the access token this proof accompanies.
    /// Required whenever an access token is presented alongside the proof
    /// (§7.1); absent at the token endpoint, which issues the token.
    #[serde(default)]
    ath: Option<String>,
}

/// Outcome of a successful DPoP proof validation.
#[derive(Debug, Clone)]
pub struct DpopValidated {
    /// JWK Thumbprint (RFC 7638) of the proof's public key.
    pub jkt: String,
    /// `nonce` claim from the proof, if present.
    pub nonce: Option<String>,
}

/// RFC 9449 §§8, 9 — verify the proof's `nonce`. Any missing/stale/malformed/
/// forged string nonce is `use_dpop_nonce` so the client can retry with a fresh
/// `DPoP-Nonce`; non-string JSON `nonce` types fail as `invalid_dpop_proof`.
pub fn enforce_dpop_nonce(
    validated: &DpopValidated,
    issuer: &DpopNonceIssuer,
) -> Result<(), OAuth2Error> {
    let Some(nonce) = validated.nonce.as_deref() else {
        return Err(OAuth2Error::new(
            "use_dpop_nonce",
            Some("DPoP proof must include a server-issued nonce"),
        ));
    };
    issuer.verify(nonce).map_err(|_| {
        OAuth2Error::new(
            "use_dpop_nonce",
            Some("DPoP nonce is not one this server issued; retry with a fresh nonce"),
        )
    })
}

/// Fully validate a DPoP proof JWT per RFC 9449 §4.2 / §4.3. Nonce
/// **enforcement** is deferred to [`enforce_dpop_nonce`] so the handler can look
/// up the client's per-client `dpop_nonce_required` policy first.
/// `expected_ath`: the access token presented with this proof, if any (`Some`
/// ⇒ the proof MUST carry `ath == base64url(SHA-256(token))`, §4.3 step 12 /
/// §7.1; `None` at the token endpoint ⇒ `ath` is neither required nor checked).
pub async fn validate_dpop_proof(
    dpop_proof: &str,
    method: &str,
    url: &str,
    replay_store: &DpopReplayStore,
    expected_ath: Option<&str>,
) -> Result<DpopValidated, OAuth2Error> {
    validate_dpop_proof_with_nonce(dpop_proof, method, url, replay_store, expected_ath, None).await
}

pub async fn validate_dpop_proof_with_nonce(
    dpop_proof: &str,
    method: &str,
    url: &str,
    replay_store: &DpopReplayStore,
    expected_ath: Option<&str>,
    nonce_issuer: Option<&DpopNonceIssuer>,
) -> Result<DpopValidated, OAuth2Error> {
    validate_bound_dpop_proof(
        dpop_proof,
        method,
        url,
        replay_store,
        expected_ath,
        None,
        nonce_issuer,
    )
    .await
}

/// When a token supplies a thumbprint, bind the proof before any challenge
/// or replay-store write. Token issuance has no existing key binding.
pub(crate) async fn validate_bound_dpop_proof(
    dpop_proof: &str,
    method: &str,
    url: &str,
    replay_store: &DpopReplayStore,
    expected_ath: Option<&str>,
    expected_jkt: Option<&str>,
    nonce_issuer: Option<&DpopNonceIssuer>,
) -> Result<DpopValidated, OAuth2Error> {
    // ── Step 1: decode the JOSE header ──────────────────────────────────────
    let header = jsonwebtoken::decode_header(dpop_proof).map_err(|_| {
        OAuth2Error::new("invalid_dpop_proof", Some("DPoP proof header is malformed"))
    })?;

    // ── Step 2: typ MUST be "dpop+jwt" ──────────────────────────────────────
    let typ = header.typ.as_deref().unwrap_or("");
    if !typ.eq_ignore_ascii_case("dpop+jwt") {
        return Err(OAuth2Error::new(
            "invalid_dpop_proof",
            Some("DPoP proof typ must be \"dpop+jwt\""),
        ));
    }
    // RFC 9449 §4.3 step 7: check raw header for private JWK members (which
    // typed `Jwk` drops), then verify alg/kty/crv + signature + jkt on typed `Jwk`.
    reject_private_jwk_members(dpop_proof)?;
    let jwk = header.jwk.as_ref().ok_or_else(|| {
        OAuth2Error::new(
            "invalid_dpop_proof",
            Some("DPoP proof header missing 'jwk'"),
        )
    })?;
    let jwk_value = serde_json::to_value(jwk)
        .map_err(|_| OAuth2Error::new("invalid_dpop_proof", Some("Invalid JWK in DPoP header")))?;
    let claims = verify_dpop_signature(dpop_proof, &header.alg, &jwk_value)?;
    let jkt = compute_jkt(&jwk_value)?;

    // ── Step 6: htm must match current HTTP method ──────────────────────────
    if !claims.htm.eq_ignore_ascii_case(method) {
        return Err(OAuth2Error::new(
            "invalid_dpop_proof",
            Some("DPoP proof htm does not match request method"),
        ));
    }

    // ── Step 7: htu must match current URI (no query string) ────────────────
    let expected_htu = strip_query(url);
    let proof_htu = strip_query(&claims.htu);
    if proof_htu != expected_htu {
        return Err(OAuth2Error::new(
            "invalid_dpop_proof",
            Some("DPoP proof htu does not match request URI"),
        ));
    }

    // ── Step 8: ath binds the proof to the presented access token ──────────
    // RFC 9449 §4.3 step 12: when the proof accompanies an access token, `ath`
    // is REQUIRED (§7.1) and must hash to that exact token. Checked before the
    // replay insert so an invalid proof does not burn its `jti`.
    if let Some(access_token) = expected_ath {
        let presented = claims.ath.as_deref().ok_or_else(|| {
            OAuth2Error::new(
                "invalid_dpop_proof",
                Some("DPoP proof must carry the ath claim when an access token is presented"),
            )
        })?;
        let expected = compute_ath(access_token);
        if presented.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
            return Err(OAuth2Error::new(
                "invalid_dpop_proof",
                Some("DPoP proof ath does not match the presented access token"),
            ));
        }
    }

    if let Some(expected) = expected_jkt {
        if jkt.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
            return Err(OAuth2Error::new(
                "invalid_token",
                Some("DPoP key does not match token binding"),
            ));
        }
    }

    // ── Step 9: nonce enforcement (before `iat` freshness / replay) ─────────
    // RFC 9449 §§8, 9: a stale/missing nonce must surface as `use_dpop_nonce`
    // even when the proof's `iat` is also outside the acceptance window.
    if let Some(issuer) = nonce_issuer {
        let validated = DpopValidated {
            jkt: jkt.clone(),
            nonce: claims.nonce.clone(),
        };
        enforce_dpop_nonce(&validated, issuer)?;
    }

    // ── Step 10: iat freshness check ────────────────────────────────────────
    // `claims.iat` is untrusted: `checked_sub` avoids overflow on `i64::MIN/MAX`.
    let now_secs = oauth2_core::clock::now_timestamp();
    let delta = now_secs.checked_sub(claims.iat);
    if !delta.is_some_and(|d| (-DPOP_IAT_SKEW_SECS..=DPOP_IAT_SKEW_SECS).contains(&d)) {
        return Err(OAuth2Error::new(
            "invalid_dpop_proof",
            Some("DPoP proof iat is outside the acceptance window"),
        ));
    }

    // ── Step 10: jti replay prevention ──────────────────────────────────────
    // Keep the record for iat + skew + a buffer so the store doesn't grow unbounded.
    let ttl = Duration::from_secs((DPOP_IAT_SKEW_SECS * 2 + 60) as u64);
    replay_store.check_and_insert(&claims.jti, ttl).await?;

    Ok(DpopValidated {
        jkt,
        nonce: claims.nonce,
    })
}

/// RFC 9449 §4.2 — `ath`: base64url (no padding) of the SHA-256 hash of the
/// ASCII access token.
pub fn compute_ath(access_token: &str) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()))
}

/// Compute the RFC 7638 JWK Thumbprint as a base64url-encoded SHA-256 hash.
fn compute_jkt(jwk: &serde_json::Value) -> Result<String, OAuth2Error> {
    let canonical = build_jwk_canonical(jwk)?;
    let hash = Sha256::digest(canonical.as_bytes());
    Ok(general_purpose::URL_SAFE_NO_PAD.encode(hash))
}

/// Build the RFC 7638 canonical JWK member set (alphabetically sorted, minimal fields).
fn build_jwk_canonical(jwk: &serde_json::Value) -> Result<String, OAuth2Error> {
    let kty = jwk
        .get("kty")
        .and_then(|v| v.as_str())
        .ok_or_else(|| OAuth2Error::new("invalid_dpop_proof", Some("JWK missing kty")))?;
    let obj = match kty {
        "EC" => {
            let crv = jwk.get("crv").ok_or_else(|| {
                OAuth2Error::new("invalid_dpop_proof", Some("EC JWK missing crv"))
            })?;
            let x = jwk
                .get("x")
                .ok_or_else(|| OAuth2Error::new("invalid_dpop_proof", Some("EC JWK missing x")))?;
            let y = jwk
                .get("y")
                .ok_or_else(|| OAuth2Error::new("invalid_dpop_proof", Some("EC JWK missing y")))?;
            serde_json::json!({ "crv": crv, "kty": kty, "x": x, "y": y })
        }
        "RSA" => {
            let e = jwk
                .get("e")
                .ok_or_else(|| OAuth2Error::new("invalid_dpop_proof", Some("RSA JWK missing e")))?;
            let n = jwk
                .get("n")
                .ok_or_else(|| OAuth2Error::new("invalid_dpop_proof", Some("RSA JWK missing n")))?;
            serde_json::json!({ "e": e, "kty": kty, "n": n })
        }
        "OKP" => {
            let crv = jwk.get("crv").ok_or_else(|| {
                OAuth2Error::new("invalid_dpop_proof", Some("OKP JWK missing crv"))
            })?;
            let x = jwk
                .get("x")
                .ok_or_else(|| OAuth2Error::new("invalid_dpop_proof", Some("OKP JWK missing x")))?;
            serde_json::json!({ "crv": crv, "kty": kty, "x": x })
        }
        _ => {
            return Err(OAuth2Error::new(
                "invalid_dpop_proof",
                Some("Unsupported JWK key type"),
            ))
        }
    };
    serde_json::to_string(&obj).map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))
}

/// RFC 9449 §4.3 step 1: a request MUST carry exactly one `DPoP` header.
/// `Ok(None)` = absent; `Err` = repeated header or a non-UTF-8 value.
pub fn single_dpop_header(req: &actix_web::HttpRequest) -> Result<Option<String>, OAuth2Error> {
    let mut values = req.headers().get_all("DPoP");
    let Some(v) = values.next() else {
        return Ok(None);
    };
    let first = v
        .to_str()
        .map(str::to_string)
        .map_err(|_| OAuth2Error::invalid_request("DPoP header is not valid UTF-8"))?;
    if values.next().is_some() {
        let m = "multiple DPoP headers are not allowed";
        return Err(OAuth2Error::new("invalid_dpop_proof", Some(m)));
    }
    Ok(Some(first))
}

/// Reject private/symmetric JWK members in the raw JOSE header (RFC 9449 §4.3 step 7).
fn reject_private_jwk_members(dpop_proof: &str) -> Result<(), OAuth2Error> {
    let bad = |m: &str| OAuth2Error::new("invalid_dpop_proof", Some(m));
    let malformed = || bad("DPoP proof header is malformed");
    let b64 = dpop_proof.split('.').next().ok_or_else(malformed)?;
    let bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| malformed())?;
    let header: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
    let obj = header
        .get("jwk")
        .ok_or_else(|| bad("DPoP proof missing 'jwk'"))?
        .as_object()
        .ok_or_else(|| bad("DPoP jwk must be a JSON object"))?;
    if ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
        .iter()
        .any(|k| obj.contains_key(*k))
    {
        return Err(bad("DPoP proof jwk must not contain private key material"));
    }
    Ok(())
}

/// Verify the DPoP proof JWT signature (enforcing `kty`/`crv` match `alg`) and extract claims.
fn verify_dpop_signature(
    dpop_proof: &str,
    alg: &jsonwebtoken::Algorithm,
    jwk: &serde_json::Value,
) -> Result<DpopClaims, OAuth2Error> {
    use jsonwebtoken::{Algorithm as A, DecodingKey, Validation};
    let bad = |m: &str| OAuth2Error::new("invalid_dpop_proof", Some(m));
    let get = |k: &str| jwk.get(k).and_then(|v| v.as_str());
    let kty = get("kty");

    let decoding_key = match alg {
        A::RS256 | A::RS384 | A::RS512 | A::PS256 | A::PS384 | A::PS512 => {
            if kty != Some("RSA") {
                return Err(bad("DPoP proof jwk kty does not match RSA alg"));
            }
            let n = get("n").ok_or_else(|| bad("RSA JWK missing 'n'"))?;
            let e = get("e").ok_or_else(|| bad("RSA JWK missing 'e'"))?;
            DecodingKey::from_rsa_components(n, e)
                .map_err(|e| bad(&format!("Invalid RSA key: {e}")))?
        }
        A::ES256 | A::ES384 => {
            let want_crv = if *alg == A::ES256 { "P-256" } else { "P-384" };
            if kty != Some("EC") || get("crv") != Some(want_crv) {
                return Err(bad("DPoP proof jwk kty/crv does not match EC alg"));
            }
            let x = get("x").ok_or_else(|| bad("EC JWK missing 'x'"))?;
            let y = get("y").ok_or_else(|| bad("EC JWK missing 'y'"))?;
            DecodingKey::from_ec_components(x, y)
                .map_err(|e| bad(&format!("Invalid EC key: {e}")))?
        }
        _ => {
            return Err(bad(
                "DPoP proof uses unsupported algorithm (only RS256/RS384/RS512/PS256/PS384/PS512/ES256/ES384 allowed)",
            ));
        }
    };

    let mut validation = Validation::new(*alg);
    validation.set_audience(&[""]);
    validation.validate_aud = false;
    validation.validate_exp = false;
    validation.set_required_spec_claims(&["htm", "htu", "iat", "jti"]);

    jsonwebtoken::decode::<DpopClaims>(dpop_proof, &decoding_key, &validation)
        .map(|td| td.claims)
        .map_err(|e| bad(&format!("DPoP proof signature invalid: {e}")))
}

/// Strip the query string and fragment from a URL for `htu` comparison.
fn strip_query(url: &str) -> String {
    // Find first '?' or '#' and truncate there.
    let end = url.find('?').or_else(|| url.find('#')).unwrap_or(url.len());
    url[..end].trim_end_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_query_removes_query_string() {
        assert_eq!(
            strip_query("https://example.com/oauth/token?foo=bar"),
            "https://example.com/oauth/token"
        );
    }

    #[test]
    fn strip_query_leaves_plain_url() {
        assert_eq!(
            strip_query("https://example.com/oauth/token"),
            "https://example.com/oauth/token"
        );
    }

    #[actix_web::test]
    async fn dpop_replay_store_rejects_duplicate_jti() {
        let store = DpopReplayStore::new();
        let ttl = Duration::from_secs(60);
        store.check_and_insert("test-jti", ttl).await.unwrap();
        let result = store.check_and_insert("test-jti", ttl).await;
        assert!(result.is_err());
    }

    #[actix_web::test]
    async fn dpop_replay_store_accepts_different_jti() {
        let store = DpopReplayStore::new();
        let ttl = Duration::from_secs(60);
        store.check_and_insert("jti-1", ttl).await.unwrap();
        store.check_and_insert("jti-2", ttl).await.unwrap();
    }

    #[test]
    fn compute_ath_is_base64url_sha256_of_the_token() {
        // SHA-256("abc") — RFC 6234 test vector.
        let expected = general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(b"abc"));
        assert_eq!(compute_ath("abc"), expected);
        assert!(!compute_ath("abc").contains('='), "ath must be unpadded");
    }
}
