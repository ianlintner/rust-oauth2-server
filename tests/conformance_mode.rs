//! Black-box tests for conformance test mode (SUT interface of
//! `ianlintner/oauth2-conformance`): spawn the real server binary and drive it
//! over HTTP, because the production guard and the seed run in `run()`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_rust_oauth2_server");
const JWT_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1tFEmvB6bs";
// S256(VERIFIER)
const CHALLENGE: &str = "6flGpdlD1lnAKqCv6S2yPx8oaGlOgMPdFCrAVB-xI1k";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn seed_file(dir: &tempfile::TempDir, port: u16) -> std::path::PathBuf {
    let path = dir.path().join("seed.yaml");
    std::fs::write(
        &path,
        format!(
            "issuer: http://127.0.0.1:{port}
signingKeys:
  - {{kid: conf-rs256, alg: RS256, use: sig}}
clients:
  - client_id: client-a
    client_secret: test-only-secret
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: [https://client.example/callback]
    grant_types: [authorization_code, refresh_token]
users:
  - username: alice
    password: test-only-password
"
        ),
    )
    .unwrap();
    path
}

fn command(port: u16, env: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("OAUTH2_SERVER_HOST", "127.0.0.1")
        .env("OAUTH2_SERVER_PORT", port.to_string())
        .env("OAUTH2_DATABASE_URL", "sqlite::memory:")
        .env("OAUTH2_JWT_SECRET", JWT_SECRET)
        .env("OAUTH2_ALLOW_INSECURE_DEFAULTS", "1")
        .env("RUST_LOG", "error")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run to completion and return (success, combined output). Fails the test if
/// the process is still running after a generous timeout (it must abort).
fn run_expecting_exit(mut cmd: Command) -> (bool, String) {
    let mut child = cmd.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("server did not exit: conformance guard failed open");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    (status.success(), out)
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn wait_ready(base: &str, server: &mut Server) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut s) = server.0.stderr.take() {
                let _ = s.read_to_string(&mut err);
            }
            panic!("server exited early ({status}): {err}");
        }
        if let Ok(resp) = http().get(format!("{base}/ready")).send().await {
            if resp.status() == 200 {
                return resp.json().await.unwrap();
            }
        }
        assert!(Instant::now() < deadline, "server never became ready");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn cookie_of(resp: &reqwest::Response) -> Option<String> {
    let cookies: Vec<_> = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .map(str::to_string)
        .collect();
    (!cookies.is_empty()).then(|| cookies.join("; "))
}

/// POST an `application/x-www-form-urlencoded` body without depending on the
/// `form` feature of the shared reqwest test dependency.
fn post_form(
    client: &reqwest::Client,
    url: &str,
    fields: &[(&str, &str)],
) -> reqwest::RequestBuilder {
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    let body = fields
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                utf8_percent_encode(k, NON_ALPHANUMERIC),
                utf8_percent_encode(v, NON_ALPHANUMERIC)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    client
        .post(url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
}

fn spawn_conformance(port: u16, seed: &std::path::Path) -> (String, Server) {
    let env = [
        ("OAUTH2_CONFORMANCE_MODE", "1"),
        ("OAUTH2_CONFORMANCE_SEED", seed.to_str().unwrap()),
        ("OAUTH2_ENV", "test"),
    ];
    (
        format!("http://127.0.0.1:{port}"),
        Server(command(port, &env).spawn().unwrap()),
    )
}

async fn get_json(url: &str) -> serde_json::Value {
    http().get(url).send().await.unwrap().json().await.unwrap()
}

async fn post_json(url: &str, body: &serde_json::Value) -> serde_json::Value {
    http()
        .post(url)
        .json(body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn conformance_mode_serves_seeded_flow_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = seed_file(&dir, port);
    let (base, mut server) = spawn_conformance(port, &seed);

    // Readiness reports the applied seed (counts and kids only).
    let ready = wait_ready(&base, &mut server).await;
    assert_eq!(ready["conformance"]["seed_applied"], true);
    assert_eq!(ready["conformance"]["clients"], 1);
    assert_eq!(ready["conformance"]["users"], 1);
    assert_eq!(ready["conformance"]["signing_key_ids"][0], "conf-rs256");
    let ready_text = ready.to_string();
    assert!(
        !ready_text.contains("test-only"),
        "readiness leaked a credential"
    );

    // Seeded issuer and signing key are what the server publishes.
    let disco = get_json(&format!("{base}/.well-known/openid-configuration")).await;
    assert_eq!(disco["issuer"], base);
    assert_eq!(
        disco["id_token_signing_alg_values_supported"],
        serde_json::json!(["RS256"])
    );
    let jwks = get_json(&format!("{base}/.well-known/jwks.json")).await;
    assert!(jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k["kid"] == "conf-rs256"));

    // Non-interactive login with the seeded user, then authorize.
    let query = format!(
        "response_type=code&client_id=client-a&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback\
         &scope=openid&state=xyz&code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let authorize_url = format!("{base}/oauth/authorize?{query}");
    let first = http().get(&authorize_url).send().await.unwrap();
    assert_eq!(first.status(), 302);
    let cookie = cookie_of(&first).expect("authorize starts a session");

    let login = post_form(
        &http(),
        &format!("{base}/auth/login"),
        &[("username", "alice"), ("password", "test-only-password")],
    )
    .header("cookie", &cookie)
    .send()
    .await
    .unwrap();
    assert!(login.status().is_redirection());
    let cookie = cookie_of(&login).unwrap_or(cookie);

    let granted = http()
        .get(&authorize_url)
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(granted.status(), 302);
    let location = granted.headers()["location"].to_str().unwrap().to_string();
    let redirect = reqwest::Url::parse(&location).unwrap();
    assert_eq!(redirect.host_str(), Some("client.example"));
    let params: std::collections::HashMap<_, _> = redirect.query_pairs().into_owned().collect();
    assert_eq!(params["state"], "xyz");
    assert_eq!(
        params["iss"], base,
        "RFC 9207 iss must be the seeded issuer"
    );

    // Seeded client secret works at the token endpoint.
    let token = post_form(
        &http(),
        &format!("{base}/oauth/token"),
        &[
            ("grant_type", "authorization_code"),
            ("code", params["code"].as_str()),
            ("code_verifier", VERIFIER),
            ("redirect_uri", "https://client.example/callback"),
        ],
    )
    .basic_auth("client-a", Some("test-only-secret"))
    .send()
    .await
    .unwrap();
    assert_eq!(token.status(), 200);
    assert_eq!(token.headers()["cache-control"], "no-store");
    let token_body: serde_json::Value = token.json().await.unwrap();
    let id_token = token_body["id_token"]
        .as_str()
        .expect("openid token response must carry an id_token");
    let header = jsonwebtoken::decode_header(id_token).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    assert_eq!(header.kid.as_deref(), Some("conf-rs256"));

    // Redeem a live refresh JWT, then age the rotated one beyond its own
    // signed expiry (not the much shorter lifetime of the access-token row).
    let refresh = |value: &str| {
        post_form(
            &http(),
            &format!("{base}/oauth/token"),
            &[("grant_type", "refresh_token"), ("refresh_token", value)],
        )
        .basic_auth("client-a", Some("test-only-secret"))
        .send()
    };
    let rotated = refresh(token_body["refresh_token"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(rotated.status(), 200);
    let rotated: serde_json::Value = rotated.json().await.unwrap();
    let rt = rotated["refresh_token"].as_str().unwrap();
    let claims = oauth2_core::Claims::decode_unverified(rt).unwrap();
    let now = advance_clock(&base, claims.exp - claims.iat + 61).await;
    assert!(now > claims.exp + 60);
    let expired = refresh(rt).await.unwrap();
    assert_eq!(expired.status(), 400);
    let err: serde_json::Value = expired.json().await.unwrap();
    assert_eq!(err["error"], "invalid_grant");
    assert_eq!(err["error_description"], "Refresh token is expired");

    // The seed replaces the default admin/changeme account: in conformance
    // mode only seeded identities exist, so admin/changeme must be rejected.
    let admin = post_form(
        &http(),
        &format!("{base}/auth/login"),
        &[("username", "admin"), ("password", "changeme")],
    )
    .send()
    .await
    .unwrap();
    // A rejected credential redirects back to the login form with an error.
    let location = admin
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        admin.status().is_redirection() && location.contains("error=invalid_credentials"),
        "default admin must not be seeded into conformance mode (got {location:?})"
    );
}

#[tokio::test]
async fn mode_off_by_default_ignores_seed_and_reports_no_conformance() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = seed_file(&dir, port);
    let base = format!("http://127.0.0.1:{port}");
    // Seed path present, mode switch absent: the seed must be ignored.
    let env = [
        ("OAUTH2_CONFORMANCE_SEED", seed.to_str().unwrap()),
        ("OAUTH2_SEED_PASSWORD", "a-real-seed-password-1"),
    ];
    let mut server = Server(command(port, &env).spawn().unwrap());
    assert!(wait_ready(&base, &mut server)
        .await
        .get("conformance")
        .is_none());
    let jwks = get_json(&format!("{base}/.well-known/jwks.json")).await;
    assert!(!jwks.to_string().contains("conf-rs256"));
}

fn refused(env: &[(&str, &str)], expect: &str) {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = seed_file(&dir, port);
    let mut all = vec![
        ("OAUTH2_CONFORMANCE_MODE", "1"),
        ("OAUTH2_CONFORMANCE_SEED", seed.to_str().unwrap()),
    ];
    all.extend_from_slice(env);
    let (ok, out) = run_expecting_exit(command(port, &all));
    assert!(!ok, "must abort: {out}");
    assert!(out.contains(expect), "expected {expect:?} in: {out}");
    assert!(
        TcpListener::bind(("127.0.0.1", port)).is_ok(),
        "server must not have bound a port"
    );
}

#[test]
fn production_profile_with_conformance_mode_fails_closed() {
    refused(&[("OAUTH2_ENV", "production")], "conformance mode refused");
    refused(&[("APP_ENV", "prod")], "conformance mode refused");
}

#[test]
fn persistent_database_with_conformance_mode_fails_closed() {
    refused(
        &[
            ("OAUTH2_ENV", "test"),
            ("OAUTH2_DATABASE_URL", "postgres://u:p@127.0.0.1:1/db"),
        ],
        "sqlite::memory:",
    );
}

#[test]
fn invalid_or_missing_seed_fails_closed() {
    let port = free_port();
    let (ok, out) = run_expecting_exit(command(port, &[("OAUTH2_CONFORMANCE_MODE", "1")]));
    assert!(!ok && out.contains("OAUTH2_CONFORMANCE_SEED"), "{out}");

    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.yaml");
    std::fs::write(&bad, "issuer: http://x\nclients: []\nusers: []\nextra: 1\n").unwrap();
    let bad_ver = dir.path().join("bad-ver.yaml");
    let ver_yaml = "seed_version: 2\nissuer: http://x\nclients: []\nusers: []\n";
    std::fs::write(&bad_ver, ver_yaml).unwrap();
    for (path, expect) in [
        ("/nonexistent/seed.yaml", "cannot read seed file"),
        (
            bad.to_str().unwrap(),
            "clients must contain at least one client",
        ),
        (bad_ver.to_str().unwrap(), "unsupported seed_version"),
    ] {
        let env = [
            ("OAUTH2_CONFORMANCE_MODE", "1"),
            ("OAUTH2_CONFORMANCE_SEED", path),
        ];
        let (ok, out) = run_expecting_exit(command(port, &env));
        assert!(!ok && out.contains(expect), "expected {expect:?} in: {out}");
    }
}

// ── SUT interface v2 (contract §7): capabilities + DPoP nonce mode ──────────

fn v2_seed_file(dir: &tempfile::TempDir, port: u16) -> std::path::PathBuf {
    let path = dir.path().join("seed-v2.yaml");
    std::fs::write(
        &path,
        format!(
            "issuer: http://127.0.0.1:{port}
clients:
  - client_id: client-cc
    client_secret: test-only-cc-secret
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: [https://client.example/callback]
    grant_types: [client_credentials]
  - client_id: client-jwt
    token_endpoint_auth_method: private_key_jwt
    redirect_uris: [https://client.example/callback]
    grant_types: [client_credentials]
    jwks:
      keys:
        - {{kty: EC, kid: client-assertion, crv: P-256, alg: ES256, x: MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4, y: 4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM}}
  - {{client_id: client-par, client_secret: test-only-par-secret, token_endpoint_auth_method: client_secret_basic, redirect_uris: [https://client.example/callback], grant_types: [authorization_code]}}
  - {{client_id: client-dev, client_secret: test-only-dev-secret, token_endpoint_auth_method: client_secret_basic, redirect_uris: [https://client.example/callback], grant_types: [urn:ietf:params:oauth:grant-type:device_code]}}
users:
  - username: alice
    password: test-only-password
"
        ),
    )
    .unwrap();
    path
}

fn dpop_proof(htu: &str, jti: &str, nonce: Option<&str>) -> String {
    let mut extra: Vec<(&str, serde_json::Value)> = vec![("jti", jti.into())];
    if let Some(n) = nonce {
        extra.push(("nonce", n.into()));
    }
    dpop_proof_ex("POST", htu, &extra, 0)
}

fn dpop_keys() -> &'static [(String, serde_json::Value, String)] {
    use base64::{engine::general_purpose, Engine as _};
    use oauth2_core::models::key_set::RsaComponentBytes;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    use sha2::Digest as _;
    static KEYS: std::sync::OnceLock<Vec<(String, serde_json::Value, String)>> =
        std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        (0..2)
            .map(|_| {
                let sk = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
                let pk = rsa::PublicKey::from(&sk);
                let pem = sk
                    .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
                    .unwrap()
                    .to_string();
                let n = general_purpose::URL_SAFE_NO_PAD.encode(pk.n().to_bytes_be());
                let e = general_purpose::URL_SAFE_NO_PAD.encode(pk.e().to_bytes_be());
                let canon = format!("{{\"e\":\"{e}\",\"kty\":\"RSA\",\"n\":\"{n}\"}}");
                let jkt = general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(canon));
                (pem, serde_json::json!({"kty": "RSA", "n": n, "e": e}), jkt)
            })
            .collect()
    })
}

/// DPoP proof (`dpop+jwt`) over `method`/`htu`; extra claims merge in. `key` 1
/// signs with a second, unrelated RSA key (wrong-key tests).
fn dpop_proof_ex(method: &str, htu: &str, extra: &[(&str, serde_json::Value)], key: u8) -> String {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    let (pem, jwk, _) = &dpop_keys()[usize::from(key)];
    let mut h = Header::new(Algorithm::RS256);
    h.typ = Some("dpop+jwt".to_string());
    h.jwk = Some(serde_json::from_value(jwk.clone()).unwrap());
    let mut c =
        serde_json::json!({"htm": method, "htu": htu, "iat": chrono::Utc::now().timestamp()});
    for (k, v) in extra {
        c[*k] = v.clone();
    }
    encode(&h, &c, &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap()).unwrap()
}

fn ath_of(at: &str) -> String {
    use base64::{engine::general_purpose, Engine as _};
    use sha2::Digest as _;
    general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(at.as_bytes()))
}

async fn cc_token(base: &str, proof: &str) -> reqwest::Response {
    post_form(
        &http(),
        &format!("{base}/oauth/token"),
        &[("grant_type", "client_credentials")],
    )
    .basic_auth("client-cc", Some("test-only-cc-secret"))
    .header("DPoP", proof)
    .send()
    .await
    .unwrap()
}

#[tokio::test]
async fn v2_capabilities_and_dpop_nonce_mode_in_conformance_mode() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = v2_seed_file(&dir, port);
    let (base, mut server) = spawn_conformance(port, &seed);
    let ready = wait_ready(&base, &mut server).await;
    assert_eq!(ready["conformance"]["clients"], 4);

    let caps = get_json(&format!("{base}/conformance/capabilities")).await;
    assert_eq!(caps["interface_version"], 2);
    assert_eq!(
        caps["capabilities"],
        serde_json::json!(["dpop-nonce-mode", "storage-fault", "test-clock"])
    );
    assert!(caps.get("mtls").is_none() && caps.get("instances").is_none());

    // Default: nonce not required.
    let htu = format!("{base}/oauth/token");
    assert_eq!(
        cc_token(&base, &dpop_proof(&htu, "jti-default", None))
            .await
            .status(),
        200
    );

    // Malformed toggle bodies are 400.
    for body in [
        r#"{}"#,
        r#"{"required": 1}"#,
        r#"{"required": "true"}"#,
        r#"{"required": true, "x": 2}"#,
    ] {
        let r = http()
            .post(format!("{base}/conformance/dpop-nonce"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "body {body:?}");
    }

    // Toggle on.
    let on = post_json(
        &format!("{base}/conformance/dpop-nonce"),
        &serde_json::json!({"required": true}),
    )
    .await;
    assert_eq!(on["required"], true);

    // Proof without nonce → use_dpop_nonce + fresh DPoP-Nonce header.
    let resp = cc_token(&base, &dpop_proof(&htu, "jti-no-nonce", None)).await;
    assert_eq!(resp.status(), 400);
    let nonce = resp.headers()["dpop-nonce"].to_str().unwrap().to_string();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "use_dpop_nonce");

    // Retry with the issued nonce succeeds and the token is DPoP-bound.
    let ok = cc_token(&base, &dpop_proof(&htu, "jti-with-nonce", Some(&nonce))).await;
    let ok_status = ok.status();
    let ok_text = ok.text().await.unwrap();
    assert_eq!(ok_status, 200, "retry body: {ok_text}");
    let ok_body: serde_json::Value = serde_json::from_str(&ok_text).unwrap();
    assert_eq!(ok_body["token_type"], "DPoP");

    // Forged nonce → 400 use_dpop_nonce + fresh DPoP-Nonce header (RFC 9449 §8).
    for bad in ["AAECAwQFBgcICQoLDA0ODw", "AAAA"] {
        let forged = cc_token(&base, &dpop_proof(&htu, &format!("jti-f-{bad}"), Some(bad))).await;
        assert_eq!(forged.status(), 400);
        let hdr = forged
            .headers()
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok());
        assert!(hdr.is_some_and(|s| !s.is_empty()), "missing DPoP-Nonce");
        let fb: serde_json::Value = forged.json().await.unwrap();
        assert_eq!(fb["error"], "use_dpop_nonce");
    }

    // Toggle off restores the default.
    let off = post_json(
        &format!("{base}/conformance/dpop-nonce"),
        &serde_json::json!({"required": false}),
    )
    .await;
    assert_eq!(off["required"], false);
    assert_eq!(
        cc_token(&base, &dpop_proof(&htu, "jti-off", None))
            .await
            .status(),
        200
    );
}

#[tokio::test]
async fn v2_endpoints_do_not_exist_outside_conformance_mode() {
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let env = [("OAUTH2_SEED_PASSWORD", "a-real-seed-password-1")];
    let mut server = Server(command(port, &env).spawn().unwrap());
    wait_ready(&base, &mut server).await;
    let h = http();
    let caps = h
        .get(format!("{base}/conformance/capabilities"))
        .send()
        .await
        .unwrap();
    assert_eq!(caps.status(), 404);
    for (p, b) in [
        ("dpop-nonce", serde_json::json!({"required": true})),
        ("storage-fault", serde_json::json!({"enabled": true})),
        ("clock", serde_json::json!({"advance_seconds": 1})),
    ] {
        let r = h
            .post(format!("{base}/conformance/{p}"))
            .json(&b)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{p} must not exist in normal mode");
    }
}

// ── SUT interface v2 §7.9: storage-fault + readiness 503 ─────────────────────

/// POST /conformance/storage-fault makes /ready answer 503 with
/// storage-unhealthy body; clearing restores 200. /health stays 200 (§7.9).
#[tokio::test]
async fn v2_storage_fault_flips_ready_to_503_and_back() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = v2_seed_file(&dir, port);
    let (base, mut server) = spawn_conformance(port, &seed);
    assert_eq!(
        wait_ready(&base, &mut server).await["checks"]["database"],
        "ok"
    );
    let (h, sf) = (http(), format!("{base}/conformance/storage-fault"));
    let ready_url = format!("{base}/ready");
    let get_ready = || {
        h.get(&ready_url)
            .header("accept", "application/json")
            .send()
    };
    assert_eq!(
        post_json(&sf, &serde_json::json!({"enabled": true})).await["enabled"],
        true
    );
    let f = get_ready().await.unwrap();
    assert_eq!(f.status(), 503, "fault must be observed by /ready");
    let fb: serde_json::Value = f.json().await.unwrap();
    assert_eq!(fb["checks"]["database"], "unavailable");
    let health = h.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), 200);
    assert_eq!(
        post_json(&sf, &serde_json::json!({"enabled": false})).await["enabled"],
        false
    );
    let r = get_ready().await.unwrap();
    assert_eq!(r.status(), 200);
    let rb: serde_json::Value = r.json().await.unwrap();
    assert_eq!(
        (&rb["status"], &rb["checks"]["database"]),
        (&"ready".into(), &"ok".into())
    );
}

/// Malformed bodies are 400 and leave the fault state unchanged.
#[tokio::test]
async fn v2_storage_fault_rejects_bad_bodies_without_changing_state() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = v2_seed_file(&dir, port);
    let (base, mut server) = spawn_conformance(port, &seed);
    wait_ready(&base, &mut server).await;

    for body in [
        "{}",
        r#"{"enabled":"yes"}"#,
        "not json",
        r#"{"enabled":true,"extra":1}"#,
    ] {
        let r = http()
            .post(format!("{base}/conformance/storage-fault"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "body {body:?}");
    }
    assert_eq!(
        http()
            .get(format!("{base}/ready"))
            .send()
            .await
            .unwrap()
            .status(),
        200,
        "bad bodies must not toggle the fault"
    );
}

// ── SUT interface v2 §7.6: conformance mTLS listener ─────────────────────────

#[tokio::test]
async fn v2_mtls_listener_enforces_client_certs_and_advertises_capability() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use sha2::{Digest, Sha256};
    use std::process::Command;

    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();

    let run_openssl = |args: &str| {
        let out = Command::new("openssl")
            .current_dir(p)
            .args(args.split_whitespace())
            .output()
            .expect("openssl binary available");
        assert!(
            out.status.success(),
            "openssl exited {:?}",
            out.status.code()
        );
    };

    // 1. CA key + self-signed CA cert
    let ca_cert = p.join("ca.pem");
    run_openssl("req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key.pem -out ca.pem -days 30 -subj /CN=test-mtls-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign");

    // 2. Server cert (SAN=IP:127.0.0.1,DNS:localhost) signed by CA
    let (srv_key, srv_cert) = (p.join("server.key.pem"), p.join("server.pem"));
    std::fs::write(
        p.join("server.ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    run_openssl("req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout server.key.pem -out server.csr -subj /CN=localhost");
    run_openssl("x509 -req -in server.csr -CA ca.pem -CAkey ca.key.pem -CAcreateserial -out server.pem -days 30 -extfile server.ext");

    // 3. Two CA-trusted client certs: matching DN and wrong DN
    std::fs::write(
        p.join("client.ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();
    let issue_client = |name: &str, subj: &str| {
        run_openssl(&format!("req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout {name}.key.pem -out {name}.csr -subj {subj}"));
        run_openssl(&format!("x509 -req -in {name}.csr -CA ca.pem -CAkey ca.key.pem -CAcreateserial -out {name}.pem -days 30 -extfile client.ext"));
        run_openssl(&format!("x509 -in {name}.pem -outform DER -out {name}.der"));
        (
            p.join(format!("{name}.pem")),
            p.join(format!("{name}.key.pem")),
            p.join(format!("{name}.der")),
        )
    };
    let (cert_a, key_a, der_a) = issue_client("client-a", "/O=oauth2-conformance/CN=client-mtls");
    let (cert_wrong, key_wrong, _) =
        issue_client("client-wrong", "/O=oauth2-conformance/CN=client-wrong-dn");

    let ca_pem = std::fs::read_to_string(&ca_cert).unwrap();
    let indented_ca = ca_pem
        .lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n");

    let http_port = free_port();
    let mtls_port = free_port();
    let base = format!("http://127.0.0.1:{http_port}");
    let mtls_base = format!("https://127.0.0.1:{mtls_port}");
    let mtls_addr = format!("127.0.0.1:{mtls_port}");
    let seed_path = p.join("seed-mtls.yaml");
    std::fs::write(
        &seed_path,
        format!(
            "seed_version: 1
issuer: {base}
mtls:
  client_ca: |
{indented_ca}
clients:
  - client_id: client-mtls
    token_endpoint_auth_method: tls_client_auth
    tls_client_auth_subject_dn: \"CN=client-mtls,O=oauth2-conformance\"
    tls_client_certificate_bound_access_tokens: true
    redirect_uris: [https://client.example/callback]
    grant_types: [authorization_code, client_credentials]
    scopes: [openid, read]
users:
  - username: alice
    password: test-only-password
"
        ),
    )
    .unwrap();

    let mut server = Server(
        command(
            http_port,
            &[
                ("OAUTH2_CONFORMANCE_MODE", "1"),
                ("OAUTH2_CONFORMANCE_SEED", seed_path.to_str().unwrap()),
                ("OAUTH2_CONFORMANCE_MTLS_ADDR", &mtls_addr),
                ("OAUTH2_CONFORMANCE_MTLS_CERT", srv_cert.to_str().unwrap()),
                ("OAUTH2_CONFORMANCE_MTLS_KEY", srv_key.to_str().unwrap()),
                ("OAUTH2_CONFORMANCE_MTLS_BASE_URL", &mtls_base),
                ("OAUTH2_ENV", "test"),
            ],
        )
        .spawn()
        .unwrap(),
    );
    wait_ready(&base, &mut server).await;

    // Capabilities advertises `mtls` and `mtls.base_url`.
    let caps = get_json(&format!("{base}/conformance/capabilities")).await;
    assert!(
        caps["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "mtls"),
        "expected mtls capability in {caps}"
    );
    assert_eq!(caps["mtls"]["base_url"], mtls_base);

    let root_ca = reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap();
    let build_mtls_client = |cert_path: Option<&std::path::Path>,
                             key_path: Option<&std::path::Path>| {
        let mut builder = reqwest::Client::builder()
            .add_root_certificate(root_ca.clone())
            .redirect(reqwest::redirect::Policy::none());
        if let (Some(cp), Some(kp)) = (cert_path, key_path) {
            let mut combined = std::fs::read(cp).unwrap();
            combined.push(b'\n');
            combined.extend_from_slice(&std::fs::read(kp).unwrap());
            let ident = reqwest::Identity::from_pem(&combined).unwrap();
            builder = builder.identity(ident);
        }
        builder.build().unwrap()
    };

    // Valid client cert A succeeds and returns a JWT with matching cnf.x5t#S256.
    let tok_url = format!("{mtls_base}/oauth/token");
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", "client-mtls"),
    ];
    let ok_resp = post_form(
        &build_mtls_client(Some(&cert_a), Some(&key_a)),
        &tok_url,
        &form,
    )
    .send()
    .await
    .unwrap();
    let ok_status = ok_resp.status();
    let ok_json: serde_json::Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_status, 200, "mTLS token failed: {ok_json}");
    let at = ok_json["access_token"].as_str().unwrap();
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(at.split('.').nth(1).unwrap())
        .unwrap();
    let payload_json: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
    let expected_x5t = URL_SAFE_NO_PAD.encode(Sha256::digest(std::fs::read(&der_a).unwrap()));
    assert_eq!(payload_json["cnf"]["x5t#S256"], expected_x5t);

    // Wrong Subject DN cert fails at app level with 401 invalid_client.
    let wrong_resp = post_form(
        &build_mtls_client(Some(&cert_wrong), Some(&key_wrong)),
        &tok_url,
        &form,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(wrong_resp.status(), 401);
    assert_eq!(
        wrong_resp.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_client"
    );

    // No client cert completes TLS handshake (`allow_unauthenticated`) and fails cleanly (401).
    let no_cert_resp = post_form(&build_mtls_client(None, None), &tok_url, &form)
        .send()
        .await
        .unwrap();
    assert_eq!(no_cert_resp.status(), 401);

    // Plain HTTP port strips spoofed X-Client-Cert-Thumbprint / X-SSL-Client-S-DN headers.
    let spoof_resp = post_form(&http(), &format!("{base}/oauth/token"), &form)
        .header("X-Client-Cert-Thumbprint", &expected_x5t)
        .header("X-SSL-Client-S-DN", "CN=client-mtls,O=oauth2-conformance")
        .send()
        .await
        .unwrap();
    assert_eq!(
        spoof_resp.status(),
        401,
        "spoofed client cert headers must be stripped"
    );
}

/// The contract repo's `examples/seed-logout.yaml` (§7.8), issuer on this port.
fn logout_seed(dir: &tempfile::TempDir, port: u16, backchannel: &str) -> String {
    let path = dir.path().join("seed-logout.yaml");
    let seed = format!(
        "seed_version: 1
issuer: http://127.0.0.1:{port}
clients:
  - client_id: client-logout
    client_secret: test-only-logout-secret
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: [https://client.example/callback]
    grant_types: [authorization_code]
    scopes: [openid]
    post_logout_redirect_uris: [https://client.example/logged-out]
    backchannel_logout_uri: {backchannel}
    backchannel_logout_session_required: true
users:
  - username: alice
    password: test-only-password
    auto_approve_clients: [client-logout]
"
    );
    std::fs::write(&path, seed).unwrap();
    path.to_str().unwrap().to_string()
}

#[test]
fn logout_seed_with_an_unsafe_notification_uri_fails_closed() {
    for (uri, expect) in [
        ("http://rp.example/backchannel", "must use https"),
        ("'https://rp.example/backchannel#part'", "has a fragment"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let seed = logout_seed(&dir, free_port(), uri);
        // The later seed variable wins over the one `refused` sets.
        refused(&[("OAUTH2_CONFORMANCE_SEED", &seed)], expect);
    }
}

#[tokio::test]
async fn logout_seed_registers_the_redirect_and_the_loopback_receiver() {
    let receiver = TcpListener::bind("127.0.0.1:0").unwrap();
    let uri = format!("http://{}/bc-logout", receiver.local_addr().unwrap());
    let notice = std::thread::spawn(move || {
        let (mut stream, _) = receiver.accept().unwrap();
        let (mut text, mut buf) = (String::new(), [0u8; 4096]);
        while !text.contains("logout_token=") {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0, "closed early: {text}");
            text.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
        text
    });
    let (dir, port) = (tempfile::tempdir().unwrap(), free_port());
    let seed = logout_seed(&dir, port, &uri);
    let mut cmd = command(port, &[("OAUTH2_CONFORMANCE_MODE", "1")]);
    let child = cmd.env("OAUTH2_CONFORMANCE_SEED", &seed).spawn();
    let mut server = Server(child.unwrap());
    let base = format!("http://127.0.0.1:{port}");
    wait_ready(&base, &mut server).await;

    let user = [("username", "alice"), ("password", "test-only-password")];
    let login = post_form(&http(), &format!("{base}/auth/login"), &user);
    let mut cookie = cookie_of(&login.send().await.unwrap()).expect("session");
    let back = "https%3A%2F%2Fclient.example%2F";
    for (path, status, location) in [
        (format!("authorize?response_type=code&client_id=client-logout&redirect_uri={back}callback&scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256"), 302, "https://client.example/callback?"),
        (format!("logout?post_logout_redirect_uri={back}elsewhere"), 400, ""),
        (format!("logout?post_logout_redirect_uri={back}logged-out&state=bye"), 302, "https://client.example/logged-out?state=bye"),
    ] {
        let get = http().get(format!("{base}/oauth/{path}")).header("cookie", &cookie);
        let resp = get.send().await.unwrap();
        assert_eq!(resp.status(), status, "{path}");
        let to = resp.headers().get("location").map_or("", |v| v.to_str().unwrap());
        assert!(to.starts_with(location), "{path} -> {to}");
        cookie = cookie_of(&resp).unwrap_or(cookie);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !notice.is_finished() {
        assert!(Instant::now() < deadline, "seeded receiver never called");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(notice.join().unwrap().starts_with("POST /bc-logout "));
}

/// GET `htu` with `Authorization` (+ optional `DPoP` proof) → response.
async fn dpop_get(htu: &str, auth: &str, proof: Option<&str>) -> (u16, reqwest::header::HeaderMap) {
    let mut r = http().get(htu).header("authorization", auth);
    if let Some(p) = proof {
        r = r.header("dpop", p);
    }
    let resp = r.send().await.unwrap();
    (resp.status().as_u16(), resp.headers().clone())
}

#[tokio::test]
async fn userinfo_dpop_ath_and_key_binding() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = seed_file(&dir, port);
    let (base, mut s) = spawn_conformance(port, &seed);
    let h = http();
    wait_ready(&base, &mut s).await;
    let q0 = "response_type=code&client_id=client-a&scope=openid&state=xyz";
    let url = format!("{base}/oauth/authorize?{q0}&code_challenge_method=S256&code_challenge={CHALLENGE}&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback");
    let c = cookie_of(&h.get(&url).send().await.unwrap()).expect("session");
    let lp = [("username", "alice"), ("password", "test-only-password")];
    let c = cookie_of(
        &post_form(&h, &format!("{base}/auth/login"), &lp)
            .header("cookie", &c)
            .send()
            .await
            .unwrap(),
    )
    .unwrap_or(c);
    let r = h.get(&url).header("cookie", &c).send().await.unwrap();
    let loc = r.headers()["location"].to_str().unwrap().to_string();
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("code_verifier", VERIFIER),
        ("redirect_uri", "https://client.example/callback"),
    ];
    let pf = dpop_proof(&format!("{base}/oauth/token"), "jti-code", None);
    let resp = post_form(&h, &format!("{base}/oauth/token"), &form)
        .basic_auth("client-a", Some("test-only-secret"))
        .header("DPoP", pf);
    let b: serde_json::Value = resp.send().await.unwrap().json().await.unwrap();
    assert_eq!(b["token_type"], "DPoP");
    let at = b["access_token"].as_str().unwrap().to_string();
    let idc = jsonwebtoken::dangerous::insecure_decode::<serde_json::Value>(
        b["id_token"].as_str().unwrap(),
    )
    .unwrap()
    .claims;
    assert!(idc["auth_time"].as_i64().is_some_and(|t| t > 0), "{idc}");
    let htu = format!("{base}/oauth/userinfo");
    let (auth, ath) = (format!("DPoP {at}"), ath_of(&at));
    let p = |jti: &str, a: Option<&str>, n: Option<&str>, k: u8| {
        let mut e: Vec<(&str, serde_json::Value)> = vec![("jti", jti.into())];
        e.extend(a.map(|a| ("ath", a.into())));
        e.extend(n.map(|n| ("nonce", n.into())));
        dpop_proof_ex("GET", &htu, &e, k)
    };
    let bad = ath_of("other");
    for (jti, a, k, want) in [
        ("ok", Some(ath.as_str()), 0u8, 200),
        ("na", None, 0, 401),
        ("ba", Some(bad.as_str()), 0, 401),
        ("wk", Some(ath.as_str()), 1, 401),
    ] {
        assert_eq!(
            dpop_get(&htu, &auth, Some(&p(jti, a, None, k))).await.0,
            want,
            "{jti}"
        );
    }
    assert_eq!(dpop_get(&htu, &auth, None).await.0, 401);
    assert_eq!(dpop_get(&htu, &format!("Bearer {at}"), None).await.0, 401);
    // RFC 9449 §6.2: introspection of a DPoP-bound token reports token_type DPoP.
    let iurl = format!("{base}/oauth/introspect");
    let ib: serde_json::Value = post_form(&h, &iurl, &[("token", at.as_str())])
        .basic_auth("client-a", Some("test-only-secret"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ib["active"], true, "{ib}");
    assert_eq!(ib["token_type"], "DPoP", "{ib}");
    // RFC 9449 §8: nonce challenge returns 401 use_dpop_nonce + no-store + DPoP-Nonce.
    post_json(
        &format!("{base}/conformance/dpop-nonce"),
        &serde_json::json!({"required": true}),
    )
    .await;
    let (st, wrong) = dpop_get(&htu, &auth, Some(&p("wrong", Some(&ath), None, 1))).await;
    assert_eq!(st, 401);
    assert!(wrong["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("invalid_token"));
    assert!(!wrong.contains_key("dpop-nonce"));
    let (st, hh) = dpop_get(&htu, &auth, Some(&p("ch", Some(&ath), None, 0))).await;
    assert_eq!(st, 401);
    assert!(hh["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("use_dpop_nonce"));
    assert_eq!(hh["cache-control"], "no-store");
    let nonce = hh["dpop-nonce"].to_str().unwrap().to_string();
    // A valid nonce does not let the wrong key consume the legitimate JTI.
    assert_eq!(
        dpop_get(&htu, &auth, Some(&p("ch2", Some(&ath), Some(&nonce), 1)))
            .await
            .0,
        401
    );
    assert_eq!(
        dpop_get(&htu, &auth, Some(&p("ch2", Some(&ath), Some(&nonce), 0)))
            .await
            .0,
        200
    );
    // Age both the issued nonce and iat, but not the access token.
    let now = advance_clock(&base, 900).await;
    let stale = p("aged", Some(&ath), Some(&nonce), 0);
    let (st, hdr) = dpop_get(&htu, &auth, Some(&stale)).await;
    assert_eq!(st, 401);
    assert!(hdr["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("use_dpop_nonce"));
    let replacement = hdr["dpop-nonce"].to_str().unwrap();
    assert_ne!(replacement, nonce);
    let retry = dpop_proof_ex(
        "GET",
        &htu,
        &[
            ("jti", "aged".into()),
            ("ath", ath.into()),
            ("nonce", replacement.into()),
            ("iat", now.into()),
        ],
        0,
    );
    assert_eq!(dpop_get(&htu, &auth, Some(&retry)).await.0, 200);
    assert_eq!(dpop_get(&htu, &auth, Some(&retry)).await.0, 401);
}

/// Per-client `dpop_nonce_required` on `/oauth/userinfo` via `storage.get_client`,
/// plus fail-closed `/oauth/token` when `resolve_client` encounters a storage error.
#[actix_web::test]
async fn userinfo_per_client_dpop_nonce_and_token_lookup_fail_closed() {
    use actix::Actor;
    use actix_web::{test, web, App};
    use oauth2_actix::actors::{AuthActor, ClientActor, CreateToken, TokenActor, TokenActorPool};
    use oauth2_actix::handlers::{
        dpop::DpopReplayStore, dpop_nonce::DpopNonceIssuer, wellknown::OidcConfig,
    };
    use oauth2_core::{models::key_set::KeySet, Client, User};
    use std::sync::{Arc, RwLock};

    let issuer = "https://as.example";
    let mk_nonce = || {
        DpopNonceIssuer::new(
            std::array::from_fn(|_| getrandom::u32().unwrap() as u8),
            300,
        )
    };
    let storage = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .unwrap();
    storage.init().await.unwrap();
    let user = User::new("alice".into(), "h".into(), "alice@example.test".into());
    storage.save_user(&user).await.unwrap();
    let mut client = Client::new(
        "c-nonce".into(),
        "sec".into(),
        vec!["https://client.example/cb".into()],
        vec!["authorization_code".into()],
        "openid email".into(),
        "Nonce Client".into(),
    );
    client.dpop_nonce_required = true;
    storage.save_client(&client).await.unwrap();
    let ta = TokenActor::new(storage.clone(), JWT_SECRET.into(), issuer.into()).start();
    let msg = CreateToken {
        user_id: Some(user.id),
        client_id: client.client_id,
        scope: "openid email".into(),
        include_refresh: false,
        token_family: None,
        resources: vec![],
        cnf: Some(serde_json::json!({"jkt": &dpop_keys()[0].2})),
        authorization_details: None,
        act: None,
        ttl_override_secs: None,
        sub_profile: None,
        txn: None,
        span: tracing::Span::current(),
    };
    let tok = ta.send(msg).await.unwrap().unwrap();
    let oidc = OidcConfig {
        issuer: issuer.into(),
        jwt_secret: JWT_SECRET.into(),
        id_token_alg: "HS256".into(),
        id_token_kid: None,
        id_token_private_key_pem: None,
    };
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(TokenActorPool::new(vec![ta])))
            .app_data(web::Data::new(oidc.clone()))
            .app_data(web::Data::new(storage))
            .app_data(web::Data::new(DpopReplayStore::new()))
            .app_data(web::Data::new(mk_nonce()))
            .route(
                "/oauth/userinfo",
                web::get().to(oauth2_actix::handlers::wellknown::userinfo),
            ),
    )
    .await;
    let htu = format!("{issuer}/oauth/userinfo");
    let (ath, auth) = (
        ath_of(&tok.access_token),
        format!("DPoP {}", tok.access_token),
    );
    let ui_req = |p: &str| {
        test::TestRequest::get()
            .uri("/oauth/userinfo")
            .insert_header(("Authorization", auth.as_str()))
            .insert_header(("DPoP", p))
            .to_request()
    };
    let wrong = dpop_proof_ex(
        "GET",
        &htu,
        &[("jti", "pc-wrong".into()), ("ath", ath.clone().into())],
        1,
    );
    let wrong = test::call_service(&app, ui_req(&wrong)).await;
    assert_eq!(wrong.status(), 401);
    assert!(!wrong.headers().contains_key("dpop-nonce"));
    let p1 = dpop_proof_ex(
        "GET",
        &htu,
        &[("jti", "pc-1".into()), ("ath", ath.clone().into())],
        0,
    );
    let r1 = test::call_service(&app, ui_req(&p1)).await;
    assert_eq!(r1.status(), 401);
    let hdr = |r: &actix_web::dev::ServiceResponse, k: &str| {
        r.headers().get(k).unwrap().to_str().unwrap().to_string()
    };
    assert!(hdr(&r1, "www-authenticate").contains("use_dpop_nonce"));
    assert_eq!(hdr(&r1, "cache-control"), "no-store");
    let nonce = hdr(&r1, "dpop-nonce");
    let p2 = dpop_proof_ex(
        "GET",
        &htu,
        &[
            ("jti", "pc-2".into()),
            ("ath", ath.into()),
            ("nonce", nonce.into()),
        ],
        0,
    );
    let r2 = test::call_service(&app, ui_req(&p2)).await;
    assert_eq!(r2.status(), 200);
    assert!(!hdr(&r2, "dpop-nonce").is_empty());
    assert_eq!(hdr(&r2, "cache-control"), "no-store");

    // Fail-closed `/oauth/token` when `storage.get_client` errors (uninitialized DB).
    let broken = oauth2_storage_factory::create_storage("sqlite::memory:")
        .await
        .unwrap();
    let bta = TokenActor::new(broken.clone(), JWT_SECRET.into(), issuer.into()).start();
    let tok_app = test::init_service(
        App::new()
            .app_data(web::Data::new(TokenActorPool::new(vec![bta])))
            .app_data(web::Data::new(ClientActor::new(broken.clone()).start()))
            .app_data(web::Data::new(AuthActor::new(broken).start()))
            .app_data(web::Data::new(JWT_SECRET.to_string()))
            .app_data(web::Data::new(
                oauth2_observability::Metrics::new().unwrap(),
            ))
            .app_data(web::Data::new(oidc))
            .app_data(web::Data::new(Arc::new(RwLock::new(KeySet::default()))))
            .app_data(web::Data::new(false))
            .app_data(web::Data::new(DpopReplayStore::new()))
            .app_data(web::Data::new(mk_nonce()))
            .route(
                "/oauth/token",
                web::post().to(oauth2_actix::handlers::oauth::token),
            ),
    )
    .await;
    let tp = dpop_proof("http://127.0.0.1:8080/oauth/token", "jti-err", None);
    let req = test::TestRequest::post()
        .uri("/oauth/token")
        .insert_header(("Host", "127.0.0.1:8080"))
        .insert_header(("DPoP", tp.as_str()))
        .set_form([
            ("grant_type", "unsupported_grant_type"),
            ("client_id", "c-nonce"),
        ])
        .to_request();
    assert_eq!(test::call_service(&tok_app, req).await.status(), 500);
}

async fn advance_clock(base: &str, seconds: i64) -> i64 {
    let response = post_json(
        &format!("{base}/conformance/clock"),
        &serde_json::json!({"advance_seconds": seconds}),
    )
    .await;
    response["now"].as_i64().expect("clock timestamp")
}

#[tokio::test]
async fn test_clock_signed_request_and_assertion_lifetimes() {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = dir.path().join("jwt.yaml");
    let (pem, jwk, _) = &dpop_keys()[0];
    std::fs::write(&seed, json!({
        "issuer": format!("http://127.0.0.1:{port}"),
        "clients": [{ "client_id": "signed", "token_endpoint_auth_method": "private_key_jwt",
            "redirect_uris": ["https://client.example/callback"],
            "grant_types": ["authorization_code", "client_credentials"], "jwks": {"keys": [jwk]} }],
        "users": [{"username": "alice", "password": "test-only-password"}]
    }).to_string()).unwrap();
    let (base, mut server) = spawn_conformance(port, &seed);
    wait_ready(&base, &mut server).await;
    let key = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
    let sign = |claims| encode(&Header::new(Algorithm::RS256), &claims, &key).unwrap();
    let initial = advance_clock(&base, 0).await;
    let jar = sign(json!({
        "iss": "signed",
        "client_id": "signed",
        "aud": format!("{base}/oauth/authorize"),
        "response_type": "code",
        "redirect_uri": "https://client.example/callback",
        "scope": "openid",
        "exp": initial + 120,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }));
    let authorize = || {
        http().get(format!("{base}/oauth/authorize?client_id=signed&request={jar}&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback")).send()
    };
    assert_eq!(authorize().await.unwrap().status(), 302);
    let assertion = |jti: &str, now: i64| {
        sign(json!({"iss":"signed", "sub":"signed", "aud":base,
        "iat":now, "exp":now + 120, "jti":jti}))
    };
    let redeem = |jwt: &str| {
        post_form(
            &http(),
            &format!("{base}/oauth/token"),
            &[
                ("client_id", "signed"),
                ("grant_type", "client_credentials"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", jwt),
            ],
        )
        .send()
    };
    let first = assertion("reused", initial);
    assert_eq!(redeem(&first).await.unwrap().status(), 200);
    advance_clock(&base, 60).await;
    assert_eq!(redeem(&first).await.unwrap().status(), 401);
    let now = advance_clock(&base, 600).await;
    let jar_error = authorize().await.unwrap();
    assert_eq!(jar_error.status(), 400);
    assert_eq!(
        jar_error.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_request_object"
    );
    assert_eq!(
        redeem(&assertion("unused", initial))
            .await
            .unwrap()
            .status(),
        401
    );
    // Both local and SQL replay entries must have aged; a new assertion is valid.
    let replacement = assertion("reused", now);
    assert_eq!(redeem(&replacement).await.unwrap().status(), 200);
    assert_eq!(redeem(&replacement).await.unwrap().status(), 401);
}

#[tokio::test]
async fn test_clock_advances_expiry_and_nonce_before_iat() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = v2_seed_file(&dir, port);
    let (base, mut server) = spawn_conformance(port, &seed);
    wait_ready(&base, &mut server).await;
    let h = http();
    let clock_url = format!("{base}/conformance/clock");
    for body in [
        r#"{"advance_seconds": -1}"#,
        r#"{"advance_seconds": 31536001}"#,
        r#"{"advance_seconds": false}"#,
        r#"{"advance_seconds": "60"}"#,
        r#"{"advance_seconds": 1.5}"#,
        r#"{"advance_seconds": 1, "x": 2}"#,
    ] {
        let r = h
            .post(&clock_url)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{body}");
    }
    let ok = cc_token(
        &base,
        &dpop_proof(&format!("{base}/oauth/token"), "jti-clock-1", None),
    )
    .await;
    let tok: serde_json::Value = serde_json::from_str(&ok.text().await.unwrap()).unwrap();
    let at = tok["access_token"].as_str().unwrap().to_string();
    // A resource server authenticates itself; it does not hold the client's key.
    let introspect = |id: &'static str, secret: &'static str| {
        post_form(&h, &format!("{base}/oauth/introspect"), &[("token", &at)])
            .basic_auth(id, Some(secret))
            .send()
    };
    let owner = || introspect("client-cc", "test-only-cc-secret");
    let active: serde_json::Value = owner().await.unwrap().json().await.unwrap();
    assert_eq!(active["active"], true);
    assert_eq!(active["token_type"], "DPoP");
    assert_eq!(
        introspect("client-cc", "wrong").await.unwrap().status(),
        401
    );
    let other: serde_json::Value = introspect("client-par", "test-only-par-secret")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(other, serde_json::json!({"active": false}));

    let toggle = format!("{base}/conformance/dpop-nonce");
    post_json(&toggle, &serde_json::json!({"required": true})).await;
    let htu = format!("{base}/oauth/token");
    let initial = cc_token(&base, &dpop_proof(&htu, "issue", None)).await;
    assert_eq!(initial.status(), 400);
    let nonce = initial.headers()["dpop-nonce"].to_str().unwrap();
    let stale = dpop_proof(&htu, "stale", Some(nonce));
    let before = advance_clock(&base, 0).await;
    let now = advance_clock(&base, 3600).await;
    assert!(now >= before + 3600);
    let r = cc_token(&base, &stale).await;
    assert_eq!(r.status(), 400);
    let replacement = r.headers()["dpop-nonce"].to_str().unwrap().to_owned();
    assert_ne!(replacement, nonce);
    assert_eq!(
        r.json::<serde_json::Value>().await.unwrap()["error"],
        "use_dpop_nonce"
    );
    let retry = dpop_proof_ex(
        "POST",
        &htu,
        &[
            ("jti", "stale".into()),
            ("nonce", replacement.into()),
            ("iat", now.into()),
        ],
        0,
    );
    assert_eq!(cc_token(&base, &retry).await.status(), 200);
    post_json(&toggle, &serde_json::json!({"required": false})).await;
    let r = cc_token(&base, &dpop_proof(&htu, "nonce-off", None)).await;
    assert_eq!(r.status(), 400);
    assert!(!r.headers().contains_key("dpop-nonce"));
    assert_eq!(
        r.json::<serde_json::Value>().await.unwrap()["error"],
        "invalid_dpop_proof"
    );
    let now = advance_clock(&base, 3600).await;
    assert!(now >= before + 7200 && now > active["exp"].as_i64().unwrap());
    let inactive: serde_json::Value = owner().await.unwrap().json().await.unwrap();
    assert_eq!(inactive, serde_json::json!({"active": false}));
}

#[tokio::test]
async fn test_clock_expires_par_and_device_codes() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = v2_seed_file(&dir, port);
    let (base, mut server) = spawn_conformance(port, &seed);
    wait_ready(&base, &mut server).await;
    let h = http();
    let push = || async {
        let par = post_form(
            &h,
            &format!("{base}/oauth/par"),
            &[
                ("response_type", "code"),
                ("client_id", "client-par"),
                ("state", "pushed"),
                ("response_mode", "fragment"),
                ("prompt", "login"),
                ("code_challenge", CHALLENGE),
                ("code_challenge_method", "S256"),
                ("redirect_uri", "https://client.example/callback"),
                ("scope", "openid"),
            ],
        )
        .basic_auth("client-par", Some("test-only-par-secret"))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
        par["request_uri"].as_str().unwrap().to_string()
    };
    let resolve = |uri: &str| {
        h.get(format!(
            "{base}/oauth/authorize?client_id=client-par&request_uri={uri}"
        ))
        .send()
    };
    let original = push().await;
    let fresh = resolve(&original).await.unwrap();
    assert_eq!(fresh.status(), 302);
    assert_eq!(fresh.headers()["location"], "/auth/login");
    let user = [("username", "alice"), ("password", "test-only-password")];
    let login = post_form(&h, &format!("{base}/auth/login"), &user)
        .header("cookie", cookie_of(&fresh).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 303);
    let resume = login.headers()["location"].to_str().unwrap();
    assert!(resume.starts_with("/oauth/authorize?"));
    assert!(!resume.contains("pushed") && !resume.contains("challenge"));
    let cookie = cookie_of(&login).unwrap();
    let follow = || h.get(format!("{base}{resume}")).header("cookie", &cookie);
    let granted = follow().send().await.unwrap();
    assert_eq!(granted.status(), 302);
    let location = granted.headers()["location"].to_str().unwrap();
    assert!(location.starts_with("https://client.example/callback#code="));
    assert!(location.contains("&state=pushed"));
    assert_eq!(resolve(&original).await.unwrap().status(), 400);
    assert_eq!(follow().send().await.unwrap().status(), 400);
    let uri = push().await;
    advance_clock(&base, 61).await;
    let expired = resolve(&uri).await.unwrap();
    assert_eq!(expired.status(), 400);
    let error: serde_json::Value = expired.json().await.unwrap();
    assert_eq!(error["error"], "invalid_request");
    assert_eq!(error["error_description"], "Unknown or expired request_uri");
    let dev = post_form(
        &h,
        &format!("{base}/oauth/device_authorization"),
        &[("scope", "read")],
    )
    .basic_auth("client-dev", Some("test-only-dev-secret"))
    .send()
    .await
    .unwrap()
    .json::<serde_json::Value>()
    .await
    .unwrap();
    let dc = dev["device_code"].as_str().unwrap().to_string();
    macro_rules! poll {
        ($dc:expr) => {
            post_form(
                &h,
                &format!("{base}/oauth/token"),
                &[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("device_code", $dc),
                    ("client_id", "client-dev"),
                ],
            )
            .basic_auth("client-dev", Some("test-only-dev-secret"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
        };
    }
    let first = poll!(&dc);
    assert_eq!(first["error"], "authorization_pending", "{first}");
    let fast = poll!(&dc);
    assert_eq!(fast["error"], "slow_down", "{fast}");
    advance_clock(&base, 30).await;
    let cleared = poll!(&dc);
    assert_eq!(cleared["error"], "authorization_pending", "{cleared}");
    advance_clock(&base, dev["expires_in"].as_i64().unwrap() + 1).await;
    let expired = poll!(&dc);
    assert_eq!(expired["error"], "expired_token", "{expired}");
}

#[tokio::test]
async fn conformance_seed_accepts_token_exchange() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = seed_file(&dir, port);
    let original = std::fs::read_to_string(&seed).unwrap();
    let tx = original.replace(
        "[authorization_code, refresh_token]",
        "[urn:ietf:params:oauth:grant-type:token-exchange]",
    );
    assert_ne!(tx, original);
    std::fs::write(&seed, tx).unwrap();
    let (base, mut server) = spawn_conformance(port, &seed);
    let ready = wait_ready(&base, &mut server).await;
    assert_eq!(ready["conformance"]["seed_applied"], true);
    assert_eq!(ready["conformance"]["clients"], 1);
}
