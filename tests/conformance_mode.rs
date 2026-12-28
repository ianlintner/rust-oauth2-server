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

#[tokio::test]
async fn conformance_mode_serves_seeded_flow_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = seed_file(&dir, port);
    let base = format!("http://127.0.0.1:{port}");
    let mut server = Server(
        command(
            port,
            &[
                ("OAUTH2_CONFORMANCE_MODE", "1"),
                ("OAUTH2_CONFORMANCE_SEED", seed.to_str().unwrap()),
                ("OAUTH2_ENV", "test"),
            ],
        )
        .spawn()
        .unwrap(),
    );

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
    let disco: serde_json::Value = http()
        .get(format!("{base}/.well-known/openid-configuration"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(disco["issuer"], base);
    // RFC 8725 §3.1: the conformance seed provides an RS256 key, so discovery
    // must advertise RS256 (never HMAC) and ID tokens must really be signed
    // with that key — not merely claim an algorithm the server cannot use.
    assert_eq!(
        disco["id_token_signing_alg_values_supported"],
        serde_json::json!(["RS256"])
    );
    let jwks: serde_json::Value = http()
        .get(format!("{base}/.well-known/jwks.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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
    let mut server = Server(
        command(
            port,
            &[
                ("OAUTH2_CONFORMANCE_SEED", seed.to_str().unwrap()),
                ("OAUTH2_SEED_PASSWORD", "a-real-seed-password-1"),
            ],
        )
        .spawn()
        .unwrap(),
    );
    let ready = wait_ready(&base, &mut server).await;
    assert!(ready.get("conformance").is_none());
    let jwks: serde_json::Value = http()
        .get(format!("{base}/.well-known/jwks.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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
    let (ok, out) = run_expecting_exit(command(
        port,
        &[
            ("OAUTH2_CONFORMANCE_MODE", "1"),
            ("OAUTH2_CONFORMANCE_SEED", "/nonexistent/seed.yaml"),
        ],
    ));
    assert!(!ok);
    assert!(out.contains("cannot read seed file"), "{out}");

    let (ok, out) = run_expecting_exit(command(port, &[("OAUTH2_CONFORMANCE_MODE", "1")]));
    assert!(!ok);
    assert!(out.contains("OAUTH2_CONFORMANCE_SEED"), "{out}");

    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.yaml");
    std::fs::write(&bad, "issuer: http://x\nclients: []\nusers: []\nextra: 1\n").unwrap();
    let (ok, out) = run_expecting_exit(command(
        port,
        &[
            ("OAUTH2_CONFORMANCE_MODE", "1"),
            ("OAUTH2_CONFORMANCE_SEED", bad.to_str().unwrap()),
        ],
    ));
    assert!(!ok);
    assert!(
        out.contains("clients must contain at least one client"),
        "{out}"
    );

    let bad_ver = dir.path().join("bad-ver.yaml");
    std::fs::write(
        &bad_ver,
        "seed_version: 2\nissuer: http://x\nclients: []\nusers: []\n",
    )
    .unwrap();
    let (ok, out) = run_expecting_exit(command(
        port,
        &[
            ("OAUTH2_CONFORMANCE_MODE", "1"),
            ("OAUTH2_CONFORMANCE_SEED", bad_ver.to_str().unwrap()),
        ],
    ));
    assert!(!ok);
    assert!(out.contains("unsupported seed_version"), "{out}");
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

/// DPoP proof (`dpop+jwt`) over `method`/`htu`; extra claims merge in. `key` 1
/// signs with a second, unrelated RSA key (wrong-key tests).
fn dpop_proof_ex(method: &str, htu: &str, extra: &[(&str, serde_json::Value)], key: u8) -> String {
    use base64::{engine::general_purpose, Engine as _};
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use oauth2_core::models::key_set::RsaComponentBytes;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    static KEYS: std::sync::OnceLock<Vec<(String, serde_json::Value)>> = std::sync::OnceLock::new();
    let keys = KEYS.get_or_init(|| {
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
                (pem, serde_json::json!({"kty": "RSA", "n": n, "e": e}))
            })
            .collect()
    });
    let (pem, jwk) = &keys[usize::from(key)];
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
    let base = format!("http://127.0.0.1:{port}");
    let mut server = Server(
        command(
            port,
            &[
                ("OAUTH2_CONFORMANCE_MODE", "1"),
                ("OAUTH2_CONFORMANCE_SEED", seed.to_str().unwrap()),
                ("OAUTH2_ENV", "test"),
            ],
        )
        .spawn()
        .unwrap(),
    );
    // Seed with a private_key_jwt client + public jwks is applied (ready).
    let ready = wait_ready(&base, &mut server).await;
    assert_eq!(ready["conformance"]["clients"], 2);

    // Advertisement only lists what is implemented; no mtls/instances keys.
    let caps: serde_json::Value = http()
        .get(format!("{base}/conformance/capabilities"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(caps["interface_version"], 2);
    assert_eq!(
        caps["capabilities"],
        serde_json::json!(["dpop-nonce-mode", "storage-fault"])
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
    for body in ["{}", r#"{"required":"yes"}"#, "not json"] {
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
    let on: serde_json::Value = http()
        .post(format!("{base}/conformance/dpop-nonce"))
        .json(&serde_json::json!({"required": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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

    // Forged nonce is rejected.
    let forged = cc_token(&base, &dpop_proof(&htu, "jti-forged", Some("AAAA"))).await;
    assert_eq!(forged.status(), 400);

    // Toggle off restores the default.
    let off = http()
        .post(format!("{base}/conformance/dpop-nonce"))
        .json(&serde_json::json!({"required": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(off.status(), 200);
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
    let mut server = Server(
        command(port, &[("OAUTH2_SEED_PASSWORD", "a-real-seed-password-1")])
            .spawn()
            .unwrap(),
    );
    wait_ready(&base, &mut server).await;
    assert_eq!(
        http()
            .get(format!("{base}/conformance/capabilities"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let toggle = http()
        .post(format!("{base}/conformance/dpop-nonce"))
        .json(&serde_json::json!({"required": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(toggle.status(), 404, "toggle must not exist in normal mode");

    let fault = http()
        .post(format!("{base}/conformance/storage-fault"))
        .json(&serde_json::json!({"enabled": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        fault.status(),
        404,
        "storage-fault must not exist in normal mode"
    );
}

// ── SUT interface v2 §7.9: storage-fault + readiness 503 ─────────────────────

/// POST /conformance/storage-fault makes the SUT's own /ready answer 503 with
/// a storage-unhealthy body; clearing it restores 200 with checks.database:ok.
/// /health stays 200 throughout (contract §7.9).
#[tokio::test]
async fn v2_storage_fault_flips_ready_to_503_and_back() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = v2_seed_file(&dir, port);
    let base = format!("http://127.0.0.1:{port}");
    let mut server = Server(
        command(
            port,
            &[
                ("OAUTH2_CONFORMANCE_MODE", "1"),
                ("OAUTH2_CONFORMANCE_SEED", seed.to_str().unwrap()),
                ("OAUTH2_ENV", "test"),
            ],
        )
        .spawn()
        .unwrap(),
    );
    let ready = wait_ready(&base, &mut server).await;
    assert_eq!(ready["checks"]["database"], "ok");

    let on: serde_json::Value = http()
        .post(format!("{base}/conformance/storage-fault"))
        .json(&serde_json::json!({"enabled": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(on["enabled"], true);

    let failing = http()
        .get(format!("{base}/ready"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(failing.status(), 503, "fault must be observed by /ready");
    let failing_body: serde_json::Value = failing.json().await.unwrap();
    assert_eq!(failing_body["checks"]["database"], "unavailable");

    // Liveness is independent of storage health.
    let health = http().get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), 200, "/health must stay 200 during a fault");

    let off: serde_json::Value = http()
        .post(format!("{base}/conformance/storage-fault"))
        .json(&serde_json::json!({"enabled": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(off["enabled"], false);

    let restored = http()
        .get(format!("{base}/ready"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(restored.status(), 200);
    let restored_body: serde_json::Value = restored.json().await.unwrap();
    assert_eq!(restored_body["status"], "ready");
    assert_eq!(restored_body["checks"]["database"], "ok");
}

/// Malformed bodies are 400 and leave the fault state unchanged.
#[tokio::test]
async fn v2_storage_fault_rejects_bad_bodies_without_changing_state() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = v2_seed_file(&dir, port);
    let base = format!("http://127.0.0.1:{port}");
    let mut server = Server(
        command(
            port,
            &[
                ("OAUTH2_CONFORMANCE_MODE", "1"),
                ("OAUTH2_CONFORMANCE_SEED", seed.to_str().unwrap()),
                ("OAUTH2_ENV", "test"),
            ],
        )
        .spawn()
        .unwrap(),
    );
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

    let run_openssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl binary available");
        assert!(
            out.status.success(),
            "openssl exited with status {:?}",
            out.status.code()
        );
    };

    // 1. CA key + self-signed CA cert
    let ca_key = p.join("ca.key.pem");
    let ca_cert = p.join("ca.pem");
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert.to_str().unwrap(),
        "-days",
        "30",
        "-subj",
        "/CN=test-mtls-ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);

    // 2. Server cert (SAN=IP:127.0.0.1,DNS:localhost) signed by CA
    let srv_key = p.join("server.key.pem");
    let srv_csr = p.join("server.csr");
    let srv_ext = p.join("server.ext");
    let srv_cert = p.join("server.pem");
    std::fs::write(
        &srv_ext,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    run_openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-subj",
        "/CN=localhost",
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        srv_cert.to_str().unwrap(),
        "-days",
        "30",
        "-extfile",
        srv_ext.to_str().unwrap(),
    ]);

    // 3. Two CA-trusted client certs: matching DN and wrong DN
    let cli_ext = p.join("client.ext");
    std::fs::write(
        &cli_ext,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();
    let issue_client = |name: &str, subj: &str| {
        let key = p.join(format!("{name}.key.pem"));
        let csr = p.join(format!("{name}.csr"));
        let cert = p.join(format!("{name}.pem"));
        let der = p.join(format!("{name}.der"));
        run_openssl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
            "-subj",
            subj,
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            cert.to_str().unwrap(),
            "-days",
            "30",
            "-extfile",
            cli_ext.to_str().unwrap(),
        ]);
        run_openssl(&[
            "x509",
            "-in",
            cert.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            der.to_str().unwrap(),
        ]);
        (cert, key, der)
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
    let caps: serde_json::Value = http()
        .get(format!("{base}/conformance/capabilities"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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
    let cli_a = build_mtls_client(Some(&cert_a), Some(&key_a));
    let ok_resp = cli_a
        .post(format!("{mtls_base}/oauth/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials&client_id=client-mtls")
        .send()
        .await
        .unwrap();
    let ok_status = ok_resp.status();
    let ok_json: serde_json::Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_status, 200, "mTLS token failed: {ok_json}");
    let at = ok_json["access_token"].as_str().unwrap();
    let payload_b64 = at.split('.').nth(1).unwrap();
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).unwrap();
    let payload_json: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
    let expected_x5t = URL_SAFE_NO_PAD.encode(Sha256::digest(std::fs::read(&der_a).unwrap()));
    assert_eq!(payload_json["cnf"]["x5t#S256"], expected_x5t);

    // Wrong Subject DN cert fails at app level with 401 invalid_client.
    let cli_wrong = build_mtls_client(Some(&cert_wrong), Some(&key_wrong));
    let wrong_resp = cli_wrong
        .post(format!("{mtls_base}/oauth/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials&client_id=client-mtls")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_resp.status(), 401);
    let wrong_json: serde_json::Value = wrong_resp.json().await.unwrap();
    assert_eq!(wrong_json["error"], "invalid_client");

    // No client cert completes TLS handshake (`allow_unauthenticated`) and fails cleanly (401).
    let cli_none = build_mtls_client(None, None);
    let no_cert_resp = cli_none
        .post(format!("{mtls_base}/oauth/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials&client_id=client-mtls")
        .send()
        .await
        .unwrap();
    assert_eq!(no_cert_resp.status(), 401);

    // Plain HTTP port strips spoofed X-Client-Cert-Thumbprint / X-SSL-Client-S-DN headers.
    let spoof_resp = http()
        .post(format!("{base}/oauth/token"))
        .header("X-Client-Cert-Thumbprint", &expected_x5t)
        .header("X-SSL-Client-S-DN", "CN=client-mtls,O=oauth2-conformance")
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials&client_id=client-mtls")
        .send()
        .await
        .unwrap();
    assert_eq!(
        spoof_resp.status(),
        401,
        "spoofed client cert headers on plain HTTP must be stripped when mTLS proxy is active"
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

/// GET `htu` with `Authorization: auth` (+ optional `DPoP` proof) → response.
async fn dpop_get(htu: &str, auth: &str, proof: Option<&str>) -> (u16, reqwest::header::HeaderMap) {
    let mut r = http().get(htu).header("authorization", auth);
    if let Some(p) = proof {
        r = r.header("dpop", p);
    }
    let resp = r.send().await.unwrap();
    (resp.status().as_u16(), resp.headers().clone())
}

/// POST `/conformance/dpop-nonce` with `{"required": v}` → HTTP status.
async fn nonce_toggle(h: &reqwest::Client, base: &str, v: bool) -> u16 {
    let j = serde_json::json!({"required": v});
    let url = format!("{base}/conformance/dpop-nonce");
    let resp = h.post(&url).json(&j).send().await.unwrap();
    resp.status().as_u16()
}

#[tokio::test]
async fn userinfo_dpop_ath_and_key_binding() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let seed = seed_file(&dir, port);
    let (base, h) = (format!("http://127.0.0.1:{port}"), http());
    let sp = seed.to_str().unwrap();
    let env = [
        ("OAUTH2_CONFORMANCE_MODE", "1"),
        ("OAUTH2_CONFORMANCE_SEED", sp),
    ];
    let mut s = Server(command(port, &env).spawn().unwrap());
    wait_ready(&base, &mut s).await;
    let q0 = "response_type=code&client_id=client-a&scope=openid&state=xyz";
    let url = format!("{base}/oauth/authorize?{q0}&code_challenge_method=S256&code_challenge={CHALLENGE}&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback");
    let c = cookie_of(&h.get(&url).send().await.unwrap()).expect("session");
    let lp = [("username", "alice"), ("password", "test-only-password")];
    let login = post_form(&h, &format!("{base}/auth/login"), &lp);
    let c = cookie_of(&login.header("cookie", &c).send().await.unwrap()).unwrap_or(c);
    let r = h.get(&url).header("cookie", &c).send().await.unwrap();
    let loc = r.headers()["location"].to_str().unwrap().to_string();
    let part = loc.split("code=").nth(1).unwrap();
    let code = part.split('&').next().unwrap();
    let (cv, ru) = (VERIFIER, "https://client.example/callback");
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("code_verifier", cv),
        ("redirect_uri", ru),
    ];
    let pf = dpop_proof(&format!("{base}/oauth/token"), "jti-code", None);
    let resp = post_form(&h, &format!("{base}/oauth/token"), &form)
        .basic_auth("client-a", Some("test-only-secret"))
        .header("DPoP", pf);
    let b: serde_json::Value = resp.send().await.unwrap().json().await.unwrap();
    assert_eq!(b["token_type"], "DPoP");
    let at = b["access_token"].as_str().unwrap().to_string();
    let dec = jsonwebtoken::dangerous::insecure_decode::<serde_json::Value>;
    let idc = dec(b["id_token"].as_str().unwrap()).unwrap().claims;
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
        let got = dpop_get(&htu, &auth, Some(&p(jti, a, None, k))).await.0;
        assert_eq!(got, want, "{jti}");
    }
    assert_eq!(dpop_get(&htu, &auth, None).await.0, 401);
    let bearer = format!("Bearer {at}");
    assert_eq!(dpop_get(&htu, &bearer, None).await.0, 401);
    // RFC 9449 §6.2: introspection of a DPoP-bound token (with a matching DPoP
    // proof) reports token_type DPoP.
    let iurl = format!("{base}/oauth/introspect");
    let ip = dpop_proof_ex(
        "POST",
        &iurl,
        &[("ath", ath.clone().into()), ("jti", "i1".into())],
        0,
    );
    let ir = post_form(&h, &iurl, &[("token", at.as_str())]);
    let ir = ir
        .basic_auth("client-a", Some("test-only-secret"))
        .header("DPoP", ip);
    let ib: serde_json::Value = ir.send().await.unwrap().json().await.unwrap();
    assert_eq!(&ib["active"], &serde_json::Value::Bool(true), "{ib}");
    assert_eq!(&ib["token_type"], &serde_json::Value::from("DPoP"), "{ib}");
    // RFC 9449 §8: nonce enforcement challenges an un-nonced DPoP-bound request
    // with 401 use_dpop_nonce (+ no-store + DPoP-Nonce); the retry succeeds.
    assert_eq!(nonce_toggle(&h, &base, true).await, 200);
    let chal = dpop_get(&htu, &auth, Some(&p("ch", Some(&ath), None, 0))).await;
    assert_eq!(chal.0, 401);
    let hh = chal.1;
    let www = hh["www-authenticate"].to_str().unwrap().to_string();
    assert!(www.contains("use_dpop_nonce"), "{www}");
    assert_eq!(hh["cache-control"], "no-store");
    let nonce = hh["dpop-nonce"].to_str().unwrap().to_string();
    let pr = p("ch2", Some(&ath), Some(&nonce), 0);
    assert_eq!(dpop_get(&htu, &auth, Some(&pr)).await.0, 200);
    assert_eq!(nonce_toggle(&h, &base, false).await, 200);
}
