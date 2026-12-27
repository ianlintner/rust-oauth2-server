use actix_session::Session;
use actix_web::{web, HttpResponse, Result};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use oauth2_core::OAuth2Error;
use oauth2_ports::DynStorage;

use crate::handlers::wellknown::OidcConfig;

#[derive(Debug, Deserialize)]
pub struct LogoutQuery {
    pub id_token_hint: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    /// Session ID from the OP session — used for back-channel/front-channel logout.
    pub sid: Option<String>,
}

fn validate_post_logout_redirect_uri_shape(uri: &str) -> Result<Url, OAuth2Error> {
    let parsed = Url::parse(uri)
        .map_err(|_| OAuth2Error::invalid_request("Invalid post_logout_redirect_uri"))?;

    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(OAuth2Error::invalid_request(
                "post_logout_redirect_uri must use http or https",
            ));
        }
    }

    if parsed.fragment().is_some() {
        return Err(OAuth2Error::invalid_request(
            "post_logout_redirect_uri must not contain a fragment",
        ));
    }

    Ok(parsed)
}

/// Validate `id_token_hint` and return its claims.
///
/// The server issues ID tokens as HS256 (signed with `jwt_secret`) or RS256
/// (signed with the configured private key). The JOSE header picks only which
/// *configured* key to verify with — never the token's own choice of key —
/// and `Validation::new(alg)` pins the signature algorithm. Expiry is not
/// checked: OIDC RP-Initiated Logout 1.0 §2 allows an expired hint.
fn verify_id_token_hint(
    id_token_hint: &str,
    oidc: &OidcConfig,
) -> Result<serde_json::Map<String, serde_json::Value>, ()> {
    let header = jsonwebtoken::decode_header(id_token_hint).map_err(|_| ())?;
    let (decoding_key, alg) = match header.alg {
        jsonwebtoken::Algorithm::HS256 => (
            jsonwebtoken::DecodingKey::from_secret(oidc.jwt_secret.as_bytes()),
            jsonwebtoken::Algorithm::HS256,
        ),
        jsonwebtoken::Algorithm::RS256 => {
            let pem = oidc.id_token_private_key_pem.as_deref().ok_or(())?;
            let (n, e) = oauth2_core::models::key_set::rsa_public_components_from_pem(pem)
                .map_err(|_| ())?;
            (
                jsonwebtoken::DecodingKey::from_rsa_components(&n, &e).map_err(|_| ())?,
                jsonwebtoken::Algorithm::RS256,
            )
        }
        _ => return Err(()),
    };
    let mut validation = jsonwebtoken::Validation::new(alg);
    validation.validate_aud = false;
    validation.validate_exp = false;
    validation.set_issuer(&[&oidc.issuer]);
    let data = jsonwebtoken::decode::<serde_json::Value>(id_token_hint, &decoding_key, &validation)
        .map_err(|_| ())?;
    Ok(data.claims.as_object().cloned().unwrap_or_default())
}

/// Whether `uri` is a valid post-logout redirect URI shape (`http`/`https`,
/// no fragment).
fn valid_post_logout_redirect_shape(candidate: &str) -> bool {
    validate_post_logout_redirect_uri_shape(candidate).is_ok()
}

/// Extract audiences from a JWT `aud` claim, handling both string and array forms.
fn extract_audiences(claims: &serde_json::Value) -> Vec<String> {
    match claims.get("aud") {
        Some(serde_json::Value::String(aud)) => vec![aud.clone()],
        Some(serde_json::Value::Array(auds)) => auds
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

/// Build an OIDC Back-Channel Logout Token (JWT) per
/// https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken
///
/// Returns `Err` if neither `sub` nor `sid` is provided — the spec (§2.5)
/// requires at least one to be present for the token to be valid.
fn build_logout_token(
    issuer: &str,
    audience: &str,
    sub: Option<&str>,
    sid: Option<&str>,
    jwt_secret: &str,
) -> Result<String, OAuth2Error> {
    use jsonwebtoken::{encode, EncodingKey, Header};
    use std::collections::HashMap;

    if sub.is_none() && sid.is_none() {
        return Err(OAuth2Error::new(
            "server_error",
            Some("logout token requires at least one of sub or sid"),
        ));
    }

    let now = chrono::Utc::now().timestamp();
    let jti = uuid::Uuid::new_v4().to_string();

    let mut claims: HashMap<String, serde_json::Value> = HashMap::new();
    claims.insert("iss".into(), json!(issuer));
    claims.insert("aud".into(), json!(audience));
    claims.insert("iat".into(), json!(now));
    claims.insert("exp".into(), json!(now + 120)); // 2-minute validity window
    claims.insert("jti".into(), json!(jti));
    // Back-Channel Logout §2.4: events claim with the logout event URI.
    claims.insert(
        "events".into(),
        json!({
            "http://schemas.openid.net/event/backchannel-logout": {}
        }),
    );
    if let Some(sub) = sub {
        claims.insert("sub".into(), json!(sub));
    }
    if let Some(sid) = sid {
        claims.insert("sid".into(), json!(sid));
    }

    // §2.4: typ MUST be "logout+JWT"
    let header = Header {
        typ: Some("logout+JWT".to_string()),
        ..Default::default()
    };
    let key = EncodingKey::from_secret(jwt_secret.as_bytes());
    encode(&header, &claims, &key)
        .map_err(|e| OAuth2Error::new("server_error", Some(&e.to_string())))
}

/// Send back-channel logout tokens, best-effort, only to the participating
/// clients that registered a `backchannel_logout_uri`.
async fn send_backchannel_logout_tokens(
    clients: &[oauth2_core::Client],
    issuer: &str,
    sub: Option<&str>,
    sid: Option<&str>,
    jwt_secret: &str,
) {
    // Per spec §2.5, a valid logout token requires at least one of sub or sid.
    if sub.is_none() && sid.is_none() {
        return;
    }
    let http_client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };
    for client in clients {
        if client.backchannel_logout_uri.is_empty() {
            continue;
        }
        // Legacy rows may predate registration validation: never POST a
        // logout token to a non-web scheme target.
        let target = match Url::parse(&client.backchannel_logout_uri) {
            Ok(u) if matches!(u.scheme(), "http" | "https") => u,
            _ => continue,
        };
        let eff_sid = if client.backchannel_logout_session_required {
            sid
        } else {
            None
        };
        let token = match build_logout_token(issuer, &client.client_id, sub, eff_sid, jwt_secret) {
            Ok(t) => t,
            Err(_) => continue,
        };
        // POST the logout_token as application/x-www-form-urlencoded.
        let _ = http_client
            .post(target.as_str())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(format!("logout_token={}", token))
            .send()
            .await;
    }
}

/// Escape a value for use inside a double-quoted HTML attribute.
fn escape_html_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Build an HTML page containing iframes for front-channel logout.
fn build_frontchannel_logout_page(
    storage_clients: &[oauth2_core::Client],
    issuer: &str,
    sid: Option<&str>,
    post_logout_redirect: Option<&str>,
) -> String {
    let mut iframes = String::new();
    for client in storage_clients {
        if client.frontchannel_logout_uri.is_empty() {
            continue;
        }
        let mut uri = match Url::parse(&client.frontchannel_logout_uri) {
            Ok(u) => u,
            Err(_) => continue,
        };
        // Legacy rows may predate registration-time validation: never render
        // a non-web scheme into an iframe (javascript:/data: execute in the
        // AS origin with allow-scripts allow-same-origin).
        if !matches!(uri.scheme(), "http" | "https") {
            continue;
        }
        // OIDC Front-Channel Logout §3: iss and sid parameters.
        uri.query_pairs_mut().append_pair("iss", issuer);
        if client.frontchannel_logout_session_required {
            if let Some(sid) = sid {
                uri.query_pairs_mut().append_pair("sid", sid);
            }
        }
        // `Url` percent-encodes most dangerous characters, but escape the
        // serialized value as an HTML attribute as defence in depth for legacy
        // rows and future serializer changes.
        let safe_src = escape_html_attr(uri.as_str());
        iframes.push_str(&format!(
            r#"<iframe src="{safe_src}" style="display:none;" sandbox="allow-scripts allow-same-origin"></iframe>"#
        ));
        iframes.push('\n');
    }

    let redirect_script = if let Some(redirect_uri) = post_logout_redirect {
        // The caller has already validated this URI against registered values and
        // appended any `state`. JSON-encode it into a safe JS string literal so a
        // quote/backslash cannot break out of the <script> context. serde_json
        // does NOT escape `<` or `/`, so additionally neutralize the script-closing
        // sequence (`</script>`) by escaping those characters to their JS unicode
        // form — otherwise a URL containing `</script>` could close the element.
        let url_js = serde_json::to_string(redirect_uri)
            .unwrap_or_else(|_| "\"\"".to_string())
            .replace('<', "\\u003C")
            .replace('/', "\\/");
        format!(
            r#"<script>setTimeout(function(){{ window.location.href = {}; }}, 2000);</script>"#,
            url_js
        )
    } else {
        String::new()
    };

    format!(
        r#"<!DOCTYPE html>
<html>
<head><title>Logging out...</title></head>
<body>
<p>Logging out...</p>
{}
{}
</body>
</html>"#,
        iframes, redirect_script
    )
}

/// Validate `post_logout_redirect_uri` against the initiating clients'
/// registered `post_logout_redirect_uris` (exact match; no `redirect_uris`
/// fallback) and return the redirect target with `state` appended.
fn validate_logout_redirect(
    uri: &str,
    state: Option<&str>,
    participating: &[oauth2_core::Client],
    hint_client_ids: Option<&[String]>,
    initiating_client_ids: &mut Vec<String>,
) -> Result<String, OAuth2Error> {
    if !valid_post_logout_redirect_shape(uri) {
        return Err(OAuth2Error::invalid_request(
            "Invalid post_logout_redirect_uri",
        ));
    }
    for client in participating {
        let candidate = hint_client_ids.is_none_or(|ids| ids.contains(&client.client_id));
        if candidate
            && client
                .get_post_logout_redirect_uris()
                .iter()
                .any(|u| u == uri)
        {
            initiating_client_ids.push(client.client_id.clone());
        }
    }
    if initiating_client_ids.is_empty() {
        return Err(OAuth2Error::invalid_request(
            "Unregistered post_logout_redirect_uri",
        ));
    }
    let mut parsed = validate_post_logout_redirect_uri_shape(uri)?;
    if let Some(state) = state {
        parsed.query_pairs_mut().append_pair("state", state);
    }
    Ok(parsed.to_string())
}

/// OIDC RP-Initiated Logout endpoint.
///
/// Implements:
/// - OIDC RP-Initiated Logout 1.0 (fail-closed `id_token_hint` validation;
///   `post_logout_redirect_uri` only on exact match with a registered URI of
///   the initiating or participating client)
/// - OIDC Back-Channel Logout 1.0 (logout_token to participating RPs only)
/// - OIDC Front-Channel Logout 1.0 (iframes for participating RPs only)
pub async fn logout(
    query: web::Query<LogoutQuery>,
    session: Session,
    storage: web::Data<DynStorage>,
    oidc: web::Data<OidcConfig>,
) -> Result<HttpResponse, OAuth2Error> {
    let invalid_hint = || OAuth2Error::invalid_request("Invalid id_token_hint");

    // Read the session BEFORE it is purged below.
    let session_user: Option<String> = session.get("user_id").unwrap_or(None);
    let session_id: Option<String> = session.get("session_id").unwrap_or(None);
    let session_clients: Vec<String> = session
        .get::<Vec<String>>("session_clients")
        .unwrap_or(None)
        .unwrap_or_default();
    let sid: Option<String> = session_id
        .filter(|s| !s.is_empty())
        .or_else(|| query.sid.clone().filter(|s| !s.is_empty()));

    // --- Validate `id_token_hint` first and fail closed: an invalid hint is a
    // 400 before any token revocation, session purge, notification or redirect.
    let mut hint_sub: Option<String> = None;
    let mut hint_client_ids: Option<Vec<String>> = None;
    if let Some(ref id_token_hint) = query.id_token_hint {
        let claims = verify_id_token_hint(id_token_hint, &oidc).map_err(|_| invalid_hint())?;
        let audiences = extract_audiences(&serde_json::Value::Object(claims.clone()));
        if audiences.is_empty() {
            return Err(invalid_hint());
        }
        let mut registered = Vec::new();
        for aud in &audiences {
            if storage.get_client(aud).await?.is_some() && !registered.contains(aud) {
                registered.push(aud.clone());
            }
        }
        if registered.is_empty() {
            return Err(invalid_hint());
        }
        hint_sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        hint_client_ids = Some(registered);
    }

    // Fetch the registered participating clients (cookie-session list).
    let mut participating: Vec<oauth2_core::Client> = Vec::new();
    for client_id in &session_clients {
        if participating.iter().any(|c| &c.client_id == client_id) {
            continue;
        }
        if let Some(client) = storage.get_client(client_id).await? {
            participating.push(client);
        }
    }

    // The conformance runner caches only the `/login` cookie and replays it
    // at logout without an `/oauth/authorize` in the same cookie session, so
    // `session_clients` arrives empty there. When the validated hint's `sub`
    // matches the authenticated session user, its clients participated too.
    let hint_is_active_session = matches!(
        (&hint_sub, &session_user),
        (Some(sub), Some(user)) if sub == user
    );
    if hint_is_active_session {
        for client_id in hint_client_ids.iter().flatten() {
            if participating.iter().any(|c| &c.client_id == client_id) {
                continue;
            }
            if let Some(client) = storage.get_client(client_id).await? {
                participating.push(client);
            }
        }
    }

    // --- Validate `post_logout_redirect_uri` before any side effect: exact
    // match against the initiating clients' registered
    // `post_logout_redirect_uris` only. No `redirect_uris` fallback.
    let mut initiating_client_ids: Vec<String> = Vec::new();
    let redirect_target: Option<String> = match query.post_logout_redirect_uri.as_deref() {
        Some(uri) => Some(validate_logout_redirect(
            uri,
            query.state.as_deref(),
            &participating,
            hint_client_ids.as_deref(),
            &mut initiating_client_ids,
        )?),
        None => {
            initiating_client_ids.extend(hint_client_ids.iter().flatten().cloned());
            None
        }
    };

    // --- Side effects start here: revoke tokens, purge session.
    let sub = hint_sub.or_else(|| session_user.clone());
    if let Some(ref s) = sub {
        let _ = storage.revoke_tokens_by_user_id(s).await;
    }
    session.purge();

    let logout_sub = if session_user.is_some() || hint_is_active_session {
        sub.as_deref()
    } else {
        None
    };
    send_backchannel_logout_tokens(
        &participating,
        &oidc.issuer,
        logout_sub,
        sid.as_deref(),
        &oidc.jwt_secret,
    )
    .await;

    // --- Front-channel: participating RPs with a frontchannel_logout_uri.
    // On a redirect the initiating RP is driving the navigation itself, so it
    // is excluded from the iframes.
    let frontchannel_clients: Vec<oauth2_core::Client> = participating
        .iter()
        .filter(|c| !c.frontchannel_logout_uri.is_empty())
        .filter(|c| {
            query.post_logout_redirect_uri.is_none()
                || !initiating_client_ids.contains(&c.client_id)
        })
        .cloned()
        .collect();
    if !frontchannel_clients.is_empty() {
        let html = build_frontchannel_logout_page(
            &frontchannel_clients,
            &oidc.issuer,
            sid.as_deref(),
            redirect_target.as_deref(),
        );
        return Ok(HttpResponse::Ok()
            .content_type("text/html; charset=utf-8")
            .body(html));
    }

    if let Some(location) = redirect_target {
        return Ok(HttpResponse::Found()
            .append_header(("Location", location))
            .finish());
    }

    Ok(HttpResponse::Ok().json(json!({ "status": "logged_out" })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_with_frontchannel(uri: &str) -> oauth2_core::Client {
        let mut c = oauth2_core::Client::new(
            "rp".to_string(),
            "secret".to_string(),
            vec!["https://rp.example/cb".to_string()],
            vec!["authorization_code".to_string()],
            "openid".to_string(),
            "test".to_string(),
        );
        c.frontchannel_logout_uri = uri.to_string();
        c
    }

    #[test]
    fn redirect_url_is_json_encoded_not_raw() {
        let clients = vec![client_with_frontchannel("https://rp.example/fc")];
        // A value containing a double-quote must not break out of the JS string.
        let html = build_frontchannel_logout_page(
            &clients,
            "https://issuer.example",
            None,
            Some(r#"https://rp.example/done?x="+alert(1)+""#),
        );
        // No raw breakout: the quote must be backslash-escaped by JSON encoding.
        assert!(!html.contains(r#"href = "https://rp.example/done?x="+alert(1)+"";"#));
        assert!(html.contains(r#"\"+alert(1)+\""#));
    }

    #[test]
    fn redirect_url_does_not_allow_script_breakout() {
        let clients = vec![client_with_frontchannel("https://rp.example/fc")];
        // serde_json escapes `"` and `\` but NOT `<` or `/`, so a redirect URI
        // containing the literal `</script>` could otherwise close the <script>
        // element and inject markup.
        let html = build_frontchannel_logout_page(
            &clients,
            "https://issuer.example",
            None,
            Some("https://rp.example/done?x=</script><script>alert(1)</script>"),
        );
        // The only literal </script> must be our own closing tag — the redirect
        // URL's </script> must be neutralized, not break out of the element.
        assert_eq!(html.matches("</script>").count(), 1);
        // The injected opening tag must not appear raw either.
        assert!(!html.contains("<script>alert(1)"));
    }

    #[test]
    fn html_attribute_escaping_neutralizes_breakout_chars() {
        let escaped = escape_html_attr(r#"https://rp.example/x?a="<b>&"#);
        assert_eq!(escaped, "https://rp.example/x?a=&quot;&lt;b&gt;&amp;");
        assert!(!escaped.contains('"'));
        assert!(!escaped.contains('<'));
    }

    #[test]
    fn rejects_javascript_frontchannel_uri() {
        let clients = vec![client_with_frontchannel(
            "javascript:alert(document.domain)//",
        )];
        let html = build_frontchannel_logout_page(&clients, "https://issuer.example", None, None);
        assert!(
            !html.contains("<iframe"),
            "javascript: logout URI must not become an iframe: {html}"
        );
    }

    #[test]
    fn frontchannel_uri_cannot_break_out_of_src_attribute() {
        // A legacy stored row may contain quotes/angle brackets. url::Url
        // percent-encodes them, but the rendered attribute must still be safe.
        let uri = "https://rp.example/fc?x=\"><script>alert(1)</script>";
        let clients = vec![client_with_frontchannel(uri)];
        let html = build_frontchannel_logout_page(&clients, "https://issuer.example", None, None);
        // The payload must be percent-encoded by Url, so no raw tag or raw
        // quote can terminate the src attribute.
        assert!(
            !html.contains("<script>alert(1)"),
            "raw XSS payload in page: {html}"
        );
        let src = html
            .split_once("src=\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(value, _)| value)
            .expect("iframe src attribute");
        assert!(!src.contains('"'), "raw quote in src: {src}");
        assert!(!src.contains('<'), "raw tag in src: {src}");
        assert!(
            src.contains("%3Cscript%3Ealert(1)%3C"),
            "encoded payload: {src}"
        );
        assert!(
            html.contains("<iframe"),
            "the legitimate iframe must remain"
        );
    }

    #[test]
    fn no_redirect_script_when_absent() {
        let clients = vec![client_with_frontchannel("https://rp.example/fc")];
        let html = build_frontchannel_logout_page(&clients, "https://issuer.example", None, None);
        assert!(!html.contains("window.location.href"));
    }
}
