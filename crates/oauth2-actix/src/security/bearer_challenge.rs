//! RFC 9728 §5.1 — `WWW-Authenticate` challenge for protected resources.
//!
//! A resource server that protects a resource with a bearer token MUST use
//! the `resource_metadata` auth param in its 401 challenge to tell the client
//! where the Protected Resource Metadata document lives. The URL is derived
//! from the configured issuer (never the request's Host header), so it is
//! stable behind a reverse proxy.

/// Build the value of a `WWW-Authenticate` header for a bearer-protected 401.
///
/// `error` is the RFC 6750 §3 auth param (e.g. `invalid_token`); pass `None`
/// when no Bearer credentials were supplied. RFC 6750 params come first so
/// existing clients that parse the prefix keep working.
pub fn bearer_challenge(issuer: &str, error: Option<&str>) -> String {
    let mut challenge = String::from("Bearer");
    if let Some(error) = error {
        challenge.push_str(&format!(" error=\"{error}\","));
    }
    challenge.push_str(&format!(
        " resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
        issuer.trim_end_matches('/')
    ));
    challenge
}

/// Build a `WWW-Authenticate` header value using `OidcConfig.issuer` when
/// available, or fall back to an RFC 6750 Bearer challenge in minimal unit-test
/// apps that do not register `OidcConfig`.
pub fn bearer_challenge_optional(issuer: Option<&str>, error: Option<&str>) -> String {
    match issuer {
        Some(issuer) => bearer_challenge(issuer, error),
        None => match error {
            Some(error) => format!("Bearer error=\"{error}\""),
            None => "Bearer".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_includes_resource_metadata_from_issuer() {
        assert_eq!(
            bearer_challenge("https://as.example/", None),
            "Bearer resource_metadata=\"https://as.example/.well-known/oauth-protected-resource\""
        );
    }

    #[test]
    fn challenge_preserves_error_param() {
        assert_eq!(
            bearer_challenge("https://as.example", Some("invalid_token")),
            "Bearer error=\"invalid_token\", resource_metadata=\"https://as.example/.well-known/oauth-protected-resource\""
        );
    }

    #[test]
    fn optional_challenge_falls_back_without_issuer() {
        assert_eq!(bearer_challenge_optional(None, None), "Bearer");
        assert_eq!(
            bearer_challenge_optional(None, Some("invalid_token")),
            "Bearer error=\"invalid_token\""
        );
    }
}
