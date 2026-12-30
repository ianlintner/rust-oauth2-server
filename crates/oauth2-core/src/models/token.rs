#![allow(dead_code)]

use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::actor::{Actor, ActorChainError};
use crate::models::key_set::{Algorithm as KeyAlgorithm, KeySet, SigningKey};

#[cfg(feature = "openapi")]
use utoipa::ToSchema;

#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String, // Subject (user ID)
    pub iss: String, // Issuer
    /// RFC 9068 §2.2 / RFC 7519 §4.1.3: Audience — resource server(s) for which
    /// this token is intended. Serializes as a single string when there's one
    /// audience, or as an array when multiple. Per RFC 8707, when a `resource`
    /// parameter is provided, the `aud` claim MUST reflect that resource server
    /// URI instead of the client_id.
    #[serde(
        serialize_with = "serialize_audience",
        deserialize_with = "deserialize_audience"
    )]
    pub aud: Vec<String>, // Audience (resource server URI or client ID)
    pub exp: i64,    // Expiration time
    pub iat: i64,    // Issued at
    pub scope: String, // Scopes
    pub jti: String, // JWT ID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// RFC 9449 (DPoP) / RFC 8705 (mTLS): confirmation claim binding token to a key.
    /// For DPoP: `{"jkt": "<JWK SHA-256 thumbprint>"}`.
    /// For mTLS: `{"x5t#S256": "<cert SHA-256 thumbprint>"}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<serde_json::Value>,
    /// RFC 9396 (RAR): structured authorization details carried in the access token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_details: Option<serde_json::Value>,
    /// RFC 8693 (Token Exchange): actor claim for impersonation/delegation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<serde_json::Value>,
    /// RFC 8693 §4.4: parties permitted to act on behalf of this subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub may_act: Option<serde_json::Value>,
    /// Subject profile: `user`, `service` or `ai_agent` (see
    /// [`crate::models::actor`] `SUB_PROFILE_*` constants).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_profile: Option<String>,
    /// Transaction identifier shared by every token issued within one
    /// transaction chain (Transaction Tokens).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txn: Option<String>,
    /// Declared purpose of the token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purp: Option<String>,
    /// Requester workload identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub req_wl: Option<String>,
    /// Transaction context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tctx: Option<serde_json::Value>,
    /// Request context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rctx: Option<serde_json::Value>,
}

/// OIDC ID Token claims (returned when `openid` scope is requested).
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String, // Issuer
    pub sub: String, // Subject (user ID)
    pub aud: String, // Audience (client ID)
    pub exp: i64,    // Expiration time
    pub iat: i64,    // Issued at
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>, // Nonce from authorize request
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>, // Access token hash (OIDC Core §3.3.2.11)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_hash: Option<String>, // Authorization code hash (OIDC Core §3.3.2.11)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    /// RFC 9470 (Step-Up): Authentication Context Class Reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// OIDC Core §2: Time of last user authentication (seconds since epoch).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    /// OIDC Back-Channel Logout 1.0 §2.2: session identifier tying the ID
    /// token to the OP session (same `sid` as the logout token).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

impl IdTokenClaims {
    pub fn new(
        issuer: &str,
        subject: String,
        client_id: String,
        duration_seconds: i64,
        access_token: Option<&str>,
    ) -> Self {
        let now = crate::clock::now();
        let exp = now + Duration::seconds(duration_seconds);

        // Compute at_hash: left half of SHA-256 of the access_token, base64url-encoded
        let at_hash = access_token.map(|at| {
            use sha2::{Digest, Sha256};
            let hash = Sha256::digest(at.as_bytes());
            let left_half = &hash[..16]; // left 128 bits
            base64_url_encode(left_half)
        });

        Self {
            iss: issuer.to_string(),
            sub: subject,
            aud: client_id,
            exp: exp.timestamp(),
            iat: now.timestamp(),
            nonce: None,
            at_hash,
            c_hash: None,
            email: None,
            preferred_username: None,
            acr: None,
            auth_time: None,
            sid: None,
        }
    }

    pub fn encode(&self, secret: &str) -> Result<String, jsonwebtoken::errors::Error> {
        jsonwebtoken::encode(
            &Header::default(),
            self,
            &EncodingKey::from_secret(secret.as_ref()),
        )
    }

    pub fn encode_rs256(
        &self,
        private_key_pem: &str,
        kid: Option<&str>,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = kid.map(|s| s.to_string());
        let key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes())?;
        jsonwebtoken::encode(&header, self, &key)
    }

    /// Encode ID token claims using a SigningKey (unified HS256/RS256 path).
    pub fn encode_with_key(&self, key: &SigningKey) -> Result<String, jsonwebtoken::errors::Error> {
        let mut header = match key.algorithm {
            KeyAlgorithm::HS256 => Header::default(),
            KeyAlgorithm::RS256 => Header::new(jsonwebtoken::Algorithm::RS256),
        };
        header.kid = Some(key.kid.clone());

        let encoding_key = match key.algorithm {
            KeyAlgorithm::HS256 => EncodingKey::from_secret(&key.key_material),
            KeyAlgorithm::RS256 => EncodingKey::from_rsa_pem(&key.key_material)?,
        };

        jsonwebtoken::encode(&header, self, &encoding_key)
    }
}

/// Base64url encode without padding (per RFC 7515).
fn base64_url_encode(data: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode(data)
}

/// Serialize `aud` as a single string when there's one element, or as an array
/// when multiple. Per RFC 7519 §4.1.3, both formats are valid.
fn serialize_audience<S>(aud: &[String], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if aud.len() == 1 {
        serializer.serialize_str(&aud[0])
    } else {
        aud.serialize(serializer)
    }
}

/// Deserialize `aud` from either a single string or an array of strings.
fn deserialize_audience<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, Visitor};
    use std::fmt;

    struct AudienceVisitor;

    impl<'de> Visitor<'de> for AudienceVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a string or array of strings")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(vec![value.to_string()])
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: de::SeqAccess<'de>,
        {
            let mut vec = Vec::new();
            while let Some(value) = seq.next_element()? {
                vec.push(value);
            }
            Ok(vec)
        }
    }

    deserializer.deserialize_any(AudienceVisitor)
}

/// Serialize optional `aud` as a single string when there's one element, or as
/// an array when multiple.
fn serialize_optional_audience<S>(
    aud: &Option<Vec<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match aud {
        None => serializer.serialize_none(),
        Some(vec) if vec.len() == 1 => serializer.serialize_some(&vec[0]),
        Some(vec) => serializer.serialize_some(vec),
    }
}

/// Deserialize optional `aud` from either a single string or an array of strings.
fn deserialize_optional_audience<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, Visitor};
    use std::fmt;

    struct OptionalAudienceVisitor;

    impl<'de> Visitor<'de> for OptionalAudienceVisitor {
        type Value = Option<Vec<String>>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("null, a string, or array of strings")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserialize_audience(deserializer).map(Some)
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Some(vec![value.to_string()]))
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: de::SeqAccess<'de>,
        {
            let mut vec = Vec::new();
            while let Some(value) = seq.next_element()? {
                vec.push(value);
            }
            Ok(Some(vec))
        }
    }

    deserializer.deserialize_option(OptionalAudienceVisitor)
}

/// NumericDate from a verified JWT. Keep the typed claims (and serde's
/// duplicate-field checks) rather than decoding a second, unverified payload.
pub trait ExpiringClaims: serde::de::DeserializeOwned {
    fn expiration(&self) -> Option<i64>;
}

impl ExpiringClaims for Claims {
    fn expiration(&self) -> Option<i64> {
        Some(self.exp)
    }
}

impl ExpiringClaims for IdTokenClaims {
    fn expiration(&self) -> Option<i64> {
        Some(self.exp)
    }
}

impl ExpiringClaims for serde_json::Value {
    fn expiration(&self) -> Option<i64> {
        self.get("exp")?.as_i64()
    }
}

/// Verify with the caller's algorithm, issuer, audience and required claims.
/// Replace only jsonwebtoken's wall-time `exp` check, retaining its skew and
/// minimum-remaining-life policy. No missing or malformed expiry can pass.
pub fn decode_expiring<T: ExpiringClaims>(
    raw: &str,
    key: &DecodingKey,
    mut validation: Validation,
) -> jsonwebtoken::errors::Result<jsonwebtoken::TokenData<T>> {
    use jsonwebtoken::errors::{Error, ErrorKind};
    validation.validate_exp = false;
    let data = jsonwebtoken::decode::<T>(raw, key, &validation)?;
    let exp = data
        .claims
        .expiration()
        .ok_or_else(|| Error::from(ErrorKind::MissingRequiredClaim("exp".into())))?;
    let cutoff = i128::from(crate::clock::now_timestamp())
        + i128::from(validation.reject_tokens_expiring_in_less_than)
        - i128::from(validation.leeway);
    if i128::from(exp) < cutoff {
        return Err(Error::from(ErrorKind::ExpiredSignature));
    }
    Ok(data)
}

impl Claims {
    pub fn new(
        subject: String,
        client_id: String,
        scope: String,
        duration_seconds: i64,
        issuer: &str,
    ) -> Self {
        let now = crate::clock::now();
        let exp = now + Duration::seconds(duration_seconds);

        Self {
            sub: subject,
            iss: issuer.to_string(),
            aud: vec![client_id.clone()],
            exp: exp.timestamp(),
            iat: now.timestamp(),
            scope,
            jti: Uuid::new_v4().to_string(),
            client_id: Some(client_id),
            cnf: None,
            authorization_details: None,
            act: None,
            may_act: None,
            sub_profile: None,
            txn: None,
            purp: None,
            req_wl: None,
            tctx: None,
            rctx: None,
        }
    }

    /// Parse the `act` claim into a typed [`Actor`] delegation chain.
    ///
    /// Returns `None` when the token carries no `act` claim, and
    /// `Some(Err(..))` when the claim is present but not a well-formed
    /// actor chain.
    pub fn actor(&self) -> Option<Result<Actor, ActorChainError>> {
        self.act.as_ref().map(Actor::from_value)
    }

    /// Builder method to set the `act` claim from a typed [`Actor`] chain.
    pub fn with_actor(mut self, actor: Actor) -> Self {
        self.act = Some(actor.to_value());
        self
    }

    /// Builder method to override the audience claim with specific resource server URI(s).
    ///
    /// Per RFC 8707 §2: when a `resource` parameter is present in the token request,
    /// the issued access token MUST carry that resource server URI in the `aud` claim
    /// instead of the client_id.
    pub fn with_audience(mut self, audience: Vec<String>) -> Self {
        self.aud = audience;
        self
    }

    /// Builder method to bind the access token to a DPoP public key via `cnf.jkt`.
    ///
    /// Per RFC 9449 §6: when a DPoP proof is presented at the token endpoint,
    /// the AS MUST include the `cnf` (confirmation) claim in the issued access
    /// token, containing the JWK Thumbprint of the proof's public key.
    pub fn with_dpop_jkt(mut self, jkt: String) -> Self {
        self.cnf = Some(serde_json::json!({ "jkt": jkt }));
        self
    }

    /// Builder method to bind the access token to a client certificate via `cnf.x5t#S256`.
    ///
    /// Per RFC 8705 §3: when the client authenticates via mTLS, the AS includes
    /// the SHA-256 thumbprint of the client's certificate in the access token's
    /// `cnf` claim.
    pub fn with_mtls_thumbprint(mut self, thumbprint: String) -> Self {
        self.cnf = Some(serde_json::json!({ "x5t#S256": thumbprint }));
        self
    }

    pub fn encode(&self, secret: &str) -> Result<String, jsonwebtoken::errors::Error> {
        let header = Header {
            typ: Some("at+JWT".to_string()),
            ..Header::default()
        };
        jsonwebtoken::encode(&header, self, &EncodingKey::from_secret(secret.as_ref()))
    }

    /// Encode as a refresh token JWT (no `typ: at+JWT` header per RFC 9068).
    pub fn encode_refresh(&self, secret: &str) -> Result<String, jsonwebtoken::errors::Error> {
        jsonwebtoken::encode(
            &Header::default(),
            self,
            &EncodingKey::from_secret(secret.as_ref()),
        )
    }

    pub fn decode(token: &str, secret: &str) -> Result<Self, jsonwebtoken::errors::Error> {
        let validation = Validation {
            validate_exp: false,
            ..Default::default()
        };
        let token_data = jsonwebtoken::decode::<Claims>(
            token,
            &DecodingKey::from_secret(secret.as_ref()),
            &validation,
        )?;
        let claims = token_data.claims;
        if claims.exp > crate::clock::now_timestamp() {
            Ok(claims)
        } else {
            Err(jsonwebtoken::errors::Error::from(
                jsonwebtoken::errors::ErrorKind::ExpiredSignature,
            ))
        }
    }

    /// Decode the payload of a JWT without verifying the signature.
    ///
    /// Intended for callers that have *already* authenticated the token via
    /// another path (e.g. storage lookup by exact token value) and only need
    /// to extract the embedded claims. This works regardless of whether the
    /// token was signed with HS256 or RS256, since no verification key is
    /// required.
    ///
    /// DO NOT use this to validate tokens from untrusted sources.
    pub fn decode_unverified(token: &str) -> Option<Self> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
        serde_json::from_slice::<Self>(&payload_bytes).ok()
    }

    /// Encode claims using a SigningKey (supports HS256 and RS256 with kid).
    pub fn encode_with_key(&self, key: &SigningKey) -> Result<String, jsonwebtoken::errors::Error> {
        let mut header = match key.algorithm {
            KeyAlgorithm::HS256 => Header::default(),
            KeyAlgorithm::RS256 => Header::new(jsonwebtoken::Algorithm::RS256),
        };
        header.kid = Some(key.kid.clone());
        header.typ = Some("at+JWT".to_string());

        let encoding_key = match key.algorithm {
            KeyAlgorithm::HS256 => EncodingKey::from_secret(&key.key_material),
            KeyAlgorithm::RS256 => EncodingKey::from_rsa_pem(&key.key_material)?,
        };

        jsonwebtoken::encode(&header, self, &encoding_key)
    }

    /// Encode as a refresh token JWT using a SigningKey (no `typ: at+JWT`).
    pub fn encode_refresh_with_key(
        &self,
        key: &SigningKey,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let mut header = match key.algorithm {
            KeyAlgorithm::HS256 => Header::default(),
            KeyAlgorithm::RS256 => Header::new(jsonwebtoken::Algorithm::RS256),
        };
        header.kid = Some(key.kid.clone());

        let encoding_key = match key.algorithm {
            KeyAlgorithm::HS256 => EncodingKey::from_secret(&key.key_material),
            KeyAlgorithm::RS256 => EncodingKey::from_rsa_pem(&key.key_material)?,
        };

        jsonwebtoken::encode(&header, self, &encoding_key)
    }

    /// Decode and validate a token against a KeySet.
    ///
    /// If the token has a `kid` header, the matching key is used.
    /// If no `kid`, tries all active HS256 keys (backward compat).
    pub fn decode_with_keyset(
        token: &str,
        keyset: &KeySet,
    ) -> Result<Self, jsonwebtoken::errors::Error> {
        // Read the unverified header to get kid
        let header = jsonwebtoken::decode_header(token)?;

        if let Some(ref kid) = header.kid {
            // Find the key by kid
            if let Some(key) = keyset.find(kid) {
                let decoding_key = match key.algorithm {
                    KeyAlgorithm::HS256 => DecodingKey::from_secret(&key.key_material),
                    KeyAlgorithm::RS256 => {
                        let (n, e) = key.rsa_public_components().map_err(|msg| {
                            jsonwebtoken::errors::Error::from(
                                jsonwebtoken::errors::ErrorKind::InvalidRsaKey(msg),
                            )
                        })?;
                        DecodingKey::from_rsa_components(&n, &e)?
                    }
                };
                let mut validation = match key.algorithm {
                    KeyAlgorithm::HS256 => Validation::default(),
                    KeyAlgorithm::RS256 => Validation::new(jsonwebtoken::Algorithm::RS256),
                };
                validation.validate_exp = false;
                let token_data = jsonwebtoken::decode::<Claims>(token, &decoding_key, &validation)?;
                let claims = token_data.claims;
                if claims.exp > crate::clock::now_timestamp() {
                    return Ok(claims);
                }
                return Err(jsonwebtoken::errors::Error::from(
                    jsonwebtoken::errors::ErrorKind::ExpiredSignature,
                ));
            }
        }

        // No kid or kid not found — try all active HS256 keys (backward compat)
        let mut last_err = None;
        for key in keyset.active_keys() {
            if key.algorithm != KeyAlgorithm::HS256 {
                continue;
            }
            let decoding_key = DecodingKey::from_secret(&key.key_material);
            let validation = Validation {
                validate_exp: false,
                ..Default::default()
            };
            match jsonwebtoken::decode::<Claims>(token, &decoding_key, &validation) {
                Ok(data) => {
                    if data.claims.exp > crate::clock::now_timestamp() {
                        return Ok(data.claims);
                    }
                    last_err = Some(jsonwebtoken::errors::Error::from(
                        jsonwebtoken::errors::ErrorKind::ExpiredSignature,
                    ));
                }
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            jsonwebtoken::errors::Error::from(jsonwebtoken::errors::ErrorKind::InvalidToken)
        }))
    }
}

#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    pub id: String,
    pub access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub token_type: String,
    pub expires_in: i32,
    pub scope: String,
    pub client_id: String,
    pub user_id: Option<String>,
    #[serde(deserialize_with = "crate::chrono_serde::deserialize")]
    pub created_at: DateTime<Utc>,
    #[serde(deserialize_with = "crate::chrono_serde::deserialize")]
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    /// Lineage UUID shared by all tokens issued from the same authorization grant.
    /// Used for replay detection: if a revoked refresh token is presented, every
    /// token in the family is revoked (OAuth 2.0 Security BCP §4.13.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_family: Option<String>,
    /// RFC 8693 §4.1: JSON-encoded actor (`act`) claim. Persisted on the row
    /// (not only embedded in the JWT) so opaque access tokens can still
    /// surface delegation info at introspection time. `None` means the token
    /// was not delegated.
    #[serde(default)]
    #[cfg_attr(feature = "sqlx", sqlx(default))]
    pub act: Option<String>,
    /// RFC 9449 §6 / RFC 8705 §3: JSON-encoded confirmation (`cnf`) claim,
    /// persisted for the same reason as `act` above.
    #[serde(default)]
    #[cfg_attr(feature = "sqlx", sqlx(default))]
    pub cnf: Option<String>,
    /// RFC 8707: JSON-encoded array of resource indicator URIs this token is
    /// scoped to.
    #[serde(default)]
    #[cfg_attr(feature = "sqlx", sqlx(default))]
    pub resource: Option<String>,
}

impl Token {
    /// Copy with access/refresh token replaced by their at-rest verifiers
    /// (idempotent; see [`crate::at_rest`]).
    pub fn for_storage(&self) -> Self {
        let mut t = self.clone();
        t.access_token = crate::at_rest::protect_bearer(&t.access_token);
        t.refresh_token = t
            .refresh_token
            .as_deref()
            .map(crate::at_rest::protect_bearer);
        t
    }

    pub fn new(
        access_token: String,
        refresh_token: Option<String>,
        client_id: String,
        user_id: Option<String>,
        scope: String,
        expires_in: i32,
        token_family: Option<String>,
    ) -> Self {
        let now = crate::clock::now();
        let expires_at = now + Duration::seconds(i64::from(expires_in));

        Self {
            id: Uuid::new_v4().to_string(),
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in,
            scope,
            client_id,
            user_id,
            created_at: now,
            expires_at,
            revoked: false,
            token_family,
            act: None,
            cnf: None,
            resource: None,
        }
    }

    pub fn is_expired(&self) -> bool {
        crate::clock::now() > self.expires_at
    }

    pub fn is_valid(&self) -> bool {
        !self.revoked && !self.is_expired()
    }

    /// Attach delegation/confirmation/resource metadata to the token row so
    /// opaque tokens (which have no JWT claims to decode) can still surface
    /// them at introspection time (RFC 8693 §4.1, RFC 9449 §6 / RFC 8705 §3,
    /// RFC 8707).
    pub fn with_delegation(
        mut self,
        act: Option<&serde_json::Value>,
        cnf: Option<&serde_json::Value>,
        resources: &[String],
    ) -> Self {
        self.act = act.map(|v| v.to_string());
        self.cnf = cnf.map(|v| v.to_string());
        self.resource = if resources.is_empty() {
            None
        } else {
            Some(serde_json::to_string(resources).unwrap_or_default())
        };
        self
    }

    /// Parse the persisted `act` column back into a JSON value.
    ///
    /// Returns `Option<serde_json::Value>` rather than a typed
    /// [`crate::models::actor::Actor`]: the column stores whatever `act` chain
    /// was issued, and introspection re-serialises it verbatim. Callers that
    /// need the typed shape parse this value with `Actor::from_value`.
    pub fn actor(&self) -> Option<serde_json::Value> {
        self.act
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
    }

    /// Parse the persisted `cnf` column back into a JSON value.
    pub fn cnf_value(&self) -> Option<serde_json::Value> {
        self.cnf
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
    }

    /// Parse the persisted `resource` column back into a list of resource
    /// indicator URIs. Returns an empty vec if unset or unparseable.
    pub fn resources(&self) -> Vec<String> {
        self.resource
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default()
    }
}

#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub token_type: String,
    pub expires_in: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// OIDC id_token – present when the `openid` scope was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

impl TokenResponse {
    /// Attach an OIDC id_token to an existing response.
    pub fn with_id_token(mut self, id_token: String) -> Self {
        self.id_token = Some(id_token);
        self
    }
}

impl From<Token> for TokenResponse {
    fn from(token: Token) -> Self {
        Self {
            access_token: token.access_token,
            refresh_token: token.refresh_token,
            token_type: token.token_type,
            expires_in: token.expires_in,
            scope: Some(token.scope),
            id_token: None,
        }
    }
}

#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct IntrospectionResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    /// RFC 7662 §2.2: not-before time (seconds since epoch).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// RFC 7662 §2.2: audience the token was issued for.
    /// Per RFC 9068, can be a string or array of strings. Serialized as a single
    /// string when there's one audience, or as an array when multiple.
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        serialize_with = "serialize_optional_audience",
        deserialize_with = "deserialize_optional_audience"
    )]
    pub aud: Option<Vec<String>>,
    /// RFC 7662 §2.2: unique identifier for the token (JWT ID).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// RFC 7662 §2.2: issuer of the token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// RFC 9449 §7.1 / RFC 8705 §4: confirmation (`cnf`) claim from the token.
    /// Carries `jkt` (DPoP key thumbprint) or `x5t#S256` (mTLS cert thumbprint).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<serde_json::Value>,
    /// RFC 8693 §4.1: actor (`act`) claim, present when the token represents
    /// a delegated/impersonated identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<serde_json::Value>,
    /// draft-ietf-oauth-transaction-tokens: transaction identifier shared by
    /// every token issued within one transaction chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txn: Option<String>,
    /// draft-ietf-oauth-transaction-tokens: declared purpose of the token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purp: Option<String>,
    /// draft-ietf-oauth-transaction-tokens: requester workload identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub req_wl: Option<String>,
}

#[cfg(test)]
mod decode_unverified_tests {
    use super::Claims;

    #[test]
    fn preserves_jti_from_hs256_jwt() {
        let claims = Claims::new(
            "alice".to_string(),
            "client-a".to_string(),
            "read".to_string(),
            3600,
            "https://issuer.test",
        );
        let expected_jti = claims.jti.clone();
        let token = claims.encode("test-secret").unwrap();

        let decoded = Claims::decode_unverified(&token).expect("decode_unverified");
        assert_eq!(decoded.jti, expected_jti);
        assert_eq!(decoded.sub, "alice");
        assert_eq!(decoded.iss, "https://issuer.test");
    }

    #[test]
    fn rejects_non_jwt_inputs() {
        assert!(Claims::decode_unverified("not-a-jwt").is_none());
        assert!(Claims::decode_unverified("").is_none());
        assert!(Claims::decode_unverified("a.b").is_none());
    }

    #[test]
    fn decodes_rs256_payload_without_public_key() {
        // A minimal RS256-header JWT with a valid-looking payload and a
        // junk signature. We should be able to extract the claims even
        // though we don't have the public key.
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let header = serde_json::json!({"alg":"RS256","typ":"at+JWT","kid":"k1"}).to_string();
        let payload = serde_json::json!({
            "sub":"bob",
            "aud":"client-b",
            "iss":"https://issuer.test",
            "scope":"read",
            "exp": 1_800_000_000i64,
            "iat": 1_700_000_000i64,
            "jti": "jti-fixed-abc",
            "client_id": "client-b"
        })
        .to_string();
        let fake = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(payload.as_bytes()),
            URL_SAFE_NO_PAD.encode(b"not-a-real-signature"),
        );
        let decoded = Claims::decode_unverified(&fake).expect("decode payload");
        assert_eq!(decoded.jti, "jti-fixed-abc");
        assert_eq!(decoded.iss, "https://issuer.test");
    }
}

#[cfg(test)]
mod agent_claims_tests {
    use super::Claims;
    use crate::models::actor::{Actor, ActorChainError, SUB_PROFILE_AI_AGENT};

    fn sample_claims() -> Claims {
        Claims::new(
            "alice".to_string(),
            "client-a".to_string(),
            "read".to_string(),
            3600,
            "https://issuer.test",
        )
    }

    #[test]
    fn new_initialises_agent_claims_to_none() {
        let c = sample_claims();
        assert!(c.act.is_none());
        assert!(c.may_act.is_none());
        assert!(c.sub_profile.is_none());
        assert!(c.txn.is_none());
        assert!(c.purp.is_none());
        assert!(c.req_wl.is_none());
        assert!(c.tctx.is_none());
        assert!(c.rctx.is_none());
    }

    #[test]
    fn agent_claims_are_omitted_from_json_when_none() {
        let v = serde_json::to_value(sample_claims()).expect("serialize");
        let obj = v.as_object().expect("object");
        for key in [
            "act",
            "may_act",
            "sub_profile",
            "txn",
            "purp",
            "req_wl",
            "tctx",
            "rctx",
        ] {
            assert!(!obj.contains_key(key), "{key} should be omitted when None");
        }
    }

    #[test]
    fn agent_claims_round_trip_through_json_when_set() {
        let mut c = sample_claims();
        c.may_act = Some(serde_json::json!({ "sub": "agent-1", "iss": "https://agents.test" }));
        c.sub_profile = Some(SUB_PROFILE_AI_AGENT.to_string());
        c.txn = Some("txn-123".to_string());
        c.purp = Some("summarise-inbox".to_string());
        c.req_wl = Some("wl-7".to_string());
        c.tctx = Some(serde_json::json!({ "tier": "gold" }));
        c.rctx = Some(serde_json::json!({ "ip": "203.0.113.4" }));

        let text = serde_json::to_string(&c).expect("serialize");
        let back: Claims = serde_json::from_str(&text).expect("deserialize");

        assert_eq!(back.may_act, c.may_act);
        assert_eq!(back.sub_profile, c.sub_profile);
        assert_eq!(back.txn, c.txn);
        assert_eq!(back.purp, c.purp);
        assert_eq!(back.req_wl, c.req_wl);
        assert_eq!(back.tctx, c.tctx);
        assert_eq!(back.rctx, c.rctx);
    }

    #[test]
    fn claims_deserialize_without_any_agent_claims() {
        let text = serde_json::json!({
            "sub": "alice",
            "iss": "https://issuer.test",
            "aud": "client-a",
            "exp": 1_800_000_000i64,
            "iat": 1_700_000_000i64,
            "scope": "read",
            "jti": "jti-1"
        })
        .to_string();
        let c: Claims = serde_json::from_str(&text).expect("deserialize legacy claims");
        assert!(c.may_act.is_none());
        assert!(c.txn.is_none());
        assert!(c.actor().is_none());
    }

    #[test]
    fn actor_returns_none_when_no_act_claim() {
        assert!(sample_claims().actor().is_none());
    }

    #[test]
    fn with_actor_round_trips_through_the_act_claim() {
        let chain = Actor::new("agent-1", "https://agents.test")
            .with_profile(SUB_PROFILE_AI_AGENT)
            .with_inner(Actor::new("alice", "https://idp.test"));
        let c = sample_claims().with_actor(chain.clone());

        assert_eq!(c.act, Some(chain.to_value()));
        assert_eq!(c.actor(), Some(Ok(chain)));
    }

    #[test]
    fn actor_surfaces_a_malformed_act_claim() {
        let mut c = sample_claims();
        c.act = Some(serde_json::json!({ "sub": "agent-1" }));
        assert_eq!(c.actor(), Some(Err(ActorChainError::MissingIss)));
    }

    #[test]
    fn with_actor_survives_a_jwt_encode_decode_cycle() {
        let chain = Actor::new("agent-1", "https://agents.test")
            .with_inner(Actor::new("alice", "https://idp.test"));
        let c = sample_claims().with_actor(chain.clone());
        let token = c.encode("test-secret").expect("encode");
        let decoded = Claims::decode_unverified(&token).expect("decode");
        assert_eq!(decoded.actor(), Some(Ok(chain)));
    }
}
