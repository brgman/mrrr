//! Access tokens: short-lived JWTs signed with HMAC-SHA256 (HS256).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Who issued the token. A token for another service is refused.
const ISSUER: &str = "music-room";
/// Lifetime of an access token. Short, because it cannot be revoked.
pub const ACCESS_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("cannot sign token: {0}")]
    Sign(String),
    #[error("token is invalid or expired")]
    Invalid,
    #[error("invalid signing key: {0}")]
    Key(String),
    #[error("system clock is before 1970")]
    Clock,
}

/// What a token says. All fields are signed: the client cannot change them.
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    /// Subject: the user id.
    pub sub: String,
    pub iss: String,
    /// Issued at / expires at, in seconds since 1970.
    pub iat: u64,
    pub exp: u64,
}

pub struct TokenService {
    encoding: EncodingKey,
    decoding: DecodingKey,
    validation: Validation,
}

impl TokenService {
    pub fn new(secret: &SecretString) -> Result<Self, TokenError> {
        let bytes = secret.expose_secret().as_bytes();
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[ISSUER]);
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        validation.leeway = 5; // seconds of tolerated clock difference
        Ok(Self {
            encoding: EncodingKey::from_secret(bytes)
                .map_err(|e| TokenError::Key(e.to_string()))?,
            decoding: DecodingKey::from_secret(bytes)
                .map_err(|e| TokenError::Key(e.to_string()))?,
            validation,
        })
    }

    pub fn issue(&self, user_id: Uuid) -> Result<String, TokenError> {
        self.issue_at(user_id, now_seconds()?)
    }

    fn issue_at(&self, user_id: Uuid, now: u64) -> Result<String, TokenError> {
        let claims = Claims {
            sub: user_id.to_string(),
            iss: ISSUER.to_owned(),
            iat: now,
            exp: now.saturating_add(ACCESS_TTL.as_secs()),
        };
        jsonwebtoken::encode(&Header::new(Algorithm::HS256), &claims, &self.encoding)
            .map_err(|e| TokenError::Sign(e.to_string()))
    }

    /// Checks signature, issuer and expiry. Used by the auth interceptor
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used by the auth interceptor")
    )]
    pub fn verify(&self, token: &str) -> Result<Claims, TokenError> {
        jsonwebtoken::decode::<Claims>(token, &self.decoding, &self.validation)
            .map(|data| data.claims)
            .map_err(|_| TokenError::Invalid)
    }
}

fn now_seconds() -> Result<u64, TokenError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| TokenError::Clock)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn service(secret: &str) -> TokenService {
        TokenService::new(&SecretString::from(secret.to_owned())).unwrap()
    }

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn issued_token_verifies_and_names_the_user() {
        let svc = service(SECRET);
        let id = Uuid::new_v4();
        let claims = svc.verify(&svc.issue(id).unwrap()).unwrap();
        assert_eq!(claims.sub, id.to_string());
        assert_eq!(claims.iss, ISSUER);
        assert_eq!(claims.exp - claims.iat, ACCESS_TTL.as_secs());
    }

    #[test]
    fn token_signed_with_another_secret_is_refused() {
        let token = service(SECRET).issue(Uuid::new_v4()).unwrap();
        let other = service("ffffffffffffffffffffffffffffffff");
        assert!(matches!(other.verify(&token), Err(TokenError::Invalid)));
    }

    #[test]
    fn expired_token_is_refused() {
        let svc = service(SECRET);
        // Issued two hours ago: expired an hour and three quarters ago.
        let token = svc
            .issue_at(Uuid::new_v4(), now_seconds().unwrap() - 7200)
            .unwrap();
        assert!(matches!(svc.verify(&token), Err(TokenError::Invalid)));
    }

    #[test]
    fn tampered_token_is_refused() {
        let svc = service(SECRET);
        let mut token = svc.issue(Uuid::new_v4()).unwrap();
        token.push('x');
        assert!(matches!(svc.verify(&token), Err(TokenError::Invalid)));
        assert!(matches!(svc.verify("garbage"), Err(TokenError::Invalid)));
    }

    #[test]
    fn token_with_alg_none_is_refused() {
        // Classic attack: {"alg":"none"} header and no signature.
        let svc = service(SECRET);
        let header = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"; // {"alg":"none","typ":"JWT"}
        let payload = "eyJzdWIiOiJ4IiwiaXNzIjoibXVzaWMtcm9vbSIsImlhdCI6MCwiZXhwIjo5OTk5OTk5OTk5fQ";
        assert!(matches!(
            svc.verify(&format!("{header}.{payload}.")),
            Err(TokenError::Invalid)
        ));
    }
}
