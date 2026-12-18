use std::net::SocketAddr;

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

/// Minimum length (in bytes) accepted for JWT signing secret
const MIN_JWT_SECRET_LEN: usize = 32;

/// Everything that can go wrong while loading configuration
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable `{0}`")]
    Missing(&'static str),

    #[error("environment variable `{name}` is invalid: {reason}")]
    Invalid { name: &'static str, reason: String },
}

/// Validated configuration
#[derive(Debug)]
pub struct Config {
    pub server_addr: SocketAddr,
    #[expect(dead_code, reason = "used by the auth service in commit 06")]
    pub jwt_secret: SecretString,
    pub grpc_reflection: bool,
}

impl Config {
    /// Reads real process environment
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Builds a `Config` from any key -> value source
    /// Tests pass a fake source, so they never touch the real environment
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let grpc_reflection = optional_bool(&lookup, "GRPC_REFLECTION", false)?;
        let server_addr = required(&lookup, "SERVER_ADDR")?
            .parse::<SocketAddr>()
            .map_err(|e| ConfigError::Invalid {
                name: "SERVER_ADDR",
                reason: e.to_string(),
            })?;

        let jwt_secret = SecretString::from(required(&lookup, "JWT_SECRET")?);
        if jwt_secret.expose_secret().len() < MIN_JWT_SECRET_LEN {
            return Err(ConfigError::Invalid {
                name: "JWT_SECRET",
                reason: format!("must be at least {MIN_JWT_SECRET_LEN} bytes"),
            });
        }

        Ok(Self {
            server_addr,
            jwt_secret,
            grpc_reflection,
        })
    }
}

/// Returns the value of `name`, treating "absent" and "empty" the same way
fn required<F>(lookup: &F, name: &'static str) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(name) {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(ConfigError::Missing(name)),
    }
}

fn optional_bool<F>(lookup: &F, name: &'static str, default: bool) -> Result<bool, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(name).as_deref().map(str::trim) {
        None | Some("") => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(ConfigError::Invalid {
            name,
            reason: "expected `true` or `false`".to_owned(),
        }),
    }
}

// ======================
// = Tests

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const GOOD_SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn lookup_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn valid_config_is_accepted() {
        let cfg = Config::from_lookup(lookup_from(&[
            ("SERVER_ADDR", "127.0.0.1:50051"),
            ("JWT_SECRET", GOOD_SECRET),
        ]))
        .unwrap();
        assert_eq!(cfg.server_addr.port(), 50051);
    }

    #[test]
    fn missing_secret_is_rejected() {
        let err =
            Config::from_lookup(lookup_from(&[("SERVER_ADDR", "127.0.0.1:50051")])).unwrap_err();
        assert!(matches!(err, ConfigError::Missing("JWT_SECRET")));
    }

    #[test]
    fn empty_secret_counts_as_missing() {
        let err = Config::from_lookup(lookup_from(&[
            ("SERVER_ADDR", "127.0.0.1:50051"),
            ("JWT_SECRET", "   "),
        ]))
        .unwrap_err();
        assert!(matches!(err, ConfigError::Missing("JWT_SECRET")));
    }

    #[test]
    fn short_secret_is_rejected() {
        let err = Config::from_lookup(lookup_from(&[
            ("SERVER_ADDR", "127.0.0.1:50051"),
            ("JWT_SECRET", "too-short"),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                name: "JWT_SECRET",
                ..
            }
        ));
    }

    #[test]
    fn bad_address_is_rejected() {
        let err = Config::from_lookup(lookup_from(&[
            ("SERVER_ADDR", "not-an-address"),
            ("JWT_SECRET", GOOD_SECRET),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                name: "SERVER_ADDR",
                ..
            }
        ));
    }

    #[test]
    fn debug_output_never_shows_the_secret() {
        let cfg = Config::from_lookup(lookup_from(&[
            ("SERVER_ADDR", "127.0.0.1:50051"),
            ("JWT_SECRET", GOOD_SECRET),
        ]))
        .unwrap();
        let printed = format!("{cfg:?}");
        assert!(!printed.contains(GOOD_SECRET));
    }
}