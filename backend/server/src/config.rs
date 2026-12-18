//! Server configuration
// read once at startup from environment variables

use std::net::SocketAddr;

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

/// Minimum length (in bytes) accepted for the JWT signing secret.
const MIN_JWT_SECRET_LEN: usize = 32;

/// Everything that can go wrong while loading the configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable `{0}`")]
    Missing(&'static str),

    #[error("environment variable `{name}` is invalid: {reason}")]
    Invalid { name: &'static str, reason: String },
}

/// Validated configuration. If you hold a `Config`, every field is valid.
#[derive(Debug)]
pub struct Config {
    pub server_addr: SocketAddr,
    #[expect(dead_code, reason = "used by the auth service in commit 06")]
    pub jwt_secret: SecretString,
    /// PostgreSQL connection URL. It contains the password, so it is a secret.
    pub database_url: SecretString,
    /// Expose gRPC reflection (API description). Default: false.
    pub grpc_reflection: bool,
}

impl Config {
    /// Reads the real process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Builds a `Config` from any key -> value source.
    /// Tests pass a fake source, so they never touch the real environment.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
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

        let database_url = SecretString::from(required(&lookup, "DATABASE_URL")?);
        if !database_url.expose_secret().starts_with("postgres://")
            && !database_url.expose_secret().starts_with("postgresql://")
        {
            return Err(ConfigError::Invalid {
                name: "DATABASE_URL",
                reason: "must start with postgres:// or postgresql://".to_owned(),
            });
        }

        let grpc_reflection = optional_bool(&lookup, "GRPC_REFLECTION", false)?;

        Ok(Self {
            server_addr,
            jwt_secret,
            database_url,
            grpc_reflection,
        })
    }
}

/// Returns the value of `name`, treating "absent" and "empty" the same way.
fn required<F>(lookup: &F, name: &'static str) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match lookup(name) {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(ConfigError::Missing(name)),
    }
}

/// Parses an optional boolean. Only "true" and "false" are accepted, so a typo
/// like "ture" is an error instead of silently meaning "false".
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const GOOD_SECRET: &str = "0123456789abcdef0123456789abcdef";

    const GOOD_DB: &str = "postgres://user:pw@localhost:5432/db";

    /// Builds a fake environment. `DATABASE_URL` is added by default so that
    /// each test only lists the variables it is about; pairs override it.
    fn lookup_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let mut map: HashMap<String, String> = HashMap::new();
        map.insert("DATABASE_URL".to_owned(), GOOD_DB.to_owned());
        for (k, v) in pairs {
            map.insert((*k).to_owned(), (*v).to_owned());
        }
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

    #[test]
    fn reflection_defaults_to_false() {
        let cfg = Config::from_lookup(lookup_from(&[
            ("SERVER_ADDR", "127.0.0.1:50051"),
            ("JWT_SECRET", GOOD_SECRET),
        ]))
        .unwrap();
        assert!(!cfg.grpc_reflection);
    }

    #[test]
    fn reflection_rejects_typos() {
        let err = Config::from_lookup(lookup_from(&[
            ("SERVER_ADDR", "127.0.0.1:50051"),
            ("JWT_SECRET", GOOD_SECRET),
            ("GRPC_REFLECTION", "ture"),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                name: "GRPC_REFLECTION",
                ..
            }
        ));
    }

    #[test]
    fn missing_database_url_is_rejected() {
        let env = lookup_from(&[
            ("SERVER_ADDR", "127.0.0.1:50051"),
            ("JWT_SECRET", GOOD_SECRET),
        ]);
        let err =
            Config::from_lookup(|k| if k == "DATABASE_URL" { None } else { env(k) }).unwrap_err();
        assert!(matches!(err, ConfigError::Missing("DATABASE_URL")));
    }

    #[test]
    fn non_postgres_url_is_rejected() {
        let err = Config::from_lookup(lookup_from(&[
            ("SERVER_ADDR", "127.0.0.1:50051"),
            ("JWT_SECRET", GOOD_SECRET),
            ("DATABASE_URL", "mysql://u:p@h/db"),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                name: "DATABASE_URL",
                ..
            }
        ));
    }

    #[test]
    fn debug_output_never_shows_the_database_password() {
        let cfg = Config::from_lookup(lookup_from(&[
            ("SERVER_ADDR", "127.0.0.1:50051"),
            ("JWT_SECRET", GOOD_SECRET),
            ("DATABASE_URL", "postgres://user:s3cr3tpw@localhost/db"),
        ]))
        .unwrap();
        assert!(!format!("{cfg:?}").contains("s3cr3tpw"));
    }
}
