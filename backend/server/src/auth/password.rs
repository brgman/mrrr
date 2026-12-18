//! Password hashing with Argon2id.

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};

/// Argon2id parameters recommended by OWASP (19 MiB, 2 passes, 1 lane).
/// Raising them makes stolen hashes harder to crack but logins slower.
const MEMORY_KIB: u32 = 19 * 1024;
const ITERATIONS: u32 = 2;
const PARALLELISM: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum HashError {
    #[error("invalid Argon2 parameters: {0}")]
    Params(String),
    #[error("password hashing failed: {0}")]
    Hash(String),
}

/// Hashes and verifies passwords. Cheap to share: wrap it in an `Arc`.
pub struct PasswordService {
    argon2: Argon2<'static>,
    /// A valid hash of a random password. When a login names an unknown
    /// email we still verify against it, so the answer takes the same time
    /// and an attacker cannot learn which emails are registered.
    decoy_hash: String,
}

impl PasswordService {
    pub fn new() -> Result<Self, HashError> {
        let params = Params::new(MEMORY_KIB, ITERATIONS, PARALLELISM, None)
            .map_err(|e| HashError::Params(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let decoy_hash = Self::hash_with(&argon2, &uuid::Uuid::new_v4().to_string())?;
        Ok(Self { argon2, decoy_hash })
    }

    /// Returns a PHC string: it contains the algorithm, the parameters, the
    /// random salt and the hash, so verifying needs nothing else.
    /// CPU and memory heavy: call it from `spawn_blocking`.
    pub fn hash(&self, password: &str) -> Result<String, HashError> {
        Self::hash_with(&self.argon2, password)
    }

    /// True only if `password` matches `phc_hash`. A malformed hash is a
    /// mismatch, never a panic. CPU heavy: call it from `spawn_blocking`.
    pub fn verify(&self, password: &str, phc_hash: &str) -> bool {
        self.argon2
            .verify_password(password.as_bytes(), phc_hash)
            .is_ok()
    }

    /// Spends the same time as a real verification, always answers "no".
    pub fn verify_decoy(&self, password: &str) -> bool {
        let _ = self.verify(password, &self.decoy_hash);
        false
    }

    fn hash_with(argon2: &Argon2<'_>, password: &str) -> Result<String, HashError> {
        argon2
            .hash_password(password.as_bytes())
            .map(|hash| hash.to_string())
            .map_err(|e| HashError::Hash(e.to_string()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn correct_password_verifies() {
        let svc = PasswordService::new().unwrap();
        let hash = svc.hash("correct horse battery").unwrap();
        assert!(svc.verify("correct horse battery", &hash));
    }

    #[test]
    fn wrong_password_is_refused() {
        let svc = PasswordService::new().unwrap();
        let hash = svc.hash("correct horse battery").unwrap();
        assert!(!svc.verify("correct horse batterz", &hash));
    }

    #[test]
    fn hash_is_argon2id_and_salted() {
        let svc = PasswordService::new().unwrap();
        let a = svc.hash("same password 1").unwrap();
        let b = svc.hash("same password 1").unwrap();
        assert!(a.starts_with("$argon2id$"));
        assert_ne!(a, b, "two hashes of one password must differ (random salt)");
        assert!(!a.contains("same password 1"));
    }

    #[test]
    fn garbage_hash_is_a_mismatch_not_a_crash() {
        let svc = PasswordService::new().unwrap();
        assert!(!svc.verify("whatever password", "not a hash"));
        assert!(!svc.verify("whatever password", ""));
    }

    #[test]
    fn decoy_never_succeeds() {
        let svc = PasswordService::new().unwrap();
        assert!(!svc.verify_decoy("anything at all"));
    }
}
