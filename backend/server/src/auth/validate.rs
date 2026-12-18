//! Input validation for the authentication API.
//! Pure functions, no I/O: easy to test and impossible to bypass by mistake.

/// Why an input was refused. The messages are safe to send to the client.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    #[error("email is invalid")]
    Email,
    #[error("password must be between {min} and {max} bytes")]
    PasswordLength { min: usize, max: usize },
}

pub const PASSWORD_MIN_BYTES: usize = 10;
/// Upper bound protects the server: hashing cost grows with input size.
pub const PASSWORD_MAX_BYTES: usize = 128;

const EMAIL_MAX_BYTES: usize = 254;
const EMAIL_LOCAL_MAX_BYTES: usize = 64;

/// Returns the canonical form of an email (trimmed, lowercase) or an error
pub fn normalize_email(raw: &str) -> Result<String, ValidationError> {
    let email = raw.trim().to_ascii_lowercase();

    if email.len() < 3 || email.len() > EMAIL_MAX_BYTES {
        return Err(ValidationError::Email);
    }
    if !email.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ValidationError::Email);
    }

    let mut parts = email.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ValidationError::Email);
    };

    let domain_ok = domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..");
    if local.is_empty() || local.len() > EMAIL_LOCAL_MAX_BYTES || !domain_ok {
        return Err(ValidationError::Email);
    }
    Ok(email)
}

/// Checks the password length. We do not force "one digit, one symbol" rules:
/// length matters most (NIST SP 800-63B), and a long passphrase is welcome.
pub fn check_password(password: &str) -> Result<(), ValidationError> {
    if (PASSWORD_MIN_BYTES..=PASSWORD_MAX_BYTES).contains(&password.len()) {
        Ok(())
    } else {
        Err(ValidationError::PasswordLength {
            min: PASSWORD_MIN_BYTES,
            max: PASSWORD_MAX_BYTES,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn email_is_trimmed_and_lowercased() {
        assert_eq!(
            normalize_email("  Alice@Example.COM ").unwrap(),
            "alice@example.com"
        );
    }

    #[test]
    fn bad_emails_are_refused() {
        for bad in [
            "",
            "a",
            "no-at-sign.com",
            "two@@example.com",
            "a@b@example.com",
            "@example.com",
            "alice@",
            "alice@nodot",
            "alice@.example.com",
            "alice@example.com.",
            "alice@exa..mple.com",
            "al ice@example.com",
            "alice\u{0}@example.com",
            "alicé@example.com",
        ] {
            assert_eq!(normalize_email(bad), Err(ValidationError::Email), "{bad:?}");
        }
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        assert_eq!(
            normalize_email("alice@example.com\n").unwrap(),
            "alice@example.com"
        );
    }

    #[test]
    fn too_long_email_is_refused() {
        let long = format!("{}@example.com", "a".repeat(EMAIL_LOCAL_MAX_BYTES + 1));
        assert_eq!(normalize_email(&long), Err(ValidationError::Email));
    }

    #[test]
    fn password_length_is_enforced() {
        assert!(check_password(&"a".repeat(PASSWORD_MIN_BYTES - 1)).is_err());
        assert!(check_password(&"a".repeat(PASSWORD_MIN_BYTES)).is_ok());
        assert!(check_password(&"a".repeat(PASSWORD_MAX_BYTES)).is_ok());
        assert!(check_password(&"a".repeat(PASSWORD_MAX_BYTES + 1)).is_err());
    }
}
