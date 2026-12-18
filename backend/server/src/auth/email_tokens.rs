//! One-time tokens sent by email (email validation, password reset).
//!
//! A token is 32 random bytes written as 64 hexadecimal characters (256 bits:
//! impossible to guess). The database keeps only its SHA-256 hash. A token
//! works once, and only until it expires.

use std::fmt::Write as _;
use std::time::Duration;

use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

/// Length of a token as text: 32 bytes, 2 hexadecimal characters each.
pub const TOKEN_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    VerifyEmail,
    ResetPassword,
}

impl Purpose {
    /// Value stored in the `purpose` column (the database CHECK knows these).
    fn as_db(self) -> &'static str {
        match self {
            Self::VerifyEmail => "verify_email",
            Self::ResetPassword => "reset_password",
        }
    }

    /// A reset token lives shorter: it is the more dangerous one.
    fn ttl(self) -> Duration {
        match self {
            Self::VerifyEmail => Duration::from_secs(24 * 60 * 60),
            Self::ResetPassword => Duration::from_secs(60 * 60),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    #[error("cannot get random bytes: {0}")]
    Random(#[from] getrandom::Error),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

/// Creates a random token (from the operating system's secure generator).
fn generate() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; TOKEN_LEN / 2];
    getrandom::fill(&mut bytes)?;
    let mut token = String::with_capacity(TOKEN_LEN);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(token, "{byte:02x}");
    }
    Ok(token)
}

/// SHA-256 of the token: what the database stores and searches.
/// A fast hash is enough here (unlike for passwords), because the token is
/// random and 256 bits long: there is nothing to guess by brute force.
fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Cheap format check before touching the database.
pub fn looks_valid(token: &str) -> bool {
    token.len() == TOKEN_LEN
        && token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Creates a token for `user_id` and returns it (to be sent by email).
/// Older unused tokens of the same purpose are deleted: only the newest works.
pub async fn issue(pool: &PgPool, user_id: Uuid, purpose: Purpose) -> Result<String, IssueError> {
    let token = generate()?;

    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL")
        .bind(user_id)
        .bind(purpose.as_db())
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO email_tokens (user_id, purpose, token_hash, expires_at) \
         VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
    )
    .bind(user_id)
    .bind(purpose.as_db())
    .bind(hash(&token))
    .bind(purpose.ttl().as_secs_f64())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(token)
}

/// Marks the token as used and returns its owner, or `None` if the token is
/// unknown, expired, already used, or made for another purpose.
///
/// ONE `UPDATE ... WHERE used_at IS NULL` decides: if two requests use the
/// same token at the same moment, the database lets only one of them win.
async fn consume(
    tx: &mut sqlx::PgConnection,
    token: &str,
    purpose: Purpose,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>(
        "UPDATE email_tokens SET used_at = now() \
         WHERE token_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now() \
         RETURNING user_id",
    )
    .bind(hash(token))
    .bind(purpose.as_db())
    .fetch_optional(tx)
    .await
}

/// Uses a validation token and marks the email as verified.
/// Token and account change in ONE transaction: both or nothing.
pub async fn confirm_email(pool: &PgPool, token: &str) -> Result<Option<Uuid>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let Some(user_id) = consume(&mut tx, token, Purpose::VerifyEmail).await? else {
        return Ok(None);
    };
    sqlx::query(
        "UPDATE users SET email_verified_at = COALESCE(email_verified_at, now()), \
         updated_at = now() WHERE id = $1",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(user_id))
}

/// Uses a reset token and stores the new password hash. Other unused reset
/// tokens of that user are deleted. Everything in ONE transaction.
pub async fn reset_password(
    pool: &PgPool,
    token: &str,
    new_password_hash: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let Some(user_id) = consume(&mut tx, token, Purpose::ResetPassword).await? else {
        return Ok(None);
    };
    sqlx::query("UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1")
        .bind(user_id)
        .bind(new_password_hash)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1 AND purpose = $2 AND used_at IS NULL")
        .bind(user_id)
        .bind(Purpose::ResetPassword.as_db())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(user_id))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_valid_and_different() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert!(looks_valid(&a));
        assert!(looks_valid(&b));
        assert_ne!(a, b);
    }

    #[test]
    fn bad_formats_are_rejected() {
        assert!(!looks_valid(""));
        assert!(!looks_valid(&"a".repeat(63)));
        assert!(!looks_valid(&"a".repeat(65)));
        assert!(!looks_valid(&"A".repeat(64))); // uppercase: not what we issue
        assert!(!looks_valid(&format!("{}'", "a".repeat(63)))); // no SQL characters
        assert!(looks_valid(&"0f".repeat(32)));
    }

    #[test]
    fn hash_is_32_bytes_and_not_the_token() {
        let token = generate().unwrap();
        let h = hash(&token);
        assert_eq!(h.len(), 32);
        assert_ne!(h, token.as_bytes());
    }

    async fn new_user(pool: &PgPool, email: &str) -> Uuid {
        sqlx::query_scalar("INSERT INTO users (email) VALUES ($1) RETURNING id")
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn token_works_once_and_marks_the_email_verified(pool: PgPool) {
        let user = new_user(&pool, "ivan@example.com").await;
        let token = issue(&pool, user, Purpose::VerifyEmail).await.unwrap();
        assert_eq!(confirm_email(&pool, &token).await.unwrap(), Some(user));
        assert_eq!(confirm_email(&pool, &token).await.unwrap(), None);
        let verified: bool =
            sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
                .bind(user)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(verified);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn only_the_hash_is_stored(pool: PgPool) {
        let user = new_user(&pool, "judy@example.com").await;
        let token = issue(&pool, user, Purpose::VerifyEmail).await.unwrap();
        let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM email_tokens")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored, hash(&token));
        assert_ne!(stored, token.as_bytes());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn token_cannot_be_used_for_another_purpose(pool: PgPool) {
        let user = new_user(&pool, "kim@example.com").await;
        let token = issue(&pool, user, Purpose::VerifyEmail).await.unwrap();
        assert_eq!(reset_password(&pool, &token, "x").await.unwrap(), None);
        // ... and the failed attempt did not use it up.
        assert_eq!(confirm_email(&pool, &token).await.unwrap(), Some(user));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn expired_token_is_refused(pool: PgPool) {
        let user = new_user(&pool, "lena@example.com").await;
        let token = issue(&pool, user, Purpose::VerifyEmail).await.unwrap();
        sqlx::query("UPDATE email_tokens SET expires_at = now() - interval '1 second'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(confirm_email(&pool, &token).await.unwrap(), None);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_new_token_replaces_the_previous_one(pool: PgPool) {
        let user = new_user(&pool, "max@example.com").await;
        let first = issue(&pool, user, Purpose::VerifyEmail).await.unwrap();
        let second = issue(&pool, user, Purpose::VerifyEmail).await.unwrap();
        assert_eq!(confirm_email(&pool, &first).await.unwrap(), None);
        assert_eq!(confirm_email(&pool, &second).await.unwrap(), Some(user));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn two_simultaneous_uses_of_a_token_cannot_both_win(pool: PgPool) {
        let user = new_user(&pool, "nina@example.com").await;
        let token = issue(&pool, user, Purpose::VerifyEmail).await.unwrap();
        let (a, b) = tokio::join!(confirm_email(&pool, &token), confirm_email(&pool, &token));
        let wins = [a.unwrap(), b.unwrap()].into_iter().flatten().count();
        assert_eq!(wins, 1);
    }
}
