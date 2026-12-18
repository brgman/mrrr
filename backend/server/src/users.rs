//! Database access for the `users` table.
//! Every query uses bound parameters (`$1`): user input is never pasted into
//! the SQL text, which rules out SQL injection.

use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum UserError {
    #[error("email already registered")]
    EmailTaken,
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

/// What login needs to know about an account.
#[derive(Debug)]
pub struct Credentials {
    pub id: Uuid,
    /// `None` for accounts created only with Google or Facebook.
    pub password_hash: Option<String>,
}

/// Inserts a user. `email` must already be normalized (see `auth::validate`);
/// the database CHECK constraints would refuse it otherwise.
pub async fn create(pool: &PgPool, email: &str, password_hash: &str) -> Result<Uuid, UserError> {
    let result = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id",
    )
    .bind(email)
    .bind(password_hash)
    .fetch_one(pool)
    .await;

    match result {
        Ok(id) => Ok(id),
        // The UNIQUE constraint decides, not a "SELECT then INSERT" check:
        // two simultaneous registrations cannot both succeed.
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(UserError::EmailTaken),
        Err(e) => Err(UserError::Db(e)),
    }
}

pub async fn find_credentials(
    pool: &PgPool,
    email: &str,
) -> Result<Option<Credentials>, sqlx::Error> {
    let row = sqlx::query_as::<_, (Uuid, Option<String>)>(
        "SELECT id, password_hash FROM users WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(id, password_hash)| Credentials { id, password_hash }))
}

/// Id of the account with this (already normalized) email, if any.
pub async fn find_id_by_email(pool: &PgPool, email: &str) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_optional(pool)
        .await
}

/// What the "who am I" call returns.
#[derive(Debug)]
pub struct Profile {
    pub email: String,
    pub email_verified: bool,
}

/// `None` if the account does not exist (any more).
pub async fn find_profile(pool: &PgPool, id: Uuid) -> Result<Option<Profile>, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, bool)>(
        "SELECT email, email_verified_at IS NOT NULL FROM users WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(email, email_verified)| Profile {
        email,
        email_verified,
    }))
}
