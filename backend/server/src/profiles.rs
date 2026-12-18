//! Profile data: validation rules and database access for the `profiles` table.
//! Every query uses bound parameters (`$1`): no SQL injection is possible.

use std::collections::HashMap;

use sqlx::PgPool;
use uuid::Uuid;

pub const DISPLAY_NAME_MAX: usize = 50;
pub const BIO_MAX: usize = 300;
pub const PHONE_MAX: usize = 30;
pub const ADDRESS_MAX: usize = 200;
pub const GENRES_MAX: usize = 20;
pub const GENRE_MAX: usize = 30;

/// The 4 levels of a profile, as plain Rust values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileFields {
    // Level 1: public.
    pub display_name: String,
    pub bio: String,
    // Level 2: friends only.
    pub phone: String,
    // Level 3: private.
    pub address: String,
    // Level 4: music preferences.
    pub music_genres: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("{0} is too long (max {1} characters)")]
    TooLong(&'static str, usize),
    #[error("{0} contains forbidden characters")]
    ForbiddenChars(&'static str),
    #[error("too many music genres (max {0})")]
    TooManyGenres(usize),
    #[error("a music genre cannot be empty")]
    EmptyGenre,
}

/// Trims `value` and checks its length and characters.
/// Control characters (tabs, escape codes, line breaks...) are refused, because
/// they can corrupt logs and screens. Only `bio` may contain line breaks.
fn clean(
    field: &'static str,
    value: &str,
    max: usize,
    allow_newline: bool,
) -> Result<String, ProfileError> {
    let value = value.trim();
    if value.chars().count() > max {
        return Err(ProfileError::TooLong(field, max));
    }
    if value
        .chars()
        .any(|c| c.is_control() && !(allow_newline && c == '\n'))
    {
        return Err(ProfileError::ForbiddenChars(field));
    }
    Ok(value.to_owned())
}

/// Checks and normalizes a profile received from a client.
/// Returns the values to store (trimmed), or the first problem found.
pub fn validate(fields: ProfileFields) -> Result<ProfileFields, ProfileError> {
    if fields.music_genres.len() > GENRES_MAX {
        return Err(ProfileError::TooManyGenres(GENRES_MAX));
    }
    let mut music_genres = Vec::with_capacity(fields.music_genres.len());
    for genre in &fields.music_genres {
        let genre = clean("music genre", genre, GENRE_MAX, false)?;
        if genre.is_empty() {
            return Err(ProfileError::EmptyGenre);
        }
        music_genres.push(genre);
    }
    Ok(ProfileFields {
        display_name: clean(
            "display name",
            &fields.display_name,
            DISPLAY_NAME_MAX,
            false,
        )?,
        bio: clean("bio", &fields.bio, BIO_MAX, true)?,
        phone: clean("phone", &fields.phone, PHONE_MAX, false)?,
        address: clean("address", &fields.address, ADDRESS_MAX, false)?,
        music_genres,
    })
}

type Row = (String, String, String, String, Vec<String>);

/// `None` if the user never saved a profile.
pub async fn get(pool: &PgPool, user_id: Uuid) -> Result<Option<ProfileFields>, sqlx::Error> {
    let row = sqlx::query_as::<_, Row>(
        "SELECT display_name, bio, phone, address, music_genres \
         FROM profiles WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(display_name, bio, phone, address, music_genres)| ProfileFields {
            display_name,
            bio,
            phone,
            address,
            music_genres,
        },
    ))
}

/// Public display names of several users at once (one query).
/// Users without a saved profile are simply absent from the result.
pub async fn display_names(
    pool: &PgPool,
    user_ids: &[Uuid],
) -> Result<HashMap<Uuid, String>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT user_id, display_name FROM profiles WHERE user_id = ANY($1)",
    )
    .bind(user_ids)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Creates or replaces the profile of `user_id` (one statement: no race
/// between "does the row exist?" and "write it").
pub async fn save(pool: &PgPool, user_id: Uuid, fields: &ProfileFields) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO profiles (user_id, display_name, bio, phone, address, music_genres) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (user_id) DO UPDATE SET \
           display_name = EXCLUDED.display_name, bio = EXCLUDED.bio, \
           phone = EXCLUDED.phone, address = EXCLUDED.address, \
           music_genres = EXCLUDED.music_genres, updated_at = now()",
    )
    .bind(user_id)
    .bind(&fields.display_name)
    .bind(&fields.bio)
    .bind(&fields.phone)
    .bind(&fields.address)
    .bind(&fields.music_genres)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn fields() -> ProfileFields {
        ProfileFields {
            display_name: "Alice".to_owned(),
            bio: "Line one\nline two".to_owned(),
            phone: "+33 1 23 45 67 89".to_owned(),
            address: "1 rue de la Paix, Paris".to_owned(),
            music_genres: vec!["rock".to_owned(), "jazz".to_owned()],
        }
    }

    #[test]
    fn a_good_profile_is_accepted_and_trimmed() {
        let mut f = fields();
        f.display_name = "  Alice  ".to_owned();
        f.music_genres = vec!["  rock ".to_owned()];
        let ok = validate(f).unwrap();
        assert_eq!(ok.display_name, "Alice");
        assert_eq!(ok.music_genres, vec!["rock".to_owned()]);
        assert_eq!(ok.bio, "Line one\nline two");
    }

    #[test]
    fn an_empty_profile_is_accepted() {
        assert_eq!(
            validate(ProfileFields::default()).unwrap(),
            ProfileFields::default()
        );
    }

    #[test]
    fn too_long_values_are_refused() {
        let mut f = fields();
        f.display_name = "a".repeat(DISPLAY_NAME_MAX + 1);
        assert_eq!(
            validate(f).unwrap_err(),
            ProfileError::TooLong("display name", DISPLAY_NAME_MAX)
        );
        let mut f = fields();
        f.bio = "a".repeat(BIO_MAX + 1);
        assert!(matches!(validate(f), Err(ProfileError::TooLong("bio", _))));
        // The limit counts characters, not bytes: 50 accented letters pass.
        let mut f = fields();
        f.display_name = "\u{e9}".repeat(DISPLAY_NAME_MAX);
        assert!(validate(f).is_ok());
    }

    #[test]
    fn control_characters_are_refused() {
        let mut f = fields();
        f.display_name = "Al\u{1b}[31mice".to_owned(); // terminal escape code
        assert_eq!(
            validate(f).unwrap_err(),
            ProfileError::ForbiddenChars("display name")
        );
        let mut f = fields();
        f.phone = "12\n34".to_owned(); // new line only allowed in the bio
        assert_eq!(
            validate(f).unwrap_err(),
            ProfileError::ForbiddenChars("phone")
        );
    }

    #[test]
    fn genres_are_limited_and_not_empty() {
        let mut f = fields();
        f.music_genres = vec!["x".to_owned(); GENRES_MAX + 1];
        assert_eq!(
            validate(f).unwrap_err(),
            ProfileError::TooManyGenres(GENRES_MAX)
        );
        let mut f = fields();
        f.music_genres = vec!["   ".to_owned()];
        assert_eq!(validate(f).unwrap_err(), ProfileError::EmptyGenre);
        let mut f = fields();
        f.music_genres = vec!["g".repeat(GENRE_MAX + 1)];
        assert!(matches!(validate(f), Err(ProfileError::TooLong(_, _))));
    }

    async fn new_user(pool: &PgPool, email: &str) -> Uuid {
        sqlx::query_scalar("INSERT INTO users (email) VALUES ($1) RETURNING id")
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn no_profile_until_saved_then_it_can_be_replaced(pool: PgPool) {
        let user = new_user(&pool, "pia@example.com").await;
        assert_eq!(get(&pool, user).await.unwrap(), None);

        save(&pool, user, &fields()).await.unwrap();
        assert_eq!(get(&pool, user).await.unwrap(), Some(fields()));

        let mut other = fields();
        other.display_name = "Alice B".to_owned();
        other.music_genres = vec![];
        save(&pool, user, &other).await.unwrap();
        assert_eq!(get(&pool, user).await.unwrap(), Some(other));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_database_refuses_oversized_data_even_without_validation(pool: PgPool) {
        let user = new_user(&pool, "quentin@example.com").await;
        let mut f = fields();
        f.display_name = "a".repeat(DISPLAY_NAME_MAX + 1);
        assert!(save(&pool, user, &f).await.is_err());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn deleting_the_user_deletes_the_profile(pool: PgPool) {
        let user = new_user(&pool, "rose@example.com").await;
        save(&pool, user, &fields()).await.unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(get(&pool, user).await.unwrap(), None);
    }
}
