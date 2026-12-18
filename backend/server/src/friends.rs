//! Friendships: requests, acceptance, removal. Database rules only; the gRPC
//! calls that use them come in a later commit.
//! Every query uses bound parameters (`$1`): no SQL injection is possible.

use sqlx::PgPool;
use uuid::Uuid;

/// What happened when a user asked another user to be friends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcome {
    /// A new request is waiting for the other user.
    Requested,
    /// The other user had already asked us: both want it, so we are friends now.
    BecameFriends,
    /// We had already asked, nothing changed.
    AlreadyRequested,
    /// We were already friends, nothing changed.
    AlreadyFriends,
}

#[derive(Debug, thiserror::Error)]
pub enum FriendError {
    #[error("cannot be friends with yourself")]
    SelfRequest,
    #[error("user not found")]
    UserNotFound,
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

/// `from` asks `to` to be friends.
pub async fn send_request(
    pool: &PgPool,
    from: Uuid,
    to: Uuid,
) -> Result<RequestOutcome, FriendError> {
    if from == to {
        return Err(FriendError::SelfRequest);
    }
    // A few tries: another request can change the situation between our two
    // statements (very rare). Every try starts again from the database state.
    for _ in 0..3 {
        // `ON CONFLICT DO NOTHING` + the unique index on the PAIR: the
        // database itself decides, even if both users ask at the same moment.
        let inserted = sqlx::query(
            "INSERT INTO friendships (requester_id, addressee_id) VALUES ($1, $2) \
             ON CONFLICT DO NOTHING",
        )
        .bind(from)
        .bind(to)
        .execute(pool)
        .await;
        match inserted {
            Ok(done) if done.rows_affected() == 1 => return Ok(RequestOutcome::Requested),
            Ok(_) => {}
            Err(sqlx::Error::Database(e)) if e.is_foreign_key_violation() => {
                return Err(FriendError::UserNotFound);
            }
            Err(e) => return Err(FriendError::Db(e)),
        }

        // A row already exists for this pair: look at it.
        let existing = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT requester_id, status FROM friendships \
             WHERE LEAST(requester_id, addressee_id) = LEAST($1, $2) \
               AND GREATEST(requester_id, addressee_id) = GREATEST($1, $2)",
        )
        .bind(from)
        .bind(to)
        .fetch_optional(pool)
        .await?;
        match existing {
            Some((_, status)) if status == "accepted" => {
                return Ok(RequestOutcome::AlreadyFriends);
            }
            Some((requester, _)) if requester == from => {
                return Ok(RequestOutcome::AlreadyRequested);
            }
            Some(_) => {
                // The other user asked us first: our request is an answer.
                return if accept(pool, from, to).await? {
                    Ok(RequestOutcome::BecameFriends)
                } else {
                    Ok(RequestOutcome::AlreadyFriends)
                };
            }
            // The row disappeared (removed in the meantime): try again.
            None => {}
        }
    }
    Err(FriendError::Db(sqlx::Error::RowNotFound))
}

/// `me` accepts the pending request sent by `from`.
/// Only the ADDRESSEE can accept: the `WHERE` makes it impossible to accept
/// your own request. Returns `false` if there was no such pending request.
pub async fn accept(pool: &PgPool, me: Uuid, from: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE friendships SET status = 'accepted', responded_at = now() \
         WHERE requester_id = $2 AND addressee_id = $1 AND status = 'pending'",
    )
    .bind(me)
    .bind(from)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Max number of people returned by a list: a response must stay bounded.
pub const MAX_LIST: i64 = 500;

/// Ends whatever exists between `me` and `other`: removes a friend, declines
/// a received request, or cancels a sent one. Returns `false` if nothing existed.
pub async fn remove(pool: &PgPool, me: Uuid, other: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM friendships \
         WHERE (requester_id = $1 AND addressee_id = $2) \
            OR (requester_id = $2 AND addressee_id = $1)",
    )
    .bind(me)
    .bind(other)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// `true` if the two users are friends (an accepted request, in any direction).
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "used by the profile visibility in a later commit")
)]
pub async fn are_friends(pool: &PgPool, a: Uuid, b: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM friendships \
         WHERE status = 'accepted' \
           AND ((requester_id = $1 AND addressee_id = $2) \
             OR (requester_id = $2 AND addressee_id = $1)))",
    )
    .bind(a)
    .bind(b)
    .fetch_one(pool)
    .await
}

/// Ids of the friends of `me`.
pub async fn list_friends(pool: &PgPool, me: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT CASE WHEN requester_id = $1 THEN addressee_id ELSE requester_id END \
         FROM friendships \
         WHERE status = 'accepted' AND (requester_id = $1 OR addressee_id = $1) \
         ORDER BY responded_at, created_at LIMIT $2",
    )
    .bind(me)
    .bind(MAX_LIST)
    .fetch_all(pool)
    .await
}

/// Ids of the users who asked `me` to be friends and wait for an answer.
pub async fn list_incoming(pool: &PgPool, me: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT requester_id FROM friendships \
         WHERE addressee_id = $1 AND status = 'pending' ORDER BY created_at LIMIT $2",
    )
    .bind(me)
    .bind(MAX_LIST)
    .fetch_all(pool)
    .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    async fn new_user(pool: &PgPool, email: &str) -> Uuid {
        sqlx::query_scalar("INSERT INTO users (email) VALUES ($1) RETURNING id")
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn rows(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM friendships")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_request_is_not_a_friendship_until_accepted(pool: PgPool) {
        let a = new_user(&pool, "ann@example.com").await;
        let b = new_user(&pool, "ben@example.com").await;

        assert_eq!(
            send_request(&pool, a, b).await.unwrap(),
            RequestOutcome::Requested
        );
        assert!(!are_friends(&pool, a, b).await.unwrap());
        assert_eq!(list_incoming(&pool, b).await.unwrap(), vec![a]);
        assert!(list_incoming(&pool, a).await.unwrap().is_empty());
        assert!(list_friends(&pool, a).await.unwrap().is_empty());

        assert!(accept(&pool, b, a).await.unwrap());
        assert!(are_friends(&pool, a, b).await.unwrap());
        assert!(are_friends(&pool, b, a).await.unwrap()); // both directions
        assert_eq!(list_friends(&pool, a).await.unwrap(), vec![b]);
        assert_eq!(list_friends(&pool, b).await.unwrap(), vec![a]);
        assert!(list_incoming(&pool, b).await.unwrap().is_empty());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn only_the_addressee_can_accept(pool: PgPool) {
        let a = new_user(&pool, "cleo@example.com").await;
        let b = new_user(&pool, "dan@example.com").await;
        let c = new_user(&pool, "eve@example.com").await;
        send_request(&pool, a, b).await.unwrap();

        // The requester cannot accept their own request.
        assert!(!accept(&pool, a, b).await.unwrap());
        // A third user cannot accept it either.
        assert!(!accept(&pool, c, a).await.unwrap());
        assert!(!are_friends(&pool, a, b).await.unwrap());
        // The addressee can.
        assert!(accept(&pool, b, a).await.unwrap());
        // Accepting twice does nothing.
        assert!(!accept(&pool, b, a).await.unwrap());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn repeated_requests_change_nothing(pool: PgPool) {
        let a = new_user(&pool, "fay@example.com").await;
        let b = new_user(&pool, "gus@example.com").await;
        send_request(&pool, a, b).await.unwrap();
        assert_eq!(
            send_request(&pool, a, b).await.unwrap(),
            RequestOutcome::AlreadyRequested
        );
        accept(&pool, b, a).await.unwrap();
        assert_eq!(
            send_request(&pool, a, b).await.unwrap(),
            RequestOutcome::AlreadyFriends
        );
        assert_eq!(
            send_request(&pool, b, a).await.unwrap(),
            RequestOutcome::AlreadyFriends
        );
        assert_eq!(rows(&pool).await, 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_request_in_the_other_direction_makes_them_friends(pool: PgPool) {
        let a = new_user(&pool, "hal@example.com").await;
        let b = new_user(&pool, "ida@example.com").await;
        send_request(&pool, a, b).await.unwrap();
        assert_eq!(
            send_request(&pool, b, a).await.unwrap(),
            RequestOutcome::BecameFriends
        );
        assert!(are_friends(&pool, a, b).await.unwrap());
        assert_eq!(rows(&pool).await, 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn two_simultaneous_requests_leave_one_consistent_row(pool: PgPool) {
        let a = new_user(&pool, "jon@example.com").await;
        let b = new_user(&pool, "kay@example.com").await;
        let (x, y) = tokio::join!(send_request(&pool, a, b), send_request(&pool, b, a));
        x.unwrap();
        y.unwrap();
        assert_eq!(rows(&pool).await, 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn bad_requests_are_refused(pool: PgPool) {
        let a = new_user(&pool, "lou@example.com").await;
        assert!(matches!(
            send_request(&pool, a, a).await,
            Err(FriendError::SelfRequest)
        ));
        assert!(matches!(
            send_request(&pool, a, Uuid::new_v4()).await,
            Err(FriendError::UserNotFound)
        ));
        assert_eq!(rows(&pool).await, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn either_user_can_end_a_friendship_or_a_request(pool: PgPool) {
        let a = new_user(&pool, "mia@example.com").await;
        let b = new_user(&pool, "ned@example.com").await;
        let c = new_user(&pool, "oto@example.com").await;

        // Friends: the requester removes.
        send_request(&pool, a, b).await.unwrap();
        accept(&pool, b, a).await.unwrap();
        assert!(remove(&pool, a, b).await.unwrap());
        assert!(!are_friends(&pool, a, b).await.unwrap());
        assert!(!remove(&pool, a, b).await.unwrap()); // nothing left

        // Pending: the addressee declines.
        send_request(&pool, a, c).await.unwrap();
        assert!(remove(&pool, c, a).await.unwrap());
        assert_eq!(rows(&pool).await, 0);

        // After that, a new request is possible again.
        assert_eq!(
            send_request(&pool, a, b).await.unwrap(),
            RequestOutcome::Requested
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn deleting_a_user_deletes_their_friendships(pool: PgPool) {
        let a = new_user(&pool, "pam@example.com").await;
        let b = new_user(&pool, "quin@example.com").await;
        send_request(&pool, a, b).await.unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(a)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(rows(&pool).await, 0);
    }
}
