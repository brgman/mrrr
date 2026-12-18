//! The `FriendService` gRPC service: friend requests and friend lists.
//! Every call is behind the auth interceptor and acts for the caller only.

use sqlx::PgPool;
use tonic::{Request, Response, Status};
use tracing::{error, info};
use uuid::Uuid;

use crate::auth::interceptor::caller;
use crate::auth::validate::normalize_email;
use crate::friends::{self, FriendError};
use crate::profiles;
use crate::proto::v1::friend_service_server::FriendService;
use crate::proto::v1::{
    AcceptFriendRequestRequest, AcceptFriendRequestResponse, ListFriendsRequest,
    ListIncomingRequestsRequest, PeopleList, Person, RemoveFriendRequest, RemoveFriendResponse,
    SendFriendRequestRequest, SendFriendRequestResponse,
};
use crate::users;

pub struct FriendServiceImpl {
    pool: PgPool,
}

impl FriendServiceImpl {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Turns user ids into public `Person` entries (id + public display name).
    async fn people(&self, ids: Vec<Uuid>) -> Result<PeopleList, Status> {
        let names = profiles::display_names(&self.pool, &ids)
            .await
            .map_err(|e| internal(&e.to_string()))?;
        let people = ids
            .into_iter()
            .map(|id| Person {
                user_id: id.to_string(),
                display_name: names.get(&id).cloned().unwrap_or_default(),
            })
            .collect();
        Ok(PeopleList { people })
    }
}

fn internal(detail: &str) -> Status {
    error!(detail, "internal error");
    Status::internal("internal error")
}

/// Reads a user id sent by a client. A bad id is the client's mistake.
fn parse_id(text: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(text).map_err(|_| Status::invalid_argument("invalid user id"))
}

#[tonic::async_trait]
impl FriendService for FriendServiceImpl {
    async fn send_friend_request(
        &self,
        request: Request<SendFriendRequestRequest>,
    ) -> Result<Response<SendFriendRequestResponse>, Status> {
        let me = caller(&request)?;
        let email = normalize_email(&request.into_inner().email)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let found = users::find_id_by_email(&self.pool, &email)
            .await
            .map_err(|e| internal(&e.to_string()))?;
        // Unknown email: same answer as success, so nobody can use this call
        // to find out which emails have an account.
        if let Some(other) = found {
            match friends::send_request(&self.pool, me, other).await {
                Ok(outcome) => info!(user_id = %me, ?outcome, "friend request"),
                Err(FriendError::SelfRequest) => {
                    return Err(Status::invalid_argument("you cannot add yourself"));
                }
                // The account was deleted a moment ago: same as unknown.
                Err(FriendError::UserNotFound) => {}
                Err(FriendError::Db(e)) => return Err(internal(&e.to_string())),
            }
        }
        Ok(Response::new(SendFriendRequestResponse {}))
    }

    async fn list_incoming_requests(
        &self,
        request: Request<ListIncomingRequestsRequest>,
    ) -> Result<Response<PeopleList>, Status> {
        let me = caller(&request)?;
        let ids = friends::list_incoming(&self.pool, me)
            .await
            .map_err(|e| internal(&e.to_string()))?;
        Ok(Response::new(self.people(ids).await?))
    }

    async fn accept_friend_request(
        &self,
        request: Request<AcceptFriendRequestRequest>,
    ) -> Result<Response<AcceptFriendRequestResponse>, Status> {
        let me = caller(&request)?;
        let from = parse_id(&request.into_inner().user_id)?;
        // Only the addressee can accept: the database query enforces it.
        let accepted = friends::accept(&self.pool, me, from)
            .await
            .map_err(|e| internal(&e.to_string()))?;
        if !accepted {
            return Err(Status::not_found("no pending request from this user"));
        }
        info!(user_id = %me, "friend request accepted");
        Ok(Response::new(AcceptFriendRequestResponse {}))
    }

    async fn remove_friend(
        &self,
        request: Request<RemoveFriendRequest>,
    ) -> Result<Response<RemoveFriendResponse>, Status> {
        let me = caller(&request)?;
        let other = parse_id(&request.into_inner().user_id)?;
        let removed = friends::remove(&self.pool, me, other)
            .await
            .map_err(|e| internal(&e.to_string()))?;
        if !removed {
            return Err(Status::not_found("no friendship or request with this user"));
        }
        info!(user_id = %me, "friend or request removed");
        Ok(Response::new(RemoveFriendResponse {}))
    }

    async fn list_friends(
        &self,
        request: Request<ListFriendsRequest>,
    ) -> Result<Response<PeopleList>, Status> {
        let me = caller(&request)?;
        let ids = friends::list_friends(&self.pool, me)
            .await
            .map_err(|e| internal(&e.to_string()))?;
        Ok(Response::new(self.people(ids).await?))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::auth::interceptor::AuthUser;
    use tonic::Code;

    async fn new_user(pool: &PgPool, email: &str) -> Uuid {
        sqlx::query_scalar("INSERT INTO users (email) VALUES ($1) RETURNING id")
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn as_user<T>(user: Uuid, message: T) -> Request<T> {
        let mut request = Request::new(message);
        request.extensions_mut().insert(AuthUser(user));
        request
    }

    async fn send(svc: &FriendServiceImpl, from: Uuid, email: &str) -> Result<(), Status> {
        svc.send_friend_request(as_user(
            from,
            SendFriendRequestRequest {
                email: email.to_owned(),
            },
        ))
        .await
        .map(|_| ())
    }

    async fn accept(svc: &FriendServiceImpl, me: Uuid, from: Uuid) -> Result<(), Status> {
        svc.accept_friend_request(as_user(
            me,
            AcceptFriendRequestRequest {
                user_id: from.to_string(),
            },
        ))
        .await
        .map(|_| ())
    }

    async fn incoming(svc: &FriendServiceImpl, me: Uuid) -> Vec<Person> {
        svc.list_incoming_requests(as_user(me, ListIncomingRequestsRequest {}))
            .await
            .unwrap()
            .into_inner()
            .people
    }

    async fn friends_of(svc: &FriendServiceImpl, me: Uuid) -> Vec<Person> {
        svc.list_friends(as_user(me, ListFriendsRequest {}))
            .await
            .unwrap()
            .into_inner()
            .people
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn request_accept_and_lists_work_end_to_end(pool: PgPool) {
        let a = new_user(&pool, "ana@example.com").await;
        let b = new_user(&pool, "bob@example.com").await;
        let svc = FriendServiceImpl::new(pool.clone());
        // A has a public display name; B has no profile at all.
        profiles::save(
            &pool,
            a,
            &profiles::ProfileFields {
                display_name: "Ana".to_owned(),
                phone: "secret phone".to_owned(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // The email is normalized (case, spaces) like everywhere else.
        send(&svc, a, "  BOB@example.com ").await.unwrap();
        let waiting = incoming(&svc, b).await;
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].user_id, a.to_string());
        assert_eq!(waiting[0].display_name, "Ana");
        assert!(incoming(&svc, a).await.is_empty());
        assert!(friends_of(&svc, a).await.is_empty());

        accept(&svc, b, a).await.unwrap();
        let of_b = friends_of(&svc, b).await;
        assert_eq!(of_b.len(), 1);
        assert_eq!(of_b[0].user_id, a.to_string());
        let of_a = friends_of(&svc, a).await;
        assert_eq!(of_a[0].user_id, b.to_string());
        assert_eq!(of_a[0].display_name, ""); // no profile: empty name
        assert!(incoming(&svc, b).await.is_empty());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn unknown_email_gets_the_same_answer_and_creates_nothing(pool: PgPool) {
        let a = new_user(&pool, "cat@example.com").await;
        let svc = FriendServiceImpl::new(pool.clone());
        send(&svc, a, "ghost@example.com").await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM friendships")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 0);
        // A malformed email is a plain input error.
        let err = send(&svc, a, "not-an-email").await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn you_cannot_add_yourself(pool: PgPool) {
        let a = new_user(&pool, "dee@example.com").await;
        let svc = FriendServiceImpl::new(pool);
        let err = send(&svc, a, "dee@example.com").await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn only_the_addressee_can_accept(pool: PgPool) {
        let a = new_user(&pool, "eli@example.com").await;
        let b = new_user(&pool, "fox@example.com").await;
        let svc = FriendServiceImpl::new(pool);
        send(&svc, a, "fox@example.com").await.unwrap();
        // The requester cannot accept their own request.
        let err = accept(&svc, a, b).await.unwrap_err();
        assert_eq!(err.code(), Code::NotFound);
        assert!(friends_of(&svc, a).await.is_empty());
        accept(&svc, b, a).await.unwrap();
        assert_eq!(friends_of(&svc, a).await.len(), 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn remove_declines_cancels_or_unfriends(pool: PgPool) {
        let a = new_user(&pool, "gil@example.com").await;
        let b = new_user(&pool, "hana@example.com").await;
        let svc = FriendServiceImpl::new(pool);
        let remove = |me: Uuid, other: Uuid| {
            svc.remove_friend(as_user(
                me,
                RemoveFriendRequest {
                    user_id: other.to_string(),
                },
            ))
        };

        // Nothing to remove yet.
        assert_eq!(remove(a, b).await.unwrap_err().code(), Code::NotFound);
        // The addressee declines.
        send(&svc, a, "hana@example.com").await.unwrap();
        remove(b, a).await.unwrap();
        assert!(incoming(&svc, b).await.is_empty());
        // The requester cancels.
        send(&svc, a, "hana@example.com").await.unwrap();
        remove(a, b).await.unwrap();
        // Friends, then unfriend.
        send(&svc, a, "hana@example.com").await.unwrap();
        accept(&svc, b, a).await.unwrap();
        remove(b, a).await.unwrap();
        assert!(friends_of(&svc, a).await.is_empty());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn bad_ids_and_missing_interceptor_are_refused(pool: PgPool) {
        let a = new_user(&pool, "ivo@example.com").await;
        let svc = FriendServiceImpl::new(pool);
        let err = svc
            .accept_friend_request(as_user(
                a,
                AcceptFriendRequestRequest {
                    user_id: "not-a-uuid".to_owned(),
                },
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        let err = svc
            .list_friends(Request::new(ListFriendsRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
    }
}
