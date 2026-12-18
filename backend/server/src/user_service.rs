//! The `UserService` gRPC service. Every call is behind the auth interceptor.

use sqlx::PgPool;
use tonic::{Request, Response, Status};
use tracing::error;

use crate::auth::interceptor::AuthUser;
use crate::proto::v1::user_service_server::UserService;
use crate::proto::v1::{MeRequest, MeResponse};
use crate::users;

pub struct UserServiceImpl {
    pool: PgPool,
}

impl UserServiceImpl {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[tonic::async_trait]
impl UserService for UserServiceImpl {
    async fn me(&self, request: Request<MeRequest>) -> Result<Response<MeResponse>, Status> {
        // The id comes ONLY from the interceptor, never from the message:
        // a client cannot ask for somebody else's account.
        let Some(AuthUser(user_id)) = request.extensions().get::<AuthUser>().copied() else {
            // Cannot happen if the service is wired with the interceptor.
            // If it does, refuse instead of guessing.
            error!("UserService called without the auth interceptor");
            return Err(Status::unauthenticated("missing or invalid access token"));
        };

        match users::find_profile(&self.pool, user_id).await {
            Ok(Some(profile)) => Ok(Response::new(MeResponse {
                user_id: user_id.to_string(),
                email: profile.email,
                email_verified: profile.email_verified,
            })),
            // Valid token, but the account was deleted since.
            Ok(None) => Err(Status::unauthenticated("missing or invalid access token")),
            Err(e) => {
                error!(detail = %e, "internal error");
                Err(Status::internal("internal error"))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use tonic::Code;
    use uuid::Uuid;

    async fn me(svc: &UserServiceImpl, user: Option<Uuid>) -> Result<MeResponse, Status> {
        let mut request = Request::new(MeRequest {});
        if let Some(id) = user {
            request.extensions_mut().insert(AuthUser(id));
        }
        svc.me(request).await.map(Response::into_inner)
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn me_returns_the_account_of_the_caller(pool: PgPool) {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email, email_verified_at) VALUES ('gina@example.com', now()) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let svc = UserServiceImpl::new(pool);
        let response = me(&svc, Some(id)).await.unwrap();
        assert_eq!(response.user_id, id.to_string());
        assert_eq!(response.email, "gina@example.com");
        assert!(response.email_verified);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn me_without_interceptor_or_for_unknown_account_is_refused(pool: PgPool) {
        let svc = UserServiceImpl::new(pool);
        let no_user = me(&svc, None).await.unwrap_err();
        assert_eq!(no_user.code(), Code::Unauthenticated);
        let deleted = me(&svc, Some(Uuid::new_v4())).await.unwrap_err();
        assert_eq!(deleted.code(), Code::Unauthenticated);
    }
}