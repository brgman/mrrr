//! The `UserService` gRPC service. Every call is behind the auth interceptor.

use std::sync::Arc;

use sqlx::PgPool;
use tonic::{Request, Response, Status};
use tracing::{error, info};

use crate::auth::email_tokens::{self, Purpose};
use crate::auth::interceptor::AuthUser;
use crate::mail::{Mail, MailKind, Mailer};
use crate::proto::v1::user_service_server::UserService;
use crate::proto::v1::{
    MeRequest, MeResponse, RequestEmailVerificationRequest, RequestEmailVerificationResponse,
};
use crate::users;

pub struct UserServiceImpl {
    pool: PgPool,
    mailer: Arc<dyn Mailer>,
}

impl UserServiceImpl {
    pub fn new(pool: PgPool, mailer: Arc<dyn Mailer>) -> Self {
        Self { pool, mailer }
    }
}

/// The caller's id, put there by the interceptor. Never read from the message.
fn caller<T>(request: &Request<T>) -> Result<uuid::Uuid, Status> {
    match request.extensions().get::<AuthUser>() {
        Some(AuthUser(id)) => Ok(*id),
        None => {
            // Cannot happen if the service is wired with the interceptor.
            // If it does, refuse instead of guessing.
            error!("UserService called without the auth interceptor");
            Err(Status::unauthenticated("missing or invalid access token"))
        }
    }
}

fn internal(detail: &str) -> Status {
    error!(detail, "internal error");
    Status::internal("internal error")
}

#[tonic::async_trait]
impl UserService for UserServiceImpl {
    async fn me(&self, request: Request<MeRequest>) -> Result<Response<MeResponse>, Status> {
        // The id comes ONLY from the interceptor, never from the message:
        // a client cannot ask for somebody else's account.
        let user_id = caller(&request)?;

        match users::find_profile(&self.pool, user_id).await {
            Ok(Some(profile)) => Ok(Response::new(MeResponse {
                user_id: user_id.to_string(),
                email: profile.email,
                email_verified: profile.email_verified,
            })),
            // Valid token, but the account was deleted since.
            Ok(None) => Err(Status::unauthenticated("missing or invalid access token")),
            Err(e) => Err(internal(&e.to_string())),
        }
    }

    async fn request_email_verification(
        &self,
        request: Request<RequestEmailVerificationRequest>,
    ) -> Result<Response<RequestEmailVerificationResponse>, Status> {
        let user_id = caller(&request)?;

        let profile = users::find_profile(&self.pool, user_id)
            .await
            .map_err(|e| internal(&e.to_string()))?
            .ok_or_else(|| Status::unauthenticated("missing or invalid access token"))?;
        if profile.email_verified {
            return Err(Status::failed_precondition("email already verified"));
        }

        let token = email_tokens::issue(&self.pool, user_id, Purpose::VerifyEmail)
            .await
            .map_err(|e| internal(&e.to_string()))?;
        self.mailer.send(Mail {
            to: profile.email,
            kind: MailKind::VerifyEmail,
            token,
        });
        info!(user_id = %user_id, "email verification requested");
        Ok(Response::new(RequestEmailVerificationResponse {}))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::mail::MemoryMailer;
    use tonic::Code;
    use uuid::Uuid;

    fn service(pool: PgPool) -> (UserServiceImpl, Arc<MemoryMailer>) {
        let mailer = Arc::new(MemoryMailer::default());
        (UserServiceImpl::new(pool, mailer.clone()), mailer)
    }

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
        let (svc, _mailer) = service(pool);
        let response = me(&svc, Some(id)).await.unwrap();
        assert_eq!(response.user_id, id.to_string());
        assert_eq!(response.email, "gina@example.com");
        assert!(response.email_verified);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn me_without_interceptor_or_for_unknown_account_is_refused(pool: PgPool) {
        let (svc, _mailer) = service(pool);
        let no_user = me(&svc, None).await.unwrap_err();
        assert_eq!(no_user.code(), Code::Unauthenticated);
        let deleted = me(&svc, Some(Uuid::new_v4())).await.unwrap_err();
        assert_eq!(deleted.code(), Code::Unauthenticated);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn verification_email_is_sent_to_the_caller_only_if_not_verified(pool: PgPool) {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email) VALUES ('olga@example.com') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let (svc, mailer) = service(pool.clone());

        let mut request = Request::new(RequestEmailVerificationRequest {});
        request.extensions_mut().insert(AuthUser(id));
        svc.request_email_verification(request).await.unwrap();
        let mail = mailer.take_last().unwrap();
        assert_eq!(mail.to, "olga@example.com");
        assert_eq!(mail.kind, MailKind::VerifyEmail);
        assert!(email_tokens::looks_valid(&mail.token));

        // Once verified, asking again is refused.
        assert!(
            email_tokens::confirm_email(&pool, &mail.token)
                .await
                .unwrap()
                .is_some()
        );
        let mut request = Request::new(RequestEmailVerificationRequest {});
        request.extensions_mut().insert(AuthUser(id));
        let err = svc.request_email_verification(request).await.unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert_eq!(mailer.count(), 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn verification_request_without_interceptor_is_refused(pool: PgPool) {
        let (svc, mailer) = service(pool);
        let err = svc
            .request_email_verification(Request::new(RequestEmailVerificationRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
        assert_eq!(mailer.count(), 0);
    }
}
