//! The `AuthService` gRPC service: Register and Login.

use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::Semaphore;
use tonic::{Request, Response, Status};
use tracing::{error, info};

use super::password::{HashError, PasswordService};
use super::token::{ACCESS_TTL, TokenService};
use super::validate::{check_password, normalize_email};
use crate::proto::v1::auth_service_server::AuthService;
use crate::proto::v1::{LoginRequest, LoginResponse, RegisterRequest, RegisterResponse};
use crate::users::{self, UserError};

/// Max password hashes computed at the same time. Each one uses ~19 MiB and
/// a CPU core: without a limit, a flood of logins could exhaust the memory.
const MAX_CONCURRENT_HASHES: usize = 4;

/// Max size of one incoming message. Our messages are tiny; a big one is an attack.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;

pub struct AuthServiceImpl {
    pool: PgPool,
    passwords: Arc<PasswordService>,
    tokens: Arc<TokenService>,
    hash_permits: Arc<Semaphore>,
}

impl AuthServiceImpl {
    pub fn new(pool: PgPool, tokens: Arc<TokenService>) -> Result<Self, HashError> {
        Ok(Self {
            pool,
            passwords: Arc::new(PasswordService::new()?),
            tokens,
            hash_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_HASHES)),
        })
    }

    /// Runs `job` on a blocking thread, at most `MAX_CONCURRENT_HASHES` at a time.
    /// Hashing takes tens of milliseconds of pure CPU: running it directly in
    /// an async handler would freeze every other request on that thread.
    async fn run_hash_job<T, F>(&self, job: F) -> Result<T, Status>
    where
        T: Send + 'static,
        F: FnOnce(Arc<PasswordService>) -> T + Send + 'static,
    {
        let permit = self
            .hash_permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| internal("hash semaphore closed"))?;
        let passwords = Arc::clone(&self.passwords);
        tokio::task::spawn_blocking(move || {
            let result = job(passwords);
            drop(permit);
            result
        })
        .await
        .map_err(|e| internal(&format!("hash task failed: {e}")))
    }
}

#[tonic::async_trait]
impl AuthService for AuthServiceImpl {
    async fn register(
        &self,
        request: Request<RegisterRequest>,
    ) -> Result<Response<RegisterResponse>, Status> {
        let req = request.into_inner();
        let email =
            normalize_email(&req.email).map_err(|e| Status::invalid_argument(e.to_string()))?;
        check_password(&req.password).map_err(|e| Status::invalid_argument(e.to_string()))?;

        let password = req.password;
        let hash = self
            .run_hash_job(move |svc| svc.hash(&password))
            .await?
            .map_err(|e| internal(&e.to_string()))?;

        match users::create(&self.pool, &email, &hash).await {
            Ok(id) => {
                info!(user_id = %id, "account created");
                Ok(Response::new(RegisterResponse {
                    user_id: id.to_string(),
                }))
            }
            Err(UserError::EmailTaken) => Err(Status::already_exists("email already registered")),
            Err(UserError::Db(e)) => Err(internal(&e.to_string())),
        }
    }

    async fn login(
        &self,
        request: Request<LoginRequest>,
    ) -> Result<Response<LoginResponse>, Status> {
        let req = request.into_inner();
        // Same answer for "unknown email", "no password" and "wrong password".
        let denied = || Status::unauthenticated("invalid credentials");

        let email =
            normalize_email(&req.email).map_err(|e| Status::invalid_argument(e.to_string()))?;
        if req.password.is_empty() || req.password.len() > super::validate::PASSWORD_MAX_BYTES {
            return Err(Status::invalid_argument("password length is invalid"));
        }

        let credentials = users::find_credentials(&self.pool, &email)
            .await
            .map_err(|e| internal(&e.to_string()))?;

        let password = req.password;
        let user_id = match credentials {
            Some(c) => match c.password_hash {
                Some(hash) => {
                    let ok = self
                        .run_hash_job(move |svc| svc.verify(&password, &hash))
                        .await?;
                    ok.then_some(c.id)
                }
                // Social-only account: spend the same time, then refuse.
                None => {
                    self.run_hash_job(move |svc| svc.verify_decoy(&password))
                        .await?;
                    None
                }
            },
            None => {
                self.run_hash_job(move |svc| svc.verify_decoy(&password))
                    .await?;
                None
            }
        };

        let Some(user_id) = user_id else {
            info!("login refused");
            return Err(denied());
        };

        let access_token = self
            .tokens
            .issue(user_id)
            .map_err(|e| internal(&e.to_string()))?;
        info!(user_id = %user_id, "login succeeded");
        Ok(Response::new(LoginResponse {
            access_token,
            expires_in_seconds: i64::try_from(ACCESS_TTL.as_secs()).unwrap_or(i64::MAX),
        }))
    }
}

/// Logs the real cause on the server and gives the client a generic answer:
/// internal details (SQL errors, file paths) must never leave the server.
fn internal(detail: &str) -> Status {
    error!(detail, "internal error");
    Status::internal("internal error")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use tonic::Code;

    const PASSWORD: &str = "correct horse battery";

    fn service(pool: PgPool) -> AuthServiceImpl {
        let tokens = Arc::new(
            TokenService::new(&SecretString::from(
                "0123456789abcdef0123456789abcdef".to_owned(),
            ))
            .unwrap(),
        );
        AuthServiceImpl::new(pool, tokens).unwrap()
    }

    async fn register(
        svc: &AuthServiceImpl,
        email: &str,
        password: &str,
    ) -> Result<String, Status> {
        svc.register(Request::new(RegisterRequest {
            email: email.to_owned(),
            password: password.to_owned(),
        }))
        .await
        .map(|r| r.into_inner().user_id)
    }

    async fn login(svc: &AuthServiceImpl, email: &str, password: &str) -> Result<String, Status> {
        svc.login(Request::new(LoginRequest {
            email: email.to_owned(),
            password: password.to_owned(),
        }))
        .await
        .map(|r| r.into_inner().access_token)
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn register_then_login_returns_a_token_for_that_user(pool: PgPool) {
        let svc = service(pool);
        let user_id = register(&svc, "Alice@Example.com", PASSWORD).await.unwrap();
        // Email case does not matter at login either.
        let token = login(&svc, "alice@example.COM", PASSWORD).await.unwrap();
        let claims = svc.tokens.verify(&token).unwrap();
        assert_eq!(claims.sub, user_id);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn password_is_stored_hashed_never_in_clear(pool: PgPool) {
        let svc = service(pool.clone());
        register(&svc, "bob@example.com", PASSWORD).await.unwrap();
        let stored: String =
            sqlx::query_scalar("SELECT password_hash FROM users WHERE email = 'bob@example.com'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(stored.starts_with("$argon2id$"));
        assert!(!stored.contains(PASSWORD));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn duplicate_email_is_refused_even_with_other_case(pool: PgPool) {
        let svc = service(pool);
        register(&svc, "carol@example.com", PASSWORD).await.unwrap();
        let err = register(&svc, "CAROL@example.com", PASSWORD)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::AlreadyExists);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn weak_password_and_bad_email_are_refused(pool: PgPool) {
        let svc = service(pool);
        let short = register(&svc, "dave@example.com", "short")
            .await
            .unwrap_err();
        assert_eq!(short.code(), Code::InvalidArgument);
        let bad = register(&svc, "not-an-email", PASSWORD).await.unwrap_err();
        assert_eq!(bad.code(), Code::InvalidArgument);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn wrong_password_and_unknown_email_give_the_same_answer(pool: PgPool) {
        let svc = service(pool);
        register(&svc, "erin@example.com", PASSWORD).await.unwrap();

        let wrong = login(&svc, "erin@example.com", "wrong password!")
            .await
            .unwrap_err();
        let unknown = login(&svc, "nobody@example.com", PASSWORD)
            .await
            .unwrap_err();

        assert_eq!(wrong.code(), Code::Unauthenticated);
        assert_eq!(unknown.code(), Code::Unauthenticated);
        assert_eq!(wrong.message(), unknown.message());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn account_without_password_cannot_log_in(pool: PgPool) {
        // Simulates an account created only with Google or Facebook.
        sqlx::query("INSERT INTO users (email) VALUES ('frank@example.com')")
            .execute(&pool)
            .await
            .unwrap();
        let svc = service(pool);
        let err = login(&svc, "frank@example.com", PASSWORD)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
    }
}