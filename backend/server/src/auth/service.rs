//! The `AuthService` gRPC service: Register and Login.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::sync::Semaphore;
use tonic::{Request, Response, Status};
use tracing::{error, info};

use super::email_tokens::{self, Purpose};
use super::password::{HashError, PasswordService};
use super::token::{ACCESS_TTL, TokenService};
use super::validate::{check_password, normalize_email};
use crate::mail::{Mail, MailKind, Mailer};
use crate::proto::v1::auth_service_server::AuthService;
use crate::proto::v1::{
    LoginRequest, LoginResponse, RegisterRequest, RegisterResponse, RequestPasswordResetRequest,
    RequestPasswordResetResponse, ResetPasswordRequest, ResetPasswordResponse, VerifyEmailRequest,
    VerifyEmailResponse,
};
use crate::rate_limit::RateLimiter;
use crate::users::{self, UserError};

/// Max password hashes computed at the same time. Each one uses ~19 MiB and
/// a CPU core: without a limit, a flood of logins could exhaust the memory.
const MAX_CONCURRENT_HASHES: usize = 4;

/// Login attempts allowed in a burst per IP address, then one every
/// `LOGIN_REFILL`. Brute force protection (subject V.6).
const LOGIN_BURST: u32 = 10;
const LOGIN_REFILL: Duration = Duration::from_secs(6);
/// Max number of IP addresses tracked at once (bounds the memory used).
const LOGIN_MAX_TRACKED_IPS: usize = 10_000;

/// Max size of one incoming message. Our messages are tiny; a big one is an attack.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;

pub struct AuthServiceImpl {
    pool: PgPool,
    passwords: Arc<PasswordService>,
    tokens: Arc<TokenService>,
    mailer: Arc<dyn Mailer>,
    login_limiter: RateLimiter<IpAddr>,
    hash_permits: Arc<Semaphore>,
}

impl AuthServiceImpl {
    pub fn new(
        pool: PgPool,
        tokens: Arc<TokenService>,
        mailer: Arc<dyn Mailer>,
    ) -> Result<Self, HashError> {
        Ok(Self {
            pool,
            passwords: Arc::new(PasswordService::new()?),
            tokens,
            mailer,
            login_limiter: RateLimiter::new(LOGIN_BURST, LOGIN_REFILL, LOGIN_MAX_TRACKED_IPS),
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
                // The account exists even if this fails: the user can ask
                // for a new validation email once logged in.
                match email_tokens::issue(&self.pool, id, Purpose::VerifyEmail).await {
                    Ok(token) => self.mailer.send(Mail {
                        to: email,
                        kind: MailKind::VerifyEmail,
                        token,
                    }),
                    Err(e) => error!(user_id = %id, detail = %e, "cannot create validation token"),
                }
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
        // FIRST thing: before any validation, database access or hashing, so a
        // flood of attempts costs the server almost nothing. Every attempt
        // counts, successful or not.
        // The real server always knows the caller's address; if it is missing
        // (it should never be), all unknown callers share one bucket.
        let ip = request
            .remote_addr()
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |addr| addr.ip());
        if !self.login_limiter.check(&ip) {
            info!(%ip, "login refused: too many attempts");
            return Err(Status::resource_exhausted(
                "too many login attempts, try again later",
            ));
        }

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

    async fn verify_email(
        &self,
        request: Request<VerifyEmailRequest>,
    ) -> Result<Response<VerifyEmailResponse>, Status> {
        let token = request.into_inner().token;
        if !email_tokens::looks_valid(&token) {
            return Err(invalid_token());
        }
        match email_tokens::confirm_email(&self.pool, &token).await {
            Ok(Some(user_id)) => {
                info!(user_id = %user_id, "email verified");
                Ok(Response::new(VerifyEmailResponse {}))
            }
            Ok(None) => Err(invalid_token()),
            Err(e) => Err(internal(&e.to_string())),
        }
    }

    async fn request_password_reset(
        &self,
        request: Request<RequestPasswordResetRequest>,
    ) -> Result<Response<RequestPasswordResetResponse>, Status> {
        let email = normalize_email(&request.into_inner().email)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let found = users::find_id_by_email(&self.pool, &email)
            .await
            .map_err(|e| internal(&e.to_string()))?;
        if let Some(user_id) = found {
            // A failure here is logged but NOT reported: an error answer only
            // for existing accounts would reveal which emails are registered.
            match email_tokens::issue(&self.pool, user_id, Purpose::ResetPassword).await {
                Ok(token) => self.mailer.send(Mail {
                    to: email,
                    kind: MailKind::ResetPassword,
                    token,
                }),
                Err(e) => error!(user_id = %user_id, detail = %e, "cannot create reset token"),
            }
        }
        // Same answer and same log line whether the account exists or not.
        info!("password reset requested");
        Ok(Response::new(RequestPasswordResetResponse {}))
    }

    async fn reset_password(
        &self,
        request: Request<ResetPasswordRequest>,
    ) -> Result<Response<ResetPasswordResponse>, Status> {
        let req = request.into_inner();
        if !email_tokens::looks_valid(&req.token) {
            return Err(invalid_token());
        }
        // Checked BEFORE the token is used: a weak password does not burn it.
        check_password(&req.new_password).map_err(|e| Status::invalid_argument(e.to_string()))?;

        let new_password = req.new_password;
        let hash = self
            .run_hash_job(move |svc| svc.hash(&new_password))
            .await?
            .map_err(|e| internal(&e.to_string()))?;

        match email_tokens::reset_password(&self.pool, &req.token, &hash).await {
            Ok(Some(user_id)) => {
                info!(user_id = %user_id, "password reset done");
                Ok(Response::new(ResetPasswordResponse {}))
            }
            Ok(None) => Err(invalid_token()),
            Err(e) => Err(internal(&e.to_string())),
        }
    }
}

/// One answer for unknown, expired, used or malformed tokens.
fn invalid_token() -> Status {
    Status::invalid_argument("invalid or expired token")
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
    use crate::mail::MemoryMailer;
    use secrecy::SecretString;
    use tonic::Code;

    const PASSWORD: &str = "correct horse battery";

    fn service(pool: PgPool) -> AuthServiceImpl {
        service_with_mailer(pool).0
    }

    fn service_with_mailer(pool: PgPool) -> (AuthServiceImpl, Arc<MemoryMailer>) {
        let mailer = Arc::new(MemoryMailer::default());
        let tokens = Arc::new(
            TokenService::new(&SecretString::from(
                "0123456789abcdef0123456789abcdef".to_owned(),
            ))
            .unwrap(),
        );
        let svc = AuthServiceImpl::new(pool, tokens, mailer.clone()).unwrap();
        (svc, mailer)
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

    async fn verify(svc: &AuthServiceImpl, token: &str) -> Result<(), Status> {
        svc.verify_email(Request::new(VerifyEmailRequest {
            token: token.to_owned(),
        }))
        .await
        .map(|_| ())
    }

    async fn is_verified(pool: &PgPool, email: &str) -> bool {
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE email = $1")
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn register_sends_a_validation_email_that_verifies_the_account(pool: PgPool) {
        let (svc, mailer) = service_with_mailer(pool.clone());
        register(&svc, "paul@example.com", PASSWORD).await.unwrap();
        assert!(!is_verified(&pool, "paul@example.com").await);

        let mail = mailer.take_last().unwrap();
        assert_eq!(mail.to, "paul@example.com");
        assert_eq!(mail.kind, MailKind::VerifyEmail);

        verify(&svc, &mail.token).await.unwrap();
        assert!(is_verified(&pool, "paul@example.com").await);

        // A token works once.
        let err = verify(&svc, &mail.token).await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn garbage_and_unknown_tokens_get_the_same_answer(pool: PgPool) {
        let svc = service(pool);
        let garbage = verify(&svc, "garbage").await.unwrap_err();
        let unknown = verify(&svc, &"ab".repeat(32)).await.unwrap_err();
        assert_eq!(garbage.code(), Code::InvalidArgument);
        assert_eq!(unknown.code(), Code::InvalidArgument);
        assert_eq!(garbage.message(), unknown.message());
    }

    async fn request_reset(svc: &AuthServiceImpl, email: &str) -> Result<(), Status> {
        svc.request_password_reset(Request::new(RequestPasswordResetRequest {
            email: email.to_owned(),
        }))
        .await
        .map(|_| ())
    }

    async fn reset(svc: &AuthServiceImpl, token: &str, password: &str) -> Result<(), Status> {
        svc.reset_password(Request::new(ResetPasswordRequest {
            token: token.to_owned(),
            new_password: password.to_owned(),
        }))
        .await
        .map(|_| ())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn password_reset_changes_the_password_once(pool: PgPool) {
        let (svc, mailer) = service_with_mailer(pool);
        register(&svc, "quinn@example.com", PASSWORD).await.unwrap();
        mailer.take_last().unwrap(); // the validation email

        request_reset(&svc, "Quinn@Example.com").await.unwrap();
        let mail = mailer.take_last().unwrap();
        assert_eq!(mail.to, "quinn@example.com");
        assert_eq!(mail.kind, MailKind::ResetPassword);

        reset(&svc, &mail.token, "a brand new password")
            .await
            .unwrap();
        assert!(login(&svc, "quinn@example.com", PASSWORD).await.is_err());
        login(&svc, "quinn@example.com", "a brand new password")
            .await
            .unwrap();

        // The token is used up.
        let err = reset(&svc, &mail.token, "another password!")
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn reset_request_does_not_reveal_whether_the_account_exists(pool: PgPool) {
        let (svc, mailer) = service_with_mailer(pool);
        // Unknown account: same success answer, but no email.
        request_reset(&svc, "ghost@example.com").await.unwrap();
        assert_eq!(mailer.count(), 0);
        // Malformed email is a plain input error, whatever the accounts are.
        let err = request_reset(&svc, "not-an-email").await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn weak_new_password_does_not_burn_the_token(pool: PgPool) {
        let (svc, mailer) = service_with_mailer(pool);
        register(&svc, "rita@example.com", PASSWORD).await.unwrap();
        request_reset(&svc, "rita@example.com").await.unwrap();
        let mail = mailer.take_last().unwrap();

        let err = reset(&svc, &mail.token, "short").await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        // The same token still works with a good password.
        reset(&svc, &mail.token, "a good new password")
            .await
            .unwrap();
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn validation_token_cannot_reset_a_password(pool: PgPool) {
        let (svc, mailer) = service_with_mailer(pool);
        register(&svc, "sam@example.com", PASSWORD).await.unwrap();
        let mail = mailer.take_last().unwrap();
        assert_eq!(mail.kind, MailKind::VerifyEmail);
        let err = reset(&svc, &mail.token, "hacker password!")
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        login(&svc, "sam@example.com", PASSWORD).await.unwrap();
    }
}
