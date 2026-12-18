//! gRPC server: assembles services and transport limits, then serves.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Server;
use tracing::info;

use crate::auth::interceptor::AuthInterceptor;
use crate::auth::service::{AuthServiceImpl, MAX_MESSAGE_BYTES};
use crate::auth::token::TokenService;
use crate::friend_service::FriendServiceImpl;
use crate::profile_service::ProfileServiceImpl;
use crate::proto::v1::auth_service_server::AuthServiceServer;
use crate::proto::v1::friend_service_server::FriendServiceServer;
use crate::proto::v1::profile_service_server::ProfileServiceServer;
use crate::proto::v1::user_service_server::UserServiceServer;
use crate::user_service::UserServiceImpl;

/// Max time to produce a response. Protects against slow or stuck handlers.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Max in-flight requests on ONE connection. Limits abuse by a single client.
const MAX_CONCURRENT_PER_CONNECTION: usize = 64;
/// HTTP/2 PING interval and timeout: detects dead connections (phone lost network).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors that can stop the server.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("cannot build gRPC reflection service: {0}")]
    Reflection(#[from] tonic_reflection::server::Error),
    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
}

/// Everything the server needs to answer calls.
pub struct Services {
    /// Public: Register and Login (no token needed).
    pub auth: AuthServiceImpl,
    /// Protected: every call needs a valid access token.
    pub users: UserServiceImpl,
    /// Protected: the caller's own profile.
    pub profiles: ProfileServiceImpl,
    /// Protected: friend requests and friend lists.
    pub friends: FriendServiceImpl,
    /// Used by the interceptor to verify access tokens.
    pub tokens: Arc<TokenService>,
}

/// Serves all gRPC services on `listener` until `shutdown` resolves.
///
/// Taking an already bound `TcpListener` (instead of an address) lets tests
/// bind port 0 and get a free random port.
pub async fn serve<F>(
    listener: TcpListener,
    services: Services,
    enable_reflection: bool,
    shutdown: F,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send,
{
    // Standard grpc.health.v1.Health service. The overall status ("") is
    // SERVING by default. `_reporter` will let us mark sub-services later.
    let (_reporter, health_service) = tonic_health::server::health_reporter();

    // The interceptor wraps ONLY the protected services. AuthService stays
    // public because nobody has a token yet when calling Register or Login.
    // New protected services must be wrapped the same way.
    let interceptor = AuthInterceptor::new(services.tokens);
    let users = InterceptedService::new(
        UserServiceServer::new(services.users).max_decoding_message_size(MAX_MESSAGE_BYTES),
        interceptor.clone(),
    );
    let profiles = InterceptedService::new(
        ProfileServiceServer::new(services.profiles).max_decoding_message_size(MAX_MESSAGE_BYTES),
        interceptor.clone(),
    );
    let friends = InterceptedService::new(
        FriendServiceServer::new(services.friends).max_decoding_message_size(MAX_MESSAGE_BYTES),
        interceptor,
    );

    let mut router = Server::builder()
        .timeout(REQUEST_TIMEOUT)
        .concurrency_limit_per_connection(MAX_CONCURRENT_PER_CONNECTION)
        .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
        .tcp_nodelay(true)
        // Outermost layer: sees every call, including unknown methods.
        .layer(crate::request_log::layer())
        .add_service(health_service)
        .add_service(
            AuthServiceServer::new(services.auth).max_decoding_message_size(MAX_MESSAGE_BYTES),
        )
        .add_service(users)
        .add_service(profiles)
        .add_service(friends);

    if enable_reflection {
        // Reflection describes our API to tools like grpcurl. Useful in dev,
        // but it also helps an attacker map the API, so it is opt-in.
        let reflection = tonic_reflection::server::Builder::configure()
            .register_encoded_file_descriptor_set(tonic_health::pb::FILE_DESCRIPTOR_SET)
            .register_encoded_file_descriptor_set(crate::proto::FILE_DESCRIPTOR_SET)
            .build_v1()?;
        router = router.add_service(reflection);
        info!("gRPC reflection enabled");
    }

    router
        .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown)
        .await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::mail::{LogMailer, Mailer};
    use crate::proto::v1::auth_service_client::AuthServiceClient;
    use crate::proto::v1::friend_service_client::FriendServiceClient;
    use crate::proto::v1::profile_service_client::ProfileServiceClient;
    use crate::proto::v1::user_service_client::UserServiceClient;
    use crate::proto::v1::{GetMyProfileRequest, ListFriendsRequest, LoginRequest, MeRequest};
    use secrecy::SecretString;
    use sqlx::PgPool;
    use tonic::{Code, Request};
    use tonic_health::pb::HealthCheckRequest;
    use tonic_health::pb::health_check_response::ServingStatus;
    use tonic_health::pb::health_client::HealthClient;
    use uuid::Uuid;

    struct TestServer {
        channel: tonic::transport::Channel,
        tokens: Arc<TokenService>,
        stop: tokio::sync::oneshot::Sender<()>,
        handle: tokio::task::JoinHandle<Result<(), ServeError>>,
    }

    /// Starts the real server on a free port (port 0: the OS picks one).
    async fn start(pool: PgPool) -> TestServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let tokens = Arc::new(TokenService::new(&SecretString::from("x".repeat(32))).unwrap());
        let mailer: Arc<dyn Mailer> = Arc::new(LogMailer);
        let services = Services {
            auth: AuthServiceImpl::new(pool.clone(), Arc::clone(&tokens), Arc::clone(&mailer))
                .unwrap(),
            users: UserServiceImpl::new(pool.clone(), mailer),
            profiles: ProfileServiceImpl::new(pool.clone()),
            friends: FriendServiceImpl::new(pool),
            tokens: Arc::clone(&tokens),
        };
        let handle = tokio::spawn(serve(listener, services, false, async {
            let _ = stop_rx.await;
        }));
        let channel = tonic::transport::Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        TestServer {
            channel,
            tokens,
            stop,
            handle,
        }
    }

    impl TestServer {
        /// Graceful shutdown must end the server without error.
        async fn stop(self) {
            self.stop.send(()).unwrap();
            self.handle.await.unwrap().unwrap();
        }
    }

    fn lazy_pool() -> PgPool {
        // A lazy pool never connects until used: some tests need no database.
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://u:p@localhost/none")
            .unwrap()
    }

    #[tokio::test]
    async fn health_check_reports_serving() {
        let server = start(lazy_pool()).await;
        let mut client = HealthClient::new(server.channel.clone());
        let response = client
            .check(HealthCheckRequest {
                service: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.status(), ServingStatus::Serving);
        server.stop().await;
    }

    #[tokio::test]
    async fn protected_call_without_valid_token_is_refused() {
        // The interceptor refuses before any database access: no DB needed.
        let server = start(lazy_pool()).await;
        let mut client = UserServiceClient::new(server.channel.clone());

        let err = client.me(MeRequest {}).await.unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);

        let mut request = Request::new(MeRequest {});
        request
            .metadata_mut()
            .insert("authorization", "Bearer not-a-token".parse().unwrap());
        let err = client.me(request).await.unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);

        server.stop().await;
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn protected_call_with_valid_token_returns_the_caller(pool: PgPool) {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email) VALUES ('hugo@example.com') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let server = start(pool).await;
        let mut client = UserServiceClient::new(server.channel.clone());

        let mut request = Request::new(MeRequest {});
        let bearer = format!("Bearer {}", server.tokens.issue(id).unwrap());
        request
            .metadata_mut()
            .insert("authorization", bearer.parse().unwrap());
        let response = client.me(request).await.unwrap().into_inner();
        assert_eq!(response.email, "hugo@example.com");
        assert!(!response.email_verified);

        server.stop().await;
    }

    #[tokio::test]
    async fn login_is_refused_after_too_many_attempts_from_one_address() {
        // The limiter answers before any validation or database access, so a
        // lazy (never connected) pool is enough for this test.
        let server = start(lazy_pool()).await;
        let mut client = AuthServiceClient::new(server.channel.clone());
        let attempt = || LoginRequest {
            email: "not-an-email".to_owned(), // refused by validation: cheap
            password: "x".to_owned(),
        };

        // The 10 attempts of the burst reach the handler (and fail there).
        for _ in 0..10 {
            let err = client.login(attempt()).await.unwrap_err();
            assert_eq!(err.code(), Code::InvalidArgument);
        }
        // The 11th is stopped by the limiter, before the handler's checks.
        let err = client.login(attempt()).await.unwrap_err();
        assert_eq!(err.code(), Code::ResourceExhausted);

        server.stop().await;
    }

    #[tokio::test]
    async fn profile_calls_without_valid_token_are_refused() {
        let server = start(lazy_pool()).await;
        let mut client = ProfileServiceClient::new(server.channel.clone());
        let err = client
            .get_my_profile(GetMyProfileRequest {})
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
        server.stop().await;
    }

    #[tokio::test]
    async fn friend_calls_without_valid_token_are_refused() {
        let server = start(lazy_pool()).await;
        let mut client = FriendServiceClient::new(server.channel.clone());
        let err = client
            .list_friends(ListFriendsRequest {})
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
        server.stop().await;
    }
}
