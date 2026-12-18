//! gRPC server: assembles services and transport limits, then serves.

use std::future::Future;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tracing::info;

use crate::auth::service::{AuthServiceImpl, MAX_MESSAGE_BYTES};
use crate::proto::v1::auth_service_server::AuthServiceServer;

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

/// Serves all gRPC services on `listener` until `shutdown` resolves.
///
/// Taking an already bound `TcpListener` (instead of an address) lets tests
/// bind port 0 and get a free random port.
pub async fn serve<F>(
    listener: TcpListener,
    auth: AuthServiceImpl,
    enable_reflection: bool,
    shutdown: F,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send,
{
    // Standard grpc.health.v1.Health service. The overall status ("") is
    // SERVING by default. `_reporter` will let us mark sub-services later.
    let (_reporter, health_service) = tonic_health::server::health_reporter();

    let mut router = Server::builder()
        .timeout(REQUEST_TIMEOUT)
        .concurrency_limit_per_connection(MAX_CONCURRENT_PER_CONNECTION)
        .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
        .tcp_nodelay(true)
        // Outermost layer: sees every call, including unknown methods.
        .layer(crate::request_log::layer())
        .add_service(health_service)
        .add_service(AuthServiceServer::new(auth).max_decoding_message_size(MAX_MESSAGE_BYTES));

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
    use crate::auth::token::TokenService;
    use secrecy::SecretString;
    use tonic_health::pb::HealthCheckRequest;
    use tonic_health::pb::health_check_response::ServingStatus;
    use tonic_health::pb::health_client::HealthClient;

    #[tokio::test]
    async fn health_check_reports_serving() {
        // Port 0: the OS picks a free port, so tests never collide.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        // A lazy pool never connects until used: this test needs no database.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://u:p@localhost/none")
            .unwrap();
        let tokens = TokenService::new(&SecretString::from("x".repeat(32))).unwrap();
        let auth = AuthServiceImpl::new(pool, tokens).unwrap();
        let server = tokio::spawn(serve(listener, auth, false, async {
            let _ = stop_rx.await;
        }));

        let channel = tonic::transport::Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = HealthClient::new(channel);
        let response = client
            .check(HealthCheckRequest {
                service: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.status(), ServingStatus::Serving);

        // Graceful shutdown must end the server without error.
        stop_tx.send(()).unwrap();
        server.await.unwrap().unwrap();
    }
}
