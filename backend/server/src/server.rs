//! gRPC server: assembles services and transport limits, then serves

use std::future::Future;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tracing::info;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_PER_CONNECTION: usize = 42;
/// HTTP/2 PING interval and timeout: detects dead connections
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors that can stop server
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("cannot build gRPC reflection service: {0}")]
    Reflection(#[from] tonic_reflection::server::Error),
    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
}


pub async fn serve<F>(
    listener: TcpListener,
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
        .add_service(health_service);

    if enable_reflection {
        // Reflection describes our API to tools like grpcurl. Useful in dev,
        // but it also helps an attacker map the API, so it is opt-in.
        let reflection = tonic_reflection::server::Builder::configure()
            .register_encoded_file_descriptor_set(tonic_health::pb::FILE_DESCRIPTOR_SET)
            .build_v1()?;
        router = router.add_service(reflection);
        info!("gRPC reflection enabled");
    }

    router
        .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown)
        .await?;
    Ok(())
}