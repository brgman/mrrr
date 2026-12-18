//! Logs every gRPC call with the client's platform, device and app version
//! (subject V.6: "any action on the mobile application must generate logs").

use http::{HeaderMap, Request};
use tonic::transport::server::TcpConnectInfo;
use tower_http::LatencyUnit;
use tower_http::classify::{GrpcErrorsAsFailures, SharedClassifier};
use tower_http::trace::{
    DefaultOnEos, DefaultOnFailure, DefaultOnRequest, DefaultOnResponse, MakeSpan, TraceLayer,
};
use tracing::{Level, Span};
use uuid::Uuid;

/// Metadata keys the mobile app sends on every call (lowercase: HTTP/2 rule).
pub const HEADER_PLATFORM: &str = "x-platform";
pub const HEADER_DEVICE: &str = "x-device";
pub const HEADER_APP_VERSION: &str = "x-app-version";

/// Longest value we accept in a log field. Anything longer is replaced.
const MAX_FIELD_LEN: usize = 64;

/// Client information extracted from request headers, safe to log.
#[derive(Debug, PartialEq, Eq)]
pub struct ClientMeta {
    pub platform: String,
    pub device: String,
    pub app_version: String,
}

impl ClientMeta {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        Self {
            platform: safe_header(headers, HEADER_PLATFORM),
            device: safe_header(headers, HEADER_DEVICE),
            app_version: safe_header(headers, HEADER_APP_VERSION),
        }
    }
}

/// Returns a header value only if it is short, printable ASCII.
/// The client controls these bytes: never write them to logs unchecked.
fn safe_header(headers: &HeaderMap, name: &str) -> String {
    let Some(value) = headers.get(name) else {
        return "unknown".to_owned();
    };
    match value.to_str() {
        Ok(s) if is_safe_for_log(s) => s.to_owned(),
        _ => "invalid".to_owned(),
    }
}

fn is_safe_for_log(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_FIELD_LEN && s.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}

/// Builds the tracing span that wraps one gRPC call. Every log line written
/// while the call runs (by us or by tower-http) carries these fields.
#[derive(Clone, Copy, Debug, Default)]
pub struct RpcMakeSpan;

impl<B> MakeSpan<B> for RpcMakeSpan {
    fn make_span(&mut self, request: &Request<B>) -> Span {
        let meta = ClientMeta::from_headers(request.headers());
        // Peer address is set by tonic for TCP connections.
        let peer = request
            .extensions()
            .get::<TcpConnectInfo>()
            .and_then(TcpConnectInfo::remote_addr)
            .map_or_else(|| "unknown".to_owned(), |a| a.to_string());

        tracing::info_span!(
            "rpc",
            request_id = %Uuid::new_v4(),
            method = %request.uri().path(),
            platform = %meta.platform,
            device = %meta.device,
            app_version = %meta.app_version,
            peer = %peer,
        )
    }
}

/// The layer added to the server: one log line when a call starts, one when
/// it ends (with latency), and a WARN line if it ends with a gRPC error.
pub fn layer() -> TraceLayer<SharedClassifier<GrpcErrorsAsFailures>, RpcMakeSpan> {
    TraceLayer::new_for_grpc()
        .make_span_with(RpcMakeSpan)
        .on_request(DefaultOnRequest::new().level(Level::INFO))
        .on_response(
            DefaultOnResponse::new()
                .level(Level::INFO)
                .latency_unit(LatencyUnit::Millis),
        )
        .on_eos(
            DefaultOnEos::new()
                .level(Level::INFO)
                .latency_unit(LatencyUnit::Millis),
        )
        .on_failure(
            DefaultOnFailure::new()
                .level(Level::WARN)
                .latency_unit(LatencyUnit::Millis),
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(pairs: &[(&'static str, &[u8])]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.insert(*k, HeaderValue::from_bytes(v).unwrap());
        }
        map
    }

    #[test]
    fn reads_valid_metadata() {
        let meta = ClientMeta::from_headers(&headers(&[
            (HEADER_PLATFORM, b"android"),
            (HEADER_DEVICE, b"Samsung Galaxy S23"),
            (HEADER_APP_VERSION, b"1.0.0+3"),
        ]));
        assert_eq!(
            meta,
            ClientMeta {
                platform: "android".into(),
                device: "Samsung Galaxy S23".into(),
                app_version: "1.0.0+3".into(),
            }
        );
    }

    #[test]
    fn missing_headers_are_unknown() {
        let meta = ClientMeta::from_headers(&HeaderMap::new());
        assert_eq!(meta.platform, "unknown");
        assert_eq!(meta.device, "unknown");
        assert_eq!(meta.app_version, "unknown");
    }

    #[test]
    fn too_long_value_is_invalid() {
        let long = vec![b'a'; MAX_FIELD_LEN + 1];
        let meta = ClientMeta::from_headers(&headers(&[(HEADER_DEVICE, &long)]));
        assert_eq!(meta.device, "invalid");
    }

    #[test]
    fn non_ascii_or_control_bytes_are_invalid() {
        // 0xFF is allowed by HTTP ("obs-text") but must not reach our logs.
        let meta = ClientMeta::from_headers(&headers(&[
            (HEADER_PLATFORM, b"ios\xff"),
            (HEADER_DEVICE, b"a\tb"),
        ]));
        assert_eq!(meta.platform, "invalid");
        assert_eq!(meta.device, "invalid");
    }
}
