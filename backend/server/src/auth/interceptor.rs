//! Authentication interceptor: runs BEFORE the handler of every protected call.
//!
//! It reads `authorization: Bearer <token>`, verifies the token and stores
//! the caller's id in the request. A handler can only get an `AuthUser` if
//! the interceptor accepted the token: the client cannot forge it, because
//! request extensions are never sent over the network.

use std::sync::Arc;

use tonic::{Request, Status};
use tracing::{error, info};
use uuid::Uuid;

use super::token::TokenService;

/// A JWT is about 200 bytes. Anything much longer is not ours: refuse it
/// before spending CPU on it.
const MAX_TOKEN_BYTES: usize = 2048;

/// The authenticated caller. Put in the request extensions by the interceptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthUser(pub Uuid);

/// The caller's id, for use inside a handler of a protected service.
/// It comes ONLY from the interceptor, never from the message: a client cannot
/// pretend to be somebody else.
pub fn caller<T>(request: &Request<T>) -> Result<Uuid, Status> {
    match request.extensions().get::<AuthUser>() {
        Some(AuthUser(id)) => Ok(*id),
        None => {
            // Cannot happen if the service is wired with the interceptor.
            // If it does, refuse instead of guessing.
            error!("protected service called without the auth interceptor");
            Err(Status::unauthenticated("missing or invalid access token"))
        }
    }
}

#[derive(Clone)]
pub struct AuthInterceptor {
    tokens: Arc<TokenService>,
}

impl AuthInterceptor {
    pub fn new(tokens: Arc<TokenService>) -> Self {
        Self { tokens }
    }

    fn authenticate(&self, request: &Request<()>) -> Option<AuthUser> {
        let value = request.metadata().get("authorization")?.to_str().ok()?;
        let token = value.strip_prefix("Bearer ")?;
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return None;
        }
        let claims = self.tokens.verify(token).ok()?;
        Uuid::parse_str(&claims.sub).ok().map(AuthUser)
    }
}

impl tonic::service::Interceptor for AuthInterceptor {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        match self.authenticate(&request) {
            Some(user) => {
                request.extensions_mut().insert(user);
                Ok(request)
            }
            None => {
                // One answer for every failure: do not tell an attacker
                // whether the header, the signature or the date was wrong.
                // The token itself is never logged.
                info!("call refused: missing or invalid access token");
                Err(Status::unauthenticated("missing or invalid access token"))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use tonic::Code;
    use tonic::service::Interceptor;

    fn tokens(secret: &str) -> Arc<TokenService> {
        Arc::new(TokenService::new(&SecretString::from(secret.to_owned())).unwrap())
    }

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn request_with(header: Option<&str>) -> Request<()> {
        let mut request = Request::new(());
        if let Some(value) = header {
            request
                .metadata_mut()
                .insert("authorization", value.parse().unwrap());
        }
        request
    }

    fn call(tokens: &Arc<TokenService>, header: Option<&str>) -> Result<Request<()>, Status> {
        AuthInterceptor::new(Arc::clone(tokens)).call(request_with(header))
    }

    #[test]
    fn valid_token_puts_the_user_in_the_request() {
        let svc = tokens(SECRET);
        let id = Uuid::new_v4();
        let header = format!("Bearer {}", svc.issue(id).unwrap());
        let request = call(&svc, Some(&header)).unwrap();
        assert_eq!(request.extensions().get::<AuthUser>(), Some(&AuthUser(id)));
    }

    #[test]
    fn missing_or_malformed_header_is_refused() {
        let svc = tokens(SECRET);
        let token = svc.issue(Uuid::new_v4()).unwrap();
        for header in [
            None,
            Some(""),
            Some("Bearer "),
            Some("Bearer garbage"),
            Some(&token),                     // no "Bearer " prefix
            Some(&format!("Basic {token}")),  // wrong scheme
            Some(&format!("bearer {token}")), // exact prefix required
            Some(&format!("Bearer {}", "a".repeat(5000))),
        ] {
            let err = call(&svc, header).unwrap_err();
            assert_eq!(err.code(), Code::Unauthenticated, "header: {header:?}");
        }
    }

    #[test]
    fn token_from_another_secret_is_refused() {
        let other = tokens("ffffffffffffffffffffffffffffffff");
        let header = format!("Bearer {}", other.issue(Uuid::new_v4()).unwrap());
        let err = call(&tokens(SECRET), Some(&header)).unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
    }
}
