//! Music-room back-end entry point.

mod auth;
mod config;
mod db;
mod proto;
mod request_log;
mod server;
mod users;

use std::process::ExitCode;

use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::auth::service::AuthServiceImpl;
use crate::auth::token::TokenService;
use crate::config::Config;

#[tokio::main]
async fn main() -> ExitCode {
    let dotenv_result = dotenvy::dotenv();

    init_tracing();

    if let Err(e) = dotenv_result {
        if !e.not_found() {
            error!(error = %e, "failed to parse .env file");
            return ExitCode::FAILURE;
        }
        info!("no .env file found, using process environment only");
    }

    // 3. Load and validate config. Fail fast: never start half-configured.
    let config = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(e) => {
            error!(error = %e, "invalid configuration");
            return ExitCode::FAILURE;
        }
    };

    // `config` is printed with Debug: the secrets show as [REDACTED].
    info!(?config, "configuration loaded");

    // 4. Connect to PostgreSQL and apply migrations before accepting traffic.
    let pool = match db::connect_and_migrate(&config.database_url).await {
        Ok(pool) => pool,
        Err(e) => {
            error!(error = %e, "database unavailable");
            return ExitCode::FAILURE;
        }
    };

    // 5. Build the services (password hashing parameters are checked here).
    let tokens = match TokenService::new(&config.jwt_secret) {
        Ok(tokens) => tokens,
        Err(e) => {
            error!(error = %e, "cannot use JWT_SECRET");
            return ExitCode::FAILURE;
        }
    };
    let auth = match AuthServiceImpl::new(pool.clone(), tokens) {
        Ok(auth) => auth,
        Err(e) => {
            error!(error = %e, "cannot start authentication service");
            return ExitCode::FAILURE;
        }
    };

    // 6. Bind the port ourselves, so "address already in use" is a clear error.
    let listener = match TcpListener::bind(config.server_addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, addr = %config.server_addr, "cannot bind address");
            return ExitCode::FAILURE;
        }
    };
    info!(addr = %config.server_addr, "gRPC server listening");

    // 7. Serve until Ctrl+C or SIGTERM. In-flight requests are allowed to finish.
    let result = server::serve(listener, auth, config.grpc_reflection, shutdown_signal()).await;

    // Close database connections cleanly before exiting.
    pool.close().await;

    match result {
        Ok(()) => {
            info!("server stopped cleanly");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!(error = %e, "server failed");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();
}

/// Resolves when the process receives Ctrl+C (all OS) or SIGTERM (Unix).
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            error!(error = %e, "cannot listen for Ctrl+C");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    info!("shutdown signal received, draining connections");
}
