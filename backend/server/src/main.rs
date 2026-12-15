//! back-end entry point

mod config;
mod server;

use std::process::ExitCode;

use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
    let dotenv_result = dotenvy::dotenv();

    // RUST_LOG controls the level "info" is the default if RUST_LOG is not set
    init_tracing();

    if let Err(e) = dotenv_result {
        if !e.not_found() {
            error!(error = %e, "failed to parse .env file");
            return ExitCode::FAILURE;
        }
        info!("no .env file found, using process environment only");
    }

    let config = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(e) => {
            error!(error = %e, "invalid configuration");
            return ExitCode::FAILURE;
        }
    };

    info!(?config, "configuration loaded");
   
        // 4. Bind the port ourselves, so "address already in use" is a clear error.
    let listener = match TcpListener::bind(config.server_addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, addr = %config.server_addr, "cannot bind address");
            return ExitCode::FAILURE;
        }
    };
    info!(addr = %config.server_addr, "gRPC server listening");

    // 5. Serve until Ctrl+C or SIGTERM. In-flight requests are allowed to finish.
    match server::serve(listener, config.grpc_reflection, shutdown_signal()).await {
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

/// Resolves when the process receives Ctrl+C (all OS) or SIGTERM (Unix)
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