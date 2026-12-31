//! SecuCall backend — QUIC-only, double-E2EE calling server.
//!
//! - Single server, single port: HTTPS (REST API) + QUIC/WebTransport (calls).
//! - QUIC is the ONLY transport protocol. No WebRTC, no WebSockets.
//! - Two-layer E2EE: Layer 1 (ECDH + AES-256-GCM) and Layer 2 (ratchet).
//! - Persistent user/friend/call metadata lives in an encrypted SQLite
//!   database (all sensitive fields encrypted at rest). Call media and
//!   per-call encryption keys are NEVER stored — they live only in browsers.
//! - Identity keys live in HttpOnly, Secure, SameSite=Strict cookies with
//!   strict CSP.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use secucall_backend::{config, crypto, db, security, state, transport};
use tokio::net::TcpListener;
use tower::ServiceBuilder;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use transport::SessionRegistry;

use config::Config;
use state::AppState;
use transport::{build_router, run_quic_accept, TransportServer};

/// Middleware that applies strict security headers to every response,
/// including error responses. The origin is read from the configured public
/// origin so CSP is always consistent.
async fn security_headers_middleware(
    State(state): axum::extract::State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let origin = state.cfg.public_origin.clone();
    let cors_origin = state.cfg.cors_origin.clone();
    let mut resp = next.run(req).await;
    security::apply_security_headers(resp.headers_mut(), &origin, cors_origin.as_deref());
    resp
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize logging from env (LOG_LEVEL).
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            EnvFilter::new(&std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".into()))
        }))
        .json()
        .init();

    let cfg = Config::from_env().map_err(|e| {
        eprintln!("configuration error: {e}");
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
    })?;

    info!(
        domain = %cfg.app_domain,
        cors_enabled = cfg.cors_origin.is_some(),
        smtp_host = %cfg.smtp_host,
        smtp_port = cfg.smtp_port,
        smtp_tls = cfg.smtp_tls,
        "SecuCall backend starting"
    );

    // Open the encrypted database (user/friend/call metadata). Call media
    // and per-call encryption keys are never stored here.
    let cipher = crypto::FieldCipher::new(&cfg.db_enc_key);
    let database = db::Database::open(&cfg.db_path, cipher).map_err(|e| {
        eprintln!("database error: {e}");
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
    })?;

    // Shared state: persistent database + in-memory live-call relay cache.
    let state = Arc::new(state::AppState::new(cfg.clone(), database));

    // Restore any non-ended calls from the database so a restart mid-call
    // does not drop the session.
    if let Err(e) = state.restore_calls().await {
        warn!(error = %e, "failed to restore active calls");
    }

    // Build the QUIC endpoint (the only transport). Fails fast if TLS is bad.
    let ts = TransportServer::new(&cfg)?;
    let quinn_endpoint = ts.quinn_endpoint;

    // Build the axum router with the security-headers middleware.
    let app = build_router(state.clone()).layer(ServiceBuilder::new().layer(
        middleware::from_fn_with_state(state.clone(), security_headers_middleware),
    ));

    // Spawn the QUIC accept loop with a shared session registry so the relay
    // can forward sealed frames between the two participants.
    let quic_state = state.clone();
    let registry = SessionRegistry::new();
    tokio::spawn(async move {
        run_quic_accept(quinn_endpoint, quic_state, registry).await;
    });

    // Shutdown signal: a single Notify that, once fired, tells every server
    // iteration to stop gracefully (no restart on Ctrl+C / SIGTERM).
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let shutdown_signal = shutdown.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            #[cfg(unix)]
            _ = terminate_signal() => {},
        }
        info!("shutdown signal received, stopping");
        shutdown_signal.notify_one();
    });

    // ---- Restart loop ----
    // The server never stays down: if serving fails (transient error, port
    // rebind race, etc.), the error is logged and the server restarts. Only
    // an explicit shutdown signal (Ctrl+C / SIGTERM) exits the loop.
    let addr: SocketAddr = format!("{}:{}", cfg.bind, cfg.port).parse()?;
    loop {
        let listener = match TcpListener::bind(addr).await {
            Ok(l) => {
                info!(addr = %addr, "HTTPS listener bound");
                l
            }
            Err(e) => {
                error!(error = %e, "failed to bind HTTPS listener; retrying in 2s");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        let app = app.clone();
        let shutdown_c = shutdown.clone();
        let result = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                shutdown_c.notified().await;
            })
            .await;

        match result {
            Ok(()) => {
                info!("server stopped gracefully");
                break;
            }
            Err(e) => {
                // Server died unexpectedly. Log and restart so it never
                // stays down. Handler panics are already caught by
                // CatchPanicLayer (returns 500), so this only catches
                // truly fatal serve-level errors.
                error!(error = %e, "server error; restarting in 1s");
                tokio::time::sleep(Duration::from_secs(1)).await;
                info!("restarting server...");
            }
        }
    }

    Ok(())
}

#[cfg(unix)]
async fn terminate_signal() {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("failed to install SIGTERM handler")
        .recv()
        .await;
}

#[cfg(not(unix))]
async fn terminate_signal() {
    std::future::pending::<()>().await;
}

// keep StatusCode import used
#[allow(dead_code)]
fn _status() -> StatusCode {
    StatusCode::OK
}

#[allow(dead_code)]
fn _headers() -> HeaderMap {
    HeaderMap::new()
}
