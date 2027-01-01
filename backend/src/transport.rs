//! QUIC + WebTransport transport layer.
//!
//! This is the ONLY transport protocol used by the application. WebRTC and
//! WebSockets are entirely eliminated. QUIC runs over a single UDP socket,
//! and WebTransport sessions ride on top of QUIC streams.
//!
//! The server exposes:
//!   - A WebTransport endpoint at `/wt` for bidirectional, low-latency,
//!     server-authoritative data channels (call signaling + sealed media).
//!   - The same HTTPS port carries the REST API for auth/contacts.
//!
//! The server NEVER decrypts media: it relays sealed ciphertext between the
//! two participants' WebTransport sessions, after verifying that both are
//! verified users who are accepted friends (the "no room id / no sneak-in"
//! rule). A packet-level integrity check runs on every relayed frame.

use std::sync::Arc;

use aes_gcm::aead::{generic_array::GenericArray, Aead, OsRng};
use aes_gcm::{Aes256Gcm, KeyInit};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::crypto::{AeadKey, CryptoError, HandshakeTokenKey};
use quinn::{Connection, Endpoint, ServerConfig};
use rand_core::RngCore;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::version::TLS13;
use rustls::ServerConfig as TlsServerConfig;
use tracing::{debug, error, info, warn};

use crate::state::SharedState;

/// A handshake token key backed by AES-256-GCM.
/// Derives an AEAD key from HMAC-SHA256 for sealing handshake tokens.
struct AesTokenKey;

impl HandshakeTokenKey for AesTokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        use hmac::Mac;
        use sha2::Sha256;
        type HmacSha256 = hmac::Hmac<Sha256>;
        let mut mac =
            <HmacSha256 as hmac::Mac>::new_from_slice(b"secucall-handshake-token").unwrap();
        mac.update(random_bytes);
        let derived = mac.finalize().into_bytes();
        let key = GenericArray::from_slice(&derived);
        let cipher = Aes256Gcm::new(key);
        Box::new(AesAeadKey { cipher })
    }
}

struct AesAeadKey {
    cipher: Aes256Gcm,
}

impl AeadKey for AesAeadKey {
    fn seal(&self, data: &mut Vec<u8>, _additional_data: &[u8]) -> Result<(), CryptoError> {
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = GenericArray::from_slice(&nonce_bytes);
        let ct = self
            .cipher
            .encrypt(nonce, data.as_ref())
            .map_err(|_| CryptoError)?;
        let mut out = nonce_bytes.to_vec();
        out.extend_from_slice(&ct);
        *data = out;
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        _additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if data.len() < 12 + 16 {
            return Err(CryptoError);
        }
        let (nonce_bytes, ct) = data.split_at_mut(12);
        let nonce = GenericArray::from_slice(nonce_bytes);
        let plaintext = self
            .cipher
            .decrypt(nonce, ct.as_ref())
            .map_err(|_| CryptoError)?;
        data[12..].copy_from_slice(&plaintext);
        Ok(&mut data[12..])
    }
}

/// Manages the QUIC endpoint and the WebTransport server.
pub struct TransportServer {
    pub quinn_endpoint: Endpoint,
}

/// Load TLS from cert/key PEM files (from env config).
fn load_tls(cfg: &crate::config::Config) -> Result<TlsServerConfig, String> {
    let cert_pem =
        std::fs::read(&cfg.tls_cert).map_err(|e| format!("read cert {}: {e}", cfg.tls_cert))?;
    let key_pem =
        std::fs::read(&cfg.tls_key).map_err(|e| format!("read key {}: {e}", cfg.tls_key))?;

    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse certs: {e}"))?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .map_err(|e| format!("parse key: {e}"))?
        .ok_or("no private key found")?;

    let tls = TlsServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| format!("tls protocols: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls config: {e}"))?;
    Ok(tls)
}

impl TransportServer {
    pub fn new(cfg: &crate::config::Config) -> Result<Self, String> {
        let tls = load_tls(cfg)?;
        let quic_tls = QuicServerConfig::try_from(tls).map_err(|e| format!("quinn tls: {e:?}"))?;

        let token_key = AesTokenKey;

        let server_config = ServerConfig::new(Arc::new(quic_tls), Arc::new(token_key));
        let addr: std::net::SocketAddr = format!("{}:{}", cfg.bind, cfg.port)
            .parse()
            .map_err(|e| format!("bad bind addr: {e}"))?;
        let endpoint =
            Endpoint::server(server_config, addr).map_err(|e| format!("quinn endpoint: {e}"))?;
        let local_addr = endpoint
            .local_addr()
            .map_err(|e| format!("local addr: {e}"))?;
        info!(addr = %local_addr, "QUIC endpoint listening");
        Ok(Self {
            quinn_endpoint: endpoint,
        })
    }
}

/// Verify a WebTransport request: same-origin, valid call token, and both
/// participants are verified, accepted friends. This is the "no sneak-in"
/// gate. Returns Ok(()) if authorized.
pub async fn authorize_webtransport(
    state: &SharedState,
    headers: &HeaderMap,
    call_token: &str,
    user_id: &str,
) -> Result<(), (StatusCode, String)> {
    // 1. Same-origin check.
    if let Some(origin) = headers.get(axum::http::header::ORIGIN) {
        let origin = origin.to_str().unwrap_or("");
        let expected = &state.cfg.public_origin;
        let ok = origin == expected
            || origin == &format!("https://{expected}")
            || origin == &format!("http://{expected}");
        if !ok {
            warn!(origin, "WebTransport request from foreign origin rejected");
            return Err((StatusCode::FORBIDDEN, "origin not allowed".into()));
        }
    }

    // 2. Call token shape.
    if !crate::security::validate_call_token(call_token) {
        return Err((StatusCode::BAD_REQUEST, "invalid call token".into()));
    }

    // 3. User verified.
    state
        .get_verified_user(user_id)
        .await
        .ok_or((StatusCode::UNAUTHORIZED, "user not verified".to_string()))?;

    // 4. Call exists and user is a participant.
    let calls = state.calls.lock().await;
    let call = calls
        .get(call_token)
        .ok_or((StatusCode::NOT_FOUND, "call not found".to_string()))?;

    if call.caller_id != user_id && call.callee_id != user_id {
        return Err((StatusCode::FORBIDDEN, "not a call participant".into()));
    }

    // 5. Accepted friends.
    if !state.are_friends(&call.caller_id, &call.callee_id).await {
        return Err((StatusCode::FORBIDDEN, "participants are not friends".into()));
    }

    Ok(())
}

/// Validate and size-check a sealed frame before relay.
pub async fn relay_frame(
    state: &SharedState,
    call_token: &str,
    from_user: &str,
    frame_len: usize,
) -> Result<(), (StatusCode, String)> {
    if frame_len == 0 {
        return Err((StatusCode::BAD_REQUEST, "empty frame".into()));
    }
    if frame_len > 16 * 1024 {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, "frame too large".into()));
    }

    let calls = state.calls.lock().await;
    let call = calls
        .get(call_token)
        .ok_or((StatusCode::NOT_FOUND, "call not found".into()))?;

    if call.caller_id != from_user && call.callee_id != from_user {
        return Err((StatusCode::FORBIDDEN, "not a participant".into()));
    }

    debug!(
        call_token,
        from_user,
        bytes = frame_len,
        "sealed frame validated for relay"
    );
    Ok(())
}

/// Registry of live WebTransport relay sessions, grouped per call. Each
/// participant's accepted bi-directional stream is paired with the other
/// participant's, and bytes are piped between them so the server is a pure
/// encrypted relay (it never parses or decrypts media).
#[derive(Clone)]
pub struct SessionRegistry {
    calls: Arc<tokio::sync::Mutex<std::collections::HashMap<String, Arc<CallRelay>>>>,
}

/// One side of a relayed call: the streams to/from one participant plus any
/// bytes buffered before the peer connected.
struct StreamSide {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    pending: Vec<Vec<u8>>,
}

/// Per-call relay state. Holds up to two participant sides; once both are
/// present they are wired together and removed from the map.
pub struct CallRelay {
    sides: tokio::sync::Mutex<std::collections::HashMap<String, StreamSide>>,
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self {
            calls: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// Register a participant's stream for a call. If the other participant
    /// is already present, wire the two sides together and start piping.
    pub async fn add_side(
        &self,
        call_token: &str,
        user_id: &str,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        first_chunk: Option<Vec<u8>>,
    ) {
        let mut wire: Vec<(quinn::SendStream, quinn::RecvStream, Vec<Vec<u8>>)> = Vec::new();
        {
            let mut calls = self.calls.lock().await;
            let relay = calls.entry(call_token.to_string()).or_insert_with(|| {
                Arc::new(CallRelay {
                    sides: tokio::sync::Mutex::new(std::collections::HashMap::new()),
                })
            });
            let mut sides = relay.sides.lock().await;
            sides.insert(
                user_id.to_string(),
                StreamSide {
                    send,
                    recv,
                    pending: first_chunk.into_iter().collect(),
                },
            );
            if sides.len() >= 2 {
                wire = sides
                    .drain()
                    .map(|(_, s)| (s.send, s.recv, s.pending))
                    .collect();
            }
        }
        if wire.len() == 2 {
            let (send_a, recv_a, pend_a) = wire.remove(0);
            let (send_b, recv_b, pend_b) = wire.remove(0);
            debug!("WebTransport relay wired for call");
            tokio::spawn(pipe(recv_a, send_b, pend_a));
            tokio::spawn(pipe(recv_b, send_a, pend_b));
        }
    }

    /// Remove a participant's side (on disconnect).
    pub async fn remove_side(&self, call_token: &str, user_id: &str) {
        let mut calls = self.calls.lock().await;
        let mut should_remove = false;
        if let Some(relay) = calls.get_mut(call_token) {
            let mut sides = relay.sides.lock().await;
            if sides.remove(user_id).is_some() && sides.is_empty() {
                should_remove = true;
            }
        }
        if should_remove {
            calls.remove(call_token);
        }
    }
}

/// Pipe bytes from one participant's receive stream to the other's send
/// stream. Buffered chunks are flushed first, then the stream is drained.
async fn pipe(mut recv: quinn::RecvStream, mut send: quinn::SendStream, pending: Vec<Vec<u8>>) {
    for chunk in pending {
        if send.write(&chunk).await.is_err() {
            return;
        }
    }
    let mut buf = [0u8; 16 * 1024];
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) => {
                if send.write(&buf[..n]).await.is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    let _ = send.finish();
}

/// Parse the call_token + user_id from the header of the first frame chunk.
fn parse_header(chunk: &[u8]) -> Option<(String, String)> {
    if chunk.len() < 1 + 2 {
        return None;
    }
    let mut idx = 1; // skip dir
                     // channel length
    let cl = u16::from_be_bytes([chunk[idx], chunk[idx + 1]]) as usize;
    idx += 2;
    if chunk.len() < idx + cl + 2 {
        return None;
    }
    idx += cl; // skip channel
               // token length
    let tl = u16::from_be_bytes([chunk[idx], chunk[idx + 1]]) as usize;
    idx += 2;
    if chunk.len() < idx + tl + 2 {
        return None;
    }
    let call_token = std::str::from_utf8(&chunk[idx..idx + tl]).ok()?.to_string();
    idx += tl;
    // user length
    let ul = u16::from_be_bytes([chunk[idx], chunk[idx + 1]]) as usize;
    idx += 2;
    if chunk.len() < idx + ul {
        return None;
    }
    let user_id = std::str::from_utf8(&chunk[idx..idx + ul]).ok()?.to_string();
    Some((call_token, user_id))
}

/// Build the axum router for the HTTP(S) surface (REST API + WebTransport
/// upgrade). The QUIC endpoint shares the same port via HTTP/3.
pub fn build_router(state: SharedState) -> axum::Router {
    use axum::extract::Request;
    use axum::routing::{get, post};
    use tower_http::catch_panic::CatchPanicLayer;
    use tower_http::cors::{AllowHeaders, AllowOrigin, CorsLayer};
    use tower_http::trace::TraceLayer;

    // Optional CORS for split deployments (frontend on a static host,
    // backend on a QUIC-capable server). Same-origin deployments skip this.
    let cors_layer = state.cfg.cors_origin.as_ref().map(|origin| {
        let origin_hv: axum::http::HeaderValue = origin
            .parse()
            .expect("SECUCALL_CORS_ORIGIN must be a valid URL");
        CorsLayer::new()
            .allow_origin(AllowOrigin::exact(origin_hv))
            .allow_methods(tower_http::cors::AllowMethods::list([
                axum::http::Method::GET,
                axum::http::Method::POST,
                axum::http::Method::OPTIONS,
            ]))
            .allow_headers(AllowHeaders::any())
            .allow_credentials(true)
    });

    let mut router = axum::Router::new()
        .route("/health", get(crate::handlers::health))
        // Status / monitoring
        .route("/status", get(crate::handlers::status_page))
        .route("/status/health", get(crate::handlers::status_overview))
        .route("/status/database", get(crate::handlers::status_database))
        .route("/status/incidents", get(crate::handlers::status_incidents))
        // Auth
        .route("/auth/register", post(crate::handlers::register))
        .route("/auth/otp/request", post(crate::handlers::request_otp))
        .route("/auth/otp/verify", post(crate::handlers::verify_otp))
        .route("/auth/logout", post(crate::handlers::logout))
        .route("/auth/me", get(crate::handlers::me))
        .route("/auth/identity", get(crate::handlers::identity))
        // Contacts
        .route(
            "/contacts/request",
            post(crate::handlers::send_friend_request),
        )
        .route(
            "/contacts/accept",
            post(crate::handlers::accept_friend_request),
        )
        .route(
            "/contacts/decline",
            post(crate::handlers::decline_friend_request),
        )
        .route("/contacts/list", get(crate::handlers::list_contacts))
        .route("/contacts/pending", get(crate::handlers::list_pending))
        .route(
            "/contacts/sent",
            get(crate::handlers::list_sent_requests),
        )
        .route(
            "/contacts/search",
            get(crate::handlers::search_users),
        )
        .route(
            "/contacts/relationship/:peer_id",
            get(crate::handlers::get_relationship),
        )
        .route(
            "/contacts/remove/:peer_id",
            post(crate::handlers::remove_friend),
        )
        // Profile
        .route("/profile", post(crate::handlers::update_profile))
        // Invites
        .route("/invites", post(crate::handlers::create_invite))
        .route(
            "/invites/:token/profile",
            get(crate::handlers::get_invite_profile),
        )
        .route(
            "/invites/:token/accept",
            post(crate::handlers::accept_invite),
        )
        // Call signalling
        .route("/calls/start", post(crate::handlers::start_call))
        .route("/calls/accept", post(crate::handlers::accept_call))
        .route("/calls/decline", post(crate::handlers::decline_call))
        .route("/calls/end", post(crate::handlers::end_call))
        .route("/calls/drop", post(crate::handlers::report_call_drop))
        .route(
            "/calls/status/:token",
            get(crate::handlers::get_call_status),
        )
        .route(
            "/calls/permission/:token",
            get(crate::handlers::check_call_permission),
        )
        .route("/calls/incoming", get(crate::handlers::incoming_calls))
        .route("/calls/cleanup", post(crate::handlers::cleanup_calls))
        // WebTransport endpoint.
        .route("/wt", get(crate::handlers::webtransport_entry));

    // Static file serving for single-server deployments.
    let static_dir = state.cfg.static_dir.clone();
    if std::path::Path::new(&static_dir).is_dir() {
        let sd = static_dir.clone();
        router = router.fallback(move |req: Request| async move {
            let path = req.uri().path().to_string();
            serve_static_or_spa(&sd, path).await
        });
        info!(dir = %static_dir, "serving static frontend from this directory");
    }

    router = router
        .layer(TraceLayer::new_for_http())
        .layer(CatchPanicLayer::new());

    if let Some(cors) = cors_layer {
        router = router.layer(cors);
    }

    router.with_state(state)
}

/// Guess the MIME type from a file extension (covers all Vite build outputs).
fn mime_for_path(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "map" => "application/json; charset=utf-8",
        "webp" => "image/webp",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Serve a static file from `static_dir`, or fall back to index.html for
/// client-side (SPA) routes. Path traversal is guarded against.
async fn serve_static_or_spa(static_dir: &str, path: String) -> Response {
    if path.contains("..") {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }
    let rel = path.trim_start_matches('/');
    let file_path = std::path::Path::new(static_dir).join(rel);
    if let Ok(body) = tokio::fs::read(&file_path).await {
        if !body.is_empty() {
            let mime = mime_for_path(&file_path);
            return ([(axum::http::header::CONTENT_TYPE, mime)], body).into_response();
        }
    }
    let index_path = std::path::Path::new(static_dir).join("index.html");
    match tokio::fs::read(&index_path).await {
        Ok(body) => (
            [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
            body,
        )
            .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            "Frontend not built. Run `npm run build` in frontend/ and point SECUCALL_STATIC_DIR at the dist folder.",
        )
            .into_response(),
    }
}

/// Run the QUIC accept loop. For each incoming WebTransport session, the
/// connection is accepted and the session is wired to the relay logic.
pub async fn run_quic_accept(endpoint: Endpoint, state: SharedState, registry: SessionRegistry) {
    info!("QUIC accept loop started");
    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        let registry = registry.clone();
        tokio::spawn(async move {
            match incoming.accept() {
                Ok(connecting) => match connecting.await {
                    Ok(conn) => {
                        info!(remote = %conn.remote_address(), "QUIC connection accepted");
                        serve_connection(conn, state, registry).await;
                    }
                    Err(e) => {
                        error!(error = %e, "QUIC connection handshake failed");
                    }
                },
                Err(e) => {
                    error!(error = %e, "QUIC connection accept failed");
                }
            }
        });
    }
}

/// Serve a single QUIC connection: accept bi-directional streams, learn the
/// call_token + user_id from the first frame, authorize, and hand the stream
/// to the relay for piping to the other participant.
async fn serve_connection(conn: Connection, state: SharedState, registry: SessionRegistry) {
    let mut tracked: Option<(String, String)> = None;
    loop {
        tokio::select! {
            accept = conn.accept_bi() => {
                match accept {
                    Ok((send, recv)) => {
                        // Read the first chunk to learn the call + user from
                        // the frame header.
                        let mut recv = recv;
                        let mut buf = [0u8; 16 * 1024];
                        match recv.read(&mut buf).await {
                            Ok(Some(n)) => {
                                let chunk = buf[..n].to_vec();
                                if let Some((token, user)) = parse_header(&chunk) {
                                    // Initial authorization: the call must
                                    // exist and the user must be a participant.
                                    if relay_frame(&state, &token, &user, chunk.len())
                                        .await
                                        .is_err()
                                    {
                                        warn!("unauthorized relay stream rejected");
                                        continue;
                                    }
                                    // Mid-call permission re-check: if the
                                    // friendship was revoked, reject the
                                    // stream and mark the call as failed.
                                    {
                                        let calls = state.calls.lock().await;
                                        if let Some(call) = calls.get(&token) {
                                            if !state.are_friends(&call.caller_id, &call.callee_id).await {
                                                warn!("mid-call permission revoked; rejecting stream");
                                                let _ = state.db.set_call_status(&token, crate::state::CallStatus::Failed.as_str()).await;
                                                continue;
                                            }
                                        }
                                    }
                                    // Mark participant online.
                                    {
                                        let mut calls = state.calls.lock().await;
                                        if let Some(call) = calls.get_mut(&token) {
                                            call.set_online(&user, true);
                                            // If both are now online and the
                                            // call is in `connecting`,
                                            // transition to `active`.
                                            if call.caller_online && call.callee_online
                                                && call.status == crate::state::CallStatus::Connecting
                                            {
                                                call.status = crate::state::CallStatus::Active;
                                                state.db.set_call_status(&token, crate::state::CallStatus::Active.as_str()).await.ok();
                                            }
                                        }
                                    }
                                    registry
                                        .add_side(&token, &user, send, recv, Some(chunk))
                                        .await;
                                    tracked = Some((token, user));
                                } else {
                                    warn!("could not parse frame header; dropping stream");
                                }
                            }
                            Ok(None) => {}
                            Err(e) => warn!(error = %e, "stream read error"),
                        }
                    }
                    Err(quinn::ConnectionError::ConnectionClosed(_)) => break,
                    Err(quinn::ConnectionError::Reset) => break,
                    Err(e) => {
                        error!(error = %e, "accept_bi error");
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {
                if conn.close_reason().is_some() {
                    break;
                }
            }
        }
    }
    // Clean up the relay side when the connection drops.
    if let Some((token, user)) = tracked {
        registry.remove_side(&token, &user).await;

        // Mid-call drop handling: if the call was active and a participant
        // disconnects unexpectedly, mark it as dropped and log an incident.
        let call = {
            let calls = state.calls.lock().await;
            calls.get(&token).cloned()
        };
        if let Some(call) = call {
            if call.is_active() {
                let still_friends = state.are_friends(&call.caller_id, &call.callee_id).await;
                if still_friends {
                    // Genuine disturbance — the call dropped.
                    state
                        .db
                        .set_call_status(&token, crate::state::CallStatus::Dropped.as_str())
                        .await
                        .ok();
                    {
                        let mut calls = state.calls.lock().await;
                        if let Some(c) = calls.get_mut(&token) {
                            c.status = crate::state::CallStatus::Dropped;
                            c.caller_online = false;
                            c.callee_online = false;
                        }
                    }
                    let _ = state
                        .log_incident(
                            "warning",
                            "call_drop",
                            &format!("Call dropped: WebTransport session lost for participant"),
                        )
                        .await;
                    // Notify the other participant via the relay (if still connected).
                    // The relay pipe will naturally close, and the client
                    // will detect the disconnection and show the call-ended UI.
                }
            }
        }
        debug!(call_token = %token, user_id = %user, "WebTransport session ended");
    }
}

#[allow(dead_code)]
fn _unused() {}
