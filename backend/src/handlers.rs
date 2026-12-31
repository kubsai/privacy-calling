//! HTTP + WebTransport handlers for the SecuCall backend.
//!
//! The backend's job is to orchestrate the *signalling* and *transport* for
//! calls — never to see or store the content.
//!
//! ## What the server handles
//!
//! - **OTP email verification** — issues a short-lived one-time code and
//!   verifies it to mark an account verified.
//! - **Session cookies** — an HttpOnly, envelope-encrypted cookie that carries
//!   the user's identity private key (see [`crate::auth`]).
//! - **Identity** — recovers the identity public key from the cookie for the
//!   client's E2EE handshake.
//! - **Contacts** — sending/accepting friend requests and listing contacts.
//! - **Call signalling** — starting a call (ringing), accepting (connecting),
//!   declining, and ending. Also authorizes callers via the persisted
//!   friendship graph and enforces **mid-call permission re-checks**.
//! - **Status** — live server/database/incident monitoring for the status page.
//! - **WebTransport relay** — connects the two call participants and pipes
//!   sealed frames between them as a pure byte relay.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::auth::{self, SessionClaims};
use crate::state::{CallSession, CallStatus, SharedState};

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// API error type that converts to an axum response.
pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

pub fn err(status: StatusCode, msg: &str) -> ApiError {
    ApiError(status, msg.to_string())
}

pub type ApiResult<T> = Result<T, ApiError>;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Current user id from the HttpOnly session cookie.
pub(crate) fn current_user(state: &SharedState, jar: &CookieJar) -> Option<String> {
    let claims = auth::parse_session_cookie(&state.cfg, jar)?;
    Some(claims.user_id)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Build a session cookie for a user with a given identity keypair.
fn session_cookie(
    state: &SharedState,
    user_id: &str,
    email: &str,
    public: [u8; 32],
    secret_enc: String,
) -> Option<axum::http::HeaderValue> {
    let claims = SessionClaims {
        user_id: user_id.to_string(),
        email: email.to_string(),
        identity_pub: crate::crypto::hex_encode(&public),
        identity_secret_enc: secret_enc,
        exp: now_secs() + state.cfg.session_ttl_secs,
    };
    let cookie = auth::build_session_cookie(&state.cfg, &claims);
    cookie.to_string().parse::<axum::http::HeaderValue>().ok()
}

// ---------------------------------------------------------------------------
// Health / status
// ---------------------------------------------------------------------------

/// Live server status (no sensitive data).
pub async fn status_overview(State(state): State<SharedState>) -> ApiResult<impl IntoResponse> {
    let db_ok = state.db.ping().await.unwrap_or(false);
    let active_calls = state.db.count_active_calls().await.unwrap_or(0);
    let uptime_secs = state.start_time.elapsed().as_secs();
    let incident_count = state.incidents.lock().await.len();

    Ok(Json(serde_json::json!({
        "server": "up",
        "uptime_seconds": uptime_secs,
        "database": if db_ok { "up" } else { "down" },
        "active_calls": active_calls,
        "recent_incidents": incident_count,
        "timestamp": crate::db::now(),
    })))
}

/// Database live status — checks connectivity with a trivial query.
pub async fn status_database(State(state): State<SharedState>) -> ApiResult<impl IntoResponse> {
    match state.db.ping().await {
        Ok(true) => Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "database": "up",
                "timestamp": crate::db::now(),
            })),
        )),
        _ => {
            let _ = state
                .log_incident("error", "database", "Database ping failed")
                .await;
            Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "database": "down",
                    "timestamp": crate::db::now(),
                })),
            ))
        }
    }
}

/// Recent incidents / issues (auto-created by the server, no sensitive data).
pub async fn status_incidents(
    State(state): State<SharedState>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<impl IntoResponse> {
    let limit: usize = q
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(50)
        .min(200);

    let mem = state.list_incidents(limit).await;
    if mem.len() >= limit {
        return Ok(Json(
            serde_json::json!({ "incidents": mem, "count": mem.len() }),
        ));
    }

    let db_incidents = state.db.list_incidents(limit).await.unwrap_or_default();
    Ok(Json(
        serde_json::json!({ "incidents": db_incidents, "count": db_incidents.len() }),
    ))
}

/// Combined status (all three signals on one page).
pub async fn status_page(State(state): State<SharedState>) -> ApiResult<impl IntoResponse> {
    let db_ok = state.db.ping().await.unwrap_or(false);
    let active_calls = state.db.count_active_calls().await.unwrap_or(0);
    let uptime_secs = state.start_time.elapsed().as_secs();
    let incidents = state.list_incidents(20).await;
    let overall = if !db_ok { "degraded" } else { "operational" };
    Ok(Json(serde_json::json!({
        "overall": overall,
        "timestamp": crate::db::now(),
        "uptime_seconds": uptime_secs,
        "server": { "status": "up", "uptime_seconds": uptime_secs },
        "database": { "status": if db_ok { "up" } else { "down" } },
        "calls": { "active": active_calls },
        "incidents": incidents,
    })))
}

// ---------------------------------------------------------------------------
// Auth / OTP
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct OtpRequest {
    pub email: String,
}

#[derive(Deserialize)]
pub struct VerifyRequest {
    pub email: String,
    pub code: String,
}

#[derive(Serialize)]
pub struct IdentityResponse {
    pub public: String,
    pub private: String,
}

/// Issue an OTP and (in development) return it in the response.
pub async fn request_otp(
    State(state): State<SharedState>,
    Json(req): Json<OtpRequest>,
) -> ApiResult<impl IntoResponse> {
    let email = req.email.trim().to_lowercase();

    let code = state.otp.generate(&email, Some(email.clone()));
    let subject = "Your SecuCall verification code";
    let body = format!(
        "Your SecuCall verification code is: {code}\n\nIt expires in {} seconds.",
        state.cfg.otp_ttl_secs
    );

    match auth::send_email(&state.cfg, &email, subject, &body).await {
        Ok(()) => info!(recipient = %email, "OTP email sent"),
        Err(e) => {
            warn!(recipient = %email, error = %e, "OTP email delivery failed");
            return Err(err(
                StatusCode::BAD_GATEWAY,
                "Failed to send verification email",
            ));
        }
    }

    Ok(Json(serde_json::json!({
        "status": "sent",
        "email": email,
        "dev_code": code,
        "message": "Verification code issued",
    })))
}

/// Verify an OTP and mark the account verified + set the session cookie.
pub async fn verify_otp(
    State(state): State<SharedState>,
    Json(req): Json<VerifyRequest>,
) -> ApiResult<impl IntoResponse> {
    let email = req.email.trim().to_lowercase();
    let user_id = auth::user_id_from_email(&email);

    if !state.otp.verify(&email, &req.code) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid or expired code"));
    }

    // Generate a single identity keypair — used for both the DB record and
    // the session cookie so they stay consistent.
    let (_secret, public, secret_enc) = auth::new_identity_for_cookie(&state.cfg);

    state
        .db
        .upsert_user(&user_id, &email, &public, true)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?;

    let cookie_hv = match session_cookie(&state, &user_id, &email, public, secret_enc) {
        Some(hv) => hv,
        None => return Err(err(StatusCode::INTERNAL_SERVER_ERROR, "cookie error")),
    };

    let mut headers = HeaderMap::new();
    headers.insert(axum::http::header::SET_COOKIE, cookie_hv);

    Ok((
        headers,
        Json(serde_json::json!({ "status": "verified", "user_id": user_id })),
    ))
}

/// Return the identity keypair (public + private) from the session cookie.
///
/// The private key is recovered server-side from the envelope-encrypted
/// HttpOnly cookie and returned to the authenticated, same-origin session
/// so the browser can use it for the Layer-2 ratchet. The key never touches
/// the database — it lives only in the cookie and the authenticated session.
pub async fn identity(
    State(state): State<SharedState>,
    jar: CookieJar,
) -> ApiResult<impl IntoResponse> {
    let claims = auth::parse_session_cookie(&state.cfg, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    // Verify the user is verified.
    state
        .get_verified_user(&claims.user_id)
        .await
        .ok_or_else(|| err(StatusCode::FORBIDDEN, "User not verified"))?;

    // Recover the identity keypair from the cookie.
    let (private_key, public_key) =
        auth::identity_keypair(&state.cfg, &claims).ok_or_else(|| {
            err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "identity recovery failed",
            )
        })?;

    Ok(Json(IdentityResponse {
        public: crate::crypto::hex_encode(&public_key),
        private: crate::crypto::hex_encode(&private_key),
    }))
}

// ---------------------------------------------------------------------------
// Contacts / friendships
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct SendRequestBody {
    pub email: String,
}

/// Send a friend request to the given email.
pub async fn send_friend_request(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<SendRequestBody>,
) -> ApiResult<impl IntoResponse> {
    let sender = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    let recipient = state
        .db
        .get_user_by_email(body.email.trim())
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "No user with that email"))?;

    if recipient.user_id == sender {
        return Err(err(StatusCode::BAD_REQUEST, "Cannot friend yourself"));
    }

    state
        .db
        .add_pending_request(&sender, &recipient.user_id)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?;

    Ok(Json(serde_json::json!({ "status": "sent" })))
}

/// Accept a pending friend request from `requester_id`.
pub async fn accept_friend_request(
    State(state): State<SharedState>,
    jar: CookieJar,
    Path(requester_id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let me = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    if !state
        .db
        .has_pending_request(&requester_id, &me)
        .await
        .unwrap_or(false)
    {
        return Err(err(StatusCode::NOT_FOUND, "No such pending request"));
    }
    state
        .db
        .remove_pending_request(&requester_id, &me)
        .await
        .unwrap_or(false);
    state
        .db
        .add_friend(&me, &requester_id)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?;

    Ok(Json(serde_json::json!({ "status": "accepted" })))
}

/// List pending friend requests for the current user.
pub async fn list_pending(
    State(state): State<SharedState>,
    jar: CookieJar,
) -> ApiResult<impl IntoResponse> {
    let me = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;
    let ids = state
        .db
        .list_pending(&me)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?;
    let mut items = Vec::new();
    for uid in ids {
        if let Some(u) = state.db.get_user(&uid).await.ok().flatten() {
            items.push(serde_json::json!({
                "user_id": u.user_id,
                "email": u.email,
            }));
        }
    }
    Ok(Json(serde_json::json!({ "pending": items })))
}

/// List the current user's contacts (accepted friends).
pub async fn list_contacts(
    State(state): State<SharedState>,
    jar: CookieJar,
) -> ApiResult<impl IntoResponse> {
    let me = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;
    let ids = state
        .db
        .list_contacts(&me)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?;

    let mut items = Vec::new();
    for uid in ids {
        if let Some(u) = state.db.get_user(&uid).await.ok().flatten() {
            items.push(serde_json::json!({
                "user_id": u.user_id,
                "email": u.email,
            }));
        }
    }
    Ok(Json(serde_json::json!({ "contacts": items })))
}

// ---------------------------------------------------------------------------
// Call signalling
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct StartCallBody {
    pub callee_id: String,
}

#[derive(Serialize)]
pub struct StartCallResponse {
    pub token: String,
    pub callee_id: String,
}

/// Start a call: caller initiates, call enters `ringing` state.
///
/// Permission check: caller and callee must be accepted friends.
pub async fn start_call(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<StartCallBody>,
) -> ApiResult<impl IntoResponse> {
    let caller_id = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    // Permission check: must be accepted friends.
    if !state.can_call(&caller_id, &body.callee_id).await {
        let _ = state
            .log_incident("warning", "call_permission", "Call rejected: not friends")
            .await;
        return Err(err(
            StatusCode::FORBIDDEN,
            "You can only call your contacts",
        ));
    }

    // Enforce the concurrent-call cap (0 = unlimited).
    if state.max_calls > 0 {
        let active = state.db.count_active_calls().await.unwrap_or(0);
        if active >= state.max_calls {
            return Err(err(
                StatusCode::TOO_MANY_REQUESTS,
                "Server is at its call capacity",
            ));
        }
    }

    let token = auth::new_call_token();
    state
        .db
        .create_call(&token, &caller_id, &body.callee_id)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?;

    let mut calls = state.calls.lock().await;
    calls.insert(
        token.clone(),
        CallSession::new(token.clone(), caller_id.clone(), body.callee_id.clone()),
    );

    Ok(Json(StartCallResponse {
        token: token.clone(),
        callee_id: body.callee_id.clone(),
    }))
}

/// Get the current state of a call (for caller polling / callee ringing UI).
pub async fn get_call_status(
    State(state): State<SharedState>,
    jar: CookieJar,
    Path(token): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let user_id = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    let call = {
        let calls = state.calls.lock().await;
        calls.get(&token).cloned()
    };
    let call = match call {
        Some(c) => c,
        None => state
            .db
            .get_call(&token)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "Call not found"))?,
    };

    if !call.is_participant(&user_id) {
        return Err(err(StatusCode::FORBIDDEN, "Not a participant of this call"));
    }

    Ok(Json(serde_json::json!({
        "token": call.token,
        "caller_id": call.caller_id,
        "callee_id": call.callee_id,
        "status": call.status.as_str(),
        "caller_online": call.caller_online,
        "callee_online": call.callee_online,
        "elapsed_seconds": call.created_at.elapsed().as_secs(),
    })))
}

#[derive(Deserialize)]
pub struct CallActionBody {
    pub token: String,
}

/// Callee accepts a ringing call → status transitions to `connecting`.
///
/// Re-checks permission: caller and callee must still be friends.
pub async fn accept_call(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<CallActionBody>,
) -> ApiResult<impl IntoResponse> {
    let user_id = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    let call = {
        let calls = state.calls.lock().await;
        calls.get(&body.token).cloned()
    };
    let call = match call {
        Some(c) => c,
        None => state
            .db
            .get_call(&body.token)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "Call not found"))?,
    };

    if !call.is_callee(&user_id) {
        return Err(err(StatusCode::FORBIDDEN, "Only the callee can accept"));
    }
    if !call.can_accept() {
        return Err(err(StatusCode::BAD_REQUEST, "Call is not ringing"));
    }

    // Mid-call permission re-check: must still be friends.
    if !state.are_friends(&call.caller_id, &call.callee_id).await {
        state
            .db
            .set_call_status(&body.token, CallStatus::Failed.as_str())
            .await
            .ok();
        let _ = state
            .log_incident(
                "warning",
                "call_permission",
                "Call failed: friendship revoked before accept",
            )
            .await;
        return Err(err(StatusCode::FORBIDDEN, "Permission revoked"));
    }

    state
        .db
        .set_call_status(&body.token, CallStatus::Connecting.as_str())
        .await
        .ok();
    {
        let mut calls = state.calls.lock().await;
        if let Some(c) = calls.get_mut(&body.token) {
            c.status = CallStatus::Connecting;
            c.set_online(&user_id, true);
        }
    }

    Ok(Json(
        serde_json::json!({ "status": "connecting", "token": body.token }),
    ))
}

/// Callee declines a ringing call → status `declined`.
pub async fn decline_call(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<CallActionBody>,
) -> ApiResult<impl IntoResponse> {
    let user_id = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    let call = {
        let calls = state.calls.lock().await;
        calls.get(&body.token).cloned()
    };
    let call = match call {
        Some(c) => c,
        None => state
            .db
            .get_call(&body.token)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "Call not found"))?,
    };

    if !call.is_callee(&user_id) {
        return Err(err(StatusCode::FORBIDDEN, "Only the callee can decline"));
    }
    if !call.can_accept() {
        return Err(err(StatusCode::BAD_REQUEST, "Call is not ringing"));
    }

    state
        .db
        .set_call_status(&body.token, CallStatus::Declined.as_str())
        .await
        .ok();
    {
        let mut calls = state.calls.lock().await;
        if let Some(c) = calls.get_mut(&body.token) {
            c.status = CallStatus::Declined;
        }
    }

    Ok(Json(
        serde_json::json!({ "status": "declined", "token": body.token }),
    ))
}

/// End an active call (either participant hangs up) → status `ended`.
pub async fn end_call(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<CallActionBody>,
) -> ApiResult<impl IntoResponse> {
    let user_id = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    let call = {
        let calls = state.calls.lock().await;
        calls.get(&body.token).cloned()
    };
    let call = match call {
        Some(c) => c,
        None => state
            .db
            .get_call(&body.token)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "Call not found"))?,
    };

    if !call.is_participant(&user_id) {
        return Err(err(StatusCode::FORBIDDEN, "Not a participant"));
    }

    {
        let mut calls = state.calls.lock().await;
        if let Some(c) = calls.get_mut(&body.token) {
            c.status = CallStatus::Ended;
            c.set_online(&user_id, false);
            c.set_online(
                if call.is_caller(&user_id) {
                    &call.callee_id
                } else {
                    &call.caller_id
                },
                false,
            );
        }
    }
    state
        .db
        .set_call_status(&body.token, CallStatus::Ended.as_str())
        .await
        .ok();

    Ok(Json(
        serde_json::json!({ "status": "ended", "token": body.token }),
    ))
}

/// Notify the server that a call dropped (network disturbance).
///
/// Either participant can report this. The call status becomes `dropped`
/// and a server-side incident is logged (no sensitive data).
pub async fn report_call_drop(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<CallActionBody>,
) -> ApiResult<impl IntoResponse> {
    let user_id = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    let call = {
        let calls = state.calls.lock().await;
        calls.get(&body.token).cloned()
    };
    let call = match call {
        Some(c) => c,
        None => state
            .db
            .get_call(&body.token)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "Call not found"))?,
    };

    if !call.is_participant(&user_id) {
        return Err(err(StatusCode::FORBIDDEN, "Not a participant"));
    }

    if !call.is_active() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Call is already in a terminal state",
        ));
    }

    {
        let mut calls = state.calls.lock().await;
        if let Some(c) = calls.get_mut(&body.token) {
            c.status = CallStatus::Dropped;
            c.caller_online = false;
            c.callee_online = false;
        }
    }
    state
        .db
        .set_call_status(&body.token, CallStatus::Dropped.as_str())
        .await
        .ok();
    let _ = state
        .log_incident(
            "warning",
            "call_drop",
            "Call dropped: client reported disturbance",
        )
        .await;

    Ok(Json(
        serde_json::json!({ "status": "dropped", "token": body.token }),
    ))
}

/// Mid-call permission re-check. Both participants can call this while a
/// call is active. If the friendship was revoked, the call is force-ended
/// with a `failed` status and an incident is logged.
pub async fn check_call_permission(
    State(state): State<SharedState>,
    jar: CookieJar,
    Path(token): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let user_id = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    let call = {
        let calls = state.calls.lock().await;
        calls.get(&token).cloned()
    };
    let call = match call {
        Some(c) => c,
        None => state
            .db
            .get_call(&token)
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "Call not found"))?,
    };

    if !call.is_participant(&user_id) {
        return Err(err(StatusCode::FORBIDDEN, "Not a participant"));
    }

    let still_friends = state.are_friends(&call.caller_id, &call.callee_id).await;
    if !still_friends && call.is_active() {
        state
            .db
            .set_call_status(&token, CallStatus::Failed.as_str())
            .await
            .ok();
        {
            let mut calls = state.calls.lock().await;
            if let Some(c) = calls.get_mut(&token) {
                c.status = CallStatus::Failed;
                c.caller_online = false;
                c.callee_online = false;
            }
        }
        let _ = state
            .log_incident(
                "warning",
                "call_permission",
                "Call force-ended: permission revoked mid-call",
            )
            .await;
        return Ok(Json(serde_json::json!({
            "token": token,
            "permission": "revoked",
            "call_status": "failed",
        })));
    }

    Ok(Json(serde_json::json!({
        "token": token,
        "permission": if still_friends { "granted" } else { "revoked" },
        "call_status": call.status.as_str(),
    })))
}

/// List incoming calls (ringing) for the current user.
///
/// Used by the callee to detect incoming calls and show the Accept/Decline
/// UI. Returns only non-sensitive metadata: token, caller id, status.
pub async fn incoming_calls(
    State(state): State<SharedState>,
    jar: CookieJar,
) -> ApiResult<impl IntoResponse> {
    let me = current_user(&state, &jar)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Not authenticated"))?;

    let mut incoming: Vec<serde_json::Value> = Vec::new();

    {
        let calls = state.calls.lock().await;
        for c in calls.values() {
            if c.is_callee(&me) && c.can_accept() {
                incoming.push(serde_json::json!({
                    "token": c.token,
                    "caller_id": c.caller_id,
                    "status": c.status.as_str(),
                }));
            }
        }
    }

    if let Ok(db_calls) = state.db.load_active_calls().await {
        for c in db_calls {
            if c.is_callee(&me) && c.can_accept() {
                if !incoming
                    .iter()
                    .any(|v| v["token"].as_str() == Some(c.token.as_str()))
                {
                    incoming.push(serde_json::json!({
                        "token": c.token,
                        "caller_id": c.caller_id,
                        "status": c.status.as_str(),
                    }));
                }
            }
        }
    }

    Ok(Json(serde_json::json!({ "incoming": incoming })))
}

/// Clean up ended calls (housekeeping — removes terminal calls from memory
/// and from the DB).
pub async fn cleanup_calls(State(state): State<SharedState>) -> ApiResult<impl IntoResponse> {
    let mut calls = state.calls.lock().await;
    let ended_tokens: Vec<String> = calls
        .iter()
        .filter(|(_, c)| !c.is_active())
        .map(|(t, _)| t.clone())
        .collect();

    let removed = ended_tokens.len();
    for t in &ended_tokens {
        calls.remove(t);
    }
    drop(calls);

    for t in &ended_tokens {
        state.db.delete_call(t).await.ok();
    }

    Ok(Json(serde_json::json!({ "cleaned": removed })))
}

// ---------------------------------------------------------------------------
// Health / auth helpers (existing endpoints)
// ---------------------------------------------------------------------------

/// Simple liveness probe.
pub async fn health() -> ApiResult<impl IntoResponse> {
    Ok(Json(serde_json::json!({ "status": "ok" })))
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub email: String,
}

/// Register a new user (creates the row, issues OTP for verification).
pub async fn register(
    State(state): State<SharedState>,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<impl IntoResponse> {
    let email = req.email.trim().to_lowercase();
    let user_id = auth::user_id_from_email(&email);

    state
        .db
        .upsert_user(&user_id, &email, &[0u8; 32], false)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db error: {e}")))?;

    let code = state.otp.generate(&email, Some(email.clone()));
    let subject = "Your SecuCall verification code";
    let body = format!(
        "Your SecuCall verification code is: {code}\n\nIt expires in {} seconds.",
        state.cfg.otp_ttl_secs
    );

    match auth::send_email(&state.cfg, &email, subject, &body).await {
        Ok(()) => info!(recipient = %email, "registration OTP email sent"),
        Err(e) => {
            warn!(recipient = %email, error = %e, "registration OTP email delivery failed");
            return Err(err(
                StatusCode::BAD_GATEWAY,
                "Failed to send verification email",
            ));
        }
    }

    Ok(Json(serde_json::json!({
        "status": "registered",
        "user_id": user_id,
        "dev_code": code,
        "message": "Verification code sent",
    })))
}

/// Log out: clear the session cookie.
pub async fn logout() -> ApiResult<impl IntoResponse> {
    let mut headers = HeaderMap::new();
    if let Ok(hv) = "secucall_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
        .parse::<axum::http::HeaderValue>()
    {
        headers.insert(axum::http::header::SET_COOKIE, hv);
    }
    Ok((headers, Json(serde_json::json!({ "status": "logged_out" }))))
}

/// Return the current user's basic info.
pub async fn me(State(state): State<SharedState>, jar: CookieJar) -> ApiResult<impl IntoResponse> {
    match current_user(&state, &jar) {
        Some(uid) => match state.get_verified_user(&uid).await {
            Some(rec) => Ok(Json(serde_json::json!({
                "user_id": rec.user_id,
                "email": rec.email,
                "verified": rec.email_verified,
            }))),
            None => Err(err(StatusCode::FORBIDDEN, "User not verified")),
        },
        None => Err(err(StatusCode::UNAUTHORIZED, "Not authenticated")),
    }
}

// ---------------------------------------------------------------------------
// WebTransport
// ---------------------------------------------------------------------------

/// WebTransport ingress. The actual WebTransport relay is handled by the
/// QUIC accept loop (`run_quic_accept` → `serve_connection`), which accepts
/// bidirectional streams on the QUIC connection. This HTTP route is a
/// lightweight informational endpoint.
pub async fn webtransport_entry() -> ApiResult<impl IntoResponse> {
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "endpoint": "/wt",
            "protocol": "WebTransport over QUIC",
            "note": "WebTransport sessions are handled via the QUIC endpoint."
        })),
    ))
}
