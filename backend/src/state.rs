//! Shared application state.
//!
//! Persistent data (users, identity public keys, friendships, pending friend
//! requests, call metadata, incidents) lives in the encrypted [`Database`].
//! The only thing kept purely in memory is the set of *live* call sessions,
//! used as a hot cache for the WebTransport relay — every call is also
//! written through to the database so it survives a restart and can be
//! authorized against the real, accepted-friend relationship.
//!
//! Call media and per-call encryption keys are never stored anywhere on the
//! server: they live only in the participants' browsers. The server relays
//! sealed ciphertext and holds no keys.
//!
//! A bounded in-memory incident log captures server-side errors automatically
//! so the status page can show them without exposing sensitive data.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Mutex;

use crate::auth::OtpStore;
use crate::config::Config;
use crate::db::Database;

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub user_id: String,
    pub email: String,
    pub email_verified: bool,
    pub identity_public: [u8; 32],
    /// The identity private key is envelope-encrypted into the user's cookie
    /// and is NEVER stored in the database or in this struct.
    pub display_name: String,
    pub avatar_color: String,
    pub created_at: Instant,
}

#[derive(Debug, Clone)]
pub struct ContactLink {
    /// The two user_ids that are friends (accepted request).
    pub a: String,
    pub b: String,
}

/// Call lifecycle status.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallStatus {
    /// Caller initiated, waiting for callee to accept.
    Ringing,
    /// Callee accepted; WebTransport session is being established.
    Connecting,
    /// WebTransport established, media flowing.
    Active,
    /// Normal end (either side hung up).
    Ended,
    /// Callee declined the incoming call.
    Declined,
    /// Connection dropped unexpectedly (network error, disconnect).
    Dropped,
    /// Call failed (permission denied, timeout, etc.).
    Failed,
}

impl CallStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CallStatus::Ringing => "ringing",
            CallStatus::Connecting => "connecting",
            CallStatus::Active => "active",
            CallStatus::Ended => "ended",
            CallStatus::Declined => "declined",
            CallStatus::Dropped => "dropped",
            CallStatus::Failed => "failed",
        }
    }
}

impl std::fmt::Display for CallStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for CallStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ringing" => Ok(CallStatus::Ringing),
            "connecting" => Ok(CallStatus::Connecting),
            "active" => Ok(CallStatus::Active),
            "ended" => Ok(CallStatus::Ended),
            "declined" => Ok(CallStatus::Declined),
            "dropped" => Ok(CallStatus::Dropped),
            "failed" => Ok(CallStatus::Failed),
            _ => Err(format!("unknown call status: {s}")),
        }
    }
}

/// A live call. The server holds only metadata — it never sees keys or media.
#[derive(Debug, Clone)]
pub struct CallSession {
    pub token: String,
    pub caller_id: String,
    pub callee_id: String,
    pub created_at: Instant,
    pub status: CallStatus,
    /// Whether the caller's WebTransport session is currently connected.
    pub caller_online: bool,
    /// Whether the callee's WebTransport session is currently connected.
    pub callee_online: bool,
}

impl CallSession {
    pub fn new(token: String, caller_id: String, callee_id: String) -> Self {
        Self {
            token,
            caller_id,
            callee_id,
            created_at: Instant::now(),
            status: CallStatus::Ringing,
            caller_online: false,
            callee_online: false,
        }
    }

    pub fn is_participant(&self, user_id: &str) -> bool {
        user_id == self.caller_id || user_id == self.callee_id
    }

    pub fn is_callee(&self, user_id: &str) -> bool {
        user_id == self.callee_id
    }

    pub fn is_caller(&self, user_id: &str) -> bool {
        user_id == self.caller_id
    }

    /// Is the call in a state where it can still be accepted?
    pub fn can_accept(&self) -> bool {
        matches!(self.status, CallStatus::Ringing)
    }

    /// Is the call still active (not ended/declined/dropped)?
    pub fn is_active(&self) -> bool {
        matches!(
            self.status,
            CallStatus::Ringing | CallStatus::Connecting | CallStatus::Active
        )
    }

    pub fn set_online(&mut self, user_id: &str, online: bool) {
        if self.is_caller(user_id) {
            self.caller_online = online;
        } else if self.is_callee(user_id) {
            self.callee_online = online;
        }
    }
}

/// A server-side incident, automatically logged for the status page.
/// Contains NO sensitive data — no user IDs, emails, call tokens, or media.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Incident {
    pub id: String,
    pub timestamp: i64,
    pub severity: String, // "info" | "warning" | "error"
    pub type_name: String,
    pub message: String,
}

#[derive(Debug)]
pub struct AppState {
    pub cfg: Config,
    pub db: Database,
    pub otp: OtpStore,
    /// call_token -> CallSession (hot relay cache, mirrored to the DB).
    pub calls: Mutex<HashMap<String, CallSession>>,
    /// Optional cap on concurrent calls (0 = unlimited).
    pub max_calls: usize,
    /// Bounded in-memory incident log (most recent first, capped at 200).
    pub incidents: Mutex<VecDeque<Incident>>,
    /// Server start time (for uptime reporting).
    pub start_time: Instant,
}

impl AppState {
    /// Build the application state. `db` must already be open (see
    /// [`Database::open`]); callers that need to fail fast on a bad database
    /// path do so before constructing the state.
    pub fn new(cfg: Config, db: Database) -> Self {
        let max_calls = cfg.max_calls;
        Self {
            otp: OtpStore::new(cfg.otp_ttl_secs),
            cfg,
            db,
            calls: Mutex::new(HashMap::new()),
            max_calls,
            incidents: Mutex::new(VecDeque::new()),
            start_time: Instant::now(),
        }
    }

    /// Log an incident (automatically captured, no sensitive data).
    /// The most recent 200 incidents are kept in memory; they are also
    /// persisted to the database for durability across restarts.
    pub async fn log_incident(&self, severity: &str, type_name: &str, message: &str) {
        let incident = Incident {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: crate::db::now(),
            severity: severity.to_string(),
            type_name: type_name.to_string(),
            message: message.to_string(),
        };
        {
            let mut log = self.incidents.lock().await;
            log.push_front(incident.clone());
            while log.len() > 200 {
                log.pop_back();
            }
        }
        // Persist to DB (best-effort — if this fails, the in-memory log still has it).
        let _ = self.db.insert_incident(&incident).await;
        tracing::warn!(
            severity = %incident.severity,
            type = %incident.type_name,
            message = %incident.message,
            "incident logged"
        );
    }

    /// Get recent incidents (for the status page).
    pub async fn list_incidents(&self, limit: usize) -> Vec<Incident> {
        let log = self.incidents.lock().await;
        log.iter().take(limit).cloned().collect()
    }

    /// Restore any non-ended calls from the database into the in-memory relay
    /// cache. Called once at startup so a restart mid-call does not drop the
    /// session (the token is still held by both participants).
    pub async fn restore_calls(&self) -> Result<(), String> {
        let active = self.db.load_active_calls().await?;
        let mut calls = self.calls.lock().await;
        for call in active {
            calls.insert(call.token.clone(), call);
        }
        Ok(())
    }

    /// Are these two users accepted friends? (persisted, encrypted)
    pub async fn are_friends(&self, a: &str, b: &str) -> bool {
        if a == b {
            return false;
        }
        self.db.are_friends(a, b).await.unwrap_or(false)
    }

    /// Can `actor` initiate a call with `peer`? (must be accepted friends)
    pub async fn can_call(&self, actor: &str, peer: &str) -> bool {
        self.are_friends(actor, peer).await
    }

    /// Verify the user exists and is email-verified.
    pub async fn get_verified_user(&self, user_id: &str) -> Option<UserRecord> {
        match self.db.get_user(user_id).await.ok().flatten() {
            Some(u) if u.email_verified => Some(u),
            _ => None,
        }
    }
}

/// Wrapper for handlers.
pub type SharedState = Arc<AppState>;
