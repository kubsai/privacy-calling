//! Encrypted SQLite database layer.
//!
//! Persists everything that must survive a restart: user registrations,
//! identity public keys, friend relationships, pending friend requests, and
//! call metadata (who called whom, token, status, timestamps).
//!
//! Every sensitive value is encrypted at rest with AES-256-GCM via
//! [`FieldCipher`]. Lookups use non-reversible HMAC hashes so raw values are
//! never stored in plaintext. The database file is useless without the
//! `DB_ENC_KEY` master secret.
//!
//! What is NEVER stored here:
//! - call media (audio/video frames),
//! - per-call encryption keys, session keys, ratchet chains,
//! - the user's identity private key (that lives only in the HttpOnly cookie).
//!
//! Those live solely in the participants' browsers and in volatile memory
//! during a call. The server only relays sealed ciphertext.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use rusqlite::{params, Connection, OptionalExtension};
use tracing::info;

use crate::crypto::FieldCipher;
use crate::state::{CallSession, CallStatus, UserRecord};

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Sort two user ids into a canonical (a, b) pair for undirected friendships.
fn sorted_pair(a: &str, b: &str) -> (String, String) {
    if a < b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

/// Encrypted, persistent application database.
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    cipher: FieldCipher,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("cipher", &"<FieldCipher>")
            .finish()
    }
}

impl Database {
    /// Lock the underlying SQLite connection directly. Intended for tests and
    /// diagnostics that need to inspect raw (encrypted) stored values.
    pub fn raw_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }
}

impl Database {
    /// Open (creating if needed) the SQLite database and run migrations.
    pub fn open(path: &str, cipher: FieldCipher) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("open db {path}: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS users (
                 user_id TEXT PRIMARY KEY,
                 email_hmac TEXT NOT NULL UNIQUE,
                 email_enc TEXT NOT NULL,
                 email_verified INTEGER NOT NULL,
                 identity_pub_enc TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS friendships (
                 user_a TEXT NOT NULL,
                 user_b TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 PRIMARY KEY (user_a, user_b)
             );
             CREATE TABLE IF NOT EXISTS friend_requests (
                 requester_id TEXT NOT NULL,
                 recipient_id TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 PRIMARY KEY (requester_id, recipient_id)
             );
             CREATE TABLE IF NOT EXISTS calls (
                 token_hmac TEXT PRIMARY KEY,
                 token_enc TEXT NOT NULL,
                 caller_id_enc TEXT NOT NULL,
                 callee_id_enc TEXT NOT NULL,
                 status TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 ended_at INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_calls_status ON calls(status);
            CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                timestamp INTEGER NOT NULL,
                severity TEXT NOT NULL,
                type_name TEXT NOT NULL,
                message TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents(timestamp DESC);",
        )
        .map_err(|e| format!("migrations: {e}"))?;

        info!(path, "encrypted database ready");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            cipher,
        })
    }

    /// Run a synchronous closure on the SQLite connection inside a blocking
    /// task so the async runtime is never blocked by disk I/O.
    async fn with_conn<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = self.conn.clone();
        let join = tokio::task::spawn_blocking(move || {
            let mut c = conn.lock().unwrap();
            f(&mut c).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("db task panicked: {e}"))?;
        join
    }

    // ---- users ----

    /// Insert or update a user record. Sensitive fields are encrypted.
    pub async fn upsert_user(
        &self,
        user_id: &str,
        email: &str,
        identity_pub: &[u8; 32],
        verified: bool,
    ) -> Result<(), String> {
        let cipher = self.cipher.clone();
        let user_id = user_id.to_string();
        let email = email.to_string();
        let pub_bytes = identity_pub.to_vec();
        self.with_conn(move |c| {
            let email_enc = cipher.encrypt_str(&email);
            let email_hmac = cipher.lookup_hash(&email);
            let pub_enc = cipher.encrypt_str(&crate::crypto::hex_encode(&pub_bytes));
            c.execute(
                "INSERT INTO users (user_id, email_hmac, email_enc, email_verified, identity_pub_enc, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(user_id) DO UPDATE SET
                     email_enc=excluded.email_enc,
                     email_verified=excluded.email_verified,
                     identity_pub_enc=excluded.identity_pub_enc",
                params![user_id, email_hmac, email_enc, verified as i64, pub_enc, now()],
            )?;
            Ok(())
        })
        .await
    }

    /// Look up a user by email (via the HMAC lookup hash).
    pub async fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, String> {
        let cipher = self.cipher.clone();
        let hmac = cipher.lookup_hash(email);
        self.with_conn(move |c| {
            let row: Option<(String, String, i64, String, i64)> = c
                .query_row(
                    "SELECT user_id, email_enc, email_verified, identity_pub_enc, created_at
                     FROM users WHERE email_hmac=?1",
                    params![hmac],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            match row {
                Some((user_id, email_enc, verified, pub_enc, _ts)) => {
                    let email = cipher.decrypt_str(&email_enc).unwrap_or_default();
                    let identity_public = cipher
                        .decrypt_str(&pub_enc)
                        .map(|h| crate::crypto::hex_decode(&h))
                        .map(|v| {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&v);
                            arr
                        })
                        .unwrap_or([0u8; 32]);
                    Ok(Some(UserRecord {
                        user_id,
                        email,
                        email_verified: verified != 0,
                        identity_public,
                        created_at: Instant::now(),
                    }))
                }
                None => Ok(None),
            }
        })
        .await
    }

    /// Look up a user by id.
    pub async fn get_user(&self, user_id: &str) -> Result<Option<UserRecord>, String> {
        let cipher = self.cipher.clone();
        let user_id = user_id.to_string();
        self.with_conn(move |c| {
            let row: Option<(String, String, i64, String, i64)> = c
                .query_row(
                    "SELECT user_id, email_enc, email_verified, identity_pub_enc, created_at
                     FROM users WHERE user_id=?1",
                    params![user_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            match row {
                Some((user_id, email_enc, verified, pub_enc, _ts)) => {
                    let email = cipher.decrypt_str(&email_enc).unwrap_or_default();
                    let identity_public = cipher
                        .decrypt_str(&pub_enc)
                        .map(|h| crate::crypto::hex_decode(&h))
                        .map(|v| {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&v);
                            arr
                        })
                        .unwrap_or([0u8; 32]);
                    Ok(Some(UserRecord {
                        user_id,
                        email,
                        email_verified: verified != 0,
                        identity_public,
                        created_at: Instant::now(),
                    }))
                }
                None => Ok(None),
            }
        })
        .await
    }

    /// Does a user with this email already exist?
    pub async fn email_exists(&self, email: &str) -> Result<bool, String> {
        let cipher = self.cipher.clone();
        let hmac = cipher.lookup_hash(email);
        self.with_conn(move |c| {
            let count: i64 = c.query_row(
                "SELECT COUNT(*) FROM users WHERE email_hmac=?1",
                params![hmac],
                |r| r.get(0),
            )?;
            Ok(count > 0)
        })
        .await
    }

    /// Set the email_verified flag (after a valid OTP).
    pub async fn set_verified(&self, user_id: &str) -> Result<(), String> {
        let user_id = user_id.to_string();
        self.with_conn(move |c| {
            c.execute(
                "UPDATE users SET email_verified=1 WHERE user_id=?1",
                params![user_id],
            )?;
            Ok(())
        })
        .await
    }

    // ---- friendships ----

    /// Record an accepted friendship (undirected, canonical pair).
    pub async fn add_friend(&self, a: &str, b: &str) -> Result<(), String> {
        let (a, b) = sorted_pair(a, b);
        self.with_conn(move |c| {
            c.execute(
                "INSERT OR IGNORE INTO friendships (user_a, user_b, created_at) VALUES (?1, ?2, ?3)",
                params![a, b, now()],
            )?;
            Ok(())
        })
        .await
    }

    /// Are these two users accepted friends?
    pub async fn are_friends(&self, a: &str, b: &str) -> Result<bool, String> {
        let (a, b) = sorted_pair(a, b);
        self.with_conn(move |c| {
            let count: i64 = c.query_row(
                "SELECT COUNT(*) FROM friendships WHERE user_a=?1 AND user_b=?2",
                params![a, b],
                |r| r.get(0),
            )?;
            Ok(count > 0)
        })
        .await
    }

    /// List the ids of all accepted friends of `user_id`.
    pub async fn list_contacts(&self, user_id: &str) -> Result<Vec<String>, String> {
        let user_id = user_id.to_string();
        self.with_conn(move |c| {
            let mut stmt = c.prepare(
                "SELECT user_b FROM friendships WHERE user_a=?1
                 UNION
                 SELECT user_a FROM friendships WHERE user_b=?1",
            )?;
            let rows = stmt.query_map(params![user_id], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    // ---- friend requests ----

    /// Record a pending friend request (requester -> recipient).
    pub async fn add_pending_request(
        &self,
        requester: &str,
        recipient: &str,
    ) -> Result<(), String> {
        let requester = requester.to_string();
        let recipient = recipient.to_string();
        self.with_conn(move |c| {
            c.execute(
                "INSERT OR IGNORE INTO friend_requests (requester_id, recipient_id, created_at)
                 VALUES (?1, ?2, ?3)",
                params![requester, recipient, now()],
            )?;
            Ok(())
        })
        .await
    }

    /// Remove a pending request. Returns whether one existed.
    pub async fn remove_pending_request(
        &self,
        requester: &str,
        recipient: &str,
    ) -> Result<bool, String> {
        let requester = requester.to_string();
        let recipient = recipient.to_string();
        self.with_conn(move |c| {
            let n = c.execute(
                "DELETE FROM friend_requests WHERE requester_id=?1 AND recipient_id=?2",
                params![requester, recipient],
            )?;
            Ok(n > 0)
        })
        .await
    }

    /// Is there a pending request from `requester` to `recipient`?
    pub async fn has_pending_request(
        &self,
        requester: &str,
        recipient: &str,
    ) -> Result<bool, String> {
        let requester = requester.to_string();
        let recipient = recipient.to_string();
        self.with_conn(move |c| {
            let count: i64 = c.query_row(
                "SELECT COUNT(*) FROM friend_requests WHERE requester_id=?1 AND recipient_id=?2",
                params![requester, recipient],
                |r| r.get(0),
            )?;
            Ok(count > 0)
        })
        .await
    }

    /// List ids of users who have sent a pending request to `user_id`.
    pub async fn list_pending(&self, user_id: &str) -> Result<Vec<String>, String> {
        let user_id = user_id.to_string();
        self.with_conn(move |c| {
            let mut stmt =
                c.prepare("SELECT requester_id FROM friend_requests WHERE recipient_id=?1")?;
            let rows = stmt.query_map(params![user_id], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }

    // ---- calls (metadata only — never media or keys) ----

    /// Persist a new call record. Token + participant ids are encrypted;
    /// a HMAC of the token is the plaintext lookup key.
    pub async fn create_call(
        &self,
        token: &str,
        caller_id: &str,
        callee_id: &str,
    ) -> Result<(), String> {
        let cipher = self.cipher.clone();
        let token_enc = cipher.encrypt_str(token);
        let token_hmac = cipher.lookup_hash(token);
        let caller_enc = cipher.encrypt_str(caller_id);
        let callee_enc = cipher.encrypt_str(callee_id);
        self.with_conn(move |c| {
            c.execute(
                "INSERT INTO calls (token_hmac, token_enc, caller_id_enc, callee_id_enc, status, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'ringing', ?5)",
                params![token_hmac, token_enc, caller_enc, callee_enc, now()],
            )?;
            Ok(())
        })
        .await
    }

    /// Reconstruct a CallSession from a stored call record.
    /// `status_str` is the raw status column value; online flags are false
    /// on restore (they are re-set when WebTransport reconnects).
    fn row_to_call(
        cipher: &FieldCipher,
        token_enc: &str,
        caller_enc: &str,
        callee_enc: &str,
        status_str: &str,
    ) -> CallSession {
        let token = cipher.decrypt_str(token_enc).unwrap_or_default();
        let caller_id = cipher.decrypt_str(caller_enc).unwrap_or_default();
        let callee_id = cipher.decrypt_str(callee_enc).unwrap_or_default();
        let status = std::str::FromStr::from_str(status_str).unwrap_or(CallStatus::Ringing);
        CallSession {
            token,
            caller_id,
            callee_id,
            created_at: Instant::now(),
            status,
            caller_online: false,
            callee_online: false,
        }
    }

    /// Look up a call by token (via the HMAC lookup hash).
    pub async fn get_call(&self, token: &str) -> Result<Option<CallSession>, String> {
        let cipher = self.cipher.clone();
        let hmac = cipher.lookup_hash(token);
        self.with_conn(move |c| {
            let row: Option<(String, String, String, String)> = c
                .query_row(
                    "SELECT token_enc, caller_id_enc, callee_id_enc, status FROM calls WHERE token_hmac=?1",
                    params![hmac],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            match row {
                Some((token_enc, caller_enc, callee_enc, status_str)) => Ok(Some(Self::row_to_call(
                    &cipher, &token_enc, &caller_enc, &callee_enc, &status_str,
                ))),
                None => Ok(None),
            }
        })
        .await
    }

    /// Update a call's status. For terminal statuses (ended, declined,
    /// dropped, failed), also stamp `ended_at`.
    pub async fn set_call_status(&self, token: &str, status: &str) -> Result<(), String> {
        let cipher = self.cipher.clone();
        let hmac = cipher.lookup_hash(token);
        let status_owned = status.to_string();
        self.with_conn(move |c| {
            let is_terminal = matches!(
                status_owned.as_str(),
                "ended" | "declined" | "dropped" | "failed"
            );
            c.execute(
                "UPDATE calls SET status=?1, ended_at=?2 WHERE token_hmac=?3",
                params![
                    status_owned,
                    if is_terminal { Some(now()) } else { None },
                    hmac
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// Remove a call record entirely (after it ends and leaves memory).
    pub async fn delete_call(&self, token: &str) -> Result<(), String> {
        let cipher = self.cipher.clone();
        let hmac = cipher.lookup_hash(token);
        self.with_conn(move |c| {
            c.execute("DELETE FROM calls WHERE token_hmac=?1", params![hmac])?;
            Ok(())
        })
        .await
    }

    /// Check database connectivity with a trivial query.
    pub async fn ping(&self) -> Result<bool, String> {
        self.with_conn(move |c| {
            let n: i64 = c.query_row("SELECT 1", [], |r| r.get(0))?;
            Ok(n == 1)
        })
        .await
    }

    /// Count calls currently in non-terminal states (ringing + connecting + active).
    pub async fn count_active_calls(&self) -> Result<usize, String> {
        self.with_conn(move |c| {
            let n: i64 = c.query_row(
                "SELECT COUNT(*) FROM calls WHERE status IN ('ringing','connecting','active')",
                [],
                |r| r.get(0),
            )?;
            Ok(n as usize)
        })
        .await
    }

    /// Load all non-terminal calls into memory (for restoring relay state after
    /// a restart).
    pub async fn load_active_calls(&self) -> Result<Vec<CallSession>, String> {
        let cipher = self.cipher.clone();
        self.with_conn(move |c| {
            let mut stmt = c.prepare(
                "SELECT token_enc, caller_id_enc, callee_id_enc, status
                 FROM calls WHERE status IN ('ringing','connecting','active')",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (t, c1, c2, s) = r?;
                out.push(Self::row_to_call(&cipher, &t, &c1, &c2, &s));
            }
            Ok(out)
        })
        .await
    }

    /// Persist a server-side incident (for the status page).
    /// No sensitive data — only severity, type, and a sanitized message.
    pub async fn insert_incident(&self, incident: &crate::state::Incident) -> Result<(), String> {
        let id = incident.id.clone();
        let timestamp = incident.timestamp;
        let severity = incident.severity.clone();
        let type_name = incident.type_name.clone();
        let message = incident.message.clone();
        self.with_conn(move |c| {
            c.execute(
                "INSERT INTO incidents (id, timestamp, severity, type_name, message) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, timestamp, severity, type_name, message],
            )?;
            Ok(())
        })
        .await
    }

    /// List recent incidents (newest first), capped at `limit`.
    pub async fn list_incidents(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::state::Incident>, String> {
        self.with_conn(move |c| {
            let mut stmt = c.prepare(
                "SELECT id, timestamp, severity, type_name, message FROM incidents ORDER BY timestamp DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map([limit as i64], |r| {
                Ok(crate::state::Incident {
                    id: r.get(0)?,
                    timestamp: r.get(1)?,
                    severity: r.get(2)?,
                    type_name: r.get(3)?,
                    message: r.get(4)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
        .await
    }
}

// (imports live at the top of the module)
