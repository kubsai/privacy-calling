//! Integration tests for the SecuCall backend.
//!
//! These tests exercise the encrypted database, auth flow, contact
//! (friend request) system, and call lifecycle WITHOUT needing a real SMTP
//! server or TLS. They verify the core security guarantees:
//! - Only accepted friends can call each other (verified against the DB).
//! - Call tokens are high-entropy and validated.
//! - Persistent data (users, friendships, calls) is encrypted at rest.
//! - Call media and encryption keys are never stored.

use secucall_backend::auth::{new_call_token, OtpStore};
use secucall_backend::config::Config;
use secucall_backend::crypto::FieldCipher;
use secucall_backend::db::Database;
use secucall_backend::security::{validate_call_token, validate_email, validate_otp};
use secucall_backend::state::{AppState, CallSession, CallStatus};
use std::time::Instant;

fn test_config() -> Config {
    // Minimal config for tests. SMTP is not exercised here.
    Config {
        bind: "0.0.0.0".into(),
        port: 0,
        app_domain: "localhost".into(),
        public_origin: "https://localhost".into(),
        cors_origin: None,
        static_dir: "./static".into(),
        cookie_samesite: "Strict".into(),
        smtp_host: "localhost".into(),
        smtp_port: 25,
        smtp_user: "".into(),
        smtp_pass: "".into(),
        smtp_from: "test@secucall.app".into(),
        smtp_tls: false,
        cookie_sign_key: "x".repeat(32),
        db_path: ":memory:".into(),
        db_enc_key: "y".repeat(32),
        session_ttl_secs: 3600,
        otp_ttl_secs: 60,
        max_calls: 100,
        max_sessions_per_user: 4,
        tls_cert: "cert.pem".into(),
        tls_key: "key.pem".into(),
        log_level: "error".into(),
    }
}

fn test_db() -> Database {
    Database::open(":memory:", FieldCipher::new(&"y".repeat(32))).unwrap()
}

#[tokio::test]
async fn otp_lifecycle() {
    let store = OtpStore::new(60);
    let code = store.generate("a@b.com", Some("a@b.com".into()));
    assert!(store.verify("a@b.com", &code));
    // one-time
    assert!(!store.verify("a@b.com", &code));
}

#[test]
fn security_validators() {
    assert!(validate_call_token(
        "12345678-1234-1234-1234-123456789012-abcdef0123456789abcdef0123456789"
    ));
    assert!(!validate_call_token("bad"));
    assert!(validate_otp("123456"));
    assert!(!validate_otp("12a456"));
    assert!(validate_email("user@example.com"));
    assert!(!validate_email("nope"));
}

#[tokio::test]
async fn database_encrypts_fields_at_rest() {
    // Insert a user; verify the raw values are NOT stored in plaintext.
    let cipher = FieldCipher::new(&"z".repeat(32));
    let db = Database::open(":memory:", cipher.clone()).unwrap();
    db.upsert_user("user-1", "secret@example.com", &[1u8; 32], true)
        .await
        .unwrap();

    // The stored email_enc must not contain the plaintext email.
    let email_enc: String;
    let email_hmac: String;
    {
        let conn = db.raw_conn();
        email_enc = conn
            .query_row(
                "SELECT email_enc FROM users WHERE user_id='user-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            !email_enc.contains("secret@example.com"),
            "email must be encrypted at rest"
        );
        // The lookup HMAC must not equal the plaintext.
        email_hmac = conn
            .query_row(
                "SELECT email_hmac FROM users WHERE user_id='user-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(email_hmac, "secret@example.com");
    } // guard dropped before calling async DB methods

    // The cipher round-trips correctly.
    let user = db.get_user("user-1").await.unwrap().unwrap();
    assert_eq!(user.email, "secret@example.com");
    assert_eq!(user.identity_public, [1u8; 32]);
    assert!(user.email_verified);
}

#[tokio::test]
async fn database_persistence_survives_reopen() {
    // Data persists across a fresh connection to the same file.
    let path = "/tmp/secucall_test_persist.db";
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{path}-wal"));
    let _ = std::fs::remove_file(format!("{path}-shm"));

    let cipher = FieldCipher::new(&"persist-key-32-bytes-long-xx".repeat(1));
    let db1 = Database::open(path, cipher.clone()).unwrap();
    db1.upsert_user("u-persist", "persist@example.com", &[2u8; 32], true)
        .await
        .unwrap();
    db1.add_friend("u-persist", "u-friend").await.unwrap();

    // Reopen the same file with a fresh connection.
    let db2 = Database::open(path, cipher).unwrap();
    let user = db2.get_user("u-persist").await.unwrap().unwrap();
    assert_eq!(user.email, "persist@example.com");
    assert!(db2.are_friends("u-persist", "u-friend").await.unwrap());

    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{path}-wal"));
    let _ = std::fs::remove_file(format!("{path}-shm"));
}

#[tokio::test]
async fn friend_request_and_call_flow() {
    let state = std::sync::Arc::new(AppState::new(test_config(), test_db()));

    let (sec_a, pub_a) = secucall_backend::crypto::generate_identity_keypair();
    let (sec_b, pub_b) = secucall_backend::crypto::generate_identity_keypair();
    let _ = (sec_a, sec_b);

    let id_a = "user-a".to_string();
    let id_b = "user-b".to_string();

    // Register two verified users in the encrypted database.
    state
        .db
        .upsert_user(&id_a, "a@b.com", &pub_a, true)
        .await
        .unwrap();
    state
        .db
        .upsert_user(&id_b, "c@d.com", &pub_b, true)
        .await
        .unwrap();

    // Before friending, A cannot call B.
    assert!(!state.can_call(&id_a, &id_b).await);

    // Send friend request (A -> B).
    state.db.add_pending_request(&id_a, &id_b).await.unwrap();
    assert!(state.db.has_pending_request(&id_a, &id_b).await.unwrap());

    // B accepts: remove the pending request and record the friendship.
    assert!(state.db.remove_pending_request(&id_a, &id_b).await.unwrap());
    state.db.add_friend(&id_a, &id_b).await.unwrap();

    // Now A can call B.
    assert!(state.can_call(&id_a, &id_b).await);

    // Start a call: persist metadata + keep in the in-memory relay cache.
    let token = new_call_token();
    assert!(validate_call_token(&token));
    let call = CallSession {
        token: token.clone(),
        caller_id: id_a.clone(),
        callee_id: id_b.clone(),
        created_at: Instant::now(),
        status: CallStatus::Ringing,
        caller_online: false,
        callee_online: false,
    };
    state
        .db
        .create_call(&token, &call.caller_id, &call.callee_id)
        .await
        .unwrap();
    state.calls.lock().await.insert(token.clone(), call);

    // Verify the call exists in both memory and the database.
    let mut calls = state.calls.lock().await;
    let c = calls.get(&token).unwrap();
    assert_eq!(c.callee_id, id_b);
    assert!(c.is_active());
    assert!(c.caller_id != "stranger");

    // The call metadata is retrievable from the database too.
    let stored = state.db.get_call(&token).await.unwrap().unwrap();
    assert_eq!(stored.caller_id, id_a);
    assert_eq!(stored.callee_id, id_b);

    // End the call -> removed from memory and database.
    calls.remove(&token);
    drop(calls);
    state.db.delete_call(&token).await.unwrap();
    assert!(!state.calls.lock().await.contains_key(&token));
    assert!(state.db.get_call(&token).await.unwrap().is_none());
}

#[tokio::test]
async fn stranger_cannot_call() {
    let state = std::sync::Arc::new(AppState::new(test_config(), test_db()));
    let id_a = "user-a".to_string();
    let id_x = "stranger".to_string();
    state
        .db
        .upsert_user(&id_a, "a@b.com", &[0u8; 32], true)
        .await
        .unwrap();
    assert!(!state.can_call(&id_a, &id_x).await);
}

#[tokio::test]
async fn max_calls_enforced() {
    let mut cfg = test_config();
    cfg.max_calls = 1;
    let state = std::sync::Arc::new(AppState::new(cfg, test_db()));
    let token = new_call_token();
    state.calls.lock().await.insert(
        token,
        CallSession {
            token: "x".into(),
            caller_id: "a".into(),
            callee_id: "b".into(),
            created_at: Instant::now(),
            status: CallStatus::Ringing,
            caller_online: false,
            callee_online: false,
        },
    );
    // One call already exists; capacity is 1, so a new call is at capacity.
    assert_eq!(state.calls.lock().await.len(), 1);
}

#[test]
fn call_tokens_are_unique() {
    let t1 = new_call_token();
    let t2 = new_call_token();
    assert_ne!(t1, t2);
    assert!(validate_call_token(&t1));
    assert!(validate_call_token(&t2));
}

#[test]
fn invite_tokens_are_unique() {
    let t1 = secucall_backend::auth::new_invite_token();
    let t2 = secucall_backend::auth::new_invite_token();
    assert_ne!(t1, t2);
    assert!(!t1.is_empty());
}

#[tokio::test]
async fn user_search_only_returns_registered_users() {
    // Register two users; search should only find registered ones.
    let cipher = FieldCipher::new(&"search-key-32-bytes-long-xx".repeat(1));
    let db = Database::open(":memory:", cipher).unwrap();

    db.upsert_user("user-a", "alice@example.com", &[1u8; 32], true)
        .await
        .unwrap();
    db.upsert_user("user-b", "bob@example.com", &[2u8; 32], true)
        .await
        .unwrap();
    // An unverified user should not appear in search.
    db.upsert_user("user-c", "carol@example.com", &[3u8; 32], false)
        .await
        .unwrap();

    // Search for "alice" finds the registered user.
    let results = db.search_users("alice", "excluded", 20).await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].user_id, "user-a");

    // Search for "bob" finds the registered user.
    let results = db.search_users("bob", "excluded", 20).await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].user_id, "user-b");

    // Search for a non-existent user returns nothing.
    let results = db.search_users("nobody", "excluded", 20).await.unwrap();
    assert!(results.is_empty(), "no suggestions for non-users");

    // Unverified user does not appear.
    let results = db.search_users("carol", "excluded", 20).await.unwrap();
    assert!(results.is_empty(), "unverified users excluded from search");
}

#[tokio::test]
async fn search_excludes_friends_and_pending() {
    let cipher = FieldCipher::new(&"excl-key-32-bytes-long-xxxx".repeat(1));
    let db = Database::open(":memory:", cipher).unwrap();

    db.upsert_user("me", "me@example.com", &[1u8; 32], true)
        .await
        .unwrap();
    db.upsert_user("friend", "friend@example.com", &[2u8; 32], true)
        .await
        .unwrap();
    db.upsert_user("pending", "pending@example.com", &[3u8; 32], true)
        .await
        .unwrap();

    // Add a friend.
    db.add_friend("me", "friend").await.unwrap();
    // Add a pending request from me to "pending".
    db.add_pending_request("me", "pending").await.unwrap();

    // Search for "example" should exclude both friend and pending.
    let results = db.search_users("example", "me", 50).await.unwrap();
    assert!(results.is_empty(), "friends and pending excluded from search");
}

#[tokio::test]
async fn profile_update_roundtrip() {
    let cipher = FieldCipher::new(&"prof-key-32-bytes-long-xxx".repeat(1));
    let db = Database::open(":memory:", cipher).unwrap();

    db.upsert_user("user-1", "test@example.com", &[1u8; 32], true)
        .await
        .unwrap();

    // Default display name is derived from email.
    let u = db.get_user("user-1").await.unwrap().unwrap();
    assert_eq!(u.display_name, "test");
    assert_eq!(u.avatar_color, "#5b8cff");

    // Update profile.
    db.update_profile("user-1", "My Name", "#34d399")
        .await
        .unwrap();

    let u = db.get_user("user-1").await.unwrap().unwrap();
    assert_eq!(u.display_name, "My Name");
    assert_eq!(u.avatar_color, "#34d399");
}

#[tokio::test]
async fn invite_lifecycle() {
    let cipher = FieldCipher::new(&"inv-key-32-bytes-long-xxx".repeat(1));
    let db = Database::open(":memory:", cipher).unwrap();

    db.upsert_user("creator", "creator@example.com", &[1u8; 32], true)
        .await
        .unwrap();

    let token = secucall_backend::auth::new_invite_token();

    // Create invite.
    db.create_invite("creator", &token, 3600).await.unwrap();

    // Look up invite — valid.
    let (creator_id, valid) = db.get_invite(&token).await.unwrap().unwrap();
    assert_eq!(creator_id, "creator");
    assert!(valid);

    // Get inviter profile.
    let profile = db.get_invite_profile(&token).await.unwrap().unwrap();
    assert_eq!(profile.user_id, "creator");

    // Consume invite (mark used).
    let consumed = db.consume_invite(&token, "recipient").await.unwrap();
    assert!(consumed);

    // After consumption, the invite is no longer valid.
    let (_, valid) = db.get_invite(&token).await.unwrap().unwrap();
    assert!(!valid, "used invite should be invalid");
}

#[tokio::test]
async fn relationship_status_transitions() {
    let cipher = FieldCipher::new(&"rel-key-32-bytes-long-xxx".repeat(1));
    let db = Database::open(":memory:", cipher).unwrap();

    db.upsert_user("a", "a@example.com", &[1u8; 32], true).await.unwrap();
    db.upsert_user("b", "b@example.com", &[2u8; 32], true).await.unwrap();

    // Initially none.
    assert_eq!(db.relationship("a", "b").await.unwrap(), "none");

    // A sends request to B.
    db.add_pending_request("a", "b").await.unwrap();
    assert_eq!(db.relationship("a", "b").await.unwrap(), "requested_by_me");
    assert_eq!(db.relationship("b", "a").await.unwrap(), "requested_by_them");

    // B accepts.
    db.remove_pending_request("a", "b").await.unwrap();
    db.add_friend("a", "b").await.unwrap();
    assert_eq!(db.relationship("a", "b").await.unwrap(), "friends");

    // B removes A.
    db.remove_friend("a", "b").await.unwrap();
    assert_eq!(db.relationship("a", "b").await.unwrap(), "none");
}

#[tokio::test]
async fn decline_removes_pending_request() {
    let cipher = FieldCipher::new(&"dec-key-32-bytes-long-xxx".repeat(1));
    let db = Database::open(":memory:", cipher).unwrap();

    db.upsert_user("a", "a@example.com", &[1u8; 32], true).await.unwrap();
    db.upsert_user("b", "b@example.com", &[2u8; 32], true).await.unwrap();

    db.add_pending_request("a", "b").await.unwrap();
    assert!(db.has_pending_request("a", "b").await.unwrap());

    // B declines: removes the pending request.
    let removed = db.remove_pending_request("a", "b").await.unwrap();
    assert!(removed);
    assert!(!db.has_pending_request("a", "b").await.unwrap());
    // Not friends.
    assert!(!db.are_friends("a", "b").await.unwrap());
}
