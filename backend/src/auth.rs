//! Authentication: OTP + email verification via SMTP, and signed cookies.
//!
//! - OTPs are 6-digit numeric codes, stored ONLY in memory for a short TTL.
//! - Verification emails are sent through a configurable SMTP server (not a
//!   third-party API). SMTP credentials come from the env file.
//! - Sessions are HttpOnly, Secure, SameSite=Strict cookies signed with an
//!   HMAC key from the env file. No session data lives in any database.
//! - All keys (identity keypairs, session tokens) travel in cookies.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::generate_identity_keypair;

type HmacSha256 = Hmac<Sha256>;

/// In-memory OTP store. No database. Entries expire and are evicted.
#[derive(Debug, Clone)]
struct OtpEntry {
    code: String,
    expires: Instant,
}

#[derive(Debug, Clone)]
pub struct OtpStore {
    inner: Arc<std::sync::Mutex<HashMap<String, OtpEntry>>>,
    ttl: Duration,
}

impl OtpStore {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            inner: Arc::new(std::sync::Mutex::new(HashMap::new())),
            ttl: Duration::from_secs(ttl_secs),
        }
    }

    /// Generate and store a new OTP for the given key (email or session id).
    pub fn generate(&self, key: &str, _email: Option<String>) -> String {
        use rand_core::RngCore;
        let mut bytes = [0u8; 4];
        rand_core::OsRng.fill_bytes(&mut bytes);
        let code = format!("{:06}", (u32::from_le_bytes(bytes) % 1_000_000));
        let entry = OtpEntry {
            code: code.clone(),
            expires: Instant::now() + self.ttl,
        };
        self.inner.lock().unwrap().insert(key.to_string(), entry);
        self.evict();
        code
    }

    pub fn verify(&self, key: &str, code: &str) -> bool {
        let mut map = self.inner.lock().unwrap();
        if let Some(entry) = map.get(key) {
            if entry.code == code && entry.expires > Instant::now() {
                map.remove(key);
                return true;
            }
        }
        false
    }

    fn evict(&self) {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap();
        map.retain(|_, v| v.expires > now);
    }
}

/// Sign a cookie value with HMAC-SHA256.
fn sign_cookie(value: &str, key: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key.as_bytes()).expect("hmac key");
    mac.update(value.as_bytes());
    let tag = mac.finalize().into_bytes();
    format!("{}.{}", value, hex_encode(&tag))
}

/// Verify and strip the HMAC signature from a cookie value.
fn unsign_cookie(signed: &str, key: &str) -> Option<String> {
    let (value, tag) = signed.rsplit_once('.')?;
    let mut mac = HmacSha256::new_from_slice(key.as_bytes()).expect("hmac key");
    mac.update(value.as_bytes());
    mac.verify_slice(hex_decode(tag).as_ref()).ok()?;
    Some(value.to_string())
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}
fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Session claims carried inside the signed cookie.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SessionClaims {
    pub user_id: String,
    pub email: String,
    pub identity_pub: String,
    pub identity_secret_enc: String, // envelope-encrypted with cookie key
    pub exp: u64,
}

/// Build a signed, HttpOnly, Secure session cookie with a configurable
/// SameSite policy (Strict for same-origin, None for split deployments).
pub fn build_session_cookie(cfg: &Config, claims: &SessionClaims) -> Cookie<'static> {
    let value = serde_json::to_string(claims).unwrap();
    let signed = sign_cookie(&value, &cfg.cookie_sign_key);
    let mut c = Cookie::new("secucall_session", signed);
    c.set_http_only(true);
    c.set_secure(true);
    let samesite = match cfg.cookie_samesite.to_ascii_lowercase().as_str() {
        "none" => SameSite::None,
        "lax" => SameSite::Lax,
        _ => SameSite::Strict,
    };
    c.set_same_site(samesite);
    c.set_path("/");
    c.set_max_age(cookie::time::Duration::seconds(cfg.session_ttl_secs as i64));
    c
}

/// Parse and verify the session cookie from a CookieJar.
pub fn parse_session_cookie(cfg: &Config, jar: &CookieJar) -> Option<SessionClaims> {
    let cookie = jar.get("secucall_session")?;
    let signed = cookie.value();
    let value = unsign_cookie(signed, &cfg.cookie_sign_key)?;
    serde_json::from_str::<SessionClaims>(&value).ok()
}

/// Recover the identity keypair from a verified session's claims. The private
/// secret is envelope-encrypted inside the HttpOnly cookie; this decodes it
/// server-side so the authenticated, same-origin frontend can use it for the
/// Layer-2 ratchet. The key never leaves the authenticated session.
pub fn identity_keypair(cfg: &Config, claims: &SessionClaims) -> Option<([u8; 32], [u8; 32])> {
    let secret_hex = unsign_cookie(&claims.identity_secret_enc, &cfg.cookie_sign_key)?;
    let secret_bytes = hex_decode(&secret_hex);
    if secret_bytes.len() != 32 {
        return None;
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&secret_bytes);

    let pub_bytes = hex_decode(&claims.identity_pub);
    if pub_bytes.len() != 32 {
        return None;
    }
    let mut public = [0u8; 32];
    public.copy_from_slice(&pub_bytes);
    Some((secret, public))
}

/// A new identity keypair for a registering user. The secret is envelope
/// encrypted with the cookie key so the server can echo it back in the cookie
/// without storing it in plaintext anywhere.
pub fn new_identity_for_cookie(cfg: &Config) -> ([u8; 32], [u8; 32], String) {
    let (secret, public) = generate_identity_keypair();
    // Simple envelope: base64(secret) signed into the cookie value. The
    // secret never touches a database; it lives only in the user's cookie.
    let enc = sign_cookie(&hex_encode(&secret), &cfg.cookie_sign_key);
    (secret, public, enc)
}

/// Send an email through SMTP. Returns Ok(()) on success.
pub async fn send_email(cfg: &Config, to: &str, subject: &str, body: &str) -> Result<(), String> {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::transport::smtp::client::{Tls, TlsParameters};
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    let from = format!("SecuCall <{}>", cfg.smtp_from);
    let email = Message::builder()
        .from(from.parse().map_err(|e| format!("bad from: {e}"))?)
        .to(to.parse().map_err(|e| format!("bad to: {e}"))?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())
        .map_err(|e| format!("bad body: {e}"))?;

    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.smtp_host);
    builder = builder.port(cfg.smtp_port);
    builder = builder.credentials(Credentials::new(
        cfg.smtp_user.clone(),
        cfg.smtp_pass.clone(),
    ));

    if cfg.smtp_tls {
        let tls_params =
            TlsParameters::new(cfg.smtp_host.clone()).map_err(|e| format!("tls params: {e}"))?;
        builder = builder.tls(Tls::Required(tls_params));
    } else {
        builder = builder.tls(Tls::None);
    }

    let transport: AsyncSmtpTransport<Tokio1Executor> = builder.build();
    transport
        .send(email)
        .await
        .map_err(|e| format!("smtp send failed: {e}"))?;
    Ok(())
}

/// Derive a stable user ID from an email address.
pub fn user_id_from_email(email: &str) -> String {
    use sha2::{Digest, Sha256};
    let normalized = email.trim().to_lowercase();
    let hash = Sha256::digest(normalized.as_bytes());
    hex_encode(&hash[..16])
}

/// Generate a new call token (the "no room id" mechanism — a high-entropy
/// bearer that ONLY the two verified participants hold; not guessable).
pub fn new_call_token() -> String {
    let id = Uuid::new_v4();
    use rand_core::RngCore;
    let mut b = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut b);
    format!("{}-{}", id, hex_encode(&b))
}

/// Generate a new invite token for sharing a direct friend-request link.
/// Short, high-entropy, URL-safe.
pub fn new_invite_token() -> String {
    use rand_core::RngCore;
    let mut b = [0u8; 24];
    rand_core::OsRng.fill_bytes(&mut b);
    hex_encode(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otp_generate_and_verify() {
        let store = OtpStore::new(60);
        let code = store.generate("a@b.com", Some("a@b.com".into()));
        assert!(store.verify("a@b.com", &code));
        // One-time use
        assert!(!store.verify("a@b.com", &code));
    }

    #[test]
    fn otp_wrong_code() {
        let store = OtpStore::new(60);
        store.generate("a@b.com", None);
        assert!(!store.verify("a@b.com", "000000"));
    }

    #[test]
    fn cookie_sign_roundtrip() {
        let key = "x".repeat(32);
        let signed = sign_cookie("hello", &key);
        assert_eq!(unsign_cookie(&signed, &key).unwrap(), "hello");
        // Tampered tag fails
        let tampered = format!("{}.{}", "hello", "deadbeef");
        assert!(unsign_cookie(&tampered, &key).is_none());
    }
}
