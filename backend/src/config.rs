//! Environment-driven configuration.
//! All secrets are read from the env file / environment only — never hardcoded.
//! This keeps the same deploy target (bare VPS, Cloudflare Workers proxied,
//! Render, Vercel, container) working without code changes.

use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    /// Bind address for the single server (HTTPS + QUIC share one port).
    pub bind: String,
    pub port: u16,

    /// Domain used in cookies / CSP — e.g. "calls.example.com"
    pub app_domain: String,
    /// Public origin for CSP `connect-src` / `frame-ancestors`.
    pub public_origin: String,

    /// Optional CORS origin for split (frontend-on-static-host) deployments.
    /// When set (e.g. "https://app.vercel.app"), the backend allows
    /// credentials from that origin. Leave empty for same-origin deployments.
    pub cors_origin: Option<String>,
    /// Directory containing the built frontend (frontend/dist). When set and
    /// the directory exists, the backend serves the static SPA at "/". This
    /// enables single-server deployments where one process serves everything.
    pub static_dir: String,
    /// Cookie SameSite policy. "Strict" (default) for same-origin deployments;
    /// "None" (requires HTTPS) for split deployments where the frontend and
    /// backend run on different domains.
    pub cookie_samesite: String,

    // ---- SMTP (OTP + email verification; not an API) ----
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    pub smtp_pass: String,
    pub smtp_from: String,
    pub smtp_tls: bool,

    /// HMAC key used to sign session cookies. 32+ bytes recommended.
    pub cookie_sign_key: String,

    /// Path to the SQLite database file. All sensitive fields are encrypted
    /// at rest; call media and keys are never stored here.
    pub db_path: String,
    /// Master secret used to derive the at-rest field-encryption key.
    /// Generate with: openssl rand -hex 32
    pub db_enc_key: String,

    /// Session cookie lifetime in seconds.
    pub session_ttl_secs: u64,

    /// OTP validity window in seconds.
    pub otp_ttl_secs: u64,

    /// Maximum in-flight calls tracked in memory (per-process). 0 = unlimited.
    pub max_calls: usize,

    /// Max concurrent WebTransport sessions per user.
    pub max_sessions_per_user: usize,

    /// TLS cert/key paths (Let's Encrypt / self-signed / mounted secret).
    pub tls_cert: String,
    pub tls_key: String,

    /// Log level: trace|debug|info|warn|error
    pub log_level: String,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        dotenvy::dotenv().ok();

        let get = |k: &str, default: &str| -> String {
            env::var(k).unwrap_or_else(|_| default.to_string())
        };

        let bind = get("SECUCALL_BIND", "0.0.0.0");
        let port: u16 = env::var("SECUCALL_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(443);

        let app_domain = get("SECUCALL_DOMAIN", "localhost");
        let public_origin = get("SECUCALL_ORIGIN", &format!("https://{}", app_domain));

        // CORS origin for split deployments (empty = same-origin, no CORS).
        let cors_origin = match env::var("SECUCALL_CORS_ORIGIN").ok() {
            Some(v) if !v.trim().is_empty() => Some(v),
            _ => None,
        };
        let static_dir = get("SECUCALL_STATIC_DIR", "./static");
        let cookie_samesite = get("SECUCALL_COOKIE_SAMESITE", "Strict");

        let smtp_host = get("SMTP_HOST", "localhost");
        let smtp_port: u16 = env::var("SMTP_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(587);
        let smtp_user = get("SMTP_USER", "");
        let smtp_pass = get("SMTP_PASS", "");
        let smtp_from = get("SMTP_FROM", "no-reply@secucall.app");
        let smtp_tls = env::var("SMTP_TLS")
            .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "0|false|no"))
            .unwrap_or(true);

        let cookie_sign_key = get("COOKIE_SIGN_KEY", "");
        if cookie_sign_key.len() < 32 {
            return Err(
                "COOKIE_SIGN_KEY must be set to at least 32 random bytes in production."
                    .to_string(),
            );
        }

        let db_path = get("SECUCALL_DB_PATH", "secucall.db");
        let db_enc_key = get("SECUCALL_DB_ENC_KEY", "");
        if db_enc_key.len() < 32 {
            return Err(
                "SECUCALL_DB_ENC_KEY must be set to at least 32 random bytes in production (encrypts all database fields at rest)."
                    .to_string(),
            );
        }

        let session_ttl_secs: u64 = env::var("SESSION_TTL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(7 * 24 * 3600);
        let otp_ttl_secs: u64 = env::var("OTP_TTL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(180);

        let max_calls: usize = env::var("MAX_CALLS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10_000);
        let max_sessions_per_user: usize = env::var("MAX_SESSIONS_PER_USER")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4);

        let tls_cert = get("TLS_CERT", "cert.pem");
        let tls_key = get("TLS_KEY", "key.pem");
        let log_level = get("LOG_LEVEL", "info");

        Ok(Self {
            bind,
            port,
            app_domain,
            public_origin,
            cors_origin,
            static_dir,
            cookie_samesite,
            smtp_host,
            smtp_port,
            smtp_user,
            smtp_pass,
            smtp_from,
            smtp_tls,
            cookie_sign_key,
            db_path,
            db_enc_key,
            session_ttl_secs,
            otp_ttl_secs,
            max_calls,
            max_sessions_per_user,
            tls_cert,
            tls_key,
            log_level,
        })
    }
}
