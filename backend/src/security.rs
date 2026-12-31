//! Security: strict CSP, security headers, and packet validation.
//! The goal is to make data exfiltration and injection as hard as possible:
//! no inline scripts, no external resources except the QUIC/WebTransport
//! endpoint on the same origin, no framing, no mixed content.

use axum::http::{HeaderMap, HeaderValue};

/// Apply a strict Content-Security-Policy and security headers to every
/// response. `origin` is the public origin (e.g. https://calls.example.com).
/// `cors_origin` (optional) is added to connect-src for split deployments
/// where the frontend runs on a different domain.
pub fn apply_security_headers(headers: &mut HeaderMap, origin: &str, cors_origin: Option<&str>) {
    // Build the connect-src list: the app's own origin, plus the CORS origin
    // if a split deployment is configured. WebTransport/QUIC is not an HTTP
    // fetch, but connect-src covers fetch/XHR (none of which we use) — we
    // lock it to the configured origins.
    let mut connect_src = format!("'self' https://{origin}");
    if let Some(cors) = cors_origin {
        connect_src.push_str(&format!(" {cors}"));
    }

    let csp = format!(
        "default-src 'none'; \
         script-src 'self'; \
         style-src 'self' 'unsafe-inline'; \
         img-src 'self' data: blob:; \
         font-src 'self' data:; \
         connect-src {connect_src}; \
         media-src 'self' blob:; \
         object-src 'none'; \
         base-uri 'none'; \
         form-action 'none'; \
         frame-ancestors 'none'; \
         upgrade-insecure-requests; \
         require-trusted-types-for 'script';"
    );
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).unwrap(),
    );

    set_header_name(
        headers,
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        "nosniff",
    );
    set_header_name(headers, axum::http::header::X_FRAME_OPTIONS, "DENY");
    set_header_name(headers, axum::http::header::REFERRER_POLICY, "no-referrer");
    set_header_name(
        headers,
        axum::http::header::STRICT_TRANSPORT_SECURITY,
        "max-age=63072000; includeSubDomains; preload",
    );
    set_header_name(
        headers,
        axum::http::header::HeaderName::from_static("permissions-policy"),
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    );
    // Note: camera/mic are granted at call time via the browser's permission
    // prompt; the Permissions-Policy here restricts non-call contexts.
    set_header_name(
        headers,
        axum::http::header::X_XSS_PROTECTION,
        "1; mode=block",
    );
}

fn set_header_name(headers: &mut HeaderMap, key: axum::http::header::HeaderName, val: &str) {
    if let Ok(v) = HeaderValue::from_str(val) {
        headers.insert(key, v);
    }
}

/// Validate that a call token is well-formed: exactly the format we issue
/// (uuid-hex + "-" + 32 hex chars). This rejects garbage early so the call
/// lookup never runs on attacker-controlled junk.
pub fn validate_call_token(token: &str) -> bool {
    let parts: Vec<&str> = token.split('-').collect();
    // A uuid has 4 dashes (5 groups); our token = uuid + "-" + 32 hex -> 6 parts.
    if parts.len() != 6 {
        return false;
    }
    // uuid groups: 8-4-4-4-12 hex, plus a 32-char hex suffix.
    if parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
        || parts[5].len() != 32
    {
        return false;
    }
    parts
        .iter()
        .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Validate an OTP: must be exactly 6 ASCII digits.
pub fn validate_otp(code: &str) -> bool {
    code.len() == 6 && code.chars().all(|c| c.is_ascii_digit())
}

/// Validate an email: basic RFC-ish shape check. We deliberately keep this
/// simple and server-side; the SMTP send will reject bad addresses anyway.
pub fn validate_email(email: &str) -> bool {
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 {
        return false;
    }
    let (local, domain) = (parts[0], parts[1]);
    local.len() >= 1
        && local.len() <= 64
        && !local.contains(char::is_whitespace)
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_validation() {
        // Valid shape
        assert!(validate_call_token(
            "12345678-1234-1234-1234-123456789012-abcdef0123456789abcdef0123456789"
        ));
        // Wrong number of parts
        assert!(!validate_call_token("short"));
        assert!(!validate_call_token("12345678-1234-1234-1234-123456789012"));
        // Non-hex
        assert!(!validate_call_token(
            "12345678-1234-1234-1234-123456789012-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
        ));
    }

    #[test]
    fn otp_validation() {
        assert!(validate_otp("123456"));
        assert!(!validate_otp("12345"));
        assert!(!validate_otp("1234567"));
        assert!(!validate_otp("12a456"));
    }

    #[test]
    fn email_validation() {
        assert!(validate_email("user@example.com"));
        assert!(!validate_email("notanemail"));
        assert!(!validate_email("a@"));
        assert!(!validate_email("@b.com"));
        assert!(!validate_email("a b@example.com"));
    }
}
