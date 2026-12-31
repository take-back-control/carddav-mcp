//! Envelope-only audit logging.
//!
//! Every tool call and token validation emits a structured `tracing::info`
//! event at `target: "carddav_mcp::audit"`, so log
//! collectors can filter on it.
//!
//! ## What is and isn't logged
//!
//! Envelope fields **are** logged: `event`, `user_hash`, `method` (MCP tool
//! name), `resource_hash` (address-book/contact href when relevant),
//! `outcome`,
//! `latency_ms`, `result_count`, `error_class`, `token_hash` (16 hex chars of
//! `sha256(bearer)`).
//!
//! Content fields **are not** logged: contact data, bearer tokens (only
//! their hash prefix), or any user-supplied free-form text from tool params.

use std::time::Instant;

use rmcp::ErrorData;
use sha2::{Digest, Sha256};
use tracing::info;

/// Coarse outcome class for an audit event. Stable strings for dashboards.
pub mod outcome {
    pub const OK: &str = "ok";
    pub const ERROR: &str = "error";
    pub const ACTIVE: &str = "active";
    pub const INACTIVE: &str = "inactive";
    pub const RATE_LIMITED: &str = "rate_limited";
}

/// First 16 hex chars of `sha256(bearer)` — a stable pseudonymous token id
/// for correlation without ever logging the token.
#[must_use]
pub fn token_hash(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..8])
}

/// Stable pseudonymous id of a user (the token's `sub`) for logs and traces:
/// 16 hex chars of domain-separated SHA-256.
#[must_use]
pub fn identity_hash(identity: &str) -> String {
    short_hash("identity", identity)
}

/// Stable pseudonymous resource id (DAV href or UID) for logs and traces.
#[must_use]
pub fn resource_hash(resource: &str) -> String {
    short_hash("resource", resource)
}

fn short_hash(domain: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(b":");
    h.update(value.as_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..8])
}

/// `resource` with caller junk (whitespace, control chars, overlong) replaced.
#[must_use]
pub fn sanitize_resource_id(id: &str) -> &str {
    if is_safe_id(id) { id } else { "<invalid>" }
}

/// JSON-RPC application code: caller exceeded their per-minute quota.
pub const RATE_LIMITED_CODE: i32 = -32029;

/// JSON-RPC error code for an answer that would be longer than one read may
/// give, so that it is visible in the audit log.
pub const RESULT_CAP_CODE: i32 = -32027;
/// JSON-RPC application code: the Logto bearer expired / was rejected by
/// Stalwart. Used by `react_to_auth_expiry` to mark the rewritten error.
pub const AUTH_EXPIRED_CODE: i32 = -32028;

#[must_use]
pub const fn error_class(err: &ErrorData) -> &'static str {
    match err.code.0 {
        -32700 => "parse",
        -32600 => "invalid_request",
        -32601 => "method_not_found",
        -32602 => "invalid_params",
        -32603 => "internal",
        RATE_LIMITED_CODE => "rate_limited",
        RESULT_CAP_CODE => "result_cap",
        AUTH_EXPIRED_CODE => "auth_expired",
        _ => "other",
    }
}

/// Emit a `tool_call` audit event. Call at the END of every tool body, on
/// both success and error paths. Also bumps the matching Prometheus metric.
pub fn tool_call(
    tool: &'static str,
    user: &str,
    resource: Option<&str>,
    outcome: &'static str,
    started: Instant,
    result_count: Option<usize>,
    err_class: Option<&'static str>,
) {
    let elapsed = started.elapsed();
    // `resource` may be a raw, caller-supplied tool parameter (even on
    // validation-failure paths), so sanitise it before emission to stop an
    // attacker injecting newlines / fake `outcome=` fragments into logs.
    let user_hash = (!user.is_empty()).then(|| identity_hash(user));
    let resource_hash = resource.map(|r| resource_hash(sanitize_resource_id(r)));
    info!(
        target: "carddav_mcp::audit",
        event = "tool_call",
        method = tool,
        user_hash,
        resource_hash,
        outcome,
        latency_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        result_count,
        error_class = err_class,
    );
    crate::metrics::record_tool_call(tool, outcome, elapsed);
}

/// Audit-safe resource-id check: no whitespace/control chars, bounded length.
/// `CardDAV` ids are collection/object hrefs and vCard UIDs — path-shaped
/// opaque strings — anything else is caller junk.
fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ':' | '/' | '~' | '%')
        })
}

/// Emit an `introspect` (token-validation) audit event from the auth path.
pub fn introspect(token_hash: &str, outcome: &'static str, started: Instant, user: Option<&str>) {
    let elapsed = started.elapsed();
    let user_hash = user.map(identity_hash);
    info!(
        target: "carddav_mcp::audit",
        event = "introspect",
        token_hash,
        user_hash,
        outcome,
        latency_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
    );
    crate::metrics::record_introspect(outcome, elapsed);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_resource_hashes_are_short_and_domain_separated() {
        let value = "someone@example.test";
        let identity = identity_hash(value);
        let resource = resource_hash(value);
        assert_eq!(identity.len(), 16);
        assert_eq!(resource.len(), 16);
        assert_ne!(identity, resource);
        assert!(!identity.contains('@'));
        assert_eq!(sanitize_resource_id("inject\noutcome=ok"), "<invalid>");
    }

    #[test]
    fn token_hash_preserves_published_sha256_prefixes() {
        // Cache/audit keys must remain byte-identical across digest crate upgrades.
        assert_eq!(token_hash(""), "e3b0c44298fc1c14");
        assert_eq!(token_hash("abc"), "ba7816bf8f01cfea");
        assert_eq!(token_hash("Bearer ä水"), "00c334176f70902c");
        assert_eq!(token_hash(&"a".repeat(64)), "ffe054fe7ae0cb6d");
        assert_eq!(token_hash(&"a".repeat(65)), "635361c48bb9eab1");
    }

    #[test]
    fn token_hash_is_16_hex_chars() {
        let h = token_hash("any-bearer-string");
        assert_eq!(h.len(), 16);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn is_safe_id_accepts_dav_ids_and_emails() {
        assert!(is_safe_id("Mca12345"));
        assert!(is_safe_id("/dav/card/alice/default/"));
        assert!(is_safe_id("alice@example.org"));
        assert!(!is_safe_id("has space"));
        assert!(!is_safe_id("inject\noutcome=ok"));
        assert!(!is_safe_id(""));
    }

    #[test]
    fn error_class_maps_known_codes() {
        assert_eq!(
            error_class(&ErrorData::internal_error("x", None)),
            "internal"
        );
        assert_eq!(
            error_class(&ErrorData::invalid_params("x", None)),
            "invalid_params"
        );
    }

    #[test]
    fn outcomes_are_stable_strings() {
        assert_eq!(outcome::OK, "ok");
        assert_eq!(outcome::ERROR, "error");
        assert_eq!(outcome::RATE_LIMITED, "rate_limited");
    }
}
