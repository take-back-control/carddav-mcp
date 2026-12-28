//! Logto access-token validation via JWKS + RS256.
//!
//! carddav-mcp validates Logto access tokens *locally*: fetch the
//! issuer's JWKS once, cache the decoding keys, and verify the JWT's
//! signature + `aud` + `exp` per request. This is a self-contained check
//! with no per-request round-trip.
//!
//! Pass-through model: the same validated JWT is then forwarded verbatim to
//! Stalwart as the `CardDAV` `Authorization: Bearer`. Stalwart validates it
//! against the same Logto issuer via its OIDC directory.
//!
//! Token must be a JWT issued for *our* resource indicator (the audience
//! check enforces RFC 8707 binding). Opaque tokens (no JWT header) are
//! rejected — Logto issues JWT access tokens for registered API resources,
//! which is how carddav-mcp's protected-resource metadata steers claude.ai.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{debug, warn};

/// Maximum age of a cached positive validation. Bounded so a token
/// revocation (Logto session end) propagates in at most this window even
/// though local JWT verification can't see revocations directly.
#[allow(unknown_lints, clippy::duration_suboptimal_units)]
const MAX_CACHE_TTL: Duration = Duration::from_secs(60);

/// Hard cap on the validation cache size; sweep expired entries before
/// evicting the entry nearest expiry.
const CACHE_CAP: usize = 256;

/// JWKS cache lifetime. Refetched on unknown `kid` regardless (key rotation).
/// `from_secs` not `from_hours`: the unit constructors are unstable on 1.93.
#[allow(unknown_lints, clippy::duration_suboptimal_units)]
const JWKS_TTL: Duration = Duration::from_secs(3600);

/// How long after the last successful fetch a held key is still accepted while
/// the provider cannot be reached. A withdrawn key can outlive its withdrawal
/// by at most this long.
#[allow(unknown_lints, clippy::duration_suboptimal_units)]
const JWKS_MAX_AGE: Duration = Duration::from_secs(2 * 3600);

/// Unknown key ids may indicate a key rotation, but must not turn arbitrary
/// bearer strings into one outbound JWKS request each. No refresh starts within
/// this interval after the last one ended, successful or not. Counted from the
/// end, because a fetch that times out takes this long itself.
const JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Claims we read off a Logto access token. Logto always emits `sub`, `aud`,
/// `iss`, `exp`, `iat`. `email`/`name`/`username` are present only when the
/// resource/app is configured to include user claims in the access token;
/// they're best-effort here and enriched from the DAV principal elsewhere.
#[derive(Debug, Deserialize, Clone)]
struct LogtoAccessTokenClaims {
    sub: String,
    aud: AudField,
    exp: i64,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    username: Option<String>,
}

/// `aud` can be a single string or an array. We check membership, not
/// equality.
#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum AudField {
    Single(String),
    Multi(Vec<String>),
}

impl AudField {
    fn matches(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Multi(xs) => xs.iter().any(|s| s == expected),
        }
    }
}

/// What the auth layer hands to the rest of the application after a
/// successful validation.
#[derive(Debug, Clone)]
pub struct AuthenticatedIdentity {
    /// Stable Logto user id (`sub`). Ownership/cache key.
    pub user_id: String,
    /// Users email, when the token carries it. Enriched from the DAV
    /// session's `username` for display when absent.
    pub email: Option<String>,
    /// Display name, when present.
    pub name: Option<String>,
    /// Token expiry (Unix epoch seconds). Surfaced via `/token/introspect`.
    pub exp: Option<i64>,
}

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("JWKS fetch/transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("JWKS endpoint returned non-2xx: {status}")]
    JwksUpstream { status: u16 },
    #[error("signing key unknown and the last JWKS refresh failed")]
    JwksUnavailable,
}

#[derive(Clone)]
pub struct LogtoValidationClient {
    http: reqwest::Client,
    jwks_url: String,
    expected_audiences: Vec<String>,
    expected_issuer: String,
    jwks: Arc<RwLock<JwksCache>>,
    jwks_refresh_gate: Arc<tokio::sync::Mutex<()>>,
    cache: Arc<RwLock<HashMap<[u8; 32], CacheEntry>>>,
}

#[allow(clippy::missing_fields_in_debug)] // intentionally redacts cached token/JWKS state
impl std::fmt::Debug for LogtoValidationClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogtoValidationClient")
            .field("jwks_url", &self.jwks_url)
            .field("expected_audiences", &self.expected_audiences)
            .finish()
    }
}

#[derive(Default)]
struct JwksCache {
    keys: HashMap<String, DecodingKey>,
    fetched_at: Option<Instant>,
    refresh_failed_at: Option<Instant>,
}

#[derive(Clone)]
struct CacheEntry {
    identity: AuthenticatedIdentity,
    expires_at: Instant,
}

impl LogtoValidationClient {
    /// Build a validation client. `authorization_server` is the Logto OIDC
    /// issuer base (`https://login.example.org/oidc`); the JWKS lives at
    /// `{issuer}/jwks` and the `iss` claim equals the issuer base exactly.
    pub fn new(authorization_server: &str, expected_audiences: Vec<String>) -> Result<Self> {
        anyhow::ensure!(
            !expected_audiences.is_empty(),
            "at least one expected JWT audience is required"
        );
        let issuer = authorization_server.trim_end_matches('/').to_owned();
        let jwks_url = format!("{issuer}/jwks");
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .user_agent(concat!("carddav-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("build reqwest client")?;
        Ok(Self {
            http,
            jwks_url,
            expected_audiences,
            expected_issuer: issuer,
            jwks: Arc::new(RwLock::new(JwksCache::default())),
            jwks_refresh_gate: Arc::new(tokio::sync::Mutex::new(())),
            cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Validate a bearer token. `Ok(Some(identity))` on a valid JWT for our
    /// audience; `Ok(None)` if the token is expired, malformed, opaque, has
    /// the wrong audience/issuer, or fails signature verification. `Err`
    /// only for JWKS-fetch transport failures.
    pub async fn validate_token(
        &self,
        token: &str,
    ) -> Result<Option<AuthenticatedIdentity>, ValidationError> {
        let key = hash_token(token);
        if let Some(hit) = self.cache_lookup(&key) {
            debug!("token validation cache hit");
            return Ok(Some(hit));
        }

        let Ok(header) = decode_header(token) else {
            debug!("bearer is not a JWT (opaque token?); rejecting");
            return Ok(None);
        };
        let Some(kid) = header.kid.clone() else {
            debug!("JWT missing `kid`; rejecting");
            return Ok(None);
        };

        // jsonwebtoken requires every entry in `validation.algorithms` to
        // share the key's family (mixing EC + RSA errors out), so we can't
        // hardcode a cross-family list. Use the token header's declared `alg`
        // — but only after allow-listing it to the asymmetric algorithms we
        // accept (rejects `none`/HMAC and blocks alg-confusion). The key is
        // already pinned by `kid` from the trusted JWKS and the signature is
        // verified against it below, and jsonwebtoken enforces key.family ==
        // alg.family, so a forged cross-family `alg` cannot validate.
        if !matches!(
            header.alg,
            Algorithm::ES384
                | Algorithm::ES256
                | Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::EdDSA
        ) {
            debug!(alg = ?header.alg, "unsupported token signing algorithm; rejecting");
            return Ok(None);
        }

        let Some(decoding_key) = self.decoding_key_for(&kid).await? else {
            // `kid` is caller-chosen text: never log it.
            debug!("no JWKS key matched token kid; rejecting");
            return Ok(None);
        };

        let mut validation = Validation::new(header.alg);
        let audiences: Vec<&str> = self.expected_audiences.iter().map(String::as_str).collect();
        validation.set_audience(&audiences);
        validation.set_issuer(&[&self.expected_issuer]);
        validation.set_required_spec_claims(&["exp", "aud", "iss", "sub"]);

        let claims = match decode::<LogtoAccessTokenClaims>(token, &decoding_key, &validation) {
            Ok(data) => data.claims,
            Err(e) => {
                debug!(error = %e, "JWT validation failed; rejecting");
                return Ok(None);
            }
        };

        // Defence in depth: jsonwebtoken already enforced aud via Validation,
        // but re-check membership explicitly to be robust against future
        // Validation default changes.
        if !self
            .expected_audiences
            .iter()
            .any(|expected| claims.aud.matches(expected))
        {
            debug!("token audience does not include a recognised resource; rejecting");
            return Ok(None);
        }

        let identity = AuthenticatedIdentity {
            user_id: claims.sub.clone(),
            email: claims.email.clone().or_else(|| claims.username.clone()),
            name: claims.name.clone(),
            exp: Some(claims.exp),
        };

        self.cache_insert(key, &identity, Some(claims.exp));
        Ok(Some(identity))
    }

    /// Drop a cached positive validation, forcing re-verification on the
    /// next presentation of this token (used when Stalwart reports the
    /// token is no longer good).
    pub fn drop_token(&self, token: &str) {
        let key = hash_token(token);
        if let Ok(mut g) = self.cache.write() {
            g.remove(&key);
        }
    }

    /// `Ok(None)` only when the current JWKS does not contain `kid`.
    async fn decoding_key_for(&self, kid: &str) -> Result<Option<DecodingKey>, ValidationError> {
        if let Some(key) = self.held_key(kid, JWKS_TTL) {
            return Ok(Some(key));
        }
        // In its own task, because a client that disconnects must not abort
        // the fetch all others wait for.
        let this = self.clone();
        let _ = tokio::spawn(async move {
            let _gate = this.jwks_refresh_gate.lock().await;
            if this.jwks_refresh_due()
                && let Err(error) = this.refresh_jwks().await
            {
                warn!(%error, "JWKS refresh failed");
                if let Ok(mut g) = this.jwks.write() {
                    g.refresh_failed_at = Some(Instant::now());
                }
            }
        })
        .await;
        if let Some(key) = self.held_key(kid, JWKS_MAX_AGE) {
            return Ok(Some(key));
        }
        let refreshed = self
            .jwks
            .read()
            .is_ok_and(|g| g.fetched_at > g.refresh_failed_at);
        if refreshed {
            Ok(None)
        } else {
            Err(ValidationError::JwksUnavailable)
        }
    }

    fn held_key(&self, kid: &str, max_age: Duration) -> Option<DecodingKey> {
        let g = self.jwks.read().ok()?;
        g.fetched_at.filter(|t| t.elapsed() < max_age)?;
        g.keys.get(kid).cloned()
    }

    fn jwks_refresh_due(&self) -> bool {
        self.jwks.read().is_ok_and(|g| {
            g.fetched_at
                .max(g.refresh_failed_at)
                .is_none_or(|t| t.elapsed() >= JWKS_REFRESH_INTERVAL)
        })
    }

    async fn refresh_jwks(&self) -> Result<(), ValidationError> {
        let resp = self.http.get(&self.jwks_url).send().await?;
        if !resp.status().is_success() {
            return Err(ValidationError::JwksUpstream {
                status: resp.status().as_u16(),
            });
        }
        let set: JwkSet = resp.json().await?;
        let mut keys = HashMap::new();
        for jwk in &set.keys {
            if let Some(kid) = jwk.common.key_id.clone()
                && let Ok(key) = DecodingKey::from_jwk(jwk)
            {
                keys.insert(kid, key);
            }
        }
        if let Ok(mut g) = self.jwks.write() {
            g.keys = keys;
            g.fetched_at = Some(Instant::now());
        }
        Ok(())
    }

    /// Test seam: treat `token` as already validated for `identity`, so a
    /// router test can authenticate without minting a signed JWT.
    #[cfg(test)]
    pub fn seed_validated_token(&self, token: &str, identity: &AuthenticatedIdentity) {
        self.cache_insert(hash_token(token), identity, None);
    }

    fn cache_lookup(&self, key: &[u8; 32]) -> Option<AuthenticatedIdentity> {
        let guard = self.cache.read().ok()?;
        let result = guard
            .get(key)
            .and_then(|e| (e.expires_at > Instant::now()).then(|| e.identity.clone()));
        drop(guard);
        result
    }

    fn cache_insert(&self, key: [u8; 32], identity: &AuthenticatedIdentity, exp: Option<i64>) {
        let ttl = exp.map_or(MAX_CACHE_TTL, |exp| {
            let now = now_unix();
            let remaining = u64::try_from((exp - now).max(0)).unwrap_or(0);
            Duration::from_secs(remaining).min(MAX_CACHE_TTL)
        });
        let entry = CacheEntry {
            identity: identity.clone(),
            expires_at: Instant::now() + ttl,
        };
        let Ok(mut guard) = self.cache.write() else {
            return;
        };
        if guard.len() >= CACHE_CAP {
            let now = Instant::now();
            guard.retain(|_, e| e.expires_at > now);
        }
        if guard.len() >= CACHE_CAP
            && !guard.contains_key(&key)
            && let Some(expiring_key) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| *key)
        {
            guard.remove(&expiring_key);
        }
        guard.insert(key, entry);
    }
}

fn hash_token(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.finalize().into()
}

fn now_unix() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    )
    .unwrap_or(i64::MAX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[tokio::test]
    async fn signed_jwks_tokens_preserve_algorithm_and_claim_validation() {
        // Signed independently with Python cryptography. No private key or real
        // credential is stored. Exercise HTTP JWKS parsing and the full verifier,
        // including each supported asymmetric algorithm, rather than cache helpers.
        let fixtures: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/logto_jwks.json")).unwrap();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&fixtures["jwks"]))
            .expect(1)
            .mount(&server)
            .await;
        let mut client = LogtoValidationClient::new(
            "https://issuer.example.test/oidc",
            vec!["https://resource.example.test/mcp".into()],
        )
        .unwrap();
        // Keep the signed issuer fixed while using an ephemeral loopback port for
        // the real JWKS fetch. All other production validation settings are intact.
        client.jwks_url = format!("{}/jwks", server.uri());
        for case in fixtures["accepted"].as_array().unwrap() {
            let token = fixture_token(case);
            let identity = client.validate_token(&token).await.unwrap();
            assert!(identity.is_some(), "accepted fixture: {}", case["name"]);
            let identity = identity.unwrap();
            assert_eq!(identity.user_id, "synthetic-user");
            assert_eq!(identity.email.as_deref(), Some("synthetic@example.test"));
            assert_eq!(identity.name.as_deref(), Some("Synthetic User"));
            assert_eq!(identity.exp, Some(4_102_444_800));
            client.drop_token(&token);
            assert!(client.validate_token(&token).await.unwrap().is_some());
        }
        for case in fixtures["rejected"].as_array().unwrap() {
            assert!(
                client
                    .validate_token(&fixture_token(case))
                    .await
                    .unwrap()
                    .is_none(),
                "rejected fixture: {}",
                case["name"]
            );
        }
    }

    fn fixture_token(case: &serde_json::Value) -> String {
        let parts = case["parts"].as_array().unwrap();
        assert_eq!(parts.len(), 3);
        parts
            .iter()
            .map(|part| part.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(".")
    }

    #[test]
    fn aud_single_and_multi_membership() {
        assert!(AudField::Single("https://x".into()).matches("https://x"));
        assert!(!AudField::Single("https://x".into()).matches("https://y"));
        let m = AudField::Multi(vec!["https://x".into(), "https://y".into()]);
        assert!(m.matches("https://y"));
        assert!(!m.matches("https://z"));
    }

    #[test]
    fn jwks_url_derived_from_issuer() {
        let c = LogtoValidationClient::new(
            "https://login.example.test/oidc/",
            vec!["https://res".into()],
        )
        .unwrap();
        assert_eq!(c.jwks_url, "https://login.example.test/oidc/jwks");
        assert_eq!(c.expected_issuer, "https://login.example.test/oidc");
    }

    #[tokio::test]
    async fn opaque_token_rejected() {
        let c = LogtoValidationClient::new(
            "https://login.example.test/oidc",
            vec!["https://res".into()],
        )
        .unwrap();
        // Not a JWT — decode_header fails, no network touched.
        assert!(c.validate_token("opaque-abc123").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn unknown_kids_share_one_rate_limited_jwks_refresh() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keys": []
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = LogtoValidationClient::new(&server.uri(), vec!["https://res".into()]).unwrap();

        let results = futures::future::join_all((0..20).map(|index| {
            let client = client.clone();
            async move {
                client
                    .decoding_key_for(&format!("attacker-kid-{index}"))
                    .await
                    .unwrap()
            }
        }))
        .await;
        assert!(results.into_iter().all(|key| key.is_none()));
    }

    /// A client whose JWKS endpoint gives `answer` and that holds key `good`,
    /// fetched `age` ago.
    async fn client_with_held_key(
        age: Duration,
        answer: ResponseTemplate,
    ) -> (MockServer, LogtoValidationClient) {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(answer)
            .expect(1)
            .mount(&server)
            .await;
        let client = LogtoValidationClient::new(&server.uri(), vec!["https://res".into()]).unwrap();
        *client.jwks.write().unwrap() = JwksCache {
            keys: HashMap::from([("good".to_owned(), DecodingKey::from_secret(b"k"))]),
            fetched_at: Some(Instant::now().checked_sub(age).unwrap()),
            refresh_failed_at: None,
        };
        (server, client)
    }

    #[tokio::test]
    async fn held_key_survives_a_provider_outage_until_the_maximum_age() {
        let down = || ResponseTemplate::new(503);
        let (_server, client) = client_with_held_key(JWKS_TTL, down()).await;
        for _ in 0..2 {
            assert!(client.decoding_key_for("good").await.unwrap().is_some());
        }
        let (_server, client) = client_with_held_key(JWKS_MAX_AGE, down()).await;
        assert!(client.decoding_key_for("good").await.is_err());
    }

    #[tokio::test]
    async fn failed_refresh_is_retried_five_seconds_after_it_ended() {
        let delay = Duration::from_millis(300);
        let down = ResponseTemplate::new(503).set_delay(delay);
        let (server, client) = client_with_held_key(JWKS_MAX_AGE, down).await;
        assert!(client.decoding_key_for("new").await.is_err());
        let failed_at = client.jwks.read().unwrap().refresh_failed_at.unwrap();
        assert!(failed_at.elapsed() < delay, "counted from the start");

        server.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keys": [{ "kty": "oct", "kid": "new", "k": "aw" }]
            })))
            .mount(&server)
            .await;
        assert!(client.decoding_key_for("new").await.is_err());
        client.jwks.write().unwrap().refresh_failed_at =
            failed_at.checked_sub(Duration::from_secs(5));
        assert!(client.decoding_key_for("new").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn withdrawn_key_is_refused_after_a_refresh() {
        let empty = ResponseTemplate::new(200).set_body_json(serde_json::json!({ "keys": [] }));
        let (_server, client) = client_with_held_key(JWKS_TTL, empty).await;
        assert!(client.decoding_key_for("good").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn requests_wait_for_the_fetch_in_flight_even_if_its_caller_leaves() {
        let jwks = serde_json::json!({ "keys": [{
            "kty": "oct", "kid": "new", "k": "aw"
        }]});
        let slow = ResponseTemplate::new(200)
            .set_body_json(jwks)
            .set_delay(Duration::from_millis(300));
        let (_server, client) = client_with_held_key(JWKS_TTL, slow).await;
        let first =
            tokio::time::timeout(Duration::from_millis(100), client.decoding_key_for("new")).await;
        assert!(first.is_err(), "the first caller must leave early");
        assert!(client.decoding_key_for("new").await.unwrap().is_some());
    }

    #[test]
    fn positive_validation_cache_never_exceeds_its_hard_cap() {
        let client = LogtoValidationClient::new(
            "https://login.example.test/oidc",
            vec!["https://res".into()],
        )
        .unwrap();
        let identity = AuthenticatedIdentity {
            user_id: "user".to_owned(),
            email: None,
            name: None,
            exp: None,
        };
        for index in 0..(CACHE_CAP + 10) {
            let mut key = [0_u8; 32];
            key[..8].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
            client.cache_insert(key, &identity, None);
        }
        assert_eq!(client.cache.read().unwrap().len(), CACHE_CAP);
    }
}
