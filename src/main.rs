//! `carddav-mcp` - streamable-HTTP MCP access to Stalwart `CardDAV`.
//!
//! Inbound requests are authenticated against Logto (JWKS + JWT validation),
//! and the validated bearer is forwarded verbatim to Stalwart on every DAV
//! call. The service is stateless apart from bounded in-memory caches/sessions.

mod audit;
mod auth;
mod birthday;
mod birthday_scan;
mod carddav_client;
mod config;
mod contact_page;
mod contact_sync;
mod contact_write;
mod last_used;
mod logto_oidc;
mod mcp;
mod metrics;
mod oauth_metadata;
mod oauth_proxy;
mod oauth_redirect;
mod rate_limit;
mod session;
mod telemetry;
mod token_introspect;
mod vcard;

#[cfg(test)]
mod fake_stalwart;

use std::sync::Arc;

use anyhow::Result;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::net::TcpListener;
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};
use tracing::{info, warn};

use crate::auth::{AccessToken, AuthState, bearer_auth};
use crate::carddav_client::CardDavClient;
use crate::config::Config;
use crate::logto_oidc::LogtoValidationClient;
use crate::mcp::CardDavMcpService;
use crate::oauth_metadata::{authorization_server_metadata, protected_resource_metadata, register};
use crate::rate_limit::{
    INITIALIZE_REPLENISH, InitializeLimiter, Limiter, MAX_INITIALIZES_PER_IDENTITY,
};

/// Maximum accepted streamable-HTTP MCP request body.
///
/// The largest generated vCard is 256 KiB; 1 MiB leaves ample room for JSON-RPC
/// framing and future tool parameters while preventing `rmcp` from collecting
/// an unbounded body into memory before deserialisation.
const MAX_MCP_REQUEST_BYTES: usize = 1024 * 1024;

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    metrics::init();
    let config = Config::from_env()?;
    let bind_addr = config.bind_addr;
    let metrics_bind_addr = config.metrics_bind_addr;
    let app = build_app(config)?;

    let listener = TcpListener::bind(bind_addr).await?;
    info!(%bind_addr, "carddav-mcp listening (public)");

    let metrics_listener = TcpListener::bind(metrics_bind_addr).await?;
    info!(%metrics_bind_addr, "carddav-mcp metrics listening (internal)");
    let metrics_app = Router::new().route("/metrics", get(metrics::metrics_handler));

    tokio::select! {
        result = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()) => { result?; }
        result = axum::serve(metrics_listener, metrics_app)
            .with_graceful_shutdown(shutdown_signal()) => { result?; }
        () = shutdown_signal() => {}
    }
    Ok(())
}

fn build_app(config: Config) -> Result<Router> {
    let logto = LogtoValidationClient::new(
        &config.authorization_server,
        config.accepted_token_audiences(),
    )?;
    let carddav = CardDavClient::new(
        &config.stalwart_dav_base_url,
        config.stalwart_connect_ip.as_deref(),
        config.dav_max_response_bytes,
    )?;
    let auth_state = AuthState {
        config: config.clone(),
        logto: logto.clone(),
        last_used: last_used::LastUsedTracker::new(),
    };
    let limiter = Arc::new(
        Limiter::new(
            config.rate_limit_reads_per_min,
            config.rate_limit_writes_per_min,
        )
        .ok_or_else(|| anyhow::anyhow!("rate-limit quotas must be > 0"))?,
    );
    Ok(build_router(config, auth_state, carddav, logto, limiter))
}

fn build_router(
    config: Config,
    auth_state: AuthState,
    carddav: CardDavClient,
    logto: LogtoValidationClient,
    limiter: Arc<Limiter>,
) -> Router {
    let resource_host = parse_host(&config.resource_url);
    let mut allowed_hosts = vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ];
    if let Some(host) = resource_host {
        allowed_hosts.push(host);
    }
    let mcp_service = StreamableHttpService::new(
        move || {
            Ok(CardDavMcpService::new(
                carddav.clone(),
                logto.clone(),
                Arc::clone(&limiter),
            ))
        },
        session::CappedSessionManager::start(),
        StreamableHttpServerConfig::default().with_allowed_hosts(allowed_hosts),
    );

    let initialize_limiter = Arc::new(InitializeLimiter::new(
        INITIALIZE_REPLENISH,
        MAX_INITIALIZES_PER_IDENTITY,
    ));

    let mcp_routes = Router::new()
        .nest_service("/mcp", mcp_service)
        .route("/token/introspect", get(token_introspect::handler))
        .layer(middleware::from_fn_with_state(
            initialize_limiter,
            initialize_rate_limit,
        ))
        .layer(middleware::from_fn_with_state(
            auth_state.clone(),
            bearer_auth,
        ))
        // Keep this outermost within `mcp_routes`: oversized requests must be
        // rejected before JWT validation or rmcp's whole-body collection.
        .layer(RequestBodyLimitLayer::new(MAX_MCP_REQUEST_BYTES))
        .with_state(auth_state);

    Router::new()
        .route("/health", get(health))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/register", post(register))
        .merge(
            Router::new()
                .route("/authorize", get(oauth_proxy::authorize))
                .route("/oauth/callback", get(oauth_proxy::callback))
                .route("/token", post(oauth_proxy::token))
                .with_state(oauth_proxy::OAuthProxyState::new(
                    &config.authorization_server,
                    &config.resource_url,
                    config.oauth_redirect_uris.clone(),
                    &config.stalwart_audience,
                )),
        )
        .merge(mcp_routes)
        .layer(TraceLayer::new_for_http())
        .with_state(config)
}

async fn health() -> impl IntoResponse {
    axum::Json(serde_json::json!({
        "status": "healthy",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// Rate-limit only fresh streamable-HTTP sessions. Calls within the newly
/// created session use the independent read/write tool buckets, so the first
/// `whoami` cannot be consumed by the initialize charge.
async fn initialize_rate_limit(
    State(limiter): State<Arc<InitializeLimiter>>,
    request: Request<Body>,
    next: Next,
) -> axum::response::Response {
    if !is_fresh_mcp_session_request(&request) {
        return next.run(request).await;
    }
    let Some(token) = request.extensions().get::<AccessToken>() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing token extension\n",
        )
            .into_response();
    };
    let Some(identity) = request
        .extensions()
        .get::<crate::logto_oidc::AuthenticatedIdentity>()
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing identity extension\n",
        )
            .into_response();
    };
    let bearer_hash = crate::audit::token_hash(&token.0);
    if let Err(bucket) = limiter.check(&bearer_hash, Some(identity.user_id.as_str())) {
        // Refusing a session with no record of having done so is what made
        // the 2026-08-28 outage take a reconstruction rather than a query.
        // `bucket` is the whole diagnostic: `subject` means the shared
        // per-user quota, so the limit is too small for however many clients
        // are reconnecting; `bearer` means one token on its own.
        crate::metrics::INITIALIZE_REJECTED_TOTAL
            .with_label_values(&[bucket.as_str()])
            .inc();
        warn!(
            bucket = bucket.as_str(),
            token_hash = %bearer_hash,
            burst = MAX_INITIALIZES_PER_IDENTITY,
            replenish_secs = INITIALIZE_REPLENISH.as_secs(),
            "refused MCP initialize: rate limit"
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many MCP initialize requests; try again later\n",
        )
            .into_response();
    }
    next.run(request).await
}

fn is_fresh_mcp_session_request(request: &Request<Body>) -> bool {
    request.method() == Method::POST && request.headers().get("mcp-session-id").is_none()
}

fn parse_host(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1)?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    (!authority.is_empty()).then(|| authority.to_owned())
}

fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("carddav_mcp=info,tower_http=info,axum=info,info"));
    let otel_layer = telemetry::try_build_otel_layer();
    let json_layer = std::env::var("CARDDAV_MCP_LOG_FORMAT").as_deref() == Ok("json");
    let registry = tracing_subscriber::registry()
        .with(env_filter)
        .with(otel_layer);
    if json_layer {
        registry.with(fmt::layer().json()).init();
    } else {
        registry.with(fmt::layer().compact()).init();
    }
}

#[allow(clippy::expect_used)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler at startup");
    let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler at startup");
    tokio::select! {
        _ = sigterm.recv() => info!("received SIGTERM"),
        _ = sigint.recv() => info!("received SIGINT"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::SocketAddr;

    use axum::body::Body;
    use axum::http::{Request, header};
    use tower::ServiceExt;

    use super::*;

    fn test_config() -> Config {
        Config::new(
            "https://carddav-mcp.example.test",
            "https://login.example.test/oidc",
            "https://dav.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
    }

    fn router(config: Config) -> Router {
        let logto = LogtoValidationClient::new(
            &config.authorization_server,
            config.accepted_token_audiences(),
        )
        .unwrap();
        let carddav = CardDavClient::new(
            &config.stalwart_dav_base_url,
            None,
            config.dav_max_response_bytes,
        )
        .unwrap();
        let auth_state = AuthState {
            config: config.clone(),
            logto: logto.clone(),
            last_used: crate::last_used::LastUsedTracker::new(),
        };
        let limiter = Arc::new(crate::rate_limit::Limiter::new(100_000, 100_000).unwrap());
        build_router(config, auth_state, carddav, logto, limiter)
    }

    #[tokio::test]
    async fn health_is_public() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["status"], "healthy");
        assert_eq!(payload["version"], env!("CARGO_PKG_VERSION"));
    }

    #[tokio::test]
    async fn mcp_without_token_returns_401() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let authenticate = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(authenticate.contains("oauth-protected-resource/mcp"));
    }

    #[tokio::test]
    async fn oversized_mcp_body_is_rejected_before_authentication() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(
                        axum::http::header::CONTENT_LENGTH,
                        (MAX_MCP_REQUEST_BYTES + 1).to_string(),
                    )
                    .body(Body::from(vec![b'x'; MAX_MCP_REQUEST_BYTES + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn path_aware_metadata_endpoint_is_public() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-protected-resource/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
