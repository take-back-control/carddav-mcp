//! `carddav-mcp` - streamable-HTTP MCP access to Stalwart `CardDAV`.
//!
//! Inbound requests are authenticated against Logto (JWKS + JWT validation),
//! and the validated bearer is forwarded verbatim to Stalwart on every DAV
//! call. The service is stateless apart from bounded in-memory caches/sessions.

mod answer;
mod audit;
mod auth;
mod birthday;
mod birthday_scan;
mod carddav_client;
mod config;
mod contact_page;
mod contact_search;
mod contact_sync;
mod contact_write;
mod duplicates;
mod error_page;
mod fold;
mod last_used;
mod logto_oidc;
mod mcp;
mod metrics;
mod missing;
mod oauth_metadata;
mod oauth_proxy;
mod oauth_redirect;
mod orders;
mod origin_allowlist;
mod rate_limit;
mod session;
mod start_page;
mod suspicious;
mod telemetry;
mod token_introspect;
mod tool_access;
mod upstream;
mod vcard;
mod views;

#[cfg(test)]
mod fake_stalwart;
mod http_log;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::model::{ClientJsonRpcMessage, ClientRequest};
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
/// framing and future tool parameters. `rmcp`'s own limit is 4 MiB and applies
/// only after authentication.
const MAX_MCP_REQUEST_BYTES: usize = 1024 * 1024;

/// Below the 10 seconds `docker stop` waits before it kills the process.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(8);

/// `rmcp::service` logs the full text of tool errors at WARN, which can hold
/// contact data.
const DEFAULT_LOG_FILTER: &str = "info,rmcp=warn,rmcp::service=error";

#[tokio::main]
async fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--check-config") => return check_config(),
        Some(other) => anyhow::bail!("unknown option {other}; the only one is --check-config"),
    }
    init_tracing();
    metrics::init();
    let config = Config::from_env()?;
    let bind_addr = config.bind_addr;
    let metrics_bind_addr = config.metrics_bind_addr;
    let app = build_app(config)?;

    let listener = listen(bind_addr, "CARDDAV_MCP_BIND_ADDR").await?;
    info!(%bind_addr, "carddav-mcp listening (public)");

    let metrics_listener = listen(metrics_bind_addr, "CARDDAV_MCP_METRICS_BIND_ADDR").await?;
    info!(%metrics_bind_addr, "carddav-mcp metrics listening (internal)");
    serve(listener, app, metrics_listener).await
}

/// Opens the port. The error names the address and the setting it comes from.
async fn listen(address: std::net::SocketAddr, setting: &str) -> Result<TcpListener> {
    TcpListener::bind(address)
        .await
        .with_context(|| format!("cannot listen on {address} ({setting})"))
}

/// Values that were left as they are in `.env.example`.
fn example_values(vars: impl Iterator<Item = (String, String)>) -> Vec<String> {
    let mut names: Vec<String> = vars
        .filter(|(name, value)| {
            name.starts_with("CARDDAV_MCP_")
                && (value.contains("your-domain.example") || value.starts_with("replace-with-"))
        })
        .map(|(name, _)| name)
        .collect();
    names.sort();
    names
}

/// Reads all settings, prints what they lead to and exits. Contacts nobody.
#[allow(clippy::print_stdout)]
fn check_config() -> Result<()> {
    let unchanged =
        example_values(std::env::vars_os().filter_map(|(name, value)| {
            Some((name.into_string().ok()?, value.into_string().ok()?))
        }));
    anyhow::ensure!(
        unchanged.is_empty(),
        "still set to the example value: {}",
        unchanged.join(", ")
    );
    let config = Config::from_env()?;
    let tools = CardDavMcpService::router(&config.tool_access)?.list_all();
    // Also finds mistakes that only show when the parts are put together.
    drop(build_app(config.clone())?);
    println!("Settings are valid.");
    let names = std::env::vars_os().filter_map(|(name, _)| name.into_string().ok());
    for name in config::unknown_settings(names) {
        println!("Unknown setting, ignored: {name}");
    }
    println!(
        "Address:    {}",
        oauth_metadata::mcp_resource(&config.resource_url)
    );
    println!("Sign-in:    {}", config.authorization_server);
    println!("Contacts:   {}", config.stalwart_dav_base_url);
    println!("Tools ({}):", tools.len());
    for tool in tools {
        let reads = tool.annotations.as_ref().and_then(|a| a.read_only_hint) == Some(true);
        println!(
            "  {} ({})",
            tool.name,
            if reads { "reads" } else { "changes data" }
        );
    }
    Ok(())
}

/// Serves until SIGTERM or SIGINT, then lets running requests finish for up
/// to [`SHUTDOWN_DRAIN`].
async fn serve(listener: TcpListener, app: Router, metrics_listener: TcpListener) -> Result<()> {
    let metrics_app = Router::new().route("/metrics", get(metrics::metrics_handler));
    tokio::select! {
        result = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()) => result?,
        // No graceful shutdown here: an idle metrics server would drain at
        // once and end the select while tool calls are still running.
        result = axum::serve(metrics_listener, metrics_app) => result?,
        // An open SSE stream never finishes by itself.
        () = async {
            shutdown_signal().await;
            tokio::time::sleep(SHUTDOWN_DRAIN).await;
        } => {}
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
    let tools = Arc::new(CardDavMcpService::router(&config.tool_access)?);
    Ok(build_router(
        config, auth_state, carddav, logto, limiter, tools,
    ))
}

fn build_router(
    config: Config,
    auth_state: AuthState,
    carddav: CardDavClient,
    logto: LogtoValidationClient,
    limiter: Arc<Limiter>,
    tools: Arc<ToolRouter<CardDavMcpService>>,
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
                Arc::clone(&tools),
            ))
        },
        Arc::new(session::CappedSessionManager::new()),
        StreamableHttpServerConfig::default()
            .with_allowed_hosts(allowed_hosts)
            .with_allowed_origins(config.allowed_origins.clone()),
    );

    let initialize_limiter = Arc::new(InitializeLimiter::new(
        INITIALIZE_REPLENISH,
        MAX_INITIALIZES_PER_IDENTITY,
    ));
    let session_bindings = session::SessionIdentityBindings::new();

    let mcp_routes = Router::new()
        .nest_service("/mcp", mcp_service)
        .route("/token/introspect", get(token_introspect::handler))
        .layer(middleware::from_fn_with_state(
            initialize_limiter,
            initialize_rate_limit,
        ))
        .layer(middleware::from_fn_with_state(
            session_bindings,
            session::bind_session_identity,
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
        .route(
            "/",
            get(start_page::show).with_state(start_page::StartPage::new(
                &oauth_metadata::mcp_resource(&config.resource_url),
            )),
        )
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
                .layer(middleware::from_fn(error_page::readable))
                .with_state(oauth_proxy::OAuthProxyState::new(
                    &config.authorization_server,
                    &config.resource_url,
                    config.oauth_redirect_uris.clone(),
                    &config.stalwart_audience,
                )),
        )
        .merge(mcp_routes)
        .layer(TraceLayer::new_for_http().make_span_with(http_log::request_span::<Body>))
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
/// `whoami` cannot be consumed by the initialize charge. `server/discover` is
/// free: it opens no session, and clients send it right before `initialize`.
async fn initialize_rate_limit(
    State(limiter): State<Arc<InitializeLimiter>>,
    request: Request<Body>,
    next: Next,
) -> axum::response::Response {
    if !is_fresh_mcp_session_request(&request) {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, MAX_MCP_REQUEST_BYTES).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let is_discover = is_discover_request(&body);
    let request = Request::from_parts(parts, Body::from(body));
    if is_discover {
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
    if limiter.check(&identity.user_id).is_err() {
        crate::metrics::INITIALIZE_REJECTED_TOTAL.inc();
        warn!(
            status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
            method = http_log::method_class(request.method()),
            path_class = http_log::path_class(request.uri().path()),
            reason = "initialize_quota_exhausted",
            token_hash = %crate::audit::token_hash(&token.0),
            burst = MAX_INITIALIZES_PER_IDENTITY,
            replenish_secs = INITIALIZE_REPLENISH.as_secs(),
            "refused MCP initialize: rate limit"
        );
        return initialize_rate_limited();
    }
    next.run(request).await
}

/// The 429 for an exhausted initialize bucket: a JSON-RPC error, because MCP
/// clients report plain text as a broken server.
fn initialize_rate_limited() -> axum::response::Response {
    let retry_after_secs = INITIALIZE_REPLENISH.as_secs();
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": serde_json::Value::Null,
        "error": {
            "code": crate::audit::RATE_LIMITED_CODE,
            "message": format!(
                "too many MCP session handshakes for this identity; retry in {retry_after_secs}s"
            ),
        }
    });
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(
            axum::http::header::RETRY_AFTER,
            retry_after_secs.to_string(),
        )],
        axum::Json(body),
    )
        .into_response()
}

fn is_fresh_mcp_session_request(request: &Request<Body>) -> bool {
    // rmcp opens a new session when the header is not readable text.
    request.method() == Method::POST
        && request
            .headers()
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .is_none()
}

/// Decodes the body with the type rmcp uses, so both agree on the method. The
/// `Mcp-Method` header is not proof: rmcp accepts some `initialize` requests
/// whose header names another method.
fn is_discover_request(body: &[u8]) -> bool {
    matches!(
        serde_json::from_slice(body),
        Ok(ClientJsonRpcMessage::Request(request))
            if matches!(request.request, ClientRequest::DiscoverRequest(_))
    )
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

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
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

    #[tokio::test]
    async fn a_taken_port_is_named_with_its_setting() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = taken.local_addr().unwrap();
        let error = listen(address, "SETTING").await.unwrap_err().to_string();
        assert_eq!(error, format!("cannot listen on {address} (SETTING)"));
    }

    #[test]
    fn example_values_are_found_by_name() {
        let vars = include_str!("../.env.example")
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let own = [
            ("CARDDAV_MCP_LOG_FORMAT", "json"),
            ("OTHER", "https://a.your-domain.example"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let found = super::example_values(vars.chain(own));
        for name in ["AUTHORIZATION_SERVER", "DCR_CLIENT_ID", "RESOURCE_URL"] {
            assert!(found.contains(&format!("CARDDAV_MCP_{name}")), "{found:?}");
        }
        assert!(
            !found
                .iter()
                .any(|name| name.ends_with("LOG_FORMAT") || name == "OTHER")
        );
    }

    pub fn test_config() -> Config {
        Config::new(
            "https://carddav-mcp.example.test",
            "https://login.example.test/oidc",
            "https://dav.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
    }

    /// A bearer the test router treats as validated (see
    /// `LogtoValidationClient::seed_validated_token`).
    pub const TEST_BEARER: &str = "test-bearer";
    /// A valid bearer of another user.
    const OTHER_BEARER: &str = "other-bearer";

    pub const INITIALIZE_BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"harness","version":"1"}}}"#;

    pub fn router(config: Config) -> Router {
        let logto = LogtoValidationClient::new(
            &config.authorization_server,
            config.accepted_token_audiences(),
        )
        .unwrap();
        for (bearer, subject) in [
            (TEST_BEARER, "test-subject"),
            (OTHER_BEARER, "other-subject"),
        ] {
            logto.seed_validated_token(
                bearer,
                &crate::logto_oidc::AuthenticatedIdentity {
                    user_id: subject.to_owned(),
                    email: None,
                    name: None,
                    exp: None,
                },
            );
        }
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
        let tools = Arc::new(CardDavMcpService::router(&config.tool_access).unwrap());
        build_router(config, auth_state, carddav, logto, limiter, tools)
    }

    pub async fn mcp_request(
        router: &Router,
        bearer: &str,
        method: &str,
        session: Option<&str>,
        body: impl Into<Body>,
    ) -> axum::response::Response {
        let mut request = Request::builder()
            .method(method)
            .uri("/mcp")
            .header(header::HOST, "carddav-mcp.example.test")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(session) = session {
            request = request.header("mcp-session-id", session);
        }
        router
            .clone()
            .oneshot(request.body(body.into()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn initialize_names_this_server_and_not_the_sdk() {
        let response = mcp_request(
            &router(test_config()),
            TEST_BEARER,
            "POST",
            None,
            INITIALIZE_BODY,
        )
        .await;
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains(r#""name":"carddav-mcp""#), "{body}");
    }

    /// Opens a session for [`TEST_BEARER`] and returns its id.
    async fn open_session(router: &Router) -> String {
        let response = mcp_request(router, TEST_BEARER, "POST", None, INITIALIZE_BODY).await;
        response.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned()
    }

    /// Calls one tool in a new session, against the DAV server at `dav`, and
    /// returns the whole answer.
    pub async fn call_tool(dav: &str, name: &str, arguments: serde_json::Value) -> String {
        let mut config = test_config();
        config.stalwart_dav_base_url = dav.to_owned();
        let router = router(config);
        let session = open_session(&router).await;
        let initialized = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        mcp_request(&router, TEST_BEARER, "POST", Some(&session), initialized).await;
        let call = serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        });
        let response = mcp_request(
            &router,
            TEST_BEARER,
            "POST",
            Some(&session),
            call.to_string(),
        )
        .await;
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn a_book_without_read_does_not_fail_a_call_over_all_books() {
        use crate::fake_stalwart::{FakeStalwart, OWNER_PRIVILEGES, READ_PRIVILEGES};

        // A book without `read` is left out. One that is refused although it
        // was listed as readable (a share just revoked) makes the answer
        // incomplete.
        for (privileges, complete) in [(&["write-content"][..], true), (READ_PRIVILEGES, false)] {
            let fake = FakeStalwart::start(crate::vcard::Version::V3, true).await;
            fake.with(|state| {
                state.add_book(
                    "/dav/card/u/default/",
                    "Contacts",
                    "/dav/pal/u/",
                    OWNER_PRIVILEGES,
                    false,
                );
                state.add_book(
                    "/dav/card/o/team/",
                    "Team",
                    "/dav/pal/o/",
                    privileges,
                    false,
                );
                state.seed(
                    "/dav/card/u/default/a.vcf",
                    "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a\r\nFN:Ada\r\nBDAY:1990-11-01\r\nEND:VCARD\r\n",
                );
                state.forbidden_prefix = Some("/dav/card/o/".to_owned());
            });
            let dav = fake.server.uri();
            let found =
                call_tool(&dav, "search_contacts", serde_json::json!({"query": "Ada"})).await;
            assert!(found.contains(r#""full_name":"Ada""#), "{found}");
            assert!(
                found.contains(&format!(r#""complete":{complete}"#)),
                "{found}"
            );
            let birthdays = serde_json::json!({"reference_date": "2026-10-31"});
            let found = call_tool(&dav, "upcoming_birthdays", birthdays).await;
            assert!(found.contains(r#""full_name":"Ada""#), "{found}");
            assert!(
                found.contains(&format!(r#""unreadable_books":{}"#, u8::from(!complete))),
                "{found}"
            );
            let found = call_tool(&dav, "find_duplicate_contacts", serde_json::json!({})).await;
            assert!(found.contains(r#""contacts_scanned":1"#), "{found}");
            assert!(
                found.contains(&format!(r#""unreadable_books":{}"#, u8::from(!complete))),
                "{found}"
            );
            // Asked for by name, the refusal is the answer.
            for (tool, arguments) in [
                (
                    "search_contacts",
                    serde_json::json!({"query": "Ada", "addressbook_href": "/dav/card/o/team/"}),
                ),
                (
                    "upcoming_birthdays",
                    serde_json::json!({"addressbook_href": "/dav/card/o/team/"}),
                ),
                (
                    "find_duplicate_contacts",
                    serde_json::json!({"addressbook_href": "/dav/card/o/team/"}),
                ),
            ] {
                let refused = call_tool(&dav, tool, arguments).await;
                assert!(refused.contains("not shared with you"), "{refused}");
            }
        }
    }

    #[tokio::test]
    async fn a_group_comes_with_the_names_of_its_people() {
        let fake = fake_stalwart::FakeStalwart::start(vcard::Version::V3, true).await;
        fake.with(|state| {
            for (name, card) in [
                ("g", "FN:Choir\r\nX-ADDRESSBOOKSERVER-KIND:group\r\nX-ADDRESSBOOKSERVER-MEMBER:urn:uuid:A1\r\nX-ADDRESSBOOKSERVER-MEMBER:urn:uuid:gone"),
                ("a1", "FN:Ada\r\nitem1.EMAIL;TYPE=WORK:ada@kanjo.sg\r\nEMAIL:two@kanjo.sg"),
                ("b", "FN:Ben"),
                ("c", "N:Lovelace;Cy;;;\r\nFN:"),
                ("h", "FN:Quartet\r\nX-ADDRESSBOOKSERVER-KIND:group\r\nX-ADDRESSBOOKSERVER-MEMBER:urn:uuid:c"),
            ] {
                state.seed(
                    &format!("/dav/card/u/default/{name}.vcf"),
                    &format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{name}\r\n{card}\r\nEND:VCARD\r\n"),
                );
            }
        });
        let search = async |query: &str| {
            let arguments =
                serde_json::json!({"query": query, "addressbook_href": "/dav/card/u/default/"});
            call_tool(&fake.server.uri(), "search_contacts", arguments).await
        };
        let found = search("choir").await;
        let people = r#""people_in_groups":[{"email":"ada@kanjo.sg","name":"Ada","uid":"a1"}]"#;
        assert!(found.contains(people), "{found}");
        assert!(found.contains(r#""people_missing":true"#), "{found}");
        let found = search("quartet").await;
        assert!(
            found.contains(r#"[{"name":"Cy Lovelace","uid":"c"}]"#),
            "{found}"
        );
        assert!(!found.contains("people_missing"), "{found}");
        let found = search("ben").await;
        assert!(!found.contains("people_in_groups"), "{found}");
    }

    #[tokio::test]
    async fn a_session_is_refused_to_another_user() {
        let router = router(test_config());
        let id = open_session(&router).await;
        let other = mcp_request(&router, OTHER_BEARER, "DELETE", Some(&id), Body::empty()).await;
        assert_eq!(other.status(), StatusCode::NOT_FOUND);
        let owner = mcp_request(&router, TEST_BEARER, "DELETE", Some(&id), Body::empty()).await;
        assert_eq!(owner.status(), StatusCode::ACCEPTED);
    }

    /// The `_meta` keys of protocol 2026-07-28 select rmcp's session-less path
    /// whatever version they name, and a call there would run outside the
    /// session cap and session ownership. `server/discover` must look unknown,
    /// so that clients fall back to `initialize`.
    #[tokio::test]
    async fn protocol_without_sessions_is_refused() {
        let router = router(test_config());
        let session = open_session(&router).await;
        let initialized = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        mcp_request(&router, TEST_BEARER, "POST", Some(&session), initialized).await;
        for (method, version, status, code) in [
            ("tools/list", "2026-07-28", StatusCode::BAD_REQUEST, -32022),
            ("tools/list", "2025-11-25", StatusCode::BAD_REQUEST, -32022),
            ("tools/call", "2026-07-28", StatusCode::BAD_REQUEST, -32022),
            ("tools/call", "2025-11-25", StatusCode::BAD_REQUEST, -32022),
            (
                "server/discover",
                "2026-07-28",
                StatusCode::NOT_FOUND,
                -32601,
            ),
            (
                "server/discover",
                "2025-11-25",
                StatusCode::NOT_FOUND,
                -32601,
            ),
        ] {
            let body = serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": method,
                "params": {"name": "whoami", "arguments": {}, "_meta": {
                    "io.modelcontextprotocol/protocolVersion": version,
                    "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
                    "io.modelcontextprotocol/clientCapabilities": {},
                }},
            });
            for in_session in [None, Some(&session)] {
                let mut request = Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::HOST, "carddav-mcp.example.test")
                    .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ACCEPT, "application/json, text/event-stream")
                    .header("mcp-protocol-version", version)
                    .header("mcp-method", method)
                    .header("mcp-name", "whoami");
                if let Some(session) = in_session {
                    request = request.header("mcp-session-id", session);
                }
                let request = request.body(Body::from(body.to_string())).unwrap();
                let response = router.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), status, "{method} {version}");
                let body = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"]["code"], code, "{method} {version}: {body}");
            }
        }
        // The refusals above must not end the session.
        let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let response = mcp_request(&router, TEST_BEARER, "POST", Some(&session), list).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Clients that probe with `server/discover` need one slot per connect. The
    /// body decides, so an `initialize` cannot pass as a probe.
    #[tokio::test]
    async fn discover_does_not_use_an_initialize_slot() {
        let router = router(test_config());
        let discover = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},
            "io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let send = |body: &'static str| {
            let request = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "carddav-mcp.example.test")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("mcp-protocol-version", "2026-07-28")
                .header("mcp-method", "server/discover")
                .body(Body::from(body))
                .unwrap();
            router.clone().oneshot(request)
        };
        for _ in 0..MAX_INITIALIZES_PER_IDENTITY {
            let response = send(discover).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            open_session(&router).await;
        }
        let response = send(INITIALIZE_BODY).await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let response = send(discover).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn unreadable_session_id_counts_as_a_new_session() {
        let router = router(test_config());
        for _ in 0..MAX_INITIALIZES_PER_IDENTITY {
            let response =
                mcp_request(&router, TEST_BEARER, "POST", Some("é"), INITIALIZE_BODY).await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let response = mcp_request(&router, TEST_BEARER, "POST", Some("é"), INITIALIZE_BODY).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn delete_contact_deletes_a_card_but_never_a_collection() {
        let fake = crate::fake_stalwart::FakeStalwart::start(crate::vcard::Version::V3, true).await;
        let card = "/dav/card/u/default/a.vcf";
        fake.with(|state| {
            state.seed(
                card,
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a\r\nFN:Ada\r\nN:;Ada;;;\r\nEND:VCARD\r\n",
            )
        });
        let mut config = test_config();
        config.stalwart_dav_base_url = fake.server.uri();
        let router = router(config);
        let session = open_session(&router).await;
        let initialized = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        mcp_request(&router, TEST_BEARER, "POST", Some(&session), initialized).await;
        for href in ["/dav/card/u/default/", card] {
            let call = serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "delete_contact", "arguments": {"contact_href": href}},
            });
            let response = mcp_request(
                &router,
                TEST_BEARER,
                "POST",
                Some(&session),
                call.to_string(),
            )
            .await;
            axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
        }
        let requests = fake.with(|state| state.requests.clone());
        let deletes: Vec<_> = requests
            .iter()
            .filter(|(method, _)| method == "DELETE")
            .collect();
        assert_eq!(deletes, [&("DELETE".to_owned(), card.to_owned())]);
        assert!(fake.with(|state| state.cards.is_empty()));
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
    async fn sigterm_lets_a_running_request_finish() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
            .mount(&upstream)
            .await;
        let mut config = test_config();
        config.authorization_server = upstream.uri();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let server = tokio::spawn(serve(listener, router(config), metrics_listener));
        let request = tokio::spawn(
            reqwest::Client::new()
                .post(url)
                .body("grant_type=refresh_token&refresh_token=x")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .send(),
        );
        while upstream.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert_eq!(request.await.unwrap().unwrap().status(), StatusCode::OK);
        server.await.unwrap().unwrap();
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

    #[tokio::test]
    async fn refused_bearer_gets_invalid_token_challenge() {
        let response = router(test_config())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(header::AUTHORIZATION, "Bearer not-a-jwt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap();
        assert!(
            challenge.contains(r#"error="invalid_token""#),
            "{challenge}"
        );
    }

    /// Status of an authenticated `initialize` carrying `origin`, if any.
    async fn initialize_status_with_origin(config: Config, origin: Option<&str>) -> StatusCode {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::HOST, "carddav-mcp.example.test")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream");
        if let Some(origin) = origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        router(config)
            .oneshot(builder.body(Body::from(INITIALIZE_BODY)).unwrap())
            .await
            .unwrap()
            .status()
    }

    /// MCP transport: servers MUST validate `Origin`. Non-browser clients
    /// send none and must still pass.
    #[tokio::test]
    async fn mcp_without_origin_passes() {
        assert_eq!(
            initialize_status_with_origin(test_config(), None).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn mcp_from_allowed_origin_passes() {
        // The default list holds the public URL's origin.
        assert_eq!(
            initialize_status_with_origin(test_config(), Some("https://carddav-mcp.example.test"))
                .await,
            StatusCode::OK
        );
        let mut config = test_config();
        config.allowed_origins =
            crate::origin_allowlist::parse_allowed_origins("https://app.example.test").unwrap();
        for origin in ["https://app.example.test", "https://app.example.test:8443"] {
            assert_eq!(
                initialize_status_with_origin(config.clone(), Some(origin)).await,
                StatusCode::OK,
                "{origin}"
            );
        }
    }

    #[tokio::test]
    async fn mcp_from_foreign_origin_is_403() {
        assert_eq!(
            initialize_status_with_origin(test_config(), Some("https://evil.example.test")).await,
            StatusCode::FORBIDDEN
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod log_hygiene_tests {
    //! Every request input carries a sentinel; none may reach the log, at
    //! any level, while the app rejects (401, 429, 400) and serves requests.
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    use super::tests::{INITIALIZE_BODY, TEST_BEARER, mcp_request, test_config};
    use super::*;

    const SENTINEL: &str = "sntl7q";

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Serializes tests that install a capturing subscriber. The extra dispatch
    /// matters: with only one alive, tracing lets a parallel test without a
    /// subscriber switch a call site off for every thread.
    async fn capture_lock() -> (tokio::sync::MutexGuard<'static, ()>, tracing::Dispatch) {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let guard = LOCK.lock().await;
        (
            guard,
            tracing::Dispatch::new(tracing_subscriber::registry()),
        )
    }

    fn with_sentinels(mut rb: axum::http::request::Builder) -> axum::http::request::Builder {
        rb = rb
            .header(header::HOST, "carddav-mcp.example.test")
            .header(header::COOKIE, format!("session={SENTINEL}-cookie"))
            .header(header::USER_AGENT, format!("{SENTINEL}-agent"))
            .header("mcp-session-id-x", format!("{SENTINEL}-hdr"));
        rb
    }

    fn app() -> Router {
        let mut cfg = test_config();
        cfg.dcr_client_id = Some("dcr-client".to_owned());
        cfg.oauth_redirect_uris = vec!["https://client.example.test/cb".to_owned()];
        super::tests::router(cfg)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // one scenario: every rejection path in turn
    async fn no_request_secret_reaches_the_log() {
        let _capture = capture_lock().await;
        let cap = Capture::default();
        let sub = tracing_subscriber::registry()
            .with(EnvFilter::new("trace"))
            .with(fmt::layer().json().with_writer(cap.clone()));
        let guard = tracing::subscriber::set_default(sub);

        let mut statuses = Vec::new();

        // 401: no credential, sentinels everywhere else.
        let r = app()
            .oneshot(
                with_sentinels(Request::builder().method("POST"))
                    .uri(format!("/mcp?code={SENTINEL}-query"))
                    .body(Body::from(format!("{{\"x\":\"{SENTINEL}-body\"}}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        statuses.push(r.status());

        // 401: presented credential refused.
        for auth in [format!("Bearer {SENTINEL}-bearer")] {
            let r = app()
                .oneshot(
                    with_sentinels(Request::builder().method("POST"))
                        .uri(format!("/mcp?token={SENTINEL}-query"))
                        .header(header::AUTHORIZATION, auth)
                        .body(Body::from(format!("{SENTINEL}-body")))
                        .unwrap(),
                )
                .await
                .unwrap();
            statuses.push(r.status());
        }

        // OAuth endpoints carrying codes, state and redirect URIs.
        for (method, uri, body) in [
            (
                "GET",
                format!("/oauth/callback?code={SENTINEL}-code&state={SENTINEL}-state"),
                String::new(),
            ),
            (
                "GET",
                format!(
                    "/authorize?response_type=code&client_id=dcr-client&state={SENTINEL}-state\
                     &redirect_uri=https%3A%2F%2F{SENTINEL}.example.test%2Fcb"
                ),
                String::new(),
            ),
            (
                "POST",
                "/token".to_owned(),
                format!(
                    "grant_type=authorization_code&code={SENTINEL}-code\
                     &redirect_uri=https%3A%2F%2F{SENTINEL}.example.test%2Fcb"
                ),
            ),
            (
                "POST",
                "/register".to_owned(),
                format!("{{\"redirect_uris\":[\"https://{SENTINEL}.example.test/cb\"]}}"),
            ),
        ] {
            let content_type = if uri == "/register" {
                "application/json"
            } else {
                "application/x-www-form-urlencoded"
            };
            let r = app()
                .oneshot(
                    with_sentinels(Request::builder().method(method))
                        .uri(uri)
                        .header(header::CONTENT_TYPE, content_type)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            statuses.push(r.status());
        }

        // 429: authenticated initializes until the session quota refuses.
        let router = app();
        let mut throttled = false;
        for _ in 0..=MAX_INITIALIZES_PER_IDENTITY {
            let r = router
                .clone()
                .oneshot(
                    with_sentinels(Request::builder().method("POST"))
                        .uri(format!("/mcp?k={SENTINEL}-query"))
                        .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::ACCEPT, "application/json, text/event-stream")
                        .body(Body::from(INITIALIZE_BODY))
                        .unwrap(),
                )
                .await
                .unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                throttled = true;
                assert_eq!(r.headers()[header::RETRY_AFTER], "60");
                let body = axum::body::to_bytes(r.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"]["code"], crate::audit::RATE_LIMITED_CODE);
                break;
            }
        }
        drop(guard);

        assert!(
            throttled,
            "the initialize quota must refuse within its capacity"
        );
        assert_eq!(
            &statuses[..2],
            &[StatusCode::UNAUTHORIZED; 2],
            "{statuses:?}"
        );
        let text = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains("\"reason\":\"missing_credential\"")
                && text.contains("\"reason\":\"token_rejected\"")
                    | text.contains("\"reason\":\"app_password_refused\"")
                && text.contains("\"reason\":\"initialize_quota_exhausted\""),
            "each rejection logs one fixed-field WARN line:\n{text}"
        );
        let leaked: Vec<&str> = text
            .lines()
            .filter(|l| l.to_ascii_lowercase().contains(SENTINEL))
            .collect();
        assert!(
            leaked.is_empty(),
            "sentinel reached the log:\n{}",
            leaked.join("\n")
        );
    }

    /// Tool errors quote hrefs and stored card lines.
    #[tokio::test]
    async fn default_filter_keeps_tool_errors_out_of_the_log() {
        let _capture = capture_lock().await;
        let cap = Capture::default();
        let sub = tracing_subscriber::registry()
            .with(EnvFilter::new(DEFAULT_LOG_FILTER))
            .with(fmt::layer().with_writer(cap.clone()));
        let _guard = tracing::subscriber::set_default(sub);

        let router = app();
        let mut session: Option<String> = None;
        let mut answer = String::new();
        for body in [
            INITIALIZE_BODY.to_owned(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_owned(),
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"get_contact","arguments":{{"contact_href":"https://elsewhere.test/{SENTINEL}.vcf"}}}}}}"#
            ),
        ] {
            let response =
                mcp_request(&router, TEST_BEARER, "POST", session.as_deref(), body).await;
            session = session.or_else(|| {
                let id = response.headers().get("mcp-session-id")?;
                Some(id.to_str().unwrap().to_owned())
            });
            let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            answer = String::from_utf8(bytes.to_vec()).unwrap();
        }

        assert!(answer.contains(SENTINEL), "the tool must fail: {answer}");
        let text = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        // The token carries no email; the line must still name the user.
        let user = crate::audit::identity_hash("test-subject");
        assert!(
            text.lines()
                .any(|line| line.contains("get_contact") && line.contains(&user)),
            "no audit line with the user:\n{text}"
        );
        assert!(!text.contains(SENTINEL), "sentinel in the log:\n{text}");
    }

    #[tokio::test]
    async fn the_body_of_a_dav_401_stays_out_of_the_log() {
        let _capture = capture_lock().await;
        let cap = Capture::default();
        let sub = tracing_subscriber::registry()
            .with(EnvFilter::new(DEFAULT_LOG_FILTER))
            .with(fmt::layer().with_writer(cap.clone()));
        let _guard = tracing::subscriber::set_default(sub);

        let dav = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(401).set_body_string(SENTINEL))
            .mount(&dav)
            .await;
        super::tests::call_tool(&dav.uri(), "whoami", serde_json::json!({})).await;

        let text = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("rejected bearer"), "no 401 line:\n{text}");
        assert!(!text.contains(SENTINEL), "body in the log:\n{text}");
    }
}
