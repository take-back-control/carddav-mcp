# carddav-mcp

Connects an AI assistant to [Stalwart](https://stalw.art) address books over
CardDAV, acting on behalf of the signed-in address-book owner.

Part of [Take Back Control](https://github.com/take-back-control): self-hosted MCP servers
for services you run or own.

## What it can do

| Tool | Access | What it does |
|---|---|---|
| `create_contact` | write · additive | Create a contact in an address book as vCard 3.0 (default) or 4.0 (`contact.version`). |
| `delete_contact` | write · destructive | Permanently delete one CardDAV contact by href, optionally requiring its current ETag. |
| `find_duplicate_contacts` | read | List contacts that are likely the same person, by name, email or phone, across one or all address books. |
| `get_contact` | read | Fetch one contact by href, in the server's default vCard rendering or in `version`. |
| `list_address_books` | read | List every address book the user can reach, their own and the ones shared with them, each with `owner`, `shared` and `rights`. |
| `list_contacts` | read | List contacts in one address book, one page at a time in href order, with `next_cursor` for the following page. |
| `search_contacts` | read | Search contacts by name, email, phone, organisation, postal address, job, category or note in one or all address books, or the groups of a contact by its `uid`. |
| `sync_contacts` | read | Report what changed in one address book since a `sync_token`: cards added or changed and hrefs deleted, plus the next `sync_token`. |
| `upcoming_birthdays` | read | List contacts whose birthday falls within the next N days, across one or all address books. |
| `update_contact` | write · destructive | Update only the supplied fields of a contact and keep everything else as stored. |
| `whoami` | read | Return the authenticated Logto identity and discovered CardDAV principal/home. |

*Access* comes from each tool's MCP annotations (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`). Clients use them to decide what to confirm
with you first.

There is no tool that grants or revokes a share, on purpose: the server acts as
whoever presented the bearer, so an agent holding the owner's session cannot
widen access to the owner's contacts.

Clients that support [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview)
show contacts and upcoming birthdays as cards. The view is a
static page without network access; other clients get the same result as text.

More detail:

- [Contact model](docs/contacts.md): vCard 3.0/4.0, patching, paging, sync
- [vCard inventory](docs/vcard-inventory.md): every property and parameter
- [Sharing and sync](docs/sharing-and-sync.md)
- [Logto and Stalwart setup](docs/logto-stalwart-setup.md)

## Quick start

```sh
docker run --rm --platform linux/amd64 -p 3000:3000 --env-file .env ghcr.io/take-back-control/carddav-mcp:latest
```

First register the server with Logto and Stalwart, as described in the
[setup guide](docs/logto-stalwart-setup.md), then copy [`.env.example`](.env.example) to
`.env` and fill it in. [`compose.yaml`](compose.yaml) does the same with Docker
Compose. The image is `linux/amd64` only. On an ARM machine, such as an Apple silicon Mac, Docker has to emulate it. Behind a
reverse proxy, keep streaming responses unbuffered (Caddy:
`flush_interval -1`).

Then add `https://<your-host>/mcp` as a remote MCP server in your client.

## Connecting a client

| Client | How |
|---|---|
| Claude (web, desktop, mobile) | Customize → Connectors → Add → Add custom connector → `https://<your-host>/mcp` |
| ChatGPT | Plugins → + → Add custom MCP server → `https://<your-host>/mcp` (OAuth) |
| Claude Code | `claude mcp add --transport http carddav https://<your-host>/mcp` |
| Other | Any client that speaks MCP Streamable HTTP |

Every client's OAuth callback must be listed in `CARDDAV_MCP_OAUTH_REDIRECT_URIS`.
Entries match exactly, except that a loopback `http` entry matches any port
(RFC 8252 §7.3).

## Authentication

OAuth 2.1 with [Logto](https://logto.io). The server publishes RFC 9728
protected-resource metadata and an RFC 8414 authorization-server document, and
proxies `/authorize`, `/token` and `/oauth/callback` to Logto on its own
origin. `/register` is an RFC 7591 shim: it checks the requested redirect URIs
against the allowlist and returns the one pre-provisioned public Logto client
(`CARDDAV_MCP_DCR_CLIENT_ID`). A registration with an unlisted or missing
redirect URI gets `400 invalid_redirect_uri`. Requested scopes:
`openid profile email offline_access`.

The bearer must be a JWT with the configured issuer, audience and a valid
signature; it is then forwarded unchanged to Stalwart over HTTPS. The server
never accepts or stores Basic credentials or app passwords and keeps no
database. Sessions and rate-limit buckets are bounded and in memory; a restart
drops them and any login in progress.

Logto-compatible only: the issuer must expose `/auth`, `/token`, `/jwks` and
`/me` in Logto's layout. Other OIDC providers need discovery support that is
not implemented.

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `CARDDAV_MCP_RESOURCE_URL` | yes | — | Public origin without `/mcp`; also the JWT audience |
| `CARDDAV_MCP_AUTHORIZATION_SERVER` | yes | — | Logto OIDC issuer base |
| `CARDDAV_MCP_STALWART_DAV_BASE_URL` | yes | — | Public HTTPS origin serving Stalwart DAV |
| `CARDDAV_MCP_DCR_CLIENT_ID` | for OAuth clients | unset (`/register` off) | Pre-provisioned public PKCE client returned by `/register` |
| `CARDDAV_MCP_OAUTH_REDIRECT_URIS` | for OAuth clients | empty | Comma-separated client callback allowlist |
| `CARDDAV_MCP_ALLOWED_ORIGINS` | no | public origin + `http://localhost`, `http://127.0.0.1`, `http://[::1]` | Comma-separated browser `Origin` allowlist for `/mcp` (scheme required, `null` allowed, no port = any port) |
| `CARDDAV_MCP_STALWART_AUDIENCE` | no | the resource URL | Absolute resource indicator Stalwart accepts |
| `CARDDAV_MCP_READ_ONLY` | no | `false` | `true` offers only the tools that change nothing |
| `CARDDAV_MCP_TOOLS` | no | all | Comma-separated tools to offer; `*` stands for any text, as in `list_*` |
| `CARDDAV_MCP_DISABLED_TOOLS` | no | none | Comma-separated tools to switch off, also with `*`. Wins over the two settings above. A name that matches no tool stops startup |
| `CARDDAV_MCP_BIND_ADDR` | no | `0.0.0.0:3000` | Public HTTP listener |
| `CARDDAV_MCP_METRICS_BIND_ADDR` | no | `127.0.0.1:9090`, or `<POD_IP>:9090` | Prometheus listener; keep it internal |
| `POD_IP` | no | — | Kubernetes pod IP (IPv4 or IPv6); used for the metrics listener when the variable above is unset |
| `CARDDAV_MCP_RATE_LIMIT_READS_PER_MIN` | no | `60` | Per-identity read quota |
| `CARDDAV_MCP_RATE_LIMIT_WRITES_PER_MIN` | no | `30` | Per-identity write quota |
| `CARDDAV_MCP_DAV_MAX_RESPONSE_BYTES` | no | `8388608` | Largest DAV response body accepted |
| `CARDDAV_MCP_TRUSTED_PROXY_HOPS` | no | `1` | Number of proxies in front of the server that append to `X-Forwarded-For`. Too high lets the client choose the recorded address, too low records a proxy. The outermost proxy must replace a header sent by the client |
| `CARDDAV_MCP_STALWART_CONNECT_IP` | no | DNS | Fixed IP to dial for the DAV host, keeping its name for TLS and `Host` |
| `CARDDAV_MCP_LOG_FORMAT` | no | compact | `json` for structured logs |
| `RUST_LOG` | no | `info,rmcp=warn,rmcp::service=error` | Tracing filter |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | unset (off) | Enables OTLP trace export |

A tool that is switched off is missing from the list and refused when called.

To check your settings without starting the server:

```sh
docker run --rm --platform linux/amd64 --env-file .env ghcr.io/take-back-control/carddav-mcp:latest --check-config
```

Public resource, IdP and DAV URLs must use HTTPS; plain HTTP is accepted only
for loopback development URLs.

## Security

- **Transport:** Streamable HTTP. `Host` is checked against the public host plus
  loopback, and `Origin` against `CARDDAV_MCP_ALLOWED_ORIGINS`. A foreign `Origin`
  gets `403`; requests without `Origin` (non-browser clients) are accepted.
- **Logging:** method, path, status and fixed reason codes only. Never tokens, query
  strings, request bodies, contact contents or personal data. Identities and
  resources appear as pseudonymous hashes. Do not run with `RUST_LOG=debug` in
  production: the MCP SDK logs full tool results at debug level.
- **DAV access** is confined to the configured origin, and request and
  response bodies are bounded.
- **Image:** distroless, non-root, digest-pinned base; every release image is scanned with
  Trivy before it is published.
- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Operations

Health: `GET /health` (status, version). Metrics: `127.0.0.1:9090/metrics`
(Prometheus; see `CARDDAV_MCP_METRICS_BIND_ADDR`). `GET /token/introspect` is
bearer-protected and returns only the caller's own identity, expiry and
last-used time.

Deployment: run the image behind an HTTPS reverse proxy, pin it by tag (`X.Y.Z`,
without `v`) and digest and keep the metrics port internal. [`compose.yaml`](compose.yaml) is
the smallest example; [`docs/kubernetes.yaml`](docs/kubernetes.yaml) is a
restricted, non-root Kubernetes starting point.

## Compatibility

| | |
|---|---|
| MCP protocol | up to 2025-11-25, negotiated via `initialize`; 2026-07-28 and `server/discover`: no |
| SDK | rmcp 3 |
| Rust | 1.93 |
| Tested with | Logto (identity), Stalwart (CardDAV) |

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## License

MIT — © 2026 Julian Lindner, as in [LICENSE](LICENSE).
