# carddav-mcp

Rust (`axum` + `rmcp`) streamable-HTTP MCP server for Stalwart CardDAV.
Self-contained: no shared crate, no wrapped third-party CardDAV MCP server.
Configuration is in `README.md`, the contact model in `docs/`.

## Verification

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo deny check
```

Clippy runs with `pedantic` and `nursery`. The minimum Rust is 1.93, which CI
uses. A new advisory can break an unchanged lockfile: `advisories.yml` checks
daily, and the fix is usually `cargo update`.

## Code map

- `src/vcard/`: lossless vCard 3.0/4.0 model, property registry, converter and
  patch applier. `docs/vcard-inventory.md` changes with `registry.rs`.
- `src/mcp.rs`: the tools; maps input and output only.
- `src/carddav_client.rs`: DAV requests and XML.
- `src/contact_write.rs`: read, patch, PUT, read back, undo on disagreement.
- `src/contact_page.rs`, `contact_sync.rs`, `birthday_scan.rs`: paged reads.
- `src/fake_stalwart.rs`: the test server. Its module doc lists where it
  differs from Stalwart; a defect can hide in each of those places.

## Authentication

- RFC 9728 `resource` is `{origin}/mcp`; `CARDDAV_MCP_RESOURCE_URL` is the
  origin without `/mcp`.
- The inbound JWT is validated and forwarded unchanged to Stalwart. Never
  accept or store Basic credentials or app passwords. Never log tokens.
- Only Logto works as provider: `/auth`, `/token`, `/jwks` and `/me` are derived
  from the issuer.
- Stalwart's `requireAudience` may accept only one resource indicator;
  `CARDDAV_MCP_STALWART_AUDIENCE` sets it without changing `resource`.
- ChatGPT needs `authorization_response_iss_parameter_supported: true` and our
  own `iss` on every `/oauth/callback` answer, never the provider's, and its
  stable callback in the allowlist. `/register` refusals stay RFC 7591 JSON.
- A loopback `http` redirect URI matches any port (RFC 8252 §7.3). Everything
  else matches exactly.
- Token responses are rebuilt, so set `Cache-Control: no-store` and
  `Pragma: no-cache` on them.
- An unknown JWT `kid` is attacker-controlled: keep JWKS refreshes serialized
  and rate-limited.
- 401 is about the bearer and evicts it. 403 is about one resource and does not.
- Public URLs must use HTTPS, except on loopback.

## Limits

- Maps keyed by identity or token need a hard maximum, not only expiry.
- `rmcp` reads a whole body before parsing it: keep the
  `RequestBodyLimitLayer` outside `/mcp`.
- A refused `initialize` must not spend quota in any bucket.
- `CARDDAV_MCP_TRUSTED_PROXY_HOPS` must equal the real number of proxies. Log
  the number of `X-Forwarded-For` entries, never the entries.
- The release profile aborts on panic. Never index a string from a card or a
  request by byte; use `get(..n)` or `strip_prefix`.

## Contacts

- An update patches the stored card and never rebuilds it from tool input.
  Test with a card richer than the input (`fixtures::APPLE_V3`).
- Every `Patch` field needs `#[serde(default)]`: omitted keeps, `null` clears.
- Stalwart stores properties, not bytes, and renders the version a reader asks
  for. A readback must therefore name the version that was written, and the
  version of stored data follows from its constructs (`convert::foreign`), not
  from its `VERSION` line. `normalize` runs on every write.
- `convert::normalize` and the whole-card converter must follow the same rules.
- Dates differ per version: basic in 4.0, extended in 3.0, where a date without
  a year uses `X-APPLE-OMIT-YEAR`. Test both.
- Accept bare `LF`, and unfold lines before splitting parameters.
- Whole cards carry photos and exceed the response cap: list hrefs first, then
  fetch in small parts. A scan that needs few fields asks for only those
  (partial `address-data`).
- A page cursor is the last href plus its address book, never an index.
- Tools that grant or revoke shares are left out on purpose: an agent holding
  the owner's session could widen access.

## Sync

Reasons are in `docs/sharing-and-sync.md` and the module doc of
`contact_sync.rs`.

- Never send `limit` on a `sync-collection`: Stalwart's paging can lose changes.
- Stalwart answers an unknown token with a full report instead of an error, and
  an unreadable book with an empty one. Check the token's shape and the book
  before the report.
- Tombstones cover the whole account: drop those outside the book. They are a
  `<response>` with a `<status>` and no `propstat`.
- `max-results` also cuts a `PROPFIND` listing (507): refuse it, never return it
  as the whole book.
- `AddItems` is missing from `current-user-privilege-set`; `write-content`
  stands in for it.

## CI and releases

- Pin every action by full commit SHA, the same in every workflow, and pass
  `toolchain:` to `dtolnay/rust-toolchain`.
- The release workflow builds the image once, scans it and publishes those same
  bytes by digest, attestations included. Do not rebuild after the scan.
