# Changelog

This project follows semantic versioning.

## [Unreleased]

## [0.4.3] - 2026-12-16

### Security

- Runtime base `gcr.io/distroless/cc-debian13:nonroot` moves to the current build, fixing CVE-2026-136270 (glibc), CVE-2026-107494 and CVE-2026-124709 (OpenSSL), which fail the release image scan.
- Lockfile updates for advisories published after the previous release: `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659), `url` 2.5.9 (RUSTSEC-2026-0592) where present, `quinn-udp` 0.5.16 (RUSTSEC-2026-0538) where present. RUSTSEC-2026-0457 and RUSTSEC-2026-0462 (rmcp OAuth client and Streamable HTTP client transports) are recorded as not applicable in `deny.toml`, `.cargo/audit.toml` and `osv-scanner.toml`: only the server transport is compiled, as in jmap-mcp.

### Fixed

- Advertise RFC 9207 issuer identification and return `iss` (our issuer, never the upstream IdP's) on every `/oauth/callback` redirect, success and error. ChatGPT uses its stable callback `https://chatgpt.com/connector_platform_oauth_redirect` only for servers that do this.
- `/register` rejects an unlisted redirect URI with an RFC 7591 JSON `invalid_redirect_uri` error (was plain text, shown by ChatGPT only as "settings rejected") and logs the rejected URI. The allowlist itself stays deployment configuration.

## [0.4.2] - 2026-10-31

### Fixed

- `upcoming_birthdays` answered every call on an address book with photos
  with "CardDAV response exceeds the configured size cap": it fetched every
  card whole in one `addressbook-query`, and Julian's `Contacts` is over the
  8 MiB cap. It now lists the book (`PROPFIND`, hrefs and `ETag`s only) and
  reads its members 50 at a time with `addressbook-multiget` and an RFC 6352
  partial `address-data` naming only `VERSION`, `UID`, `FN`, `N` and `BDAY`,
  so no photo or other binary is transferred. There is no fallback to whole
  cards; a listing the server truncates is refused rather than answered as
  the whole book. `full_name` falls back to the given and family names when
  a card has no `FN`. Full-card reads (`list_contacts`, `get_contact`,
  `search_contacts`, `sync_contacts`) are unchanged.

## [0.4.1] - 2026-10-29

### Security

- Upgrade MCP transport, JWT validation, telemetry and SHA-256 dependencies
  to releases fixing the outstanding OSV/GHSA advisories. Preserve existing
  authentication configuration, contact semantics and token-hash output.
- Use the official Debian 13 non-root runtime containing patched OpenSSL;
  remove the obsolete vulnerability exception and label exact release provenance.
- Verify signed JWTs through real JWKS parsing for every supported algorithm
  and reject invalid signatures, claims and disallowed algorithms.

## [0.4.0] - 2026-10-24

### Added

- Shared address books. `list_address_books` returns the books other accounts
  shared with the caller beside their own, each with `owner` (the owning
  principal), `shared`, `rights` (`owner`, `read-write`, `read`, `custom`,
  `none`, classified from the server's `current-user-privilege-set`) and the
  raw `privileges`; own books sort first. Every `addressbook-home-set` href is
  read, so discovery also works when Stalwart's assisted discovery is off and
  it advertises one home per reachable account. Contact tools take a shared
  book's hrefs unchanged: the server's ACL decides, a write it does not permit
  is refused with a 403 that names the `rights` field, and nothing changes.
  There is no tool that grants or revokes shares, on purpose (see
  `docs/sharing-and-sync.md`).
- `sync_contacts(addressbook_href, sync_token, limit, version)`: incremental
  sync of one address book over RFC 6578 `sync-collection`. Without a token
  it reports every card (the initial sync); with one it reports the cards
  added or changed since (with bodies and `ETag`s) and the hrefs deleted,
  up to `limit` (max 100) entries per call, `complete` when the pass has
  reported everything, `changes` for the pass's size and `initial` for the
  kind of pass. The token is opaque, bound to the address book and refused
  before any request when this server did not issue it or issued it for
  another book, with instructions to start over; a report the server
  truncates (`number-of-matches-within-limits`) is refused the same way
  rather than paged. Pages are cut here from one report per pass and the
  next pass starts from the token of the pass's first report, so a change
  made during a multi-page pass is never lost; it may be delivered twice,
  which a client applying by href absorbs. Stalwart's own `limit` paging is
  not used: it pages by position in a set that moves under concurrent edits
  and stamps a limited pass with its last page's state.

### Fixed

- Discovery concatenated every `addressbook-home-set` href into one string,
  so an account with more than one home (assisted discovery off, a share
  reachable) could not be discovered. Each href is now kept separately.
- Two tool-schema descriptions were wrong: `version` on create and update
  said "omit to keep the stored one" where a create without it writes 3.0,
  and `given_name` was described as the family-name component.
- `list_contacts` answered a listing Stalwart had cut at its `max-results`
  as the complete book. It now refuses it, naming the cap.

### Changed

- The error for a 403 from Stalwart now says that the address book is not
  shared with the caller or the share does not permit the operation, and
  points at `rights` in `list_address_books`.

## [0.3.0] - 2026-10-24

### Added

- `list_contacts` pages: up to `limit` (max 100) cards per call in href order,
  `next_cursor` for the following page, `complete`, `total` and the book's
  `ctag`. The cursor is opaque, bound to the address book it was issued for
  (another book refuses it, before any request is made) and carries the
  `ctag` from the enumeration's first page, so `changed_since_cursor` says,
  on every later page, whether cards were added or removed since the
  enumeration began (on Stalwart the `ctag` is per account, so a sibling
  book's edit is reported too). `missing` counts members of the page the
  server listed but returned no body for. A card that exists throughout is
  returned exactly once; a card added behind the cursor is not revisited.
  Hrefs are compared percent-decoded, so a book typed with `@` is the book
  the server names with `%40`; a listing whose members all fall outside the
  named book is refused instead of answered as empty.
  Before, the tool fetched every
  card's body and returned the first `limit`, so a book of 366 could never be
  enumerated past 100.
- `get_contact(contact_href, version)`: one card by href with its `ETag`,
  rendered as the server does by default or in the requested version. Hrefs
  off this server's DAV origin are refused, a same-origin resource that is
  not a vCard (a calendar object) is refused by its `Content-Type`, and the
  server's permissions decide the rest.

### Fixed

- A 403 from Stalwart (another account's resource, a share without rights)
  was reported as "session expired, reconnect" and dropped the token's cached
  validation. It is now an `invalid_params` error naming the refusal; only a
  401 ends the session.

### Changed

- `list_contacts` lists hrefs and `ETag`s with one `PROPFIND` and fetches only
  the page's bodies with `addressbook-multiget`, in the `version` requested.
  Members the server reports outside the named book are dropped.

## [0.2.2] - 2026-10-24

### Security

- Dependency update clearing the eleven RustSec advisories `cargo audit`
  reported against the 0.2.1 lockfile and the Tokio unsoundness warning:
  rustls 0.23.45 → 0.23.46 (RUSTSEC-2026-0346, -0347, -0348, -0349),
  rustls-webpki 0.103.14 → 0.103.16 (RUSTSEC-2026-0382, distrusted
  intermediates accepted), webpki-roots 1.0.9 → 1.0.11 (RUSTSEC-2026-0381),
  quinn-proto 0.11.16 → 0.11.19 (RUSTSEC-2026-0338 to -0342), tokio 1.53.1 →
  1.54.1 (RUSTSEC-2026-0386). Every update is semver-compatible and within
  the pinned `rust-version` 1.93; `cargo audit` and `cargo deny check` are
  clean again.
- Runtime base image moved to the current `distroless/cc-debian12:nonroot`
  digest (same Debian packages, libssl3 3.0.20-1~deb12u2 included; the new
  digest adds a `ca-certificates` package record). `.trivyignore` reassessed
  against the Debian tracker: CVE-2026-14456 removed (bookworm is not
  affected), CVE-2026-84782 kept with the unreachability argument and a Trivy
  `exp:` date that re-raises the finding after 2026-12-01.

### Added

- A weekly `Advisories` workflow runs `cargo audit` and `cargo deny check
  advisories` against `main` (and on demand) and files, or appends to, an
  issue titled "Scheduled advisory check failed on main" when either fails.
  Before this, an advisory published after a release waited for the next pull
  request to be noticed: the 0.2.1 lockfile passed CI on 2026-10-10, the
  twelve entries entered the RustSec database between 2026-10-12 and
  2026-10-23, and nothing had run in between.

## [0.2.1] - 2026-10-10

### Fixed

- `create_contact` and `update_contact` reported `version: "4.0"` from the
  input while the server, which stores properties and renders the version a
  reader asks for, served the card as `VERSION:3.0` with `GENDER`, `PREF=1`
  and `ANNIVERSARY` inside to every reader that did not ask. A write is now
  read back in the version written and the result is that readback; when the
  server does not serve it so, the write is undone (new card deleted, updated
  card restored) and the call fails saying what the server did. A 4.0 result
  carries a `warnings` entry measured from the server's 3.0 rendering.
- `version: "3.0"` on a card the server already rendered as 3.0 was a no-op
  and left `ANNIVERSARY` and `PREF=1` in place. A card is now read in the
  version its data is in and converted from there; constructs a card's VERSION
  does not define (`vcard::convert::foreign`) are normalized to the version's
  own forms or refused by name on every write.
- An inline `PHOTO` whose 3.0 rendering kept `MEDIATYPE` beside `ENCODING=b`
  was turned into a `VALUE=uri` reference on conversion, and a `data:` URI
  with its comma escaped (`base64\,`, which the server's 4.0 rendering
  writes) was refused as "not base64" on conversion to 3.0.

### Added

- `version` on `list_contacts` and `search_contacts`, the rendering to ask the
  server for. `ContactWriteResult` carries `contact`, `vcard` and `warnings`
  from the readback; `warnings` also names any property the server dropped
  or added.

### Changed

- An update without `version` writes the card in the version readers that do
  not ask see (3.0 here), converting lossless 4.0 constructs; it keeps the
  card in 4.0 only when 3.0 cannot hold the data (`GENDER`, `LANG`, a URI
  `RELATED`), and says so.

## [0.2.0] - 2026-10-10

### Changed

- `update_contact` patches the stored card instead of rebuilding it from the
  input. Before, every property the input did not know (`BDAY`, `PHOTO`,
  `ADR`, `X-ABRELATEDNAMES`, every extension) was erased on each update.
  Omitted fields now keep their stored value, `null` removes a field, and a
  property the call does not name is preserved byte for byte. `N` and `ORG`
  are patched by component.
- Contacts are returned with the full typed model (names, nicknames, typed
  emails/phones/IMPP/URLs with labels, addresses, organization units, role,
  anniversary, gender, kind, categories, languages, related people, photo
  metadata, `REV`) and a lossless `properties` list beside the raw `vcard`.
  `birthday` is now normalized to `YYYY-MM-DD` / `--MM-DD` rather than the
  raw `BDAY` value.

### Added

- Birthday and anniversary on create and update, as `YYYY-MM-DD` or `--MM-DD`.
  vCard 4.0 stores the RFC 6350 basic form; vCard 3.0 stores the extended
  form and, for an unknown year, Apple's `X-APPLE-OMIT-YEAR` marker, which
  the reader now also understands (it used to read year 1604).
- Every RFC 6350 and RFC 2426 property: typed fields for the common ones, and
  `set_properties` / `remove_properties` for the rest, extensions included.
  `docs/vcard-inventory.md` lists each one.
- vCard 3.0 output by default, 4.0 on request (`contact.version`), and
  explicit conversion of a stored card in either direction. Conversion refuses
  by name whatever the target cannot represent instead of dropping it.
- A lossless vCard parser: groups, quoted and RFC 6868 parameters, folded
  parameters, bare-LF input, nested `AGENT` cards, and byte-identical
  re-serialization of untouched properties.

## [0.1.7] - 2026-10-07

### Fixed

- Reclaim MCP sessions whose worker transport is gone. rmcp creates a session
  for every session-less POST and drops it without `close_session` when the
  body is not `initialize`; those dead handles counted against the cap until,
  after weeks of uptime, every new `initialize` was refused with "session cap
  reached" while `/health` stayed green. Dead sessions are now closed before
  every cap check and by a 60-second background sweeper; live sessions are
  never touched, and rmcp's 30-minute keep-alive still ends idle ones.
- Raise the session cap from 256 to 2048.

## [0.1.6] - 2026-08-29

### Added

- `upcoming_birthdays`: contacts whose birthday falls within the next N days,
  across one or all address books, in **one call**. Answering this by paging
  `list_contacts` and parsing vCards cost four calls and 5.39 MB of vCard for a
  one-line question, because the address book holds 366 cards against a limit of
  100. The window is inclusive at both ends, today is day 0, and results are
  sorted by days remaining.
- `birthday` on `ContactSummary`, so a caller never parses a vCard for one date.

### Fixed

- `BDAY` was parsed nowhere in the service. `parse_vcard` now reads it, and
  `birthday.rs` handles every ISO form vCard 3.0 and 4.0 permit: `YYYY-MM-DD`,
  `YYYYMMDD`, `--MM-DD`, `--MMDD`, each with an optional discarded time part. A
  value it cannot parse is skipped and counted in `unparseable_birthdays` rather
  than failing the call.

## [0.1.5] - 2026-08-28

### Fixed

- Stop the initialize rate limiter livelocking the fleet. A refused request
  charged the per-bearer bucket before testing the per-subject bucket, so every
  rejection still spent a token; with clients retrying, each refill was consumed
  by a first request whose second was refused, and the bucket never reached the
  two tokens one connection needs. `check` now charges exactly one bucket: the
  per-subject one when the token carries a subject, the per-bearer one when it
  does not.
- Size the burst for this deployment. Every mounting session authenticates as
  the same Logto subject, so the per-subject bucket is one bucket for every
  agent at once, and one client connection costs two charges because
  `claude-code` posts twice without an `mcp-session-id` about 30 ms apart. A
  burst of 8 was four connections for the whole fleet. It is now 32, one
  full-fleet restart plus a retry round, and still an eighth of `MAX_SESSIONS`.
- Decouple the refill from `SESSION_KEEP_ALIVE`. One token per 30 minutes meant
  recovering a single connection took an hour of total fleet silence. It is now
  one per minute, which bounds a stolen bearer to 60 attempts an hour against a
  live-session cap of 256.

### Added

- `carddav_mcp_initialize_rejected_total{bucket}` and a `warn` line on every
  refused initialize, carrying the bucket, the token hash, the burst and the
  replenish period. Refusals previously left no server-side record of any kind:
  the 2026-08-28 outage had to be reconstructed from which requests succeeded
  and from the silence after them. The `bucket` label separates one client
  exhausting its own quota from the shared bucket being too small for the fleet.

## [0.1.4] - 2026-08-27

### Fixed

- Record the real client address in the last-used audit field. The trusted
  proxy chain in front of this pod is `client -> Caddy edge -> Cilium gateway`,
  two `X-Forwarded-For` entries, and `CARDDAV_MCP_TRUSTED_PROXY_HOPS` defaulted
  to 1. `parse_client_ip` counts in from the right, so every authenticated
  request recorded the edge's address as the gateway saw it: a well-formed
  address identifying the wrong party, in the field an operator reads during an
  incident. The default is now 2, with the topology and the reason recorded
  beside the constant.

### Added

- One `info` line per authenticated request carrying `xff_entries`,
  `trusted_proxy_hops` and `client_ip_resolved` — the **count** of
  `X-Forwarded-For` entries and never the entries. Without it the hop count was
  unfalsifiable from outside the deployment, and the value above had to be
  taken from sibling services rather than measured here.

## [0.1.3] - 2026-08-25

### Fixed

- Accept any port on an allowlisted cleartext loopback `redirect_uri`, as
  RFC 8252 §7.3 requires. Exact string matching locked out every native client
  that binds an ephemeral local port, including the Claude Code CLI, whose
  Dynamic Client Registration was rejected as `unregistered redirect_uri`.
  Scheme, host, path and query still match exactly, on both the request and the
  allowlist entry, so `https` and private-use callbacks keep byte-for-byte
  matching and no entry can be relaxed into cleartext.

## [0.1.2] - 2026-08-19

### Fixed

- Use standalone BuildKit's Dockerfile frontend options for provenance and SBOM
  attestations so tagged container publication completes successfully.

## [0.1.1] - 2026-08-19

### Security

- Bound streamable-HTTP request bodies and all identity-keyed in-memory state.
- Coalesce and rate-limit JWKS refresh attempts for unknown JWT key IDs.
- Restore OAuth token-response anti-caching headers.
- Require HTTPS for public service dependencies and update the vulnerable `h2`
  dependency.
- Refresh the pinned distroless runtime and gate releases on high/critical
  container findings.

### Added

- Claude Desktop and Cowork redirect-URI examples.
- Versioned JSON health responses.
- Self-hosting, Kubernetes, security, and contribution documentation.
- CI secret scanning, SBOM generation, and container vulnerability scanning.

## [0.1.0] - 2026-08-17

- Initial Stalwart CardDAV MCP release with OAuth, DCR, JWT pass-through,
  streamable HTTP, seven contact tools, metrics, audit events, and a non-root
  distroless container.
