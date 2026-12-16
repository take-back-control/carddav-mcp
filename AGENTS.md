# carddav-mcp

Rust (`axum` + `rmcp`) streamable-HTTP MCP server for Stalwart CardDAV.
Reuse the jmap-mcp HTTP/OAuth/DCR/streamable-HTTP shell. Replace the JMAP
client with CardDAV. Do not ship Node/Go. Do not invent a third auth story.
Do not wrap third-party CardDAV MCP servers.

## Public auth contract

- Self-host. Public URL is `https://carddav-mcp.your-domain.example/mcp`.
- Streamable HTTP. `initialize` creates a durable session.
- RFC 9728 resource = `{origin}/mcp`. Metadata at
  `/.well-known/oauth-protected-resource/mcp`.
- `RESOURCE_URL` env = origin **without** `/mcp`.
- Bring your own Logto instance. `/auth`, `/token`, `/jwks` and `/me` are
  derived from the issuer, so arbitrary OIDC providers are not supported;
  see the discovery-metadata pitfall below.
- Validate inbound JWT (JWKS), forward that bearer verbatim to Stalwart.
- Never accept or store Basic credentials or app passwords.
- Never log tokens.

## Environment

```text
CARDDAV_MCP_RESOURCE_URL=https://carddav-mcp.your-domain.example
CARDDAV_MCP_AUTHORIZATION_SERVER=https://login.your-domain.example/oidc
CARDDAV_MCP_STALWART_DAV_BASE_URL=https://dav.your-domain.example
CARDDAV_MCP_DCR_CLIENT_ID=<your-dcr-client-id>
```

## Scope

- `whoami`
- list address books, the caller's own and the ones shared with them, with
  owner and rights (read side only; no tool grants or revokes a share)
- list/search contacts
- incremental sync of one address book (`sync_contacts`)
- upcoming birthdays
- create / update / delete contacts

Contacts are vCards. `src/vcard/` holds the lossless model (3.0 and 4.0), the
property inventory, the version converter and the patch applier; `mcp.rs`
only maps tool input to it. `docs/vcard-inventory.md` is the field-by-field
account and changes with `src/vcard/registry.rs`. Create writes 3.0 unless
asked for 4.0; update patches the stored card in the version its data is in.
`contact_write.rs` is the write flow: read, patch, PUT, read back in the
version written, undo when the readback disagrees. `contact_page.rs` is the
read side: an href-ordered page cut from a `PROPFIND` listing and fetched
with `addressbook-multiget`, and one card by href. `birthday_scan.rs` is
the birthday read: the same listing, then partial `addressbook-multiget`
pages carrying only the birthday fields. `contact_sync.rs` is
incremental sync: one RFC 6578 `sync-collection` report per pass, paged here
in href order, the next pass anchored to the pass's first report; its module
doc holds the no-loss argument and `docs/sharing-and-sync.md` the operator
view, including the permission boundaries. `fake_stalwart.rs` (tests
only) is the server stand-in every flow is tested against; its fidelity
limits are stated in its module doc and each is a place a defect can hide.

Keep the HTTP/OAuth/session/Dockerfile/CI identical in shape; only the backend
client + tool list change. Self-contained repo (no third shared-crate repo).

## Verification

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
```

## Known pitfalls

- **ChatGPT needs RFC 9207 `iss` and an allowlisted stable callback (2026-12-16).**
  ChatGPT registers through `/register` with one redirect URI. It uses the
  stable `https://chatgpt.com/connector_platform_oauth_redirect` only when the
  AS metadata advertises `authorization_response_iss_parameter_supported: true`
  and `/oauth/callback` returns our `iss` on success and error; otherwise it
  picks a per-connection `https://chatgpt.com/connector/oauth/{callback_id}`.
  A plain-text 400 from `/register` surfaces in ChatGPT only as a generic
  "settings rejected": keep the RFC 7591 JSON `invalid_redirect_uri` body and the
  `rejected redirect_uri` log line. Never forward the upstream IdP's `iss`.

- Forgejo Actions can fail during `Set up job` when an immutable action commit
  is no longer advertised by the action mirror. Verify every pinned revision
  with `git ls-remote` and update the pin rather than retrying unchanged.
- Forgejo Runner does not apply the `default: stable` input declared by
  `dtolnay/rust-toolchain`. Always pass `toolchain: stable` explicitly.
- Stalwart `requireAudience` may accept only one resource indicator. Set
  `CARDDAV_MCP_STALWART_AUDIENCE` to the audience the DAV server actually
  accepts, and keep RFC 9728 `resource` as `{origin}/mcp`.
- Unknown JWT `kid` values are attacker-controlled before authentication.
  Serialize and rate-limit JWKS refresh attempts so they cannot amplify one
  public request into one IdP request.
- A retain-only cleanup pass is not a memory cap. OAuth state, token-bucket,
  and other identity-keyed maps must enforce a hard maximum after expiry or
  idle eviction.
- `rmcp` 1.x collects streamable-HTTP JSON bodies before deserializing them.
  Keep an outer `RequestBodyLimitLayer` on `/mcp`; tool-level field limits run
  too late to protect process memory.
- Reconstructed OAuth token responses must explicitly restore
  `Cache-Control: no-store` and `Pragma: no-cache`; forwarding only the body
  and content type drops the upstream credential-caching protection.
- Public IdP, resource, and DAV URLs must use HTTPS. Permit cleartext HTTP only
  for loopback development endpoints.
- RustSec advisories can appear between an initial audit and final verification.
  Always rerun `cargo audit` against the finished lockfile; do not rely on an
  earlier clean result.
- `CARDDAV_MCP_AUTHORIZATION_SERVER` is currently Logto-shaped: the code derives
  `/auth`, `/token`, `/jwks`, and `/me` directly. Do not advertise arbitrary
  OIDC-provider compatibility until discovery metadata drives those endpoints.
- OAuth client redirects are deployment configuration, not compiled defaults.
  No test observes the deployed allowlist, and none can from this repository;
  update the deployed `CARDDAV_MCP_OAUTH_REDIRECT_URIS` value and public examples
  in the same change.
- A clean RustSec audit does not cover the distroless runtime packages. Scan the
  finished OCI image with Trivy, refresh the digest when fixes exist, and permit
  an unfixed CVE only with a narrow reachability argument plus a dated review.
- Trivy 0.74 expects an OCI image layout directory for `image --input`; it does
  not auto-extract a BuildKit `type=oci` tar archive. Extract the archive before
  scanning it, while retaining the tar for tools such as Syft that accept
  `oci-archive:` inputs.
- Standalone `buildctl` does not implement Buildx's `--attest` flag. Request
  provenance and SBOMs through Dockerfile frontend options instead:
  `--opt attest:provenance=mode=max` and `--opt attest:sbom=`.
- A merge and its release tag can run concurrently. Do not let both jobs export
  to the same registry cache reference: main owns cache export; tag builds only
  import that cache before publishing the immutable release image.
- **Run all five gates on a comment-only diff.** `clippy::doc_markdown` rejects
  an un-backticked CamelCase identifier in a doc comment, so prose naming
  another system's objects fails the build with no code changed: `MetalLB`,
  `BGPAdvertisement` and `HTTPRoute` cost a cycle here and the same three cost
  `jmap-mcp` one. Every pitfall in this file that names an external system is a
  candidate, which makes documentation changes the likeliest place to meet this
  lint rather than the safest.
- Latest-stable Clippy can add lints that fire only on code generated by `rmcp`
  attribute macros. Verify with the same stable toolchain as Forgejo Actions;
  when the generated code is the false positive, allow only that lint at the
  macro site and pair it with `unknown_lints` for the minimum supported Rust.
- `main` is protected: no direct push, admins included, `required_approvals: 0`,
  and `CI / cargo*` must be green. The glob is load-bearing, because a branch
  push posts `CI / cargo (push)` and a pull-request head posts
  `CI / cargo (pull_request)` — two context names for one job.
- **`CI / docker` is excluded from the required contexts on purpose. Do not add
  it back.** It declares `needs: cargo`, and a job skipped because its
  dependency failed still posts `success` to the commit status. Measured on five
  commits in this repository — `9b9a0515`, `a70d6a8c`, `e2168769`, `419fd6bf`,
  `b8aa2894` — each showing `CI / cargo` failure and `CI / docker` success one to
  two seconds later, with no docker task in the run at all. Requiring it would
  build a gate that a commit where nothing was built satisfies, and the rule
  itself records only what is required, never why the obvious second entry is
  missing.
- **Whether that required context can ever go green is decided in
  `.forgejo/workflows/ci.yml`, not in the protection rule.** `on.pull_request`
  is bare today — no `paths:`, no `branches:` — so every pull-request head
  produces `CI / cargo (pull_request)`. Add a filter and any PR the filter
  excludes produces no `cargo` context at all, and the required context can
  never report success: the gate turns from "requires green" into "cannot be
  satisfied", with nothing in the protection settings having changed and
  nothing in the rule pointing at the file that changed it. A docs-only PR
  under a `paths:` filter is the likely first casualty. Answer this from the
  `on:` block. Green PR contexts on past commits are corroboration after the
  fact, and a repository with no pull-request history has none available at
  all, while the `on:` block still answers.
- **A constant encoding another system's behaviour has to name that system
  beside it, and be measurable from this one.** `DEFAULT_TRUSTED_PROXY_HOPS`
  was 1 against a chain of 2 (`client -> Caddy edge -> Cilium gateway -> pod`),
  so every authenticated request wrote the edge's address into the last-used
  audit field as though it were the client's. Nothing failed, nothing was red,
  and the value was well formed — an absent field is recoverable and a
  confident wrong one in an audit record is not.
- It is only correct while the **edge replaces** `X-Forwarded-For` rather than
  appending. Do not treat a larger hop count as the safer choice: with one
  appending proxy and a client that sends its own header, a count of 2 selects
  the attacker's string, because the `len < hops` guard never fires. Re-derive
  the number and the edge's `trusted_proxies` setting together or not at all.
- **A hop count with no request-level log is unfalsifiable from outside the
  deployment.** Log the *count* of `X-Forwarded-For` entries and never the
  entries. Log it as a structured field: these logs are JSON, so
  `grep 'trusted_proxy_hops=[0-9]'` matches nothing and reads exactly like a
  service that logs nothing at all.
- The suite can be strong and still aimed one layer inside the value the
  deployment uses. Every `parse_client_ip` test passed a hop count explicitly,
  so all of them stayed green at any default. A test that asserts the default
  must construct through the real path and take the number from the config, and
  it has to be checked in **both** directions — reverting to 1 and to 3 — or it
  is a tautology on the constant.
- **Two log lines emitted microseconds apart are adjacent, not joined**, and
  the gap that makes adjacency look safe is a property of the traffic rather
  than of the code. The `introspect` audit line and the chain-length line are 8
  to 30 us apart while consecutive requests are 1.5 to 26 ms apart, measured
  2026-08-27 — a 50x margin produced by one serial client, which two concurrent
  requests erase.
- **`token_hash` would not fix that pairing here.** Every session mounting this
  server presents the same bearer: 7 chain-length lines and 8 audit lines on
  one pod resolved to **one** `token_hash` and one user. It identifies a
  credential and never a client, so adding it to a second line buys the
  appearance of attribution and none of the substance. A per-request
  correlation id, or folding the field into the audit event, is the fix if one
  is ever needed.
- **When comparing a source literal against a live value, the fault will be in
  the extraction, and its two outcomes cost differently.** Reading the
  allowlist literal with `sed -n 'start,+9p'` swallowed the following
  statement, so the comparison printed `DIFFER` against a deployed value that
  was byte-identical. Bound the extraction to the literal — match
  `let raw = "(.*?)";` and unescape the line continuations — rather than to a
  line count that the next edit invalidates.
- The mechanism is symmetric and the consequence is not: the same fault
  printing `IDENTICAL` is never questioned, while `DIFFER` sends someone to
  look and the fault surfaces in a minute. So the check has to be shown both
  answers before it is believed — feed it a known-identical input and confirm
  it says so, then a known-different one and confirm it disagrees. Reporting
  each side's entry count beside the verdict is what made the first one
  legible.
- **The hop count's safety rests on a `parentRef` in `oddie-apps/platform`, and
  nothing here can assert it.** Each of the eight MCP HTTPRoutes has exactly one
  `parentRef`, `gateway/web`. Adding `gateway/home` makes that backend
  LAN-reachable in one line with nothing else changing, and then a caller who
  skips the edge has a real chain depth of 1 and can forge the leftmost
  `X-Forwarded-For` entry. Today it costs code running inside the cluster:
  measured 2026-08-27, the gateway answers 401 from a pod and times out from
  the house LAN, because MetalLB advertises `203.0.113.20/32` over BGP to `sgp`,
  `lax` and `zrh` while the L2 pool is a different address.
- **If that ever changes, 2 is worse than 1 rather than merely wrong.** A hop
  count of 1 selects an infrastructure address, incorrect and inert. A hop
  count of 2 on a one-deep chain selects whatever the caller typed. The value
  that fixes the ordinary path is the value that makes the bypass path
  caller-controlled, so "set it to the edge-inclusive depth" reads as complete
  and is not.
- **`MAX_INITIALIZES_PER_IDENTITY` is reconnect headroom, not the flood
  defence.** `session::MAX_SESSIONS` caps live sessions at 256 and is the real
  control, so sizing the initialize burst for the fleet gives nothing away. Its
  original comment assumed "one or two live sessions", which is a single-client
  assumption that this deployment has never matched.
- **Every mounting session authenticates as one Logto subject, so a per-subject
  limit is a fleet limit.** Six distinct bearer hashes in 12 hours all carried
  one `sub`. Raising the burst moves the cliff and does not make the limit
  per-agent, because there is no per-agent identity to key on: that is an
  identity problem rather than a rate-limiting one.
- **One client connection costs two charges.** `claude-code` posts twice
  without an `mcp-session-id` about 30 ms apart, creating two sessions, and only
  the second reaches `Service initialized as server`. Measured 2026-08-28: 16
  charged creates produced 5 usable sessions. Any capacity stated in
  connections is half the number in the constant.
- **A refused request must spend nothing.** Charging one bucket before testing
  another turns a queue into a livelock: retries consume every refill without
  completing a connection, and the fleet never converges. Pinned by
  `a_refused_initialize_spends_nothing`.
- **A rejection with no log line and no counter is invisible.** For the hours
  the fleet was locked out, this server recorded nothing at all, and the cause
  had to be reconstructed from which requests succeeded and from the silence
  after them. Any refusal path needs its own counter before it needs tuning.
- **`kubectl port-forward` cannot reach this service's metrics listener and
  reports `connection refused`.** The listener binds `POD_IP:9090`, and
  port-forward dials `127.0.0.1` inside the pod's namespace where nothing is
  listening. Verified 2026-08-28 against a healthy pod that Alloy was scraping
  normally. Use the log line, query what Alloy ships to, or curl the pod IP from
  inside the cluster; a port-forward that returns nothing is evidence about
  port-forward.
- The same run shows why to dry-run a check before it matters: grepping the
  forwarded endpoint for a **new** counter returned 0, which was indistinguishable
  from the counter being absent, because the known-good counter beside it also
  returned nothing. Ask a check for a value you already know before asking it
  the one you do not.
- **A field acceptance of an initialize-limit change cannot discriminate here,
  so do not try.** Three sessions in the whole fleet hold a `carddav` mount
  (`lucy`, `mantis`, `penny`, measured 2026-08-28 from their configs and
  confirmed by each). Three connections is six charges, under every burst this
  service has shipped, and a pod replacement resets the buckets either way. The
  `v0.1.5` acceptance ran clean and **would have passed on `v0.1.4` too**: zero
  rejections means the changed code never executed. Distinguishing the versions
  needs five simultaneous connections or a drained bucket observed recovering,
  neither of which exists in the field. Use mutation, and say which kind of
  evidence you have.
- The way that happened is worth as much as the fact: **each step that made the
  test more rigorous made it less discriminating**, and each was right on its
  own. Insisting on simultaneous reconnects was correct against a failure mode
  that was not the problem. Then correcting the population from an unvalidated
  eight to a measured three was also correct, and it is what removed the only
  condition under which the window could have failed. Ask what result would
  falsify the check, and ask it again after every correction to the check.
- **A client that connected before a rollout advertises the old tool list until
  something forces it to reconnect**, and `ToolSearch` finding nothing is
  indistinguishable from a tool that was never shipped. Measured 2026-08-29 on
  the `v0.1.6` rollout: `upcoming_birthdays` was missing from a mounting
  session's tool list twice, and appeared immediately after any call on that
  mount re-initialized it. **Have the session make one call first, then look
  again**, before reporting a new tool absent. A correct deployment reads as a
  negative result otherwise.
- **Ask a log for a field name you have already seen before concluding a field
  is absent.** The tool audit writes `event="tool_call"` with `method=<tool>`,
  not `tool=<tool>`. Grepping for `"tool":` returned zero on a pod that had just
  served the call, which is the same silence as a tool never having run. Two of
  the three checks written in this repo on 2026-08-28 and 29 failed this way.
- **`contacts_scanned` counts every address book unless one is named.** This
  service has two (`Contacts`, 366 cards, and `Trusted Senders`, 8), so a count
  taken against `default/` alone is 366 and the tool's default answer is 374. A
  raw `addressbook-query` used to predict a tool's output has to query the same
  set the tool will.
- **A test that reimplements a comparison tests its own copy and leaves the
  call site uncovered.** The birthday fixture filtered with
  `days_until(b, today) <= days` while `upcoming_birthdays` compared
  `days_until > params.days` inline. Flipping the tool's `>` to `>=` drops a
  birthday exactly `days` away, turns the live 30-day answer from 3 into 2, and
  **left all 107 tests green**. The helper was thoroughly covered and the
  decision that uses it was covered by nothing.
- The repair is one predicate both sides call, not another test:
  `birthday::within_window`. `days_until` is **private** so a call site cannot
  compare against a raw day count at all — reintroducing the drift now fails to
  compile rather than passing quietly. Extraction alone would not have done it,
  since an inline comparison beside the predicate is still green.
- **This image is single-platform, and it is still an index.** Measured on
  `v0.1.6`: the OCI index holds `linux/amd64` plus one `unknown/unknown`
  attestation manifest, so `docker manifest inspect -v` returns an **array**
  because of the attestation rather than because of architectures. Do not read
  that array as multi-arch; there is no arm64 image, which is #10.
- **The index digest is what answers.** The pod's `imageID`
  (`sha256:7ecc9b4d…` for `v0.1.6`) is the index digest, and it is exactly what
  `clusters/fondue/carddav-mcp` pins as `tag@digest`. Neither child digest
  appears anywhere a pod or a manifest reports, so comparing against one of them
  produces a confident mismatch on a correctly deployed image.
- **Pull requests are gated by the director before merge**, agreed 2026-08-29
  after a surviving mutation reached production. The exception is an incident,
  meaning something currently broken for a user or the fleet: ship it, **leave
  the PR open**, and send one line saying it was an incident and what was
  broken. A defect found in review or by a mutation is not an incident however
  real. Closing an unreviewed incident fix is what turns a debt into a fact.
- **A write tool that rebuilds a record from its own input erases everything
  the input does not model.** `update_contact` regenerated the vCard from
  `ContactInput`, so every update dropped `BDAY`, `PHOTO`, `ADR`,
  `X-ABRELATEDNAMES` and every extension, and no test noticed because every
  fixture was a card the input could express. Patch the parsed record; give
  each typed field exactly one property it owns; pin it with a fixture richer
  than the input (`fixtures::APPLE_V3`) and assert the untouched lines are
  identical. The old behaviour *was* that mutation and all 115 tests were
  green on it; the same mutation fails 7 of 164 now (measured 2026-10-10).
- Apple writes a year-less birthday as `BDAY;X-APPLE-OMIT-YEAR=1604:1604-04-15`.
  Parsing the value alone yields year 1604 and an age of 422; parse dates from
  the property so the parameter is seen (`birthday::parse_property`).
- RFC 6350 dates are basic ISO (`19960415`, `--0415`); RFC 2426 dates are
  extended (`1996-04-15`) and have no year-less form at all, hence the Apple
  marker. Any date written to a card must be rendered per version, and any
  fixture for one has to exist in both versions.
- Stalwart serves bare-`LF` vCards and Apple folds inside the parameter list
  (`PHOTO;X-ABCROP-RECTANGLE="...";` then ` TYPE=JPEG;ENCODING=b:`). Unfold
  before splitting parameters, and accept `LF` as well as `CRLF`.
- Omitted and `null` are different patch instructions and serde does not
  distinguish them by default: `Option<T>` reads both as `None`. The
  `typed::Patch<T>` deserializer plus `#[serde(default)]` is what keeps
  "omit = keep, null = clear" true, and `patch_distinguishes_omitted_null_and_value`
  pins it. A field added without `#[serde(default)]` becomes required.
- **Byte-indexing a caller-supplied string is a crash, and the release
  profile aborts on panic.** `value[..7]` on a stored `EMAIL:联@x` killed the
  process in review, and `list_contacts` would have re-killed it on every
  listing that included the card. Use `get(..n)` / `strip_prefix` on anything
  read from a card or a request; the independent review found it, the suite
  did not, because no fixture had a non-ASCII contact point.
- Clippy here is `pedantic` + `nursery`, so `too_many_lines` fires at 100 and
  `panic` is denied outside test modules that allow it. A rule-table function
  (version conversion) has to be split by concern rather than allowed; it cost
  a cycle on 2026-10-10. Run `cargo +stable clippy` before pushing: the pinned
  1.93 toolchain passed a suite that stable 1.99 failed on `assert_is_empty`,
  which cost the PR its first CI run the same day.
- Loopback redirect URIs cannot be matched by exact string equality. A native
  client binds a random ephemeral port per session, and RFC 8252 §7.3 requires
  the server to accept any port for a loopback entry. Relax the port only for
  cleartext `http` on a loopback host; scheme, host, path and query stay exact,
  and `https` / private-use entries keep exact matching including the port.
- **Stalwart stores a card's properties, not its bytes, and the VERSION line
  of a card read without asking is the address book default, not the data's
  version.** `calcard` drops the stored `VERSION` entry on output and
  `dav/card/get.rs` renders `headers.vcard_version` (from `Accept: text/vcard;
  version=X`) or `groupware.vcard_version`; the `address-data` element's
  `version` attribute does the same for REPORT. Rendering adapts syntax only,
  so a card written as 4.0 reads back as `VERSION:3.0` carrying `GENDER`,
  `PREF=1` and `ANNIVERSARY`. Measured live 2026-10-10 by Lucy on `v0.2.0`
  and confirmed by Clark with explicit `Accept` probes; verified in source.
- So **a readback that does not name the version it wants proves nothing
  about the write**, and a result that echoes the input's version is a claim,
  not a measurement. Ask for the version written (`get_contact(.., Some(v))`),
  check VERSION, foreign constructs and UID, and undo the write when the
  server disagrees. `v0.2.0` reported `4.0` from the input and the live proof
  caught it; `contact_write.rs` is the fix and the fake server in its tests is
  the server behaviour, with its fidelity limits stated in the test doc.
- **"The card is already 3.0, skip the conversion" is wrong on this server.**
  A `version: "3.0"` request on data written as 4.0 read the 3.0 rendering,
  saw `VERSION:3.0` and left `ANNIVERSARY` and `PREF=1` in place. The
  version a card is *in* is decided by its constructs (`convert::foreign`),
  never by the VERSION line alone; `normalize` runs on every write.
- **Partial normalization must agree with the whole-card converter.**
  `to_v4` rewrites `TYPE=PREF` to `PREF=1` on every property, `X-` ones
  included; a `normalize` that exempted `X-` properties left `PREF=1` on
  `X-ADDRESSING-GRAMMAR` in a 3.0 card after a 4.0-to-3.0 round trip. One
  rule table, applied by name for properties and uniformly for parameters.
- The book setting `vCardVersion: v3` is the *unrequested* default and keeps
  Apple clients on 3.0. Flipping it to `v4` would make 4.0 the unrequested
  rendering for every client at once; it is not a fix for this connector and
  is not the fleet's to change here (Clark owns Stalwart; see t_21412975).
- **A fake that renders verbatim hides exactly the rules it does not emulate.**
  The first fake Stalwart kept dates and `data:` URIs as written; calcard
  renders a year-less date as `--MM-DD` in 3.0 (`--MMDD` in 4.0) and escapes
  the URI comma as `base64\,`. Against the fake every test was green; against
  the real forms a plain 3.0 card was promoted to 4.0 by an unrelated update,
  and every 4.0-to-3.0 conversion of a card with a photo refused. The
  independent review found both by teaching the fake the real forms. State a
  fake's fidelity limits in its doc, and treat each stated limit as a place a
  defect can hide rather than a disclaimer.
- Without `version`, the connector writes the version readers that do not ask
  see; it switches to 4.0 only when `normalize` refuses the 3.0 rendering
  (a lossy 4.0 construct: `GENDER`, `LANG`, a URI `RELATED`, `MEDIATYPE` on
  a `URL`), never because a construct merely *looks* like 4.0 (`PREF=1`, a
  year-less date), because the server's own 3.0 rendering of 3.0 data looks
  like that too.
- **A green `cargo audit` is a statement about one day.** The 0.2.1 lockfile
  passed audit and deny on 2026-10-10 and reported eleven RustSec advisories
  on 2026-10-24 (rustls, rustls-webpki, webpki-roots, quinn-proto, plus a
  Tokio unsoundness warning). All twelve entries entered the RustSec database
  between 2026-10-12 and 2026-10-23 (the quinn-proto ones carry upstream
  `Date:` fields from August and September, which `cargo audit` prints and
  which do not mean CI missed them), and the live image carried them the
  whole time because `CI` only runs on pushes and pull requests.
  `.forgejo/workflows/advisories.yml` runs both gates weekly on `main` and
  files an issue on failure; a red run there is the signal, not the next
  PR's CI. The fix is `cargo update`: the resolver prefers releases whose
  declared `rust-version` fits the pinned 1.93 ("Locking N packages to
  latest Rust 1.93 compatible versions") and falls back to a newer one when
  no compatible release exists, so the proof that the lock still builds on
  1.93 is the `rust:1.93-bookworm` builder in the `docker` job, not the
  resolver's message.
- **Check the Debian tracker before extending a `.trivyignore` date.** The
  entry for CVE-2026-14456 said "reassess by 2026-09-30"; on 2026-10-24
  https://security-tracker.debian.org/tracker/CVE-2026-14456 listed bookworm
  as *not affected*, so Trivy (which follows the tracker) was never going to
  report it and the entry only documented a fear. CVE-2026-84782 is the
  opposite: bookworm vulnerable, fixed only in trixie, so its entry stays
  with the unreachability argument and a date. An ignore entry is a claim
  about a package status; the tracker is where that status lives. Write the
  review date as Trivy's `exp:YYYY-MM-DD` suffix, which makes the finding
  return after the date, rather than as a comment that nothing enforces: the
  2026-09-30 date slipped 24 days without a single red run. And name the
  package version the pinned image actually carries (read
  `/var/lib/dpkg/status.d/<pkg>` from the digest), not the tracker's
  current version: on 2026-10-24 the refreshed distroless digest still
  shipped libssl3 3.0.20-1~deb12u2 while the tracker's bookworm-security
  line said 3.0.22-1~deb12u1.
- **`CardDAV` has no server-side paging, so a "list" that works on 25 cards
  is a design that fails on 101.** `addressbook-query` returns every match;
  `list_contacts` fetched every card's body (366 of them, photos included) to
  show the first 25 and could never reach the 101st. The shape that scales is
  listing first (`PROPFIND Depth: 1` with `getetag` only, a few bytes per
  card), cutting the page from the sorted hrefs, then `addressbook-multiget`
  for just those bodies. The cursor is the last href, not an index: an index
  shifts when a card is deleted ahead of it and repeats or skips.
- **A cursor that does not name its book is a cross-book read.** The same
  href-after-cursor logic applied to another address book returns that book's
  cards past an unrelated position and reports it as a continuation. The
  cursor carries the book (as a path on this server, so spellings of the
  same href agree) and the page refuses a mismatch before any request;
  members the server lists outside the book are dropped at the client, and
  `default2/` is not under `default/`: the prefix test needs the trailing
  slash, which a review mutation showed no test had pinned.
- **401 and 403 are different signals.** 401 is about the bearer and ends
  the session; 403 is the server's answer about one resource (another
  account's book, a share without rights). Mapping both to "reconnect" made
  `get_contact` on a colleague's href tell the user their session expired
  and threw away a valid token's cached validation. Only 401 evicts.
- **An old mount can learn a new tool and still hold the old schema of an
  existing one.** Measured 2026-10-24 on the v0.3.0 rollout: this harness
  added `get_contact` to a mount that predated the release and kept the
  pre-release `list_contacts` definition (no `cursor`) beside it, while the
  server accepted `cursor` and answered in the new shape. A client that
  initialised after the rollout advertised `cursor`. So "the new tool is
  there" is not "the schema is current": take advertisement evidence from a
  freshly initialised client, and treat a stale field as a client cache, not
  a server defect, once the server accepts the parameter.
- **Never send `limit` on a Stalwart `sync-collection`.** Read from
  `crates/dav/src/common/propfind.rs` at `aa47d8e` (2026-10-18): a limited
  report is paged by `offset = limit * seq` over the changed document ids in
  id order, a set that moves under concurrent edits, and a pass that ends
  unlimited is stamped with `resources.sync_token()`, the state of its *last*
  page. A card with a low document id changed between pages lands before the
  offset, is never delivered, and the final token excludes it: lost. The
  same limit on an *initial* report returns a truncated list under a token
  for the whole book. `contact_sync` therefore asks for the whole report
  (etags only, so it stays small), pages it client-side, and anchors the next
  pass to the token of the pass's *first* report, accepting a possible second
  delivery of a card edited mid-pass over any possibility of losing one.
- **Stalwart answers an unknown sync token with an initial report, not a
  refusal.** `DavQuery::changes` maps a token `Urn::parse` cannot read to
  `SyncType::Initial`; the `DAV:valid-sync-token` condition is never emitted.
  A caller who passes garbage receives every card as "changed" and no
  tombstones, which looks like a successful delta. The wrapper refuses a
  token it did not issue, for another book, or whose embedded server tokens
  are not shaped like Stalwart's, before any request is made; a shape-valid
  token Stalwart cannot parse (another server's URN) still reaches the server
  and is answered as initial (pinned by a test, documented, not fixable from
  here), while a parseable one with an unknown id is a delta since that id and
  is refused when it is ahead of the server (the pitfall on `max-results`
  below describes the cut; the one after it the behind-the-token refusal).
- **Stalwart reports the account's deleted paths for every address book in
  one book's `sync-collection` report.** `get()` in `propfind.rs` adds every
  path `store().vanished(account_id, AddressBook, Since(id))` returns as a
  404 response, unfiltered by the requested collection, while present members
  are confined by `subtree_with_depth`. So a deletion in `Trusted Senders`
  appears in a delta on `Contacts`. The client drops tombstones outside the
  book; what the independent review caught (2026-10-24) was the first draft
  counting them as "members outside the book" and refusing a *quiet* delta
  with "the href does not name the book", a false message that would recur
  until the requested book changed. Only a *present* member outside the book
  says the href was wrong. The fake emulates the account-wide tombstones now;
  it did not, and 232 tests were green either way.
- **Stalwart answers a `sync-collection` on a book the caller may not read,
  inside an account that shares another book with them, with an empty 207 and
  a token**, not a 403: the account-level check passes, the per-collection
  filter leaves nothing, and only a `PROPFIND` takes the empty-set 404 path.
  Read as a sync result that is "complete, nothing changed, initial". Every
  pass therefore begins with a `PROPFIND Depth: 0` of the href and refuses
  anything that is not an address book the caller can see; a home answers the
  same way instead of a page of members that multiget refuses. Read from the
  source by the reviewer, to be confirmed on the live server during AC4.
- **`max-results` (2000 by default) caps a `PROPFIND Depth: 1` listing too**,
  with the same 507 for the collection; `list_contact_refs` took that response
  as the collection's own and returned the cut listing as the whole book. It
  refuses now. A book over the cap cannot be read completely by any tool here.
- **A Stalwart token the parser can read is a delta since its id, whether or
  not that state existed.** An id ahead of the server (restored from backup, or
  altered) yields an empty report under a current token: "quiet" while the
  mirror diverges. The wrapper refuses a report whose token id is below the id
  it asked about. The unparseable case is different and is the pitfall above.
- **A deleted member in a sync report is `<response><href/><status>404` with
  no `propstat`.** A parser keyed on `propstat` drops every tombstone and the
  mirror never deletes anything, with every page reading as success. The
  response-level `status` is parsed separately from a `propstat` status, and
  a 507 at that level with `number-of-matches-within-limits` means "start
  over", never "next page".
- **`AddItems` has no spelling in `current-user-privilege-set`.** Stalwart's
  `current_user_privilege_set` (`crates/dav/src/common/acl.rs`) renders
  `Read`/`ReadItems` as `read`, `ModifyItems` as `write-content`,
  `Delete`/`RemoveItems` as `write`, `Modify` as `write-properties`, and
  `AddItems` as nothing. So "may create" is not readable from the listing;
  `write-content` is the proxy (a `DAV:write-content` grant stores
  `AddItems` with it), `write` is "may delete", a member of the owning account
  shows `all`, and a `DAV:read` grant shows `read` plus
  `read-current-user-privilege-set`. The classification in `Rights::classify`
  follows those spellings and is pinned against them.
- **No share-management tool here, on purpose.** This server acts as whoever
  presented the bearer; a `share_collection` tool would let any agent holding
  the owner's session widen access to the owner's contacts. The unmerged
  `feat/delegate-sharing` branch (PR #33) carried both that tool and the read
  side; only the read side (owner, rights, every home set) is in. Grants and
  revocations are owner-run outside this server, and a live proof of sharing
  needs an operator to provision them.
- **Stalwart does not purge the DAV change log by default**, so an old sync
  token is still served in full: `max-changes-history` is an email
  data-retention setting (`crates/common/src/config/mailstore/email.rs`,
  consumed in `crates/email/src/message/delete.rs`). Were the log ever
  purged, a token older than the purge would be served *partially* with no
  signal, since there is no `valid-sync-token` refusal; the only defence
  would be an age limit on the wrapper's token, which is deliberately absent
  today and would have to be added together with the retention setting.

- **Dependency qualification (2026-10-29):** a clean RustSec audit does not
  mean the OSV/GHSA inventory is empty. Run both against the final lockfile;
  the MCP transport, JWT and telemetry advisories can require newer API lines
  even when `cargo audit` reports no vulnerability. Keep SHA-256 cache/audit
  prefixes byte-identical, and compile on the pinned MSRV after upgrading.

- **Runtime qualification (2026-10-29):** the latest Debian 12 distroless
  image can lag a fixed Debian security package. Inspect the actual package
  versions, scan the exact finished image, and verify non-root read-only
  startup plus ELF linkage before promoting a new base. Release tags must
  match the manifest version and name a reviewed commit on main; retain the
  immutable previous pin for a scoped rollback.

- **Scanned artifact identity (2026-10-29):** a second build after scanning
  does not prove that the published bytes passed the scan. Build the attested
  OCI layout once and use `scripts/publish_oci.sh` to copy its full index by
  digest. Do not select one platform or drop attestation manifests. Exercise
  the copier against a disposable local registry with
  `python3 scripts/test_publish_oci.py --layout /path/to/oci --digest sha256:...`;
  this checks all blobs, SPDX/SLSA, same-digest replay and conflicting-tag
  refusal. The helper assumes a single authorized release writer.
- **A scan that needs three fields of every card must not ask for every
  card.** `upcoming_birthdays` fetched every card whole in one
  `addressbook-query`; Julian's `Contacts` (photos included) is over the
  8 MiB `CARDDAV_MCP_DAV_MAX_RESPONSE_BYTES`, so on `v0.4.1` every call
  answered "CardDAV response exceeds the configured size cap", measured
  2026-10-31 from a mounting session. The 2026-10-24 `list_contacts`
  pitfall above named the same shape and only `list_contacts` was moved off
  it. `birthday_scan` lists hrefs, then multigets `SCAN_PAGE` members with a
  partial `address-data` (`<card:prop name="BDAY"/>` …), which Stalwart
  honours in `serialize_vcard_with_props` (`crates/dav/src/card/query.rs`);
  the whole-book `list_contacts` client call is `#[cfg(test)]` now, kept
  only to reproduce the failure. Raising the cap is not the fix and was
  tried: `oddie-apps/platform` `8db2f43f` set 48 MiB on 2026-10-31 and
  `929a65bd` reverted it twelve minutes later because the book (419 cards,
  single cards at 150 KB) is larger than that too. A partial card is
  a few hundred bytes.
- The partial card carries `VERSION` only when the stored card has a
  `VERSION` entry, since Stalwart writes it from the entry rather than from
  the request; `ensure_version` supplies the requested one before parsing.
  And the fix's test had to be sized against **both** wrong shapes: 60 cards
  with 200 KB photos is over the cap for the whole book *and* for one page
  of whole cards, so neither the old query nor a paging-without-`prop`
  regression passes it (mutation checked 2026-10-31).
