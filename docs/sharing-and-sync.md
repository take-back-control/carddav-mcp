# Shared address books and incremental sync

How `carddav-mcp` 0.4.0 exposes address books other accounts share with the
caller, what the server lets the caller do with them, and how a client keeps a
mirror of one address book current without re-reading it. The code is
`src/carddav_client.rs` (listing, rights, the `sync-collection` request) and
`src/contact_sync.rs` (tokens and paging); the tests run against
`src/fake_stalwart.rs`, whose Stalwart behaviours are named in its module doc.
Stalwart semantics below were read from its source at `aa47d8e` (2026-10-18).

## Shared address books

### What the caller sees

`list_address_books` lists every address book the caller can reach. With
Stalwart's assisted discovery on (its default) the caller's home listing also
contains the books other accounts shared with them, under the owner's path
(`/dav/card/<owner>/<book>/`); with it off, Stalwart advertises one
`addressbook-home-set` href per reachable account and every one of them is
listed. The same book reached twice is listed once. Each entry carries:

| field | meaning |
| --- | --- |
| `owner` | principal href of the owning account (`DAV:owner`) |
| `shared` | the owner is not the caller |
| `rights` | `owner`, `read-write`, `read`, `custom` or `none` |
| `privileges` | the server's `current-user-privilege-set`, by local name |

`rights` is a reading of `privileges` as Stalwart spells them: a member of the
owning account holds `all`; a `DAV:read` grant renders `read` and
`read-current-user-privilege-set`; `write-content` means cards may be created
and updated (Stalwart stores a `DAV:write-content` grant as `AddItems`,
`Modify` and `ModifyItems`, and renders `ModifyItems` as `write-content` while
`AddItems` has no spelling); `write` means cards, and the book itself, may be
deleted. So `read-write` is `read` plus `write-content`, and whether
`delete_contact` will succeed is `write` in `privileges`.

### What each tool needs

| tool | needs |
| --- | --- |
| `list_contacts`, `search_contacts`, `get_contact`, `sync_contacts`, `upcoming_birthdays` | `read` |
| `create_contact`, `update_contact` | `read` and `write-content` |
| `delete_contact` | `write` |

Contact tools take a shared book's hrefs unchanged; nothing in this server is
configured per share. Stalwart applies the ACL to every request this server
forwards, with the caller's own bearer.

### Boundaries

- **A write the share does not permit changes nothing.** Stalwart answers
  403 before any state changes; this server reports it as an `invalid_params`
  error that names the `rights` field, and the ETag flows are untouched
  (`If-None-Match: *` on create, `If-Match` on update and delete). Pinned by
  `writes_to_a_read_only_share_are_refused_by_the_server_and_change_nothing`.
- **A book that is not shared is not reachable, by any href.** Stalwart
  refuses the request (403); the error carries no content of the book, and it
  does not end the session (only a 401 does). A sync token issued for one book
  is refused against another before any request is made.
- **This server never widens access.** It has no tool that grants or revokes
  a share. Grants are the owner's act, run outside this server (for instance
  `dav-share` in `jlxq0/caldav-mcp`, or an `ACL` request on the collection);
  the owner-side half of the earlier sharing branch was left out on purpose,
  because any agent holding the owner's session could otherwise share the
  owner's contacts.
- **Revocation takes effect at the next request.** Nothing is cached per
  book: after a revoke, the next listing omits the book and the next read of
  it is refused.

## Incremental sync

### The contract

`sync_contacts(addressbook_href, sync_token?, limit?, version?)` returns

| field | meaning |
| --- | --- |
| `contacts` | cards added or changed: apply each by href |
| `deleted` | hrefs of cards deleted: remove each |
| `sync_token` | pass back next time |
| `complete` | this pass has reported everything; `false` means call again first |
| `initial` | no token was given: `contacts` is the book's content |
| `changes` | entries in the whole pass |
| `missing` | changed cards of this page with no body when fetched (deleted in between; reported in `deleted` next pass) |

A **pass** is one report paged to the end. The first call without a token
starts the initial pass; every call with a token whose pass is complete starts
a delta pass reporting what changed since that pass began. `limit` (default
25, maximum 100) bounds each call; `complete: false` means the pass has more
pages, and the client must fetch them before doing anything else, because the
token it holds continues the pass.

A client loop:

1. Call without a token. Apply the page. While `complete` is false, call again
   with the returned token and apply.
2. Store the final token.
3. Later, call with the stored token; apply pages as in step 1; store the new
   final token.
4. On an error whose text says to start over without a token, discard the
   mirror and go to step 1.

### Why nothing is lost

The server side is RFC 6578 `sync-collection`. One report lists, for a token,
the members changed since and the members deleted since (as 404 responses),
with the server token for the state it describes. Bodies are not in the
report; they are fetched per page with `addressbook-multiget`.

The wrapper's token carries the server token the pass reports from (`since`),
the server token of the pass's **first** report (`snapshot`) and the last href
delivered (`after`). Later pages of the pass re-run the same report and cut
the next page from it in href order. The report for a later page is a superset
of the first (a card changed since `since` stays changed since `since`), so
everything in the first report that sorted after `after` is still there to be
delivered. A card that changes *during* the pass and sorts before `after` is
skipped by this pass, but its change id is later than `snapshot`, so the next
pass, which asks for changes since `snapshot`, delivers it. Every change made
before the first report is in that report; every change made after it is in
the next pass. The cost of this anchoring is a card changed mid-pass being
delivered in this pass (if it sorts after `after`) and again in the next one:
a second delivery of a newer state, which applying by href absorbs. The test
`edits_during_a_multi_page_pass_are_never_lost` edits ahead of, behind and
within the page between every page of a three-page delta and checks that the
mirror equals the server afterwards.

Stalwart's own `limit` on `sync-collection` is not used. It pages by
`offset = limit * seq` over the changed document ids in id order, a set that
moves under concurrent edits, and stamps a pass that ends unlimited with the
state of its last page; a card with a low document id changed between pages
lands before the offset and is never delivered. The same limit on an initial
report returns a truncated list under a token for the whole book.

### Refusals

- A token this server did not issue, one for another book, or one whose
  embedded server tokens are not shaped like Stalwart's is refused before any
  request, with instructions to start over without a token.
- A report the server truncates (`507` with
  `number-of-matches-within-limits`, Stalwart's `max-results`) is refused the
  same way: on an initial pass the message points at `list_contacts`, on a
  delta at starting over. It is never treated as a page.
- Stalwart answers a syntactically valid token it does not know with an
  initial report rather than `DAV:valid-sync-token`. The wrapper's shape
  check catches tampering; a correctly shaped foreign token still reaches the
  server and is answered as a full listing with `initial: false` (pinned and
  documented, not fixable from here). Stalwart does not purge the DAV change
  log by default (`max-changes-history` is an email retention setting), so an
  old token is served in full.

### Relation to paging

`list_contacts` with its `cursor` is a complete read of a book at one moment;
`sync_contacts` without a token is the same content under a token that lets
the next call ask only for changes. A client that has already paged a book
with `list_contacts` cannot convert the cursor into a sync token: it starts
sync with an initial pass.

## No contact loss

Neither feature writes. Sync and listing send `REPORT`, `PROPFIND` and
`addressbook-multiget` only, confined to the named book on this server's DAV
origin. The write tools are unchanged by this release; on a share they do what
they did on the caller's own books, and a refusal by the server leaves the
card as it was.
