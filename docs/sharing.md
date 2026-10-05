# Sharing an address book with a delegate

The procedure, the tool and its tests live in `caldav-mcp`, because calendars
and address books are shared with the same WebDAV `ACL` request on the same
Stalwart DAV origin: see `docs/sharing.md` and `src/bin/dav-share.rs` in
`jlxq0/caldav-mcp`. This page records only what is specific to address books
and to this server.

`carddav-mcp` has no share-management tool, on purpose. It acts as whoever
presented the bearer, so such a tool would let any agent holding the owner's
session widen access to the owner's contacts. The owner runs `dav-share`
themselves, one address book per invocation.

## Address-book specifics

```sh
printf '%s' "$DAV_BEARER" | dav-share grant \
  --base-url https://dav.example.org \
  --kind addressbook \
  --collection /dav/card/julian/<id>/ \
  --grantee-principal /dav/pal/lucy/ \
  --grantee-email lucy@example.org \
  --access read \
  --bearer-stdin           # dry run; add --apply to write
```

- Take the collection href from the owner's own `list_address_books`, and the
  grantee's principal href from the grantee's `whoami` here.
- `read` lets the delegate use `list_contacts`, `search_contacts` and
  `upcoming_birthdays` on that address book. `read-write` adds
  `create_contact` and `update_contact` (and renaming the address book).
  `delete_contact` stays refused with 403: deleting a card needs Stalwart's
  `RemoveItems`, which only `DAV:write` grants, and `DAV:write` also grants
  deleting the whole address book, so `dav-share` does not offer it.
- Roll back with `dav-share revoke ... --kind addressbook`.

## How the delegate sees it here

Nothing in this server is configured per delegate. The delegate signs in to
`carddav-mcp` as themselves; their bearer is forwarded verbatim to Stalwart,
which applies the ACL.

`list_address_books` will include the shared address book **only while
Stalwart's `enableAssistedDiscovery` is on**, which is its default. With it on,
the delegate's home listing also returns collections shared with them, under
the owner's path, and `list_address_books` passes those through.

With it **off**, Stalwart advertises one `addressbook-home-set` href per
account the delegate can reach, and this server's discovery does not handle
that: `parse_multistatus` appends the text of every `href` under
`addressbook-home-set` into one string, so the "home" becomes
`/dav/card/lucy//dav/card/julian/` and discovery breaks for that user. That is
read from the code (`append_capture` in `src/carddav_client.rs`), not measured,
and it is why assisted discovery is a sharing prerequisite rather than a
preference.
