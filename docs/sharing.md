# Delegate access to address books

The address-book half of section 1 of the delegate spec. The full write-up,
including the Stalwart semantics, the deviation from the spec and what is
unverified, is `docs/sharing.md` in `caldav-mcp`; `src/sharing.rs` is the same
module in both repositories (this copy adds `owners_and_rights` for the
listing parser).

## `share_collection`

The owner grants one person `read` or `read-write` on one address book they
own, or removes it (`remove: true`), and gets the resulting ACL back.

- `read-write` sends `DAV:read`, `DAV:write`, `DAV:write-content`,
  `DAV:bind`, `DAV:unbind`. In Stalwart `DAV:write` lets the grantee delete
  the address book itself, not only its cards.
- **Any ACE other than the grantee's refuses the change, writing nothing.**
  `ACL` replaces the whole list, and another grantee's entry cannot be
  restated from its read-back (login-name href that the handler will not
  resolve; lossy privileges). This is a deliberate deviation from the spec's
  "keep every other ACE".
- After the write the ACL is read back and must hold exactly the grantee with
  exactly the asked rights. On a mismatch the tool reports and undoes nothing.
- Pass the grantee's address as `principal`, plus `principal_href` from their
  `whoami` unless the owner can look addresses up (`sysAccountQuery`, or
  `allowDirectoryQueries`). Removal works with the principal href alone.

## `list_address_books`

Returns books shared with the caller as well as their own, each with `owner`,
`rights` and `shared`, and reads every `addressbook-home-set` href. Contact
tools accept these hrefs unchanged, and searches or birthday queries without
an `addressbook_href` now cover shared books too.

This also fixes discovery when Stalwart's assisted discovery is off: the
parser used to append every `href` under `addressbook-home-set` into one
string (`/dav/card/lucy//dav/card/julian/`); each is now kept separately.

Nothing here has been run against the live server.
