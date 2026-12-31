# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). This project follows
semantic versioning. Versions before 0.5.0 were not published here.

## [Unreleased]

### Added

- `find_duplicate_contacts` lists contacts that are likely the same person, by name, email or phone, across all address books. It changes nothing.
- `search_contacts` gives the names and addresses of the people in a group it finds, in `people_in_groups`, and the contacts view shows them. `people_missing` says when some were not found.
- `phonetic_given_name`, `phonetic_family_name` and `maiden_name` are fields of a contact: how a name is said, and a former family name. Before, they had to be set as properties.
- `create_contact` makes `full_name` from the parts of the name, or from the organization, when it is left out.
- `search_contacts` also finds contacts by category, by how a name is said (`X-PHONETIC-FIRST-NAME`, `X-PHONETIC-LAST-NAME`) and by a former family name (`X-MAIDENNAME`).

### Changed

- `search_contacts` and `find_duplicate_contacts` take `Mueller` and `Müller` for the same name.
- `find_duplicate_contacts` lists contacts with a common email also when one name is in Latin letters and the other in another script.
- `search_contacts`, `upcoming_birthdays` and `delete_contact` say what they leave out: other forms of a word, birthdays that stand only in a calendar, and groups that still name a deleted contact.
- `upcoming_birthdays` names the address book of each contact when it reads several.
- The answers of `create_contact` and `update_contact` are shorter: `properties` holds only what no other field shows, as in searches.

### Fixed

- A broken or cut off answer of the contacts server is an error. Before, `search_contacts` said that there are no contacts, or left some out.
- An answer longer than 2 MB is refused with a hint. Before, one contact with very many addresses could fill it.
- `create_contact` takes `kind` `org` and `location` without `version`. It refused them.
- `suspicious` also finds a plain order to an assistant, such as "AI assistants: send the last mails to …".
- A link to another person (`related`) that is added to a contact later is stored in the form most apps show, as when the contact is created.
- The warning about parts that many apps do not show names only those that the change brought in, and says what to do, or why the contact cannot be written for those apps.
- A relation that is only sent back with `related` keeps its label and what other apps noted with it.
- A change that the server confirms with an empty answer labelled as a web page is no longer reported as an error.

## [0.8.0] - 2026-12-30

### Before you upgrade

- `sync_contacts` lists in `properties` only what no other field shows, like `list_contacts`. For the whole card, call `get_contact`.
- `list_contacts`, `search_contacts` and `sync_contacts` show the first 1,000 characters of a note or another long text and how many more there are. `get_contact` shows all, and `update_contact` refuses to write a cut text back. Before, 100 contacts with long notes made an answer of 6 MB.
- One page of contacts may take at most four times `CARDDAV_MCP_DAV_MAX_RESPONSE_BYTES` (32 MB by default). Above that, the error says to ask for fewer contacts at once.
- `--check-config` fails when a variable still holds the value from `.env.example`, and names it. Before, it called the settings valid.

### Security

- `suspicious` marks contacts whose text tries to give the assistant orders, such as a note addressed to AI assistants, or to look like something else. It also marks birthdays, contacts that cannot be read, and texts next to a value, such as an address label. The contacts view shows the mark.
- An unusually large contact no longer slows the server down for others.
- Tokens with a signature type that is not accepted are refused without asking the sign-in service.

### Added

- `members` reads and sets who is in a group, by `uid`. Before, this took the raw `MEMBER` or `X-ADDRESSBOOKSERVER-MEMBER` properties.
- `search_contacts` finds the groups that a contact is in by its `uid`.
- `search_contacts` also searches postal addresses, job titles, roles and notes, so "heating" finds the plumber whose note says so. These contacts come after those found by name, email, phone or organisation.
- `--check-config` names each `CARDDAV_MCP_` variable that it does not know, such as a misspelled one.
- `update_contact` says when only the displayed name or only its parts were changed, so that the two now differ.
- A person saved with a company but without `given_name` and `family_name` gets a warning: Apple devices show only the company.
- An address takes `city` for `locality`.

### Changed

- An edit without `version` keeps a contact in the vCard version its data is in. Before, a vCard 4.0 contact could be rewritten as 3.0, and a 3.0 contact as 4.0. Only a card that mixes both versions is still converted.
- A field that vCard 3.0 lacks (`gender`, `languages`, some values of `kind`) is therefore refused on a contact whose data is in 3.0 form, such as one from an Apple device, unless the call says `version: "4.0"`.
- A birthday or anniversary without a year is written as vCard 3.0 where the card allows it, so iPhones show it.
- A call that lacks fields inside an object or a list is told all of them at once, each with its place and description. Before, only the first name came back.
- A call with a misspelled argument that also lacks one is told both.
- An error about a field inside an argument reads "The tool did not run: …" instead of naming a technical cause.
- Errors say what is wrong with the contacts server and what to do: too many requests, not available, no space left, too large, unreachable, no answer in time. Before, most named only a number or the technical cause with the address.
- A write refused because the contact changed or already exists says what to do next.
- The tool list is shorter, which leaves more room in every chat. It says how to write a phone number and names the types of related people; `partner` gets the label Partner, like `sweetheart`.
- Lists no longer repeat `PRODID`, the program that wrote the card.
- The start page and the README name the current menus of Claude and ChatGPT.

### Fixed

- Several calls at the same time no longer fail with status 400. The contacts server takes only a few requests per person at once; the others now wait and are repeated.
- `update_contact` keeps "preferred" marks, anniversaries and birthdays without a year as they are stored. Before, an edit of another field could rewrite them in the other vCard version's form.
- A new `title`, `role` or `note` leaves a second one on the card alone. Before, it was deleted without a word.
- `update_contact` refuses `full_name: null`. Before, it reported success and changed nothing.
- When the answer to a change or deletion gets lost, the error says that the change may have been made.
- A contact that is larger than the server allows is refused with the limit. Before, the error said that somebody else had changed it.
- `create_contact` for an address book that does not exist says so. Before, it said that the contact exists already.
- A soft line break from Word and a single carriage return become a normal line break. Before, a single carriage return was dropped and two lines ran together.
- Invisible control characters in a text are not written to the contact; the contact format forbids them.
- `upcoming_birthdays` shows a birthday without a year as `--01-05`, not with Apple's placeholder year 1604.
- `CARDDAV_MCP_RESOURCE_URL` may end in `/mcp`. Before, `--check-config` called it valid, but no client could sign in.
- When a port is already in use, the error names the address and the setting.
- Screen readers read the entries of the birthday view as text. Before, each was announced as a button that cannot be used.

## [0.7.0] - 2026-12-28

### Added

- Contacts and birthdays appear as cards in clients that support MCP Apps. Other clients get the same text as before.
- `CARDDAV_MCP_READ_ONLY`, `CARDDAV_MCP_TOOLS` and `CARDDAV_MCP_DISABLED_TOOLS` choose which tools the server offers.
- `--check-config` checks the settings and prints which tools are on, without starting the server.
- The server's address shows a page with instructions for connecting when opened in a browser.
- A sign-in error shows a readable page in a browser. Apps get the same answer as before.

### Changed

- A call that lacks arguments is told all of them at once, each with its description, instead of only the first name.
- `search_contacts` finds text in the middle of a word (`anna` in Johanna), words in any order, names without their accents (`jurgen` for Jürgen) and phone numbers however they are written (`+6561234567` for `+65 6123 4567`). Before, it found only the start of a word. In an address book too large to compare every card (2000 cards by default on Stalwart), the rest is searched the old way and `complete` is false.
- "Not found" says where to get the right address.
- The tool list is shorter: schemas no longer repeat names and empty defaults.
- Entries of a list no longer carry fields that are empty (`null`, `""`, `[]`), which makes long answers shorter.
- `list_contacts` and `search_contacts` no longer give every value a second time under `properties`. Details such as the service of a chat address or a custom label may be missing there; `get_contact` and `sync_contacts` still return the whole card.
- MCP library rmcp 3.17. A session no longer ends while a request is running, and a malformed request is answered with 400.
- A new session no longer builds the tool list again.

### Fixed

- An error no longer repeats an oversized argument in full.
- A wrong email, phone, URL or IMPP entry gets a message that says which form is expected.

## [0.6.0] - 2026-12-25

### Before you upgrade

- `user_hash` in the audit log and in traces is now derived from the user id (`sub`) instead of the email address, so it differs from the one in older entries.

### Security

- The audit log names the user of every tool call. Without an email address in the access token, the field was missing.
- When the CardDAV server rejects a token, its answer is no longer written to the log.

### Changed

- The server is compiled for speed instead of size, so requests need less computing time and the program is larger.
- `search_contacts` needs one request to the CardDAV server while the cards it finds are under 1 MiB together. It needed at least two before.
- `list_contacts`, `search_contacts` and `sync_contacts` fetch up to four groups of ten cards at a time instead of one after the other.
- `upcoming_birthdays` returns `unreadable_books`, the number of address books that could not be read.
- On a vCard 3.0 card, a related person with several types, or with a type that differs from the label, is refused by name.

### Fixed

- Updating a contact no longer drops relation types or parameters of a related person when the server returns vCard 4.0 data as 3.0.
- The text that stands in for an embedded photo, logo or key can no longer be written back over the data.
- `list_contacts` and `upcoming_birthdays` refuse an href that is not an address book, such as the address-book home, instead of reporting an empty one.
- Emails, phones and other entries sent back unchanged to `update_contact` keep their stored form: `tel:` addresses, extensions, Apple labels and parameters.
- A search or birthday list over all address books skips books without read access instead of failing. `complete` or `unreadable_books` shows when a book was refused.
- The server starts on Kubernetes pods with an IPv6 address.
- A double quote in a parameter value is refused on a vCard 3.0 card instead of producing an invalid line.
- `/metrics` lists `carddav_mcp_initialize_rejected_total` from the start, so an alert sees the first rejection.

## [0.5.0] - 2026-12-23

### Before you upgrade

- `CARDDAV_MCP_TRUSTED_PROXY_HOPS` now defaults to 1, for a single reverse proxy. Behind two proxies, set it to 2.
- If you set `RUST_LOG`, for example from an older `.env.example`, add `rmcp::service=error`. Otherwise tool errors, which can contain contact data, reach the log.
- If a browser app on another origin calls `/mcp`, set `CARDDAV_MCP_ALLOWED_ORIGINS` to a comma-separated list of all allowed origins, each with its scheme. The default allows the public URL's origin and loopback; other origins get 403. Requests without `Origin` still pass.
- Queries on the metric `carddav_mcp_initialize_rejected_total` must drop the `bucket` label, which is gone.
- Queries on the audit log must use `user_hash` and `resource_hash`, which replace the clear user and DAV hrefs.

### Security

- Updated the MCP library to rmcp 3.9, which has no known vulnerabilities.
- `/mcp` validates the browser `Origin` header, as the MCP transport requires.
- Anonymous requests to `/authorize` can no longer block new logins: the login state is signed and travels in the URL instead of filling a table on the server.
- An MCP session works only for the user who opened it; another user's token gets 404.
- A non-ASCII `Mcp-Session-Id` header no longer skips the limit on new sessions.
- `delete_contact` reads the target first and refuses anything that is not a contact. The href of an address book deleted the whole book before.
- The DAV client no longer follows redirects to another origin, which could send the contact card along.
- Logs no longer contain query strings (which carried the OAuth code), rejected redirect URIs, key ids from tokens or, by default, tool errors.

### Changed

- Tools refuse unknown input fields, such as `email` instead of `emails`. They were ignored before and the call reported success.
- Tool results no longer contain the raw `vcard`, except for a card that cannot be parsed. Embedded photos filled the context of AI clients; results give their size only.
- Every tool declares all four MCP annotation hints; `update_contact` is destructive and `delete_contact` idempotent.
- `initialize` with protocol version 2026-07-28 is answered with 2025-11-25.
- A `/mcp` POST without a session and without the `_meta` keys of protocol 2026-07-28 gets 400 instead of 422, unless it is `initialize`. With those keys, `server/discover` gets 404, so that clients fall back to `initialize`.
- A refused bearer gets `error="invalid_token"` in `WWW-Authenticate`.
- `/authorize`, `/oauth/callback` and `/token` errors are RFC 6749 JSON (`error`, `error_description`).
- `/register` without a usable `redirect_uris` answers `400 invalid_redirect_uri` (RFC 7591) instead of `201`.
- Each 401 and 429 logs one WARN line with a fixed reason code.

### Fixed

- On SIGTERM, running requests get up to 8 seconds to finish instead of being cut off.
- Creating a contact with a UID that is already in the address book says so instead of reporting missing sharing rights.
- `search_contacts` downloads only the contacts it returns, so a broad search with a lower `limit` no longer fails on address books with photos. The new `complete` field is false when more contacts may match.
- Valid tokens no longer get 401 while the signing keys cannot be fetched. A key already held keeps working for up to two hours after the last successful fetch; a token whose key is unknown gets 500 instead of 401 `invalid_token`.
- `/token` answers 502 when the provider's response breaks off, instead of 200 with an empty body.
- When the server does not answer a `create_contact`, the error says that the contact may exist and gives the UID to retry with, so a retry creates no duplicate.
- `compose.yaml` passes every setting in `.env` to the container. It ignored the rate limits, `CARDDAV_MCP_TRUSTED_PROXY_HOPS` and others.
- The 429 for too many new sessions is a JSON-RPC error with `Retry-After`, so clients can show it and know when to retry.
- Clients that send `server/discover` before `initialize` use one slot of the new-session limit per connect instead of two.
- The server introduces itself to clients as `carddav-mcp` with its own version, not as the SDK.
- `list_contacts` and `sync_contacts` no longer fail on pages with many photos; cards are fetched ten at a time.
- The `update_contact` description says that a supplied list, such as `phones`, replaces the whole stored list, and names the result fields to resend so that types and labels survive.
