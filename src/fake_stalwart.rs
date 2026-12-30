//! A stand-in for Stalwart's `CardDAV` store, for tests only. The behaviour
//! under test: a PUT card is parsed and kept as properties with its VERSION
//! line discarded; every GET and REPORT renders those properties in the
//! version the request asks for (`Accept: text/vcard; version=X`, or the
//! `address-data` version attribute), else the book default. Of the
//! syntax adaptations calcard makes while rendering, two are emulated
//! because rules here depend on them: dates take the version's form
//! (basic in 4.0, extended in 3.0, `--` kept for a year-less date) and
//! the comma of a `data:` URI is escaped as `base64\,` in 4.0. Not
//! emulated, each a place a defect could hide: `CHARSET=UTF-8` added on
//! non-ASCII text in 3.0 (a 3.0-defined parameter, so never foreign);
//! RFC 6868 caret escapes in 4.0 (parameter values only); and calcard
//! consuming `ENCODING=b` so that its 4.0 rendering of a 3.0 photo is a
//! `data:` URI with no `ENCODING` parameter, where this fake keeps the
//! parameter (its 4.0 rendering of such a card is "not clean" where the
//! live one is clean: pessimistic, never unsafe). The constructs this
//! module cares about (`PREF`, `GENDER`, `ANNIVERSARY`, `TYPE=PREF`,
//! `MEDIATYPE`) pass through unchanged on the real server too (see the
//! module doc). With `honors_requested_version` off it renders the
//! default regardless, which is a server that normalizes to one version;
//! `normalizes_pref` keeps the label and normalizes the data; and
//! `drops` names properties the server silently does not keep.
//!
//! For partial retrieval: an `addressbook-multiget` whose `address-data`
//! names `<card:prop name="X"/>` children renders only those properties,
//! as Stalwart's `serialize_vcard_with_props` does, and `VERSION` only when
//! it is named (and `partial_omits_version` is off: Stalwart writes it from
//! the stored entry, and a card stored without one has none to write).
//! `ignores_partial` is a server that sends the whole card regardless;
//! `raw_multiget` serves a path's text verbatim (a card that does not
//! parse); `multiget_extra` answers for one stored card nobody named.
//! Not emulated: a `prop` with a group or `novalue`, which the client never
//! sends.
//!
//! For paging: `PROPFIND` with `Depth: 1` on a book lists the collection
//! (with `getctag`) and its members (with `getetag`); `addressbook-multiget`
//! renders the named members and answers a 404 `propstat` for one that is
//! gone; `ctag` moves on every store or delete.
//!
//! For sharing and sync: discovery (`/.well-known/carddav`, the principal,
//! one or more homes), a home listing with `owner` and
//! `current-user-privilege-set` per book (shared books appear under the
//! caller's home when `assisted_discovery` is on, as Stalwart does), 403 on
//! every write to a `read_only` book, and `sync-collection` over a change
//! log with Stalwart's token shape and its quirks: an unparseable token is
//! answered as an initial report; a parseable one is a delta since its id,
//! whether or not such a state existed; the account's deleted paths are
//! reported in every book's report (tombstones are account-wide); a listing
//! or report over `max_results` entries is cut with a 507 for the
//! collection; a book under `invisible_prefix` (one the caller may not read,
//! in an account that shares another) is a 404 to `PROPFIND` and an empty
//! 207 to a sync report. Not emulated, each a place a defect could hide: the
//! collection's own response in a *delta* appears here on every report where
//! Stalwart emits it only when the container changed; a `sync-collection` on
//! a home lists the home's cards here where Stalwart lists its collections;
//! a `limit` in the request is ignored here (the client never sends one);
//! the account-level 403 for an account that shares nothing is
//! `forbidden_prefix`, set by the test, not derived from `books`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::significant_drop_tightening,
    clippy::struct_excessive_bools,
    clippy::too_many_lines
)]

use crate::carddav_client::CardDavClient;
use crate::vcard::{VCard, Version};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

#[derive(Debug, Clone)]
pub struct Stored {
    pub properties: Vec<crate::vcard::Property>,
    pub etag: String,
}

/// An address book the home listing knows about.
#[derive(Debug, Clone)]
pub struct Book {
    pub display_name: String,
    /// Principal href of the owning account.
    pub owner: String,
    /// Local names in the caller's `current-user-privilege-set`.
    pub privileges: Vec<&'static str>,
    /// Every PUT and DELETE under the book answers 403.
    pub read_only: bool,
}

/// What Stalwart renders for a member of the owning account.
pub const OWNER_PRIVILEGES: &[&str] = &[
    "all",
    "read",
    "write",
    "write-properties",
    "write-content",
    "unlock",
    "read-acl",
    "read-current-user-privilege-set",
    "write-acl",
    "bind",
    "unbind",
];
/// What Stalwart renders for a `DAV:read` grant.
pub const READ_PRIVILEGES: &[&str] = &["read", "read-current-user-privilege-set"];
/// What Stalwart renders for a `DAV:read` + `DAV:write` + `DAV:write-content`
/// grant.
pub const READ_WRITE_PRIVILEGES: &[&str] = &[
    "read",
    "read-current-user-privilege-set",
    "write",
    "write-content",
    "write-properties",
];

const SYNC_TOKEN_PREFIX: &str = "urn:stalwart:davsync:";

#[derive(Debug)]
pub struct State {
    pub cards: BTreeMap<String, Stored>,
    /// Every PUT body, in order, as the server received it.
    pub puts: Vec<(String, String)>,
    /// The `If-Match` header of each PUT, in the same order.
    pub put_if_match: Vec<Option<String>>,
    pub deletes: Vec<String>,
    pub default_version: Version,
    pub honors_requested_version: bool,
    /// A server that keeps the VERSION label it is asked for but
    /// stores `PREF=n` as `TYPE=PREF`: the data is normalized, the
    /// label is not.
    pub normalizes_pref: bool,
    /// Property names the server does not keep on PUT.
    pub drops: Vec<&'static str>,
    /// The book's `getctag`; moves on every store or delete.
    pub ctag: u64,
    /// An href the PROPFIND listing reports as a member although it lies
    /// outside the book (a misbehaving or malicious server).
    pub leak_href: Option<String>,
    /// A card removed from the store right after a PROPFIND listed it: the
    /// race between listing and fetch.
    pub vanish_after_propfind: Option<String>,
    /// Paths under this prefix answer 403 to every method: another
    /// account's book, or a share without rights.
    pub forbidden_prefix: Option<String>,
    /// Spell every href the server emits with `%40` for `@`, and accept
    /// either spelling on input, as Stalwart does for the account segment.
    pub canonical_encoding: bool,
    /// With `canonical_encoding`: the multiget response spells hrefs decoded
    /// (`@`) while the listing spelled them encoded, a server inconsistent
    /// between its two responses.
    pub multiget_decoded_hrefs: bool,
    /// The caller's principal href.
    pub principal: String,
    /// The caller's `addressbook-home-set`; more than one when assisted
    /// discovery is off and the caller can reach another account.
    pub homes: Vec<String>,
    /// List books shared from other accounts under the caller's own home.
    pub assisted_discovery: bool,
    /// Books by path (with trailing slash). A card under no registered book
    /// is still served; only the home listing and `read_only` need this.
    pub books: BTreeMap<String, Book>,
    /// Every store or delete appends `(change id, path)`; the sync token is
    /// the latest id.
    pub changes: Vec<(u64, String)>,
    change_id: u64,
    /// Stalwart's `max-results`: a listing or a sync report over this many
    /// entries is cut and marked with a 507 for the collection.
    pub max_results: Option<usize>,
    /// Paths under this prefix are a book the caller may not read inside an
    /// account that shares another with them: `PROPFIND` answers 404, a sync
    /// report is empty with a token, writes answer 403.
    pub invisible_prefix: Option<String>,
    /// Put a response for the collection itself at the head of every sync
    /// report, as a server reporting the container does; it is not a member.
    pub sync_reports_collection: bool,
    /// A card removed from the store right after a sync report listed it.
    pub vanish_after_report: Option<String>,
    /// Every request served, `(method, path)`, in order.
    pub requests: Vec<(String, String)>,
    /// Every `REPORT` body, in order.
    pub reports: Vec<String>,
    /// A partial `address-data` that names `VERSION` still gets none.
    pub partial_omits_version: bool,
    /// Every `address-data` renders the whole card, `prop` list or not.
    pub ignores_partial: bool,
    /// Served verbatim for a path in a multiget, in place of its rendering:
    /// a card the server holds that does not parse.
    pub raw_multiget: BTreeMap<String, String>,
    /// A stored card the multiget answers for although it was not named.
    pub multiget_extra: Option<String>,
    next_etag: u64,
}

/// calcard renders a date in the version's own form: basic in 4.0,
/// extended in 3.0, with `--` kept for a year-less date.
fn render_date(value: &str, version: Version) -> String {
    let (prefix, rest) = value
        .strip_prefix("--")
        .map_or(("", value), |rest| ("--", rest));
    let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
    let plain = rest.replace('-', "") == digits
        && (digits.len() == 8 || (prefix == "--" && digits.len() == 4));
    if !plain {
        return value.to_owned();
    }
    match version {
        Version::V4 => format!("{prefix}{digits}"),
        Version::V3 if digits.len() == 8 => {
            format!("{}-{}-{}", &digits[..4], &digits[4..6], &digits[6..])
        }
        Version::V3 => format!("--{}-{}", &digits[..2], &digits[2..]),
    }
}

impl State {
    pub fn render(&self, path: &str, version: Option<Version>) -> Option<String> {
        let stored = self.cards.get(path)?;
        let version = version
            .filter(|_| self.honors_requested_version)
            .unwrap_or(self.default_version);
        let properties = stored
            .properties
            .iter()
            .cloned()
            .map(|mut property| {
                if property.is("BDAY") || property.is("ANNIVERSARY") {
                    property.value = render_date(&property.value, version);
                }
                // calcard escapes the comma of a `data:` URI in 4.0.
                if version == Version::V4
                    && crate::vcard::registry::is_media(&property.name)
                    && property.value.starts_with("data:")
                {
                    property.value = property.value.replacen(',', "\\,", 1);
                }
                property
            })
            .collect();
        Some(
            VCard {
                version,
                properties,
            }
            .serialize(),
        )
    }

    /// The card at `path` carrying only `names`, as a partial
    /// `address-data` renders it. Empty `names` is the whole card.
    pub fn render_partial(
        &self,
        path: &str,
        version: Option<Version>,
        names: &[String],
    ) -> Option<String> {
        if let Some(raw) = self.raw_multiget.get(path) {
            return Some(raw.clone());
        }
        let full = self.render(path, version)?;
        if names.is_empty() || self.ignores_partial {
            return Some(full);
        }
        let card = VCard::parse(&full).unwrap();
        let wants_version =
            !self.partial_omits_version && names.iter().any(|name| name == "VERSION");
        let rendered = VCard {
            version: card.version,
            properties: card
                .properties
                .into_iter()
                .filter(|property| names.iter().any(|name| property.is(name)))
                .collect(),
        }
        .serialize();
        Some(if wants_version {
            rendered
        } else {
            rendered.replacen(&format!("VERSION:{}\r\n", card.version), "", 1)
        })
    }

    /// An href as this server writes it.
    fn emit(&self, href: &str) -> String {
        if self.canonical_encoding {
            href.replace('@', "%40")
        } else {
            href.to_owned()
        }
    }

    /// An href as this server stores it.
    fn key(&self, href: &str) -> String {
        if self.canonical_encoding {
            href.replace("%40", "@")
        } else {
            href.to_owned()
        }
    }

    fn store(&mut self, path: &str, mut properties: Vec<crate::vcard::Property>) -> String {
        properties.retain(|property| !self.drops.iter().any(|name| property.is(name)));
        if self.normalizes_pref {
            for property in &mut properties {
                if property.param("PREF").is_some() {
                    property.remove_param("PREF");
                    let mut types: Vec<String> = property
                        .param_values("TYPE")
                        .iter()
                        .map(|value| (*value).to_owned())
                        .collect();
                    types.push("PREF".to_owned());
                    property.set_param("TYPE", types);
                }
            }
        }
        self.next_etag += 1;
        self.ctag += 1;
        self.change_id += 1;
        self.changes.push((self.change_id, path.to_owned()));
        let etag = format!("\"{}\"", self.next_etag);
        self.cards.insert(
            path.to_owned(),
            Stored {
                properties,
                etag: etag.clone(),
            },
        );
        etag
    }

    /// Record a deletion in the change log, as the DELETE arm does. Tests
    /// that remove a card from `cards` directly call this too.
    pub fn log_delete(&mut self, path: &str) {
        self.change_id += 1;
        self.changes.push((self.change_id, path.to_owned()));
    }

    /// Register a book for the home listing.
    pub fn add_book(
        &mut self,
        path: &str,
        display_name: &str,
        owner: &str,
        privileges: &[&'static str],
        read_only: bool,
    ) {
        self.books.insert(
            path.to_owned(),
            Book {
                display_name: display_name.to_owned(),
                owner: owner.to_owned(),
                privileges: privileges.to_vec(),
                read_only,
            },
        );
    }

    fn book_of(&self, path: &str) -> Option<&Book> {
        self.books
            .iter()
            .find(|(book, _)| path.starts_with(book.as_str()))
            .map(|(_, book)| book)
    }

    fn sync_token(&self) -> String {
        format!("{SYNC_TOKEN_PREFIX}{:x}", self.change_id)
    }

    /// Store a card's properties directly, as if another client had
    /// written it (the VERSION line is irrelevant, as on the server).
    pub fn seed(&mut self, path: &str, vcard: &str) -> String {
        let card = VCard::parse(vcard).unwrap();
        self.store(path, card.properties)
    }
}

pub struct FakeStalwart {
    pub server: MockServer,
    pub state: Arc<Mutex<State>>,
}

impl FakeStalwart {
    pub async fn start(default_version: Version, honors_requested_version: bool) -> Self {
        Self::start_with(default_version, honors_requested_version, false).await
    }

    pub async fn start_with(
        default_version: Version,
        honors_requested_version: bool,
        normalizes_pref: bool,
    ) -> Self {
        let server = MockServer::start().await;
        let state = Arc::new(Mutex::new(State {
            cards: BTreeMap::new(),
            puts: Vec::new(),
            put_if_match: Vec::new(),
            deletes: Vec::new(),
            default_version,
            honors_requested_version,
            normalizes_pref,
            drops: Vec::new(),
            ctag: 1000,
            leak_href: None,
            vanish_after_propfind: None,
            forbidden_prefix: None,
            canonical_encoding: false,
            multiget_decoded_hrefs: false,
            principal: "/dav/pal/u/".to_owned(),
            homes: vec!["/dav/card/u/".to_owned()],
            assisted_discovery: true,
            books: BTreeMap::new(),
            changes: Vec::new(),
            change_id: 0,
            max_results: None,
            invisible_prefix: None,
            sync_reports_collection: true,
            vanish_after_report: None,
            requests: Vec::new(),
            reports: Vec::new(),
            partial_omits_version: false,
            ignores_partial: false,
            raw_multiget: BTreeMap::new(),
            multiget_extra: None,
            next_etag: 100,
        }));
        for verb in ["PUT", "GET", "DELETE", "REPORT", "PROPFIND"] {
            Mock::given(method(verb))
                .respond_with(Responder {
                    state: state.clone(),
                })
                .mount(&server)
                .await;
        }
        Self { server, state }
    }

    pub fn client(&self) -> CardDavClient {
        CardDavClient::new(&self.server.uri(), None, 4 * 1024 * 1024).unwrap()
    }

    /// Run `f` on the state with the lock held only for its duration,
    /// so no guard ever lives across an `await`.
    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }
}

struct Responder {
    state: Arc<Mutex<State>>,
}

fn header<'r>(request: &'r Request, name: &str) -> Option<&'r str> {
    request.headers.get(name).and_then(|v| v.to_str().ok())
}

fn requested_version(request: &Request) -> Option<Version> {
    let accept = header(request, "accept")?;
    accept
        .split(';')
        .map(str::trim)
        .find_map(|part| part.strip_prefix("version="))
        .and_then(Version::parse)
}

fn etag_matches(condition: Option<&str>, current: Option<&str>) -> bool {
    match condition {
        None | Some("*") => true,
        Some(wanted) => current == Some(wanted),
    }
}

impl Respond for Responder {
    #[allow(clippy::significant_drop_tightening)]
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let mut state = self.state.lock().unwrap();
        let path = state.key(request.url.path());
        state
            .requests
            .push((request.method.as_str().to_owned(), path.clone()));
        if state
            .forbidden_prefix
            .as_deref()
            .is_some_and(|prefix| path.starts_with(prefix))
        {
            return ResponseTemplate::new(403);
        }
        if matches!(request.method.as_str(), "PUT" | "DELETE")
            && state.book_of(&path).is_some_and(|book| book.read_only)
        {
            return ResponseTemplate::new(403);
        }
        if state
            .invisible_prefix
            .as_deref()
            .is_some_and(|prefix| path.starts_with(prefix))
        {
            let body = String::from_utf8_lossy(&request.body);
            return match request.method.as_str() {
                "REPORT" if body.contains("sync-collection") => {
                    ResponseTemplate::new(207).set_body_raw(
                        format!(
                            r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:sync-token>{}</d:sync-token></d:multistatus>"#,
                            state.sync_token()
                        ),
                        "application/xml; charset=utf-8",
                    )
                }
                "REPORT" => ResponseTemplate::new(207).set_body_raw(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"></d:multistatus>"#,
                    "application/xml; charset=utf-8",
                ),
                "PROPFIND" | "GET" => ResponseTemplate::new(404),
                _ => ResponseTemplate::new(403),
            };
        }
        match request.method.as_str() {
            "PUT" => {
                let body = String::from_utf8(request.body.clone()).unwrap();
                let Ok(card) = VCard::parse(&body) else {
                    return ResponseTemplate::new(415);
                };
                let current = state.cards.get(&path).map(|c| c.etag.clone());
                if header(request, "if-none-match") == Some("*") && current.is_some() {
                    return ResponseTemplate::new(412);
                }
                if !etag_matches(header(request, "if-match"), current.as_deref()) {
                    return ResponseTemplate::new(412);
                }
                let etag = state.store(&path, card.properties);
                state.puts.push((path, body));
                state
                    .put_if_match
                    .push(header(request, "if-match").map(ToOwned::to_owned));
                ResponseTemplate::new(if current.is_some() { 204 } else { 201 })
                    .insert_header("ETag", etag.as_str())
            }
            "GET" => state.render(&path, requested_version(request)).map_or_else(
                || ResponseTemplate::new(404),
                |body| {
                    ResponseTemplate::new(200)
                        .insert_header("ETag", state.cards[&path].etag.as_str())
                        .set_body_raw(body, "text/vcard; charset=utf-8")
                },
            ),
            "DELETE" => {
                let current = state.cards.get(&path).map(|c| c.etag.clone());
                if current.is_none() {
                    return ResponseTemplate::new(404);
                }
                if !etag_matches(header(request, "if-match"), current.as_deref()) {
                    return ResponseTemplate::new(412);
                }
                state.cards.remove(&path);
                state.ctag += 1;
                state.log_delete(&path);
                state.deletes.push(path);
                ResponseTemplate::new(204).insert_header("content-type", "text/html")
            }
            "PROPFIND" if path == "/.well-known/carddav" => {
                let xml = format!(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/.well-known/carddav</d:href><d:propstat><d:prop><d:current-user-principal><d:href>{}</d:href></d:current-user-principal></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#,
                    state.emit(&state.principal)
                );
                ResponseTemplate::new(207).set_body_raw(xml, "application/xml; charset=utf-8")
            }
            "PROPFIND" if path.trim_end_matches('/') == state.principal.trim_end_matches('/') => {
                let mut xml = format!(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:response><d:href>{}</d:href><d:propstat><d:prop><card:addressbook-home-set>"#,
                    state.emit(&state.principal)
                );
                for home in &state.homes {
                    let _ = write!(xml, "<d:href>{}</d:href>", state.emit(home));
                }
                xml.push_str("</card:addressbook-home-set></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>");
                ResponseTemplate::new(207).set_body_raw(xml, "application/xml; charset=utf-8")
            }
            "PROPFIND"
                if state
                    .homes
                    .iter()
                    .any(|home| home.trim_end_matches('/') == path.trim_end_matches('/')) =>
            {
                let home = format!("{}/", path.trim_end_matches('/'));
                let mut xml = format!(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav" xmlns:cs="http://calendarserver.org/ns/"><d:response><d:href>{}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"#,
                    state.emit(&home)
                );
                let listed: Vec<(String, Book)> = state
                    .books
                    .iter()
                    .filter(|(book_path, book)| {
                        book_path.starts_with(&home)
                            || (state.assisted_discovery && book.owner != state.principal)
                    })
                    .map(|(book_path, book)| (book_path.clone(), book.clone()))
                    .collect();
                for (book_path, book) in listed {
                    let privileges = book.privileges.iter().fold(String::new(), |mut acc, p| {
                        let _ = write!(acc, "<d:privilege><d:{p}/></d:privilege>");
                        acc
                    });
                    let _ = write!(
                        xml,
                        "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype><d:displayname>{}</d:displayname><cs:getctag>&quot;{}&quot;</cs:getctag><d:owner><d:href>{}</d:href></d:owner><d:current-user-privilege-set>{privileges}</d:current-user-privilege-set></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                        state.emit(&book_path),
                        crate::carddav_client::escape_xml(&book.display_name),
                        state.ctag,
                        state.emit(&book.owner),
                    );
                }
                xml.push_str("</d:multistatus>");
                ResponseTemplate::new(207).set_body_raw(xml, "application/xml; charset=utf-8")
            }
            "PROPFIND" => {
                let book = if path.ends_with('/') {
                    path
                } else {
                    format!("{path}/")
                };
                let mut xml = String::from(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav" xmlns:cs="http://calendarserver.org/ns/">"#,
                );
                let _ = write!(
                    xml,
                    "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype><cs:getctag>&quot;{}&quot;</cs:getctag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                    state.emit(&book),
                    state.ctag
                );
                let mut members: Vec<(String, String)> = state
                    .cards
                    .iter()
                    .filter(|(card, _)| card.starts_with(&book))
                    .map(|(card, stored)| (card.clone(), stored.etag.clone()))
                    .collect();
                let truncated = match state.max_results {
                    Some(max) if members.len() > max => {
                        members.truncate(max);
                        true
                    }
                    _ => false,
                };
                if let Some(leak) = state.leak_href.clone() {
                    let _ = write!(
                        xml,
                        "<d:response><d:href>{leak}</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>&quot;leak&quot;</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
                    );
                }
                for (card_path, etag) in members {
                    let _ = write!(
                        xml,
                        "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>{}</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                        state.emit(&card_path),
                        crate::carddav_client::escape_xml(&etag)
                    );
                }
                if truncated {
                    let _ = write!(
                        xml,
                        "<d:response><d:href>{}</d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status><d:error><d:number-of-matches-within-limits/></d:error></d:response>",
                        state.emit(&book)
                    );
                }
                xml.push_str("</d:multistatus>");
                if let Some(gone) = state.vanish_after_propfind.take() {
                    state.cards.remove(&gone);
                    state.ctag += 1;
                }
                ResponseTemplate::new(207).set_body_raw(xml, "application/xml; charset=utf-8")
            }
            "REPORT" if String::from_utf8_lossy(&request.body).contains("sync-collection") => {
                let body = String::from_utf8(request.body.clone()).unwrap();
                let book = format!("{}/", path.trim_end_matches('/'));
                // The token the request names; anything Stalwart cannot parse
                // is an initial report, as on the real server.
                let since: Option<u64> = body
                    .split("<d:sync-token>")
                    .nth(1)
                    .and_then(|rest| rest.split("</d:sync-token>").next())
                    .map(str::trim)
                    .and_then(|token| token.strip_prefix(SYNC_TOKEN_PREFIX))
                    .and_then(|hex| {
                        u64::from_str_radix(hex.split(':').next().unwrap_or(""), 16).ok()
                    });
                // (href, Some(etag)) for a present member, (href, None) for a
                // deleted one.
                let mut entries: Vec<(String, Option<String>)> = since.map_or_else(
                    || {
                        state
                            .cards
                            .iter()
                            .filter(|(card, _)| card.starts_with(&book))
                            .map(|(card, stored)| (card.clone(), Some(stored.etag.clone())))
                            .collect()
                    },
                    |since| {
                        // Present members are the book's; deleted paths are
                        // the whole account's, as Stalwart reports them.
                        let mut latest: BTreeMap<String, Option<String>> = BTreeMap::new();
                        for (id, changed) in &state.changes {
                            if *id <= since {
                                continue;
                            }
                            let present =
                                state.cards.get(changed).map(|stored| stored.etag.clone());
                            if present.is_some() && !changed.starts_with(&book) {
                                continue;
                            }
                            latest.insert(changed.clone(), present);
                        }
                        latest.into_iter().collect()
                    },
                );
                let mut token = state.sync_token();
                let mut truncated = false;
                if let Some(max) = state.max_results
                    && entries.len() > max
                {
                    entries.truncate(max);
                    truncated = true;
                    if let Some(since) = since {
                        token = format!("{SYNC_TOKEN_PREFIX}{since:x}:1");
                    }
                }
                let mut xml = String::from(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">"#,
                );
                if state.sync_reports_collection {
                    let _ = write!(
                        xml,
                        "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype><d:getetag>&quot;{}&quot;</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                        state.emit(&book),
                        state.ctag
                    );
                }
                for (href, etag) in entries {
                    match etag {
                        Some(etag) => {
                            let _ = write!(
                                xml,
                                "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>{}</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                                state.emit(&href),
                                crate::carddav_client::escape_xml(&etag)
                            );
                        }
                        None => {
                            let _ = write!(
                                xml,
                                "<d:response><d:href>{}</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>",
                                state.emit(&href)
                            );
                        }
                    }
                }
                if truncated {
                    let _ = write!(
                        xml,
                        "<d:response><d:href>{}</d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status><d:error><d:number-of-matches-within-limits/></d:error><d:responsedescription>The number of matches exceeds the limit</d:responsedescription></d:response>",
                        state.emit(&book)
                    );
                }
                let _ = write!(xml, "<d:sync-token>{token}</d:sync-token></d:multistatus>");
                if let Some(gone) = state.vanish_after_report.take() {
                    state.cards.remove(&gone);
                    state.ctag += 1;
                    state.log_delete(&gone);
                }
                ResponseTemplate::new(207).set_body_raw(xml, "application/xml; charset=utf-8")
            }
            "REPORT" if String::from_utf8_lossy(&request.body).contains("addressbook-multiget") => {
                let body = String::from_utf8(request.body.clone()).unwrap();
                state.reports.push(body.clone());
                let names = partial_names(&body);
                let version = body
                    .split("address-data")
                    .nth(1)
                    .and_then(|element| element.split("version=\"").nth(1))
                    .and_then(|rest| rest.split('"').next())
                    .and_then(Version::parse);
                let mut hrefs: Vec<String> = body
                    .split("<d:href>")
                    .skip(1)
                    .filter_map(|rest| rest.split("</d:href>").next())
                    .map(|href| state.key(&href.replace("&amp;", "&")))
                    .collect();
                if let Some(extra) = state.multiget_extra.clone() {
                    hrefs.push(extra);
                }
                let mut xml = String::from(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">"#,
                );
                for href in hrefs {
                    match state.render_partial(&href, version, &names) {
                        Some(rendered) => {
                            let _ = write!(
                                xml,
                                "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:getetag>{}</d:getetag><card:address-data>{}</card:address-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                                crate::carddav_client::escape_xml(
                                    &if state.multiget_decoded_hrefs {
                                        href.clone()
                                    } else {
                                        state.emit(&href)
                                    }
                                ),
                                crate::carddav_client::escape_xml(&state.cards[&href].etag),
                                crate::carddav_client::escape_xml(&rendered)
                                    .replace("\r\n", "&#13;&#10;")
                            );
                        }
                        None => {
                            let _ = write!(
                                xml,
                                "<d:response><d:href>{}</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>",
                                crate::carddav_client::escape_xml(&state.emit(&href))
                            );
                        }
                    }
                }
                xml.push_str("</d:multistatus>");
                ResponseTemplate::new(207).set_body_raw(xml, "application/xml; charset=utf-8")
            }
            "REPORT" => {
                let body = String::from_utf8(request.body.clone()).unwrap();
                state.reports.push(body.clone());
                // The attribute on `address-data`, not the XML
                // declaration's `version="1.0"`.
                let version = body
                    .split("address-data")
                    .nth(1)
                    .and_then(|element| element.split("version=\"").nth(1))
                    .and_then(|rest| rest.split('"').next())
                    .and_then(Version::parse);
                let mut xml = String::from(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">"#,
                );
                let paths: Vec<String> = state
                    .cards
                    .keys()
                    .filter(|card| card.starts_with(&path))
                    .cloned()
                    .collect();
                for card_path in paths {
                    let data = if body.contains("address-data") {
                        // Stalwart writes the line ends as character
                        // references, so the CRLF survives XML parsing.
                        let card = state
                            .render_partial(&card_path, version, &partial_names(&body))
                            .unwrap();
                        let card =
                            crate::carddav_client::escape_xml(&card).replace("\r\n", "&#13;&#10;");
                        format!("<card:address-data>{card}</card:address-data>")
                    } else {
                        String::new()
                    };
                    let _ = write!(
                        xml,
                        "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:getetag>{}</d:getetag>{data}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                        state.emit(&card_path),
                        crate::carddav_client::escape_xml(&state.cards[&card_path].etag),
                    );
                }
                xml.push_str("</d:multistatus>");
                ResponseTemplate::new(207).set_body_raw(xml, "application/xml; charset=utf-8")
            }
            _ => ResponseTemplate::new(405),
        }
    }
}

/// The properties a partial `address-data` asks for.
fn partial_names(body: &str) -> Vec<String> {
    body.split("<card:prop name=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(ToOwned::to_owned)
        .collect()
}
