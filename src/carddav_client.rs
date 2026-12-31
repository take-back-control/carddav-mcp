//! Minimal `CardDAV` client for Stalwart.
//!
//! The caller's validated Logto bearer is forwarded verbatim on every DAV
//! request. No app password, shared credential, or server-side contact store
//! exists in this service.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use futures::StreamExt as _;
use percent_encoding::percent_decode_str;
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::header::{
    ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH, LOCATION,
};
use reqwest::redirect::Policy;
use reqwest::{Method, StatusCode, Url};
use rmcp::schemars;
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{debug, warn};

use std::fmt::Write as _;

use crate::birthday_scan::SCAN_VERSION;
use crate::contact_search::{DIRECT, Match, NOTE, Query, SEARCH_PROPERTIES};
use crate::upstream;
use crate::vcard::{Version, syntax, typed::member_uid};

#[allow(unknown_lints, clippy::duration_suboptimal_units)]
const DISCOVERY_TTL: Duration = Duration::from_secs(3600);
const DISCOVERY_CAP: usize = 256;
const ERROR_SNIPPET_BYTES: usize = 4096;

const CURRENT_USER_PRINCIPAL_BODY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop><d:current-user-principal/></d:prop>
</d:propfind>"#;

const ADDRESSBOOK_HOME_BODY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop><card:addressbook-home-set/></d:prop>
</d:propfind>"#;

const LIST_ADDRESSBOOKS_BODY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav" xmlns:cs="http://calendarserver.org/ns/">
  <d:prop>
    <d:resourcetype/>
    <d:displayname/>
    <cs:getctag/>
    <d:owner/>
    <d:current-user-privilege-set/>
  </d:prop>
</d:propfind>"#;

/// The `address-data` request element. With a version, RFC 6352 §10.4 asks
/// the server to return each card in that vCard version; without one the
/// server picks its default.
fn address_data_element(version: Option<Version>) -> String {
    version.map_or_else(
        || "<card:address-data/>".to_owned(),
        |version| format!(r#"<card:address-data content-type="text/vcard" version="{version}"/>"#),
    )
}

const LIST_REFS_BODY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<d:propfind xmlns:d="DAV:" xmlns:cs="http://calendarserver.org/ns/">
  <d:prop><d:resourcetype/><d:getetag/><cs:getctag/></d:prop>
</d:propfind>"#;

/// RFC 6578 §3.2 `sync-collection`: the members changed since `since`, or
/// every member when there is no token yet (the initial sync, which the RFC
/// spells as an empty `sync-token`). Only `getetag` is asked for: bodies are
/// fetched afterwards with `addressbook-multiget`, a page at a time, so the
/// report stays small whatever the book's size. No `limit` is sent: Stalwart
/// pages a limited report by position in a set that moves under concurrent
/// edits and stamps a limited pass with the state of its last page, which
/// loses changes; `contact_sync` pages client-side instead.
fn sync_collection_body(since: Option<&str>) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<d:sync-collection xmlns:d="DAV:">
  <d:sync-token>{}</d:sync-token>
  <d:sync-level>1</d:sync-level>
  <d:prop><d:resourcetype/><d:getetag/></d:prop>
</d:sync-collection>"#,
        escape_xml(since.unwrap_or_default())
    )
}

/// What one href is: an address book, another collection, a card, or nothing
/// the caller may see.
const RESOURCETYPE_BODY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop><d:resourcetype/></d:prop>
</d:propfind>"#;

/// Whole cards per `REPORT`: a response with many photos exceeds the cap.
const MULTIGET_CHUNK: usize = 10;
/// Most bytes of one page of cards, as a multiple of the cap for one response.
const MAX_PAGE_RESPONSES: u64 = 4;
/// `REPORT`s of one call that run at the same time.
const MULTIGET_CONCURRENCY: usize = 4;

/// RFC 6352 §8.7 `addressbook-multiget`: the named members, each rendered as
/// `address_data` says.
fn multiget_body(hrefs: &[String], address_data: &str) -> String {
    let mut body = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<card:addressbook-multiget xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop><d:getetag/>{address_data}</d:prop>
"#
    );
    for href in hrefs {
        body.push_str("  <d:href>");
        body.push_str(&escape_xml(href));
        body.push_str("</d:href>\n");
    }
    body.push_str("</card:addressbook-multiget>");
    body
}

fn search_body(address_data: &str, filter: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<card:addressbook-query xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:prop><d:getetag/>{address_data}</d:prop>
  {filter}
</card:addressbook-query>"#
    )
}

/// Whether the server left something out because of its size.
fn is_cut(item: &ParsedDavResponse) -> bool {
    item.truncated || item.status == Some(StatusCode::INSUFFICIENT_STORAGE.as_u16())
}

/// The search left to the server.
fn server_filter(properties: &[&str], query: &str) -> String {
    let query = escape_xml(query);
    let mut fields = String::new();
    for name in properties {
        let _ = write!(
            fields,
            r#"<card:prop-filter name="{name}"><card:text-match collation="i;unicode-casemap" match-type="contains">{query}</card:text-match></card:prop-filter>"#
        );
    }
    format!(r#"<card:filter test="anyof">{fields}</card:filter>"#)
}

/// RFC 6352 §10.4.2 partial `address-data`: only the named properties, with
/// their parameters, so a card's `PHOTO` never travels.
fn partial_address_data_element(properties: &[&str], version: Version) -> String {
    let mut element =
        format!(r#"<card:address-data content-type="text/vcard" version="{version}">"#);
    for property in properties {
        element.push_str(r#"<card:prop name=""#);
        element.push_str(&escape_xml(property));
        element.push_str(r#""/>"#);
    }
    element.push_str("</card:address-data>");
    element
}

/// The limit in a `max-resource-size` error. Stalwart sends it with 412, like
/// an outdated etag.
fn size_limit(body: &str) -> Option<u64> {
    let (_, rest) = body.split_once("max-resource-size>")?;
    rest.split_once('<')?.0.trim().parse().ok()
}

#[derive(Debug, Error)]
pub enum CardDavError {
    #[error("not authenticated to Stalwart CardDAV (token expired or bearer rejected)")]
    Unauthorized,
    #[error(
        "Stalwart refused access to this CardDAV resource (403): the address book is not shared with you, or your share does not permit this operation (see `rights` in list_address_books)"
    )]
    Forbidden,
    #[error(
        "contact or address book not found; take the href from search_contacts or list_address_books"
    )]
    NotFound,
    #[error(
        "CardDAV write conflict: the contact changed since this etag was read. Read it again with get_contact and retry with the new etag"
    )]
    Conflict,
    #[error(
        "CardDAV response exceeds the configured size cap; ask for fewer contacts at once if you can"
    )]
    TooLarge,
    #[error("unsafe or invalid DAV href: {0}")]
    InvalidHref(String),
    #[error("invalid CardDAV data: {0}")]
    InvalidData(String),
    #[error("{}", upstream::transport(.0))]
    Http(#[from] reqwest::Error),
    #[error("{}", upstream::status(*status))]
    Upstream { status: u16 },
    #[error(
        "the contacts server answered with a web page instead of data. It may be in maintenance, or `CARDDAV_MCP_STALWART_DAV_BASE_URL` is not its address"
    )]
    WebPage,
    #[error(
        "the contacts server did not confirm the change, so it may have been made. Read the \
         contact with get_contact before you repeat it"
    )]
    ChangeUnconfirmed,
    #[error("invalid CardDAV XML: {0}")]
    Xml(String),
}

impl CardDavError {
    /// The book cannot be read, though other books may be: a share revoked
    /// after the books were listed.
    pub const fn is_unreadable_book(&self) -> bool {
        matches!(self, Self::Forbidden | Self::NotFound)
    }
}

#[derive(Clone, Debug)]
pub struct DavDiscovery {
    pub principal_href: String,
    /// The first `addressbook-home-set` href: the caller's own home.
    pub addressbook_home_href: String,
    /// Every `addressbook-home-set` href. Stalwart advertises one per account
    /// the caller can reach when its assisted discovery is off; with it on
    /// (the default) there is one, and shared books are listed inside it.
    pub addressbook_home_hrefs: Vec<String>,
}

/// What the server lets the caller do with an address book, read from the
/// book's `current-user-privilege-set` (RFC 3744 §5.4) as Stalwart renders
/// it: a member of the owning account holds `all`; anyone else holds what
/// the book's ACL grants them, spelled `read`, `write-content` (modify
/// cards), `write` (remove cards and the book itself), `write-properties`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Rights {
    /// A member of the account that owns the book: every privilege.
    Owner,
    /// `read` and `write-content`: `create_contact` and `update_contact` are
    /// permitted. `delete_contact` additionally needs `write`, which is
    /// visible in `privileges`.
    ReadWrite,
    /// `read` only: list, search, get and sync; every write is refused by the
    /// server with 403 and nothing changes.
    Read,
    /// Some other combination, listed in `privileges`.
    Custom,
    /// The server listed the book without granting `read`.
    None,
}

impl Rights {
    /// Classify a `current-user-privilege-set` by the local names of its
    /// privileges.
    pub fn classify(privileges: &[String]) -> Self {
        let has = |name: &str| privileges.iter().any(|privilege| privilege == name);
        if has("all") {
            Self::Owner
        } else if !has("read") {
            if privileges.is_empty() {
                Self::None
            } else {
                Self::Custom
            }
        } else if has("write-content") {
            Self::ReadWrite
        } else if has("write") || has("write-properties") || has("write-acl") || has("bind") {
            Self::Custom
        } else {
            Self::Read
        }
    }
}

#[derive(Clone, Debug)]
pub struct DavAddressBook {
    pub href: String,
    pub display_name: String,
    pub ctag: Option<String>,
    /// Principal href of the account that owns the book, from `DAV:owner`.
    pub owner: Option<String>,
    /// The book belongs to another account and is shared with the caller.
    pub shared: bool,
    pub rights: Rights,
    /// Local names of the privileges the server reports for the caller.
    pub privileges: Vec<String>,
}

/// What one `sync-collection` report said: the server's token for the state
/// it describes, the members present (changed since the token asked about,
/// or every member on an initial report) and the members deleted since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub sync_token: String,
    pub members: Vec<ContactRef>,
    pub deleted: Vec<String>,
    /// The server answered 507 `number-of-matches-within-limits` for the
    /// collection: the report is incomplete and its token must not be used.
    pub truncated: bool,
}

/// One member of an address book as the listing reports it: its href and
/// `ETag`, no body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRef {
    pub href: String,
    pub etag: Option<String>,
}

/// An address book's members at one moment, with the book's `getctag` so a
/// later page can tell whether the book changed in between.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookListing {
    pub ctag: Option<String>,
    pub members: Vec<ContactRef>,
}

#[derive(Clone, Debug)]
pub struct DavContact {
    pub href: String,
    pub etag: Option<String>,
    pub vcard: String,
}

#[derive(Clone, Debug)]
pub struct DavWriteResult {
    pub href: String,
    pub etag: Option<String>,
}

#[derive(Clone)]
pub struct CardDavClient {
    http: reqwest::Client,
    base_url: Url,
    discovery_url: Url,
    max_response_bytes: u64,
    discoveries: Arc<RwLock<HashMap<[u8; 32], CachedDiscovery>>>,
}

#[allow(clippy::missing_fields_in_debug)]
impl std::fmt::Debug for CardDavClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardDavClient")
            .field("base_url", &self.base_url)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

#[derive(Clone)]
struct CachedDiscovery {
    discovery: DavDiscovery,
    cached_at: Instant,
}

struct DavHttpResponse {
    status: StatusCode,
    body: Vec<u8>,
    etag: Option<String>,
    location: Option<String>,
    content_type: Option<String>,
}

/// A contact in a group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct GroupMember {
    pub uid: String,
    pub name: String,
    /// The first address of the card.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

impl GroupMember {
    fn read(card: &str) -> Self {
        let mut member = Self::default();
        let mut parts = String::new();
        let mut company = String::new();
        for line in syntax::unfold(card) {
            let Some((head, value)) = line.split_once(':') else {
                continue;
            };
            let name = head.split(';').next().unwrap_or_default();
            let name = name.rsplit('.').next().unwrap_or_default();
            let text = || syntax::unescape_text(value).chars().take(200).collect();
            match name.to_ascii_uppercase().as_str() {
                "UID" => member_uid(value.trim()).clone_into(&mut member.uid),
                "FN" if member.name.is_empty() => member.name = text(),
                "N" => {
                    let mut names = value.split(';').map(syntax::unescape_text);
                    let family = names.next().unwrap_or_default();
                    let given = names.next().unwrap_or_default();
                    parts = format!("{given} {family}")
                        .trim()
                        .chars()
                        .take(200)
                        .collect();
                }
                "ORG" => company = text(),
                "EMAIL" if member.email.is_none() => member.email = Some(text()),
                _ => {}
            }
        }
        for other in [parts, company] {
            if member.name.trim().is_empty() {
                member.name = other;
            }
        }
        member
    }
}

impl CardDavClient {
    /// Construct a `CardDAV` client rooted at a trusted Stalwart origin.
    /// Returned DAV hrefs are resolved only when they remain on this origin.
    pub fn new(
        stalwart_base: &str,
        connect_ip: Option<&str>,
        max_response_bytes: u64,
    ) -> Result<Self> {
        anyhow::ensure!(max_response_bytes > 0, "CardDAV response cap must be > 0");
        let mut base_url = Url::parse(stalwart_base).context("parse Stalwart DAV base URL")?;
        anyhow::ensure!(
            matches!(base_url.scheme(), "http" | "https") && base_url.host_str().is_some(),
            "Stalwart DAV base URL must be absolute http(s)"
        );
        base_url.set_query(None);
        base_url.set_fragment(None);
        if !base_url.path().ends_with('/') {
            let path = format!("{}/", base_url.path());
            base_url.set_path(&path);
        }
        let discovery_url = base_url
            .join(".well-known/carddav")
            .context("build CardDAV discovery URL")?;

        // Stalwart redirects /.well-known/carddav on its own origin. Any other
        // target would receive the card body.
        let origin = base_url.origin();
        let redirects = Policy::custom(move |attempt| {
            if attempt.url().origin() == origin && attempt.previous().len() < 5 {
                attempt.follow()
            } else {
                attempt.error("redirect leaves the configured DAV origin or loops")
            }
        });
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(redirects)
            .user_agent(concat!("carddav-mcp/", env!("CARGO_PKG_VERSION")));
        if let Some(ip) = connect_ip {
            let host = base_url
                .host_str()
                .context("Stalwart DAV base URL has no host")?;
            let addr: std::net::IpAddr = ip
                .parse()
                .context("CARDDAV_MCP_STALWART_CONNECT_IP is not a valid IP")?;
            let port = base_url.port_or_known_default().unwrap_or(443);
            builder = builder.resolve(host, std::net::SocketAddr::new(addr, port));
        }
        let http = builder.build().context("build CardDAV HTTP client")?;
        Ok(Self {
            http,
            base_url,
            discovery_url,
            max_response_bytes,
            discoveries: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Discover the caller's principal and address-book home set.
    pub async fn discover(&self, token: &str) -> Result<DavDiscovery, CardDavError> {
        let key = hash_token(token);
        if let Some(discovery) = self.discovery_lookup(&key) {
            return Ok(discovery);
        }

        let principal_response = self
            .propfind(
                token,
                self.discovery_url.clone(),
                "0",
                CURRENT_USER_PRINCIPAL_BODY,
            )
            .await?;
        let responses = parse_multistatus(&principal_response.body)?;
        let principal_href = responses
            .iter()
            .find_map(|r| r.current_user_principal.clone())
            .ok_or_else(|| {
                CardDavError::InvalidData(
                    "discovery response omitted current-user-principal".to_owned(),
                )
            })?;

        let principal_url = self.resolve_href(&principal_href)?;
        let home_response = self
            .propfind(token, principal_url, "0", ADDRESSBOOK_HOME_BODY)
            .await?;
        let responses = parse_multistatus(&home_response.body)?;
        let addressbook_home_hrefs: Vec<String> = responses
            .iter()
            .find(|r| !r.addressbook_homes.is_empty())
            .map(|r| r.addressbook_homes.clone())
            .unwrap_or_default();
        let addressbook_home_href = addressbook_home_hrefs.first().cloned().ok_or_else(|| {
            CardDavError::InvalidData("principal response omitted addressbook-home-set".to_owned())
        })?;

        // Resolve once now to reject an off-origin home-set before caching it.
        for home in &addressbook_home_hrefs {
            self.resolve_href(home)?;
        }
        let discovery = DavDiscovery {
            principal_href,
            addressbook_home_href,
            addressbook_home_hrefs,
        };
        self.discovery_insert(key, &discovery);
        Ok(discovery)
    }

    pub async fn list_address_books(
        &self,
        token: &str,
    ) -> Result<Vec<DavAddressBook>, CardDavError> {
        let discovery = self.discover(token).await?;
        let me = self.href_path(&discovery.principal_href)?;
        // Paths are compared decoded (`@` and `%40` are one account); a home
        // named twice is read once, and a book reached through two homes is
        // listed once.
        let mut homes: Vec<(String, String)> = Vec::new();
        for home in &discovery.addressbook_home_hrefs {
            let path = self.href_path(home)?;
            if !homes.iter().any(|(_, known)| *known == path) {
                homes.push((home.clone(), path));
            }
        }
        let home_paths: Vec<String> = homes.iter().map(|(_, path)| path.clone()).collect();
        let mut seen = HashSet::new();
        let mut books = Vec::new();
        for (index, (home, _)) in homes.iter().enumerate() {
            let home_url = self.resolve_href(home)?;
            let response = match self
                .propfind(token, home_url, "1", LIST_ADDRESSBOOKS_BODY)
                .await
            {
                Ok(response) => response,
                // A secondary home comes from a cached discovery; when the
                // server no longer grants it (a share revoked since), the
                // caller's own books are still theirs to list. Drop the cached
                // discovery so the next call re-reads the home set.
                Err(error @ (CardDavError::Forbidden | CardDavError::NotFound)) if index > 0 => {
                    debug!(%error, "a secondary address-book home is no longer reachable; skipped");
                    self.evict(token);
                    continue;
                }
                Err(error) => return Err(error),
            };
            for item in parse_multistatus(&response.body)? {
                let Some(href) = item.href else { continue };
                let path = self.href_path(&href)?;
                if !item.is_addressbook || home_paths.contains(&path) || !seen.insert(path) {
                    continue;
                }
                let display_name = item
                    .display_name
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or_else(|| href_tail(&href).unwrap_or_else(|| "Contacts".to_owned()));
                let owner = item.owner.filter(|owner| !owner.is_empty());
                let shared = owner
                    .as_deref()
                    .and_then(|owner| self.href_path(owner).ok())
                    .is_some_and(|owner| owner != me);
                let mut privileges = item.privileges;
                privileges.sort();
                privileges.dedup();
                books.push(DavAddressBook {
                    href,
                    display_name,
                    ctag: item.ctag.filter(|ctag| !ctag.is_empty()),
                    owner,
                    shared,
                    rights: Rights::classify(&privileges),
                    privileges,
                });
            }
        }
        // The caller's own books first, then the ones shared with them, each
        // group by name.
        books.sort_by(|a, b| {
            (a.shared, &a.display_name, &a.href).cmp(&(b.shared, &b.display_name, &b.href))
        });
        Ok(books)
    }

    /// Every address book the caller may read, for a call that names none.
    pub async fn readable_books(&self, token: &str) -> Result<Vec<DavAddressBook>, CardDavError> {
        let books = self.list_address_books(token).await?;
        Ok(books
            .into_iter()
            .filter(|book| {
                book.privileges
                    .iter()
                    .any(|privilege| privilege == "read" || privilege == "all")
            })
            .collect())
    }

    /// Whether `href` names an address book the caller may read, from one
    /// `PROPFIND` with `Depth: 0`. A book the caller has no right to is a 404
    /// or 403 from Stalwart, which arrive as errors; a collection that is not
    /// an address book (a home) answers `false`.
    pub async fn is_addressbook(&self, token: &str, href: &str) -> Result<bool, CardDavError> {
        let url = self.resolve_href(href)?;
        let path = normalize_href(&decoded_path(&url));
        let response = self.propfind(token, url, "0", RESOURCETYPE_BODY).await?;
        let mut found = None;
        for item in parse_multistatus(&response.body)? {
            let Some(item_href) = item.href.as_deref() else {
                continue;
            };
            // A status-only response (a 507 marker) says nothing about the
            // resource's type; the propstat response does.
            if item.status.is_some_and(|status| status >= 400) || found.is_some() {
                continue;
            }
            if let Ok(item_url) = self.resolve_href(item_href)
                && normalize_href(&decoded_path(&item_url)) == path
            {
                found = Some(item.is_addressbook);
            }
        }
        found.ok_or(CardDavError::NotFound)
    }

    /// RFC 6578 `sync-collection` on one address book: every member with its
    /// `ETag` when `since` is `None`, else the members changed and the members
    /// deleted since the server state `since` names, plus the server's token
    /// for the state reported. Present members are confined to the book as
    /// [`list_contact_refs`](Self::list_contact_refs) confines a listing; the
    /// collection's own response (a renamed book) is not a member. Stalwart
    /// reports the account's deleted paths for *every* address book in one
    /// book's report, so a tombstone outside the book is dropped without
    /// being held against the request. On Stalwart a token it does not
    /// recognise is answered as an initial report, not refused, so callers
    /// must validate what they send.
    pub async fn sync_collection(
        &self,
        token: &str,
        addressbook_href: &str,
        since: Option<&str>,
    ) -> Result<SyncReport, CardDavError> {
        let book_url = self.resolve_href(addressbook_href)?;
        let book_path = normalize_href(&decoded_path(&book_url));
        let method = Method::from_bytes(b"REPORT")
            .map_err(|e| CardDavError::InvalidData(format!("REPORT method: {e}")))?;
        let response = self
            .send(
                token,
                self.http
                    .request(method, book_url)
                    .header("Depth", "0")
                    .header(CONTENT_TYPE, "application/xml; charset=utf-8")
                    .header(ACCEPT, "application/xml")
                    .body(sync_collection_body(since)),
            )
            .await?;
        ensure_multistatus(response.status)?;
        let parsed = parse_multistatus_full(&response.body)?;
        let mut members = Vec::new();
        let mut deleted = Vec::new();
        let mut truncated = false;
        let mut outside = 0usize;
        for item in parsed.responses {
            let Some(href) = item.href else { continue };
            if item.truncated || item.status == Some(StatusCode::INSUFFICIENT_STORAGE.as_u16()) {
                truncated = true;
                continue;
            }
            let Ok(url) = self.resolve_href(&href) else {
                outside += 1;
                continue;
            };
            let path = decoded_path(&url);
            if normalize_href(&path) == book_path {
                continue;
            }
            let inside = path.starts_with(&format!("{book_path}/"));
            match item.status {
                Some(status) if status == StatusCode::NOT_FOUND.as_u16() => {
                    if inside {
                        deleted.push(href);
                    }
                }
                Some(status) if status >= 400 => {}
                _ if !inside => outside += 1,
                _ if item.is_collection => {}
                _ => members.push(ContactRef {
                    href,
                    etag: item.etag.filter(|etag| !etag.is_empty()),
                }),
            }
        }
        if members.is_empty() && deleted.is_empty() && outside > 0 {
            return Err(CardDavError::InvalidData(format!(
                "the server reported {outside} change(s) outside {addressbook_href}; the href does not name the book the server answered for"
            )));
        }
        let sync_token = parsed
            .sync_token
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                CardDavError::InvalidData("sync-collection response omitted sync-token".to_owned())
            })?;
        Ok(SyncReport {
            sync_token,
            members,
            deleted,
            truncated,
        })
    }

    /// The hrefs and `ETag`s of every card in an address book, plus the
    /// book's `getctag`, from one `PROPFIND` with `Depth: 1`. No card bodies
    /// travel, so this is cheap enough to repeat per page. A member the
    /// server reports outside the book, or off this origin, is dropped: a
    /// page is scoped to the book the caller named.
    pub async fn list_contact_refs(
        &self,
        token: &str,
        addressbook_href: &str,
    ) -> Result<BookListing, CardDavError> {
        let book_url = self.resolve_href(addressbook_href)?;
        let response = self
            .propfind(token, book_url.clone(), "1", LIST_REFS_BODY)
            .await?;
        // Paths are compared decoded: the server re-encodes the account
        // segment (`alice%40…`) on output whatever spelling the request used,
        // and a caller may well type `@`.
        let book_path = normalize_href(&decoded_path(&book_url));
        let mut ctag = None;
        let mut is_addressbook = false;
        let mut members = Vec::new();
        let mut outside = 0usize;
        for item in parse_multistatus(&response.body)? {
            let Some(href) = item.href else { continue };
            // Stalwart caps every listing at its `max-results` and marks the
            // cut with a 507 for the collection. A cut listing presented as
            // the book is the loss paging exists to prevent.
            if item.truncated || item.status == Some(StatusCode::INSUFFICIENT_STORAGE.as_u16()) {
                return Err(CardDavError::InvalidData(format!(
                    "the server truncated the listing of {addressbook_href} (its max-results is below the book's size), so the book cannot be enumerated completely"
                )));
            }
            let Ok(url) = self.resolve_href(&href) else {
                outside += 1;
                continue;
            };
            let path = decoded_path(&url);
            if normalize_href(&path) == book_path {
                is_addressbook |= item.is_addressbook;
                if let Some(found) = item.ctag.filter(|ctag| !ctag.is_empty()) {
                    ctag = Some(found);
                }
                continue;
            }
            if item.is_collection {
                continue;
            }
            if !path.starts_with(&format!("{book_path}/")) {
                outside += 1;
                continue;
            }
            members.push(ContactRef {
                href,
                etag: item.etag.filter(|etag| !etag.is_empty()),
            });
        }
        // A listing that named members and none of them under this book is
        // not an empty book; it is a book the request did not name the way
        // the server does. Say so rather than answer "complete, nothing".
        if members.is_empty() && outside > 0 {
            return Err(CardDavError::InvalidData(format!(
                "the server listed {outside} member(s) outside {addressbook_href}; the href does not name the book the server answered for"
            )));
        }
        // A home lists its books, which are no members, and would read as empty.
        if !is_addressbook {
            return Err(CardDavError::InvalidData(not_an_addressbook(
                addressbook_href,
            )));
        }
        Ok(BookListing { ctag, members })
    }

    /// The path an href names on this server, with no trailing slash: the
    /// form two hrefs for the same resource are compared in, whatever spelling
    /// (relative, absolute, trailing slash) the caller or the server used.
    pub fn href_path(&self, href: &str) -> Result<String, CardDavError> {
        Ok(normalize_href(&decoded_path(&self.resolve_href(href)?)))
    }

    /// Fetch the named members of an address book, [`MULTIGET_CHUNK`] per
    /// `REPORT`, rendered in `version` when one is given.
    pub async fn multiget_contacts(
        &self,
        token: &str,
        addressbook_href: &str,
        hrefs: &[String],
        version: Option<Version>,
    ) -> Result<Vec<DavContact>, CardDavError> {
        self.multiget(
            token,
            addressbook_href,
            hrefs.chunks(MULTIGET_CHUNK),
            &address_data_element(version),
        )
        .await
    }

    /// Fetch the named members of an address book in one `REPORT`, carrying
    /// only `properties`, rendered as `version`.
    pub async fn multiget_contact_properties(
        &self,
        token: &str,
        addressbook_href: &str,
        hrefs: &[String],
        properties: &[&str],
        version: Version,
    ) -> Result<Vec<DavContact>, CardDavError> {
        self.multiget(
            token,
            addressbook_href,
            std::iter::once(hrefs),
            &partial_address_data_element(properties, version),
        )
        .await
    }

    /// One `REPORT` per chunk. Returns only requested members, each once, in
    /// href order. A member deleted since it was listed is absent; the caller
    /// compares against what it asked for.
    async fn multiget<'a>(
        &self,
        token: &str,
        addressbook_href: &str,
        chunks: impl Iterator<Item = &'a [String]>,
        address_data: &str,
    ) -> Result<Vec<DavContact>, CardDavError> {
        let mut requests = Vec::new();
        for chunk in chunks {
            let wanted = chunk
                .iter()
                .map(|href| self.href_path(href))
                .collect::<Result<Vec<_>, _>>()?;
            let body = multiget_body(chunk, address_data);
            requests.push(async move {
                let mut answered = self.query_contacts(token, addressbook_href, &body).await?;
                answered.retain(|contact| {
                    self.href_path(&contact.href)
                        .is_ok_and(|path| wanted.contains(&path))
                });
                Ok::<_, CardDavError>(answered)
            });
        }
        let mut answers = futures::stream::iter(requests).buffered(MULTIGET_CONCURRENCY);
        let mut contacts = Vec::new();
        while let Some(answered) = answers.next().await {
            contacts.append(&mut answered?);
            let bytes: usize = contacts.iter().map(|contact| contact.vcard.len()).sum();
            if bytes as u64 > self.max_response_bytes.saturating_mul(MAX_PAGE_RESPONSES) {
                return Err(CardDavError::TooLarge);
            }
        }
        contacts.sort_by(|a, b| a.href.cmp(&b.href));
        contacts.dedup_by(|a, b| a.href == b.href);
        Ok(contacts)
    }

    /// Search address books and fetch the first `limit` matches, rendered in
    /// `version` when one is given: first those by name, email, phone or
    /// organisation, then those by address, job or note, each in the order of the books and
    /// hrefs. The flag is false when there are more matches, or may be because
    /// a book is too large to compare every card, or, with `skip_unreadable`,
    /// because one could not be read.
    pub async fn search_contacts(
        &self,
        token: &str,
        books: &[String],
        skip_unreadable: bool,
        query: &str,
        version: Option<Version>,
        limit: usize,
    ) -> Result<(Vec<DavContact>, bool), CardDavError> {
        if query.trim().is_empty() {
            return Err(CardDavError::InvalidData(
                "search query must not be empty".to_owned(),
            ));
        }
        if query.len() > 256 || query.chars().any(is_illegal_xml_char) {
            return Err(CardDavError::InvalidData(
                "search query is too long or contains an XML control character".to_owned(),
            ));
        }
        let mut complete = true;
        let mut found: Vec<(Match, usize, String)> = Vec::new();
        for (index, book) in books.iter().enumerate() {
            let direct = found.iter().filter(|(kind, ..)| *kind == Match::Direct);
            if direct.count() >= limit {
                complete = false;
                break;
            }
            let (matches, all) = match self.matches_in(token, book, query).await {
                Err(error) if skip_unreadable && error.is_unreadable_book() => {
                    complete = false;
                    continue;
                }
                result => result?,
            };
            complete &= all;
            found.extend(matches.into_iter().map(|(href, kind)| (kind, index, href)));
        }
        found.sort();
        complete &= found.len() <= limit;
        found.truncate(limit);

        let mut contacts = Vec::with_capacity(found.len());
        for (index, book) in books.iter().enumerate() {
            let hrefs: Vec<String> = found
                .iter()
                .filter(|(_, of, _)| *of == index)
                .map(|(.., href)| href.clone())
                .collect();
            if hrefs.is_empty() {
                continue;
            }
            match self.multiget_contacts(token, book, &hrefs, version).await {
                Err(error) if skip_unreadable && error.is_unreadable_book() => complete = false,
                fetched => contacts.extend(fetched?),
            }
        }
        let places: HashMap<&str, usize> = found
            .iter()
            .enumerate()
            .map(|(place, (.., href))| (href.as_str(), place))
            .collect();
        contacts.sort_by_key(|contact| places.get(contact.href.as_str()).copied());
        Ok((contacts, complete))
    }

    /// Name and first address of the contacts with these `uid`s, each once; the first
    /// book that has one counts. The flag is false when some were not found.
    pub async fn people(
        &self,
        token: &str,
        books: &[String],
        mut uids: HashSet<String>,
    ) -> (Vec<GroupMember>, bool) {
        let mut people = Vec::new();
        for book in books {
            if uids.is_empty() {
                break;
            }
            // The contacts are found already: a book that fails only costs names.
            let fields = ["UID", "FN", "N", "ORG", "EMAIL"];
            let Ok((cards, _)) = self.scan(token, book, &fields).await else {
                continue;
            };
            let members = cards.iter().map(|(_, card)| GroupMember::read(card));
            people.extend(members.filter(|one| uids.remove(&one.uid.to_lowercase())));
        }
        (people, uids.is_empty())
    }

    /// These properties of every card in one book. The flag is false when the
    /// answer is too large to have them all.
    async fn scan(
        &self,
        token: &str,
        addressbook_href: &str,
        properties: &[&str],
    ) -> Result<(Vec<(String, String)>, bool), CardDavError> {
        let fields = search_body(
            &partial_address_data_element(properties, SCAN_VERSION),
            "<card:filter/>",
        );
        let answered = match self.report(token, addressbook_href, &fields).await {
            Err(CardDavError::TooLarge) => return Ok((Vec::new(), false)),
            answered => answered?,
        };
        let complete = !answered.iter().any(is_cut);
        let cards = answered
            .into_iter()
            .filter(|item| !is_cut(item))
            .filter_map(|item| Some((item.href?, item.address_data?)))
            .collect();
        Ok((cards, complete))
    }

    /// The hrefs of all matches in one book, each once.
    async fn matches_in(
        &self,
        token: &str,
        addressbook_href: &str,
        query: &str,
    ) -> Result<(BTreeMap<String, Match>, bool), CardDavError> {
        // The searched fields of every card, compared here. Long notes can make
        // a book too large for that: then again without them. What is left out
        // goes to the server's own, coarser search.
        let wanted = Query::new(query);
        let mut found = BTreeMap::new();
        let mut left = SEARCH_PROPERTIES.len();
        for properties in [SEARCH_PROPERTIES, &SEARCH_PROPERTIES[..NOTE]] {
            let (cards, complete) = self.scan(token, addressbook_href, properties).await?;
            for (href, card) in cards {
                if let Some(kind) = wanted.matches(&card) {
                    found.insert(href, kind);
                }
            }
            if complete {
                left = SEARCH_PROPERTIES.len() - properties.len();
                break;
            }
        }
        let complete = left == 0;
        let from = SEARCH_PROPERTIES.len() - left;
        for (properties, kind) in [
            (from..DIRECT, Match::Direct),
            (from.max(DIRECT)..SEARCH_PROPERTIES.len(), Match::Detail),
        ] {
            if properties.is_empty() {
                continue;
            }
            let properties = wanted.asked_of_server(&SEARCH_PROPERTIES[properties]);
            let body = search_body("", &server_filter(&properties, query));
            let answered = self.report(token, addressbook_href, &body).await?;
            for href in answered.into_iter().filter(|item| !is_cut(item)) {
                if let Some(href) = href.href {
                    found.entry(href).or_insert(kind);
                }
            }
        }
        Ok((found, complete))
    }

    async fn query_contacts(
        &self,
        token: &str,
        addressbook_href: &str,
        body: &str,
    ) -> Result<Vec<DavContact>, CardDavError> {
        let mut contacts = Vec::new();
        for item in self.report(token, addressbook_href, body).await? {
            let (Some(href), Some(vcard)) = (item.href, item.address_data) else {
                continue;
            };
            self.resolve_href(&href)?;
            contacts.push(DavContact {
                href,
                etag: item.etag.filter(|etag| !etag.is_empty()),
                vcard,
            });
        }
        Ok(contacts)
    }

    async fn report(
        &self,
        token: &str,
        addressbook_href: &str,
        body: &str,
    ) -> Result<Vec<ParsedDavResponse>, CardDavError> {
        let url = self.resolve_href(addressbook_href)?;
        let method = Method::from_bytes(b"REPORT")
            .map_err(|e| CardDavError::InvalidData(format!("REPORT method: {e}")))?;
        let response = self
            .send(
                token,
                self.http
                    .request(method, url)
                    .header("Depth", "1")
                    .header(CONTENT_TYPE, "application/xml; charset=utf-8")
                    .header(ACCEPT, "application/xml, text/vcard")
                    .body(body.to_owned()),
            )
            .await?;
        ensure_multistatus(response.status)?;
        parse_multistatus(&response.body)
    }

    /// Fetch one card. With a version, the request says `Accept: text/vcard;
    /// version=X`, which a server that renders stored data per request
    /// (Stalwart) honours; without one the server's default rendering is
    /// returned, which is what every client that does not ask gets.
    pub async fn get_contact(
        &self,
        token: &str,
        contact_href: &str,
        version: Option<Version>,
    ) -> Result<DavContact, CardDavError> {
        let url = self.resolve_href(contact_href)?;
        let accept = version.map_or_else(
            || "text/vcard, text/x-vcard".to_owned(),
            |version| format!("text/vcard; version={version}"),
        );
        let response = self
            .send(token, self.http.get(url).header(ACCEPT, accept))
            .await?;
        match response.status {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Err(CardDavError::NotFound),
            status => {
                return Err(CardDavError::Upstream {
                    status: status.as_u16(),
                });
            }
        }
        // A same-origin href can name a calendar object or a file; the
        // server says so in the Content-Type and this is not a vCard then.
        if let Some(content_type) = response.content_type.as_deref() {
            let media = content_type
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if media != "text/vcard" && media != "text/x-vcard" {
                return Err(CardDavError::InvalidData(format!(
                    "resource is not a vCard (Content-Type {media})"
                )));
            }
        }
        let vcard = String::from_utf8(response.body)
            .map_err(|e| CardDavError::InvalidData(format!("vCard is not UTF-8: {e}")))?;
        Ok(DavContact {
            href: contact_href.to_owned(),
            etag: response.etag,
            vcard,
        })
    }

    pub async fn create_contact(
        &self,
        token: &str,
        addressbook_href: &str,
        uid: &str,
        vcard: &str,
    ) -> Result<DavWriteResult, CardDavError> {
        let mut url = self.resolve_href(addressbook_href)?;
        let filename = format!("{uid}.vcf");
        url.path_segments_mut()
            .map_err(|()| CardDavError::InvalidHref(addressbook_href.to_owned()))?
            .pop_if_empty()
            .push(&filename);
        url.set_query(None);
        url.set_fragment(None);
        let href = url.path().to_owned();
        let response = self
            .send(
                token,
                self.http
                    .put(url)
                    .header(CONTENT_TYPE, "text/vcard; charset=utf-8")
                    .header(IF_NONE_MATCH, "*")
                    .body(vcard.to_owned()),
            )
            .await
            .map_err(unconfirmed)?;
        match response.status {
            StatusCode::CREATED | StatusCode::NO_CONTENT | StatusCode::OK => Ok(DavWriteResult {
                href: response.location.unwrap_or(href),
                etag: response.etag,
            }),
            StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT => {
                Err(CardDavError::ChangeUnconfirmed)
            }
            StatusCode::NOT_FOUND => Err(CardDavError::NotFound),
            StatusCode::PRECONDITION_FAILED => Err(CardDavError::Conflict),
            status => Err(CardDavError::Upstream {
                status: status.as_u16(),
            }),
        }
    }

    pub async fn update_contact(
        &self,
        token: &str,
        contact_href: &str,
        etag: Option<&str>,
        vcard: &str,
    ) -> Result<DavWriteResult, CardDavError> {
        let url = self.resolve_href(contact_href)?;
        let mut request = self
            .http
            .put(url)
            .header(CONTENT_TYPE, "text/vcard; charset=utf-8")
            .body(vcard.to_owned());
        request = request.header(IF_MATCH, etag.unwrap_or("*"));
        let response = self.send(token, request).await.map_err(unconfirmed)?;
        match response.status {
            StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT => {
                Err(CardDavError::ChangeUnconfirmed)
            }
            StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT => Ok(DavWriteResult {
                href: response.location.unwrap_or_else(|| contact_href.to_owned()),
                etag: response.etag,
            }),
            StatusCode::NOT_FOUND => Err(CardDavError::NotFound),
            StatusCode::PRECONDITION_FAILED => Err(CardDavError::Conflict),
            status => Err(CardDavError::Upstream {
                status: status.as_u16(),
            }),
        }
    }

    pub async fn delete_contact(
        &self,
        token: &str,
        contact_href: &str,
        etag: Option<&str>,
    ) -> Result<(), CardDavError> {
        let url = self.resolve_href(contact_href)?;
        let request = self.http.delete(url).header(IF_MATCH, etag.unwrap_or("*"));
        let response = self.send(token, request).await.map_err(unconfirmed)?;
        match response.status {
            StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT => {
                Err(CardDavError::ChangeUnconfirmed)
            }
            StatusCode::OK | StatusCode::NO_CONTENT => Ok(()),
            StatusCode::NOT_FOUND => Err(CardDavError::NotFound),
            StatusCode::PRECONDITION_FAILED => Err(CardDavError::Conflict),
            status => Err(CardDavError::Upstream {
                status: status.as_u16(),
            }),
        }
    }

    pub fn evict(&self, token: &str) {
        let key = hash_token(token);
        if let Ok(mut cache) = self.discoveries.write()
            && cache.remove(&key).is_some()
        {
            debug!("evicted CardDAV discovery cache entry");
        }
    }

    async fn propfind(
        &self,
        token: &str,
        url: Url,
        depth: &str,
        body: &str,
    ) -> Result<DavHttpResponse, CardDavError> {
        let method = Method::from_bytes(b"PROPFIND")
            .map_err(|e| CardDavError::InvalidData(format!("PROPFIND method: {e}")))?;
        let response = self
            .send(
                token,
                self.http
                    .request(method, url)
                    .header("Depth", depth)
                    .header(CONTENT_TYPE, "application/xml; charset=utf-8")
                    .header(ACCEPT, "application/xml")
                    .body(body.to_owned()),
            )
            .await?;
        ensure_multistatus(response.status)?;
        Ok(response)
    }

    async fn send(
        &self,
        token: &str,
        request: reqwest::RequestBuilder,
    ) -> Result<DavHttpResponse, CardDavError> {
        let response = upstream::send(request.bearer_auth(token)).await?;
        let status = response.status();
        let etag = response
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        // 401 is the bearer's problem and the session's: evict and tell the
        // client to reconnect. 403 is the server's answer about one resource
        // (another account's book, a share without rights) and says nothing
        // about the token, so the token's validation stays.
        if status == StatusCode::UNAUTHORIZED {
            warn!(status = status.as_u16(), "Stalwart CardDAV rejected bearer");
            self.evict(token);
            return Err(CardDavError::Unauthorized);
        }
        let is_web_page = status.is_success() && upstream::is_web_page(response.headers());
        if matches!(status, StatusCode::FORBIDDEN | StatusCode::CONFLICT) {
            let body = read_prefix(response, ERROR_SNIPPET_BYTES).await;
            if String::from_utf8_lossy(&body).contains("no-uid-conflict") {
                return Err(CardDavError::InvalidData(
                    "a card with this UID already exists in the address book".to_owned(),
                ));
            }
            if status == StatusCode::CONFLICT {
                // RFC 4918 §9.7.1: the address book does not exist.
                return Err(CardDavError::NotFound);
            }
            debug!("Stalwart CardDAV refused access to a resource (403)");
            return Err(CardDavError::Forbidden);
        }

        let body = read_limited(response, self.max_response_bytes).await?;
        // An empty answer is no page, whatever its label.
        if is_web_page && !body.is_empty() {
            return Err(CardDavError::WebPage);
        }
        if status == StatusCode::PRECONDITION_FAILED
            && let Some(limit) = size_limit(&String::from_utf8_lossy(&body))
        {
            return Err(CardDavError::InvalidData(format!(
                "with this change the contact is larger than the {} KB the server allows, so \
                 nothing was saved; a photo is usually the largest part",
                limit / 1024
            )));
        }
        Ok(DavHttpResponse {
            status,
            body,
            etag,
            location,
            content_type,
        })
    }

    fn resolve_href(&self, href: &str) -> Result<Url, CardDavError> {
        if href.trim() != href || href.is_empty() {
            return Err(CardDavError::InvalidHref(href.to_owned()));
        }
        let resolved = self
            .base_url
            .join(href)
            .map_err(|_| CardDavError::InvalidHref(href.to_owned()))?;
        let same_origin = resolved.scheme() == self.base_url.scheme()
            && resolved.host_str() == self.base_url.host_str()
            && resolved.port_or_known_default() == self.base_url.port_or_known_default();
        if !same_origin
            || !resolved.username().is_empty()
            || resolved.password().is_some()
            || resolved.fragment().is_some()
        {
            return Err(CardDavError::InvalidHref(href.to_owned()));
        }
        Ok(resolved)
    }

    fn discovery_lookup(&self, key: &[u8; 32]) -> Option<DavDiscovery> {
        let cache = self.discoveries.read().ok()?;
        cache.get(key).and_then(|entry| {
            (entry.cached_at.elapsed() < DISCOVERY_TTL).then(|| entry.discovery.clone())
        })
    }

    fn discovery_insert(&self, key: [u8; 32], discovery: &DavDiscovery) {
        let Ok(mut cache) = self.discoveries.write() else {
            return;
        };
        if cache.len() >= DISCOVERY_CAP {
            cache.retain(|_, entry| entry.cached_at.elapsed() < DISCOVERY_TTL);
        }
        if cache.len() >= DISCOVERY_CAP
            && !cache.contains_key(&key)
            && let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.cached_at)
                .map(|(key, _)| *key)
        {
            cache.remove(&oldest_key);
        }
        cache.insert(
            key,
            CachedDiscovery {
                discovery: discovery.clone(),
                cached_at: Instant::now(),
            },
        );
    }
}

pub fn not_an_addressbook(href: &str) -> String {
    format!(
        "{href} is not an address book this account can read; take hrefs from list_address_books"
    )
}

/// A change whose answer got lost may have been made.
fn unconfirmed(error: CardDavError) -> CardDavError {
    match error {
        CardDavError::Http(error) if !error.is_connect() => CardDavError::ChangeUnconfirmed,
        error => error,
    }
}

fn ensure_multistatus(status: StatusCode) -> Result<(), CardDavError> {
    if status == StatusCode::MULTI_STATUS || status == StatusCode::OK {
        Ok(())
    } else if status == StatusCode::NOT_FOUND {
        Err(CardDavError::NotFound)
    } else {
        Err(CardDavError::Upstream {
            status: status.as_u16(),
        })
    }
}

async fn read_limited(
    response: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, CardDavError> {
    if response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > max_bytes)
    {
        return Err(CardDavError::TooLarge);
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let next_len = body.len().saturating_add(chunk.len());
        if u64::try_from(next_len).unwrap_or(u64::MAX) > max_bytes {
            return Err(CardDavError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn read_prefix(response: reqwest::Response, max_bytes: usize) -> Vec<u8> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while body.len() < max_bytes {
        let Some(chunk) = stream.next().await else {
            break;
        };
        let Ok(chunk) = chunk else { break };
        let remaining = max_bytes - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        if chunk.len() >= remaining {
            break;
        }
    }
    body
}

#[derive(Default)]
struct ParsedDavResponse {
    href: Option<String>,
    display_name: Option<String>,
    ctag: Option<String>,
    etag: Option<String>,
    address_data: Option<String>,
    current_user_principal: Option<String>,
    /// Every href of `addressbook-home-set`, each kept separately.
    addressbook_homes: Vec<String>,
    /// The href inside `DAV:owner`.
    owner: Option<String>,
    /// Local names of the privileges inside `current-user-privilege-set`.
    privileges: Vec<String>,
    /// The `DAV:status` directly under the response (no `propstat`): how a
    /// `sync-collection` report marks a deleted member (404) and how a
    /// truncated report marks the collection (507).
    status: Option<u16>,
    /// The response carried `number-of-matches-within-limits`.
    truncated: bool,
    is_addressbook: bool,
    is_collection: bool,
    /// Text of the element being captured, before it is placed.
    buffer: String,
}

/// A whole `multistatus`: its responses and, for a `sync-collection` report,
/// the `sync-token` the server put beside them.
#[derive(Default)]
struct ParsedMultistatus {
    responses: Vec<ParsedDavResponse>,
    sync_token: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Capture {
    Href,
    CurrentPrincipal,
    AddressbookHome,
    Owner,
    DisplayName,
    Ctag,
    Etag,
    AddressData,
    Status,
    /// `sync-token` at the `multistatus` level, outside any response.
    SyncToken,
}

fn parse_multistatus(xml: &[u8]) -> Result<Vec<ParsedDavResponse>, CardDavError> {
    parse_multistatus_full(xml).map(|parsed| parsed.responses)
}

fn parse_multistatus_full(xml: &[u8]) -> Result<ParsedMultistatus, CardDavError> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut current: Option<ParsedDavResponse> = None;
    let mut capture: Option<Capture> = None;
    let mut output = ParsedMultistatus::default();
    let mut sync_token = String::new();
    let mut root: Option<String> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(event)) => {
                let name = String::from_utf8_lossy(event.local_name().as_ref()).into_owned();
                if name == "response" {
                    current = Some(ParsedDavResponse::default());
                }
                let parent = stack.last().map(String::as_str);
                if let Some(item) = current.as_mut() {
                    note_marker(item, &name, parent);
                    capture = capture_for(&name, parent, capture);
                } else if name == "sync-token" && parent == Some("multistatus") {
                    capture = Some(Capture::SyncToken);
                }
                root.get_or_insert_with(|| name.clone());
                stack.push(name);
            }
            Ok(Event::Empty(event)) => {
                let name = String::from_utf8_lossy(event.local_name().as_ref()).into_owned();
                if let Some(item) = current.as_mut() {
                    note_marker(item, &name, stack.last().map(String::as_str));
                }
                root.get_or_insert(name);
            }
            Ok(Event::Text(text)) => {
                if let Some(kind) = capture {
                    let decoded = text
                        .xml10_content()
                        .map_err(|e| CardDavError::Xml(e.to_string()))?;
                    append_text(current.as_mut(), &mut sync_token, kind, decoded.as_ref());
                }
            }
            Ok(Event::CData(text)) => {
                if let Some(kind) = capture {
                    let decoded = text
                        .xml10_content()
                        .map_err(|e| CardDavError::Xml(e.to_string()))?;
                    append_text(current.as_mut(), &mut sync_token, kind, decoded.as_ref());
                }
            }
            Ok(Event::GeneralRef(reference)) => {
                if let Some(kind) = capture {
                    let text = resolve_general_ref(&reference)?;
                    append_text(current.as_mut(), &mut sync_token, kind, &text);
                }
            }
            Ok(Event::End(event)) => {
                let name = String::from_utf8_lossy(event.local_name().as_ref()).into_owned();
                if matches!(
                    name.as_str(),
                    "href"
                        | "displayname"
                        | "getctag"
                        | "getetag"
                        | "address-data"
                        | "status"
                        | "sync-token"
                ) {
                    if let (Some(item), Some(kind)) = (current.as_mut(), capture) {
                        place_capture(item, kind);
                    }
                    capture = None;
                }
                if name == "response"
                    && let Some(mut item) = current.take()
                {
                    trim_parsed_response(&mut item);
                    output.responses.push(item);
                }
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => return Err(CardDavError::Xml(error.to_string())),
        }
        buf.clear();
    }
    // An answer that is something else, or is cut off, must not read as an
    // empty or a shorter address book.
    if root.as_deref() != Some("multistatus") {
        return Err(CardDavError::Xml("the answer is not a list".to_owned()));
    }
    if !stack.is_empty() {
        return Err(CardDavError::Xml("the answer is cut off".to_owned()));
    }
    output.sync_token = Some(sync_token).filter(|value| !value.trim().is_empty());
    Ok(output)
}

/// Which element's text to capture when `name` opens inside a response, given
/// its parent; elements that carry no text of interest keep the capture as it
/// was.
fn capture_for(name: &str, parent: Option<&str>, previous: Option<Capture>) -> Option<Capture> {
    match name {
        "href" => match parent {
            Some("current-user-principal") => Some(Capture::CurrentPrincipal),
            Some("addressbook-home-set") => Some(Capture::AddressbookHome),
            Some("owner") => Some(Capture::Owner),
            Some("response") => Some(Capture::Href),
            _ => previous,
        },
        "status" if parent == Some("response") => Some(Capture::Status),
        "displayname" => Some(Capture::DisplayName),
        "getctag" => Some(Capture::Ctag),
        "getetag" => Some(Capture::Etag),
        "address-data" => Some(Capture::AddressData),
        _ => previous,
    }
}

/// Record what an element's presence says about the response: its resource
/// type, a privilege it holds, or the truncation condition.
fn note_marker(item: &mut ParsedDavResponse, name: &str, parent: Option<&str>) {
    match name {
        "addressbook" => item.is_addressbook = true,
        "collection" => item.is_collection = true,
        "number-of-matches-within-limits" => item.truncated = true,
        _ if parent == Some("privilege") => item.privileges.push(name.to_owned()),
        _ => {}
    }
}

fn append_text(
    item: Option<&mut ParsedDavResponse>,
    sync_token: &mut String,
    kind: Capture,
    text: &str,
) {
    match (kind, item) {
        (Capture::SyncToken, _) => sync_token.push_str(text),
        (_, Some(item)) => append_capture(item, kind, text),
        (_, None) => {}
    }
}

fn resolve_general_ref(
    reference: &quick_xml::events::BytesRef<'_>,
) -> Result<String, CardDavError> {
    if let Some(character) = reference
        .resolve_char_ref()
        .map_err(|error| CardDavError::Xml(error.to_string()))?
    {
        return Ok(character.to_string());
    }
    let decoded = reference
        .decode()
        .map_err(|error| CardDavError::Xml(error.to_string()))?;
    quick_xml::escape::resolve_xml_entity(decoded.as_ref())
        .map(ToOwned::to_owned)
        .ok_or_else(|| CardDavError::Xml(format!("unsupported XML entity reference: {decoded}")))
}

fn append_capture(item: &mut ParsedDavResponse, capture: Capture, text: &str) {
    let field = match capture {
        Capture::Href => &mut item.href,
        Capture::CurrentPrincipal => &mut item.current_user_principal,
        Capture::Owner => &mut item.owner,
        Capture::DisplayName => &mut item.display_name,
        Capture::Ctag => &mut item.ctag,
        Capture::Etag => &mut item.etag,
        Capture::AddressData => &mut item.address_data,
        // Placed when the element ends: one entry per href, one status.
        Capture::AddressbookHome | Capture::Status | Capture::SyncToken => {
            item.buffer.push_str(text);
            return;
        }
    };
    field.get_or_insert_with(String::new).push_str(text);
}

/// Move a buffered element's text where it belongs when the element ends.
fn place_capture(item: &mut ParsedDavResponse, capture: Capture) {
    let text = std::mem::take(&mut item.buffer);
    let text = text.trim();
    match capture {
        Capture::AddressbookHome if !text.is_empty() => {
            item.addressbook_homes.push(text.to_owned());
        }
        // `HTTP/1.1 404 Not Found`: the code is the second word.
        Capture::Status => {
            item.status = text
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse::<u16>().ok());
        }
        _ => {}
    }
}

fn trim_parsed_response(item: &mut ParsedDavResponse) {
    for value in [
        &mut item.href,
        &mut item.display_name,
        &mut item.ctag,
        &mut item.etag,
        &mut item.current_user_principal,
        &mut item.owner,
    ]
    .into_iter()
    .flatten()
    {
        *value = value.trim().to_owned();
    }
}

fn hash_token(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

/// The percent-decoded path of a resolved href, so `%40` and `@` compare
/// equal.
fn decoded_path(url: &Url) -> String {
    percent_decode_str(url.path())
        .decode_utf8_lossy()
        .into_owned()
}

fn normalize_href(href: &str) -> String {
    href.trim_end_matches('/').to_owned()
}

fn href_tail(href: &str) -> Option<String> {
    href.trim_end_matches('/')
        .rsplit('/')
        .find(|part| !part.is_empty())
        .map(ToOwned::to_owned)
}

pub fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

const fn is_illegal_xml_char(value: char) -> bool {
    matches!(value, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}')
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::fake_stalwart::{
        FakeStalwart, OWNER_PRIVILEGES, READ_PRIVILEGES, READ_WRITE_PRIVILEGES,
    };
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn parses_discovery_and_addressbook_properties() {
        let xml = br#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav" xmlns:cs="http://calendarserver.org/ns/">
  <d:response><d:href>/dav/card/u/</d:href><d:propstat><d:prop>
    <d:current-user-principal><d:href>/principals/u/</d:href></d:current-user-principal>
    <card:addressbook-home-set><d:href>/dav/card/u/</d:href></card:addressbook-home-set>
  </d:prop></d:propstat></d:response>
  <d:response><d:href>/dav/card/u/default/</d:href><d:propstat><d:prop>
    <d:displayname>Personal &amp; Shared</d:displayname>
    <d:resourcetype><d:collection/><card:addressbook/></d:resourcetype>
    <cs:getctag>42</cs:getctag>
  </d:prop></d:propstat></d:response>
</d:multistatus>"#;
        let parsed = parse_multistatus(xml).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed[0].current_user_principal.as_deref(),
            Some("/principals/u/")
        );
        assert_eq!(parsed[0].addressbook_homes, vec!["/dav/card/u/".to_owned()]);
        assert!(parsed[1].is_addressbook);
        assert_eq!(parsed[1].display_name.as_deref(), Some("Personal & Shared"));
    }

    #[test]
    fn a_strange_or_cut_off_answer_is_not_an_empty_list() {
        for xml in [
            "",
            "<html><body>login</body></html>",
            r#"<d:multistatus xmlns:d="DAV:">"#,
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href></d:response>"#,
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href>"#,
        ] {
            assert!(parse_multistatus(xml.as_bytes()).is_err(), "{xml}");
        }
        for xml in [
            r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"/>"#,
            r#"<multistatus xmlns="DAV:"></multistatus>"#,
        ] {
            assert!(
                parse_multistatus(xml.as_bytes()).unwrap().is_empty(),
                "{xml}"
            );
        }
    }

    #[test]
    fn parses_vcard_from_multistatus() {
        let xml = br#"<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
<d:response><d:href>/dav/card/u/default/a.vcf</d:href><d:propstat><d:prop>
<d:getetag>&quot;abc&quot;</d:getetag>
<card:address-data>BEGIN:VCARD&#13;&#10;VERSION:4.0&#13;&#10;FN:Alice &amp; Bob&#13;&#10;END:VCARD&#13;&#10;</card:address-data>
</d:prop></d:propstat></d:response></d:multistatus>"#;
        let parsed = parse_multistatus(xml).unwrap();
        assert_eq!(parsed[0].etag.as_deref(), Some("\"abc\""));
        let vcard = parsed[0].address_data.as_deref().unwrap();
        assert!(vcard.contains("FN:Alice & Bob"));
        assert!(vcard.contains("\r\n"));
    }

    #[test]
    fn confines_server_hrefs_to_dav_origin() {
        let client = CardDavClient::new("https://dav.example.test", None, 1024).unwrap();
        assert!(client.resolve_href("/dav/card/u/").is_ok());
        assert!(
            client
                .resolve_href("https://dav.example.test/dav/card/u/")
                .is_ok()
        );
        assert!(
            client
                .resolve_href("https://evil.example/dav/card/u/")
                .is_err()
        );
        assert!(client.resolve_href("//evil.example/dav/card/u/").is_err());
    }

    #[test]
    fn multiget_body_names_each_href_escaped_and_the_version() {
        let body = multiget_body(
            &[
                "/dav/card/u/default/a.vcf".to_owned(),
                "/dav/card/u/default/b&c.vcf".to_owned(),
            ],
            &address_data_element(Some(Version::V4)),
        );
        assert!(body.contains("<card:addressbook-multiget"));
        assert!(body.contains(r#"<card:address-data content-type="text/vcard" version="4.0"/>"#));
        assert!(body.contains("<d:href>/dav/card/u/default/a.vcf</d:href>"));
        assert!(body.contains("<d:href>/dav/card/u/default/b&amp;c.vcf</d:href>"));
    }

    #[test]
    fn parses_collection_and_member_responses() {
        let xml = br#"<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav" xmlns:cs="http://calendarserver.org/ns/">
<d:response><d:href>/dav/card/u/default/</d:href><d:propstat><d:prop>
<d:resourcetype><d:collection/><card:addressbook/></d:resourcetype><cs:getctag>"7"</cs:getctag>
</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
<d:response><d:href>/dav/card/u/default/a.vcf</d:href><d:propstat><d:prop>
<d:resourcetype/><d:getetag>"1"</d:getetag>
</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
</d:multistatus>"#;
        let parsed = parse_multistatus(xml).unwrap();
        assert!(parsed[0].is_collection && parsed[0].is_addressbook);
        assert_eq!(parsed[0].ctag.as_deref(), Some("\"7\""));
        assert!(!parsed[1].is_collection);
        assert_eq!(parsed[1].etag.as_deref(), Some("\"1\""));
    }

    #[test]
    fn xml_escaping_handles_markup() {
        assert_eq!(escape_xml("A&B <C>"), "A&amp;B &lt;C&gt;");
    }

    #[tokio::test]
    async fn bearer_is_forwarded_through_discovery_and_addressbook_listing() {
        let server = MockServer::start().await;
        Mock::given(method("PROPFIND"))
            .and(path("/.well-known/carddav"))
            .and(header("authorization", "Bearer test-token"))
            .and(header("depth", "0"))
            .respond_with(ResponseTemplate::new(207).set_body_raw(
                r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/card/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>/principals/u/</d:href></d:current-user-principal></d:prop></d:propstat></d:response></d:multistatus>"#,
                "application/xml",
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PROPFIND"))
            .and(path("/principals/u/"))
            .and(header("authorization", "Bearer test-token"))
            .respond_with(ResponseTemplate::new(207).set_body_raw(
                r#"<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:response><d:href>/principals/u/</d:href><d:propstat><d:prop><card:addressbook-home-set><d:href>/dav/card/u/</d:href></card:addressbook-home-set></d:prop></d:propstat></d:response></d:multistatus>"#,
                "application/xml",
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PROPFIND"))
            .and(path("/dav/card/u/"))
            .and(header("authorization", "Bearer test-token"))
            .and(header("depth", "1"))
            .respond_with(ResponseTemplate::new(207).set_body_raw(
                r#"<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:response><d:href>/dav/card/u/default/</d:href><d:propstat><d:prop><d:displayname>Contacts</d:displayname><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype></d:prop></d:propstat></d:response></d:multistatus>"#,
                "application/xml",
            ))
            .expect(1)
            .mount(&server)
            .await;

        let client = CardDavClient::new(&server.uri(), None, 1024 * 1024).unwrap();
        let books = client.list_address_books("test-token").await.unwrap();
        assert_eq!(books.len(), 1);
        assert_eq!(books[0].href, "/dav/card/u/default/");
        assert_eq!(books[0].display_name, "Contacts");
    }

    #[tokio::test]
    async fn a_contact_that_is_too_large_is_no_conflict() {
        let server = MockServer::start().await;
        let too_large = r#"<?xml version="1.0"?><D:error xmlns:D="DAV:" xmlns:A="urn:ietf:params:xml:ns:carddav"><A:max-resource-size>524288</A:max-resource-size></D:error>"#;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(412).set_body_raw(too_large, "text/xml"))
            .mount(&server)
            .await;
        let error = CardDavClient::new(&server.uri(), None, 1024 * 1024)
            .unwrap()
            .update_contact("t", "/dav/card/u/a.vcf", Some("\"1\""), "BEGIN:VCARD")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("512 KB") && !error.contains("etag"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn create_uses_if_none_match_and_never_basic_auth() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/dav/card/u/default/a%2Fb.vcf"))
            .and(header("authorization", "Bearer test-token"))
            .and(header("if-none-match", "*"))
            .and(body_string_contains("UID:a/b"))
            .respond_with(ResponseTemplate::new(201).insert_header("etag", "\"created\""))
            .expect(1)
            .mount(&server)
            .await;
        let client = CardDavClient::new(&server.uri(), None, 1024 * 1024).unwrap();
        let result = client
            .create_contact(
                "test-token",
                "/dav/card/u/default/",
                "a/b",
                "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:a/b\r\nFN:Alice\r\nEND:VCARD\r\n",
            )
            .await
            .unwrap();
        assert_eq!(result.href, "/dav/card/u/default/a%2Fb.vcf");
        assert_eq!(result.etag.as_deref(), Some("\"created\""));
    }

    #[tokio::test]
    async fn redirects_are_followed_only_on_the_dav_origin() {
        let foreign = MockServer::start().await;
        let dav = MockServer::start().await;
        let redirect = |target: &str| ResponseTemplate::new(307).insert_header("location", target);
        Mock::given(path("/moved.vcf"))
            .respond_with(redirect("/card.vcf"))
            .mount(&dav)
            .await;
        Mock::given(path("/card.vcf"))
            .respond_with(ResponseTemplate::new(200).set_body_raw("card", "text/vcard"))
            .mount(&dav)
            .await;
        Mock::given(path("/away.vcf"))
            .respond_with(redirect(&format!("{}/card.vcf", foreign.uri())))
            .mount(&dav)
            .await;
        let client = CardDavClient::new(&dav.uri(), None, 1024 * 1024).unwrap();
        let card = client.get_contact("t", "/moved.vcf", None).await.unwrap();
        assert_eq!(card.vcard, "card");
        assert!(client.get_contact("t", "/away.vcf", None).await.is_err());
        let update = client.update_contact("t", "/away.vcf", None, "card").await;
        assert!(update.is_err());
        assert!(client.delete_contact("t", "/away.vcf", None).await.is_err());
        assert!(foreign.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_new_contact_in_a_missing_book_is_not_a_conflict() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(409))
            .mount(&server)
            .await;
        let client = CardDavClient::new(&server.uri(), None, 1024 * 1024).unwrap();
        let error = client
            .create_contact("t", "/dav/card/u/nope/", "a", "card")
            .await
            .unwrap_err();
        assert!(matches!(error, CardDavError::NotFound), "{error}");
    }

    #[tokio::test]
    async fn a_uid_conflict_is_not_reported_as_a_missing_right() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(403).set_body_string(
                r#"<D:error xmlns:D="DAV:" xmlns:B="urn:ietf:params:xml:ns:carddav"><B:no-uid-conflict><D:href>/dav/card/u/default/x.vcf</D:href></B:no-uid-conflict></D:error>"#,
            ))
            .mount(&server)
            .await;
        let client = CardDavClient::new(&server.uri(), None, 1024 * 1024).unwrap();
        let error = client
            .create_contact("t", "/dav/card/u/default/", "a", "card")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("UID already exists"), "{error}");
    }

    #[tokio::test]
    async fn a_search_fetches_only_the_cards_within_the_limit() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let photo = "x".repeat(3000);
        for name in ["c", "a", "b"] {
            fake.with(|state| {
                state.seed(
                    &format!("/dav/card/u/default/{name}.vcf"),
                    &format!(
                        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{name}\r\nFN:Ada\r\nN:;Ada;;;\r\nPHOTO:{photo}\r\nEND:VCARD\r\n"
                    ),
                )
            });
        }
        let search = async |cap, limit| {
            CardDavClient::new(&fake.server.uri(), None, cap)
                .unwrap()
                .search_contacts(
                    "t",
                    &["/dav/card/u/default/".to_owned()],
                    false,
                    "Ada",
                    None,
                    limit,
                )
                .await
                .map(|(cards, complete)| {
                    let hrefs: Vec<String> = cards.into_iter().map(|card| card.href).collect();
                    (hrefs, complete)
                })
                .unwrap()
        };
        // The cap holds the searched fields of the book, not its cards.
        assert_eq!(
            search(5000, 1).await,
            (vec!["/dav/card/u/default/a.vcf".to_owned()], false)
        );
        let (all, complete) = search(1024 * 1024, 3).await;
        assert_eq!((all.len(), complete), (3, true));
        // Each search needs two requests: the fields, then the cards.
        let reports = async || {
            let requests = fake.server.received_requests().await.unwrap();
            requests
                .iter()
                .filter(|r| r.method.as_str() == "REPORT")
                .count()
        };
        assert_eq!(reports().await, 4);
    }

    #[tokio::test]
    async fn long_notes_do_not_make_the_search_by_name_coarser() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let note = "x".repeat(3000);
        for (id, name) in [("a", "Johanna"), ("b", "Paul"), ("c", "Marta")] {
            fake.with(|state| {
                state.seed(
                    &format!("/dav/card/u/default/{id}.vcf"),
                    &format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{id}\r\nFN:{name}\r\nN:;{name};;;\r\nNOTE:{note}\r\nEND:VCARD\r\n"),
                )
            });
        }
        let client = CardDavClient::new(&fake.server.uri(), None, 5000).unwrap();
        let (found, complete) = client
            .matches_in("t", "/dav/card/u/default/", "hanna")
            .await
            .unwrap();
        // The fake server finds every card, whatever the filter says.
        let direct = found.iter().filter(|(_, kind)| **kind == Match::Direct);
        let direct: Vec<_> = direct.map(|(href, _)| href.as_str()).collect();
        assert_eq!(direct, ["/dav/card/u/default/a.vcf"]);
        assert!(!complete);
    }

    #[tokio::test]
    async fn who_only_lives_there_comes_after_the_names_of_every_book() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let card = |name: &str, street: &str| {
            format!(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{name}\r\nFN:{name}\r\nN:;{name};;;\r\n\
                 ADR:;;{street} 1;Bonn;;53111;\r\nEND:VCARD\r\n"
            )
        };
        for (path, name, street) in [
            ("default/a", "Anna", "Paulstr"),
            ("default/b", "Paula", "Weg"),
            ("work/c", "Paul", "Allee"),
        ] {
            let path = format!("/dav/card/u/{path}.vcf");
            fake.with(|state| state.seed(&path, &card(name, street)));
        }
        let books = ["/dav/card/u/default/", "/dav/card/u/work/"].map(str::to_owned);
        let client = CardDavClient::new(&fake.server.uri(), None, 1024 * 1024).unwrap();
        for (query, limit, expected, all) in [
            ("paul", 5, vec!["default/b", "work/c", "default/a"], true),
            ("paul", 2, vec!["default/b", "work/c"], false),
            // The second book is not asked any more.
            ("paul", 1, vec!["default/b"], false),
            ("bonn", 5, vec!["default/a", "default/b", "work/c"], true),
            ("bonn", 2, vec!["default/a", "default/b"], false),
        ] {
            let (cards, complete) = client
                .search_contacts("t", &books, true, query, None, limit)
                .await
                .unwrap();
            let hrefs: Vec<String> = cards.into_iter().map(|card| card.href).collect();
            let expected: Vec<String> = expected
                .iter()
                .map(|name| format!("/dav/card/u/{name}.vcf"))
                .collect();
            assert_eq!((hrefs, complete), (expected, all), "{query} {limit}");
        }
    }

    #[tokio::test]
    async fn what_a_large_book_leaves_out_is_searched_by_the_server() {
        let item = |name: &str, card: &str| {
            format!(
                "<d:response><d:href>/dav/card/u/default/{name}.vcf</d:href><d:propstat><d:prop><d:getetag>1</d:getetag><card:address-data>{card}</card:address-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
            )
        };
        let cut = "<d:response><d:href>/dav/card/u/default/</d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status><d:error><d:number-of-matches-within-limits/></d:error></d:response>";
        for (fields, expected) in [
            // Over the size cap, and cut by the server at its own limit.
            ("x".repeat(3000), vec!["z"]),
            (
                item("a", "FN:Ada") + &item("b", "FN:Bob") + cut,
                vec!["a", "z"],
            ),
        ] {
            let server = MockServer::start().await;
            let cards: String = expected.iter().map(|name| item(name, "card")).collect();
            for (part, answer) in [
                ("<card:filter/>", fields),
                ("text-match", item("z", "")),
                ("addressbook-multiget", cards),
            ] {
                Mock::given(method("REPORT"))
                    .and(wiremock::matchers::body_string_contains(part))
                    .respond_with(ResponseTemplate::new(207).set_body_string(format!(
                        r#"<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">{answer}</d:multistatus>"#
                    )))
                    .mount(&server)
                    .await;
            }
            let (cards, complete) = CardDavClient::new(&server.uri(), None, 2000)
                .unwrap()
                .search_contacts(
                    "t",
                    &["/dav/card/u/default/".to_owned()],
                    false,
                    "Ada",
                    None,
                    5,
                )
                .await
                .unwrap();
            let hrefs: Vec<&str> = cards.iter().map(|card| card.href.as_str()).collect();
            let expected: Vec<String> = expected
                .iter()
                .map(|name| format!("/dav/card/u/default/{name}.vcf"))
                .collect();
            assert_eq!(
                (hrefs, complete),
                (expected.iter().map(String::as_str).collect(), false)
            );
        }
    }

    #[tokio::test]
    async fn rejected_bearer_is_not_retried_with_another_auth_scheme() {
        let server = MockServer::start().await;
        Mock::given(method("PROPFIND"))
            .and(path("/.well-known/carddav"))
            .and(header("authorization", "Bearer rejected-token"))
            .respond_with(ResponseTemplate::new(401).set_body_string("bearer rejected"))
            .expect(1)
            .mount(&server)
            .await;
        let client = CardDavClient::new(&server.uri(), None, 1024 * 1024).unwrap();
        let error = client.discover("rejected-token").await.unwrap_err();
        assert!(matches!(error, CardDavError::Unauthorized));
    }

    #[test]
    fn parses_owner_privileges_status_truncation_and_sync_token() {
        let xml = br#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">
  <d:response><d:href>/dav/card/o/team/</d:href><d:propstat><d:prop>
    <d:resourcetype><d:collection/><card:addressbook/></d:resourcetype>
    <d:owner><d:href>/dav/pal/o/</d:href></d:owner>
    <d:current-user-privilege-set><d:privilege><d:read/></d:privilege><d:privilege><d:read-current-user-privilege-set/></d:privilege><d:privilege><d:write-content/></d:privilege></d:current-user-privilege-set>
  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
  <d:response><d:href>/dav/card/o/team/gone.vcf</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>
  <d:response><d:href>/dav/card/o/team/</d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status><d:error><d:number-of-matches-within-limits/></d:error></d:response>
  <d:sync-token>urn:stalwart:davsync:2a</d:sync-token>
</d:multistatus>"#;
        let parsed = parse_multistatus_full(xml).unwrap();
        assert_eq!(
            parsed.sync_token.as_deref(),
            Some("urn:stalwart:davsync:2a")
        );
        assert_eq!(parsed.responses.len(), 3);
        let book = &parsed.responses[0];
        assert_eq!(book.owner.as_deref(), Some("/dav/pal/o/"));
        assert_eq!(
            book.privileges,
            vec!["read", "read-current-user-privilege-set", "write-content"]
        );
        assert_eq!(book.status, None, "a propstat status is not the response's");
        assert_eq!(parsed.responses[1].status, Some(404));
        assert!(!parsed.responses[1].truncated);
        assert_eq!(parsed.responses[2].status, Some(507));
        assert!(parsed.responses[2].truncated);
        let plain = parse_multistatus_full(
            br#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/x/</d:href></d:response></d:multistatus>"#,
        )
        .unwrap();
        assert!(plain.sync_token.is_none());
    }

    #[test]
    fn every_home_set_href_is_kept_separately() {
        let xml = br#"<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:response><d:href>/dav/pal/u/</d:href><d:propstat><d:prop><card:addressbook-home-set><d:href>/dav/card/u/</d:href><d:href>/dav/card/o/</d:href></card:addressbook-home-set></d:prop></d:propstat></d:response></d:multistatus>"#;
        let parsed = parse_multistatus(xml).unwrap();
        assert_eq!(
            parsed[0].addressbook_homes,
            vec!["/dav/card/u/".to_owned(), "/dav/card/o/".to_owned()]
        );
    }

    #[test]
    fn rights_follow_stalwarts_privilege_spellings() {
        let set = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            Rights::classify(&set(&["all", "read", "write"])),
            Rights::Owner
        );
        assert_eq!(
            Rights::classify(&set(&["read", "read-current-user-privilege-set"])),
            Rights::Read
        );
        assert_eq!(
            Rights::classify(&set(&[
                "read",
                "read-current-user-privilege-set",
                "write",
                "write-content",
                "write-properties"
            ])),
            Rights::ReadWrite
        );
        // `DAV:write-content` alone: create and update, no delete.
        assert_eq!(
            Rights::classify(&set(&["read", "write-properties", "write-content"])),
            Rights::ReadWrite
        );
        assert_eq!(Rights::classify(&set(&["read", "write"])), Rights::Custom);
        assert_eq!(Rights::classify(&set(&["write-content"])), Rights::Custom);
        // `Acl::Share` renders `read-acl` + `write-acl`; a sharer is not a
        // plain reader.
        assert_eq!(
            Rights::classify(&set(&["read", "read-acl", "write-acl"])),
            Rights::Custom
        );
        assert_eq!(Rights::classify(&set(&["read", "bind"])), Rights::Custom);
        assert_eq!(Rights::classify(&set(&[])), Rights::None);
        assert_eq!(
            serde_json::to_value(Rights::ReadWrite).unwrap(),
            "read-write"
        );
    }

    #[tokio::test]
    async fn shared_books_are_listed_with_owner_and_rights_after_the_callers_own() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            state.add_book(
                "/dav/card/u/zeta/",
                "Zeta",
                "/dav/pal/u/",
                OWNER_PRIVILEGES,
                false,
            );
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
                READ_WRITE_PRIVILEGES,
                false,
            );
            state.add_book(
                "/dav/card/o/board/",
                "Board",
                "/dav/pal/o/",
                READ_PRIVILEGES,
                true,
            );
        });
        let client = fake.client();
        let books = client.list_address_books("test-token").await.unwrap();
        let summary: Vec<(&str, bool, Rights)> = books
            .iter()
            .map(|b| (b.display_name.as_str(), b.shared, b.rights))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("Contacts", false, Rights::Owner),
                ("Zeta", false, Rights::Owner),
                ("Board", true, Rights::Read),
                ("Team", true, Rights::ReadWrite),
            ]
        );
        let team = books.iter().find(|b| b.display_name == "Team").unwrap();
        assert_eq!(team.owner.as_deref(), Some("/dav/pal/o/"));
        assert_eq!(team.href, "/dav/card/o/team/");
        assert!(team.privileges.iter().any(|p| p == "write"));
        let board = books.iter().find(|b| b.display_name == "Board").unwrap();
        assert!(!board.privileges.iter().any(|p| p == "write-content"));
        assert_eq!(
            fake.with(|state| state
                .requests
                .iter()
                .filter(|(m, _)| m == "PROPFIND")
                .count()),
            3,
            "discovery, principal, one home"
        );
    }

    #[tokio::test]
    async fn with_assisted_discovery_off_every_home_is_listed_and_a_book_appears_once() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            state.assisted_discovery = false;
            state.homes = vec![
                "/dav/card/u/".to_owned(),
                "/dav/card/o/".to_owned(),
                "/dav/card/u/".to_owned(),
            ];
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
                READ_PRIVILEGES,
                true,
            );
        });
        let client = fake.client();
        let discovery = client.discover("test-token").await.unwrap();
        assert_eq!(discovery.addressbook_home_href, "/dav/card/u/");
        assert_eq!(discovery.addressbook_home_hrefs.len(), 3);
        let books = client.list_address_books("test-token").await.unwrap();
        let hrefs: Vec<&str> = books.iter().map(|b| b.href.as_str()).collect();
        assert_eq!(hrefs, vec!["/dav/card/u/default/", "/dav/card/o/team/"]);
        assert!(books[1].shared && books[1].rights == Rights::Read);
        assert_eq!(
            fake.with(|state| state
                .requests
                .iter()
                .filter(|(m, _)| m == "PROPFIND")
                .count()),
            4,
            "discovery, principal, two distinct homes: the repeated home is read once"
        );
    }

    #[tokio::test]
    async fn a_secondary_home_the_server_no_longer_grants_is_skipped_and_rediscovered() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            state.assisted_discovery = false;
            state.homes = vec!["/dav/card/u/".to_owned(), "/dav/card/o/".to_owned()];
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
                READ_PRIVILEGES,
                true,
            );
        });
        let client = fake.client();
        assert_eq!(
            client.list_address_books("test-token").await.unwrap().len(),
            2
        );
        // The share is revoked: the other account's home now answers 403, and
        // the cached discovery still names it.
        fake.with(|state| state.forbidden_prefix = Some("/dav/card/o/".to_owned()));
        let books = client.list_address_books("test-token").await.unwrap();
        assert_eq!(books.len(), 1, "{books:?}");
        assert_eq!(books[0].href, "/dav/card/u/default/");
        // The eviction makes the next call discover again; the server now
        // advertises one home and nothing is skipped.
        fake.with(|state| state.homes = vec!["/dav/card/u/".to_owned()]);
        let before = fake.with(|state| state.requests.len());
        let books = client.list_address_books("test-token").await.unwrap();
        assert_eq!(books.len(), 1);
        let propfinds = fake.with(|state| {
            state.requests[before..]
                .iter()
                .filter(|(m, _)| m == "PROPFIND")
                .count()
        });
        assert_eq!(propfinds, 3, "discovery, principal, one home");
        // The caller's own home failing is still an error.
        fake.with(|state| state.forbidden_prefix = Some("/dav/card/u/".to_owned()));
        client.evict("test-token");
        assert!(matches!(
            client.list_address_books("test-token").await.unwrap_err(),
            CardDavError::Forbidden
        ));
    }

    #[tokio::test]
    async fn a_listing_the_server_truncates_is_refused_not_answered_as_complete() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            for n in 0..30 {
                state.seed(
                    &format!("/dav/card/u/default/{n:03}.vcf"),
                    &format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{n}\r\nFN:N {n}\r\nEND:VCARD\r\n"),
                );
            }
            state.max_results = Some(20);
        });
        let client = fake.client();
        let error = client
            .list_contact_refs("test-token", "/dav/card/u/default/")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("truncated"), "{error}");
        fake.with(|state| state.max_results = Some(30));
        let listing = client
            .list_contact_refs("test-token", "/dav/card/u/default/")
            .await
            .unwrap();
        assert_eq!(listing.members.len(), 30);
    }

    #[tokio::test]
    async fn an_encoded_owner_href_still_marks_the_callers_own_book_as_not_shared() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| {
            state.canonical_encoding = true;
            state.principal = "/dav/pal/alice@example.test/".to_owned();
            state.homes = vec!["/dav/card/alice@example.test/".to_owned()];
            state.add_book(
                "/dav/card/alice@example.test/default/",
                "Contacts",
                "/dav/pal/alice@example.test/",
                OWNER_PRIVILEGES,
                false,
            );
            state.add_book(
                "/dav/card/other@example.test/team/",
                "Team",
                "/dav/pal/other@example.test/",
                READ_PRIVILEGES,
                true,
            );
        });
        let client = fake.client();
        let books = client.list_address_books("test-token").await.unwrap();
        assert_eq!(books.len(), 2);
        assert!(!books[0].shared && books[0].rights == Rights::Owner);
        assert!(books[0].href.contains("%40"), "{}", books[0].href);
        assert!(books[1].shared && books[1].rights == Rights::Read);
    }

    #[test]
    fn discovery_cache_never_exceeds_its_hard_cap() {
        let client = CardDavClient::new("https://dav.example.test", None, 1024).unwrap();
        let discovery = DavDiscovery {
            principal_href: "/principals/user/".to_owned(),
            addressbook_home_href: "/dav/card/user/".to_owned(),
            addressbook_home_hrefs: vec!["/dav/card/user/".to_owned()],
        };
        for index in 0..(DISCOVERY_CAP + 10) {
            let mut key = [0_u8; 32];
            key[..8].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
            client.discovery_insert(key, &discovery);
        }
        assert_eq!(client.discoveries.read().unwrap().len(), DISCOVERY_CAP);
    }

    #[tokio::test]
    async fn a_page_is_fetched_with_four_requests_at_a_time() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Each answer waits until four requests are open, so one at a time
        // never finishes.
        let open = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let four = Arc::new(tokio::sync::Barrier::new(4));
        let (open_now, most_seen) = (open.clone(), most.clone());
        let app = axum::Router::new().fallback(move || {
            let (open, most, four) = (open_now.clone(), most_seen.clone(), four.clone());
            async move {
                most.fetch_max(open.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                four.wait().await;
                open.fetch_sub(1, Ordering::SeqCst);
                (
                    axum::http::StatusCode::MULTI_STATUS,
                    r#"<d:multistatus xmlns:d="DAV:"/>"#,
                )
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let client = CardDavClient::new(&origin, None, 1024).unwrap();
        let hrefs: Vec<String> = (0..80).map(|n| format!("/book/{n}.vcf")).collect();
        tokio::time::timeout(
            Duration::from_secs(10),
            client.multiget_contacts("t", "/book/", &hrefs, None),
        )
        .await
        .expect("requests run concurrently")
        .unwrap();
        assert_eq!(most.load(Ordering::SeqCst), 4);
    }
}
