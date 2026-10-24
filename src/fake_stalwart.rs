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
//! For paging: `PROPFIND` with `Depth: 1` on a book lists the collection
//! (with `getctag`) and its members (with `getetag`); `addressbook-multiget`
//! renders the named members and answers a 404 `propstat` for one that is
//! gone; `ctag` moves on every store or delete.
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
        if state
            .forbidden_prefix
            .as_deref()
            .is_some_and(|prefix| path.starts_with(prefix))
        {
            return ResponseTemplate::new(403);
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
                state.deletes.push(path);
                ResponseTemplate::new(204)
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
                let members: Vec<(String, String)> = state
                    .cards
                    .iter()
                    .filter(|(card, _)| card.starts_with(&book))
                    .map(|(card, stored)| (card.clone(), stored.etag.clone()))
                    .collect();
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
                xml.push_str("</d:multistatus>");
                if let Some(gone) = state.vanish_after_propfind.take() {
                    state.cards.remove(&gone);
                    state.ctag += 1;
                }
                ResponseTemplate::new(207).set_body_raw(xml, "application/xml; charset=utf-8")
            }
            "REPORT" if String::from_utf8_lossy(&request.body).contains("addressbook-multiget") => {
                let body = String::from_utf8(request.body.clone()).unwrap();
                let version = body
                    .split("address-data")
                    .nth(1)
                    .and_then(|element| element.split("version=\"").nth(1))
                    .and_then(|rest| rest.split('"').next())
                    .and_then(Version::parse);
                let hrefs: Vec<String> = body
                    .split("<d:href>")
                    .skip(1)
                    .filter_map(|rest| rest.split("</d:href>").next())
                    .map(|href| state.key(&href.replace("&amp;", "&")))
                    .collect();
                let mut xml = String::from(
                    r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">"#,
                );
                for href in hrefs {
                    match state.render(&href, version) {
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
                    let rendered = state.render(&card_path, version).unwrap();
                    let _ = write!(
                        xml,
                        "<d:response><d:href>{}</d:href><d:propstat><d:prop><d:getetag>{}</d:getetag><card:address-data>{}</card:address-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                        state.emit(&card_path),
                        crate::carddav_client::escape_xml(&state.cards[&card_path].etag),
                        // Stalwart writes the line ends as character
                        // references, so the CRLF survives XML parsing.
                        crate::carddav_client::escape_xml(&rendered).replace("\r\n", "&#13;&#10;")
                    );
                }
                xml.push_str("</d:multistatus>");
                ResponseTemplate::new(207).set_body_raw(xml, "application/xml; charset=utf-8")
            }
            _ => ResponseTemplate::new(405),
        }
    }
}
