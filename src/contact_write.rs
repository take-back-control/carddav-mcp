//! Create and update one contact, and prove what the server serves afterwards.
//!
//! Stalwart stores a card's parsed properties, not its bytes, and renders the
//! vCard version each reader asks for (`Accept: text/vcard; version=4.0`, or
//! the `address-data` version attribute), falling back to the address book's
//! default (3.0 here) for readers that do not ask. The VERSION line of a card
//! read without asking therefore says nothing about the data: a card written
//! as 4.0 reads back as `VERSION:3.0` carrying `GENDER` and `PREF=1`.
//!
//! So a write here works in one *working version* per call: the one the
//! caller requests, or else the version the stored data turns out to be in.
//! The card is read in the version its data is in (`read_in_its_own_version`),
//! converted by this service when another version is requested, constructs
//! foreign to the working version are normalized (`vcard::convert::normalize`),
//! the patch is applied, the result is PUT, and the card is read back in the
//! working version. Only when the readback is that
//! version, with nothing foreign in it and the same UID, is the write reported
//! as that version. Otherwise the write is rolled back (the new card deleted,
//! or the previous rendering restored) and the call fails saying why. A 4.0
//! write additionally reads the server's 3.0 rendering and reports, from what
//! it sees, how readers that do not ask for 4.0 will receive the card.

use chrono::{DateTime, Utc};
use rand::RngCore as _;
use rmcp::ErrorData;
use serde_json::json;

use crate::audit;
use crate::carddav_client::{CardDavClient, CardDavError, DavContact};
use crate::vcard::typed::{self, ContactPatch, ContactView};
use crate::vcard::{VCard, VcardError, Version, convert, patch as vcard_patch};

/// Cap on a card this service creates, and on how much an update may grow a
/// stored card. A stored card larger than this (a photo) is still updatable:
/// the cap is on growth, not on the card.
pub const MAX_VCARD_BYTES: usize = 256 * 1024;

/// What a successful write proved: the card as the server now serves it in
/// the version written.
#[derive(Debug)]
pub struct Written {
    pub href: String,
    pub etag: Option<String>,
    pub uid: String,
    pub version: Version,
    pub contact: ContactView,
    pub vcard: String,
    pub warnings: Vec<String>,
}

pub fn map_vcard_err(error: VcardError) -> ErrorData {
    let message = match error {
        VcardError::Unrepresentable { version, items } => format!(
            "not representable in vCard {version}: {items}. Clear them (`null` or `remove_properties`), or pass `version` to work in the version that holds them."
        ),
        other => other.to_string(),
    };
    ErrorData::invalid_params(message, None)
}

pub fn map_carddav_err(error: CardDavError) -> ErrorData {
    match error {
        CardDavError::Unauthorized => ErrorData::new(
            rmcp::model::ErrorCode(audit::AUTH_EXPIRED_CODE),
            "auth expired or Stalwart rejected bearer; reconnect".to_owned(),
            None,
        ),
        CardDavError::NotFound
        | CardDavError::Conflict
        | CardDavError::TooLarge
        | CardDavError::InvalidHref(_)
        | CardDavError::InvalidData(_) => ErrorData::invalid_params(error.to_string(), None),
        other => ErrorData::internal_error(other.to_string(), None),
    }
}

/// Create a contact. `fields.full_name` must already be set.
pub async fn create(
    client: &CardDavClient,
    token: &str,
    addressbook_href: &str,
    fields: &ContactPatch,
    now: DateTime<Utc>,
) -> Result<Written, ErrorData> {
    let version = fields.version.unwrap_or(Version::V3);
    typed::validate(fields, true).map_err(map_vcard_err)?;
    let uid = fields.uid.clone().unwrap_or_else(generate_uid);
    typed::validate_uid(&uid).map_err(map_vcard_err)?;
    let card = vcard_patch::create(fields, version, &uid, now).map_err(map_vcard_err)?;
    let vcard = card.serialize();
    if vcard.len() > MAX_VCARD_BYTES {
        return Err(ErrorData::invalid_params(
            format!("generated vCard exceeds {MAX_VCARD_BYTES} bytes"),
            None,
        ));
    }
    let written = client
        .create_contact(token, addressbook_href, &uid, &vcard)
        .await
        .map_err(map_carddav_err)?;
    match readback(client, token, &written.href, version, &uid).await {
        Ok(served) => finish(client, token, written.href, served, &card, uid, version).await,
        Err(problem) => {
            let href = written.href;
            match client
                .delete_contact(token, &href, written.etag.as_deref())
                .await
            {
                Ok(()) => Err(ErrorData::invalid_params(
                    format!("{problem}. The new card was deleted again; nothing was created."),
                    Some(json!({ "served_version_check": "failed", "href": href })),
                )),
                Err(error) => Err(ErrorData::internal_error(
                    format!(
                        "{problem}. The new card could NOT be deleted again ({error}); delete {href} yourself."
                    ),
                    Some(json!({ "href": href, "etag": written.etag })),
                )),
            }
        }
    }
}

/// Update a contact: read it in the working version, patch, PUT, read back.
pub async fn update(
    client: &CardDavClient,
    token: &str,
    contact_href: &str,
    etag: Option<&str>,
    patch: &ContactPatch,
    now: DateTime<Utc>,
) -> Result<Written, ErrorData> {
    // Everything that can be rejected without the card is rejected here, so a
    // bad input never costs a GET, let alone a PUT.
    typed::validate(patch, false).map_err(map_vcard_err)?;
    // The card is read in the version its data is in, whatever the caller
    // asks for: a requested version is then reached by this service's own
    // conversion (Apple spellings become RFC 6350 properties and back), not
    // by the server's rendering of one version's data under another's label.
    let existing = read_in_its_own_version(client, token, contact_href).await?;
    let plan = plan_update(&existing.vcard, patch, now)?;
    let etag = etag.or(existing.etag.as_deref());
    let written = client
        .update_contact(token, contact_href, etag, &plan.vcard)
        .await
        .map_err(map_carddav_err)?;
    match readback(client, token, contact_href, plan.version, &plan.uid).await {
        Ok(served) => {
            finish(
                client,
                token,
                written.href,
                served,
                &plan.card,
                plan.uid,
                plan.version,
            )
            .await
        }
        Err(problem) => {
            let version = plan.version;
            match client
                .update_contact(
                    token,
                    contact_href,
                    written.etag.as_deref(),
                    &existing.vcard,
                )
                .await
            {
                Ok(restored) => Err(ErrorData::invalid_params(
                    format!(
                        "{problem}. The contact was restored to what it was before this call (its ETag is now {}); it was not changed as vCard {version}.",
                        restored.etag.as_deref().unwrap_or("unknown")
                    ),
                    Some(json!({ "href": contact_href, "etag": restored.etag })),
                )),
                Err(error) => Err(ErrorData::internal_error(
                    format!(
                        "{problem}. Restoring the previous card also failed ({error}); {contact_href} now holds the rejected write."
                    ),
                    Some(json!({ "href": contact_href, "etag": written.etag })),
                )),
            }
        }
    }
}

/// The card an update will PUT, with its UID and version.
#[derive(Debug)]
pub struct UpdatePlan {
    pub vcard: String,
    pub card: VCard,
    pub uid: String,
    pub version: Version,
}

/// Everything `update` decides between the GET and the PUT, kept free of I/O
/// so the refusals (unparseable stored card, UID change, growth cap) are
/// testable without a DAV server.
pub fn plan_update(
    stored: &str,
    patch: &ContactPatch,
    now: DateTime<Utc>,
) -> Result<UpdatePlan, ErrorData> {
    let mut card = VCard::parse(stored).map_err(|error| {
        ErrorData::invalid_params(
            format!("stored card is not a vCard this server can modify safely: {error}"),
            None,
        )
    })?;
    let uid = card
        .text("UID")
        .map(|uid| uid.trim().to_owned())
        .filter(|uid| !uid.is_empty())
        .ok_or_else(|| {
            ErrorData::invalid_params("existing vCard has no UID; refusing replacement", None)
        })?;
    if patch.uid.as_ref().is_some_and(|given| given != &uid) {
        return Err(ErrorData::invalid_params(
            "contact UID cannot be changed during update",
            None,
        ));
    }
    vcard_patch::apply(&mut card, patch, now).map_err(map_vcard_err)?;
    let vcard = card.serialize();
    if vcard.len() > stored.len() + MAX_VCARD_BYTES {
        return Err(ErrorData::invalid_params(
            format!("update would grow the vCard by more than {MAX_VCARD_BYTES} bytes"),
            None,
        ));
    }
    Ok(UpdatePlan {
        vcard,
        version: card.version,
        card,
        uid,
    })
}

/// Read a card in the version it will be written in when none is requested:
/// the version readers that do not ask see (the server's default rendering),
/// unless that version cannot hold the data. The default rendering is asked
/// for first; when `normalize` can bring it into its own version (nothing
/// foreign, or only lossless constructs such as `PREF=1`) it is used as is.
/// Only when the data has constructs the default version refuses, a lossy
/// property or parameter (`GENDER`, `LANG`, a URI `RELATED`, `MEDIATYPE` on
/// a `URL`), is the other rendering fetched and used, if it is clean. A card foreign in both renderings is worked in the default one,
/// where `normalize` refuses by name.
async fn read_in_its_own_version(
    client: &CardDavClient,
    token: &str,
    contact_href: &str,
) -> Result<DavContact, ErrorData> {
    let default_rendering = client
        .get_contact(token, contact_href, None)
        .await
        .map_err(map_carddav_err)?;
    let Ok(card) = VCard::parse(&default_rendering.vcard) else {
        return Ok(default_rendering);
    };
    if convert::normalize(&card).is_ok() {
        return Ok(default_rendering);
    }
    let other = match card.version {
        Version::V3 => Version::V4,
        Version::V4 => Version::V3,
    };
    let other_rendering = client
        .get_contact(token, contact_href, Some(other))
        .await
        .map_err(map_carddav_err)?;
    let clean = VCard::parse(&other_rendering.vcard)
        .is_ok_and(|card| card.version == other && convert::foreign(&card).is_empty());
    Ok(if clean {
        other_rendering
    } else {
        default_rendering
    })
}

/// Fetch the card in `version` and check that this is what the server serves:
/// that version, nothing foreign to it, the same UID. The error text is what
/// the caller reads, so it says what was asked and what came back.
async fn readback(
    client: &CardDavClient,
    token: &str,
    href: &str,
    version: Version,
    uid: &str,
) -> Result<(VCard, DavContact), String> {
    let served = client
        .get_contact(token, href, Some(version))
        .await
        .map_err(|error| format!("reading the written card back failed: {error}"))?;
    let card = VCard::parse(&served.vcard).map_err(|error| {
        format!("the server serves a card this service cannot parse back: {error}")
    })?;
    if card.version != version {
        return Err(format!(
            "asked the server for vCard {version} and it served the card as vCard {}, so this server cannot store the contact as vCard {version}",
            card.version
        ));
    }
    let foreign = convert::foreign(&card);
    if !foreign.is_empty() {
        return Err(format!(
            "the server serves the card as vCard {version} with constructs that version does not define ({}), so what was written is not what is stored",
            foreign.join(", ")
        ));
    }
    if card
        .text("UID")
        .map(|served| served.trim().to_owned())
        .as_deref()
        != Some(uid)
    {
        return Err("the server serves the card with a different UID than was written".to_owned());
    }
    Ok((card, served))
}

async fn finish(
    client: &CardDavClient,
    token: &str,
    href: String,
    (card, served): (VCard, DavContact),
    written: &VCard,
    uid: String,
    version: Version,
) -> Result<Written, ErrorData> {
    let mut warnings = Vec::new();
    warnings.extend(served_differs(written, &card));
    if version == Version::V4 {
        warnings.extend(compatibility_warning(client, token, &href).await);
    }
    Ok(Written {
        href,
        etag: served.etag,
        uid,
        version,
        contact: typed::view(&card),
        vcard: served.vcard,
        warnings,
    })
}

/// The server may keep the version and still not keep every property. The
/// readback is the result either way; this names what is missing or extra so
/// the caller does not have to diff.
fn served_differs(written: &VCard, served: &VCard) -> Option<String> {
    let names = |card: &VCard| -> Vec<String> {
        let mut names: Vec<String> = card
            .properties
            .iter()
            .map(|property| property.name.to_ascii_uppercase())
            .collect();
        names.sort();
        names.dedup();
        names
    };
    let (wrote, got) = (names(written), names(served));
    let missing: Vec<&str> = wrote
        .iter()
        .filter(|name| !got.contains(name))
        .map(String::as_str)
        .collect();
    let extra: Vec<&str> = got
        .iter()
        .filter(|name| !wrote.contains(name))
        .map(String::as_str)
        .collect();
    if missing.is_empty() && extra.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    if !missing.is_empty() {
        parts.push(format!("missing {}", missing.join(", ")));
    }
    if !extra.is_empty() {
        parts.push(format!("extra {}", extra.join(", ")));
    }
    Some(format!(
        "The server serves a different set of properties than was written: {}.",
        parts.join("; ")
    ))
}

/// After a 4.0 write, ask for the 3.0 rendering and say what readers that do
/// not request 4.0 will get. Measured, not assumed: a server that keeps the
/// version produces no warning.
async fn compatibility_warning(client: &CardDavClient, token: &str, href: &str) -> Option<String> {
    let served = match client.get_contact(token, href, Some(Version::V3)).await {
        Ok(served) => served,
        Err(error) => {
            return Some(format!(
                "Could not check how vCard 3.0 readers see this contact: {error}"
            ));
        }
    };
    let card = match VCard::parse(&served.vcard) {
        Ok(card) => card,
        Err(error) => {
            return Some(format!(
                "Could not check how vCard 3.0 readers see this contact: its 3.0 rendering did not parse ({error})"
            ));
        }
    };
    if card.version != Version::V3 {
        return None;
    }
    let foreign = convert::foreign(&card);
    if foreign.is_empty() {
        return None;
    }
    Some(format!(
        "This server stores the contact's data without a version and renders whichever version a reader asks for. Readers of vCard 3.0, and readers that do not ask (Apple Contacts; the default here), receive this contact as VERSION:3.0 carrying constructs vCard 3.0 does not define: {}. Write it as version 3.0 if those readers must see it correctly.",
        foreign.join(", ")
    ))
}

fn generate_uid() -> String {
    let mut bytes = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{}@carddav-mcp", hex::encode(bytes))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::vcard::fixtures;
    use crate::vcard::syntax;

    #[test]
    fn update_plan_refuses_what_must_not_reach_the_put() {
        let now = Utc::now();
        let stored = fixtures::APPLE_V3;
        let patch: ContactPatch = serde_json::from_str(r#"{"birthday": "1990-04-15"}"#).unwrap();
        let plan = plan_update(stored, &patch, now).unwrap();
        assert_eq!(plan.uid, "3f0fe8908edfce50");
        assert_eq!(plan.version, Version::V3);
        assert!(plan.vcard.contains("\r\nBDAY:1990-04-15\r\n"));
        assert!(plan.vcard.contains("X-ABRELATEDNAMES"));
        assert!(plan.vcard.contains("PHOTO;"));
        // Not a card at all.
        let error = plan_update("hello", &patch, now).unwrap_err();
        assert!(error.message.contains("not a vCard"), "{}", error.message);
        // A card without a UID is never replaced.
        let error = plan_update(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\nEND:VCARD\r\n",
            &patch,
            now,
        )
        .unwrap_err();
        assert!(error.message.contains("no UID"), "{}", error.message);
        // The UID cannot change.
        let moved: ContactPatch = serde_json::from_str(r#"{"uid": "other"}"#).unwrap();
        let error = plan_update(stored, &moved, now).unwrap_err();
        assert!(
            error.message.contains("UID cannot be changed"),
            "{}",
            error.message
        );
        // A refused field names the version and leaves no plan.
        let gender: ContactPatch = serde_json::from_str(r#"{"gender": {"sex": "F"}}"#).unwrap();
        let error = plan_update(stored, &gender, now).unwrap_err();
        assert!(
            error.message.contains("vCard 3.0: GENDER"),
            "{}",
            error.message
        );
        // Growth is capped relative to the stored size: a photo at the media
        // limit fits, and so does 8 KiB on a card already at 256 KiB.
        let photo = ContactPatch {
            photo: typed::Patch::Set(typed::Media {
                data_base64: Some("A".repeat(typed::MAX_MEDIA_BYTES)),
                media_type: Some("image/jpeg".to_owned()),
                ..typed::Media::default()
            }),
            ..ContactPatch::default()
        };
        assert!(plan_update(stored, &photo, now).is_ok());
        let padded = format!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u\r\nFN:x\r\nNOTE:{}\r\nEND:VCARD\r\n",
            "z".repeat(MAX_VCARD_BYTES)
        );
        let grow: ContactPatch = serde_json::from_str(&format!(
            r#"{{"set_properties": [{{"name": "X-A", "value": "{}"}}, {{"name": "X-B", "value": "{}"}}]}}"#,
            "a".repeat(typed::MAX_FIELD_BYTES - 10),
            "b".repeat(typed::MAX_FIELD_BYTES - 10)
        ))
        .unwrap();
        assert!(plan_update(&padded, &grow, now).is_ok());
    }

    /// A stand-in for Stalwart's `CardDAV` store with the behaviour under
    /// test: a PUT card is parsed and kept as properties with its VERSION
    /// line discarded; every GET and REPORT renders those properties in the
    /// version the request asks for (`Accept: text/vcard; version=X`, or the
    /// `address-data` version attribute), else the book default. Of the
    /// syntax adaptations calcard makes while rendering, two are emulated
    /// because rules here depend on them: dates take the version's form
    /// (basic in 4.0, extended in 3.0, `--` kept for a year-less date) and
    /// the comma of a `data:` URI is escaped as `base64\,` in 4.0. Not
    /// emulated, each a place a defect could hide: `CHARSET=UTF-8` added on
    /// non-ASCII text in 3.0 (a 3.0-defined parameter, so never foreign);
    /// RFC 6868 caret escapes in 4.0 (parameter values only); and calcard
    /// consuming `ENCODING=b` so that its 4.0 rendering of a 3.0 photo is a
    /// `data:` URI with no `ENCODING` parameter, where this fake keeps the
    /// parameter (its 4.0 rendering of such a card is "not clean" where the
    /// live one is clean: pessimistic, never unsafe). The constructs this
    /// module cares about (`PREF`, `GENDER`, `ANNIVERSARY`, `TYPE=PREF`,
    /// `MEDIATYPE`) pass through unchanged on the real server too (see the
    /// module doc). With `honors_requested_version` off it renders the
    /// default regardless, which is a server that normalizes to one version;
    /// `normalizes_pref` keeps the label and normalizes the data; and
    /// `drops` names properties the server silently does not keep.
    mod fake_stalwart {
        use super::*;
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
                    next_etag: 100,
                }));
                for verb in ["PUT", "GET", "DELETE", "REPORT"] {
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
                let path = request.url.path().to_owned();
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
                                .insert_header("Content-Type", "text/vcard; charset=utf-8")
                                .set_body_string(body)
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
                        state.deletes.push(path);
                        ResponseTemplate::new(204)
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
                                "<d:response><d:href>{card_path}</d:href><d:propstat><d:prop><d:getetag>{}</d:getetag><card:address-data>{}</card:address-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                                crate::carddav_client::escape_xml(&state.cards[&card_path].etag),
                                // Stalwart writes the line ends as character
                                // references, so the CRLF survives XML parsing.
                                crate::carddav_client::escape_xml(&rendered)
                                    .replace("\r\n", "&#13;&#10;")
                            );
                        }
                        xml.push_str("</d:multistatus>");
                        ResponseTemplate::new(207)
                            .insert_header("Content-Type", "application/xml; charset=utf-8")
                            .set_body_string(xml)
                    }
                    _ => ResponseTemplate::new(405),
                }
            }
        }
    }

    use fake_stalwart::FakeStalwart;

    const BOOK: &str = "/dav/card/u/default/";
    const TOKEN: &str = "test-token";

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-10-10T11:21:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn patch(json: &str) -> ContactPatch {
        serde_json::from_str(json).unwrap()
    }

    /// Property lines of a card other than REV and the named ones, unfolded.
    fn lines_except(vcard: &str, except: &[&str]) -> Vec<String> {
        syntax::unfold(vcard)
            .into_iter()
            .filter(|line| {
                let name = line
                    .split(':')
                    .next()
                    .unwrap_or_default()
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .rsplit('.')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                name != "REV" && !except.iter().any(|e| e.eq_ignore_ascii_case(&name))
            })
            .collect()
    }

    /// Lucy's live fixture, as `create_contact` received it.
    const VICTOR: &str = r#"{"full_name": "Fixture Victor Four", "version": "4.0", "birthday": "--02-29", "gender": {"sex": "M"}, "languages": ["en", "de"], "related": [{"value": "urn:uuid:00000000-0000-4000-8000-000000000001", "uri": true, "types": ["colleague"]}], "emails": [{"value": "victor@example.test", "preferred": true}]}"#;

    #[tokio::test]
    async fn lucy_s_observation_a_four_write_reads_back_as_three_unless_four_is_asked_for() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let written = create(&client, TOKEN, BOOK, &patch(VICTOR), now())
            .await
            .unwrap();

        // The write result is the server's 4.0 rendering, verified.
        assert_eq!(written.version, Version::V4);
        assert!(written.vcard.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
        assert!(
            written.vcard.contains("\r\nGENDER:M;\r\n")
                || written.vcard.contains("\r\nGENDER:M\r\n")
        );
        assert!(written.vcard.contains("\r\nBDAY:--0229\r\n"));
        assert!(written.vcard.contains("LANG;PREF=1:en"));
        assert!(written.vcard.contains("EMAIL;PREF=1:victor@example.test"));
        assert_eq!(written.contact.birthday.as_deref(), Some("--02-29"));
        assert_eq!(written.contact.version, Some(Version::V4));

        // What the server stores is the data; the stored body the fake kept
        // is exactly the 4.0 card that was PUT.
        let (puts, plain) = fake.with(|state| {
            (
                state.puts.clone(),
                state.render(&written.href, None).unwrap(),
            )
        });
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));

        // A reader that does not ask (Lucy's search_contacts) gets the book
        // default: VERSION:3.0 with the 4.0 data inside. That is the server
        // rendering, not a downgrade of the stored card.
        assert!(plain.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n"));
        assert!(plain.contains("GENDER:M"));
        assert!(plain.contains("PREF=1"));
        let mixed = VCard::parse(&plain).unwrap();
        assert_eq!(
            convert::foreign(&mixed),
            vec![
                "BDAY (date form)",
                "GENDER",
                "LANG",
                "PREF on EMAIL",
                "RELATED"
            ],
            "the 3.0 rendering of a year-less date, --02-29, is not a 3.0 form either"
        );

        // The result says so, from the 3.0 rendering it measured.
        assert_eq!(written.warnings.len(), 1, "{:?}", written.warnings);
        let warning = &written.warnings[0];
        assert!(warning.contains("VERSION:3.0"), "{warning}");
        assert!(warning.contains("GENDER"), "{warning}");
        assert!(warning.contains("PREF on EMAIL"), "{warning}");

        // Asking the REPORT for 4.0 gets the 4.0 rendering back.
        let four = client
            .search_contacts(TOKEN, BOOK, "Victor", Some(Version::V4))
            .await
            .unwrap();
        assert_eq!(four.len(), 1);
        assert!(four[0].vcard.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
        assert_eq!(
            convert::foreign(&VCard::parse(&four[0].vcard).unwrap()),
            Vec::<String>::new()
        );
        let three = client.list_contacts(TOKEN, BOOK, None).await.unwrap();
        assert!(three[0].vcard.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n"));
    }

    #[tokio::test]
    async fn a_three_default_create_is_served_as_three_with_apple_fields_and_no_warning() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let written = create(
            &client,
            TOKEN,
            BOOK,
            &patch(
                r#"{"full_name": "Fixture Tango Lossless", "birthday": "--04-15", "anniversary": "2010-06-01", "emails": [{"value": "tango@example.test", "types": ["work"], "preferred": true, "label": "Office"}], "related": [{"value": "Sam Fixture", "types": ["spouse"]}]}"#,
            ),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V3);
        assert!(written.warnings.is_empty(), "{:?}", written.warnings);
        assert!(
            written
                .vcard
                .contains("BDAY;X-APPLE-OMIT-YEAR=1604:1604-04-15")
        );
        assert!(written.vcard.contains("X-ABDATE"));
        assert!(written.vcard.contains("_$!<Anniversary>!$_"));
        assert!(written.vcard.contains("X-ABRELATEDNAMES:Sam Fixture"));
        assert!(
            written
                .vcard
                .contains("EMAIL;TYPE=work,PREF,INTERNET:tango@example.test")
        );
        assert_eq!(written.contact.anniversary.as_deref(), Some("2010-06-01"));
        assert!(written.etag.is_some());
        assert_eq!(fake.with(|state| state.cards.len()), 1);
    }

    #[tokio::test]
    async fn the_rich_apple_card_survives_a_birthday_update_with_nothing_else_changed() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let href = format!("{BOOK}apple.vcf");
        let before = fake.with(|state| {
            state.seed(&href, fixtures::APPLE_V3);
            state.render(&href, None).unwrap()
        });
        let written = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"birthday": "1990-04-15"}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V3);
        assert_eq!(written.warnings, Vec::<String>::new());
        let stored = fake.with(|state| state.puts[0].1.clone());
        assert!(stored.contains("\r\nBDAY:1990-04-15\r\n"));
        assert!(!stored.contains("X-APPLE-OMIT-YEAR"));
        assert_eq!(
            lines_except(&stored, &["BDAY"]),
            lines_except(&before, &["BDAY"]),
            "every line but BDAY and REV is byte-identical"
        );
        assert_eq!(written.contact.birthday.as_deref(), Some("1990-04-15"));
        assert!(written.contact.has_photo);
    }

    #[tokio::test]
    async fn asking_for_three_on_four_data_normalizes_what_the_default_rendering_hid() {
        // Lucy's second finding: after `version: "4.0"`, `version: "3.0"`
        // read the 3.0 rendering, saw "already 3.0" and left ANNIVERSARY and
        // PREF=1 in place.
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let href = format!("{BOOK}tango.vcf");
        fake.with(|state| state.seed(
            &href,
            "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:tango\r\nFN:Fixture Tango Lossless\r\nN:Lossless;Tango;;;\r\nEMAIL;TYPE=work;PREF=1:tango@example.test\r\nTEL;PREF=1:+65 6000 0001\r\nANNIVERSARY:20100601\r\nBDAY:19900415\r\nX-FIXTURE-UNKNOWN;X-PARAM=1:keep me\r\nREV:20261010T110000Z\r\nEND:VCARD\r\n",
        ));
        let written = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"version": "3.0"}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V3);
        assert!(written.vcard.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n"));
        assert!(!written.vcard.contains("ANNIVERSARY"), "{}", written.vcard);
        assert!(!written.vcard.contains("PREF=1"), "{}", written.vcard);
        assert!(written.vcard.contains("X-ABDATE"), "{}", written.vcard);
        assert!(written.vcard.contains("_$!<Anniversary>!$_"));
        assert!(
            written
                .vcard
                .contains("EMAIL;TYPE=work,PREF,INTERNET:tango@example.test")
        );
        assert!(written.vcard.contains("TEL;TYPE=PREF:+65 6000 0001"));
        assert!(written.vcard.contains("BDAY:1990-04-15"));
        assert!(
            written
                .vcard
                .contains("X-FIXTURE-UNKNOWN;X-PARAM=1:keep me")
        );
        assert_eq!(
            convert::foreign(&VCard::parse(&written.vcard).unwrap()),
            Vec::<String>::new()
        );
        assert_eq!(written.contact.anniversary.as_deref(), Some("2010-06-01"));
        // Now the data really is 3.0, so the server's 4.0 rendering of it is
        // the mirror image: 3.0 forms under a 4.0 label.
        let four = fake.with(|state| state.render(&href, Some(Version::V4)).unwrap());
        assert_eq!(
            convert::foreign(&VCard::parse(&four).unwrap()),
            vec![
                "TYPE=PREF on EMAIL",
                "TYPE=PREF on TEL",
                "TYPE=PREF on X-ABDATE"
            ]
        );
    }

    #[tokio::test]
    async fn an_update_without_version_works_in_the_version_the_data_is_in() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let href = format!("{BOOK}victor.vcf");
        let created = create(&client, TOKEN, BOOK, &patch(VICTOR), now())
            .await
            .unwrap();
        assert_eq!(created.version, Version::V4);
        // The default rendering says 3.0 and carries GENDER, so the data is
        // 4.0 data: the update reads and writes 4.0, keeping GENDER, and
        // repeats the compatibility warning.
        let written = update(
            &client,
            TOKEN,
            &created.href,
            None,
            &patch(r#"{"note": "changed"}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V4);
        assert!(written.vcard.contains("GENDER:M"));
        assert!(written.vcard.contains("NOTE:changed"));
        assert!(written.vcard.contains("LANG;PREF=1:en"));
        assert_eq!(written.warnings.len(), 1);
        let puts = fake.with(|state| state.puts.clone());
        assert_eq!(puts.len(), 2);
        assert!(puts[1].1.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));

        // Data that is mixed in both renderings is worked in the default one
        // and refused by name until the lossy part is cleared.
        fake.with(|state| state.seed(
            &href,
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:mixed\r\nFN:Fixture Mixed\r\nEMAIL;TYPE=INTERNET,PREF:a@example.test\r\nEMAIL;PREF=1:b@example.test\r\nGENDER:F\r\nEND:VCARD\r\n",
        ));
        let puts_before = fake.with(|state| state.puts.len());
        let error = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"note": "x"}"#),
            now(),
        )
        .await
        .unwrap_err();
        assert!(
            error.message.contains("vCard 3.0: GENDER"),
            "{}",
            error.message
        );
        assert_eq!(
            fake.with(|state| state.puts.len()),
            puts_before,
            "nothing was written"
        );
        let written = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"note": "x", "gender": null}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V3);
        assert!(!written.vcard.contains("PREF=1"));
        assert_eq!(written.vcard.matches("EMAIL;").count(), 2);
    }

    #[tokio::test]
    async fn a_server_that_renders_one_version_only_gets_the_write_rolled_back() {
        // The server answers every GET in 3.0 whatever is asked. A 4.0 create
        // cannot be verified, so the card is deleted again and the error says
        // what the server did.
        let fake = FakeStalwart::start(Version::V3, false).await;
        let client = fake.client();
        let error = create(&client, TOKEN, BOOK, &patch(VICTOR), now())
            .await
            .unwrap_err();
        assert!(
            error.message.contains("served the card as vCard 3.0"),
            "{}",
            error.message
        );
        assert!(error.message.contains("deleted again"), "{}", error.message);
        fake.with(|state| {
            assert!(state.cards.is_empty(), "the created card is gone");
            assert_eq!(state.puts.len(), 1);
            assert_eq!(state.deletes.len(), 1);
        });

        // A 4.0 update on such a server is restored to the previous card.
        let href = format!("{BOOK}apple.vcf");
        let (before_etag, before) = fake.with(|state| {
            let etag = state.seed(&href, fixtures::APPLE_V3);
            (etag, state.render(&href, None).unwrap())
        });
        let error = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"version": "4.0", "note": "must not stay"}"#),
            now(),
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("restored"), "{}", error.message);
        assert!(
            error.message.contains("not changed as vCard 4.0"),
            "{}",
            error.message
        );
        let (after, etag, puts) = fake.with(|state| {
            (
                state.render(&href, None).unwrap(),
                state.cards[&href].etag.clone(),
                state.puts.clone(),
            )
        });
        assert_eq!(lines_except(&after, &[]), lines_except(&before, &[]));
        assert!(!after.contains("must not stay"));
        assert_ne!(etag, before_etag, "the restore is a new revision");
        assert_eq!(error.data.as_ref().unwrap()["etag"], etag);
        // The PUTs were the rejected write and then the restore, and the
        // restore was conditional on the rejected write's ETag.
        assert_eq!(puts.len(), 3);
        assert!(puts[1].1.contains("must not stay"));
        assert_eq!(puts[2].1, before);
        let restore_if_match = fake.with(|state| state.put_if_match[2].clone());
        assert_eq!(restore_if_match.as_deref(), Some("\"103\""));

        // 3.0 writes are what this server serves, so they still work.
        let written = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"note": "fine"}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V3);
        assert!(written.vcard.contains("NOTE:fine"));
    }

    #[tokio::test]
    async fn a_server_that_keeps_four_as_its_default_gives_no_warning() {
        let fake = FakeStalwart::start(Version::V4, true).await;
        let client = fake.client();
        let written = create(&client, TOKEN, BOOK, &patch(VICTOR), now())
            .await
            .unwrap();
        assert_eq!(written.version, Version::V4);
        // The 3.0 rendering is still asked for and, on this server, still
        // a 3.0 rendering of 4.0 data; the warning is about that rendering,
        // so it is present here too, and absent only on a server that keeps
        // the version (which answers the 3.0 request with 4.0).
        assert_eq!(written.warnings.len(), 1);

        let keeps_version = FakeStalwart::start(Version::V4, false).await;
        let client = keeps_version.client();
        let written = create(&client, TOKEN, BOOK, &patch(VICTOR), now())
            .await
            .unwrap();
        assert_eq!(written.version, Version::V4);
        assert!(written.warnings.is_empty(), "{:?}", written.warnings);
    }

    #[tokio::test]
    async fn four_then_three_round_trip_restores_the_apple_forms() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let href = format!("{BOOK}apple.vcf");
        fake.with(|state| state.seed(&href, fixtures::APPLE_V3));
        let four = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"version": "4.0"}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(four.version, Version::V4);
        assert!(four.vcard.contains("BDAY:--0415"), "{}", four.vcard);
        assert!(
            four.vcard.contains("ANNIVERSARY:20100601"),
            "{}",
            four.vcard
        );
        assert!(
            four.vcard.contains("EMAIL;PREF=1:alex@example.test"),
            "{}",
            four.vcard
        );
        // The server escapes the comma of the data URI in its 4.0 rendering.
        assert!(
            four.vcard.contains("PHOTO;") && four.vcard.contains("data:image/jpeg;base64\\,"),
            "{}",
            four.vcard
        );
        assert!(four.vcard.contains("X-UNKNOWN-EXTENSION;X-PARAM=1:keep me"));
        assert_ne!(four.warnings, Vec::<String>::new());

        let three = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"version": "3.0"}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(three.version, Version::V3);
        assert_eq!(three.warnings, Vec::<String>::new());
        assert!(
            three
                .vcard
                .contains("BDAY;X-APPLE-OMIT-YEAR=1604:1604-04-15")
        );
        assert!(three.vcard.contains("X-ABDATE"));
        assert!(!three.vcard.contains("ANNIVERSARY"));
        assert!(!three.vcard.contains("PREF=1"));
        assert!(three.vcard.contains("ENCODING=b"));
        assert!(
            three
                .vcard
                .contains("X-UNKNOWN-EXTENSION;X-PARAM=1:keep me")
        );
        let before = typed::view(&VCard::parse(fixtures::APPLE_V3).unwrap());
        assert_eq!(three.contact.birthday, before.birthday);
        assert_eq!(three.contact.anniversary, before.anniversary);
        assert_eq!(three.contact.email_entries, before.email_entries);
        assert_eq!(three.contact.addresses, before.addresses);
        assert_eq!(three.contact.related, before.related);
    }

    #[tokio::test]
    async fn a_plain_three_card_with_a_yearless_birthday_stays_three() {
        // Stalwart renders a year-less date as `--04-15` in 3.0 and `--0415`
        // in 4.0, so the 4.0 rendering of this card is clean and the 3.0 one
        // is not. Nothing here asks for 4.0 and nothing in the data needs it,
        // so the card stays 3.0 (the review's finding 1).
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let href = format!("{BOOK}plain.vcf");
        fake.with(|state| state.seed(
            &href,
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:plain\r\nFN:Fixture Plain\r\nN:Plain;Fixture;;;\r\nEMAIL;TYPE=INTERNET:old@example.test\r\nBDAY:--04-15\r\nEND:VCARD\r\n",
        ));
        let written = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"note": "hello", "emails": [{"value": "new@example.test", "preferred": true}]}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V3);
        assert_eq!(written.warnings, Vec::<String>::new());
        let stored = fake.with(|state| state.puts[0].1.clone());
        assert!(stored.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n"));
        assert!(
            stored.contains("EMAIL;TYPE=PREF,INTERNET:new@example.test"),
            "{stored}"
        );
        assert!(!stored.contains("PREF=1"));
        // The server's `--04-15` has no 3.0 form; it takes Apple's, losslessly.
        assert!(
            stored.contains("BDAY;X-APPLE-OMIT-YEAR=1604:1604-04-15"),
            "{stored}"
        );
        assert_eq!(written.contact.birthday.as_deref(), Some("--04-15"));
    }

    #[tokio::test]
    async fn four_data_the_default_version_can_hold_is_written_in_the_default_version() {
        // Without `version`, the card is written in the version readers that
        // do not ask see. 4.0 data with only lossless constructs (PREF=1,
        // ANNIVERSARY) therefore becomes 3.0 data, and the result says so.
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let created = create(
            &client,
            TOKEN,
            BOOK,
            &patch(r#"{"full_name": "Fixture Four Lossless", "version": "4.0", "anniversary": "2010-06-01", "emails": [{"value": "a@example.test", "preferred": true}]}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(created.version, Version::V4);
        let written = update(
            &client,
            TOKEN,
            &created.href,
            None,
            &patch(r#"{"note": "x"}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V3);
        assert_eq!(written.warnings, Vec::<String>::new());
        assert!(!written.vcard.contains("PREF=1"));
        assert!(!written.vcard.contains("ANNIVERSARY"));
        assert!(written.vcard.contains("X-ABDATE"));
        assert_eq!(written.contact.anniversary.as_deref(), Some("2010-06-01"));
        assert!(written.contact.email_entries[0].preferred);
    }

    #[tokio::test]
    async fn a_server_that_keeps_the_label_but_normalizes_the_data_is_caught() {
        // VERSION:4.0 comes back as asked, but PREF=1 was stored as TYPE=PREF.
        let fake = FakeStalwart::start_with(Version::V3, true, true).await;
        let client = fake.client();
        let error = create(&client, TOKEN, BOOK, &patch(VICTOR), now())
            .await
            .unwrap_err();
        assert!(
            error.message.contains("TYPE=PREF on EMAIL"),
            "{}",
            error.message
        );
        assert!(error.message.contains("deleted again"), "{}", error.message);
        fake.with(|state| {
            assert!(state.cards.is_empty());
            assert_eq!(state.deletes.len(), 1);
        });
        // A 3.0 write is unaffected: TYPE=PREF is its own form.
        let written = create(
            &client,
            TOKEN,
            BOOK,
            &patch(r#"{"full_name": "Fixture Three", "emails": [{"value": "a@example.test", "preferred": true}]}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V3);
        assert_eq!(written.warnings, Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_property_the_server_drops_is_named_in_the_result() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        fake.with(|state| state.drops = vec!["NOTE"]);
        let client = fake.client();
        let written = create(
            &client,
            TOKEN,
            BOOK,
            &patch(r#"{"full_name": "Fixture Dropped", "note": "gone"}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V3);
        assert!(written.contact.note.is_none());
        assert_eq!(written.warnings.len(), 1, "{:?}", written.warnings);
        assert!(
            written.warnings[0].contains("missing NOTE"),
            "{}",
            written.warnings[0]
        );
    }

    #[test]
    fn served_differs_names_what_is_missing_and_extra() {
        let wrote = VCard::parse("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u\r\nFN:x\r\nNOTE:n\r\nNOTE:m\r\nREV:1\r\nEND:VCARD\r\n").unwrap();
        let same = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nREV:1\r\nNOTE:n\r\nFN:x\r\nUID:u\r\nEND:VCARD\r\n",
        )
        .unwrap();
        assert_eq!(served_differs(&wrote, &same), None);
        let dropped = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u\r\nFN:x\r\nREV:1\r\nX-ADDED:1\r\nEND:VCARD\r\n",
        )
        .unwrap();
        assert_eq!(
            served_differs(&wrote, &dropped).as_deref(),
            Some(
                "The server serves a different set of properties than was written: missing NOTE; extra X-ADDED."
            )
        );
    }

    #[tokio::test]
    async fn invalid_input_costs_no_request() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let href = format!("{BOOK}apple.vcf");
        fake.with(|state| state.seed(&href, fixtures::APPLE_V3));
        let error = update(
            &client,
            TOKEN,
            &href,
            None,
            &patch(r#"{"birthday": "1990-02-30"}"#),
            now(),
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("birthday"), "{}", error.message);
        assert!(fake.with(|state| state.puts.is_empty()));
        // And a stale ETag is refused by the server before anything changes.
        let error = update(
            &client,
            TOKEN,
            &href,
            Some("\"stale\""),
            &patch(r#"{"note": "x"}"#),
            now(),
        )
        .await
        .unwrap_err();
        assert!(
            error.message.to_ascii_lowercase().contains("conflict")
                || error.message.contains("412"),
            "{}",
            error.message
        );
        assert!(fake.with(|state| state.puts.is_empty()));
    }
}
