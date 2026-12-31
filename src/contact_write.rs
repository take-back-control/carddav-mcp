//! Create and update one contact, and prove what the server serves afterwards.
//!
//! Stalwart stores a card's parsed properties, not its bytes, and renders the
//! vCard version each reader asks for (`Accept: text/vcard; version=4.0`, or
//! the `address-data` version attribute), falling back to a default of its own
//! (3.0 or 4.0) for readers that do not ask. The VERSION line of a card read
//! without asking therefore says nothing about the data: a card written as 4.0
//! can read back as `VERSION:3.0` carrying `GENDER` and `PREF=1`, and a card
//! written as 3.0 as `VERSION:4.0` carrying `TYPE=PREF`.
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

use crate::carddav_client::{CardDavClient, CardDavError, DavContact};
use crate::vcard::typed::{self, ContactPatch, ContactView, Patch};
use crate::vcard::{VCard, VcardError, Version, convert, patch as vcard_patch};
use crate::{audit, birthday};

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
    #[cfg(test)]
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
        | CardDavError::Forbidden
        | CardDavError::Conflict
        | CardDavError::TooLarge
        | CardDavError::InvalidHref(_)
        | CardDavError::InvalidData(_) => ErrorData::invalid_params(error.to_string(), None),
        other => ErrorData::internal_error(other.to_string(), None),
    }
}

/// Create a contact. Its full name can come from the parts, see [`vcard_patch::create`].
pub async fn create(
    client: &CardDavClient,
    token: &str,
    addressbook_href: &str,
    fields: &ContactPatch,
    now: DateTime<Utc>,
) -> Result<Written, ErrorData> {
    let mut fields = fields.clone();
    let kind = match &fields.kind {
        Patch::Set(kind) => kind.trim().to_ascii_lowercase(),
        _ => String::new(),
    };
    let version = fields.version.unwrap_or(match kind.as_str() {
        "org" | "location" => Version::V4,
        // What every contact is that says nothing else.
        "individual" => {
            fields.kind = Patch::Keep;
            Version::V3
        }
        // Version 3.0 has only `group`, and refuses what is not known by its name.
        _ => Version::V3,
    });
    let uid = fields.uid.clone().unwrap_or_else(generate_uid);
    typed::validate_uid(&uid).map_err(map_vcard_err)?;
    let card = vcard_patch::create(&fields, version, &uid, now).map_err(map_vcard_err)?;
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
        .map_err(|error| match error {
            CardDavError::ChangeUnconfirmed => ErrorData::internal_error(
                format!(
                    "the contacts server did not confirm the new contact, so it may exist. To retry without a duplicate, repeat the call with `contact.uid` set to `{uid}`: a conflict then means it exists."
                ),
                None,
            ),
            CardDavError::Conflict => ErrorData::invalid_params(
                format!(
                    "conflict: a contact with UID `{uid}` already exists. Change it with update_contact, or omit `contact.uid` to create another one."
                ),
                None,
            ),
            other => map_carddav_err(other),
        })?;
    match readback(client, token, &written.href, version, &uid).await {
        Ok(served) => {
            let mut written = finish(written.href, served, &card, uid, version);
            written
                .warnings
                .extend(compatibility_warning(client, token, &written.href, &card, &[]).await);
            Ok(written)
        }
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
                Err(CardDavError::ChangeUnconfirmed) => Err(ErrorData::internal_error(
                    format!(
                        "{problem}. It is not known whether the new card was deleted again; if {href} still exists, delete it."
                    ),
                    Some(json!({ "href": href, "etag": written.etag })),
                )),
                Err(error) => Err(ErrorData::internal_error(
                    format!(
                        "{problem}. The new card could NOT be deleted again ({}); delete {href} yourself, or, on a shared address book without `write`, ask its owner to.",
                        cause(&error)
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
    let wants_three = patch.version != Some(Version::V4)
        && (sets_a_date_without_year(patch) || matches!(patch.related, Patch::Set(_)));
    let preferred = wants_three.then_some(Version::V3);
    let (mut existing, mut known) =
        read_in_its_own_version(client, token, contact_href, preferred).await?;
    let mut plan = plan_update(&existing.vcard, patch, now);
    if plan.is_err() && preferred.is_some() {
        // Another field of the call may need 4.0.
        (existing, known) = read_in_its_own_version(client, token, contact_href, None).await?;
        plan = plan_update(&existing.vcard, patch, now);
    }
    let plan = plan?;
    let etag = etag.or(existing.etag.as_deref());
    let known = match known {
        Some(known) => known,
        None if plan.version == Version::V4 => client
            .get_contact(token, contact_href, Some(Version::V3))
            .await
            .ok()
            .and_then(|contact| VCard::parse(&contact.vcard).ok())
            .map(|card| convert::foreign_parts(&card))
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let written = client
        .update_contact(token, contact_href, etag, &plan.vcard)
        .await
        .map_err(map_carddav_err)?;
    match readback(client, token, contact_href, plan.version, &plan.uid).await {
        Ok(served) => {
            let mut written = finish(written.href, served, &plan.card, plan.uid, plan.version);
            // Only a change that brings it about is worth a word.
            let href = &written.href;
            let foreign = compatibility_warning(client, token, href, &plan.card, &known).await;
            written.warnings.extend(foreign);
            let known = VCard::parse(&existing.vcard)
                .ok()
                .and_then(|card| shown_as_company(&card));
            if known.is_some() {
                written
                    .warnings
                    .retain(|warning| Some(warning) != known.as_ref());
            }
            written
                .warnings
                .extend(name_differs(&existing.vcard, &written.contact));
            Ok(written)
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
                Err(CardDavError::ChangeUnconfirmed) => Err(ErrorData::internal_error(
                    format!(
                        "{problem}. It is not known whether the previous card was restored; read {contact_href} before you change it again."
                    ),
                    Some(json!({ "href": contact_href, "etag": written.etag })),
                )),
                Err(error) => Err(ErrorData::internal_error(
                    format!(
                        "{problem}. Restoring the previous card also failed ({}); {contact_href} now holds the rejected write.",
                        cause(&error)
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

/// What a rendering has that its version does not define, with the values.
type ForeignParts = Vec<(String, String)>;

/// Read a card in the version its data is in: the rendering with nothing
/// foreign in it, which `normalize` leaves alone, so that an edit changes only
/// what it names. The server's default rendering is asked for first, and the
/// other one only when that is not clean, or when it is not `preferred`. A card foreign in both renderings is
/// worked in the default one, where `normalize` converts or refuses by name.
///
/// Also returns what the 3.0 rendering has that 3.0 does not define, none if it was not read.
async fn read_in_its_own_version(
    client: &CardDavClient,
    token: &str,
    contact_href: &str,
    preferred: Option<Version>,
) -> Result<(DavContact, Option<ForeignParts>), ErrorData> {
    let default_rendering = client
        .get_contact(token, contact_href, None)
        .await
        .map_err(map_carddav_err)?;
    let Ok(card) = VCard::parse(&default_rendering.vcard) else {
        return Ok((default_rendering, Some(Vec::new())));
    };
    let foreign = convert::foreign_parts(&card);
    // Turned into 3.0 and back, embedded files lose their exact type.
    let has_files = card
        .properties
        .iter()
        .any(|property| property.value.starts_with("data:"));
    if (has_files || preferred.is_none_or(|version| version == card.version)) && foreign.is_empty()
    {
        let is_three = card.version == Version::V3;
        return Ok((default_rendering, is_three.then_some(foreign)));
    }
    let other = match card.version {
        Version::V3 => Version::V4,
        Version::V4 => Version::V3,
    };
    let other_rendering = client
        .get_contact(token, contact_href, Some(other))
        .await
        .map_err(map_carddav_err)?;
    let other_foreign = VCard::parse(&other_rendering.vcard)
        .ok()
        .filter(|card| card.version == other)
        .map(|card| convert::foreign_parts(&card));
    let clean = other_foreign.as_ref().is_some_and(Vec::is_empty);
    let in_three = match other {
        Version::V3 => other_foreign.unwrap_or_default(),
        Version::V4 => foreign,
    };
    let rendering = if clean {
        other_rendering
    } else {
        default_rendering
    };
    Ok((rendering, Some(in_three)))
}

/// Without the advice to try again: the card was written.
fn cause(error: &CardDavError) -> String {
    error.to_string().replace(crate::upstream::AGAIN, "")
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
        .map_err(|error| format!("reading the written card back failed: {}", cause(&error)))?;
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

fn finish(
    href: String,
    (card, served): (VCard, DavContact),
    written: &VCard,
    uid: String,
    version: Version,
) -> Written {
    let mut warnings = Vec::new();
    warnings.extend(served_differs(written, &card));
    let contact = typed::view(&card);
    warnings.extend(shown_as_company(&card));
    Written {
        href,
        etag: served.etag,
        uid,
        version,
        contact,
        #[cfg(test)]
        vcard: served.vcard,
        warnings,
    }
}

/// Apple devices take the name from its parts, and without them show the company.
fn shown_as_company(card: &VCard) -> Option<String> {
    // Marked as a company on such a device.
    let marked = card
        .text("X-ABSHOWAS")
        .is_some_and(|show| show.trim().eq_ignore_ascii_case("company"));
    let contact = typed::view(card);
    let company = contact
        .organization
        .as_deref()
        .filter(|name| !name.is_empty())?;
    let full = contact.full_name.as_deref().unwrap_or_default();
    let has_parts = contact.name.as_ref().is_some_and(|name| {
        [&name.given, &name.additional, &name.family]
            .iter()
            .any(|part| !part.trim().is_empty())
    });
    let is_person = |kind: &str| kind.is_empty() || kind.eq_ignore_ascii_case("individual");
    let same = full.trim().to_lowercase() == company.trim().to_lowercase();
    if marked || has_parts || same || !contact.kind.as_deref().is_none_or(is_person) {
        return None;
    }
    Some(format!(
        "Apple devices show this card as \"{company}\", without \"{full}\"; if it is a person, \
         send `given_name` and `family_name`"
    ))
}

/// iPhones show such a date only in the form that is written into a 3.0 card.
fn sets_a_date_without_year(patch: &ContactPatch) -> bool {
    [&patch.birthday, &patch.anniversary]
        .into_iter()
        .any(|date| {
            matches!(date, Patch::Set(text)
                if birthday::parse_input(text).is_ok_and(|date| date.year.is_none()))
        })
}

/// Says that the displayed name or its parts still hold a word that the change
/// removed from the other.
fn name_differs(before: &str, after: &typed::ContactView) -> Option<String> {
    let before = typed::view(&VCard::parse(before).ok()?);
    let words = |text: &str| -> Vec<String> {
        text.split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let parts = |view: &typed::ContactView| {
        view.name.as_ref().map_or_else(String::new, |name| {
            [&name.given, &name.additional, &name.family]
                .map(String::as_str)
                .join(" ")
        })
    };
    let full = |view: &typed::ContactView| view.full_name.clone().unwrap_or_default();
    // Names in Chinese or Japanese have no space between their parts.
    let has = |text: &str, word: &String| {
        if word.chars().any(|c| c > '\u{2e7f}') {
            text.contains(word.as_str())
        } else {
            words(text).contains(word)
        }
    };
    let (old_full, new_full) = (full(&before), full(after));
    let (old_parts, new_parts) = (parts(&before), parts(after));
    let company = after.organization.as_deref().unwrap_or_default();
    if !company.is_empty() && [&old_full, &new_full].contains(&&company.to_owned()) {
        return None;
    }
    let left_in_full = |word: &String| !has(&new_parts, word) && has(&new_full, word);
    if words(&old_parts).iter().any(left_in_full) {
        return Some(format!(
            "the displayed name is still \"{new_full}\"; to change it as well, send `full_name`"
        ));
    }
    let left_in_parts = |word: &String| has(&old_full, word) && !has(&new_full, word);
    words(&new_parts).iter().any(left_in_parts).then(|| {
        let name = new_parts.split_whitespace().collect::<Vec<_>>().join(" ");
        format!(
            "the name parts still say \"{name}\"; to change them as well, send `given_name`, \
             `additional_names` or `family_name`"
        )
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
/// version produces no warning. What the card had before, `known`, is not said again.
async fn compatibility_warning(
    client: &CardDavClient,
    token: &str,
    href: &str,
    written: &VCard,
    known: &[(String, String)],
) -> Option<String> {
    if written.version != Version::V4 {
        return None;
    }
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
    let mut foreign: Vec<String> = convert::foreign_parts(&card)
        .into_iter()
        .filter(|part| !known.contains(part))
        .map(|(part, _)| part)
        .collect();
    foreign.sort();
    foreign.dedup();
    if foreign.is_empty() {
        return None;
    }
    let advice = match convert::convert(written, Version::V3) {
        Ok(_) => "If they must, send those fields again with `version` 3.0.".to_owned(),
        Err(error) => format!("The contact cannot be written as 3.0 as it is: {error}."),
    };
    Some(format!(
        "Apps that read vCard 3.0, which most do, get this contact as VERSION:3.0 with parts that 3.0 does not define and may not show them: {}. {advice}",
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

    use crate::fake_stalwart::FakeStalwart;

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

    /// `create_contact` input with data that only 4.0 can hold.
    const VICTOR: &str = r#"{"full_name": "Fixture Victor Four", "version": "4.0", "birthday": "--02-29", "gender": {"sex": "M"}, "languages": ["en", "de"], "related": [{"value": "urn:uuid:00000000-0000-4000-8000-000000000001", "uri": true, "types": ["colleague"]}], "emails": [{"value": "victor@example.test", "preferred": true}]}"#;

    #[tokio::test]
    async fn a_create_without_an_answer_names_the_uid_to_retry_with() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                drop(listener.accept().await);
            }
        });
        let client = CardDavClient::new(&origin, None, 1024).unwrap();
        let error = create(&client, TOKEN, BOOK, &patch(r#"{"full_name": "A"}"#), now())
            .await
            .unwrap_err();
        let (_, uid) = error.message.split_once("`contact.uid` set to `").unwrap();
        let uid = uid.split('`').next().unwrap();
        assert!(typed::validate_uid(uid).is_ok(), "{}", error.message);
    }

    #[tokio::test]
    async fn a_name_in_parts_is_enough_to_create_a_contact() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let fields = patch(r#"{"given_name": "Ada", "family_name": "Okafor"}"#);
        let written = create(&fake.client(), TOKEN, BOOK, &fields, now())
            .await
            .unwrap();
        assert!(written.vcard.contains("\r\nFN:Ada Okafor\r\n"));
        let nameless = patch(r#"{"note": "x"}"#);
        let error = create(&fake.client(), TOKEN, BOOK, &nameless, now())
            .await
            .unwrap_err();
        assert!(error.message.contains("needs `contact.full_name`"));
    }

    #[tokio::test]
    async fn a_kind_takes_the_version_that_has_it() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        for (kind, version) in [
            ("org", Version::V4),
            ("Location", Version::V4),
            ("individual", Version::V3),
            ("group", Version::V3),
        ] {
            let fields = patch(&format!(r#"{{"full_name": "Homely", "kind": "{kind}"}}"#));
            let written = create(&fake.client(), TOKEN, BOOK, &fields, now())
                .await
                .unwrap();
            assert_eq!(written.version, version, "{kind}");
        }
        let fields = patch(r#"{"full_name": "Homely", "kind": "org", "version": "3.0"}"#);
        let error = create(&fake.client(), TOKEN, BOOK, &fields, now())
            .await
            .unwrap_err();
        assert!(error.message.contains("not representable"));
        let fields = patch(r#"{"full_name": "Jane Doe", "kind": "person"}"#);
        let error = create(&fake.client(), TOKEN, BOOK, &fields, now())
            .await
            .unwrap_err();
        assert!(error.message.contains("KIND:person"), "{}", error.message);
    }

    #[tokio::test]
    async fn a_four_write_reads_back_as_three_unless_four_is_asked_for() {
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

        // A reader that does not ask gets the book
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
        let (four, _) = client
            .search_contacts(
                TOKEN,
                &[BOOK.to_owned()],
                false,
                "Victor",
                Some(Version::V4),
                1,
            )
            .await
            .unwrap();
        assert_eq!(four.len(), 1);
        assert!(four[0].vcard.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
        assert_eq!(
            convert::foreign(&VCard::parse(&four[0].vcard).unwrap()),
            Vec::<String>::new()
        );
        let (three, _) = client
            .search_contacts(TOKEN, &[BOOK.to_owned()], false, "Victor", None, 1)
            .await
            .unwrap();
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
        // The server's 3.0 rendering of a 4.0 card keeps ANNIVERSARY and PREF=1.
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let href = format!("{BOOK}tango.vcf");
        fake.with(|state| state.seed(
            &href,
            "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:tango\r\nFN:Fixture Tango Lossless\r\nN:Lossless;Tango;;;\r\nEMAIL;TYPE=work;PREF=1:tango@example.test\r\nTEL;PREF=1:+1 202 555 0101\r\nANNIVERSARY:20100601\r\nBDAY:19900415\r\nX-FIXTURE-UNKNOWN;X-PARAM=1:keep me\r\nREV:20261010T110000Z\r\nEND:VCARD\r\n",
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
        assert!(written.vcard.contains("TEL;TYPE=PREF:+1 202 555 0101"));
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
        // 4.0 data: the update reads and writes 4.0, keeping GENDER. The
        // compatibility warning came with the create and is not repeated.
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
        assert_eq!(written.warnings, Vec::<String>::new());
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
    async fn only_new_parts_are_warned_about_whatever_the_server_renders() {
        for default in [Version::V3, Version::V4] {
            let fake = FakeStalwart::start(default, true).await;
            let client = fake.client();
            let card = r#"{"full_name": "Kim", "version": "4.0", "gender": {"sex": "F"}, "languages": ["en"],
                "related": [{"value": "urn:uuid:1", "types": ["colleague"], "uri": true}]}"#;
            let written = create(&client, TOKEN, BOOK, &patch(card), now())
                .await
                .unwrap();
            let warning = written.warnings.concat();
            assert!(warning.contains("cannot be written as 3.0"), "{warning}");
            let href = written.href;
            let change = async |text: &str| {
                update(&client, TOKEN, &href, None, &patch(text), now())
                    .await
                    .unwrap()
                    .warnings
                    .concat()
            };
            assert_eq!(change(r#"{"note": "hello"}"#).await, "");
            let warning = change(
                r#"{"related": [{"value": "urn:uuid:1", "types": ["colleague"], "uri": true},
                    {"value": "Tom", "label": "Partner"}]}"#,
            )
            .await;
            assert!(warning.contains("not show them: RELATED. "), "{warning}");
        }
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

    /// `(default version, card)`: an edit of the note leaves every other line of
    /// both renderings as it was, and costs one read when card and server are 3.0.
    #[tokio::test]
    async fn an_edit_changes_nothing_else_in_either_rendering() {
        const FOUR: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:four\r\nFN:Fixture Four\r\nN:Four;Fixture;;;\r\nGENDER:F\r\nLANG;PREF=1:en\r\nEMAIL;TYPE=work;PREF=1:a@example.test\r\nEMAIL;PREF=50:b@example.test\r\nBDAY:--0415\r\nANNIVERSARY:20100601\r\nX-FIXTURE;X-PARAM=1:keep me\r\nEND:VCARD\r\n";
        const OWN: &str = r#"{"full_name": "Fixture Own", "birthday": "--04-15", "anniversary": "2010-06-01", "emails": [{"value": "a@example.test", "types": ["work"], "preferred": true, "label": "Office"}], "phones": [{"value": "+1 202 555 0101", "preferred": true}], "related": [{"value": "Sam", "types": ["spouse"]}]}"#;
        for default in [Version::V3, Version::V4] {
            for (card, version) in [
                (fixtures::APPLE_V3, Version::V3),
                (OWN, Version::V3),
                (FOUR, Version::V4),
            ] {
                let fake = FakeStalwart::start(default, true).await;
                let client = fake.client();
                let href = if card == OWN {
                    create(&client, TOKEN, BOOK, &patch(OWN), now())
                        .await
                        .unwrap()
                        .href
                } else {
                    let href = format!("{BOOK}card.vcf");
                    fake.with(|state| state.seed(&href, card));
                    href
                };
                let renderings = || {
                    [Version::V3, Version::V4].map(|asked| {
                        let vcard = fake.with(|state| state.render(&href, Some(asked)).unwrap());
                        lines_except(&vcard, &["NOTE"])
                    })
                };
                let before = renderings();
                fake.with(|state| state.requests.clear());
                let written = update(
                    &client,
                    TOKEN,
                    &href,
                    None,
                    &patch(r#"{"note": "met at expo"}"#),
                    now(),
                )
                .await
                .unwrap();
                assert_eq!(written.version, version, "default {default}: {card}");
                assert_eq!(renderings(), before, "default {default}: {card}");
                let reads = fake.with(|state| {
                    state
                        .requests
                        .iter()
                        .take_while(|(method, _)| method == "GET")
                        .count()
                });
                let is_three = (default, version) == (Version::V3, Version::V3);
                assert_eq!(reads, if is_three { 1 } else { 2 }, "{card}");
            }
        }
    }

    #[tokio::test]
    async fn a_conflict_says_what_to_do_next() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let fields = patch(r#"{"full_name": "Fixture Twice", "uid": "twice"}"#);
        let created = create(&client, TOKEN, BOOK, &fields, now()).await.unwrap();
        let error = create(&client, TOKEN, BOOK, &fields, now())
            .await
            .unwrap_err();
        assert!(
            error.message.contains("`twice` already exists")
                && error.message.contains("update_contact"),
            "{}",
            error.message
        );
        let error = update(
            &client,
            TOKEN,
            &created.href,
            Some("\"stale\""),
            &patch(r#"{"note": "x"}"#),
            now(),
        )
        .await
        .unwrap_err();
        assert!(
            error.message.contains("get_contact") && error.message.contains("new etag"),
            "{}",
            error.message
        );
    }

    #[tokio::test]
    async fn a_plain_yearless_birthday_is_not_rewritten_by_another_edit() {
        // Stalwart renders a year-less date as `--04-15` in 3.0 and `--0415`
        // in 4.0, so only the 4.0 rendering of this card is clean. Working in
        // 3.0 would turn the birthday into Apple's `1604-04-15`.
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
            &patch(r#"{"note": "hello"}"#),
            now(),
        )
        .await
        .unwrap();
        assert_eq!(written.version, Version::V4);
        let three = fake.with(|state| state.render(&href, Some(Version::V3)).unwrap());
        assert!(three.contains("\r\nBDAY:--04-15\r\n"), "{three}");
        assert!(
            three.contains("\r\nEMAIL;TYPE=INTERNET:old@example.test\r\n"),
            "{three}"
        );
        assert_eq!(written.contact.birthday.as_deref(), Some("--04-15"));
    }

    #[tokio::test]
    async fn what_many_apps_do_not_show_is_said_once() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let card = create(&client, TOKEN, BOOK, &patch(VICTOR), now())
            .await
            .unwrap();
        let change = async |text| {
            update(&client, TOKEN, &card.href, None, &patch(text), now())
                .await
                .unwrap()
                .warnings
        };
        assert_eq!(change(r#"{"note": "hello"}"#).await, Vec::<String>::new());
        let warnings = change(r#"{"anniversary": "--05-06"}"#).await;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("not show them: ANNIVERSARY. "),
            "{warnings:?}"
        );
    }

    #[tokio::test]
    async fn a_second_title_stays_and_a_half_changed_name_is_reported() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let client = fake.client();
        let href = format!("{BOOK}two.vcf");
        fake.with(|state| state.seed(
            &href,
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:two\r\nFN:Marco Rossi\r\nN:Rossi;Marco;;;\r\nTITLE:CFO\r\nTITLE:Chair\r\nNOTE:one\r\nNOTE:two\r\nEND:VCARD\r\n",
        ));
        for (change, warning) in [
            (r#"{"title": "CEO; interim", "note": "first"}"#, None),
            (
                r#"{"family_name": "Bianchi"}"#,
                Some("still \"Marco Rossi\""),
            ),
            (r#"{"full_name": "Marco Bianchi"}"#, None),
            (
                r#"{"full_name": "Marco Verdi"}"#,
                Some("still say \"Marco Bianchi\""),
            ),
            (
                r#"{"full_name": "Marco Neri", "family_name": "Neri"}"#,
                None,
            ),
            (r#"{"given_name": "Marc"}"#, Some("still \"Marco Neri\"")),
            (r#"{"given_name": "MARCO"}"#, None),
            (
                r#"{"given_name": "Marco", "additional_names": "Luigi"}"#,
                None,
            ),
        ] {
            let written = update(&client, TOKEN, &href, None, &patch(change), now())
                .await
                .unwrap();
            assert_eq!(written.warnings.len(), usize::from(warning.is_some()));
            assert!(warning.is_none_or(|text| written.warnings[0].contains(text)));
        }
        let card = fake.with(|state| state.render(&href, Some(Version::V3)).unwrap());
        for line in [
            "TITLE:CEO\\; interim",
            "TITLE:Chair",
            "NOTE:first",
            "NOTE:two",
        ] {
            assert!(card.contains(&format!("\r\n{line}\r\n")), "{card}");
        }
    }

    #[test]
    fn a_person_without_name_parts_is_hidden_behind_the_company() {
        for (lines, hidden) in [
            ("FN:Priya Raman\r\nN:;;;;\r\nORG:Raman Dental", true),
            (
                "FN:Priya Raman\r\nN:Raman;Priya;;;\r\nORG:Raman Dental",
                false,
            ),
            ("FN:Priya Raman\r\nN:;;;;", false),
            ("FN:Raman Dental\r\nN:;;;;\r\nORG:Raman Dental", false),
            ("FN:raman dental \r\nN:;;;;\r\nORG:Raman Dental", false),
            (
                "FN:Raman Dental\r\nN:;;;;\r\nORG:Raman Dental Ltd\r\nX-ABShowAs:COMPANY",
                false,
            ),
        ] {
            let card = format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a\r\n{lines}\r\nEND:VCARD\r\n");
            let card = VCard::parse(&card).unwrap();
            assert_eq!(shown_as_company(&card).is_some(), hidden, "{lines}");
        }
    }

    #[test]
    fn an_address_takes_city_for_locality() {
        let change = patch(r#"{"addresses": [{"street": "1 Way", "city": "Singapore"}]}"#);
        let text = format!("{change:?}");
        assert!(text.contains(r#"locality: "Singapore""#), "{text}");
    }

    #[test]
    fn a_name_that_was_changed_by_half_is_noticed() {
        let card = |full: &str, name: &str, org: &str| {
            format!(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a\r\nFN:{full}\r\nN:{name};;\r\nORG:{org}\r\nEND:VCARD\r\n"
            )
        };
        for (before, after, noticed) in [
            (
                ("山田太郎", "山田;太郎", ""),
                ("山田太郎", "山田;次郎", ""),
                true,
            ),
            (
                ("山田太郎", "山田;太郎", ""),
                ("山田次郎", "山田;太郎", ""),
                true,
            ),
            (
                ("山田太郎", "山田;太郎", ""),
                ("山田次郎", "山田;次郎", ""),
                false,
            ),
            (
                ("Rossi Bakery", "Rossi;Marco", "Rossi Bakery"),
                ("Rossi Bakery", "Verdi;Marco", "Rossi Bakery"),
                false,
            ),
            (
                ("Marco Rossi", "Rossi;Marco", "Acme"),
                ("Marco Rossi", "Verdi;Marco", "Acme"),
                true,
            ),
        ] {
            let after = typed::view(&VCard::parse(&card(after.0, after.1, after.2)).unwrap());
            let warning = name_differs(&card(before.0, before.1, before.2), &after);
            assert_eq!(warning.is_some(), noticed, "{before:?} {warning:?}");
        }
    }

    #[tokio::test]
    async fn a_date_without_year_is_written_as_three_unless_the_call_needs_four() {
        for (change, three) in [
            (r#"{"birthday": "--04-15"}"#, true),
            (r#"{"birthday": "--04-15", "gender": {"sex": "F"}}"#, false),
            (r#"{"gender": {"sex": "F"}}"#, false),
            (
                r#"{"related": [{"value": "Tom", "label": "Partner"}]}"#,
                true,
            ),
            (r#"{"birthday": "1990-04-15"}"#, false),
            (r#"{"birthday": "--04-15", "version": "4.0"}"#, false),
        ] {
            let fake = FakeStalwart::start(Version::V4, true).await;
            let client = fake.client();
            let href = format!("{BOOK}date.vcf");
            fake.with(|state| {
                state.seed(
                    &href,
                    "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:date\r\nFN:Marco Rossi\r\nEND:VCARD\r\n",
                );
            });
            let written = update(&client, TOKEN, &href, None, &patch(change), now())
                .await
                .unwrap();
            assert_eq!(written.version == Version::V3, three, "{change}");
        }
        let fake = FakeStalwart::start(Version::V4, true).await;
        let href = format!("{BOOK}key.vcf");
        let key = "KEY:data:application/pkix-cert;base64,AAAA";
        fake.with(|state| {
            state.seed(
                &href,
                &format!(
                    "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:key\r\nFN:Key\r\n{key}\r\nEND:VCARD\r\n"
                ),
            );
        });
        let change = patch(r#"{"birthday": "--04-15"}"#);
        update(&fake.client(), TOKEN, &href, None, &change, now())
            .await
            .unwrap();
        let card = fake.with(|state| state.render(&href, Some(Version::V4)).unwrap());
        assert!(card.contains("KEY:data:application/pkix-cert;"), "{card}");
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

    #[tokio::test]
    async fn writes_to_a_read_only_share_are_refused_by_the_server_and_change_nothing() {
        let fake = FakeStalwart::start(Version::V3, true).await;
        let book = "/dav/card/o/board/";
        fake.with(|state| {
            state.add_book(
                book,
                "Board",
                "/dav/pal/o/",
                crate::fake_stalwart::READ_PRIVILEGES,
                true,
            );
            state.seed(
                &format!("{book}a.vcf"),
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a\r\nFN:Board Member\r\nEND:VCARD\r\n",
            );
        });
        let client = fake.client();
        let before = fake.with(|state| state.cards.clone());
        let etag_before = before[&format!("{book}a.vcf")].etag.clone();

        let fields: ContactPatch = serde_json::from_str(r#"{"full_name": "New Member"}"#).unwrap();
        let error = create(&client, TOKEN, book, &fields, now())
            .await
            .unwrap_err();
        assert!(error.message.contains("403"), "{}", error.message);
        assert!(error.message.contains("rights"), "{}", error.message);
        assert_ne!(error.code.0, crate::audit::AUTH_EXPIRED_CODE);

        let patch: ContactPatch = serde_json::from_str(r#"{"full_name": "Renamed"}"#).unwrap();
        let error = update(&client, TOKEN, &format!("{book}a.vcf"), None, &patch, now())
            .await
            .unwrap_err();
        assert!(error.message.contains("403"), "{}", error.message);

        let error = client
            .delete_contact(TOKEN, &format!("{book}a.vcf"), Some(&etag_before))
            .await
            .unwrap_err();
        assert!(matches!(error, CardDavError::Forbidden), "{error:?}");

        // Reads on the same share still work, and nothing changed.
        let read = client
            .get_contact(TOKEN, &format!("{book}a.vcf"), None)
            .await
            .unwrap();
        assert_eq!(read.etag.as_deref(), Some(etag_before.as_str()));
        fake.with(|state| {
            assert!(state.puts.is_empty(), "no PUT was recorded");
            assert!(state.deletes.is_empty(), "no DELETE was recorded");
            assert_eq!(state.cards.len(), before.len());
            assert_eq!(state.cards[&format!("{book}a.vcf")].etag, etag_before);
        });
    }
}
