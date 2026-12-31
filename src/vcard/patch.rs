//! Apply a [`ContactPatch`] to a card without touching what it does not name.
//!
//! Every typed field owns one property name (see `typed::managed_names`): a
//! supplied field replaces all stored instances of that name, an omitted field
//! leaves them exactly as stored, and `null` removes them. `N` and `ORG` are
//! patched component by component so a new given name keeps the suffixes.
//! Typed input is first rendered as RFC 6350 properties and then converted to
//! the card's version, so vCard 3.0 and 4.0 output share one code path and one
//! conversion table.

use chrono::{DateTime, Utc};

use super::convert::{self, GroupAllocator};
use super::registry::{self, apple};
use super::typed::{self, Address, ContactPatch, Entry, Media, Patch, Related};
use super::{Property, VCard, VcardError, Version, syntax};
use crate::birthday;

/// `PRODID` written on create.
pub const PRODID: &str = "-//carddav-mcp//EN";

/// Build a new card of `version` from a create request.
pub fn create(
    patch: &ContactPatch,
    version: Version,
    uid: &str,
    now: DateTime<Utc>,
) -> Result<VCard, VcardError> {
    let mut patch = patch.clone();
    if patch.full_name.is_none() {
        patch.full_name = typed::full_name_from_parts(&patch);
    }
    typed::validate(&patch, true)?;
    let mut card = VCard::new(version);
    card.properties.push(Property::new("PRODID", PRODID));
    card.properties
        .push(Property::new("UID", syntax::strip_line_breaks(uid)));
    // RFC 2426 requires N; RFC 6350 does not, but every client expects it.
    card.properties.push(Property::new("N", ";;;;"));
    patch.version = None;
    apply(&mut card, &patch, now)?;
    Ok(card)
}

/// Apply `patch` to `card`, converting the version first when asked and
/// normalizing constructs foreign to the card's version last.
pub fn apply(card: &mut VCard, patch: &ContactPatch, now: DateTime<Utc>) -> Result<(), VcardError> {
    // Work on a copy: a refusal anywhere leaves `card` exactly as it was.
    let mut work = card.clone();
    apply_to(&mut work, patch, now)?;
    *card = work;
    Ok(())
}

fn apply_to(card: &mut VCard, patch: &ContactPatch, now: DateTime<Utc>) -> Result<(), VcardError> {
    typed::validate(patch, false)?;
    let mut touched_groups: Vec<String> = Vec::new();
    // Removals first, so one call can drop the properties a target version
    // cannot hold and then convert: `{"version": "3.0", "gender": null}`.
    apply_removals(card, patch, &mut touched_groups);
    if let Some(target) = patch.version
        && target != card.version
    {
        *card = convert::convert(card, target)?;
    }
    let version = card.version;
    let mut ctx = Context {
        version,
        groups: GroupAllocator::for_card(card),
        labels: card
            .find_all(apple::LABEL)
            .map(|property| property.value.clone())
            .collect(),
        touched: touched_groups,
    };
    apply_identity(card, patch, &mut ctx);
    apply_contact_points(card, patch, &mut ctx)?;
    apply_dates_and_people(card, patch, &mut ctx)?;
    apply_attributes(card, patch, &mut ctx)?;
    apply_structured(card, patch, &mut ctx)?;
    let Context { mut touched, .. } = ctx;
    drop_orphaned_companions(card, &touched);
    // A server that renders stored data in whichever version a reader asks
    // for hands back cards whose VERSION line says one thing and whose
    // properties say another. Whatever version this card is being written
    // in, every construct the version does not define is converted to the
    // form it does define, or refused by name; nothing else is touched.
    *card = convert::normalize(card)?;
    let rev = Property::new("REV", now.format("%Y%m%dT%H%M%SZ").to_string());
    replace(card, &["REV"], vec![rev], &mut touched);
    Ok(())
}

/// What every apply step needs: the card's version, fresh groups, the stored
/// `X-ABLabel` values and the groups whose companions may need dropping at the
/// end.
struct Context {
    version: Version,
    groups: GroupAllocator,
    labels: Vec<String>,
    touched: Vec<String>,
}

fn apply_identity(card: &mut VCard, patch: &ContactPatch, ctx: &mut Context) {
    if let Some(full_name) = &patch.full_name {
        let property = Property::new("FN", syntax::escape_text(full_name.trim()));
        replace(card, &["FN"], vec![property], &mut ctx.touched);
    }
    patch_components(
        card,
        "N",
        5,
        &[
            (0, &patch.family_name),
            (1, &patch.given_name),
            (2, &patch.additional_names),
            (3, &patch.name_prefixes),
            (4, &patch.name_suffixes),
        ],
    );
    patch_org(card, patch, &mut ctx.touched);

    for (name, value) in [
        (apple::PHONETIC_GIVEN_NAME, &patch.phonetic_given_name),
        (apple::PHONETIC_FAMILY_NAME, &patch.phonetic_family_name),
        (apple::MAIDEN_NAME, &patch.maiden_name),
    ] {
        set_text(card, name, value, &mut ctx.touched);
    }
    set_list(card, "NICKNAME", &patch.nicknames, &mut ctx.touched);
    set_list(card, "CATEGORIES", &patch.categories, &mut ctx.touched);
    set_text(card, "TITLE", &patch.title, &mut ctx.touched);
    set_text(card, "ROLE", &patch.role, &mut ctx.touched);
    set_text(card, "NOTE", &patch.note, &mut ctx.touched);
}

fn apply_contact_points(
    card: &mut VCard,
    patch: &ContactPatch,
    ctx: &mut Context,
) -> Result<(), VcardError> {
    for (field, name, kind) in [
        ("emails", "EMAIL", registry::ValueKind::Text),
        ("phones", "TEL", registry::ValueKind::Text),
        ("impp", "IMPP", registry::ValueKind::Raw),
        ("urls", "URL", registry::ValueKind::Raw),
    ] {
        let entries = match field {
            "emails" => &patch.emails,
            "phones" => &patch.phones,
            "impp" => &patch.impp,
            _ => &patch.urls,
        };
        match entries {
            Patch::Keep => {}
            Patch::Clear => replace(card, &[name], Vec::new(), &mut ctx.touched),
            Patch::Set(entries) => {
                let mut stored: Vec<(Entry, Property)> = typed::entries_of(card, name)
                    .into_iter()
                    .zip(card.find_all(name).cloned())
                    .collect();
                let mut properties = Vec::new();
                for entry in entries {
                    let entry = normalized_entry(entry.clone().into_entry());
                    if let Some(property) = take_stored(&mut stored, &entry, ctx.version) {
                        properties.push(property);
                        continue;
                    }
                    let new = entry_properties(name, kind, &entry, &mut ctx.groups, &ctx.labels);
                    properties.extend(convert_new(new, ctx.version, &mut ctx.groups)?);
                }
                replace(card, &[name], properties, &mut ctx.touched);
            }
        }
    }

    match &patch.addresses {
        Patch::Keep => {}
        Patch::Clear => replace(
            card,
            &["ADR", apple::ADR_COUNTRY],
            Vec::new(),
            &mut ctx.touched,
        ),
        Patch::Set(addresses) => {
            let mut properties = Vec::new();
            for address in addresses {
                properties.extend(address_properties(address, &mut ctx.groups, &ctx.labels));
            }
            let properties = convert_new(properties, ctx.version, &mut ctx.groups)?;
            replace(
                card,
                &["ADR", apple::ADR_COUNTRY],
                properties,
                &mut ctx.touched,
            );
        }
    }

    Ok(())
}

fn apply_dates_and_people(
    card: &mut VCard,
    patch: &ContactPatch,
    ctx: &mut Context,
) -> Result<(), VcardError> {
    set_date(
        card,
        "BDAY",
        &patch.birthday,
        ctx.version,
        &mut ctx.groups,
        &mut ctx.touched,
    )?;
    match &patch.anniversary {
        Patch::Keep => {}
        Patch::Clear => remove_anniversary(card, &mut ctx.touched),
        Patch::Set(value) if value.trim().is_empty() => {
            remove_anniversary(card, &mut ctx.touched);
        }
        Patch::Set(value) => {
            let date = birthday::parse_input(value).map_err(VcardError::Invalid)?;
            let property = Property::new("ANNIVERSARY", date.vcard_value(Version::V4).0);
            let properties = convert_new(vec![property], ctx.version, &mut ctx.groups)?;
            remove_anniversary(card, &mut ctx.touched);
            insert_before_end(card, properties);
        }
    }

    Ok(())
}

fn apply_attributes(
    card: &mut VCard,
    patch: &ContactPatch,
    ctx: &mut Context,
) -> Result<(), VcardError> {
    match &patch.gender {
        Patch::Keep => {}
        Patch::Clear => replace(card, &["GENDER"], Vec::new(), &mut ctx.touched),
        Patch::Set(gender) => {
            let value = format!(
                "{};{}",
                syntax::escape_text(gender.sex.trim()).to_ascii_uppercase(),
                syntax::escape_text(gender.identity.trim())
            );
            let properties = convert_new(
                vec![Property::new("GENDER", value)],
                ctx.version,
                &mut ctx.groups,
            )?;
            replace(card, &["GENDER"], properties, &mut ctx.touched);
        }
    }

    match &patch.kind {
        Patch::Keep => {}
        Patch::Clear => replace(card, &["KIND", apple::KIND], Vec::new(), &mut ctx.touched),
        Patch::Set(kind) if kind.trim().is_empty() => {
            replace(card, &["KIND", apple::KIND], Vec::new(), &mut ctx.touched);
        }
        // It is one already, under Apple's name, which iPhones need.
        Patch::Set(kind) if kind.trim().eq_ignore_ascii_case("group") && is_apple_group(card) => {}
        Patch::Set(kind) => {
            let kind = kind.trim().to_ascii_lowercase();
            if ctx.version == Version::V3 && kind != "group" {
                // A whole-card conversion drops `individual` as the default,
                // but a caller writing it expects something stored, so the
                // typed field says plainly that 3.0 has no such property.
                return Err(VcardError::Unrepresentable {
                    version: Version::V3,
                    items: format!(
                        "KIND:{kind} (vCard 3.0 cards carry only KIND:group, as X-ADDRESSBOOKSERVER-KIND)"
                    ),
                });
            }
            let property = Property::new("KIND", kind);
            let properties = convert_new(vec![property], ctx.version, &mut ctx.groups)?;
            replace(card, &["KIND", apple::KIND], properties, &mut ctx.touched);
        }
    }

    apply_members(card, patch, ctx)?;

    match &patch.languages {
        Patch::Keep => {}
        Patch::Clear => replace(card, &["LANG"], Vec::new(), &mut ctx.touched),
        Patch::Set(languages) => {
            let properties: Vec<Property> = languages
                .iter()
                .map(|language| language.trim())
                .filter(|language| !language.is_empty())
                .enumerate()
                .map(|(index, language)| {
                    let mut property = Property::new("LANG", syntax::strip_line_breaks(language));
                    if languages.len() > 1 {
                        property.set_param("PREF", vec![(index + 1).to_string()]);
                    }
                    property
                })
                .collect();
            let properties = convert_new(properties, ctx.version, &mut ctx.groups)?;
            replace(card, &["LANG"], properties, &mut ctx.touched);
        }
    }

    apply_related(card, patch, ctx)?;

    match &patch.photo {
        Patch::Keep => {}
        Patch::Clear => replace(card, &["PHOTO"], Vec::new(), &mut ctx.touched),
        Patch::Set(media) => {
            let properties = convert_new(
                vec![media_property("PHOTO", media)],
                ctx.version,
                &mut ctx.groups,
            )?;
            replace(card, &["PHOTO"], properties, &mut ctx.touched);
        }
    }

    Ok(())
}

fn apply_structured(
    card: &mut VCard,
    patch: &ContactPatch,
    ctx: &mut Context,
) -> Result<(), VcardError> {
    // Structured property interface. A property is rendered as RFC 6350 and
    // converted like every typed field, so `PREF=1` becomes `TYPE=PREF` on a
    // 3.0 card and `GENDER` is refused by name; a 3.0-only property on a 3.0
    // card (`LABEL`, `SORT-STRING`) is written as given.
    //
    // Replacements are keyed on the name the caller wrote, never on what the
    // conversion produced: `RELATED` on a 3.0 card becomes `X-ABRELATEDNAMES`
    // plus an `X-ABLabel`, and keying on those would replace every label on
    // the card. The companions ride along with their property instead.
    let mut by_name: Vec<(String, Vec<Property>)> = Vec::new();
    for view in &patch.set_properties {
        let input_name = view.name.trim().to_ascii_uppercase();
        let is_v3_only =
            ctx.version == Version::V3 && !registry::defined_in(&input_name, Version::V4);
        let properties = if is_v3_only {
            vec![view.to_property(Version::V3)?]
        } else {
            convert_new(
                vec![view.to_property(Version::V4)?],
                ctx.version,
                &mut ctx.groups,
            )?
        };
        match by_name
            .iter_mut()
            .find(|(existing, _)| *existing == input_name)
        {
            Some((_, list)) => list.extend(properties),
            None => by_name.push((input_name, properties)),
        }
    }
    for (name, mut properties) in by_name {
        // The same stored names a typed field for that property would own.
        match name.as_str() {
            "ANNIVERSARY" => {
                remove_anniversary(card, &mut ctx.touched);
                insert_before_end(card, properties);
            }
            "RELATED" => replace(
                card,
                &["RELATED", apple::RELATED_NAMES],
                properties,
                &mut ctx.touched,
            ),
            "KIND"
                if is_apple_group(card)
                    && matches!(&properties[..], [kind] if kind.value.trim().eq_ignore_ascii_case("group")) =>
                {}
            "KIND" => {
                // The same rule as the typed field: a 3.0 card stores only
                // `group`, and a write that would store nothing is refused.
                if ctx.version == Version::V3 && properties.is_empty() {
                    return Err(VcardError::Unrepresentable {
                        version: Version::V3,
                        items: "KIND (vCard 3.0 cards carry only KIND:group, as X-ADDRESSBOOKSERVER-KIND)".to_owned(),
                    });
                }
                replace(card, &["KIND", apple::KIND], properties, &mut ctx.touched);
            }
            "MEMBER" => {
                keep_apple_member(card, &mut properties);
                replace(
                    card,
                    &["MEMBER", apple::MEMBER],
                    properties,
                    &mut ctx.touched,
                );
            }
            "ADR" => replace(
                card,
                &["ADR", apple::ADR_COUNTRY],
                properties,
                &mut ctx.touched,
            ),
            other => replace(card, &[other], properties, &mut ctx.touched),
        }
    }
    for name in &patch.remove_properties {
        let name = name.trim().to_ascii_uppercase();
        replace(card, &[name.as_str()], Vec::new(), &mut ctx.touched);
    }
    Ok(())
}

fn is_apple_group(card: &VCard) -> bool {
    card.text(apple::KIND)
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("group"))
}

/// Stalwart hands a 3.0 group on as 4.0 with Apple's names, and does not
/// translate `MEMBER` back, so an iPhone would no longer see who is in it.
fn keep_apple_member(card: &VCard, members: &mut [Property]) {
    if card.find(apple::KIND).is_some() {
        for property in members {
            apple::MEMBER.clone_into(&mut property.name);
        }
    }
}

fn apply_members(
    card: &mut VCard,
    patch: &ContactPatch,
    ctx: &mut Context,
) -> Result<(), VcardError> {
    let Patch::Set(members) = &patch.members else {
        return Ok(());
    };
    let is_group = typed::view(card).kind.as_deref() == Some("group");
    if !members.is_empty() && !is_group {
        return Err(VcardError::Invalid(
            "only a group has `contact.members`; for a new group send `kind` `group` as well"
                .to_owned(),
        ));
    }
    let stored: Vec<&Property> = card
        .find_all("MEMBER")
        .chain(card.find_all(apple::MEMBER))
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut properties = Vec::new();
    for uid in members.iter().map(|uid| typed::member_uid(uid)) {
        if !seen.insert(uid) {
            continue;
        }
        // One that stays is kept as it is written.
        if let Some(kept) = stored
            .iter()
            .find(|property| typed::member_uid(&property.value) == uid)
        {
            properties.push((*kept).clone());
        } else {
            let new = vec![Property::new("MEMBER", typed::member_value(uid))];
            properties.extend(convert_new(new, ctx.version, &mut ctx.groups)?);
        }
    }
    keep_apple_member(card, &mut properties);
    replace(
        card,
        &["MEMBER", apple::MEMBER],
        properties,
        &mut ctx.touched,
    );
    Ok(())
}

/// Every `null` typed field and every `remove_properties` name, applied
/// before any conversion or set. Running them again afterwards is harmless,
/// so the per-field code below keeps its `Clear` arms for clarity.
fn apply_removals(card: &mut VCard, patch: &ContactPatch, touched: &mut Vec<String>) {
    let cleared: [(&Patch<String>, &[&str]); 10] = [
        (&patch.phonetic_given_name, &[apple::PHONETIC_GIVEN_NAME]),
        (&patch.phonetic_family_name, &[apple::PHONETIC_FAMILY_NAME]),
        (&patch.maiden_name, &[apple::MAIDEN_NAME]),
        (&patch.title, &["TITLE"]),
        (&patch.role, &["ROLE"]),
        (&patch.note, &["NOTE"]),
        (&patch.birthday, &["BDAY"]),
        (&patch.kind, &["KIND", apple::KIND]),
        (&patch.organization, &["ORG"]),
        (&patch.anniversary, &["ANNIVERSARY"]),
    ];
    for (field, names) in cleared {
        if *field == Patch::Clear {
            replace(card, names, Vec::new(), touched);
        }
    }
    if patch.anniversary == Patch::Clear {
        remove_anniversary(card, touched);
    }
    let cleared_lists: [(bool, &[&str]); 10] = [
        (patch.members == Patch::Clear, &["MEMBER", apple::MEMBER]),
        (patch.nicknames == Patch::Clear, &["NICKNAME"]),
        (patch.categories == Patch::Clear, &["CATEGORIES"]),
        (patch.languages == Patch::Clear, &["LANG"]),
        (matches!(patch.emails, Patch::Clear), &["EMAIL"]),
        (matches!(patch.phones, Patch::Clear), &["TEL"]),
        (matches!(patch.impp, Patch::Clear), &["IMPP"]),
        (matches!(patch.urls, Patch::Clear), &["URL"]),
        (
            patch.addresses == Patch::Clear,
            &["ADR", apple::ADR_COUNTRY],
        ),
        (
            patch.related == Patch::Clear,
            &["RELATED", apple::RELATED_NAMES],
        ),
    ];
    for (cleared, names) in cleared_lists {
        if cleared {
            replace(card, names, Vec::new(), touched);
        }
    }
    if patch.gender == Patch::Clear {
        replace(card, &["GENDER"], Vec::new(), touched);
    }
    if patch.photo == Patch::Clear {
        replace(card, &["PHOTO"], Vec::new(), touched);
    }
    for name in &patch.remove_properties {
        let name = name.trim().to_ascii_uppercase();
        replace(card, &[name.as_str()], Vec::new(), touched);
    }
}

/// Render typed properties for RFC 6350, then convert to the card's version.
/// A refusal names the field's property, so a 3.0 card asked for `gender`
/// fails with "not representable in vCard 3.0: GENDER".
fn convert_new(
    properties: Vec<Property>,
    version: Version,
    groups: &mut GroupAllocator,
) -> Result<Vec<Property>, VcardError> {
    convert::convert_properties(properties, Version::V4, version, groups)
}

/// An input entry in the form `typed::entries_of` gives a stored one.
fn normalized_entry(entry: Entry) -> Entry {
    Entry {
        value: entry.value.trim().to_owned(),
        types: plain_types(&entry.types),
        preferred: entry.preferred,
        label: entry
            .label
            .map(|label| label.trim().to_owned())
            .filter(|label| !label.is_empty()),
    }
}

/// The stored property that reads as `entry`, so that an entry the caller only
/// sends back stays as it is. It keeps its group and with it its label.
fn take_stored(
    stored: &mut Vec<(Entry, Property)>,
    entry: &Entry,
    version: Version,
) -> Option<Property> {
    let index = stored.iter().position(|(known, _)| known == entry)?;
    let (_, mut property) = stored.remove(index);
    // A rank from 2 on reads as not preferred. In 3.0 it would become
    // `TYPE=PREF` when no other entry carries a rank.
    if version == Version::V3 && !entry.preferred {
        property.remove_param("PREF");
    }
    Some(property)
}

fn entry_properties(
    name: &str,
    kind: registry::ValueKind,
    entry: &Entry,
    groups: &mut GroupAllocator,
    labels: &[String],
) -> Vec<Property> {
    let is_tel_uri = name == "TEL"
        && entry
            .value
            .get(..4)
            .is_some_and(|head| head.eq_ignore_ascii_case("tel:"));
    let value = match kind {
        registry::ValueKind::Text if !is_tel_uri => syntax::escape_text(&entry.value),
        _ => syntax::strip_line_breaks(&entry.value),
    };
    let mut property = Property::new(name, value);
    if is_tel_uri {
        property.set_param("VALUE", vec!["uri".to_owned()]);
    }
    apply_entry_params(&mut property, &entry.types, entry.preferred);
    with_label(property, entry.label.as_deref(), groups, labels)
}

fn plain_types(types: &[String]) -> Vec<String> {
    types
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty() && value != "pref")
        .collect()
}

fn apply_entry_params(property: &mut Property, types: &[String], preferred: bool) {
    property.set_param("TYPE", plain_types(types));
    if preferred {
        property.set_param("PREF", vec!["1".to_owned()]);
    }
}

/// Attach an Apple `X-ABLabel` in a fresh group when a label is given.
fn with_label(
    mut property: Property,
    label: Option<&str>,
    groups: &mut GroupAllocator,
    labels: &[String],
) -> Vec<Property> {
    match label.map(str::trim).filter(|label| !label.is_empty()) {
        Some(label) => {
            let group = groups.allocate();
            property.group = Some(group.clone());
            vec![
                property,
                Property::new(apple::LABEL, label_value(label, labels)).with_group(Some(group)),
            ]
        }
        None => vec![property],
    }
}

/// The value to store for `label`. Labels are returned without Apple's
/// `_$!<...>!$_`, so one the card already had gets its stored form back.
fn label_value(label: &str, labels: &[String]) -> String {
    labels
        .iter()
        .find(|stored| apple::decode_label(&syntax::unescape_text(stored)) == label)
        .cloned()
        .unwrap_or_else(|| syntax::escape_text(label))
}

fn address_properties(
    address: &Address,
    groups: &mut GroupAllocator,
    labels: &[String],
) -> Vec<Property> {
    let components = [
        &address.po_box,
        &address.extended,
        &address.street,
        &address.locality,
        &address.region,
        &address.postal_code,
        &address.country,
    ]
    .iter()
    .map(|component| syntax::escape_text(component.trim()))
    .collect::<Vec<_>>()
    .join(";");
    let mut property = Property::new("ADR", components);
    apply_entry_params(&mut property, &address.types, address.preferred);
    let needs_group = address
        .label
        .as_deref()
        .is_some_and(|label| !label.trim().is_empty())
        || address.country_code.is_some();
    if !needs_group {
        return vec![property];
    }
    let group = groups.allocate();
    property.group = Some(group.clone());
    let mut properties = vec![property];
    if let Some(label) = address
        .label
        .as_deref()
        .map(str::trim)
        .filter(|label| !label.is_empty())
    {
        properties.push(
            Property::new(apple::LABEL, label_value(label, labels)).with_group(Some(group.clone())),
        );
    }
    if let Some(code) = &address.country_code {
        properties.push(
            Property::new(apple::ADR_COUNTRY, code.trim().to_ascii_lowercase())
                .with_group(Some(group)),
        );
    }
    properties
}

fn apply_related(
    card: &mut VCard,
    patch: &ContactPatch,
    ctx: &mut Context,
) -> Result<(), VcardError> {
    match &patch.related {
        Patch::Keep => {}
        Patch::Clear => replace(
            card,
            &["RELATED", apple::RELATED_NAMES],
            Vec::new(),
            &mut ctx.touched,
        ),
        Patch::Set(related) => {
            // One that is only sent back stays as it is, with its group and label.
            let mut stored: Vec<(Related, Property)> = typed::related_of(card)
                .into_iter()
                .map(|(related, property)| (normalized_related(&related), property.clone()))
                .collect();
            let mut properties = Vec::new();
            for item in related {
                let sent = normalized_related(item);
                if let Some(index) = stored.iter().position(|(known, _)| *known == sent) {
                    properties.push(stored.remove(index).1);
                    continue;
                }
                let new = related_properties(item, &mut ctx.groups, &ctx.labels);
                properties.extend(convert_new(new, ctx.version, &mut ctx.groups)?);
            }
            replace(
                card,
                &["RELATED", apple::RELATED_NAMES],
                properties,
                &mut ctx.touched,
            );
        }
    }
    Ok(())
}

fn normalized_related(related: &Related) -> Related {
    Related {
        value: related.value.trim().to_owned(),
        types: related
            .types
            .iter()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .collect(),
        label: related
            .label
            .as_deref()
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .map(ToOwned::to_owned),
        uri: related.uri,
    }
}

fn related_properties(
    related: &Related,
    groups: &mut GroupAllocator,
    labels: &[String],
) -> Vec<Property> {
    let value = related.value.trim();
    let mut property = if related.uri {
        Property::new("RELATED", syntax::strip_line_breaks(value))
    } else {
        let mut text = Property::new("RELATED", syntax::escape_text(value));
        text.set_param("VALUE", vec!["text".to_owned()]);
        text
    };
    property.set_param("TYPE", normalized_related(related).types);
    with_label(property, related.label.as_deref(), groups, labels)
}

fn media_property(name: &str, media: &Media) -> Property {
    let media_type = media
        .media_type
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase);
    let mut property = match (&media.uri, &media.data_base64) {
        (_, Some(data)) => Property::new(
            name,
            format!(
                "data:{};base64,{}",
                media_type
                    .clone()
                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
                data.trim()
            ),
        ),
        (Some(uri), None) => Property::new(name, syntax::strip_line_breaks(uri.trim())),
        (None, None) => Property::new(name, String::new()),
    };
    if let Some(media_type) = media_type {
        property.set_param("MEDIATYPE", vec![media_type]);
    }
    property
}

fn set_text(card: &mut VCard, name: &str, value: &Patch<String>, touched: &mut Vec<String>) {
    match value {
        Patch::Keep => {}
        Patch::Clear => replace(card, &[name], Vec::new(), touched),
        Patch::Set(text) if text.trim().is_empty() => replace(card, &[name], Vec::new(), touched),
        // A second title or note is not shown, so it must not be lost either.
        Patch::Set(text) => {
            let mut new = Property::new(name, syntax::escape_text(text.trim()));
            let Some(at) = card.properties.iter().position(|own| own.is(name)) else {
                insert_before_end(card, vec![new]);
                return;
            };
            // Language, author and date described the old text.
            let old = &card.properties[at];
            new.group.clone_from(&old.group);
            new.params.clone_from(&old.params);
            new.params
                .retain(|param| param.is("TYPE") || param.is("PREF"));
            let translated = old.param("ALTID").map(|id| (id.clone(), old.group.clone()));
            card.properties[at] = new;
            if let Some((id, own_group)) = translated {
                let id: Vec<&str> = id.texts().collect();
                card.properties.retain(|other| {
                    let is_translation = other.is(name) && other.param_values("ALTID") == id;
                    if is_translation && other.group != own_group {
                        touched.extend(other.group.as_deref().map(str::to_ascii_lowercase));
                    }
                    !is_translation
                });
            }
        }
    }
}

fn set_list(card: &mut VCard, name: &str, values: &Patch<Vec<String>>, touched: &mut Vec<String>) {
    match values {
        Patch::Keep => {}
        Patch::Clear => replace(card, &[name], Vec::new(), touched),
        Patch::Set(values) => {
            let encoded: Vec<String> = values
                .iter()
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .map(syntax::escape_text)
                .collect();
            let properties = if encoded.is_empty() {
                Vec::new()
            } else {
                vec![Property::new(name, encoded.join(","))]
            };
            replace(card, &[name], properties, touched);
        }
    }
}

fn set_date(
    card: &mut VCard,
    name: &str,
    value: &Patch<String>,
    version: Version,
    groups: &mut GroupAllocator,
    touched: &mut Vec<String>,
) -> Result<(), VcardError> {
    match value {
        Patch::Keep => {}
        Patch::Clear => replace(card, &[name], Vec::new(), touched),
        Patch::Set(raw) if raw.trim().is_empty() => replace(card, &[name], Vec::new(), touched),
        Patch::Set(raw) => {
            let date = birthday::parse_input(raw).map_err(VcardError::Invalid)?;
            let property = Property::new(name, date.vcard_value(Version::V4).0);
            let properties = convert_new(vec![property], version, groups)?;
            replace(card, &[name], properties, touched);
        }
    }
    Ok(())
}

/// `ANNIVERSARY`, and only the Apple date labelled Anniversary: other
/// `X-ABDATE` entries belong to the caller and stay.
fn remove_anniversary(card: &mut VCard, touched: &mut Vec<String>) {
    replace(card, &["ANNIVERSARY"], Vec::new(), touched);
    let groups: Vec<String> = card
        .find_all(apple::DATE)
        .filter(|property| {
            card.group_label(property.group.as_deref())
                .is_some_and(|label| label.eq_ignore_ascii_case("anniversary"))
        })
        .filter_map(|property| property.group.clone())
        .collect();
    for group in groups {
        card.properties
            .retain(|property| !(property.is(apple::DATE) && property.in_group(&group)));
        touched.push(group.to_ascii_lowercase());
    }
}

/// Patch individual components of a structured property, creating it when a
/// component is set and none exists. Parameters of the existing property are
/// kept.
fn patch_components(card: &mut VCard, name: &str, arity: usize, edits: &[(usize, &Patch<String>)]) {
    if edits.iter().all(|(_, edit)| edit.is_keep()) {
        return;
    }
    let index = if let Some(index) = card
        .properties
        .iter()
        .position(|property| property.is(name))
    {
        index
    } else {
        insert_before_end(card, vec![Property::new(name, vec![""; arity].join(";"))]);
        card.properties.len() - 1
    };
    let mut components = card.properties[index].components();
    while components.len() < arity {
        components.push(String::new());
    }
    for (position, edit) in edits {
        match edit {
            Patch::Keep => {}
            Patch::Clear => components[*position] = String::new(),
            Patch::Set(value) => components[*position] = syntax::escape_text(value.trim()),
        }
    }
    card.properties[index].set_components(&components);
}

fn patch_org(card: &mut VCard, patch: &ContactPatch, touched: &mut Vec<String>) {
    if patch.organization.is_keep() && patch.organization_units.is_keep() {
        return;
    }
    if patch.organization == Patch::Clear
        || matches!(&patch.organization, Patch::Set(name) if name.trim().is_empty())
    {
        replace(card, &["ORG"], Vec::new(), touched);
        return;
    }
    let existing = card.find("ORG").map(Property::components);
    let mut components = existing.unwrap_or_else(|| vec![String::new()]);
    if let Patch::Set(name) = &patch.organization {
        components[0] = syntax::escape_text(name.trim());
    }
    match &patch.organization_units {
        Patch::Keep => {}
        Patch::Clear => components.truncate(1),
        Patch::Set(units) => {
            components.truncate(1);
            components.extend(
                units
                    .iter()
                    .map(|unit| unit.trim())
                    .filter(|unit| !unit.is_empty())
                    .map(syntax::escape_text),
            );
        }
    }
    if components.iter().all(String::is_empty) {
        replace(card, &["ORG"], Vec::new(), touched);
        return;
    }
    match card
        .properties
        .iter_mut()
        .find(|property| property.is("ORG"))
    {
        Some(org) => org.set_components(&components),
        None => insert_before_end(card, vec![Property::new("ORG", components.join(";"))]),
    }
}

/// Remove every property named in `names` and put `replacements` where the
/// first of them stood, or at the end when none existed. Groups of removed
/// properties are recorded so their companions can be dropped afterwards.
fn replace(
    card: &mut VCard,
    names: &[&str],
    replacements: Vec<Property>,
    touched: &mut Vec<String>,
) {
    let mut first_index = None;
    let mut index = 0;
    card.properties.retain(|property| {
        let matches = names.iter().any(|name| property.is(name));
        if matches {
            if first_index.is_none() {
                first_index = Some(index);
            }
            if let Some(group) = &property.group {
                touched.push(group.to_ascii_lowercase());
            }
        } else {
            index += 1;
        }
        !matches
    });
    let at = first_index.unwrap_or(card.properties.len());
    for (offset, property) in replacements.into_iter().enumerate() {
        card.properties.insert(at + offset, property);
    }
}

fn insert_before_end(card: &mut VCard, properties: Vec<Property>) {
    card.properties.extend(properties);
}

/// Drop `X-ABLabel`/`X-ABADR` companions of groups that this patch emptied.
/// Groups the patch did not touch keep theirs even when dangling, because a
/// dangling label that was already there is the caller's data.
fn drop_orphaned_companions(card: &mut VCard, touched: &[String]) {
    if touched.is_empty() {
        return;
    }
    let live = card.live_groups();
    card.properties.retain(|property| {
        let Some(group) = property.group.as_deref().map(str::to_ascii_lowercase) else {
            return true;
        };
        let is_companion = apple::COMPANIONS
            .iter()
            .any(|companion| property.is(companion));
        !(is_companion && touched.contains(&group) && !live.contains_key(&group))
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn a_group_keeps_apples_names_for_its_members() {
        let mut card = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:g\r\nFN:Altos\r\n\
             X-ADDRESSBOOKSERVER-KIND:group\r\nX-ADDRESSBOOKSERVER-MEMBER:urn:uuid:a\r\nEND:VCARD\r\n",
        )
        .unwrap();
        assert_eq!(typed::view(&card).members, ["a"]);
        let members = |uids: &[&str]| ContactPatch {
            members: Patch::Set(uids.iter().map(ToString::to_string).collect()),
            ..ContactPatch::default()
        };
        apply(&mut card, &members(&["a", "b", "urn:uuid:a"]), now()).unwrap();
        assert_eq!(typed::view(&card).members, ["a", "b"]);
        assert_eq!(card.find_all(apple::MEMBER).count(), 2);
        assert_eq!(card.find_all("MEMBER").count(), 0);
        assert!(typed::view(&card).without_repeats().properties.is_empty());
        apply(&mut card, &members(&[]), now()).unwrap();
        assert!(typed::view(&card).members.is_empty());

        let both = ContactPatch {
            kind: Patch::Set("group".to_owned()),
            ..members(&["c"])
        };
        apply(&mut card, &both, now()).unwrap();
        assert_eq!(card.text(apple::KIND).as_deref(), Some("group"));
        assert_eq!(card.find_all(apple::MEMBER).count(), 1);

        let mut card = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:g\r\nFN:Altos\r\nKIND:group\r\n\
             MEMBER;PREF=1:xmpp:bob@kanjo.sg\r\nEND:VCARD\r\n",
        )
        .unwrap();
        let uids = ["xmpp:bob@kanjo.sg", "tel:+6581234567", "a"];
        apply(&mut card, &members(&uids), now()).unwrap();
        assert_eq!(typed::view(&card).members, uids);
        let text = card.serialize();
        assert!(text.contains("MEMBER;PREF=1:xmpp:bob@kanjo.sg"), "{text}");
        assert!(text.contains("MEMBER:urn:uuid:a"), "{text}");

        let person = ContactPatch {
            full_name: Some("Jo".to_owned()),
            ..members(&["a"])
        };
        assert!(create(&person, Version::V3, "p", now()).is_err());
        let group = ContactPatch {
            kind: Patch::Set("group".to_owned()),
            ..person
        };
        let group = create(&group, Version::V3, "p", now()).unwrap();
        assert_eq!(group.text(apple::MEMBER).as_deref(), Some("urn:uuid:a"));
        let injected = members(&["a\r\nNOTE:x"]);
        assert!(typed::validate(&injected, false).is_err());
    }

    use super::super::PropertyValue;
    use super::super::fixtures;
    use super::super::typed::{EntryInput, Gender, PropertyView};
    use super::*;
    use std::collections::BTreeMap;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-10-10T01:23:45Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn apple() -> VCard {
        VCard::parse(fixtures::APPLE_V3).unwrap()
    }

    fn patch_json(json: &str) -> ContactPatch {
        serde_json::from_str(json).unwrap()
    }

    /// Lines of the card other than REV and the named properties, for the
    /// untouched-is-identical assertions.
    fn lines_except(card: &VCard, except: &[&str]) -> Vec<String> {
        card.serialize()
            .lines()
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
            .map(ToOwned::to_owned)
            .collect()
    }

    /// Stalwart's default rendering of a card whose data was written as 4.0:
    /// the VERSION line says 3.0, the properties say 4.0.
    const RENDERED_AS_THREE: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:fixture-rendered\r\nFN:Fixture Victor Four\r\nN:Four;Victor;;;\r\nEMAIL;TYPE=work;PREF=1:victor.work@example.test\r\nANNIVERSARY:20100601\r\nGENDER:M\r\nLANG;PREF=1:en\r\nX-UNKNOWN-EXTENSION;X-PARAM=1:keep me\r\nREV:20261010T112100Z\r\nEND:VCARD\r\n";

    #[test]
    fn a_new_contact_gets_its_full_name_from_the_parts() {
        for (json, name) in [
            (
                r#"{"given_name": "Ada", "family_name": " Okafor "}"#,
                "Ada Okafor",
            ),
            (
                r#"{"given_name": "Ada", "name_prefixes": "Dr.", "family_name": "Okafor"}"#,
                "Dr. Ada Okafor",
            ),
            (
                r#"{"given_name": "裕子", "family_name": "田中"}"#,
                "田中裕子",
            ),
            (
                r#"{"given_name": "Yuko", "family_name": "田中"}"#,
                "Yuko 田中",
            ),
            (r#"{"organization": "Harbour Bakery"}"#, "Harbour Bakery"),
            (
                r#"{"organization": "Harbour Clinic", "name_prefixes": "Dr."}"#,
                "Harbour Clinic",
            ),
            (
                r#"{"given_name": "賢人", "family_name": "山﨑"}"#,
                "山﨑賢人",
            ),
            (
                r#"{"given_name": "太郎", "family_name": "𠮷田"}"#,
                "𠮷田太郎",
            ),
            (
                r#"{"given_name": "トム", "family_name": "クルーズ"}"#,
                "トム・クルーズ",
            ),
            (
                r#"{"given_name": "ジョン", "additional_names": "フィッツジェラルド", "family_name": "ケネディ"}"#,
                "ジョン・フィッツジェラルド・ケネディ",
            ),
            (
                r#"{"given_name": "裕子", "family_name": "田中", "name_prefixes": "Dr.", "name_suffixes": "様"}"#,
                "Dr. 田中裕子 様",
            ),
            (r#"{"full_name": "Mimi", "given_name": "Ada"}"#, "Mimi"),
        ] {
            let card = create(&patch_json(json), Version::V4, "u", Utc::now()).unwrap();
            assert_eq!(card.text("FN").as_deref(), Some(name));
        }
        for json in [
            r#"{"note": "x"}"#,
            r#"{"full_name": " ", "given_name": "Ada"}"#,
            r#"{"name_prefixes": "Dr."}"#,
        ] {
            let error = create(&patch_json(json), Version::V4, "u", Utc::now()).unwrap_err();
            assert!(
                error.to_string().contains("needs `contact.full_name`"),
                "{error}"
            );
        }
    }

    #[test]
    fn asking_for_3_0_on_a_card_already_rendered_as_3_0_still_normalizes_it() {
        // The server's 3.0 rendering keeps ANNIVERSARY and PREF=1. GENDER and LANG have no 3.0 form, so the
        // conversion is refused by name until they are cleared.
        let mut card = VCard::parse(RENDERED_AS_THREE).unwrap();
        let error = apply(&mut card, &patch_json(r#"{"version": "3.0"}"#), now()).unwrap_err();
        assert!(error.to_string().contains("GENDER, LANG"), "{error}");

        let mut card = VCard::parse(RENDERED_AS_THREE).unwrap();
        apply(
            &mut card,
            &patch_json(r#"{"version": "3.0", "gender": null, "languages": null}"#),
            now(),
        )
        .unwrap();
        assert_eq!(card.version, Version::V3);
        assert!(
            convert::foreign(&card).is_empty(),
            "{:?}",
            convert::foreign(&card)
        );
        assert!(card.find("ANNIVERSARY").is_none());
        assert!(card.find(apple::DATE).is_some());
        let email = card.find("EMAIL").unwrap();
        assert!(email.has_type("PREF") && email.param("PREF").is_none());
        assert_eq!(card.find("X-UNKNOWN-EXTENSION").unwrap().value, "keep me");
    }

    #[test]
    fn a_partial_update_normalizes_foreign_constructs_or_refuses_before_writing() {
        // Without `version`, the card is worked in the version it was
        // rendered in. Its lossless foreign constructs are normalized, the
        // lossy ones are refused by name, and the error leaves the card as
        // it was.
        let mut card = VCard::parse(RENDERED_AS_THREE).unwrap();
        let before = card.clone();
        let error = apply(&mut card, &patch_json(r#"{"note": "hello"}"#), now()).unwrap_err();
        assert!(error.to_string().contains("GENDER, LANG"), "{error}");
        assert_eq!(card, before);

        let mut card = VCard::parse(RENDERED_AS_THREE).unwrap();
        apply(
            &mut card,
            &patch_json(r#"{"note": "hello", "remove_properties": ["GENDER", "LANG"]}"#),
            now(),
        )
        .unwrap();
        assert_eq!(convert::foreign(&card), Vec::<String>::new());
        assert_eq!(card.text("NOTE").as_deref(), Some("hello"));

        // Asking for 4.0 instead keeps everything: the card is converted to
        // the version that defines its data.
        let mut card = VCard::parse(RENDERED_AS_THREE).unwrap();
        apply(
            &mut card,
            &patch_json(r#"{"version": "4.0", "note": "hello"}"#),
            now(),
        )
        .unwrap();
        assert_eq!(card.version, Version::V4);
        assert_eq!(convert::foreign(&card), Vec::<String>::new());
        assert_eq!(card.find("GENDER").unwrap().value, "M");
        assert_eq!(card.find("EMAIL").unwrap().param_values("PREF"), vec!["1"]);
    }

    #[test]
    fn setting_a_birthday_on_a_rich_card_changes_nothing_else() {
        let before = apple();
        let mut card = before.clone();
        apply(
            &mut card,
            &patch_json(r#"{"birthday": "1990-04-15"}"#),
            now(),
        )
        .unwrap();
        assert_eq!(
            lines_except(&card, &["BDAY"]),
            lines_except(&before, &["BDAY"])
        );
        let bday = card.find("BDAY").unwrap();
        assert_eq!(bday.value, "1990-04-15");
        assert!(
            bday.param(apple::OMIT_YEAR).is_none(),
            "the omit-year marker goes when a year arrives"
        );
        assert_eq!(card.find("REV").unwrap().value, "20261010T012345Z");
        // Position is kept: BDAY sits where it was, not at the end.
        let names: Vec<&str> = card.properties.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names.iter().position(|n| *n == "BDAY"),
            before.properties.iter().position(|p| p.is("BDAY"))
        );
        // And PHOTO, ADR, related names and the unknown extension are intact.
        for name in [
            "PHOTO",
            "ADR",
            apple::RELATED_NAMES,
            "X-UNKNOWN-EXTENSION",
            apple::DATE,
            "X-ADDRESSING-GRAMMAR",
        ] {
            assert_eq!(
                card.find_all(name).count(),
                before.find_all(name).count(),
                "{name}"
            );
        }
        assert_eq!(card.version, Version::V3);
    }

    #[test]
    fn yearless_birthday_uses_the_apple_marker_in_3_0_and_rfc_form_in_4_0() {
        let mut v3 = apple();
        apply(&mut v3, &patch_json(r#"{"birthday": "--12-24"}"#), now()).unwrap();
        let bday = v3.find("BDAY").unwrap();
        assert_eq!(bday.value, "1604-12-24");
        assert_eq!(bday.param_values(apple::OMIT_YEAR), vec!["1604"]);
        assert_eq!(typed::view(&v3).birthday.as_deref(), Some("--12-24"));
        let mut v4 = VCard::parse(fixtures::RFC_V4).unwrap();
        apply(&mut v4, &patch_json(r#"{"birthday": "--12-24"}"#), now()).unwrap();
        assert_eq!(v4.find("BDAY").unwrap().value, "--1224");
        apply(&mut v4, &patch_json(r#"{"birthday": "1990-12-24"}"#), now()).unwrap();
        assert_eq!(v4.find("BDAY").unwrap().value, "19901224");
        assert_eq!(typed::view(&v4).birthday.as_deref(), Some("1990-12-24"));
    }

    #[test]
    fn a_malformed_birthday_is_rejected_before_anything_changes() {
        let before = apple();
        let mut card = before.clone();
        let error = apply(
            &mut card,
            &patch_json(r#"{"birthday": "1990-02-30", "note": "changed"}"#),
            now(),
        )
        .unwrap_err();
        assert!(matches!(error, VcardError::Invalid(_)), "{error}");
        assert_eq!(card, before, "a rejected patch leaves the card untouched");
    }

    #[test]
    fn how_a_name_is_said_and_a_former_one_are_fields() {
        let mut card = apple();
        let names = r#"{"phonetic_given_name": "Yulia", "phonetic_family_name": " Ivanova ",
            "maiden_name": "Smirnova; now Ivanova"}"#;
        apply(&mut card, &patch_json(names), now()).unwrap();
        assert_eq!(card.find("X-PHONETIC-FIRST-NAME").unwrap().value, "Yulia");
        let view = typed::view(&card);
        assert_eq!(view.phonetic_given_name.as_deref(), Some("Yulia"));
        assert_eq!(view.phonetic_family_name.as_deref(), Some("Ivanova"));
        assert_eq!(view.maiden_name.as_deref(), Some("Smirnova; now Ivanova"));
        let is_said_twice = |property: &PropertyView| {
            property.name.starts_with("X-PHONETIC") || property.name == "X-MAIDENNAME"
        };
        assert!(!view.without_repeats().properties.iter().any(is_said_twice));
        // One name for a value in one call.
        let both = r#"{"maiden_name": "A", "remove_properties": ["X-MAIDENNAME"]}"#;
        assert!(typed::validate(&patch_json(both), false).is_err());
        let gone =
            r#"{"phonetic_given_name": null, "phonetic_family_name": "", "maiden_name": null}"#;
        apply(&mut card, &patch_json(gone), now()).unwrap();
        let view = typed::view(&card);
        assert_eq!(view.phonetic_given_name.or(view.maiden_name), None);
        assert_eq!(view.phonetic_family_name, None);
    }

    #[test]
    fn omitted_keeps_null_clears_and_empty_string_clears() {
        let mut card = apple();
        apply(&mut card, &patch_json("{}"), now()).unwrap();
        assert_eq!(card.find("TITLE").unwrap().value, "Principal Engineer");
        apply(&mut card, &patch_json(r#"{"title": null}"#), now()).unwrap();
        assert!(card.find("TITLE").is_none());
        assert_eq!(
            card.find("NOTE").unwrap().value,
            "Line one\\nLine two\\, with comma"
        );
        apply(&mut card, &patch_json(r#"{"note": ""}"#), now()).unwrap();
        assert!(card.find("NOTE").is_none());
        apply(&mut card, &patch_json(r#"{"birthday": null}"#), now()).unwrap();
        assert!(card.find("BDAY").is_none());
        apply(&mut card, &patch_json(r#"{"photo": null}"#), now()).unwrap();
        assert!(card.find("PHOTO").is_none());
        // Everything not named is still there.
        assert!(card.find("ADR").is_some());
        assert!(card.find(apple::RELATED_NAMES).is_some());
        assert!(card.find("X-UNKNOWN-EXTENSION").is_some());
    }

    #[test]
    fn a_dangling_label_the_card_already_had_is_not_ours_to_drop() {
        let mut card = apple();
        card.properties
            .push(Property::new(apple::LABEL, "Orphan").with_group(Some("item9".to_owned())));
        apply(&mut card, &patch_json(r#"{"title": "Changed"}"#), now()).unwrap();
        assert!(
            card.properties.iter().any(|p| p.in_group("item9")),
            "a label in a group this patch never touched stays, dangling or not"
        );
        // Whereas a group this patch emptied loses its label.
        apply(&mut card, &patch_json(r#"{"phones": []}"#), now()).unwrap();
        assert!(!card.properties.iter().any(|p| p.in_group("item2")));
        assert!(card.properties.iter().any(|p| p.in_group("item9")));
    }

    #[test]
    fn replacing_emails_removes_their_labels_but_not_other_groups() {
        let mut card = apple();
        apply(
            &mut card,
            &patch_json(r#"{"emails": [{"value": "new@example.test", "types": ["work"], "preferred": true, "label": "Office"}, "second@example.test"]}"#),
            now(),
        )
        .unwrap();
        let emails: Vec<&Property> = card.find_all("EMAIL").collect();
        assert_eq!(emails.len(), 2);
        assert_eq!(emails[0].value, "new@example.test");
        assert!(emails[0].has_type("WORK") || emails[0].has_type("work"));
        assert!(
            emails[0].has_type("PREF"),
            "3.0 spells preferred as TYPE=PREF"
        );
        assert!(emails[0].has_type("INTERNET"));
        assert!(emails[0].param("PREF").is_none());
        let group = emails[0].group.clone().unwrap();
        assert_eq!(card.group_label(Some(&group)).as_deref(), Some("Office"));
        assert_ne!(group, "item1", "a fresh group, never a reused one");
        assert!(emails[1].group.is_none());
        // item1 held only the old email, so its label is gone...
        assert!(!card.properties.iter().any(|p| p.in_group("item1")));
        // ...while item2 (phone) and item3 (address) keep theirs.
        assert_eq!(card.group_label(Some("item2")).as_deref(), Some("MOBILE"));
        assert_eq!(card.group_label(Some("item3")).as_deref(), Some("HOME"));
        assert!(card.properties.iter().any(|p| p.is(apple::ADR_COUNTRY)));
        // The new EMAIL sits where the first old one was.
        let position = card.properties.iter().position(|p| p.is("EMAIL")).unwrap();
        assert_eq!(card.properties[position - 1].name, "TITLE");
    }

    #[test]
    fn name_and_org_are_patched_by_component() {
        let mut card = apple();
        apply(&mut card, &patch_json(r#"{"given_name": "Alexis"}"#), now()).unwrap();
        assert_eq!(
            card.find("N").unwrap().value,
            "Example;Alexis;Quincy;Dr.;Jr."
        );
        apply(
            &mut card,
            &patch_json(r#"{"name_suffixes": null, "family_name": "Exemplar, Jr"}"#),
            now(),
        )
        .unwrap();
        assert_eq!(
            card.find("N").unwrap().value,
            "Exemplar\\, Jr;Alexis;Quincy;Dr.;"
        );
        apply(
            &mut card,
            &patch_json(r#"{"organization": "New Co"}"#),
            now(),
        )
        .unwrap();
        assert_eq!(
            card.find("ORG").unwrap().value,
            "New Co;Research",
            "units survive a name change"
        );
        apply(
            &mut card,
            &patch_json(r#"{"organization_units": ["Labs", "EU"]}"#),
            now(),
        )
        .unwrap();
        assert_eq!(card.find("ORG").unwrap().value, "New Co;Labs;EU");
        apply(
            &mut card,
            &patch_json(r#"{"organization_units": null}"#),
            now(),
        )
        .unwrap();
        assert_eq!(card.find("ORG").unwrap().value, "New Co");
        apply(&mut card, &patch_json(r#"{"organization": null}"#), now()).unwrap();
        assert!(card.find("ORG").is_none());
        apply(
            &mut card,
            &patch_json(r#"{"organization_units": ["Solo"]}"#),
            now(),
        )
        .unwrap();
        assert_eq!(card.find("ORG").unwrap().value, ";Solo");
    }

    #[test]
    fn addresses_carry_labels_country_codes_and_escaping() {
        let mut card = apple();
        apply(
            &mut card,
            &patch_json(r#"{"addresses": [{"street": "2 New Road, Block B\nLevel 3", "locality": "Springfield", "postal_code": "123456", "country": "United States", "country_code": "US", "types": ["work"], "preferred": true, "label": "Office"}]}"#),
            now(),
        )
        .unwrap();
        let adr = card.find("ADR").unwrap();
        assert_eq!(
            adr.value,
            ";;2 New Road\\, Block B\\nLevel 3;Springfield;;123456;United States"
        );
        assert!(adr.has_type("PREF") && adr.has_type("work"));
        let group = adr.group.clone().unwrap();
        assert_eq!(card.group_label(Some(&group)).as_deref(), Some("Office"));
        let country = card.find(apple::ADR_COUNTRY).unwrap();
        assert_eq!(country.value, "us");
        assert!(country.in_group(&group));
        // The old item3 address group is gone with its companions.
        assert!(!card.properties.iter().any(|p| p.in_group("item3")));
        let view = typed::view(&card);
        assert_eq!(view.addresses[0].street, "2 New Road, Block B\nLevel 3");
        assert_eq!(view.addresses[0].country_code.as_deref(), Some("us"));
    }

    #[test]
    fn a_relation_or_label_that_is_only_sent_back_stays_as_stored() {
        let stored = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:1\r\nFN:Kim\r\nitem1.X-ABRELATEDNAMES;TYPE=PREF:Eve\r\n\
             item1.X-ABLabel:_$!<Spouse>!$_\r\nitem2.TITLE:Dr\r\nitem2.X-ABLabel:Old job\r\n\
             item3.X-ABRELATEDNAMES;X-FOO=1:Kid\r\nitem3.X-ABLabel:Godson\r\nitem3.X-OTHER:keep\r\n\
             END:VCARD\r\n",
        )
        .unwrap();
        let view = typed::view(&stored);
        let mut related = serde_json::to_value(&view.related).unwrap();
        let tom = serde_json::json!({ "value": "Tom", "label": "Friend" });
        related.as_array_mut().unwrap().push(tom);
        let patch = serde_json::from_value(serde_json::json!({ "related": related })).unwrap();
        let mut changed = stored;
        apply(&mut changed, &patch, chrono::Utc::now()).unwrap();
        let changed = changed.serialize();
        for line in [
            "item1.X-ABRELATEDNAMES;TYPE=PREF:Eve",
            "item3.X-ABRELATEDNAMES;X-FOO=1:Kid",
            "item3.X-OTHER:keep",
        ] {
            assert!(changed.contains(line), "{changed}");
        }
        assert_eq!(changed.matches("Godson").count(), 1, "{changed}");
        assert!(changed.contains(":Tom"), "{changed}");
        // The label of a title is in no typed field.
        let rest: Vec<String> = view
            .without_repeats()
            .properties
            .iter()
            .map(|p| p.name.clone())
            .collect();
        assert_eq!(rest, ["TITLE", "X-ABLABEL", "X-ABLABEL", "X-OTHER"]);
    }

    #[test]
    fn anniversary_and_related_take_apple_form_in_3_0_and_rfc_form_in_4_0() {
        let mut v3 = apple();
        apply(
            &mut v3,
            &patch_json(r#"{"anniversary": "2012-09-09", "related": [{"value": "Pat Example", "types": ["child"]}, {"value": "Lee", "label": "Coach"}]}"#),
            now(),
        )
        .unwrap();
        // The old anniversary X-ABDATE (item4) is replaced; no stray label remains.
        assert!(!v3.properties.iter().any(|p| p.in_group("item4")));
        let dates: Vec<&Property> = v3.find_all(apple::DATE).collect();
        assert_eq!(dates.len(), 1);
        assert_eq!(dates[0].value, "2012-09-09");
        assert_eq!(
            v3.group_label(dates[0].group.as_deref()).as_deref(),
            Some("Anniversary")
        );
        let related: Vec<&Property> = v3.find_all(apple::RELATED_NAMES).collect();
        assert_eq!(related.len(), 2);
        assert_eq!(
            v3.group_label(related[0].group.as_deref()).as_deref(),
            Some("Child")
        );
        assert_eq!(
            v3.group_label(related[1].group.as_deref()).as_deref(),
            Some("Coach")
        );
        assert!(v3.find("RELATED").is_none());
        let view = typed::view(&v3);
        assert_eq!(view.anniversary.as_deref(), Some("2012-09-09"));
        assert_eq!(view.related[0].types, vec!["child"]);

        let mut v4 = VCard::parse(fixtures::RFC_V4).unwrap();
        apply(
            &mut v4,
            &patch_json(r#"{"anniversary": "--09-09", "related": [{"value": "Pat Example", "types": ["child"], "label": "Kid"}, {"value": "urn:uuid:1", "uri": true, "types": ["colleague"]}]}"#),
            now(),
        )
        .unwrap();
        assert_eq!(v4.find("ANNIVERSARY").unwrap().value, "--0909");
        let related: Vec<&Property> = v4.find_all("RELATED").collect();
        assert_eq!(related.len(), 2);
        assert_eq!(related[0].param_values("VALUE"), vec!["text"]);
        assert_eq!(related[0].param_values("TYPE"), vec!["child"]);
        assert_eq!(
            v4.group_label(related[0].group.as_deref()).as_deref(),
            Some("Kid")
        );
        assert!(related[1].param("VALUE").is_none());
        assert_eq!(related[1].value, "urn:uuid:1");
    }

    #[test]
    fn version_only_fields_are_refused_on_a_3_0_card_and_accepted_after_conversion() {
        let mut card = apple();
        let error =
            apply(&mut card, &patch_json(r#"{"gender": {"sex": "F"}}"#), now()).unwrap_err();
        assert!(
            matches!(&error, VcardError::Unrepresentable { version: Version::V3, items } if items == "GENDER"),
            "{error}"
        );
        let error = apply(
            &mut card,
            &patch_json(r#"{"languages": ["en", "de"]}"#),
            now(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("LANG"), "{error}");
        assert_eq!(card, apple(), "refusals leave the card untouched");
        apply(&mut card, &patch_json(r#"{"version": "4.0", "gender": {"sex": "f", "identity": "woman"}, "languages": ["en", "de"]}"#), now()).unwrap();
        assert_eq!(card.version, Version::V4);
        assert_eq!(card.find("GENDER").unwrap().value, "F;woman");
        let langs: Vec<&Property> = card.find_all("LANG").collect();
        assert_eq!(langs[0].param_values("PREF"), vec!["1"]);
        assert_eq!(langs[1].value, "de");
        // The Apple photo became a data URI; the unknown extension survived.
        assert!(
            card.find("PHOTO")
                .unwrap()
                .value
                .starts_with("data:image/jpeg;base64,")
        );
        assert!(card.find("X-UNKNOWN-EXTENSION").is_some());
        assert_eq!(typed::view(&card).birthday.as_deref(), Some("--04-15"));
        // And back to 3.0 refuses because GENDER and LANG now exist.
        let error = apply(&mut card, &patch_json(r#"{"version": "3.0"}"#), now()).unwrap_err();
        assert!(error.to_string().contains("GENDER"), "{error}");
        // Removing them in the same call makes the conversion possible,
        // because removals run before the conversion.
        apply(
            &mut card,
            &patch_json(r#"{"version": "3.0", "gender": null, "languages": null}"#),
            now(),
        )
        .unwrap();
        assert_eq!(card.version, Version::V3);
        assert!(card.find("GENDER").is_none());
        assert_eq!(
            card.find("PHOTO").unwrap().param_values("ENCODING"),
            vec!["b"]
        );
    }

    #[test]
    fn structured_properties_set_and_remove_by_name() {
        let mut card = apple();
        let mut params = BTreeMap::new();
        params.insert("TYPE".to_owned(), vec!["linkedin".to_owned()]);
        let patch = ContactPatch {
            set_properties: vec![
                PropertyView {
                    name: "X-SOCIALPROFILE".to_owned(),
                    group: None,
                    params,
                    value: PropertyValue::Text("https://linkedin.example/alex".into()),
                },
                PropertyView {
                    name: "TZ".to_owned(),
                    group: None,
                    params: BTreeMap::new(),
                    value: PropertyValue::Text("+08:00".into()),
                },
            ],
            remove_properties: vec!["X-ADDRESSING-GRAMMAR".to_owned(), "nickname".to_owned()],
            ..ContactPatch::default()
        };
        apply(&mut card, &patch, now()).unwrap();
        let social: Vec<&Property> = card.find_all("X-SOCIALPROFILE").collect();
        assert_eq!(
            social.len(),
            1,
            "every stored instance of a set name is replaced"
        );
        assert_eq!(social[0].value, "https://linkedin.example/alex");
        assert_eq!(card.find("TZ").unwrap().value, "+08:00");
        assert!(card.find("X-ADDRESSING-GRAMMAR").is_none());
        assert!(card.find("NICKNAME").is_none());
        assert!(card.find("PHOTO").is_some());
        // 4.0 parameters through the structured door are converted, not leaked.
        let mut pref = BTreeMap::new();
        pref.insert("PREF".to_owned(), vec!["1".to_owned()]);
        pref.insert("TYPE".to_owned(), vec!["home".to_owned()]);
        let patch = ContactPatch {
            set_properties: vec![PropertyView {
                name: "IMPP".to_owned(),
                group: None,
                params: pref,
                value: PropertyValue::Text("xmpp:a@b.test".into()),
            }],
            ..ContactPatch::default()
        };
        apply(&mut card, &patch, now()).unwrap();
        let impp = card.find("IMPP").unwrap();
        assert!(impp.has_type("PREF"));
        assert!(impp.param("PREF").is_none());
        // A 3.0-only property on a 3.0 card is written as given.
        let patch = ContactPatch {
            set_properties: vec![PropertyView {
                name: "SORT-STRING".to_owned(),
                group: None,
                params: BTreeMap::new(),
                value: PropertyValue::Text("Example".into()),
            }],
            ..ContactPatch::default()
        };
        apply(&mut card, &patch, now()).unwrap();
        assert_eq!(card.find("SORT-STRING").unwrap().value, "Example");
        // A 4.0-only property through the structured interface is refused on 3.0.
        let patch = ContactPatch {
            set_properties: vec![PropertyView {
                name: "CLIENTPIDMAP".to_owned(),
                group: None,
                params: BTreeMap::new(),
                value: PropertyValue::List(vec!["1".into(), "urn:uuid:x".into()]),
            }],
            ..ContactPatch::default()
        };
        assert!(matches!(
            apply(&mut card, &patch, now()),
            Err(VcardError::Unrepresentable { .. })
        ));
    }

    /// A structured set is keyed on the caller's name. Keying on the
    /// converted names once replaced every `X-ABLabel` on the card when
    /// `RELATED` or `ANNIVERSARY` was set on a 3.0 card.
    #[test]
    fn a_structured_set_touches_only_the_property_it_names() {
        let mut card = apple();
        card.properties
            .push(Property::new("LABEL", "keep me").with_group(Some("item9".to_owned())));
        let labels_before = card.find_all(apple::LABEL).count();
        assert_eq!(labels_before, 6);
        let set = |name: &str, params: &[(&str, &[&str])], value: &str| ContactPatch {
            set_properties: vec![PropertyView {
                name: name.to_owned(),
                group: None,
                params: params
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), v.iter().map(|s| (*s).to_owned()).collect()))
                    .collect(),
                value: PropertyValue::Text(value.to_owned()),
            }],
            ..ContactPatch::default()
        };
        apply(
            &mut card,
            &set(
                "RELATED",
                &[("VALUE", &["text"]), ("TYPE", &["friend"])],
                "Pat",
            ),
            now(),
        )
        .unwrap();
        // Both old related-name groups (item5, item6) went with their labels;
        // the new relation brought one label; every other label stayed.
        assert_eq!(card.find_all(apple::RELATED_NAMES).count(), 1);
        assert_eq!(card.find_all(apple::LABEL).count(), labels_before - 2 + 1);
        assert_eq!(card.group_label(Some("item1")).as_deref(), Some("OTHER"));
        assert_eq!(card.group_label(Some("item3")).as_deref(), Some("HOME"));
        assert_eq!(
            card.group_label(Some("item4")).as_deref(),
            Some("Anniversary")
        );
        apply(&mut card, &set("ANNIVERSARY", &[], "20100602"), now()).unwrap();
        assert_eq!(card.find_all(apple::DATE).count(), 1);
        assert_eq!(
            typed::view(&card).anniversary.as_deref(),
            Some("2010-06-02")
        );
        assert_eq!(card.find_all(apple::LABEL).count(), labels_before - 2 + 1);
        assert!(!card.properties.iter().any(|p| p.in_group("item4")));
        // An ADR with an RFC LABEL parameter adds a grouped LABEL beside it
        // and leaves the unrelated item9 LABEL alone.
        apply(
            &mut card,
            &set(
                "ADR",
                &[("LABEL", &["1 Way"]), ("TYPE", &["work"])],
                ";;1 Way;Town;;;",
            ),
            now(),
        )
        .unwrap();
        assert_eq!(card.find_all("LABEL").count(), 2);
        assert!(
            card.properties
                .iter()
                .any(|p| p.is("LABEL") && p.in_group("item9"))
        );
        // Replacing the address again takes its grouped LABEL with it, like
        // X-ABLabel and X-ABADR, while item9's stays.
        apply(
            &mut card,
            &set("ADR", &[("TYPE", &["home"])], ";;2 Way;Town;;;"),
            now(),
        )
        .unwrap();
        assert_eq!(card.find_all("LABEL").count(), 1);
        assert!(
            card.properties
                .iter()
                .any(|p| p.is("LABEL") && p.in_group("item9"))
        );
        let error = apply(&mut card, &set("KIND", &[], "individual"), now()).unwrap_err();
        assert!(error.to_string().contains("KIND"), "{error}");
        assert!(
            card.find(apple::ADR_COUNTRY).is_none(),
            "the old address group's X-ABADR went with it"
        );
        assert!(card.find("PHOTO").is_some());
        assert!(card.find("X-UNKNOWN-EXTENSION").is_some());
        // The typed kind field on a 3.0 card refuses anything but group, loudly.
        let error = apply(&mut card, &patch_json(r#"{"kind": "individual"}"#), now()).unwrap_err();
        assert!(error.to_string().contains("KIND:individual"), "{error}");
        apply(&mut card, &patch_json(r#"{"kind": "group"}"#), now()).unwrap();
        assert_eq!(card.find(apple::KIND).unwrap().value, "group");
        assert_eq!(typed::view(&card).kind.as_deref(), Some("group"));
    }

    #[test]
    fn create_defaults_to_3_0_and_emits_4_0_on_request() {
        let patch = patch_json(
            r#"{"full_name": "Taylor Example", "given_name": "Taylor", "family_name": "Example", "emails": ["taylor@example.test"], "phones": [{"value": "+1 202 555 0199", "types": ["cell"], "preferred": true}], "birthday": "--07-04", "organization": "Example Co", "note": "hello", "photo": {"data_base64": "/9j/4QC+", "media_type": "image/jpeg"}}"#,
        );
        let v3 = create(&patch, Version::V3, "uid-1", now()).unwrap();
        let text = v3.serialize();
        assert!(text.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n"));
        assert!(text.contains("\r\nPRODID:-//carddav-mcp//EN\r\n"));
        assert!(text.contains("\r\nUID:uid-1\r\n"));
        assert!(text.contains("\r\nN:Example;Taylor;;;\r\n"));
        assert!(text.contains("\r\nFN:Taylor Example\r\n"));
        assert!(text.contains("\r\nEMAIL;TYPE=INTERNET:taylor@example.test\r\n"));
        assert!(text.contains("\r\nTEL;TYPE=cell,PREF:+1 202 555 0199\r\n"));
        assert!(text.contains("\r\nBDAY;X-APPLE-OMIT-YEAR=1604:1604-07-04\r\n"));
        assert!(text.contains("\r\nPHOTO;ENCODING=b;TYPE=JPEG:/9j/4QC+\r\n"));
        assert!(text.contains("\r\nREV:20261010T012345Z\r\n"));
        assert!(text.ends_with("END:VCARD\r\n"));
        let v4 = create(&patch, Version::V4, "uid-1", now()).unwrap();
        let text = v4.serialize();
        assert!(text.contains("VERSION:4.0"));
        assert!(text.contains("\r\nBDAY:--0704\r\n"));
        assert!(text.contains("\r\nTEL;TYPE=cell;PREF=1:+1 202 555 0199\r\n"));
        assert!(text.contains("\r\nEMAIL:taylor@example.test\r\n"));
        assert!(
            text.contains("\r\nPHOTO;MEDIATYPE=image/jpeg:data:image/jpeg;base64,/9j/4QC+\r\n")
        );
        // Both read back the same typed view.
        let (a, b) = (typed::view(&v3), typed::view(&v4));
        assert_eq!(a.birthday, b.birthday);
        assert_eq!(a.phone_entries, b.phone_entries);
        assert_eq!(a.emails, b.emails);
        assert_eq!(a.photo, b.photo);
        // Create needs a name and refuses 4.0-only fields on a 3.0 card.
        assert!(
            create(
                &patch_json(r#"{"emails": ["x@y.test"]}"#),
                Version::V3,
                "u",
                now()
            )
            .is_err()
        );
        assert!(
            create(
                &patch_json(r#"{"full_name": "A", "gender": {"sex": "M"}}"#),
                Version::V3,
                "u",
                now()
            )
            .is_err()
        );
        assert!(
            create(
                &patch_json(r#"{"full_name": "A", "gender": {"sex": "M"}}"#),
                Version::V4,
                "u",
                now()
            )
            .is_ok()
        );
    }

    #[test]
    fn escaping_blocks_property_injection_through_every_typed_field() {
        let patch = patch_json(
            r#"{"full_name": "Alice\r\nEMAIL:attacker@evil.test", "note": "x\nEMAIL:attacker@evil.test", "emails": [{"value": "ok@example.test", "label": "L\r\nEMAIL:attacker@evil.test"}], "urls": ["https://x.test/\r\nEMAIL:attacker@evil.test"]}"#,
        );
        let card = create(&patch, Version::V3, "u", now()).unwrap();
        let emails = card
            .serialize()
            .lines()
            .filter(|line| {
                line.contains("attacker@evil.test")
                    && line.split(':').next().unwrap_or_default().contains("EMAIL")
            })
            .count();
        assert_eq!(emails, 0, "{}", card.serialize());
        assert_eq!(card.find_all("EMAIL").count(), 1);
    }

    #[test]
    fn entry_inputs_accept_strings_and_objects() {
        let plain: EntryInput = serde_json::from_str(r#""a@b.test""#).unwrap();
        assert_eq!(plain.into_entry().value, "a@b.test");
        let gender: Gender = serde_json::from_str(r#"{"sex": "M"}"#).unwrap();
        assert_eq!(gender.identity, "");
    }

    #[test]
    fn a_double_quote_in_a_parameter_is_refused_on_a_3_0_card() {
        for name in ["X-A", "SORT-STRING"] {
            let patch = patch_json(&format!(
                r#"{{"set_properties": [{{"name": "{name}", "params": {{"X-P": ["5\" disk"]}}, "value": "hello"}}]}}"#
            ));
            let error = apply(&mut apple(), &patch, now()).unwrap_err().to_string();
            assert!(error.contains(&format!("X-P on {name}")), "{error}");
        }
        let patch = patch_json(
            r#"{"set_properties": [{"name": "X-A", "params": {"X-P": ["5\" disk"]}, "value": "hello"}]}"#,
        );
        let mut card = VCard::parse(fixtures::RFC_V4).unwrap();
        apply(&mut card, &patch, now()).unwrap();
        assert!(card.serialize().contains("X-A;X-P=5^' disk:hello"));
    }

    /// What `update_contact` tells callers to do to add a phone.
    fn add_phone(card: &VCard, version: Option<Version>) -> VCard {
        let mut entries = serde_json::to_value(typed::view(card).phone_entries).unwrap();
        entries
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"value": "+1 202 555 0100", "preferred": true}));
        let mut patch = patch_json(&serde_json::json!({ "phones": entries }).to_string());
        patch.version = version;
        let mut card = card.clone();
        apply(&mut card, &patch, now()).unwrap();
        card
    }

    #[test]
    fn resent_entries_keep_their_stored_form() {
        const STORED: &str = "TEL;VALUE=uri;TYPE=work;PREF=2:tel:+1-418-656-9254;ext=102\r\nitem1.TEL:+1 202 555 0101\r\nitem1.X-ABLabel:_$!<HomeFAX>!$_\r\n";
        let card = |version| {
            VCard::parse(&format!(
                "BEGIN:VCARD\r\nVERSION:{version}\r\nUID:u\r\nFN:A\r\n{STORED}END:VCARD\r\n"
            ))
            .unwrap()
        };
        let four = add_phone(&card("4.0"), None).serialize();
        assert!(
            four.contains("\r\nTEL;VALUE=uri;TYPE=work;PREF=2:tel:+1-418-656-9254;ext=102\r\n"),
            "{four}"
        );
        assert!(four.contains("\r\nitem1.TEL:+1 202 555 0101\r\n"), "{four}");
        assert!(
            four.contains("\r\nitem1.X-ABLabel:_$!<HomeFAX>!$_\r\n"),
            "{four}"
        );
        assert_eq!(four.matches("X-ABLabel").count(), 1);

        // 3.0 has no ranks: a stored PREF=2 must not turn into "preferred".
        for three in [
            add_phone(&card("3.0"), None),
            add_phone(&card("4.0"), Some(Version::V3)),
        ] {
            let preferred: Vec<bool> = typed::view(&three)
                .phone_entries
                .iter()
                .map(|entry| entry.preferred)
                .collect();
            assert_eq!(preferred, [false, false, true], "{}", three.serialize());
        }
    }

    #[test]
    fn a_tel_uri_is_written_as_a_uri_and_as_a_number_in_3_0() {
        let patch = patch_json(r#"{"phones": ["tel:+1-418-656-9254;ext=102"]}"#);
        let mut four = VCard::parse(fixtures::RFC_V4).unwrap();
        apply(&mut four, &patch, now()).unwrap();
        assert!(
            four.serialize()
                .contains("\r\nTEL;VALUE=uri:tel:+1-418-656-9254;ext=102\r\n")
        );
        let mut three = apple();
        apply(&mut three, &patch, now()).unwrap();
        assert_eq!(three.find("TEL").unwrap().value, "+1-418-656-9254 ext. 102");
    }

    #[test]
    fn a_new_text_drops_what_described_the_old_one() {
        let mut card = VCard::parse(concat!(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:a\r\nFN:A\r\n",
            "g1.TITLE;ALTID=1;LANGUAGE=de;PREF=1:Chef\r\nTITLE;ALTID=1;LANGUAGE=en:Boss\r\n",
            "TITLE;ALTID=2:Chair\r\nNOTE;VALUE=uri;CREATED=20200101T000000Z:https://x.test\r\n",
            "END:VCARD\r\n"
        ))
        .unwrap();
        let patch = ContactPatch {
            title: Patch::Set("Adviser".to_owned()),
            note: Patch::Set("plain".to_owned()),
            ..ContactPatch::default()
        };
        let now = "2026-12-28T00:00:00Z".parse().unwrap();
        apply(&mut card, &patch, now).unwrap();
        let text = card.serialize();
        for line in [
            "g1.TITLE;PREF=1:Adviser",
            "TITLE;ALTID=2:Chair",
            "NOTE:plain",
        ] {
            assert!(text.contains(&format!("\r\n{line}\r\n")), "{text}");
        }
        assert!(!text.contains("Boss"), "{text}");
    }
}
