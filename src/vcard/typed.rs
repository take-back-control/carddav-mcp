//! Typed view and typed input for the MCP tools.
//!
//! The view flattens the common properties into named fields and carries every
//! property, lossless, in `properties`. Input mirrors it: a typed field per
//! common property plus a structured property interface for everything else.
//! Each typed field maps to exactly one underlying property so a caller never
//! needs raw lines, and the mapping is listed in [`managed_names`].

use std::collections::{BTreeMap, BTreeSet};

use rmcp::schemars;
use serde::{Deserialize, Serialize};

use super::registry::{self, ValueKind, apple};
use super::{PropertyValue, VCard, VcardError, Version, convert, syntax};
use crate::birthday;
use crate::suspicious::is_suspicious;

pub const MAX_FIELD_BYTES: usize = 4096;
pub const MAX_NOTE_BYTES: usize = 64 * 1024;
pub const MAX_MULTI_VALUES: usize = 64;
pub const MAX_MEMBERS: usize = 2000;
pub const MAX_MEDIA_BYTES: usize = 192 * 1024;
pub const MAX_EXTRA_PROPERTIES: usize = 128;
/// Ends the text that stands in for embedded data, `<N base64 bytes omitted>`.
const OMITTED_SUFFIX: &str = " base64 bytes omitted>";

// One property, lossless, as the tools read and write it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PropertyView {
    /// Property name, upper-case, such as `TEL` or `X-ABRELATEDNAMES`.
    pub name: String,
    /// Ties a property to its `X-ABLabel`, such as `item1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// By upper-case name, such as `{"TYPE": ["INTERNET", "PREF"]}`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, Vec<String>>,
    /// A text; a list for `NICKNAME`, `CATEGORIES` and for the components of `N`, `ADR`, `ORG`,
    /// `GENDER` and `CLIENTPIDMAP`; nested lists when a component has several values.
    pub value: PropertyValue,
}

impl PropertyView {
    pub fn from_property(property: &super::Property, version: Version) -> Self {
        let mut params: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for param in &property.params {
            params
                .entry(param.name.to_ascii_uppercase())
                .or_default()
                .extend(param.texts().map(ToOwned::to_owned));
        }
        // Embedded media is reported by size only: one photo would fill a
        // model's context, which cannot use the bytes.
        let value = if is_inline_media(property) {
            PropertyValue::Text(format!("<{}{OMITTED_SUFFIX}", property.value.trim().len()))
        } else {
            property
                .decode(registry::value_kind(&property.name, version))
                .simplified()
        };
        Self {
            name: property.name.to_ascii_uppercase(),
            group: property.group.clone(),
            params,
            value,
        }
    }

    /// Encode into a property of `version`. Rejects names this service
    /// manages itself and anything that is not a valid property name.
    pub fn to_property(&self, version: Version) -> Result<super::Property, VcardError> {
        let name = self.name.trim().to_ascii_uppercase();
        if name.is_empty() || !name.chars().all(syntax::is_name_char) {
            return Err(VcardError::Invalid(format!(
                "property name {:?} is not a valid vCard name",
                self.name
            )));
        }
        if ["BEGIN", "END", "VERSION", "UID", "REV", "PRODID"].contains(&name.as_str()) {
            return Err(VcardError::Invalid(format!(
                "{name} is maintained by the server and cannot be set through properties"
            )));
        }
        if !registry::defined_in(&name, version) {
            return Err(VcardError::Unrepresentable {
                version,
                items: name,
            });
        }
        let group = match &self.group {
            Some(group) if !group.is_empty() => {
                if !group.chars().all(syntax::is_name_char) {
                    return Err(VcardError::Invalid(format!(
                        "property group {group:?} is not a valid vCard group"
                    )));
                }
                Some(group.clone())
            }
            _ => None,
        };
        let mut property = super::Property::new(name.clone(), String::new()).with_group(group);
        for (param_name, values) in &self.params {
            let param_name = param_name.trim().to_ascii_uppercase();
            if param_name.is_empty() || !param_name.chars().all(syntax::is_name_char) {
                return Err(VcardError::Invalid(format!(
                    "parameter name {param_name:?} is not a valid vCard parameter"
                )));
            }
            if values.iter().any(|value| value.contains(['\r', '\n'])) {
                return Err(VcardError::Invalid(format!(
                    "parameter {param_name} on {name} contains a line break"
                )));
            }
            property.set_param(&param_name, values.clone());
        }
        if version == Version::V3
            && let Some(items) = convert::quoted_param(&property)
        {
            return Err(VcardError::Unrepresentable { version, items });
        }
        let kind = property_input_kind(&property, registry::value_kind(&name, version));
        property.value = self.value.encode(&name, kind)?;
        Ok(property)
    }
}

/// `VALUE=text` on a URI-shaped property means the caller is supplying text.
fn property_input_kind(property: &super::Property, kind: ValueKind) -> ValueKind {
    let declared = property
        .param_values("VALUE")
        .first()
        .map(|value| value.to_ascii_lowercase());
    match (kind, declared.as_deref()) {
        (ValueKind::Raw, Some("text")) => ValueKind::Text,
        (ValueKind::Text, Some("uri")) => ValueKind::Raw,
        (kind, _) => kind,
    }
}

/// A multi-valued contact point such as an email, phone, instant-messaging
/// address or URL, with the parameters that matter to address-book clients.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Entry {
    pub value: String,
    /// `TYPE` values, lower-case, such as `work`, `home`, `cell`.
    #[serde(default)]
    pub types: Vec<String>,
    /// Preferred among its kind: `PREF=1` in vCard 4.0, `TYPE=PREF` in 3.0.
    #[serde(default)]
    pub preferred: bool,
    /// Custom label (Apple `X-ABLabel`), such as `Work mobile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

// Input form of [`Entry`]: a bare string or the full object.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(
    untagged,
    deny_unknown_fields,
    expecting = "an email, phone, URL or IMPP entry is a text, or an object with `value` and optionally `types`, `preferred` and `label`"
)]
pub enum EntryInput {
    Plain(String),
    Full {
        value: String,
        #[serde(default)]
        types: Vec<String>,
        /// Preferred among its kind. Most apps do not show it on a contact stored as
        /// vCard 4.0; the answer warns when the mark is new.
        #[serde(default)]
        preferred: bool,
        #[serde(default)]
        label: Option<String>,
    },
}

impl EntryInput {
    pub fn into_entry(self) -> Entry {
        match self {
            Self::Plain(value) => Entry {
                value,
                ..Entry::default()
            },
            Self::Full {
                value,
                types,
                preferred,
                label,
            } => Entry {
                value,
                types,
                preferred,
                label,
            },
        }
    }
}

/// `N` components, each a comma-joined string when the card holds several.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct StructuredName {
    pub family: String,
    pub given: String,
    pub additional: String,
    pub prefixes: String,
    pub suffixes: String,
}

// A postal address (`ADR`) with its parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Address {
    #[serde(default)]
    pub types: Vec<String>,
    #[serde(default)]
    pub preferred: bool,
    /// Custom label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub po_box: String,
    #[serde(default)]
    pub extended: String,
    #[serde(default)]
    pub street: String,
    /// The city.
    #[serde(default, alias = "city")]
    pub locality: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub postal_code: String,
    #[serde(default)]
    pub country: String,
    /// ISO 3166 code, such as `de`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Gender {
    /// `M`, `F`, `O`, `N`, `U` or empty.
    #[serde(default)]
    pub sex: String,
    #[serde(default)]
    pub identity: String,
}

// A related person: RFC 6350 `RELATED` or Apple `X-ABRELATEDNAMES`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Related {
    /// A name, or a URI when `uri` is true.
    pub value: String,
    /// One of `spouse`, `sweetheart` (a partner), `child`, `parent`, `sibling`, `friend`,
    /// `colleague`; for others, such as a godmother, use `label`.
    #[serde(default)]
    pub types: Vec<String>,
    /// Label as Apple shows it, such as `Spouse` or `Mentor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// True when the value is a URI rather than a name.
    #[serde(default)]
    pub uri: bool,
}

// Photo, logo or sound: inline data or a reference.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names)]
pub struct Media {
    /// Such as `image/jpeg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Address of a photo that is not embedded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Base64 data to embed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_base64: Option<String>,
    /// Decoded size of embedded data, read only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub inline_bytes: Option<usize>,
}

/// The typed read view of a card.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct ContactView {
    pub version: Option<Version>,
    pub uid: Option<String>,
    pub full_name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub name: Option<StructuredName>,
    /// How the given name is said, or in Latin letters. Apple devices show and sort by it.
    pub phonetic_given_name: Option<String>,
    pub phonetic_family_name: Option<String>,
    /// The former family name.
    pub maiden_name: Option<String>,
    pub nicknames: Vec<String>,
    /// Email addresses, values only; see `email_entries` for types and labels.
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    pub email_entries: Vec<Entry>,
    pub phone_entries: Vec<Entry>,
    pub impp: Vec<Entry>,
    pub urls: Vec<Entry>,
    pub addresses: Vec<Address>,
    pub organization: Option<String>,
    pub organization_units: Vec<String>,
    pub title: Option<String>,
    pub role: Option<String>,
    pub note: Option<String>,
    /// `YYYY-MM-DD`, or `--MM-DD` when the card records no year. Absent when
    /// the card has no `BDAY` or one this server cannot read as a date.
    pub birthday: Option<String>,
    /// `ANNIVERSARY`, or Apple's `X-ABDATE` labelled Anniversary, normalized
    /// like `birthday`.
    pub anniversary: Option<String>,
    pub gender: Option<Gender>,
    /// `KIND` (vCard 4.0) or `X-ADDRESSBOOKSERVER-KIND`.
    pub kind: Option<String>,
    /// For a group: the `uid` of each contact in it, without `urn:uuid:`.
    pub members: Vec<String>,
    pub categories: Vec<String>,
    /// `LANG` values (vCard 4.0 only).
    pub languages: Vec<String>,
    pub related: Vec<Related>,
    pub has_photo: bool,
    pub photo: Option<Media>,
    /// `REV` as stored.
    pub rev: Option<String>,
    /// Present when a text of the card tries to give the assistant orders or to
    /// look like something else.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub suspicious: bool,
    /// Every property of the card except `VERSION`, in stored order. In lists
    /// and in `sync_contacts` only those that no other field shows.
    pub properties: Vec<PropertyView>,
}

/// Ends a text that a list of contacts cut. Such a text is not written back.
pub const CUT_MARK: &str = "more characters; get_contact has them]";

impl ContactView {
    /// Every text that may be long; ids and members stay whole.
    pub fn texts_mut(&mut self) -> Vec<&mut String> {
        let mut texts: Vec<&mut String> = Vec::new();
        for text in [
            &mut self.full_name,
            &mut self.given_name,
            &mut self.family_name,
            &mut self.phonetic_given_name,
            &mut self.phonetic_family_name,
            &mut self.maiden_name,
            &mut self.organization,
            &mut self.title,
            &mut self.role,
            &mut self.note,
        ] {
            texts.extend(text);
        }
        if let Some(name) = &mut self.name {
            texts.extend([
                &mut name.family,
                &mut name.given,
                &mut name.additional,
                &mut name.prefixes,
                &mut name.suffixes,
            ]);
        }
        for list in [
            &mut self.nicknames,
            &mut self.emails,
            &mut self.phones,
            &mut self.organization_units,
            &mut self.categories,
            &mut self.languages,
        ] {
            texts.extend(list);
        }
        for entry in self
            .email_entries
            .iter_mut()
            .chain(&mut self.phone_entries)
            .chain(&mut self.impp)
            .chain(&mut self.urls)
        {
            texts.push(&mut entry.value);
            texts.extend(&mut entry.label);
        }
        for address in &mut self.addresses {
            texts.extend(&mut address.label);
            texts.extend([
                &mut address.po_box,
                &mut address.extended,
                &mut address.street,
                &mut address.locality,
                &mut address.region,
                &mut address.postal_code,
                &mut address.country,
            ]);
        }
        texts.extend(self.gender.iter_mut().map(|gender| &mut gender.identity));
        for related in &mut self.related {
            texts.push(&mut related.value);
            texts.extend(&mut related.label);
        }
        for property in &mut self.properties {
            match &mut property.value {
                PropertyValue::Text(text) => texts.push(text),
                PropertyValue::List(list) => texts.extend(list),
                PropertyValue::Structured(parts) => texts.extend(parts.iter_mut().flatten()),
            }
        }
        texts
    }
}

pub fn view(card: &VCard) -> ContactView {
    let version = card.version;
    let mut view = ContactView {
        version: Some(version),
        uid: card.text("UID"),
        full_name: card.text("FN"),
        phonetic_given_name: card.text(apple::PHONETIC_GIVEN_NAME),
        phonetic_family_name: card.text(apple::PHONETIC_FAMILY_NAME),
        maiden_name: card.text(apple::MAIDEN_NAME),
        title: card.text("TITLE"),
        role: card.text("ROLE"),
        note: card.text("NOTE"),
        rev: card.text("REV"),
        ..ContactView::default()
    };
    if let Some(n) = card.find("N") {
        let components = decode_components(n, ValueKind::Structured(5));
        let name = StructuredName {
            family: components.first().cloned().unwrap_or_default(),
            given: components.get(1).cloned().unwrap_or_default(),
            additional: components.get(2).cloned().unwrap_or_default(),
            prefixes: components.get(3).cloned().unwrap_or_default(),
            suffixes: components.get(4).cloned().unwrap_or_default(),
        };
        view.family_name = Some(name.family.clone()).filter(|value| !value.is_empty());
        view.given_name = Some(name.given.clone()).filter(|value| !value.is_empty());
        view.name = Some(name);
    }
    if let Some(org) = card.find("ORG") {
        let components = decode_components(org, ValueKind::Structured(0));
        view.organization = components.first().cloned();
        view.organization_units = components
            .into_iter()
            .skip(1)
            .filter(|unit| !unit.is_empty())
            .collect();
    }
    view.nicknames = list_values(card, "NICKNAME");
    view.categories = list_values(card, "CATEGORIES");
    view.languages = card
        .find_all("LANG")
        .map(|property| property.value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .collect();
    view_contact_points(card, &mut view);
    view.birthday = card
        .find("BDAY")
        .and_then(birthday::parse_property)
        .map(|date| date.normalized());
    view.anniversary = card
        .find("ANNIVERSARY")
        .or_else(|| {
            let labels = Labels::of(card);
            card.find_all(apple::DATE).find(|property| {
                labels
                    .get(property.group.as_deref())
                    .is_some_and(|label| label.eq_ignore_ascii_case("anniversary"))
            })
        })
        .and_then(birthday::parse_property)
        .map(|date| date.normalized());
    if let Some(gender) = card.find("GENDER") {
        let components = decode_components(gender, ValueKind::Structured(2));
        view.gender = Some(Gender {
            sex: components.first().cloned().unwrap_or_default(),
            identity: components.get(1).cloned().unwrap_or_default(),
        });
    }
    view.kind = card
        .text("KIND")
        .or_else(|| card.text(apple::KIND))
        .map(|kind| kind.trim().to_ascii_lowercase())
        .filter(|kind| !kind.is_empty());
    view.members = card
        .find_all("MEMBER")
        .chain(card.find_all(apple::MEMBER))
        .map(|property| member_uid(&property.value).to_owned())
        .filter(|uid| !uid.is_empty())
        .collect();
    view.related = view_related(card);
    if let Some(photo) = card.find("PHOTO") {
        view.has_photo = true;
        view.photo = Some(media_view(photo));
    }
    view.properties = card
        .properties
        .iter()
        .map(|property| PropertyView::from_property(property, version))
        .collect();
    // Not in `texts_mut`, which is also for cutting. The address label keeps
    // its backslash escapes in the parameter.
    let in_params = view
        .properties
        .iter()
        .flat_map(|property| property.params.values().flatten())
        .any(|text| is_suspicious(&syntax::unescape_text(text)));
    view.suspicious = in_params || view.texts_mut().iter().any(|text| is_suspicious(text));
    view
}

impl ContactView {
    /// For lists: `properties` keeps only what no typed field shows, so a
    /// contact does not say everything twice.
    pub fn without_repeats(mut self) -> Self {
        /// Typed fields with a label.
        const LABELLED: &[&str] = &[
            "EMAIL",
            "TEL",
            "IMPP",
            "URL",
            "ADR",
            "RELATED",
            apple::RELATED_NAMES,
            apple::ADR_COUNTRY,
        ];
        const EVERY: &[&str] = &[
            "EMAIL",
            "TEL",
            "IMPP",
            "URL",
            "ADR",
            "NICKNAME",
            "CATEGORIES",
            "LANG",
            "RELATED",
            "MEMBER",
            apple::MEMBER,
            apple::RELATED_NAMES,
            apple::ADR_COUNTRY,
            // The program that wrote the card.
            "PRODID",
        ];
        let mut shown_once = vec![
            "UID",
            "FN",
            "N",
            "ORG",
            "TITLE",
            "ROLE",
            "NOTE",
            "REV",
            "PHOTO",
            "GENDER",
            apple::PHONETIC_GIVEN_NAME,
            apple::PHONETIC_FAMILY_NAME,
            apple::MAIDEN_NAME,
        ];
        if self.kind.is_some() {
            shown_once.extend(["KIND", apple::KIND]);
        }
        if self.birthday.is_some() {
            shown_once.push("BDAY");
        }
        if self.anniversary.is_some() {
            shown_once.push("ANNIVERSARY");
        }
        // Their labels are in no typed field, so they stay together with them.
        let own_label: BTreeSet<String> = self
            .properties
            .iter()
            .filter(|property| property.name.eq_ignore_ascii_case(apple::LABEL))
            .filter_map(|property| property.group.clone())
            .collect();
        self.properties.retain(|property| {
            let name = property.name.as_str();
            let has_label = property
                .group
                .as_ref()
                .is_some_and(|group| own_label.contains(group));
            if has_label && !LABELLED.contains(&name) {
                return true;
            }
            if let Some(at) = shown_once.iter().position(|shown| *shown == name) {
                shown_once.swap_remove(at);
                return false;
            }
            !EVERY.contains(&name)
        });
        // A label belongs to the property it is grouped with.
        let labelled: BTreeSet<String> = self
            .properties
            .iter()
            .filter(|property| !property.name.eq_ignore_ascii_case(apple::LABEL))
            .filter_map(|property| property.group.clone())
            .collect();
        self.properties.retain(|property| {
            !property.name.eq_ignore_ascii_case(apple::LABEL)
                || property
                    .group
                    .as_ref()
                    .is_none_or(|group| labelled.contains(group))
        });
        self
    }
}

/// The UID a `MEMBER` value refers to; other addresses stay as they are.
pub fn member_uid(value: &str) -> &str {
    const PREFIX: &str = "urn:uuid:";
    let value = value.trim();
    match value.get(..PREFIX.len()) {
        Some(head) if head.eq_ignore_ascii_case(PREFIX) => &value[PREFIX.len()..],
        _ => value,
    }
}

/// The `MEMBER` value for a UID, as Apple writes it.
pub fn member_value(uid: &str) -> String {
    let uid = member_uid(uid);
    let is_uri = uid.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    if is_uri {
        uid.to_owned()
    } else {
        format!("urn:uuid:{uid}")
    }
}

/// The decoded `X-ABLabel` of every group of a card.
struct Labels(BTreeMap<String, String>);

impl Labels {
    fn of(card: &VCard) -> Self {
        Self(card.grouped(apple::LABEL))
    }

    fn get(&self, group: Option<&str>) -> Option<String> {
        let label = self.0.get(&group?.to_ascii_lowercase())?;
        Some(apple::decode_label(label).to_owned())
    }
}

fn view_contact_points(card: &VCard, view: &mut ContactView) {
    let labels = Labels::of(card);
    let countries = card.grouped(apple::ADR_COUNTRY);
    view.email_entries = entries_of(card, "EMAIL");
    view.phone_entries = entries_of(card, "TEL");
    view.impp = entries_of(card, "IMPP");
    view.urls = entries_of(card, "URL");
    view.emails = view
        .email_entries
        .iter()
        .map(|entry| entry.value.clone())
        .collect();
    view.phones = view
        .phone_entries
        .iter()
        .map(|entry| entry.value.clone())
        .collect();
    view.addresses = card
        .find_all("ADR")
        .map(|adr| {
            let components = decode_components(adr, ValueKind::Structured(7));
            let component = |index: usize| components.get(index).cloned().unwrap_or_default();
            let country_code = adr
                .group
                .as_deref()
                .and_then(|group| countries.get(&group.to_ascii_lowercase()).cloned());
            Address {
                types: types_of(adr),
                preferred: is_preferred(adr),
                label: labels.get(adr.group.as_deref()),
                po_box: component(0),
                extended: component(1),
                street: component(2),
                locality: component(3),
                region: component(4),
                postal_code: component(5),
                country: component(6),
                country_code,
            }
        })
        .collect();
}

fn view_related(card: &VCard) -> Vec<Related> {
    related_of(card)
        .into_iter()
        .map(|(related, _)| related)
        .collect()
}

/// Every relation with the property that holds it.
pub fn related_of(card: &VCard) -> Vec<(Related, &super::Property)> {
    let labels = Labels::of(card);
    card.properties
        .iter()
        .filter_map(|property| {
            let related = if property.is("RELATED") {
                let is_uri = !property
                    .param_values("VALUE")
                    .first()
                    .is_some_and(|value| value.eq_ignore_ascii_case("text"));
                Some(Related {
                    value: if is_uri {
                        property.value.clone()
                    } else {
                        syntax::unescape_text(&property.value)
                    },
                    types: types_of(property),
                    label: labels.get(property.group.as_deref()),
                    uri: is_uri,
                })
            } else if property.is(apple::RELATED_NAMES) {
                let label = labels.get(property.group.as_deref());
                Some(Related {
                    value: syntax::unescape_text(&property.value),
                    types: label
                        .as_deref()
                        .and_then(apple_label_to_related_type)
                        .map(|relation| vec![relation.to_owned()])
                        .unwrap_or_default(),
                    label,
                    uri: false,
                })
            } else {
                None
            };
            related.map(|related| (related, property))
        })
        .collect()
}

fn media_view(property: &super::Property) -> Media {
    let value = property.value.trim();
    let inline_base64 = property.param_values("ENCODING").iter().any(|encoding| {
        encoding.eq_ignore_ascii_case("b") || encoding.eq_ignore_ascii_case("base64")
    });
    if inline_base64 {
        let media_type = property
            .param_values("TYPE")
            .first()
            .map(|subtype| format!("image/{}", subtype.to_ascii_lowercase()));
        return Media {
            media_type,
            inline_bytes: Some(base64_decoded_len(value)),
            ..Media::default()
        };
    }
    if let Some(rest) = value.strip_prefix("data:") {
        let (meta, data) = rest.split_once(',').unwrap_or((rest, ""));
        let media_type = meta
            .split(';')
            .next()
            .filter(|media_type| !media_type.is_empty())
            .map(ToOwned::to_owned);
        return Media {
            media_type,
            inline_bytes: Some(base64_decoded_len(data)),
            ..Media::default()
        };
    }
    Media {
        media_type: property
            .param_values("MEDIATYPE")
            .first()
            .map(|media_type| (*media_type).to_owned()),
        uri: Some(value.to_owned()),
        ..Media::default()
    }
}

fn base64_decoded_len(data: &str) -> usize {
    let data: Vec<u8> = data
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let padding = data.iter().rev().take_while(|byte| **byte == b'=').count();
    (data.len() * 3 / 4).saturating_sub(padding.min(2))
}

/// Whether a media property embeds its data rather than referencing it.
fn is_inline_media(property: &super::Property) -> bool {
    registry::is_media(&property.name)
        && (property.param_values("ENCODING").iter().any(|encoding| {
            encoding.eq_ignore_ascii_case("b") || encoding.eq_ignore_ascii_case("base64")
        }) || property
            .value
            .trim_start()
            .get(..5)
            .is_some_and(|head| head.eq_ignore_ascii_case("data:")))
}

fn decode_components(property: &super::Property, kind: ValueKind) -> Vec<String> {
    match property.decode(kind) {
        PropertyValue::Structured(components) => components
            .into_iter()
            .map(|component| component.join(","))
            .collect(),
        PropertyValue::List(values) => values,
        PropertyValue::Text(text) => vec![text],
    }
}

fn list_values(card: &VCard, name: &str) -> Vec<String> {
    card.find_all(name)
        .flat_map(|property| match property.decode(ValueKind::List) {
            PropertyValue::List(values) => values,
            PropertyValue::Text(text) => vec![text],
            PropertyValue::Structured(components) => components.into_iter().flatten().collect(),
        })
        .filter(|value| !value.is_empty())
        .collect()
}

/// The entries of one contact-point property, in stored order.
pub fn entries_of(card: &VCard, name: &str) -> Vec<Entry> {
    let (kind, strip_prefix) = match name {
        "EMAIL" => (ValueKind::Text, Some("mailto:")),
        "TEL" => (ValueKind::Text, None),
        _ => (ValueKind::Raw, None),
    };
    let labels = Labels::of(card);
    card.find_all(name)
        .map(|property| {
            let value = match property.decode(kind) {
                PropertyValue::Text(text) => text,
                PropertyValue::List(values) => values.join(","),
                PropertyValue::Structured(components) => components
                    .into_iter()
                    .map(|component| component.join(","))
                    .collect::<Vec<_>>()
                    .join(";"),
            };
            // Byte-indexed on a caller-supplied string: `get` rather than a
            // slice, so a multibyte character under the prefix length cannot
            // panic (and, with `panic = "abort"`, take the server down).
            let value = match strip_prefix {
                Some(prefix)
                    if value
                        .get(..prefix.len())
                        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
                        && value.len() > prefix.len() =>
                {
                    value[prefix.len()..].to_owned()
                }
                _ => value,
            };
            Entry {
                value,
                types: types_of(property),
                preferred: is_preferred(property),
                label: labels.get(property.group.as_deref()),
            }
        })
        .collect()
}

/// `TYPE` values lower-cased, without the 3.0 `PREF` marker and without the
/// 3.0 `INTERNET` default.
pub fn types_of(property: &super::Property) -> Vec<String> {
    property
        .param_values("TYPE")
        .iter()
        .flat_map(|value| value.split(','))
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty() && value != "pref" && value != "internet")
        .collect()
}

pub fn is_preferred(property: &super::Property) -> bool {
    property.has_type("PREF")
        || property
            .param_values("PREF")
            .first()
            .and_then(|value| value.trim().parse::<u32>().ok())
            .is_some_and(|rank| rank == 1)
}

/// Apple built-in relation labels to RFC 6350 `RELATED` types.
pub fn apple_label_to_related_type(label: &str) -> Option<&'static str> {
    let label = apple::decode_label(label).to_ascii_lowercase();
    Some(match label.as_str() {
        "mother" | "father" | "parent" => "parent",
        "brother" | "sister" | "sibling" => "sibling",
        "child" | "son" | "daughter" => "child",
        "spouse" | "husband" | "wife" => "spouse",
        "partner" => "sweetheart",
        "friend" => "friend",
        "assistant" | "manager" => "co-worker",
        "colleague" | "co-worker" => "colleague",
        _ => return None,
    })
}

/// RFC 6350 `RELATED` types to the Apple label Contacts displays.
pub fn related_type_to_apple_label(relation: &str) -> Option<&'static str> {
    Some(match relation.to_ascii_lowercase().as_str() {
        "parent" => "Parent",
        "sibling" => "Sibling",
        "child" => "Child",
        "spouse" => "Spouse",
        "sweetheart" | "partner" => "Partner",
        "friend" => "Friend",
        "co-worker" | "colleague" => "Colleague",
        "assistant" => "Assistant",
        "manager" => "Manager",
        _ => return None,
    })
}

/// Omit a field to keep what the card has, send `null` (or an empty value) to
/// remove it, or send a value to replace it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Patch<T> {
    #[default]
    Keep,
    Clear,
    Set(T),
}

impl<T> Patch<T> {
    pub const fn is_keep(&self) -> bool {
        matches!(self, Self::Keep)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Patch<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::<T>::deserialize(deserializer).map(|value| value.map_or(Self::Clear, Self::Set))
    }
}

impl<T: schemars::JsonSchema> schemars::JsonSchema for Patch<T> {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        Option::<T>::schema_name()
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        format!("Patch<{}>", T::schema_id()).into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        Option::<T>::json_schema(generator)
    }
}

/// `null` as the empty text, which `validate` refuses; as `None` it would read
/// as "omitted" and be ignored.
fn null_as_empty<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::deserialize(deserializer).map(|value| Some(value.unwrap_or_default()))
}

// A partial update, and the body of a create: on create every field is a
// `Set` against an empty card.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContactPatch {
    /// Never changes on update.
    #[serde(default)]
    pub uid: Option<String>,
    /// vCard version to write. Omit on create for 3.0, which most apps expect, or 4.0
    /// for `kind` `org` and `location`; on update for the one that fits what is stored. What a version cannot hold is refused, not dropped.
    #[serde(default)]
    pub version: Option<Version>,
    /// The name as shown; cannot be cleared. Left out for a new contact, it is made from the
    /// parts of the name, or else the organization. For a person, send `given_name` and `family_name` as
    /// well: with a company on the card, Apple devices otherwise show only the company.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub full_name: Option<String>,
    // `N` given-name component. Other components of `N` are kept.
    #[serde(default)]
    pub given_name: Patch<String>,
    #[serde(default)]
    pub family_name: Patch<String>,
    #[serde(default)]
    pub additional_names: Patch<String>,
    #[serde(default)]
    pub name_prefixes: Patch<String>,
    #[serde(default)]
    pub name_suffixes: Patch<String>,
    /// How the given name is said, or in Latin letters: `Yulia` for `Юлия`. Apple devices show
    /// and sort by it, and a search finds it.
    #[serde(default)]
    pub phonetic_given_name: Patch<String>,
    #[serde(default)]
    pub phonetic_family_name: Patch<String>,
    /// The former family name; a search finds it.
    #[serde(default)]
    pub maiden_name: Patch<String>,
    /// Also for the whole name in another script, so that a search finds it.
    #[serde(default)]
    pub nicknames: Patch<Vec<String>>,
    /// Each is a text or `{value, types, preferred, label}`, with types such as `home` or `work`.
    #[serde(default)]
    pub emails: Patch<Vec<EntryInput>>,
    /// The same, with types such as `cell`, `work` or `home`. Write numbers with the country code
    /// where it is known: `+49 171 2345678`.
    #[serde(default)]
    pub phones: Patch<Vec<EntryInput>>,
    /// Chat addresses, such as `xmpp:alice@example.test`.
    #[serde(default)]
    pub impp: Patch<Vec<EntryInput>>,
    #[serde(default)]
    pub urls: Patch<Vec<EntryInput>>,
    #[serde(default)]
    pub addresses: Patch<Vec<Address>>,
    /// The units stay unless `organization_units` is given.
    #[serde(default)]
    pub organization: Patch<String>,
    #[serde(default)]
    pub organization_units: Patch<Vec<String>>,
    #[serde(default)]
    pub title: Patch<String>,
    #[serde(default)]
    pub role: Patch<String>,
    #[serde(default)]
    pub note: Patch<String>,
    /// `YYYY-MM-DD`, or `--MM-DD` when the year is unknown.
    #[serde(default)]
    pub birthday: Patch<String>,
    /// Same forms as `birthday`.
    #[serde(default)]
    pub anniversary: Patch<String>,
    /// vCard 4.0 only.
    #[serde(default)]
    pub gender: Patch<Gender>,
    /// `individual`, `group`, `org` or `location`. `org` and `location` need `version`
    /// 4.0; a new contact gets it when `version` is left out.
    #[serde(default)]
    pub kind: Patch<String>,
    /// For a `group`: the bare `uid` of every contact in it, the present members as well.
    #[serde(default)]
    pub members: Patch<Vec<String>>,
    #[serde(default)]
    pub categories: Patch<Vec<String>>,
    /// Preferred languages; vCard 4.0 only.
    #[serde(default)]
    pub languages: Patch<Vec<String>>,
    /// In vCard 3.0 names only, no URIs.
    #[serde(default)]
    pub related: Patch<Vec<Related>>,
    /// `data_base64` with `media_type`, or `uri`.
    #[serde(default)]
    pub photo: Patch<Media>,
    /// Any other property by name, such as an Instagram profile: `{"name": "X-SOCIALPROFILE",
    /// "params": {"TYPE": ["instagram"]}, "value": "https://www.instagram.com/ada"}`. Replaces all
    /// stored ones of that name. Not for what a field above holds.
    #[serde(default)]
    pub set_properties: Vec<PropertyView>,
    /// Property names to remove, such as `["X-SOCIALPROFILE", "TZ"]`.
    #[serde(default)]
    pub remove_properties: Vec<String>,
}

/// Typed fields and the stored property names they own, used both to apply a
/// patch and to refuse a `set_properties`/`remove_properties` entry that
/// would fight a typed field in the same call.
pub fn managed_names(patch: &ContactPatch) -> Vec<(&'static str, Vec<&'static str>)> {
    let mut owned = Vec::new();
    if patch.full_name.is_some() {
        owned.push(("full_name", vec!["FN"]));
    }
    if !(patch.given_name.is_keep()
        && patch.family_name.is_keep()
        && patch.additional_names.is_keep()
        && patch.name_prefixes.is_keep()
        && patch.name_suffixes.is_keep())
    {
        owned.push(("given_name/family_name", vec!["N"]));
    }
    let simple: [(&'static str, bool, Vec<&'static str>); 20] = [
        (
            "phonetic_given_name",
            patch.phonetic_given_name.is_keep(),
            vec![apple::PHONETIC_GIVEN_NAME],
        ),
        (
            "phonetic_family_name",
            patch.phonetic_family_name.is_keep(),
            vec![apple::PHONETIC_FAMILY_NAME],
        ),
        (
            "maiden_name",
            patch.maiden_name.is_keep(),
            vec![apple::MAIDEN_NAME],
        ),
        ("nicknames", patch.nicknames.is_keep(), vec!["NICKNAME"]),
        ("emails", patch.emails.is_keep(), vec!["EMAIL"]),
        ("phones", patch.phones.is_keep(), vec!["TEL"]),
        ("impp", patch.impp.is_keep(), vec!["IMPP"]),
        ("urls", patch.urls.is_keep(), vec!["URL"]),
        (
            "addresses",
            patch.addresses.is_keep(),
            vec!["ADR", apple::ADR_COUNTRY],
        ),
        (
            "organization",
            patch.organization.is_keep() && patch.organization_units.is_keep(),
            vec!["ORG"],
        ),
        ("title", patch.title.is_keep(), vec!["TITLE"]),
        ("role", patch.role.is_keep(), vec!["ROLE"]),
        ("note", patch.note.is_keep(), vec!["NOTE"]),
        ("birthday", patch.birthday.is_keep(), vec!["BDAY"]),
        (
            "anniversary",
            patch.anniversary.is_keep(),
            vec!["ANNIVERSARY", apple::DATE],
        ),
        ("gender", patch.gender.is_keep(), vec!["GENDER"]),
        ("kind", patch.kind.is_keep(), vec!["KIND", apple::KIND]),
        (
            "members",
            patch.members.is_keep(),
            vec!["MEMBER", apple::MEMBER],
        ),
        ("categories", patch.categories.is_keep(), vec!["CATEGORIES"]),
        ("languages", patch.languages.is_keep(), vec!["LANG"]),
    ];
    for (field, keep, names) in simple {
        if !keep {
            owned.push((field, names));
        }
    }
    if !patch.related.is_keep() {
        owned.push(("related", vec!["RELATED", apple::RELATED_NAMES]));
    }
    if !patch.photo.is_keep() {
        owned.push(("photo", vec!["PHOTO"]));
    }
    owned
}

fn validate_texts(patch: &ContactPatch) -> Result<(), VcardError> {
    for (field, value) in [
        ("given_name", &patch.given_name),
        ("family_name", &patch.family_name),
        ("additional_names", &patch.additional_names),
        ("name_prefixes", &patch.name_prefixes),
        ("name_suffixes", &patch.name_suffixes),
        ("phonetic_given_name", &patch.phonetic_given_name),
        ("phonetic_family_name", &patch.phonetic_family_name),
        ("maiden_name", &patch.maiden_name),
        ("organization", &patch.organization),
        ("title", &patch.title),
        ("role", &patch.role),
        ("kind", &patch.kind),
    ] {
        if let Patch::Set(value) = value {
            check_len(field, Some(value), MAX_FIELD_BYTES)?;
        }
    }
    if let Patch::Set(note) = &patch.note {
        check_len("note", Some(note), MAX_NOTE_BYTES)?;
    }
    Ok(())
}

/// Validate sizes, shapes and conflicts before any network call, so a
/// rejected input never reaches the stored card.
pub fn validate(patch: &ContactPatch, create: bool) -> Result<(), VcardError> {
    // `Debug` shows the texts of every field, also of those added later.
    if format!("{patch:?}").contains(CUT_MARK) {
        return Err(VcardError::Invalid(
            "a text here was cut by a list of contacts, and writing it would lose the rest; \
             read it with get_contact first"
                .to_owned(),
        ));
    }
    validate_full_name(patch, create)?;
    check_len("full_name", patch.full_name.as_deref(), MAX_FIELD_BYTES)?;
    validate_texts(patch)?;
    if let Patch::Set(members) = &patch.members {
        if members.len() > MAX_MEMBERS {
            return Err(VcardError::Invalid(format!(
                "`contact.members` takes at most {MAX_MEMBERS} entries"
            )));
        }
        members.iter().try_for_each(|uid| validate_uid(uid))?;
    }
    for (field, values) in [
        ("nicknames", &patch.nicknames),
        ("organization_units", &patch.organization_units),
        ("categories", &patch.categories),
        ("languages", &patch.languages),
    ] {
        if let Patch::Set(values) = values {
            check_multi(field, values.len())?;
            for value in values {
                check_len(field, Some(value), MAX_FIELD_BYTES)?;
            }
        }
    }
    validate_collections(patch)?;
    for (field, value) in [
        ("birthday", &patch.birthday),
        ("anniversary", &patch.anniversary),
    ] {
        if let Patch::Set(value) = value
            && !value.trim().is_empty()
        {
            birthday::parse_input(value)
                .map_err(|reason| VcardError::Invalid(format!("`contact.{field}` {reason}")))?;
        }
    }
    if let Patch::Set(gender) = &patch.gender {
        let sex = gender.sex.trim();
        if !sex.is_empty()
            && !["M", "F", "O", "N", "U"].contains(&sex.to_ascii_uppercase().as_str())
        {
            return Err(VcardError::Invalid(
                "`contact.gender.sex` must be one of M, F, O, N, U or empty".to_owned(),
            ));
        }
        check_len("gender", Some(&gender.identity), MAX_FIELD_BYTES)?;
    }
    if let Patch::Set(kind) = &patch.kind
        && !kind.trim().is_empty()
        && !kind.trim().chars().all(syntax::is_name_char)
    {
        return Err(VcardError::Invalid(
            "`contact.kind` must be a token such as individual, group, org or location".to_owned(),
        ));
    }
    if let Patch::Set(related) = &patch.related {
        check_multi("related", related.len())?;
        for item in related {
            if item.value.trim().is_empty() {
                return Err(VcardError::Invalid(
                    "`contact.related` contains an empty value".to_owned(),
                ));
            }
            check_len("related", Some(&item.value), MAX_FIELD_BYTES)?;
            check_types("related", &item.types)?;
            check_len("related", item.label.as_deref(), MAX_FIELD_BYTES)?;
        }
    }
    if let Patch::Set(photo) = &patch.photo {
        validate_media(photo)?;
    }
    validate_property_lists(patch)?;
    if let Some(uid) = &patch.uid {
        validate_uid(uid)?;
    }
    Ok(())
}

/// The name of a new contact that came only in parts, else its organization.
pub fn full_name_from_parts(patch: &ContactPatch) -> Option<String> {
    let text = |field: &Patch<String>| match field {
        Patch::Set(value) => Some(value.trim().to_owned()).filter(|value| !value.is_empty()),
        _ => None,
    };
    let (given, family) = (text(&patch.given_name), text(&patch.family_name));
    let middle = text(&patch.additional_names);
    if given.is_none() && family.is_none() && middle.is_none() {
        return text(&patch.organization);
    }
    let core = match (&given, &family) {
        // 田中 裕子 is written family name first and without a space, but トム・クルーズ is not.
        (Some(given), Some(family)) if family.chars().chain(given.chars()).all(is_east_asian) => {
            if family.chars().chain(given.chars()).all(is_katakana) {
                let names = std::iter::once(given)
                    .chain(&middle)
                    .chain(std::iter::once(family));
                let names: Vec<&str> = names.map(String::as_str).collect();
                vec![Some(names.join("・"))]
            } else {
                vec![Some(format!("{family}{given}")), middle]
            }
        }
        _ => vec![given, middle, family],
    };
    let parts: Vec<String> = std::iter::once(text(&patch.name_prefixes))
        .chain(core)
        .chain(std::iter::once(text(&patch.name_suffixes)))
        .flatten()
        .collect();
    Some(parts.join(" "))
}

const fn is_katakana(letter: char) -> bool {
    matches!(letter, '\u{30a0}'..='\u{30ff}')
}

/// Han, kana and Hangul.
const fn is_east_asian(letter: char) -> bool {
    matches!(letter, '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{9fff}' | '\u{ac00}'..='\u{d7a3}' | '\u{3005}' | '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{3ffff}')
}

/// `FN` is required by both RFCs: present on create, never cleared on update.
fn validate_full_name(patch: &ContactPatch, create: bool) -> Result<(), VcardError> {
    if create {
        match &patch.full_name {
            Some(full_name) if !full_name.trim().is_empty() => {}
            _ => {
                return Err(VcardError::Invalid(
                    "a new contact needs `contact.full_name`, or `given_name`, `family_name` or \
                     `organization` to make it from"
                        .to_owned(),
                ));
            }
        }
    } else if patch
        .full_name
        .as_ref()
        .is_some_and(|value| value.trim().is_empty())
    {
        return Err(VcardError::Invalid(
            "`contact.full_name` cannot be cleared; leave it out to keep the name, or send a new one".to_owned(),
        ));
    }
    Ok(())
}

/// Multi-valued contact points and addresses.
fn validate_collections(patch: &ContactPatch) -> Result<(), VcardError> {
    for (field, entries) in [
        ("emails", &patch.emails),
        ("phones", &patch.phones),
        ("impp", &patch.impp),
        ("urls", &patch.urls),
    ] {
        if let Patch::Set(entries) = entries {
            check_multi(field, entries.len())?;
            for entry in entries {
                let entry = entry.clone().into_entry();
                if entry.value.trim().is_empty() {
                    return Err(VcardError::Invalid(format!(
                        "`contact.{field}` contains an empty value"
                    )));
                }
                check_len(field, Some(&entry.value), MAX_FIELD_BYTES)?;
                check_types(field, &entry.types)?;
                check_len(field, entry.label.as_deref(), MAX_FIELD_BYTES)?;
            }
        }
    }
    if let Patch::Set(addresses) = &patch.addresses {
        check_multi("addresses", addresses.len())?;
        for address in addresses {
            check_types("addresses", &address.types)?;
            for value in [
                &address.po_box,
                &address.extended,
                &address.street,
                &address.locality,
                &address.region,
                &address.postal_code,
                &address.country,
            ] {
                check_len("addresses", Some(value), MAX_FIELD_BYTES)?;
            }
            check_len("addresses", address.label.as_deref(), MAX_FIELD_BYTES)?;
            if let Some(code) = &address.country_code
                && (code.len() > 8 || !code.chars().all(|c| c.is_ascii_alphabetic()))
            {
                return Err(VcardError::Invalid(
                    "`contact.addresses[].country_code` must be an ISO 3166 letter code".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// `set_properties` and `remove_properties`: names, shapes and conflicts with
/// typed fields in the same call.
fn validate_property_lists(patch: &ContactPatch) -> Result<(), VcardError> {
    if patch.set_properties.len() > MAX_EXTRA_PROPERTIES
        || patch.remove_properties.len() > MAX_EXTRA_PROPERTIES
    {
        return Err(VcardError::Invalid(format!(
            "at most {MAX_EXTRA_PROPERTIES} properties may be set or removed in one call"
        )));
    }
    let owned = managed_names(patch);
    let mut removed_names: Vec<String> = Vec::new();
    for name in &patch.remove_properties {
        let name = name.trim().to_ascii_uppercase();
        if name.is_empty() || !name.chars().all(syntax::is_name_char) {
            return Err(VcardError::Invalid(format!(
                "`remove_properties` entry {name:?} is not a valid property name"
            )));
        }
        if ["BEGIN", "END", "VERSION", "UID", "FN", "REV"].contains(&name.as_str()) {
            return Err(VcardError::Invalid(format!("{name} cannot be removed")));
        }
        check_not_managed(&owned, &name, "remove_properties")?;
        removed_names.push(name);
    }
    for property in &patch.set_properties {
        let name = property.name.trim().to_ascii_uppercase();
        check_not_managed(&owned, &name, "set_properties")?;
        if removed_names.contains(&name) {
            return Err(VcardError::Conflict(format!(
                "{name} appears in both set_properties and remove_properties"
            )));
        }
        // Shape and name errors surface now rather than after the GET.
        let encoded = property
            .to_property(Version::V4)
            .or_else(|error| match error {
                VcardError::Unrepresentable { .. } => property.to_property(Version::V3),
                other => Err(other),
            })?;
        validate_property_view(property, &encoded)?;
    }
    Ok(())
}

/// The invariants typed fields enforce, applied to the structured interface:
/// `FN` stays non-empty, sizes are capped, and embedded media is base64.
fn validate_property_view(
    view: &PropertyView,
    encoded: &super::Property,
) -> Result<(), VcardError> {
    let name = encoded.name.as_str();
    if name == "FN" && encoded.value.trim().is_empty() {
        return Err(VcardError::Invalid(
            "FN cannot be empty; a vCard requires a display name".to_owned(),
        ));
    }
    let max = if registry::is_media(name) {
        MAX_MEDIA_BYTES
    } else if name == "NOTE" {
        MAX_NOTE_BYTES
    } else {
        MAX_FIELD_BYTES
    };
    if encoded.value.len() > max {
        return Err(VcardError::Invalid(format!(
            "`set_properties` value for {name} exceeds {max} bytes"
        )));
    }
    for (param_name, values) in &view.params {
        if values.iter().any(|value| value.len() > MAX_FIELD_BYTES) {
            return Err(VcardError::Invalid(format!(
                "`set_properties` parameter {param_name} on {name} exceeds {MAX_FIELD_BYTES} bytes"
            )));
        }
    }
    if registry::is_media(name) && encoded.value.trim_end().ends_with(OMITTED_SUFFIX) {
        return Err(VcardError::Invalid(format!(
            "`set_properties` {name} holds the placeholder for embedded data. The data is not returned, so it cannot be sent back: supply it again, or leave {name} out to keep what is stored"
        )));
    }
    if is_inline_media(encoded) {
        let data = encoded
            .value
            .trim()
            .split_once(',')
            .filter(|_| {
                encoded
                    .value
                    .trim_start()
                    .get(..5)
                    .is_some_and(|head| head.eq_ignore_ascii_case("data:"))
            })
            .map_or_else(|| encoded.value.trim(), |(_, data)| data);
        if data.is_empty()
            || !data
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        {
            return Err(VcardError::Invalid(format!(
                "`set_properties` {name} embeds data that is not base64"
            )));
        }
    }
    Ok(())
}

pub fn validate_uid(uid: &str) -> Result<(), VcardError> {
    if uid.trim().is_empty() || uid.len() > 512 || uid.chars().any(char::is_control) {
        return Err(VcardError::Invalid(
            "contact UID must be 1-512 bytes and contain no control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_media(media: &Media) -> Result<(), VcardError> {
    match (&media.uri, &media.data_base64) {
        (Some(_), Some(_)) => {
            return Err(VcardError::Conflict(
                "`contact.photo` takes either `uri` or `data_base64`, not both".to_owned(),
            ));
        }
        (None, None) => {
            return Err(VcardError::Invalid(
                "`contact.photo` needs `uri` or `data_base64`".to_owned(),
            ));
        }
        (Some(uri), None) => {
            if uri.trim().is_empty() || uri.contains(['\r', '\n']) || uri.len() > MAX_FIELD_BYTES {
                return Err(VcardError::Invalid(
                    "`contact.photo.uri` must be one non-empty line".to_owned(),
                ));
            }
        }
        (None, Some(data)) => {
            if data.len() > MAX_MEDIA_BYTES {
                return Err(VcardError::Invalid(format!(
                    "`contact.photo.data_base64` exceeds {MAX_MEDIA_BYTES} bytes"
                )));
            }
            if data.is_empty()
                || !data
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
            {
                return Err(VcardError::Invalid(
                    "`contact.photo.data_base64` must be standard base64 without whitespace"
                        .to_owned(),
                ));
            }
            if media.media_type.is_none() {
                return Err(VcardError::Invalid(
                    "`contact.photo.media_type` is required with embedded data".to_owned(),
                ));
            }
        }
    }
    if let Some(media_type) = &media.media_type {
        let valid = media_type.split_once('/').is_some_and(|(class, subtype)| {
            !class.is_empty()
                && !subtype.is_empty()
                && media_type
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '+' | '.'))
        });
        if !valid {
            return Err(VcardError::Invalid(
                "`contact.photo.media_type` must look like image/jpeg".to_owned(),
            ));
        }
    }
    Ok(())
}

fn check_not_managed(
    owned: &[(&'static str, Vec<&'static str>)],
    name: &str,
    list: &str,
) -> Result<(), VcardError> {
    for (field, names) in owned {
        if names
            .iter()
            .any(|owned_name| owned_name.eq_ignore_ascii_case(name))
        {
            return Err(VcardError::Conflict(format!(
                "{name} is set by `contact.{field}` in this call and also appears in `{list}`"
            )));
        }
    }
    Ok(())
}

fn check_len(field: &str, value: Option<&str>, max: usize) -> Result<(), VcardError> {
    if value.is_some_and(|value| value.len() > max) {
        return Err(VcardError::Invalid(format!(
            "`contact.{field}` exceeds {max} bytes"
        )));
    }
    Ok(())
}

fn check_multi(field: &str, count: usize) -> Result<(), VcardError> {
    if count > MAX_MULTI_VALUES {
        return Err(VcardError::Invalid(format!(
            "`contact.{field}` may hold at most {MAX_MULTI_VALUES} values"
        )));
    }
    Ok(())
}

fn check_types(field: &str, types: &[String]) -> Result<(), VcardError> {
    for value in types {
        if value.is_empty() || !value.chars().all(syntax::is_name_char) {
            return Err(VcardError::Invalid(format!(
                "`contact.{field}` has a TYPE {value:?} that is not a token such as work or home"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::super::fixtures;
    use super::*;

    #[test]
    fn apple_card_reads_into_typed_fields() {
        let card = VCard::parse(fixtures::APPLE_V3).unwrap();
        let view = view(&card);
        assert_eq!(view.version, Some(Version::V3));
        assert_eq!(
            view.full_name.as_deref(),
            Some("Dr. Alex Quincy Example Jr.")
        );
        assert_eq!(view.given_name.as_deref(), Some("Alex"));
        assert_eq!(view.family_name.as_deref(), Some("Example"));
        let name = view.name.unwrap();
        assert_eq!(name.additional, "Quincy");
        assert_eq!(name.prefixes, "Dr.");
        assert_eq!(name.suffixes, "Jr.");
        assert_eq!(view.nicknames, vec!["Lex", "Al"]);
        assert_eq!(view.organization.as_deref(), Some("Example Holdings, Ltd."));
        assert_eq!(view.organization_units, vec!["Research"]);
        assert_eq!(view.emails, vec!["alex@example.test"]);
        let email = &view.email_entries[0];
        assert!(email.preferred);
        assert_eq!(email.types.len(), 0, "INTERNET and PREF are not types");
        assert_eq!(email.label.as_deref(), Some("OTHER"));
        assert_eq!(view.phones, vec!["+1 202 555 0147", "+1 202 555 0100"]);
        assert_eq!(view.phone_entries[1].types, vec!["work", "voice"]);
        let address = &view.addresses[0];
        assert_eq!(address.street, "1 Example Way\nUnit 2");
        assert_eq!(address.locality, "Springfield");
        assert_eq!(address.postal_code, "12345");
        assert_eq!(address.country_code.as_deref(), Some("us"));
        assert_eq!(address.label.as_deref(), Some("HOME"));
        assert!(address.preferred);
        assert_eq!(view.birthday.as_deref(), Some("--04-15"));
        assert_eq!(view.anniversary.as_deref(), Some("2010-06-01"));
        assert_eq!(view.related.len(), 2);
        assert_eq!(view.related[0].value, "Sam Example");
        assert_eq!(view.related[0].types, vec!["spouse"]);
        for name in ["sweetheart", "partner"] {
            assert_eq!(related_type_to_apple_label(name), Some("Partner"));
        }
        assert_eq!(view.related[0].label.as_deref(), Some("Spouse"));
        assert_eq!(view.related[1].label.as_deref(), Some("Mentor"));
        assert_eq!(view.related[1].types.len(), 0);
        assert_eq!(view.urls[0].value, "https://example.test/alex");
        assert_eq!(view.note.as_deref(), Some("Line one\nLine two, with comma"));
        assert_eq!(view.categories, vec!["Friends", "Work"]);
        assert!(view.has_photo);
        let photo = view.photo.unwrap();
        assert_eq!(photo.media_type.as_deref(), Some("image/jpeg"));
        assert!(photo.inline_bytes.unwrap() > 0);
        assert_eq!(view.rev.as_deref(), Some("20260430T030520Z"));
        assert_eq!(view.properties.len(), card.properties.len());
        let photo_view = view
            .properties
            .iter()
            .find(|property| property.name == "PHOTO")
            .unwrap();
        assert!(
            matches!(&photo_view.value, PropertyValue::Text(text) if text.contains("base64 bytes omitted")),
            "embedded media is reported by size in properties"
        );
        let unknown = view
            .properties
            .iter()
            .find(|property| property.name == "X-UNKNOWN-EXTENSION")
            .unwrap();
        assert_eq!(
            unknown.params.get("X-PARAM").unwrap(),
            &vec!["1".to_owned()]
        );
        assert_eq!(unknown.value, PropertyValue::Text("keep me".into()));
        let adr = view
            .properties
            .iter()
            .find(|property| property.name == "ADR")
            .unwrap();
        assert_eq!(adr.group.as_deref(), Some("item3"));
        assert_eq!(adr.params.get("TYPE").unwrap(), &vec!["PREF".to_owned()]);
    }

    /// A non-ASCII address shorter than `mailto:` once panicked on a byte
    /// slice, and the release profile aborts on panic.
    #[test]
    fn non_ascii_contact_points_and_short_media_do_not_panic() {
        let input = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:联\r\nEMAIL:联系人@example.test\r\nEMAIL:联@x\r\nTEL:＋６５\r\nURL:见\r\nPHOTO;ENCODING=b:==\r\nLOGO:data:image/jpeg;base64,=\r\nEND:VCARD\r\n";
        let view = view(&VCard::parse(input).unwrap());
        assert_eq!(view.emails, vec!["联系人@example.test", "联@x"]);
        assert_eq!(view.phones, vec!["＋６５"]);
        assert_eq!(view.photo.unwrap().inline_bytes, Some(0));
        let mailto = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\nEMAIL:MAILTO:a@b.test\r\nEND:VCARD\r\n",
        )
        .unwrap();
        assert_eq!(super::view(&mailto).emails, vec!["a@b.test"]);
    }

    #[test]
    fn set_properties_keep_the_typed_invariants() {
        let property = |name: &str, value: PropertyValue| PropertyView {
            name: name.to_owned(),
            group: None,
            params: BTreeMap::new(),
            value,
        };
        let check = |view: PropertyView| {
            validate(
                &ContactPatch {
                    set_properties: vec![view],
                    ..ContactPatch::default()
                },
                false,
            )
        };
        assert!(check(property("FN", PropertyValue::Text(String::new()))).is_err());
        assert!(
            check(property(
                "N",
                PropertyValue::List((0..8).map(|i| i.to_string()).collect())
            ))
            .is_err()
        );
        assert!(
            check(property(
                "NOTE",
                PropertyValue::Text("x".repeat(MAX_NOTE_BYTES + 1))
            ))
            .is_err()
        );
        assert!(
            check(property(
                "TITLE",
                PropertyValue::Text("x".repeat(MAX_FIELD_BYTES + 1))
            ))
            .is_err()
        );
        assert!(
            check(property(
                "PHOTO",
                PropertyValue::Text("data:image/jpeg;base64,<12 base64 bytes omitted>".into())
            ))
            .is_err()
        );
        assert!(
            check(property(
                "PHOTO",
                PropertyValue::Text("data:image/jpeg;base64,/9j/4QC+".into())
            ))
            .is_ok()
        );
        assert!(check(property("X-OK", PropertyValue::Text("fine".into()))).is_ok());
    }

    #[test]
    fn rfc_card_reads_version_four_fields() {
        let card = VCard::parse(fixtures::RFC_V4).unwrap();
        let view = view(&card);
        assert_eq!(view.version, Some(Version::V4));
        assert_eq!(view.kind.as_deref(), Some("individual"));
        assert_eq!(view.birthday.as_deref(), Some("--02-03"));
        assert_eq!(view.anniversary.as_deref(), Some("2009-08-08"));
        assert_eq!(view.gender.unwrap().sex, "M");
        assert_eq!(view.languages, vec!["fr", "en"]);
        assert_eq!(view.phone_entries[0].types, vec!["work", "voice"]);
        assert!(view.phone_entries[0].preferred);
        assert!(!view.phone_entries[1].preferred);
        assert_eq!(view.related[0].value, "Jean Dupont");
        assert_eq!(view.related[0].types, vec!["friend"]);
        assert!(!view.related[0].uri);
        let photo = view.photo.unwrap();
        assert_eq!(photo.media_type.as_deref(), Some("image/jpeg"));
        assert!(photo.uri.is_none());
        assert_eq!(view.name.unwrap().suffixes, "ing. jr,M.Sc.");
    }

    #[test]
    fn patch_distinguishes_omitted_null_and_value() {
        let patch: ContactPatch = serde_json::from_str(r#"{"title": null, "note": "n"}"#).unwrap();
        assert_eq!(patch.title, Patch::Clear);
        assert_eq!(patch.note, Patch::Set("n".to_owned()));
        assert_eq!(patch.role, Patch::Keep);
        assert_eq!(patch.emails, Patch::Keep);
        let patch: ContactPatch = serde_json::from_str(r#"{"emails": ["a@b.test", {"value": "c@d.test", "types": ["work"], "preferred": true, "label": "Office"}]}"#).unwrap();
        let Patch::Set(emails) = patch.emails else {
            panic!("expected Set")
        };
        let second = emails[1].clone().into_entry();
        assert_eq!(second.types, vec!["work"]);
        assert!(second.preferred);
        assert_eq!(second.label.as_deref(), Some("Office"));
    }

    #[test]
    fn patch_schema_is_nullable_and_optional() {
        let schema = schemars::schema_for!(ContactPatch);
        let json = serde_json::to_value(&schema).unwrap();
        let required = json
            .get("required")
            .and_then(|value| value.as_array())
            .cloned()
            .unwrap_or_default();
        assert!(
            required.is_empty(),
            "no patch field is required: {required:?}"
        );
        let title = &json["properties"]["title"];
        let rendered = title.to_string();
        assert!(
            rendered.contains("null"),
            "title must be nullable: {rendered}"
        );
    }

    #[test]
    fn validation_rejects_bad_dates_sizes_and_conflicts() {
        let mut patch = ContactPatch {
            birthday: Patch::Set("15.04.1996".to_owned()),
            ..ContactPatch::default()
        };
        assert!(matches!(
            validate(&patch, false),
            Err(VcardError::Invalid(_))
        ));
        for bad in [
            "1996-13-01",
            "1996-02-30",
            "--02-30",
            "1997-02-29",
            "19960415",
            "--0415",
            "04-15",
            "tomorrow",
            "1996-04-15T00:00:00Z",
        ] {
            patch.birthday = Patch::Set(bad.to_owned());
            assert!(validate(&patch, false).is_err(), "{bad} must be rejected");
        }
        for good in ["1996-04-15", "--04-15", "2000-02-29", "--02-29"] {
            patch.birthday = Patch::Set(good.to_owned());
            validate(&patch, false).unwrap_or_else(|error| panic!("{good}: {error}"));
        }
        patch.birthday = Patch::Keep;
        patch.note = Patch::Set("x".repeat(MAX_NOTE_BYTES + 1));
        assert!(validate(&patch, false).is_err());
        patch.note = Patch::Keep;
        patch.title = Patch::Set("Boss".to_owned());
        patch.set_properties = vec![PropertyView {
            name: "TITLE".to_owned(),
            group: None,
            params: BTreeMap::new(),
            value: PropertyValue::Text("Other".into()),
        }];
        assert!(matches!(
            validate(&patch, false),
            Err(VcardError::Conflict(_))
        ));
        patch.set_properties.clear();
        patch.remove_properties = vec!["title".to_owned()];
        assert!(matches!(
            validate(&patch, false),
            Err(VcardError::Conflict(_))
        ));
        patch.remove_properties = vec!["UID".to_owned()];
        assert!(matches!(
            validate(&patch, false),
            Err(VcardError::Invalid(_))
        ));
        patch.remove_properties.clear();
        patch.full_name = Some("  ".to_owned());
        assert!(validate(&patch, false).is_err());
        let null: ContactPatch = serde_json::from_str(r#"{"full_name": null}"#).unwrap();
        let error = validate(&null, false).unwrap_err().to_string();
        assert!(error.contains("leave it out"), "{error}");
        assert!(
            validate(&ContactPatch::default(), true).is_err(),
            "create needs FN"
        );
        patch.full_name = Some("Alex".to_owned());
        patch.gender = Patch::Set(Gender {
            sex: "X".to_owned(),
            identity: String::new(),
        });
        assert!(validate(&patch, true).is_err());
        patch.gender = Patch::Keep;
        patch.photo = Patch::Set(Media {
            data_base64: Some("not base64!".to_owned()),
            media_type: Some("image/jpeg".to_owned()),
            ..Media::default()
        });
        assert!(validate(&patch, true).is_err());
        patch.photo = Patch::Set(Media {
            data_base64: Some("/9j/4QC+".to_owned()),
            media_type: Some("image/jpeg".to_owned()),
            ..Media::default()
        });
        validate(&patch, true).unwrap();
    }

    #[test]
    fn property_view_encodes_and_refuses_server_owned_names() {
        let adr = PropertyView {
            name: "adr".to_owned(),
            group: Some("item9".to_owned()),
            params: BTreeMap::from([("TYPE".to_owned(), vec!["home".to_owned()])]),
            value: PropertyValue::List(vec![
                String::new(),
                String::new(),
                "1 Way, Apt 2".into(),
                "Town".into(),
            ]),
        };
        let property = adr.to_property(Version::V4).unwrap();
        assert_eq!(property.name, "ADR");
        assert_eq!(property.value, ";;1 Way\\, Apt 2;Town;;;");
        assert_eq!(property.group.as_deref(), Some("item9"));
        let uid = PropertyView {
            name: "UID".to_owned(),
            group: None,
            params: BTreeMap::new(),
            value: PropertyValue::Text("x".into()),
        };
        assert!(uid.to_property(Version::V4).is_err());
        let gender = PropertyView {
            name: "GENDER".to_owned(),
            group: None,
            params: BTreeMap::new(),
            value: PropertyValue::Text("M".into()),
        };
        assert!(matches!(
            gender.to_property(Version::V3),
            Err(VcardError::Unrepresentable { .. })
        ));
        let injected = PropertyView {
            name: "NOTE".to_owned(),
            group: None,
            params: BTreeMap::from([("X-A".to_owned(), vec!["a\r\nEMAIL:x".to_owned()])]),
            value: PropertyValue::Text("x".into()),
        };
        assert!(injected.to_property(Version::V4).is_err());
    }

    #[test]
    fn the_placeholder_for_embedded_data_cannot_be_written_back() {
        let card = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:u\r\nFN:A\r\nLOGO:data:image/png;base64,AAAA\r\nEND:VCARD\r\n",
        )
        .unwrap();
        let logo = view(&card)
            .properties
            .into_iter()
            .find(|property| property.name == "LOGO")
            .unwrap();
        let patch = ContactPatch {
            set_properties: vec![logo],
            ..ContactPatch::default()
        };
        let error = validate(&patch, false).unwrap_err().to_string();
        assert!(error.contains("not returned"), "{error}");
    }
}
