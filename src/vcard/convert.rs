//! Conversion between vCard 3.0 (RFC 2426) and 4.0 (RFC 6350).
//!
//! Every standardized property either converts by rule or is refused by name:
//! nothing is dropped quietly. Extension (`X-`) properties pass through in
//! both directions because both versions permit them; the Apple spellings of
//! `KIND`, `MEMBER`, year-less dates and anniversaries are translated because
//! they are the vCard 3.0 forms of standardized 4.0 properties. The rules are
//! listed property by property in `docs/vcard-inventory.md`.

use super::registry::{self, apple};
use super::typed;
use super::{Property, VCard, VcardError, Version, syntax};
use crate::birthday;

/// Hands out `itemN` groups that no property in the card uses.
#[derive(Debug, Clone)]
pub struct GroupAllocator {
    next: u32,
}

impl GroupAllocator {
    pub fn for_card(card: &VCard) -> Self {
        let next = card
            .next_group()
            .strip_prefix("item")
            .and_then(|number| number.parse().ok())
            .unwrap_or(1);
        Self { next }
    }

    pub fn allocate(&mut self) -> String {
        let group = format!("item{}", self.next);
        self.next += 1;
        group
    }
}

/// Convert a whole card. Returns the card unchanged when it already has the
/// target version.
pub fn convert(card: &VCard, target: Version) -> Result<VCard, VcardError> {
    if card.version == target {
        return Ok(card.clone());
    }
    let mut groups = GroupAllocator::for_card(card);
    let properties =
        convert_properties(card.properties.clone(), card.version, target, &mut groups)?;
    Ok(VCard {
        version: target,
        properties,
    })
}

/// Convert a list of properties from one version to another. The list is
/// converted as a unit because some rules pair properties (`SORT-STRING` with
/// `N`, `LABEL` with `ADR`, an Apple date with its label).
pub fn convert_properties(
    properties: Vec<Property>,
    from: Version,
    to: Version,
    groups: &mut GroupAllocator,
) -> Result<Vec<Property>, VcardError> {
    if from == to {
        return Ok(properties);
    }
    let mut refused: Vec<String> = Vec::new();
    let converted = match to {
        Version::V4 => to_v4(properties, &mut refused),
        Version::V3 => to_v3(properties, groups, &mut refused),
    };
    if refused.is_empty() {
        Ok(converted)
    } else {
        refused.sort();
        refused.dedup();
        Err(VcardError::Unrepresentable {
            version: to,
            items: refused.join(", "),
        })
    }
}

fn to_v4(properties: Vec<Property>, refused: &mut Vec<String>) -> Vec<Property> {
    let (anniversary_groups, adr_groups) = v4_pairings(&properties);
    let mut sort_as: Option<String> = None;
    let mut labels_for_adr: Vec<(String, String)> = Vec::new();
    let mut output = Vec::with_capacity(properties.len());

    for mut property in properties {
        let name = property.name.to_ascii_uppercase();
        if !registry::defined_in(&name, Version::V4) && property.value.trim().is_empty() {
            // An empty 3.0-only property (`MAILER:` on Apple exports) carries
            // nothing, so dropping it loses nothing.
            continue;
        }
        match name.as_str() {
            "NAME" | "PROFILE" | "MAILER" | "CLASS" | "AGENT" => {
                refused.push(name);
                continue;
            }
            "SORT-STRING" => {
                sort_as = Some(syntax::unescape_text(&property.value));
                continue;
            }
            "LABEL" => {
                match property
                    .group
                    .as_deref()
                    .filter(|group| adr_groups.iter().any(|adr| adr.eq_ignore_ascii_case(group)))
                {
                    Some(group) => labels_for_adr
                        .push((group.to_owned(), syntax::unescape_text(&property.value))),
                    None => refused.push("LABEL (no ADR in its group)".to_owned()),
                }
                continue;
            }
            _ => {}
        }
        if property.is(apple::LABEL)
            && property.group.as_deref().is_some_and(|group| {
                anniversary_groups
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(group))
            })
        {
            continue;
        }
        if property.is(apple::DATE)
            && property.group.as_deref().is_some_and(|group| {
                anniversary_groups
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(group))
            })
        {
            match birthday::parse_property(&property) {
                Some(date) => {
                    let (value, _) = date.vcard_value(Version::V4);
                    output.push(Property::new("ANNIVERSARY", value));
                }
                None => refused.push(format!("{} (not a date)", apple::DATE)),
            }
            continue;
        }
        if property.is(apple::KIND) {
            "KIND".clone_into(&mut property.name);
            property.value = syntax::escape_text(syntax::unescape_text(&property.value).trim());
        } else if property.is(apple::MEMBER) {
            "MEMBER".clone_into(&mut property.name);
        }

        let (pref, encoding_base64) = v4_params(&mut property, &name, refused);
        if pref {
            property.set_param("PREF", vec!["1".to_owned()]);
        }
        if !v4_value(&mut property, &name, encoding_base64, refused) {
            continue;
        }
        output.push(property);
    }

    if let Some(sort_as) = sort_as {
        match output.iter_mut().find(|property| property.is("N")) {
            Some(n) => n.set_param("SORT-AS", vec![sort_as]),
            None => refused.push("SORT-STRING (no N to carry SORT-AS)".to_owned()),
        }
    }
    for (group, label) in labels_for_adr {
        if let Some(adr) = output
            .iter_mut()
            .find(|property| property.is("ADR") && property.in_group(&group))
        {
            adr.set_param("LABEL", vec![label]);
        }
    }
    output
}

fn to_v3(
    properties: Vec<Property>,
    groups: &mut GroupAllocator,
    refused: &mut Vec<String>,
) -> Vec<Property> {
    // RFC 6350 PREF ranks every instance; RFC 2426 marks one. The lowest rank
    // per property name becomes TYPE=PREF, and any other rank is dropped,
    // which is the one documented lossy step in this direction.
    let mut lowest_pref: Vec<(String, u32)> = Vec::new();
    for property in &properties {
        if let Some(rank) = pref_rank(property) {
            let key = property.name.to_ascii_uppercase();
            match lowest_pref.iter_mut().find(|(name, _)| *name == key) {
                Some((_, lowest)) => *lowest = (*lowest).min(rank),
                None => lowest_pref.push((key, rank)),
            }
        }
    }
    let labelled_groups: Vec<String> = properties
        .iter()
        .filter(|property| property.is(apple::LABEL))
        .filter_map(|property| property.group.clone())
        .collect();
    let mut output = Vec::with_capacity(properties.len());
    let mut sort_strings: Vec<String> = Vec::new();

    for mut property in properties {
        let name = property.name.to_ascii_uppercase();
        if !registry::defined_in(&name, Version::V3) && property.value.trim().is_empty() {
            continue;
        }
        match name.as_str() {
            "GENDER" | "LANG" | "XML" | "CLIENTPIDMAP" => {
                refused.push(name);
                continue;
            }
            "KIND" => apple::KIND.clone_into(&mut property.name),
            "MEMBER" => apple::MEMBER.clone_into(&mut property.name),
            "RELATED" => {
                v3_related(property, groups, &labelled_groups, &mut output, refused);
                continue;
            }
            "ANNIVERSARY" => {
                v3_anniversary(&property, groups, &mut output, refused);
                continue;
            }
            _ => {}
        }

        let outcome = v3_params(
            &mut property,
            &name,
            &lowest_pref,
            &mut sort_strings,
            refused,
        );
        if outcome.make_pref {
            add_type(&mut property, "PREF");
        }
        if name == "EMAIL" && !property.has_type("INTERNET") {
            add_type(&mut property, "INTERNET");
        }
        if !v3_value(&mut property, &name, outcome.pending_mediatype, refused) {
            continue;
        }
        if let Some(label) = outcome.label_param {
            let group = property.group.clone().unwrap_or_else(|| groups.allocate());
            property.group = Some(group.clone());
            let types: Vec<&str> = property.param_values("TYPE");
            let types: Vec<String> = types.iter().map(|value| (*value).to_owned()).collect();
            let mut label_property =
                Property::new("LABEL", syntax::escape_text(&label)).with_group(Some(group));
            label_property.set_param("TYPE", types);
            output.push(property);
            output.push(label_property);
            continue;
        }
        output.push(property);
    }
    if let Some(sort_string) = sort_strings.into_iter().next() {
        output.push(Property::new(
            "SORT-STRING",
            syntax::escape_text(&sort_string),
        ));
    }
    output
}

/// Groups whose `X-ABLabel` marks an Apple anniversary date, and groups that
/// hold an `ADR` (for pairing a 3.0 `LABEL` property).
fn v4_pairings(properties: &[Property]) -> (Vec<String>, Vec<String>) {
    let anniversary_groups = properties
        .iter()
        .filter(|property| property.is(apple::LABEL))
        .filter(|property| {
            apple::decode_label(&syntax::unescape_text(&property.value))
                .eq_ignore_ascii_case("anniversary")
        })
        .filter_map(|property| property.group.clone())
        .filter(|group| {
            properties
                .iter()
                .any(|property| property.is(apple::DATE) && property.in_group(group))
        })
        .collect();
    let adr_groups = properties
        .iter()
        .filter(|property| property.is("ADR"))
        .filter_map(|property| property.group.clone())
        .collect();
    (anniversary_groups, adr_groups)
}

/// `RELATED;VALUE=text` becomes Apple's `X-ABRELATEDNAMES` with the relation
/// as its group label; a URI relation has no 3.0 form and is refused.
fn v3_related(
    property: Property,
    groups: &mut GroupAllocator,
    labelled_groups: &[String],
    output: &mut Vec<Property>,
    refused: &mut Vec<String>,
) {
    let is_text = property
        .param_values("VALUE")
        .first()
        .is_some_and(|value| value.eq_ignore_ascii_case("text"));
    if !is_text {
        refused.push("RELATED (URI value; vCard 3.0 relations are names)".to_owned());
        return;
    }
    let group = property.group.clone().unwrap_or_else(|| groups.allocate());
    let has_label = labelled_groups
        .iter()
        .any(|labelled| labelled.eq_ignore_ascii_case(&group));
    let types = typed::types_of(&property);
    let label = types
        .first()
        .and_then(|relation| typed::related_type_to_apple_label(relation))
        .map(apple::encode_builtin_label)
        .or_else(|| types.first().map(|relation| capitalize(relation)));
    output
        .push(Property::new(apple::RELATED_NAMES, property.value).with_group(Some(group.clone())));
    if !has_label && let Some(label) = label {
        output
            .push(Property::new(apple::LABEL, syntax::escape_text(&label)).with_group(Some(group)));
    }
}

/// `ANNIVERSARY` becomes an Apple `X-ABDATE` labelled Anniversary.
fn v3_anniversary(
    property: &Property,
    groups: &mut GroupAllocator,
    output: &mut Vec<Property>,
    refused: &mut Vec<String>,
) {
    let Some(date) = birthday::parse_property(property) else {
        refused.push("ANNIVERSARY (not a plain date)".to_owned());
        return;
    };
    let group = property.group.clone().unwrap_or_else(|| groups.allocate());
    let (value, omit) = date.vcard_value(Version::V3);
    let mut date_property = Property::new(apple::DATE, value)
        .with_group(Some(group.clone()))
        .with_param("TYPE", &["PREF"]);
    if let Some((param, placeholder)) = omit {
        date_property.set_param(param, vec![placeholder.to_owned()]);
    }
    output.push(date_property);
    output.push(
        Property::new(apple::LABEL, apple::encode_builtin_label("Anniversary"))
            .with_group(Some(group)),
    );
}

/// Parameter rules for 3.0 to 4.0. Returns whether `TYPE=PREF` was seen and
/// whether the value is base64 inline data.
fn v4_params(property: &mut Property, name: &str, refused: &mut Vec<String>) -> (bool, bool) {
    let mut params = Vec::with_capacity(property.params.len());
    let mut pref = false;
    let mut encoding_base64 = false;
    for param in std::mem::take(&mut property.params) {
        if param.is("TYPE") {
            let mut values = Vec::new();
            for value in param.values {
                if value.text.eq_ignore_ascii_case("PREF") {
                    pref = true;
                } else if name == "EMAIL" && value.text.eq_ignore_ascii_case("INTERNET") {
                    // RFC 2426 default, meaningless in RFC 6350.
                } else {
                    values.push(value);
                }
            }
            if !values.is_empty() {
                params.push(super::Param {
                    name: param.name,
                    values,
                });
            }
        } else if param.is("ENCODING") {
            if param.texts().all(|value| {
                value.eq_ignore_ascii_case("b") || value.eq_ignore_ascii_case("BASE64")
            }) && registry::is_media(name)
            {
                encoding_base64 = true;
            } else {
                refused.push(format!("parameter ENCODING on {name}"));
            }
        } else if param.is("CHARSET") {
            // UTF-8 is the only encoding either version permits here.
        } else if param.is("CONTEXT") {
            refused.push(format!("parameter CONTEXT on {name}"));
        } else {
            params.push(param);
        }
    }
    property.params = params;
    (pref, encoding_base64)
}

/// Value rules for 3.0 to 4.0: inline media, dates, `GEO`, `TZ`. Returns
/// false when the property was refused and must not be emitted.
fn v4_value(
    property: &mut Property,
    name: &str,
    encoding_base64: bool,
    refused: &mut Vec<String>,
) -> bool {
    if encoding_base64 {
        let subtype = property
            .param_values("TYPE")
            .first()
            .map(|value| value.to_ascii_lowercase());
        property.remove_param("TYPE");
        let media_type = media_type_for(name, subtype.as_deref());
        property.set_param("MEDIATYPE", vec![media_type.clone()]);
        property.value = format!(
            "data:{media_type};base64,{}",
            syntax::strip_line_breaks(property.value.trim())
        );
    }
    if name == "BDAY" || name == "ANNIVERSARY" {
        if let Some(date) = birthday::parse_property(property)
            && !property.value.contains(['T', 't'])
        {
            property.remove_param(apple::OMIT_YEAR);
            property.value = date.vcard_value(Version::V4).0;
        } else if property.param(apple::OMIT_YEAR).is_some() {
            refused.push(format!(
                "{name} (omit-year marker on a value that is not a date)"
            ));
            return false;
        }
    }
    if name == "GEO" {
        let components = property.components();
        if components.len() == 2 && components.iter().all(|c| c.trim().parse::<f64>().is_ok()) {
            property.value = format!("geo:{},{}", components[0].trim(), components[1].trim());
        } else if !property
            .value
            .trim()
            .to_ascii_lowercase()
            .starts_with("geo:")
        {
            refused.push("GEO (not lat;lon)".to_owned());
            return false;
        }
    }
    if name == "TZ"
        && !property
            .param_values("VALUE")
            .first()
            .is_some_and(|value| value.eq_ignore_ascii_case("text"))
        && let Some(offset) = utc_offset_extended_to_basic(property.value.trim())
    {
        property.value = offset;
        property.set_param("VALUE", vec!["utc-offset".to_owned()]);
    }
    true
}

struct V3Params {
    make_pref: bool,
    label_param: Option<String>,
    pending_mediatype: Option<String>,
}

/// Parameter rules for 4.0 to 3.0.
fn v3_params(
    property: &mut Property,
    name: &str,
    lowest_pref: &[(String, u32)],
    sort_strings: &mut Vec<String>,
    refused: &mut Vec<String>,
) -> V3Params {
    let mut params = Vec::with_capacity(property.params.len());
    let mut outcome = V3Params {
        make_pref: false,
        label_param: None,
        pending_mediatype: None,
    };
    for param in std::mem::take(&mut property.params) {
        if param.is("PREF") {
            let rank = param
                .texts()
                .next()
                .and_then(|value| value.trim().parse::<u32>().ok());
            let lowest = lowest_pref
                .iter()
                .find(|(candidate, _)| candidate == name)
                .map(|(_, rank)| *rank);
            if rank.is_some() && rank == lowest {
                outcome.make_pref = true;
            }
        } else if param.is("ALTID") || param.is("PID") || param.is("GEO") || param.is("TZ") {
            refused.push(format!(
                "parameter {} on {name}",
                param.name.to_ascii_uppercase()
            ));
        } else if param.is("MEDIATYPE") {
            outcome.pending_mediatype = param.texts().next().map(ToOwned::to_owned);
        } else if param.is("CALSCALE") {
            if !param
                .texts()
                .all(|value| value.eq_ignore_ascii_case("gregorian"))
            {
                refused.push(format!("parameter CALSCALE on {name}"));
            }
        } else if param.is("SORT-AS") {
            if name == "N" {
                sort_strings.extend(param.texts().map(ToOwned::to_owned));
            } else {
                refused.push(format!("parameter SORT-AS on {name}"));
            }
        } else if param.is("LABEL") && name == "ADR" {
            outcome.label_param = param.texts().next().map(ToOwned::to_owned);
        } else {
            params.push(param);
        }
    }
    property.params = params;
    outcome
}

/// Value rules for 4.0 to 3.0: `data:` URIs, dates, `GEO`, `TZ`. Returns
/// false when the property was refused and must not be emitted.
fn v3_value(
    property: &mut Property,
    name: &str,
    mut pending_mediatype: Option<String>,
    refused: &mut Vec<String>,
) -> bool {
    if registry::is_media(name) {
        let value = property.value.trim().to_owned();
        if let Some(rest) = value.strip_prefix("data:") {
            let Some((meta, data)) = rest.split_once(',') else {
                refused.push(format!("{name} (malformed data URI)"));
                return false;
            };
            let mut meta_parts = meta.split(';');
            let media_type = meta_parts.next().unwrap_or_default();
            if !meta_parts.any(|part| part.eq_ignore_ascii_case("base64")) {
                refused.push(format!("{name} (data URI that is not base64)"));
                return false;
            }
            property.set_param("ENCODING", vec!["b".to_owned()]);
            property.set_param("TYPE", vec![subtype_for(media_type).to_ascii_uppercase()]);
            data.clone_into(&mut property.value);
            pending_mediatype = None;
        } else if let Some(media_type) = pending_mediatype.take() {
            property.set_param("TYPE", vec![subtype_for(&media_type).to_ascii_uppercase()]);
            if property.param("VALUE").is_none() {
                property.set_param("VALUE", vec!["uri".to_owned()]);
            }
        }
    }
    if pending_mediatype.is_some() {
        refused.push(format!("parameter MEDIATYPE on {name}"));
    }
    if name == "BDAY"
        && let Some(date) = birthday::parse_property(property)
        && !property.value.contains(['T', 't'])
    {
        let (value, omit) = date.vcard_value(Version::V3);
        property.value = value;
        if let Some((param, placeholder)) = omit {
            property.set_param(param, vec![placeholder.to_owned()]);
        }
    }
    if name == "GEO" {
        let value = property.value.trim();
        match value
            .strip_prefix("geo:")
            .or_else(|| value.strip_prefix("GEO:"))
            .and_then(|rest| rest.split_once(','))
        {
            Some((lat, lon))
                if lat.parse::<f64>().is_ok()
                    && lon
                        .split(';')
                        .next()
                        .is_some_and(|l| l.parse::<f64>().is_ok()) =>
            {
                property.value = format!("{lat};{}", lon.split(';').next().unwrap_or_default());
            }
            _ => {
                refused.push("GEO (not a geo: URI)".to_owned());
                return false;
            }
        }
    }
    if name == "TZ" {
        if let Some(extended) = utc_offset_basic_to_extended(property.value.trim()) {
            property.value = extended;
            property.remove_param("VALUE");
        } else if property.param("VALUE").is_none() {
            property.set_param("VALUE", vec!["text".to_owned()]);
        }
    }
    true
}

fn pref_rank(property: &Property) -> Option<u32> {
    property
        .param_values("PREF")
        .first()
        .and_then(|value| value.trim().parse::<u32>().ok())
}

fn add_type(property: &mut Property, value: &str) {
    match property.params.iter_mut().find(|param| param.is("TYPE")) {
        Some(param) => param.values.push(super::ParamValue::new(value)),
        None => property.params.push(super::Param::new("TYPE", [value])),
    }
}

fn capitalize(value: &str) -> String {
    let mut chars = value.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().collect::<String>() + chars.as_str()
    })
}

/// vCard 3.0 `TYPE=JPEG` to an IANA media type for the property's class.
fn media_type_for(name: &str, subtype: Option<&str>) -> String {
    let class = match name.to_ascii_uppercase().as_str() {
        "SOUND" => "audio",
        "KEY" => "application",
        _ => "image",
    };
    match subtype.map(str::to_ascii_lowercase).as_deref() {
        None | Some("") => "application/octet-stream".to_owned(),
        Some("wave") => "audio/wav".to_owned(),
        Some("pgp") => "application/pgp-keys".to_owned(),
        Some("x509") => "application/x-x509-user-cert".to_owned(),
        Some(subtype) => format!("{class}/{subtype}"),
    }
}

/// IANA media type to the vCard 3.0 `TYPE` subtype.
fn subtype_for(media_type: &str) -> String {
    match media_type.to_ascii_lowercase().as_str() {
        "audio/wav" | "audio/x-wav" => "WAVE".to_owned(),
        "application/pgp-keys" => "PGP".to_owned(),
        "application/x-x509-user-cert" | "application/x-x509-ca-cert" => "X509".to_owned(),
        other => other
            .split_once('/')
            .map_or(other, |(_, subtype)| subtype)
            .to_owned(),
    }
}

fn utc_offset_extended_to_basic(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    if (bytes.len() == 6 && (bytes[0] == b'+' || bytes[0] == b'-') && bytes[3] == b':')
        && value[1..3].chars().all(|c| c.is_ascii_digit())
        && value[4..6].chars().all(|c| c.is_ascii_digit())
    {
        return Some(format!("{}{}{}", &value[..1], &value[1..3], &value[4..6]));
    }
    None
}

fn utc_offset_basic_to_extended(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    if bytes.len() == 5
        && (bytes[0] == b'+' || bytes[0] == b'-')
        && value[1..].chars().all(|c| c.is_ascii_digit())
    {
        return Some(format!("{}{}:{}", &value[..1], &value[1..3], &value[3..5]));
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::super::fixtures;
    use super::*;

    fn line(card: &VCard, name: &str) -> String {
        card.serialize()
            .lines()
            .find(|line| {
                line.split(':').next().is_some_and(|head| {
                    head.split(';')
                        .next()
                        .unwrap_or_default()
                        .rsplit('.')
                        .next()
                        .unwrap_or_default()
                        .eq_ignore_ascii_case(name)
                })
            })
            .map(ToOwned::to_owned)
            .unwrap_or_default()
    }

    #[test]
    fn apple_card_upgrades_to_rfc_6350() {
        let card = VCard::parse(fixtures::APPLE_V3).unwrap();
        let v4 = convert(&card, Version::V4).unwrap();
        assert_eq!(v4.version, Version::V4);
        assert_eq!(line(&v4, "BDAY"), "BDAY:--0415");
        assert_eq!(line(&v4, "ANNIVERSARY"), "ANNIVERSARY:20100601");
        assert!(v4.find(apple::DATE).is_none());
        assert!(
            !v4.properties
                .iter()
                .any(|p| p.is(apple::LABEL) && p.in_group("item4")),
            "the anniversary label leaves with its date"
        );
        let email = v4.find("EMAIL").unwrap();
        assert_eq!(email.param_values("PREF"), vec!["1"]);
        assert!(!email.has_type("INTERNET"));
        assert!(!email.has_type("PREF"));
        assert_eq!(
            email.group.as_deref(),
            Some("item1"),
            "groups and labels survive"
        );
        let photo = v4.find("PHOTO").unwrap();
        assert!(photo.value.starts_with("data:image/jpeg;base64,/9j/4QC+"));
        assert_eq!(photo.param_values("MEDIATYPE"), vec!["image/jpeg"]);
        assert!(photo.param("ENCODING").is_none());
        assert!(
            photo.param("X-ABCROP-RECTANGLE").is_some(),
            "Apple parameters pass through"
        );
        let adr = v4.find("ADR").unwrap();
        assert!(adr.param("CHARSET").is_none());
        // Unknown and Apple extensions are untouched.
        assert_eq!(
            line(&v4, "X-UNKNOWN-EXTENSION"),
            "X-UNKNOWN-EXTENSION;X-PARAM=1:keep me"
        );
        assert!(v4.find(apple::RELATED_NAMES).is_some());
        // 3.0-only fossils are refused by name, never dropped.
        assert!(
            v4.find("MAILER").is_none(),
            "an empty MAILER: carries nothing"
        );
        let mut with_class = card;
        with_class.properties.push(Property::new("CLASS", "PUBLIC"));
        let error = convert(&with_class, Version::V4).unwrap_err();
        assert!(
            matches!(&error, VcardError::Unrepresentable { items, .. } if items == "CLASS"),
            "{error}"
        );
    }

    #[test]
    fn rfc_card_downgrades_to_apple_compatible_3_0() {
        let card = VCard::parse(fixtures::RFC_V4).unwrap();
        // GENDER, LANG and CLIENTPIDMAP have no 3.0 form and are refused by name.
        let error = convert(&card, Version::V3).unwrap_err();
        let VcardError::Unrepresentable { items, version } = &error else {
            panic!("{error}")
        };
        assert_eq!(*version, Version::V3);
        for name in ["GENDER", "LANG", "CLIENTPIDMAP"] {
            assert!(items.contains(name), "{items}");
        }
        let mut representable = card;
        representable
            .properties
            .retain(|p| !(p.is("GENDER") || p.is("LANG") || p.is("CLIENTPIDMAP")));
        if let Some(org) = representable.properties.iter_mut().find(|p| p.is("ORG")) {
            org.remove_param("SORT-AS");
        }
        let v3 = convert(&representable, Version::V3).unwrap();
        assert_eq!(v3.version, Version::V3);
        assert_eq!(line(&v3, "BDAY"), "BDAY;X-APPLE-OMIT-YEAR=1604:1604-02-03");
        assert!(v3.find("ANNIVERSARY").is_none());
        let date = v3.find(apple::DATE).unwrap();
        assert_eq!(date.value, "2009-08-08");
        let group = date.group.clone().unwrap();
        let label = v3
            .properties
            .iter()
            .find(|p| p.is(apple::LABEL) && p.in_group(&group))
            .unwrap();
        assert_eq!(label.value, "_$!<Anniversary>!$_");
        let tel = v3.find("TEL").unwrap();
        assert!(tel.has_type("PREF"));
        assert!(tel.param("PREF").is_none());
        let email = v3.find("EMAIL").unwrap();
        assert!(email.has_type("INTERNET"));
        let photo = v3.find("PHOTO").unwrap();
        assert_eq!(photo.param_values("ENCODING"), vec!["b"]);
        assert_eq!(photo.param_values("TYPE"), vec!["JPEG"]);
        assert_eq!(photo.value, "/9j/4QC+RXhpZgAATU0AKg");
        assert_eq!(v3.find("GEO").unwrap().value, "46.772673;-71.282945");
        assert_eq!(v3.find("TZ").unwrap().value, "-05:00");
        let related = v3.find(apple::RELATED_NAMES).unwrap();
        assert_eq!(related.value, "Jean Dupont");
        let related_group = related.group.clone().unwrap();
        let related_label = v3
            .properties
            .iter()
            .find(|p| p.is(apple::LABEL) && p.in_group(&related_group))
            .unwrap();
        assert_eq!(related_label.value, "_$!<Friend>!$_");
        // The ADR LABEL parameter became a grouped LABEL property.
        let label = v3.find("LABEL").unwrap();
        assert_eq!(label.group, v3.find("ADR").unwrap().group);
        assert!(label.has_type("work"));
        assert_eq!(v3.find(apple::KIND).unwrap().value, "individual");
    }

    #[test]
    fn org_sort_as_and_altid_are_refused_downgrading() {
        let card = VCard::parse(fixtures::RFC_V4).unwrap();
        let mut only_org = VCard::new(Version::V4);
        only_org.properties.push(card.find("ORG").unwrap().clone());
        only_org.properties.push(Property::new("FN", "x"));
        let error = convert(&only_org, Version::V3).unwrap_err();
        assert!(error.to_string().contains("SORT-AS on ORG"), "{error}");
        let mut altid = VCard::new(Version::V4);
        altid
            .properties
            .push(Property::new("FN", "x").with_param("ALTID", &["1"]));
        let error = convert(&altid, Version::V3).unwrap_err();
        assert!(error.to_string().contains("ALTID on FN"), "{error}");
    }

    #[test]
    fn label_and_sort_string_pair_with_their_properties() {
        let input = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:A\r\nN:A;B;;;\r\nSORT-STRING:B\r\nitem1.ADR;TYPE=HOME:;;1 Way;Town;;;\r\nitem1.LABEL;TYPE=HOME:1 Way\\nTown\r\nEND:VCARD\r\n";
        let v4 = convert(&VCard::parse(input).unwrap(), Version::V4).unwrap();
        assert_eq!(v4.find("N").unwrap().param_values("SORT-AS"), vec!["B"]);
        assert_eq!(
            v4.find("ADR").unwrap().param_values("LABEL"),
            vec!["1 Way\nTown"]
        );
        assert!(v4.find("LABEL").is_none());
        assert!(v4.find("SORT-STRING").is_none());
        let back = convert(&v4, Version::V3).unwrap();
        assert_eq!(back.find("SORT-STRING").unwrap().value, "B");
        let label = back.find("LABEL").unwrap();
        assert_eq!(label.group.as_deref(), Some("item1"));
        assert_eq!(label.value, "1 Way\\nTown");
        assert!(label.has_type("HOME"));
    }

    #[test]
    fn round_trip_three_four_three_preserves_the_apple_card() {
        let card = VCard::parse(fixtures::APPLE_V3).unwrap();
        let back = convert(&convert(&card, Version::V4).unwrap(), Version::V3).unwrap();
        let before = typed::view(&card);
        let after = typed::view(&back);
        assert_eq!(before.birthday, after.birthday);
        assert_eq!(before.anniversary, after.anniversary);
        assert_eq!(before.email_entries, after.email_entries);
        assert_eq!(before.phone_entries, after.phone_entries);
        assert_eq!(before.addresses, after.addresses);
        assert_eq!(before.related, after.related);
        assert_eq!(before.photo, after.photo);
        assert_eq!(before.name, after.name);
        assert_eq!(before.note, after.note);
        assert!(back.find("X-UNKNOWN-EXTENSION").is_some());
    }

    #[test]
    fn media_types_map_both_ways() {
        assert_eq!(media_type_for("PHOTO", Some("JPEG")), "image/jpeg");
        assert_eq!(media_type_for("SOUND", Some("WAVE")), "audio/wav");
        assert_eq!(media_type_for("KEY", Some("PGP")), "application/pgp-keys");
        assert_eq!(media_type_for("PHOTO", None), "application/octet-stream");
        assert_eq!(subtype_for("image/png"), "png");
        assert_eq!(subtype_for("audio/wav"), "WAVE");
        assert_eq!(
            utc_offset_extended_to_basic("-05:00").as_deref(),
            Some("-0500")
        );
        assert_eq!(
            utc_offset_basic_to_extended("+0800").as_deref(),
            Some("+08:00")
        );
        assert_eq!(utc_offset_extended_to_basic("Asia/Singapore"), None);
    }
}
