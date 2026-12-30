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
        self.next = self.next.saturating_add(1);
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

/// Constructs in `card` that its own version does not define: a 4.0-only
/// property or parameter in a 3.0 card, or the reverse (`TYPE=PREF` counts as
/// 3.0-only, since RFC 6350 ranks with `PREF=n`), and a `BDAY` or
/// `ANNIVERSARY` in the other version's date form. Extension properties are
/// never foreign by name; their parameters are judged like everyone's. A server that stores the
/// parsed properties and renders whatever version a reader asks for produces
/// exactly such cards, which is how a "VERSION:3.0 card carrying GENDER and
/// PREF=1" is told apart from a vCard 3.0 card. Sorted and deduplicated.
pub fn foreign(card: &VCard) -> Vec<String> {
    let mut found = Vec::new();
    for property in &card.properties {
        found.extend(foreign_in(property, card.version));
    }
    found.sort();
    found.dedup();
    found
}

/// Like [`foreign`], every part with the value of its property.
pub fn foreign_parts(card: &VCard) -> Vec<(String, String)> {
    let of = |property: &Property| {
        let value = property.value.clone();
        foreign_in(property, card.version)
            .into_iter()
            .map(move |part| (part, value.clone()))
    };
    card.properties.iter().flat_map(of).collect()
}

fn foreign_in(property: &Property, version: Version) -> Vec<String> {
    let name = property.name.to_ascii_uppercase();
    // An extension is defined everywhere by name; its parameters follow the
    // version like everyone's, which is how the whole-card converter treats
    // them (`X-ABDATE;TYPE=PREF` becomes `X-ABDATE;PREF=1` in 4.0 and back).
    if !registry::defined_in(&name, version) {
        return vec![name];
    }
    let mut found = Vec::new();
    if date_form_is_foreign(property, version) {
        found.push(format!("{name} (date form)"));
    }
    for param in &property.params {
        let param_name = param.name.to_ascii_uppercase();
        if !registry::param_defined_in(&param_name, version) {
            found.push(format!("{param_name} on {name}"));
        } else if version == Version::V4
            && param.is("TYPE")
            && param
                .texts()
                .any(|value| value.eq_ignore_ascii_case("PREF"))
        {
            found.push(format!("TYPE=PREF on {name}"));
        }
    }
    found
}

/// RFC 6350 dates are basic (`19960415`, `--0415`); RFC 2426 dates are
/// extended and complete (`1996-04-15`), with no year-less form at all,
/// which is why Apple marks one with `X-APPLE-OMIT-YEAR` on `1604-04-15`.
/// Stalwart renders a year-less date as `--04-15` in 3.0; that is foreign
/// and normalizes to Apple's form. A `BDAY` or `ANNIVERSARY` this service can
/// read as a date but which is written in the other version's form is
/// foreign. Values that are not dates (`VALUE=text`) are left alone.
fn date_form_is_foreign(property: &Property, version: Version) -> bool {
    if !(property.is("BDAY") || property.is("ANNIVERSARY"))
        || birthday::parse_property(property).is_none()
    {
        return false;
    }
    let value = property.value.trim();
    let date_part = value.split_once(['T', 't']).map_or(value, |(date, _)| date);
    let yearless = date_part.starts_with("--");
    let dashed = date_part.trim_start_matches('-').contains('-');
    match version {
        Version::V4 => dashed,
        Version::V3 => yearless || !dashed,
    }
}

/// Bring every construct `foreign` lists into the card's own version and
/// leave everything else exactly as it is. The foreign properties are
/// converted together (so `PREF` ranks compare across them) and placed where
/// the first of them stood; a card with nothing foreign comes back equal.
/// Refuses, by name, what the version cannot hold.
pub fn normalize(card: &VCard) -> Result<VCard, VcardError> {
    let version = card.version;
    let other = match version {
        Version::V3 => Version::V4,
        Version::V4 => Version::V3,
    };
    let mut groups = GroupAllocator::for_card(card);
    let mut in_batch: Vec<bool> = card
        .properties
        .iter()
        .map(|property| !foreign_in(property, version).is_empty())
        .collect();
    if !in_batch.iter().any(|flag| *flag) {
        return Ok(card.clone());
    }
    // A 3.0 construct converts onto a partner that may itself be clean:
    // `SORT-STRING` onto `N`, a grouped `LABEL` onto the `ADR` of its group. A
    // 4.0 `RELATED` depends on the `X-ABLabel` of its group in the same way.
    // The partner joins the batch so the pairing rule can find it.
    let partners: Vec<usize> = card
        .properties
        .iter()
        .enumerate()
        .filter(|(index, _)| in_batch[*index])
        .filter_map(|(_, property)| partner_of(card, property))
        .collect();
    for index in partners {
        in_batch[index] = true;
    }
    let mut kept = Vec::with_capacity(card.properties.len());
    let mut batch = Vec::new();
    let mut at = None;
    for (property, foreign) in card.properties.iter().zip(&in_batch) {
        if *foreign {
            at.get_or_insert(kept.len());
            batch.push(property.clone());
        } else {
            kept.push(property.clone());
        }
    }
    let converted = convert_properties(batch, other, version, &mut groups)?;
    let at = at.unwrap_or(kept.len());
    kept.splice(at..at, converted);
    Ok(VCard {
        version,
        properties: kept,
    })
}

fn partner_of(card: &VCard, property: &Property) -> Option<usize> {
    let name = property.name.to_ascii_uppercase();
    if registry::defined_in(&name, card.version) {
        return None;
    }
    let partner = match name.as_str() {
        "SORT-STRING" => return card.properties.iter().position(|p| p.is("N")),
        "LABEL" => "ADR",
        "RELATED" => apple::LABEL,
        _ => return None,
    };
    let group = property.group.as_deref()?;
    card.properties
        .iter()
        .position(|p| p.is(partner) && p.in_group(group))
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
                    // RFC 6350 §6.3.1 writes the LABEL parameter with the
                    // same backslash escapes as the 3.0 property value, so
                    // the text moves verbatim rather than being re-escaped.
                    Some(group) => labels_for_adr.push((group.to_owned(), property.value.clone())),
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
    let group_labels = group_labels(&properties);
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
            "KIND" => {
                // Apple and Stalwart use the X- spelling for groups only; any
                // other kind written there reads as "a group" to them. The
                // RFC default `individual` says nothing and is dropped.
                let kind = syntax::unescape_text(&property.value)
                    .trim()
                    .to_ascii_lowercase();
                match kind.as_str() {
                    "group" => apple::KIND.clone_into(&mut property.name),
                    "individual" | "" => continue,
                    _ => {
                        refused.push(
                            "KIND (only `group` and `individual` have a vCard 3.0 form)".to_owned(),
                        );
                        continue;
                    }
                }
            }
            "MEMBER" => apple::MEMBER.clone_into(&mut property.name),
            "RELATED" => {
                v3_related(
                    property,
                    groups,
                    &group_labels,
                    &lowest_pref,
                    &mut output,
                    refused,
                );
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
            // The parameter text is already backslash-escaped text; only a
            // real line break (from a caret escape) needs encoding.
            let mut label_property = Property::new(
                "LABEL",
                label.replace("\r\n", "\n").replace(['\r', '\n'], "\\n"),
            )
            .with_group(Some(group));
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
    refused.extend(output.iter().filter_map(quoted_param));
    output
}

/// Name a parameter that holds a double quote: vCard 3.0 has no escape for it,
/// and the line would not parse.
pub fn quoted_param(property: &Property) -> Option<String> {
    let param = property
        .params
        .iter()
        .find(|param| param.texts().any(|value| value.contains('"')))?;
    Some(format!(
        "parameter {} on {} (contains a double quote)",
        param.name.to_ascii_uppercase(),
        property.name.to_ascii_uppercase()
    ))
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

/// The decoded `X-ABLabel` of every group that has one.
fn group_labels(properties: &[Property]) -> Vec<(String, String)> {
    properties
        .iter()
        .filter(|property| property.is(apple::LABEL))
        .filter_map(|property| {
            let label = syntax::unescape_text(&property.value);
            Some((
                property.group.clone()?,
                apple::decode_label(&label).to_owned(),
            ))
        })
        .collect()
}

/// A text `RELATED` becomes Apple's `X-ABRELATEDNAMES` with the relation as its
/// group label. That label is the only place for the relation, so several types,
/// or a type that an existing label does not say, are refused.
fn v3_related(
    mut property: Property,
    groups: &mut GroupAllocator,
    group_labels: &[(String, String)],
    lowest_pref: &[(String, u32)],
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
    let types = typed::types_of(&property);
    property.remove_param("TYPE");
    property.remove_param("VALUE");
    let outcome = v3_params(
        &mut property,
        "RELATED",
        lowest_pref,
        &mut Vec::new(),
        refused,
    );
    if outcome.pending_mediatype.is_some() {
        refused.push("parameter MEDIATYPE on RELATED".to_owned());
    }
    if outcome.make_pref {
        add_type(&mut property, "PREF");
    }
    if types.len() > 1 {
        refused.push("RELATED (several TYPE values; vCard 3.0 holds one)".to_owned());
        return;
    }
    let relation = types.first();
    let group = property.group.clone().unwrap_or_else(|| groups.allocate());
    apple::RELATED_NAMES.clone_into(&mut property.name);
    property.group = Some(group.clone());
    output.push(property);
    if let Some((_, label)) = group_labels
        .iter()
        .find(|(labelled, _)| labelled.eq_ignore_ascii_case(&group))
    {
        let says_relation = relation.is_none_or(|relation| {
            label.eq_ignore_ascii_case(relation)
                || typed::apple_label_to_related_type(label) == Some(relation.as_str())
                || typed::related_type_to_apple_label(relation)
                    .is_some_and(|known| known.eq_ignore_ascii_case(label))
        });
        if !says_relation {
            refused.push(
                "RELATED (its label differs from its TYPE; vCard 3.0 holds only the label)"
                    .to_owned(),
            );
        }
        return;
    }
    // Contacts lists an unlabelled related name under a blank heading, so
    // a relation with neither a type nor a label gets Apple's "Other".
    let label = relation.map_or_else(
        || apple::encode_builtin_label("Other"),
        |relation| {
            typed::related_type_to_apple_label(relation)
                .map_or_else(|| capitalize(relation), apple::encode_builtin_label)
        },
    );
    output.push(Property::new(apple::LABEL, syntax::escape_text(&label)).with_group(Some(group)));
}

/// `ANNIVERSARY` becomes an Apple `X-ABDATE` labelled Anniversary.
fn v3_anniversary(
    property: &Property,
    groups: &mut GroupAllocator,
    output: &mut Vec<Property>,
    refused: &mut Vec<String>,
) {
    if property
        .param_values("VALUE")
        .first()
        .is_some_and(|value| value.eq_ignore_ascii_case("text"))
    {
        refused.push("ANNIVERSARY (free-text value; an Apple date is a date)".to_owned());
        return;
    }
    if property.value.contains(['T', 't']) {
        refused.push("ANNIVERSARY (has a time part; Apple dates have none)".to_owned());
        return;
    }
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
        if let Some(date) = birthday::parse_property(property) {
            // `1996-04-15T09:00:00Z` keeps its time, in RFC 6350 basic form.
            let time = property
                .value
                .trim()
                .split_once(['T', 't'])
                .map(|(_, time)| format!("T{}", time.replace(':', "")));
            property.remove_param(apple::OMIT_YEAR);
            property.value = date.vcard_value(Version::V4).0 + time.as_deref().unwrap_or_default();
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
            if name == "N" && param.values.len() == 1 {
                sort_strings.extend(param.texts().map(ToOwned::to_owned));
            } else if name == "N" {
                refused.push("parameter SORT-AS with several values on N".to_owned());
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
        // RFC 6350 §3.4 lets a URI value escape its commas and semicolons,
        // and Stalwart's renderer writes `base64\,`. The parts are compared
        // unescaped; the payload is base64, which has neither character.
        let value = property
            .value
            .trim()
            .replace("\\,", ",")
            .replace("\\;", ";");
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
            // A value that is not a `data:` URI is a reference, unless it is
            // already inline base64 (a server's 3.0 rendering of 4.0 data
            // keeps `MEDIATYPE` beside `ENCODING=b`).
            if property.param("VALUE").is_none() && property.param("ENCODING").is_none() {
                property.set_param("VALUE", vec!["uri".to_owned()]);
            }
        }
    }
    if pending_mediatype.is_some() {
        refused.push(format!("parameter MEDIATYPE on {name}"));
    }
    if name == "TEL"
        && property
            .param_values("VALUE")
            .first()
            .is_some_and(|value| value.eq_ignore_ascii_case("uri"))
    {
        // RFC 2426 TEL is a phone-number text; Apple shows a `tel:` URI
        // literally. Keep the number, spell the extension out, drop VALUE.
        let number = property.value.trim();
        let number = number
            .get(..4)
            .filter(|head| head.eq_ignore_ascii_case("tel:"))
            .map_or(number, |_| &number[4..]);
        property.value = syntax::escape_text(&number.replace(";ext=", " ext. "));
        property.remove_param("VALUE");
    }
    if name == "BDAY" {
        if property
            .param_values("VALUE")
            .first()
            .is_some_and(|value| value.eq_ignore_ascii_case("text"))
        {
            refused.push("BDAY (free-text value; a vCard 3.0 BDAY is a date)".to_owned());
            return false;
        }
        if property.value.contains(['T', 't']) {
            refused.push("BDAY (has a time part; vCard 3.0 dates have none)".to_owned());
            return false;
        }
        if let Some(date) = birthday::parse_property(property) {
            let (value, omit) = date.vcard_value(Version::V3);
            property.value = value;
            if let Some((param, placeholder)) = omit {
                property.set_param(param, vec![placeholder.to_owned()]);
            }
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
        // ...and so is an anniversary with a time of day, which no Apple date
        // can carry.
        assert!(items.contains("ANNIVERSARY (has a time part"), "{items}");
        let mut representable = card;
        representable
            .properties
            .retain(|p| !(p.is("GENDER") || p.is("LANG") || p.is("CLIENTPIDMAP")));
        if let Some(org) = representable.properties.iter_mut().find(|p| p.is("ORG")) {
            org.remove_param("SORT-AS");
        }
        if let Some(anniversary) = representable
            .properties
            .iter_mut()
            .find(|p| p.is("ANNIVERSARY"))
        {
            anniversary.value = "20090808".to_owned();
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
        assert_eq!(
            tel.value, "+1-418-656-9254 ext. 102",
            "a tel: URI is a number in 3.0"
        );
        assert!(tel.param("VALUE").is_none());
        let kind_error = convert(
            &card_with(Version::V4, &[("FN", "x"), ("KIND", "org")]),
            Version::V3,
        )
        .unwrap_err();
        assert!(kind_error.to_string().contains("KIND"), "{kind_error}");
        let group_kind = convert(
            &card_with(Version::V4, &[("FN", "x"), ("KIND", "group")]),
            Version::V3,
        )
        .unwrap();
        assert_eq!(group_kind.find(apple::KIND).unwrap().value, "group");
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
        assert!(
            v3.find(apple::KIND).is_none(),
            "individual is the default and says nothing"
        );
    }

    fn card_with(version: Version, properties: &[(&str, &str)]) -> VCard {
        let mut card = VCard::new(version);
        for (name, value) in properties {
            card.properties.push(Property::new(*name, *value));
        }
        card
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
        // The RFC 6350 §6.3.1 example keeps backslash escapes inside the
        // parameter, so the 3.0 value moves verbatim.
        assert_eq!(
            v4.find("ADR").unwrap().param_values("LABEL"),
            vec!["1 Way\\nTown"]
        );
        assert!(v4.find("LABEL").is_none());
        assert!(v4.find("SORT-STRING").is_none());
        let back = convert(&v4, Version::V3).unwrap();
        assert_eq!(back.find("SORT-STRING").unwrap().value, "B");
        let label = back.find("LABEL").unwrap();
        assert_eq!(label.group.as_deref(), Some("item1"));
        assert_eq!(label.value, "1 Way\\nTown", "not double-escaped");
        assert!(label.has_type("HOME"));
        // The RFC example card's LABEL parameter downgrades to what Apple shows.
        let rfc = VCard::parse(fixtures::RFC_V4).unwrap();
        let mut adr_only = card_with(Version::V4, &[("FN", "x")]);
        adr_only.properties.push(rfc.find("ADR").unwrap().clone());
        let down = convert(&adr_only, Version::V3).unwrap();
        assert_eq!(
            down.find("LABEL").unwrap().value,
            "Simon Perreault\\n2875 boul. Laurier\\, suite D2-630\\nQuebec, QC, Canada\\nG1V 2M2"
        );
        let mut breaks = card_with(Version::V4, &[("FN", "x")]);
        breaks
            .properties
            .push(Property::new("ADR", ";;1 Way;;;;").with_param("LABEL", &["a\rb\r\nc"]));
        let down = convert(&breaks, Version::V3).unwrap();
        assert_eq!(down.find("LABEL").unwrap().value, "a\\nb\\nc");
        // SORT-AS with two values has no single SORT-STRING and is refused.
        let mut two_sort = card_with(Version::V4, &[("FN", "x")]);
        two_sort
            .properties
            .push(Property::new("N", "A;B;;;").with_param("SORT-AS", &["A", "B"]));
        assert!(
            convert(&two_sort, Version::V3)
                .unwrap_err()
                .to_string()
                .contains("SORT-AS with several values")
        );
        // A time of day survives an upgrade in basic form.
        let timed = convert(
            &VCard::parse(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\nBDAY:1996-04-15T09:00:00Z\r\nEND:VCARD\r\n",
            )
            .unwrap(),
            Version::V4,
        )
        .unwrap();
        assert_eq!(timed.find("BDAY").unwrap().value, "19960415T090000Z");
        // An unlabelled, untyped relation gets Apple's Other label.
        let mut related = card_with(Version::V4, &[("FN", "x")]);
        related
            .properties
            .push(Property::new("RELATED", "Pat").with_param("VALUE", &["text"]));
        let down = convert(&related, Version::V3).unwrap();
        assert_eq!(down.find(apple::LABEL).unwrap().value, "_$!<Other>!$_");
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

    /// What Stalwart hands a plain reader after a 4.0 card was PUT: the
    /// VERSION line is the book default, the data is what was written.
    const RENDERED_AS_THREE: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:fixture-rendered\r\nFN:Fixture Victor Four\r\nN:Four;Victor;;;\r\nEMAIL;TYPE=work;PREF=1:victor.work@example.test\r\nEMAIL;TYPE=home;PREF=2:victor.home@example.test\r\nANNIVERSARY:20100601\r\nPHOTO;MEDIATYPE=image/jpeg;ENCODING=b;TYPE=JPEG:/9j/4QC+\r\nX-UNKNOWN-EXTENSION;X-PARAM=1:keep me\r\nREV:20261010T112100Z\r\nEND:VCARD\r\n";

    #[test]
    fn foreign_lists_what_the_version_does_not_define() {
        let rendered = VCard::parse(RENDERED_AS_THREE).unwrap();
        assert_eq!(
            foreign(&rendered),
            vec![
                "ANNIVERSARY".to_owned(),
                "MEDIATYPE on PHOTO".to_owned(),
                "PREF on EMAIL".to_owned()
            ]
        );
        let mut lossy = rendered;
        lossy.properties.push(Property::new("GENDER", "M"));
        lossy.properties.push(Property::new("LANG", "en"));
        assert!(foreign(&lossy).contains(&"GENDER".to_owned()));
        assert!(foreign(&lossy).contains(&"LANG".to_owned()));

        let apple_as_four =
            VCard::parse(&fixtures::APPLE_V3.replace("VERSION:3.0", "VERSION:4.0")).unwrap();
        let found = foreign(&apple_as_four);
        assert!(
            found.contains(&"TYPE=PREF on EMAIL".to_owned()),
            "{found:?}"
        );
        assert!(found.contains(&"CHARSET on ADR".to_owned()), "{found:?}");
        assert!(found.contains(&"ENCODING on PHOTO".to_owned()), "{found:?}");
        assert!(found.contains(&"MAILER".to_owned()), "{found:?}");

        assert!(found.contains(&"BDAY (date form)".to_owned()), "{found:?}");

        assert_eq!(
            foreign(&VCard::parse(fixtures::APPLE_V3).unwrap()),
            Vec::<String>::new()
        );
        assert_eq!(
            foreign(&VCard::parse(fixtures::RFC_V4).unwrap()),
            Vec::<String>::new()
        );

        // Date forms belong to a version; text values are left alone.
        let basic_in_three = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:T\r\nBDAY:19900415\r\nANNIVERSARY;VALUE=text:circa 1990\r\nEND:VCARD\r\n",
        )
        .unwrap();
        assert_eq!(
            foreign(&basic_in_three),
            vec!["ANNIVERSARY", "BDAY (date form)"]
        );
        let normalized = normalize(
            &VCard::parse("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:T\r\nBDAY:--0415\r\nEND:VCARD\r\n")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            normalized.find("BDAY").unwrap().value,
            "1604-04-15",
            "a year-less 4.0 date takes Apple's 3.0 form"
        );
        assert!(
            normalized
                .find("BDAY")
                .unwrap()
                .param(apple::OMIT_YEAR)
                .is_some()
        );
        // What Stalwart renders for a year-less date in 3.0 has no 3.0 form
        // either: it normalizes to Apple's marker, losslessly.
        let rendered =
            VCard::parse("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:T\r\nBDAY:--04-15\r\nEND:VCARD\r\n")
                .unwrap();
        assert_eq!(foreign(&rendered), vec!["BDAY (date form)"]);
        let bday = normalize(&rendered).unwrap();
        assert_eq!(bday.find("BDAY").unwrap().value, "1604-04-15");
        assert_eq!(typed::view(&bday).birthday.as_deref(), Some("--04-15"));
    }

    #[test]
    fn a_data_uri_with_an_escaped_comma_converts_to_inline_media() {
        // Stalwart's 4.0 rendering writes `base64\,`.
        let card = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:T\r\nPHOTO;MEDIATYPE=image/jpeg:data:image/jpeg;base64\\,/9j/4QC+\r\nEND:VCARD\r\n",
        )
        .unwrap();
        let three = convert(&card, Version::V3).unwrap();
        let photo = three.find("PHOTO").unwrap();
        assert_eq!(photo.param_values("ENCODING"), vec!["b"]);
        assert_eq!(photo.param_values("TYPE"), vec!["JPEG"]);
        assert_eq!(photo.value, "/9j/4QC+");
    }

    #[test]
    fn normalize_pulls_the_partner_of_a_three_construct_into_a_four_card() {
        let card = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:T\r\nN:Example;Alex;;;\r\nSORT-STRING:Example\r\nitem1.ADR:;;1 Way;;;;\r\nitem1.LABEL:1 Way\r\nEND:VCARD\r\n",
        )
        .unwrap();
        let normalized = normalize(&card).unwrap();
        assert_eq!(
            normalized.find("N").unwrap().param_values("SORT-AS"),
            vec!["Example"]
        );
        assert!(normalized.find("SORT-STRING").is_none());
        assert_eq!(
            normalized.find("ADR").unwrap().param_values("LABEL"),
            vec!["1 Way"]
        );
        assert!(normalized.find("LABEL").is_none());
        assert_eq!(foreign(&normalized), Vec::<String>::new());
    }

    #[test]
    fn normalize_leaves_a_clean_card_equal() {
        for fixture in [fixtures::APPLE_V3, fixtures::RFC_V4] {
            let card = VCard::parse(fixture).unwrap();
            assert_eq!(normalize(&card).unwrap(), card);
        }
    }

    #[test]
    fn normalize_gives_a_three_rendering_of_four_data_its_apple_forms() {
        let rendered = VCard::parse(RENDERED_AS_THREE).unwrap();
        let normalized = normalize(&rendered).unwrap();
        assert_eq!(normalized.version, Version::V3);
        assert!(
            foreign(&normalized).is_empty(),
            "{:?}",
            foreign(&normalized)
        );
        // Lowest PREF rank wins TYPE=PREF, compared across the batch.
        let emails: Vec<&Property> = normalized.find_all("EMAIL").collect();
        assert_eq!(emails.len(), 2);
        assert!(emails[0].has_type("PREF") && emails[0].has_type("INTERNET"));
        assert!(!emails[1].has_type("PREF"));
        assert!(emails.iter().all(|email| email.param("PREF").is_none()));
        // ANNIVERSARY becomes Apple's labelled date.
        assert!(normalized.find("ANNIVERSARY").is_none());
        let date = normalized.find(apple::DATE).unwrap();
        assert_eq!(date.value, "2010-06-01");
        assert_eq!(
            normalized.group_label(date.group.as_deref()).as_deref(),
            Some("Anniversary")
        );
        let label = normalized
            .find_all(apple::LABEL)
            .find(|label| label.group == date.group)
            .unwrap();
        assert_eq!(label.value, "_$!<Anniversary>!$_");
        // Inline media keeps ENCODING=b and does not become a URI reference.
        let photo = normalized.find("PHOTO").unwrap();
        assert!(photo.param("MEDIATYPE").is_none());
        assert!(photo.param("VALUE").is_none());
        assert_eq!(photo.param_values("ENCODING"), vec!["b"]);
        assert_eq!(photo.value, "/9j/4QC+");
        // Everything that was not foreign is untouched and still in order.
        let names: Vec<&str> = normalized
            .properties
            .iter()
            .map(|property| property.name.as_str())
            .collect();
        assert_eq!(names[..3], ["UID", "FN", "N"]);
        assert_eq!(names[names.len() - 2..], ["X-UNKNOWN-EXTENSION", "REV"]);
        assert_eq!(
            normalized.find("X-UNKNOWN-EXTENSION").unwrap().value,
            "keep me"
        );
        assert_eq!(normalize(&normalized).unwrap(), normalized);
    }

    #[test]
    fn normalize_refuses_lossy_constructs_by_name() {
        let mut rendered = VCard::parse(RENDERED_AS_THREE).unwrap();
        rendered.properties.push(Property::new("GENDER", "M"));
        rendered.properties.push(Property::new("LANG", "en"));
        let error = normalize(&rendered).unwrap_err();
        assert!(
            matches!(&error, VcardError::Unrepresentable { version: Version::V3, items } if items == "GENDER, LANG"),
            "{error}"
        );
    }

    #[test]
    fn normalize_gives_a_four_rendering_of_apple_data_its_rfc_forms() {
        let rendered =
            VCard::parse(&fixtures::APPLE_V3.replace("VERSION:3.0", "VERSION:4.0")).unwrap();
        let normalized = normalize(&rendered).unwrap();
        assert!(
            foreign(&normalized).is_empty(),
            "{:?}",
            foreign(&normalized)
        );
        let email = normalized.find("EMAIL").unwrap();
        assert_eq!(email.param_values("PREF"), vec!["1"]);
        assert!(!email.has_type("INTERNET"));
        assert!(normalized.find("ADR").unwrap().param("CHARSET").is_none());
        let photo = normalized.find("PHOTO").unwrap();
        assert!(photo.value.starts_with("data:image/jpeg;base64,"));
        assert!(normalized.find("MAILER").is_none());
        // Apple's X- properties are not foreign to 4.0 and stay as they are.
        assert!(normalized.find(apple::DATE).is_some());
        assert!(normalized.find(apple::RELATED_NAMES).is_some());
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
        assert_eq!(utc_offset_extended_to_basic("Asia/Shanghai"), None);
    }

    #[test]
    fn a_relation_that_would_lose_something_is_refused_downgrading() {
        let related = |lines: &str| {
            let card = VCard::parse(&format!(
                "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u\r\nFN:A\r\n{lines}\r\nEND:VCARD\r\n"
            ))
            .unwrap();
            normalize(&card)
        };
        for (lines, reason) in [
            (
                "RELATED;TYPE=friend,colleague;VALUE=text:Bob",
                "several TYPE values",
            ),
            (
                "item1.RELATED;TYPE=friend;VALUE=text:Bob\r\nitem1.X-ABLabel:Coach",
                "label",
            ),
            ("RELATED;ALTID=1;VALUE=text:Bob", "ALTID on RELATED"),
            (
                "RELATED;MEDIATYPE=text/plain;VALUE=text:Bob",
                "MEDIATYPE on RELATED",
            ),
        ] {
            let error = related(lines).unwrap_err().to_string();
            assert!(error.contains(reason), "{lines}: {error}");
        }

        let kept = related(
            "item1.RELATED;TYPE=friend;LANGUAGE=de;PREF=1;VALUE=text:Eva\r\nitem1.X-ABLabel:Friend",
        )
        .unwrap();
        assert_eq!(
            line(&kept, "X-ABRELATEDNAMES"),
            "item1.X-ABRELATEDNAMES;LANGUAGE=de;TYPE=PREF:Eva"
        );
        assert_eq!(kept.find_all(apple::LABEL).count(), 1);
    }

    #[test]
    fn a_double_quote_in_a_parameter_is_refused_downgrading() {
        let card = VCard::parse(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:A\r\nX-A;X-P=5^' disk:hello\r\nEND:VCARD\r\n",
        )
        .unwrap();
        let error = convert(&card, Version::V3).unwrap_err().to_string();
        assert!(error.contains("X-P on X-A"), "{error}");
    }
}
