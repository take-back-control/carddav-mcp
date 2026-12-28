//! Lossless vCard model for vCard 3.0 (RFC 2426) and 4.0 (RFC 6350).
//!
//! A card is parsed into an ordered list of properties that keep their raw
//! value text and their parameters as written, so a property this service
//! does not touch is serialized back exactly as it arrived, folding aside.
//! Typed access for the MCP tools is layered on top in [`typed`], version
//! conversion in [`convert`] and partial updates in [`patch`].

pub mod convert;
pub mod patch;
pub mod registry;
pub mod syntax;
pub mod typed;

use std::collections::BTreeMap;
use std::fmt;

use rmcp::schemars;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use registry::ValueKind;
pub use syntax::{Param, ParamValue};

#[derive(Debug, Error)]
pub enum VcardError {
    #[error("vCard syntax error: {0}")]
    Syntax(String),
    #[error("invalid contact input: {0}")]
    Invalid(String),
    #[error("conflicting contact input: {0}")]
    Conflict(String),
    #[error("not representable in vCard {version}: {items}")]
    Unrepresentable { version: Version, items: String },
}

/// The vCard versions this service reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub enum Version {
    #[serde(rename = "3.0")]
    V3,
    #[serde(rename = "4.0")]
    V4,
}

impl Version {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V3 => "3.0",
            Self::V4 => "4.0",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "3.0" => Some(Self::V3),
            "4.0" => Some(Self::V4),
            _ => None,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One property as read, with its raw (still escaped) value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    pub group: Option<String>,
    pub name: String,
    pub params: Vec<Param>,
    pub value: String,
}

impl Property {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            group: None,
            name: name.into(),
            params: Vec::new(),
            value: value.into(),
        }
    }

    pub fn with_group(mut self, group: Option<String>) -> Self {
        self.group = group;
        self
    }

    pub fn with_param(mut self, name: &str, values: &[&str]) -> Self {
        if !values.is_empty() {
            self.params.push(Param::new(name, values.iter().copied()));
        }
        self
    }

    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    pub fn in_group(&self, group: &str) -> bool {
        self.group
            .as_deref()
            .is_some_and(|own| own.eq_ignore_ascii_case(group))
    }

    pub fn param(&self, name: &str) -> Option<&Param> {
        self.params.iter().find(|param| param.is(name))
    }

    /// All values of a parameter across repeated instances (`TYPE=A;TYPE=B`
    /// and `TYPE=A,B` read the same).
    pub fn param_values(&self, name: &str) -> Vec<&str> {
        self.params
            .iter()
            .filter(|param| param.is(name))
            .flat_map(Param::texts)
            .collect()
    }

    pub fn has_type(&self, value: &str) -> bool {
        self.param_values("TYPE")
            .iter()
            .any(|own| own.eq_ignore_ascii_case(value))
    }

    pub fn remove_param(&mut self, name: &str) {
        self.params.retain(|param| !param.is(name));
    }

    pub fn set_param(&mut self, name: &str, values: Vec<String>) {
        self.remove_param(name);
        if !values.is_empty() {
            self.params.push(Param::new(name, values));
        }
    }

    /// Decode the raw value according to `kind`.
    pub fn decode(&self, kind: ValueKind) -> PropertyValue {
        let kind = self.effective_kind(kind);
        match kind {
            ValueKind::Raw => PropertyValue::Text(self.value.clone()),
            ValueKind::Text => PropertyValue::Text(syntax::unescape_text(&self.value)),
            ValueKind::List => PropertyValue::List(
                syntax::split_escaped(&self.value, ',')
                    .iter()
                    .map(|piece| syntax::unescape_text(piece))
                    .collect(),
            ),
            ValueKind::Structured(_) => PropertyValue::Structured(
                syntax::split_escaped(&self.value, ';')
                    .iter()
                    .map(|component| {
                        syntax::split_escaped(component, ',')
                            .iter()
                            .map(|piece| syntax::unescape_text(piece))
                            .collect()
                    })
                    .collect(),
            ),
        }
    }

    /// `VALUE=text` turns a URI-shaped property (such as `RELATED`) into
    /// escaped text, and `VALUE=uri` the other way round.
    fn effective_kind(&self, kind: ValueKind) -> ValueKind {
        let declared = self
            .param_values("VALUE")
            .first()
            .map(|value| value.to_ascii_lowercase());
        match (kind, declared.as_deref()) {
            (ValueKind::Raw, Some("text")) => ValueKind::Text,
            (
                ValueKind::Text,
                Some(
                    "uri" | "date" | "date-time" | "timestamp" | "date-and-or-time" | "utc-offset",
                ),
            ) => ValueKind::Raw,
            (kind, _) => kind,
        }
    }

    /// Components of a structured value, raw pieces still escaped.
    pub fn components(&self) -> Vec<String> {
        syntax::split_escaped(&self.value, ';')
    }

    /// Set a structured value from raw (already escaped) components.
    pub fn set_components(&mut self, components: &[String]) {
        self.value = components.join(";");
    }

    fn to_content_line(&self) -> syntax::ContentLine {
        syntax::ContentLine {
            group: self.group.clone(),
            name: self.name.clone(),
            params: self.params.clone(),
            value: self.value.clone(),
        }
    }
}

/// A property value in its decoded, JSON-facing shape.
///
/// Which variant a property uses follows from its name: `NICKNAME` and
/// `CATEGORIES` are lists, `N`, `ADR`, `ORG`, `GENDER` and `CLIENTPIDMAP`
/// are structured, everything else is one text or URI value. A structured
/// value whose components are all single is rendered as a flat list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum PropertyValue {
    /// One text, URI, date or base64 value.
    Text(String),
    /// Comma-separated values, or one value per component of a structured
    /// property.
    List(Vec<String>),
    /// Structured components, each holding one or more values.
    Structured(Vec<Vec<String>>),
}

impl PropertyValue {
    /// Encode into the raw text of a property of `kind`.
    pub fn encode(&self, name: &str, kind: ValueKind) -> Result<String, VcardError> {
        match (kind, self) {
            (ValueKind::Raw, Self::Text(text)) => Ok(syntax::strip_line_breaks(text)),
            (ValueKind::Text | ValueKind::List, Self::Text(text)) => Ok(syntax::escape_text(text)),
            (ValueKind::List, Self::List(values)) => Ok(values
                .iter()
                .map(|value| syntax::escape_text(value))
                .collect::<Vec<_>>()
                .join(",")),
            (ValueKind::Structured(arity), Self::Text(text)) => {
                Ok(pad_components(name, vec![syntax::escape_text(text)], arity)?.join(";"))
            }
            (ValueKind::Structured(arity), Self::List(values)) => {
                let components = values
                    .iter()
                    .map(|value| syntax::escape_text(value))
                    .collect();
                Ok(pad_components(name, components, arity)?.join(";"))
            }
            (ValueKind::Structured(arity), Self::Structured(components)) => {
                let encoded = components
                    .iter()
                    .map(|component| {
                        component
                            .iter()
                            .map(|value| syntax::escape_text(value))
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .collect();
                Ok(pad_components(name, encoded, arity)?.join(";"))
            }
            (ValueKind::Text | ValueKind::Raw, Self::List(_) | Self::Structured(_))
            | (ValueKind::List, Self::Structured(_)) => Err(VcardError::Invalid(format!(
                "{} takes a single value, not a list of components",
                name.to_ascii_uppercase()
            ))),
        }
    }

    /// Flatten a structured value whose components are all single, which is
    /// the shape callers read and write most easily.
    pub fn simplified(self) -> Self {
        match self {
            Self::Structured(components)
                if components.iter().all(|component| component.len() <= 1) =>
            {
                Self::List(
                    components
                        .into_iter()
                        .map(|component| component.into_iter().next().unwrap_or_default())
                        .collect(),
                )
            }
            other => other,
        }
    }
}

fn pad_components(
    name: &str,
    mut components: Vec<String>,
    arity: usize,
) -> Result<Vec<String>, VcardError> {
    if arity > 0 && components.len() > arity {
        return Err(VcardError::Invalid(format!(
            "{} takes at most {arity} components, got {}",
            name.to_ascii_uppercase(),
            components.len()
        )));
    }
    while components.len() < arity {
        components.push(String::new());
    }
    Ok(components)
}

/// An ordered, lossless vCard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VCard {
    pub version: Version,
    /// Every property between `BEGIN:VCARD` and `END:VCARD` except `VERSION`,
    /// in the order read.
    pub properties: Vec<Property>,
}

impl VCard {
    pub const fn new(version: Version) -> Self {
        Self {
            version,
            properties: Vec::new(),
        }
    }

    /// Parse one vCard. The first card in the input is taken; a nested card
    /// (vCard 3.0 `AGENT`) is kept verbatim as properties.
    pub fn parse(input: &str) -> Result<Self, VcardError> {
        let lines = syntax::unfold(input);
        // The version decides parameter syntax (RFC 6868 carets exist only in
        // 4.0), so it is read before any parameter is.
        let declared = lines
            .iter()
            .find_map(|line| {
                let (head, value) = line.split_once(':')?;
                head.split(';')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("VERSION"))
                    .then(|| value.trim().to_owned())
            })
            .ok_or_else(|| VcardError::Syntax("missing VERSION".to_owned()))?;
        let declared_version = Version::parse(&declared)
            .ok_or_else(|| VcardError::Syntax(format!("unsupported vCard VERSION {declared}")))?;
        let caret = declared_version == Version::V4;
        let mut parsed = Vec::with_capacity(lines.len());
        for line in &lines {
            parsed.push(syntax::parse_content_line(line, caret)?);
        }
        let begin = parsed
            .iter()
            .position(|line| {
                line.name.eq_ignore_ascii_case("BEGIN")
                    && line.value.trim().eq_ignore_ascii_case("VCARD")
            })
            .ok_or_else(|| VcardError::Syntax("missing BEGIN:VCARD".to_owned()))?;
        let mut depth = 0usize;
        let mut end = None;
        for (index, line) in parsed.iter().enumerate().skip(begin + 1) {
            if line.name.eq_ignore_ascii_case("BEGIN") {
                depth += 1;
            } else if line.name.eq_ignore_ascii_case("END") {
                if depth == 0 {
                    end = Some(index);
                    break;
                }
                depth -= 1;
            }
        }
        let end = end.ok_or_else(|| VcardError::Syntax("missing END:VCARD".to_owned()))?;
        let mut version = None;
        let mut properties = Vec::new();
        for line in parsed.drain(begin + 1..end) {
            if line.name.eq_ignore_ascii_case("VERSION") && version.is_none() {
                version = Some(Version::parse(&line.value).ok_or_else(|| {
                    VcardError::Syntax(format!("unsupported vCard VERSION {}", line.value.trim()))
                })?);
                continue;
            }
            properties.push(Property {
                group: line.group,
                name: line.name,
                params: line.params,
                value: line.value,
            });
        }
        let version = version.ok_or_else(|| VcardError::Syntax("missing VERSION".to_owned()))?;
        Ok(Self {
            version,
            properties,
        })
    }

    /// Serialize with CRLF line endings and 75-octet folding. `VERSION` is
    /// written first, as RFC 6350 §6.7.9 requires and RFC 2426 permits.
    pub fn serialize(&self) -> String {
        let mut output = String::new();
        output.push_str("BEGIN:VCARD\r\n");
        output.push_str("VERSION:");
        output.push_str(self.version.as_str());
        output.push_str("\r\n");
        for property in &self.properties {
            output.push_str(&syntax::fold(&syntax::serialize_content_line(
                &property.to_content_line(),
                self.version == Version::V4,
            )));
            output.push_str("\r\n");
        }
        output.push_str("END:VCARD\r\n");
        output
    }

    pub fn find(&self, name: &str) -> Option<&Property> {
        self.properties.iter().find(|property| property.is(name))
    }

    pub fn find_all(&self, name: &str) -> impl Iterator<Item = &Property> {
        self.properties
            .iter()
            .filter(move |property| property.is(name))
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.find(name).map(|property| {
            match property.decode(registry::value_kind(name, self.version)) {
                PropertyValue::Text(text) => text,
                PropertyValue::List(values) => values.join(","),
                PropertyValue::Structured(components) => components
                    .into_iter()
                    .map(|component| component.join(","))
                    .collect::<Vec<_>>()
                    .join(";"),
            }
        })
    }

    /// The `X-ABLabel` of a group, decoded from Apple's built-in form.
    pub fn group_label(&self, group: Option<&str>) -> Option<String> {
        let group = group?;
        self.properties
            .iter()
            .find(|property| property.is(registry::apple::LABEL) && property.in_group(group))
            .map(|property| {
                registry::apple::decode_label(&syntax::unescape_text(&property.value)).to_owned()
            })
    }

    /// The first `name` property of every group, by the group's name in lower
    /// case. For cards with many groups; [`Self::group_label`] looks up one.
    pub fn grouped(&self, name: &str) -> BTreeMap<String, String> {
        let mut found = BTreeMap::new();
        for property in self.find_all(name) {
            if let Some(group) = &property.group {
                found
                    .entry(group.to_ascii_lowercase())
                    .or_insert_with(|| syntax::unescape_text(&property.value));
            }
        }
        found
    }

    /// A fresh `itemN` group name not used by any property.
    pub fn next_group(&self) -> String {
        let mut highest = 0u32;
        for property in &self.properties {
            if let Some(number) = property
                .group
                .as_deref()
                .filter(|group| group.len() > 4 && group[..4].eq_ignore_ascii_case("item"))
                .and_then(|group| group[4..].parse::<u32>().ok())
            {
                highest = highest.max(number);
            }
        }
        format!("item{}", highest.saturating_add(1))
    }

    /// Group names that still hold a property other than a companion label.
    pub fn live_groups(&self) -> BTreeMap<String, usize> {
        let mut groups = BTreeMap::new();
        for property in &self.properties {
            if let Some(group) = &property.group
                && !registry::apple::COMPANIONS
                    .iter()
                    .any(|companion| property.is(companion))
            {
                *groups.entry(group.to_ascii_lowercase()).or_insert(0) += 1;
            }
        }
        groups
    }
}

#[cfg(test)]
pub mod fixtures {
    /// A synthetic vCard 3.0 in the shape Apple Contacts and a Fastmail
    /// import produce: groups, labels, folded parameters, quoted Apple
    /// parameters, a photo, an address, related names, an omit-year birthday,
    /// an unknown extension, empty-valued properties and bare LF line ends.
    pub const APPLE_V3: &str = "BEGIN:VCARD\nVERSION:3.0\nPRODID:-//Apple Inc.//macOS 26.4.1//EN\nN:Example;Alex;Quincy;Dr.;Jr.\nFN:Dr. Alex Quincy Example Jr.\nNICKNAME:Lex,Al\nORG:Example Holdings\\, Ltd.;Research\nTITLE:Principal Engineer\nitem1.EMAIL;TYPE=INTERNET,PREF:alex@example.test\nitem1.X-ABLabel:OTHER\nitem2.TEL;TYPE=PREF:+1 202 555 0147\nitem2.X-ABLabel:MOBILE\nTEL;TYPE=WORK,VOICE:+1 202 555 0100\nitem3.ADR;TYPE=PREF;CHARSET=UTF-8:;;1 Example Way\\nUnit 2;Springfield;;12345;United States\nitem3.X-ABLabel:HOME\nitem3.X-ABADR:us\nBDAY;X-APPLE-OMIT-YEAR=1604:1604-04-15\nitem4.X-ABDATE;TYPE=PREF:2010-06-01\nitem4.X-ABLabel:_$!<Anniversary>!$_\nitem5.X-ABRELATEDNAMES:Sam Example\nitem5.X-ABLabel:_$!<Spouse>!$_\nitem6.X-ABRELATEDNAMES:Kim Example\nitem6.X-ABLabel:Mentor\nURL;TYPE=PREF:https://example.test/alex\nX-SOCIALPROFILE;TYPE=twitter;X-USER=alexample:https://twitter.com/alexample\nNOTE:Line one\\nLine two\\, with comma\nCATEGORIES:Friends,Work\nPHOTO;X-ABCROP-RECTANGLE=\"ABClipRect_1&0&0&96&96&7Dl7CtmIBQk9FI2ZQ0uPrA==\";\n TYPE=JPEG;ENCODING=b:/9j/4QC+RXhpZgAATU0AKgAAAAgABQEaAAUAAAABAAAASgEbAAUAA\n AABAAAAUgEoAAMAAAABAAIAAAITAAMAAAABAAEAAIdpAAQAAAABAAAAWgAAAAAAAABIAAAAAQA\nX-UNKNOWN-EXTENSION;X-PARAM=1:keep me\nX-ADDRESSING-GRAMMAR;TYPE=PREF:Y0K7yTdGCHnHHZQRlA4N6wfT6GJeQXXkoSAVAphe71Wd\n ItFm4yeDkPT/xcLFItXRj3SMxqPYuxYBx2t7kArNbeXdmDy5cqfft8wpagOBjRYmIIT17E+3hr\nMAILER:\nREV:20260430T030520Z\nUID:3f0fe8908edfce50\nEND:VCARD\n";

    /// A synthetic RFC 6350 card using 4.0-only properties and parameters.
    pub const RFC_V4: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:urn:uuid:4fbe8971-0bc3-424c-9c26-36c3e1eff6b1\r\nKIND:individual\r\nFN:Simon Perreault\r\nN:Perreault;Simon;;;ing. jr,M.Sc.\r\nBDAY:--0203\r\nANNIVERSARY:20090808T1430-0500\r\nGENDER:M\r\nLANG;PREF=1:fr\r\nLANG;PREF=2:en\r\nORG;SORT-AS=\"Viagenie\":Viagenie\r\nADR;TYPE=work;LABEL=\"Simon Perreault\\n2875 boul. Laurier\\, suite D2-630\\nQuebec, QC, Canada\\nG1V 2M2\":;Suite D2-630;2875 Laurier;Quebec;QC;G1V 2M2;Canada\r\nTEL;VALUE=uri;TYPE=\"work,voice\";PREF=1:tel:+1-418-656-9254;ext=102\r\nTEL;VALUE=uri;TYPE=\"work,cell,voice,video,text\":tel:+1-418-262-6501\r\nEMAIL;TYPE=work:simon.perreault@viagenie.ca\r\nGEO;TYPE=work:geo:46.772673,-71.282945\r\nKEY;TYPE=work;VALUE=uri:http://www.viagenie.ca/simon.perreault/simon.asc\r\nTZ:-0500\r\nURL;TYPE=home:http://nomis80.org\r\nPHOTO;MEDIATYPE=image/jpeg:data:image/jpeg;base64,/9j/4QC+RXhpZgAATU0AKg\r\nRELATED;TYPE=friend;VALUE=text:Jean Dupont\r\nCLIENTPIDMAP:1;urn:uuid:53e374d9-337e-4727-8803-a1e9c14e0556\r\nX-UNKNOWN-EXTENSION;X-PARAM=1:keep me\r\nREV:20110914T190000Z\r\nEND:VCARD\r\n";
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn apple_card_parses_and_round_trips_byte_for_byte_after_unfolding() {
        let card = VCard::parse(fixtures::APPLE_V3).unwrap();
        assert_eq!(card.version, Version::V3);
        let original = syntax::unfold(fixtures::APPLE_V3);
        let reserialized = syntax::unfold(&card.serialize());
        assert_eq!(reserialized, original);
    }

    #[test]
    fn rfc_card_parses_and_round_trips() {
        let card = VCard::parse(fixtures::RFC_V4).unwrap();
        assert_eq!(card.version, Version::V4);
        assert_eq!(
            syntax::unfold(&card.serialize()),
            syntax::unfold(fixtures::RFC_V4)
        );
        // The quoted TYPE list survives as one parameter with two values.
        let tel = card.find("TEL").unwrap();
        assert_eq!(tel.param_values("TYPE"), vec!["work,voice"]);
    }

    #[test]
    fn structured_values_decode_and_simplify() {
        let card = VCard::parse(fixtures::APPLE_V3).unwrap();
        let n = card.find("N").unwrap().decode(ValueKind::Structured(5));
        assert_eq!(
            n,
            PropertyValue::Structured(vec![
                vec!["Example".into()],
                vec!["Alex".into()],
                vec!["Quincy".into()],
                vec!["Dr.".into()],
                vec!["Jr.".into()],
            ])
        );
        assert_eq!(
            n.simplified(),
            PropertyValue::List(vec![
                "Example".into(),
                "Alex".into(),
                "Quincy".into(),
                "Dr.".into(),
                "Jr.".into()
            ])
        );
        let org = card.find("ORG").unwrap().decode(ValueKind::Structured(0));
        assert_eq!(
            org,
            PropertyValue::Structured(vec![
                vec!["Example Holdings, Ltd.".into()],
                vec!["Research".into()]
            ])
        );
        let note = card.find("NOTE").unwrap().decode(ValueKind::Text);
        assert_eq!(
            note,
            PropertyValue::Text("Line one\nLine two, with comma".into())
        );
        let nick = card.find("NICKNAME").unwrap().decode(ValueKind::List);
        assert_eq!(nick, PropertyValue::List(vec!["Lex".into(), "Al".into()]));
        let v4 = VCard::parse(fixtures::RFC_V4).unwrap();
        let n4 = v4.find("N").unwrap().decode(ValueKind::Structured(5));
        // A multi-valued component stays nested.
        assert_eq!(
            n4.clone().simplified(),
            n4,
            "two suffixes must not be flattened"
        );
    }

    #[test]
    fn value_encoding_pads_components_and_rejects_shape_mismatches() {
        let adr = PropertyValue::List(vec![String::new(), String::new(), "1 Way".into()]);
        assert_eq!(
            adr.encode("ADR", ValueKind::Structured(7)).unwrap(),
            ";;1 Way;;;;"
        );
        let org = PropertyValue::Text("A, B".into());
        assert_eq!(
            org.encode("ORG", ValueKind::Structured(0)).unwrap(),
            "A\\, B"
        );
        let bad = PropertyValue::List(vec!["a".into()]);
        assert!(bad.encode("NOTE", ValueKind::Text).is_err());
        let too_many = PropertyValue::List((0..8).map(|i| i.to_string()).collect());
        assert!(too_many.encode("N", ValueKind::Structured(5)).is_err());
        let open_arity = PropertyValue::List((0..8).map(|i| i.to_string()).collect());
        assert!(open_arity.encode("ORG", ValueKind::Structured(0)).is_ok());
        let uri = PropertyValue::Text("https://x.test/a\r\nEMAIL:evil".into());
        assert_eq!(
            uri.encode("URL", ValueKind::Raw).unwrap(),
            "https://x.test/aEMAIL:evil"
        );
    }

    #[test]
    fn value_param_overrides_the_kind() {
        let card = VCard::parse(fixtures::RFC_V4).unwrap();
        let related = card.find("RELATED").unwrap();
        assert_eq!(
            related.decode(ValueKind::Raw),
            PropertyValue::Text("Jean Dupont".into())
        );
    }

    #[test]
    fn parse_rejects_cards_it_cannot_own() {
        assert!(VCard::parse("FN:x\r\n").is_err());
        assert!(VCard::parse("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\n").is_err());
        assert!(VCard::parse("BEGIN:VCARD\r\nFN:x\r\nEND:VCARD\r\n").is_err());
        assert!(VCard::parse("BEGIN:VCARD\r\nVERSION:2.1\r\nFN:x\r\nEND:VCARD\r\n").is_err());
    }

    #[test]
    fn nested_agent_card_is_kept_verbatim() {
        let input = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Outer\r\nAGENT:BEGIN:VCARD\\nFN:Inner\\nEND:VCARD\r\nEND:VCARD\r\n";
        let card = VCard::parse(input).unwrap();
        assert_eq!(card.properties.len(), 2);
        // A literal nested card on its own lines is also accepted and kept.
        let nested = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Outer\r\nAGENT:\r\nBEGIN:VCARD\r\nFN:Inner\r\nEND:VCARD\r\nEND:VCARD\r\n";
        let card = VCard::parse(nested).unwrap();
        assert_eq!(syntax::unfold(&card.serialize()), syntax::unfold(nested));
    }

    /// Every entry looked through the whole card for its label: with 60,000 of
    /// them that took minutes.
    #[test]
    fn a_card_with_many_groups_is_read_in_one_go() {
        use std::fmt::Write;
        let mut text = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\n".to_owned();
        for n in 0..60_000 {
            write!(text, "g{n}.TEL:1\r\nG{n}.X-ABLabel:L{n}\r\n").unwrap();
        }
        text.push_str("END:VCARD\r\n");
        let started = std::time::Instant::now();
        let view = typed::view(&VCard::parse(&text).unwrap()).without_repeats();
        assert_eq!(view.phone_entries[59_999].label.as_deref(), Some("L59999"));
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }

    #[test]
    fn groups_and_labels() {
        let card = VCard::parse(fixtures::APPLE_V3).unwrap();
        assert_eq!(card.group_label(Some("item5")).as_deref(), Some("Spouse"));
        assert_eq!(card.group_label(Some("item6")).as_deref(), Some("Mentor"));
        assert_eq!(card.group_label(None), None);
        assert_eq!(card.next_group(), "item7");
        let mut mixed_case = card.clone();
        mixed_case
            .properties
            .push(Property::new("X-A", "x").with_group(Some("Item12".to_owned())));
        assert_eq!(mixed_case.next_group(), "item13");
        assert_eq!(card.live_groups().get("item3"), Some(&1));
    }
}
