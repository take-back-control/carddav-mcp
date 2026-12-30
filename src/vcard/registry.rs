//! Inventory of standardized vCard properties and how each one's value is
//! shaped.
//!
//! This table is the field-by-field audit of RFC 6350 §6 (vCard 4.0) and RFC
//! 2426 §3 (vCard 3.0), plus the Apple `X-` properties found in
//! real cards. `docs/vcard-inventory.md` is the prose rendering of the same
//! table and must change with it.

use super::Version;

/// How a property's value is delimited, which decides how it decodes into the
/// structured JSON interface and how typed input encodes into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    /// One text value with `\` escapes (RFC 6350 §3.4).
    Text,
    /// A URI, base64 blob, date, timestamp or other value with no escaping.
    Raw,
    /// Comma-separated text values (`NICKNAME`, `CATEGORIES`).
    List,
    /// Semicolon-separated components, each a comma-separated list. The count
    /// is the fixed arity, or 0 for `ORG`, whose unit count is open.
    Structured(usize),
}

/// Which specification a standardized property belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defined {
    /// Both RFC 2426 and RFC 6350.
    Both,
    /// RFC 2426 only; absent from RFC 6350.
    V3Only,
    /// RFC 6350 only; absent from RFC 2426.
    V4Only,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertySpec {
    pub name: &'static str,
    pub kind: ValueKind,
    pub defined: Defined,
    /// At most one instance may appear (RFC 6350 cardinality `*1` or `1`).
    pub single: bool,
}

/// Every property named by RFC 6350 §6 or RFC 2426 §3, with the RFC 2739
/// calendar properties that vCard 3.0 clients use under the 4.0 names.
pub const PROPERTIES: &[PropertySpec] = &[
    // RFC 6350 §6.1 General / RFC 2426 §3.6 and §2.1
    spec("SOURCE", ValueKind::Raw, Defined::Both, false),
    spec("KIND", ValueKind::Text, Defined::V4Only, true),
    spec("XML", ValueKind::Text, Defined::V4Only, false),
    spec("NAME", ValueKind::Text, Defined::V3Only, true),
    spec("PROFILE", ValueKind::Text, Defined::V3Only, true),
    // §6.2 Identification / RFC 2426 §3.1
    spec("FN", ValueKind::Text, Defined::Both, false),
    spec("N", ValueKind::Structured(5), Defined::Both, true),
    spec("NICKNAME", ValueKind::List, Defined::Both, false),
    spec("PHOTO", ValueKind::Raw, Defined::Both, false),
    spec("BDAY", ValueKind::Raw, Defined::Both, true),
    spec("ANNIVERSARY", ValueKind::Raw, Defined::V4Only, true),
    spec("GENDER", ValueKind::Structured(2), Defined::V4Only, true),
    // §6.3 Delivery addressing / RFC 2426 §3.2
    spec("ADR", ValueKind::Structured(7), Defined::Both, false),
    spec("LABEL", ValueKind::Text, Defined::V3Only, false),
    // §6.4 Communications / RFC 2426 §3.3
    spec("TEL", ValueKind::Text, Defined::Both, false),
    spec("EMAIL", ValueKind::Text, Defined::Both, false),
    spec("IMPP", ValueKind::Raw, Defined::Both, false),
    spec("LANG", ValueKind::Raw, Defined::V4Only, false),
    spec("MAILER", ValueKind::Text, Defined::V3Only, true),
    // §6.5 Geographical / RFC 2426 §3.4
    spec("TZ", ValueKind::Text, Defined::Both, false),
    spec("GEO", ValueKind::Raw, Defined::Both, false),
    // §6.6 Organizational / RFC 2426 §3.5
    spec("TITLE", ValueKind::Text, Defined::Both, false),
    spec("ROLE", ValueKind::Text, Defined::Both, false),
    spec("LOGO", ValueKind::Raw, Defined::Both, false),
    spec("ORG", ValueKind::Structured(0), Defined::Both, false),
    spec("MEMBER", ValueKind::Raw, Defined::V4Only, false),
    spec("RELATED", ValueKind::Raw, Defined::V4Only, false),
    spec("AGENT", ValueKind::Text, Defined::V3Only, false),
    // §6.7 Explanatory / RFC 2426 §3.6
    spec("CATEGORIES", ValueKind::List, Defined::Both, false),
    spec("NOTE", ValueKind::Text, Defined::Both, false),
    spec("PRODID", ValueKind::Text, Defined::Both, true),
    spec("REV", ValueKind::Raw, Defined::Both, true),
    spec("SOUND", ValueKind::Raw, Defined::Both, false),
    spec("UID", ValueKind::Raw, Defined::Both, true),
    spec(
        "CLIENTPIDMAP",
        ValueKind::Structured(2),
        Defined::V4Only,
        false,
    ),
    spec("URL", ValueKind::Raw, Defined::Both, false),
    spec("VERSION", ValueKind::Raw, Defined::Both, true),
    spec("SORT-STRING", ValueKind::Text, Defined::V3Only, true),
    spec("CLASS", ValueKind::Text, Defined::V3Only, true),
    // §6.8 Security / RFC 2426 §3.7
    spec("KEY", ValueKind::Raw, Defined::Both, false),
    // §6.9 Calendar / RFC 2739 for vCard 3.0
    spec("FBURL", ValueKind::Raw, Defined::Both, false),
    spec("CALADRURI", ValueKind::Raw, Defined::Both, false),
    spec("CALURI", ValueKind::Raw, Defined::Both, false),
];

/// Apple `X-` properties this connector understands beyond preserving them.
pub mod apple {
    /// Custom label for the property sharing its `itemN` group.
    pub const LABEL: &str = "X-ABLabel";
    /// ISO country code companion to an `ADR` in the same group.
    pub const ADR_COUNTRY: &str = "X-ABADR";
    /// Related person; the relation is the group's `X-ABLabel`.
    pub const RELATED_NAMES: &str = "X-ABRELATEDNAMES";
    /// Extra date; the meaning is the group's `X-ABLabel`.
    pub const DATE: &str = "X-ABDATE";
    /// Parameter marking a `BDAY`/`X-ABDATE` whose year is unknown; the value
    /// then carries the placeholder year 1604.
    pub const OMIT_YEAR: &str = "X-APPLE-OMIT-YEAR";
    pub const OMIT_YEAR_PLACEHOLDER: &str = "1604";
    /// `KIND` and `MEMBER` as Apple and other vCard 3.0 servers spell them.
    pub const KIND: &str = "X-ADDRESSBOOKSERVER-KIND";
    pub const MEMBER: &str = "X-ADDRESSBOOKSERVER-MEMBER";
    /// How a name is said. Apple devices sort by it.
    pub const PHONETIC_GIVEN_NAME: &str = "X-PHONETIC-FIRST-NAME";
    pub const PHONETIC_FAMILY_NAME: &str = "X-PHONETIC-LAST-NAME";
    pub const MAIDEN_NAME: &str = "X-MAIDENNAME";
    /// Built-in label form, `_$!<Spouse>!$_`.
    pub const LABEL_PREFIX: &str = "_$!<";
    pub const LABEL_SUFFIX: &str = ">!$_";
    /// Group-companion properties: removed with the last real property of
    /// their group and otherwise never touched. A grouped vCard 3.0 `LABEL`
    /// belongs to the `ADR` in its group the same way.
    pub const COMPANIONS: &[&str] = &[LABEL, ADR_COUNTRY, "LABEL"];

    /// Decode `_$!<Friend>!$_` to `Friend`; other labels are returned as-is.
    pub fn decode_label(label: &str) -> &str {
        label
            .strip_prefix(LABEL_PREFIX)
            .and_then(|rest| rest.strip_suffix(LABEL_SUFFIX))
            .unwrap_or(label)
    }

    pub fn encode_builtin_label(label: &str) -> String {
        format!("{LABEL_PREFIX}{label}{LABEL_SUFFIX}")
    }
}

/// RFC 6350 §5 parameters, with the RFC 2426 §4 ones vCard 3.0 adds. The
/// conversion rules in `convert` handle each one, and `convert::foreign`
/// uses the versions to spot a parameter a card's version does not define.
pub const PARAMETERS: &[(&str, Defined)] = &[
    ("LANGUAGE", Defined::Both),
    ("VALUE", Defined::Both),
    ("PREF", Defined::V4Only),
    ("ALTID", Defined::V4Only),
    ("PID", Defined::V4Only),
    ("TYPE", Defined::Both),
    ("MEDIATYPE", Defined::V4Only),
    ("CALSCALE", Defined::V4Only),
    ("SORT-AS", Defined::V4Only),
    ("GEO", Defined::V4Only),
    ("TZ", Defined::V4Only),
    ("LABEL", Defined::V4Only),
    ("ENCODING", Defined::V3Only),
    ("CHARSET", Defined::V3Only),
    ("CONTEXT", Defined::V3Only),
];

const fn spec(name: &'static str, kind: ValueKind, defined: Defined, single: bool) -> PropertySpec {
    PropertySpec {
        name,
        kind,
        defined,
        single,
    }
}

pub fn lookup(name: &str) -> Option<&'static PropertySpec> {
    PROPERTIES
        .iter()
        .find(|spec| spec.name.eq_ignore_ascii_case(name))
}

/// Value shape for any property name. Unknown and `X-` properties are text,
/// which is how every known extension (Apple's included) is written. `GEO`
/// is structured in vCard 3.0 (`lat;lon`) and a URI in 4.0.
pub fn value_kind(name: &str, version: Version) -> ValueKind {
    if name.eq_ignore_ascii_case("GEO") && version == Version::V3 {
        return ValueKind::Structured(2);
    }
    lookup(name).map_or(ValueKind::Text, |spec| spec.kind)
}

/// Whether a standardized property exists in `version`. Unknown names are
/// extensions and exist everywhere.
pub fn defined_in(name: &str, version: Version) -> bool {
    match lookup(name).map(|spec| spec.defined) {
        None | Some(Defined::Both) => true,
        Some(Defined::V3Only) => version == Version::V3,
        Some(Defined::V4Only) => version == Version::V4,
    }
}

/// Whether a standardized parameter exists in `version`. Unknown names are
/// extensions and exist everywhere.
pub fn param_defined_in(name: &str, version: Version) -> bool {
    match PARAMETERS
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, defined)| *defined)
    {
        None | Some(Defined::Both) => true,
        Some(Defined::V3Only) => version == Version::V3,
        Some(Defined::V4Only) => version == Version::V4,
    }
}

/// Properties whose value is binary data inline or by reference, so `data:`
/// URIs and `ENCODING=b` convert between versions.
pub fn is_media(name: &str) -> bool {
    ["PHOTO", "LOGO", "SOUND", "KEY"]
        .iter()
        .any(|media| media.eq_ignore_ascii_case(name))
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn inventory_covers_every_rfc_6350_property() {
        // RFC 6350 §6, in document order, excluding BEGIN and END.
        let rfc_6350 = [
            "SOURCE",
            "KIND",
            "XML",
            "FN",
            "N",
            "NICKNAME",
            "PHOTO",
            "BDAY",
            "ANNIVERSARY",
            "GENDER",
            "ADR",
            "TEL",
            "EMAIL",
            "IMPP",
            "LANG",
            "TZ",
            "GEO",
            "TITLE",
            "ROLE",
            "LOGO",
            "ORG",
            "MEMBER",
            "RELATED",
            "CATEGORIES",
            "NOTE",
            "PRODID",
            "REV",
            "SOUND",
            "UID",
            "CLIENTPIDMAP",
            "URL",
            "VERSION",
            "KEY",
            "FBURL",
            "CALADRURI",
            "CALURI",
        ];
        for name in rfc_6350 {
            let spec = lookup(name).unwrap_or_else(|| panic!("{name} missing from inventory"));
            assert!(
                defined_in(name, Version::V4),
                "{name} must be defined in 4.0"
            );
            assert_ne!(spec.defined, Defined::V3Only, "{name} is not 3.0-only");
        }
    }

    #[test]
    fn inventory_covers_every_rfc_2426_property() {
        // RFC 2426 §3, in document order, excluding BEGIN and END.
        let rfc_2426 = [
            "NAME",
            "PROFILE",
            "SOURCE",
            "FN",
            "N",
            "NICKNAME",
            "PHOTO",
            "BDAY",
            "ADR",
            "LABEL",
            "TEL",
            "EMAIL",
            "MAILER",
            "TZ",
            "GEO",
            "TITLE",
            "ROLE",
            "LOGO",
            "AGENT",
            "ORG",
            "CATEGORIES",
            "NOTE",
            "PRODID",
            "REV",
            "SORT-STRING",
            "SOUND",
            "UID",
            "URL",
            "VERSION",
            "CLASS",
            "KEY",
        ];
        for name in rfc_2426 {
            assert!(lookup(name).is_some(), "{name} missing from inventory");
            assert!(
                defined_in(name, Version::V3),
                "{name} must be defined in 3.0"
            );
        }
        assert!(!defined_in("GENDER", Version::V3));
        assert!(!defined_in("LABEL", Version::V4));
        assert!(defined_in("X-ANYTHING", Version::V3));
    }

    #[test]
    fn every_rfc_parameter_is_in_the_inventory() {
        // RFC 6350 §5.1 to §5.11, then RFC 2426 §4 additions.
        for name in [
            "LANGUAGE",
            "VALUE",
            "PREF",
            "ALTID",
            "PID",
            "TYPE",
            "MEDIATYPE",
            "CALSCALE",
            "SORT-AS",
            "GEO",
            "TZ",
            "LABEL",
            "ENCODING",
            "CHARSET",
            "CONTEXT",
        ] {
            assert!(
                PARAMETERS.iter().any(|(known, _)| *known == name),
                "{name} missing"
            );
        }
        assert!(
            PARAMETERS
                .iter()
                .any(|(name, defined)| *name == "PREF" && *defined == Defined::V4Only)
        );
        assert!(
            PARAMETERS
                .iter()
                .any(|(name, defined)| *name == "ENCODING" && *defined == Defined::V3Only)
        );
    }

    #[test]
    fn geo_is_structured_only_in_version_three() {
        assert_eq!(value_kind("GEO", Version::V3), ValueKind::Structured(2));
        assert_eq!(value_kind("GEO", Version::V4), ValueKind::Raw);
        assert_eq!(value_kind("x-custom", Version::V4), ValueKind::Text);
        assert_eq!(value_kind("adr", Version::V3), ValueKind::Structured(7));
    }

    #[test]
    fn apple_labels_decode() {
        assert_eq!(apple::decode_label("_$!<Spouse>!$_"), "Spouse");
        assert_eq!(apple::decode_label("Work mobile"), "Work mobile");
        assert_eq!(apple::encode_builtin_label("Friend"), "_$!<Friend>!$_");
    }
}
