//! Which contacts a search text means.
//!
//! The comparison happens here because Stalwart's `text-match` finds a text
//! only at the start of a word: `anna` misses Johanna, and `2345` misses
//! `0171 2345678`.

use crate::fold::{fold, fold_umlauts};
use crate::vcard::{registry::apple, syntax, typed::member_uid};

/// What the comparison reads of a card.
pub const SEARCH_PROPERTIES: &[&str] = &[
    "FN",
    "N",
    "NICKNAME",
    apple::PHONETIC_GIVEN_NAME,
    apple::PHONETIC_FAMILY_NAME,
    apple::MAIDEN_NAME,
    "EMAIL",
    "TEL",
    "ORG",
    "ADR",
    "TITLE",
    "ROLE",
    "CATEGORIES",
    "MEMBER",
    apple::MEMBER,
    "NOTE",
];
/// How many of them, from the start, make a direct match.
pub const DIRECT: usize = 9;
/// Where the notes stand, which can be long.
pub const NOTE: usize = SEARCH_PROPERTIES.len() - 1;

/// Shorter digit strings are compared as text only: they are in too many
/// numbers.
const MIN_PHONE_DIGITS: usize = 6;

/// How a card matches. The first ones are listed first: `paul` means Paul and
/// not everybody in Paulstraße.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Match {
    /// By name, email, phone or organisation alone.
    Direct,
    /// Only together with a postal address, a job, a category or a note, or a group by the
    /// `uid` of a contact in it.
    Detail,
}

pub struct Query {
    /// All of them must occur, in any order: each folded, or with its umlauts written out.
    words: Vec<(String, Option<String>)>,
    /// The text as a `uid`.
    uid: String,
    /// The digits, when the text looks like a phone number.
    phone: Option<String>,
}

impl Query {
    pub fn new(text: &str) -> Self {
        let digits = digits(text);
        let phone = digits.len() >= MIN_PHONE_DIGITS
            && text
                .chars()
                .all(|c| c.is_ascii_digit() || " +-/.()".contains(c));
        Self {
            words: text
                .split_whitespace()
                .map(|word| (fold(word), fold_umlauts(word)))
                .filter(|(word, _)| !word.is_empty())
                .collect(),
            uid: member_uid(text).to_owned(),
            phone: phone.then_some(digits),
        }
    }

    /// The fields to ask the server for: it finds parts of a member's `uid` as
    /// well, and "ada" is in many. Only for one word as long as a `uid`.
    pub fn asked_of_server(&self, properties: &[&'static str]) -> Vec<&'static str> {
        let uid = self.words.len() == 1 && self.uid.len() >= 16;
        properties
            .iter()
            .copied()
            .filter(|name| uid || !["MEMBER", apple::MEMBER].contains(name))
            .collect()
    }

    /// Reads the card line by line, so a card that does not parse because of
    /// one bad name is still found.
    pub fn matches(&self, card: &str) -> Option<Match> {
        let mut text = String::new();
        let mut details = String::new();
        let mut same_phone = false;
        let mut has_member = false;
        for line in syntax::unfold(card) {
            let Some((head, value)) = line.split_once(':') else {
                continue;
            };
            let name = head.split(';').next().unwrap_or_default();
            let name = name.rsplit('.').next().unwrap_or_default();
            let Some(place) = SEARCH_PROPERTIES
                .iter()
                .position(|searched| name.eq_ignore_ascii_case(searched))
            else {
                continue;
            };
            let value = syntax::unescape_text(value);
            // Only the whole `uid`: a part of one means nothing.
            if ["MEMBER", apple::MEMBER].contains(&SEARCH_PROPERTIES[place]) {
                has_member |=
                    !self.uid.is_empty() && member_uid(&value).eq_ignore_ascii_case(&self.uid);
                continue;
            }
            same_phone |= name.eq_ignore_ascii_case("TEL")
                && self
                    .phone
                    .as_ref()
                    .is_some_and(|wanted| same_number(&digits(&value), wanted));
            let target = if place < DIRECT {
                &mut text
            } else {
                &mut details
            };
            target.push_str(&fold(&value));
            target.push('\n');
            if let Some(written_out) = fold_umlauts(&value) {
                target.push_str(&written_out);
                target.push('\n');
            }
        }
        let within = |text: &str, (word, written_out): &(String, Option<String>)| {
            text.contains(word) || written_out.as_ref().is_some_and(|word| text.contains(word))
        };
        let direct = |word: &(String, Option<String>)| within(&text, word);
        if same_phone || (!self.words.is_empty() && self.words.iter().all(direct)) {
            return Some(Match::Direct);
        }
        let anywhere = |word: &(String, Option<String>)| direct(word) || within(&details, word);
        (has_member || (!self.words.is_empty() && self.words.iter().all(anywhere)))
            .then_some(Match::Detail)
    }
}

/// The digits that identify a number: without the leading zeros and the `(0)`
/// of `+49 (0)171 2345678`.
pub fn digits(text: &str) -> String {
    let digits: String = text
        .replace("(0)", "")
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    digits.trim_start_matches('0').to_owned()
}

/// `0171 2345678` and `+49 171 2345678` are the same number: without the
/// leading zeros, one ends with the other.
fn same_number(stored: &str, wanted: &str) -> bool {
    stored.contains(wanted) || (stored.len() >= MIN_PHONE_DIGITS && wanted.ends_with(stored))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARD: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\n\
        FN:Jürgen Groß-Mann\r\n heimer\r\nFN;LANGUAGE=ja:山田 花子\r\n\
        N:Groß-Mannheimer;Jürgen;;Professor;Esquire\r\n\
        ORG:Hanseatic\r\nORG:Second\\, Corp;Sales\r\n\
        EMAIL:jg@mail.kanjo.sg\r\nitem1.TEL;TYPE=CELL:+49 (171) 234-56 78\r\n\
        END:VCARD\r\n";

    fn found(query: &str) -> bool {
        Query::new(query).matches(CARD).is_some()
    }

    #[test]
    fn text_matches_anywhere_in_any_order_without_accents() {
        for query in [
            "heimer",
            "GROSS jurgen",
            "groß",
            "Ju\u{308}rgen",
            "hanseatic jg@",
            "njo.sg",
        ] {
            assert!(found(query), "{query}");
        }
        assert!(!found("jürgen anna"));
    }

    #[test]
    fn a_place_finds_who_lives_there_after_the_names() {
        let anna = "FN:Anna Vogt\nADR;TYPE=HOME:;;Paulstra\u{df}e 4;K\u{f6}ln;;50667;Deutschland\n";
        for (query, expected) in [
            ("koln", Some(Match::Detail)),
            ("anna K\u{f6}ln", Some(Match::Detail)),
            ("50667", Some(Match::Detail)),
            ("paul", Some(Match::Detail)),
            ("vogt", Some(Match::Direct)),
            ("bonn", None),
            ("home", None),
        ] {
            assert_eq!(Query::new(query).matches(anna), expected, "{query}");
        }
        assert!(Match::Direct < Match::Detail);
    }

    #[test]
    fn a_reading_a_former_name_and_a_category_are_found() {
        let yulia = "FN:Юлия Иванова\nX-PHONETIC-FIRST-NAME:Yulia\nX-PHONETIC-LAST-NAME:Ivanova\n\
            X-MAIDENNAME:Смирнова\nCATEGORIES:Choir,Family\n";
        for (query, expected) in [
            ("ivanova yulia", Some(Match::Direct)),
            ("смирнова", Some(Match::Direct)),
            ("choir", Some(Match::Detail)),
            ("smirnova", None),
        ] {
            assert_eq!(Query::new(query).matches(yulia), expected, "{query}");
        }
    }

    #[test]
    fn an_umlaut_is_found_however_it_is_written() {
        for (stored, query) in [
            ("FN:Zoë Müller", "mueller"),
            ("FN:Zoe Mueller", "Müller zoë"),
            ("FN:Zoë Müller", "muller"),
            ("FN:Zoë Müller", "MÜLLER"),
        ] {
            assert!(Query::new(query).matches(stored).is_some(), "{query}");
        }
        assert!(Query::new("mueler").matches("FN:Müller").is_none());
    }

    #[test]
    fn a_job_or_a_note_finds_who_does_it() {
        let sunny = "FN:Sunny Repairs\nTITLE:Plumber\nROLE:Owner\nNOTE:Heating\\, and\\nboilers\n";
        for query in ["heating", "plumber", "owner", "boilers sunny"] {
            assert_eq!(Query::new(query).matches(sunny), Some(Match::Detail));
        }
        assert_eq!(SEARCH_PROPERTIES[DIRECT], "ADR");
        assert_eq!(SEARCH_PROPERTIES[NOTE], "NOTE");
    }

    #[test]
    fn the_uid_of_a_contact_finds_its_groups() {
        for name in ["MEMBER", "X-ADDRESSBOOKSERVER-MEMBER"] {
            let group = format!("FN:Choir\n{name}:urn:uuid:7F3A-11\n{name}:urn:uuid:7F3A-22\n");
            for (query, expected) in [
                ("7f3a-22", Some(Match::Detail)),
                ("urn:uuid:7F3A-11", Some(Match::Detail)),
                ("7F3A", None),
                ("choir 7F3A-11", None),
                ("uuid", None),
            ] {
                assert_eq!(Query::new(query).matches(&group), expected, "{query}");
            }
        }
    }

    #[test]
    fn the_server_looks_for_members_only_with_a_whole_uid() {
        let asked = |query: &str| {
            Query::new(query)
                .asked_of_server(&SEARCH_PROPERTIES[DIRECT..])
                .contains(&"MEMBER")
        };
        assert!(asked("urn:uuid:7f3a11aa-0000-4000-8000-1234567890ab"));
        for query in ["ada", "4917123", "anna schneider-weissenberg"] {
            assert!(!asked(query), "{query}");
        }
    }

    #[test]
    fn numbers_match_however_they_are_written() {
        for query in [
            "+491712345678",
            "0171 2345678",
            "0049 171/2345678",
            "234567",
            "171",
        ] {
            assert!(found(query), "{query}");
        }
        assert!(!found("0171 2345679"));
        assert!(!found("34567 jürgen"));
    }

    #[test]
    fn every_name_and_organisation_of_a_card_is_searched() {
        for query in ["花子", "professor", "esquire", "second, corp", "sales"] {
            assert!(found(query), "{query}");
        }
        // Neither the names of properties nor the frame of the card.
        for query in ["vcard", "cell", "item1", "3.0"] {
            assert!(!found(query), "{query}");
        }
    }

    #[test]
    fn a_trunk_zero_in_brackets_does_not_matter() {
        let with_zero = "TEL:+49 (0)171 2345678";
        for query in ["+491712345678", "0171 2345678", "+49 (0)171 2345678"] {
            assert!(Query::new(query).matches(with_zero).is_some(), "{query}");
        }
        assert!(found("+49 (0)171 2345678"));
    }

    #[test]
    fn a_query_without_letters_or_digits_to_compare_finds_nothing() {
        for query in ["000000", "+00 0000", "\u{301}"] {
            assert!(!found(query), "{query}");
        }
    }

    #[test]
    fn a_card_with_an_invalid_name_is_still_found() {
        let card = "BEGIN:VCARD\nVERSION:3.0\nFN:Ada Lovelace\nmy_item.TEL;X_Y=1:+65 6123 4567\nEND:VCARD\n";
        assert!(crate::vcard::VCard::parse(card).is_err());
        for query in ["lovelace", "+6561234567"] {
            assert!(Query::new(query).matches(card).is_some(), "{query}");
        }
    }
}
