//! Which contacts a search text means.
//!
//! The comparison happens here because Stalwart's `text-match` finds a text
//! only at the start of a word: `anna` misses Johanna, and `2345` misses
//! `0171 2345678`.

use crate::vcard::typed::ContactView;

/// What the comparison reads of a card.
pub const SEARCH_PROPERTIES: &[&str] = &["VERSION", "FN", "N", "NICKNAME", "EMAIL", "TEL", "ORG"];

/// Shorter digit strings are compared as text only: they are in too many
/// numbers.
const MIN_PHONE_DIGITS: usize = 6;

pub struct Query {
    /// All of them must occur, in any order.
    words: Vec<String>,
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
            words: fold(text).split_whitespace().map(str::to_owned).collect(),
            phone: phone.then_some(digits),
        }
    }

    pub fn matches(&self, contact: &ContactView) -> bool {
        let mut text = String::new();
        let name = contact
            .name
            .iter()
            .flat_map(|name| [&name.given, &name.additional, &name.family]);
        for value in contact
            .full_name
            .iter()
            .chain(name)
            .chain(&contact.organization)
            .chain(&contact.organization_units)
            .chain(&contact.nicknames)
            .chain(&contact.emails)
            .chain(&contact.phones)
        {
            text.push_str(&fold(value));
            text.push('\n');
        }
        self.words.iter().all(|word| text.contains(word))
            || self.phone.as_ref().is_some_and(|wanted| {
                contact
                    .phones
                    .iter()
                    .any(|phone| same_number(&digits(phone), wanted))
            })
    }
}

fn digits(text: &str) -> String {
    text.chars().filter(char::is_ascii_digit).collect()
}

/// `0171 2345678` and `+49 171 2345678` are the same number: without the
/// leading zeros, one ends with the other.
fn same_number(stored: &str, wanted: &str) -> bool {
    let stored = stored.trim_start_matches('0');
    let wanted = wanted.trim_start_matches('0');
    stored.contains(wanted) || (stored.len() >= MIN_PHONE_DIGITS && wanted.ends_with(stored))
}

/// Lower case and without the accents of Latin letters, so `jurgen gross`
/// finds Jürgen Groß.
fn fold(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for c in text.chars().flat_map(char::to_lowercase) {
        let plain = match c {
            // Combining marks, which follow the letter in decomposed text.
            '\u{300}'..='\u{36f}' => "",
            'à'..='å' | 'ā' | 'ă' | 'ą' => "a",
            'ç' | 'ć' | 'č' => "c",
            'ď' | 'đ' => "d",
            'è'..='ë' | 'ē' | 'ė' | 'ę' | 'ě' => "e",
            'ğ' => "g",
            'ì'..='ï' | 'ī' | 'ı' => "i",
            'ł' => "l",
            'ñ' | 'ń' | 'ň' => "n",
            'ò'..='ö' | 'ø' | 'ō' | 'ő' => "o",
            'ř' => "r",
            'ś' | 'š' | 'ş' | 'ș' => "s",
            'ß' => "ss",
            'ť' | 'ţ' | 'ț' => "t",
            'ù'..='ü' | 'ū' | 'ů' | 'ű' => "u",
            'ý' | 'ÿ' => "y",
            'ź' | 'ż' | 'ž' => "z",
            'æ' => "ae",
            'œ' => "oe",
            _ => {
                folded.push(c);
                continue;
            }
        };
        folded.push_str(plain);
    }
    folded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(query: &str) -> bool {
        let contact = ContactView {
            full_name: Some("Jürgen Groß-Mannheimer".to_owned()),
            organization: Some("Hanseatic".to_owned()),
            emails: vec!["jg@mail.kanjo.sg".to_owned()],
            phones: vec!["+49 (171) 234-56 78".to_owned()],
            ..ContactView::default()
        };
        Query::new(query).matches(&contact)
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
}
