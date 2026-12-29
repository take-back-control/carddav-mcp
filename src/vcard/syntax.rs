//! Content-line syntax shared by vCard 3.0 (RFC 2426 §2) and 4.0 (RFC 6350 §3).
//!
//! Everything here is byte-oriented and version-neutral: unfolding, folding,
//! the `group.NAME;PARAM=value:value` split, parameter quoting with the RFC
//! 6868 caret escapes, and text escaping. Property semantics live one level
//! up, in `registry` and `typed`.

use super::VcardError;

/// Maximum octets per physical line before folding (RFC 6350 §3.2).
const FOLD_WIDTH: usize = 75;

/// Unfold physical lines into logical lines.
///
/// A line starting with a single space or tab continues the previous one with
/// that first character removed. Both `CRLF` and bare `LF` are accepted
/// because Stalwart serves bare `LF`, and a leading UTF-8 BOM is dropped.
/// Empty lines are skipped; they are not permitted by either RFC but appear in
/// exported files.
pub fn unfold(input: &str) -> Vec<String> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut lines: Vec<String> = Vec::new();
    for raw in input.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rest) = raw.strip_prefix([' ', '\t'])
            && let Some(previous) = lines.last_mut()
        {
            previous.push_str(rest);
            continue;
        }
        if raw.is_empty() {
            continue;
        }
        lines.push(raw.to_owned());
    }
    lines
}

/// Fold one logical line at 75 octets on UTF-8 character boundaries.
pub fn fold(line: &str) -> String {
    if line.len() <= FOLD_WIDTH {
        return line.to_owned();
    }
    let mut output = String::with_capacity(line.len() + line.len() / FOLD_WIDTH * 3);
    let mut remaining = line;
    let mut first = true;
    while !remaining.is_empty() {
        let max = if first { FOLD_WIDTH } else { FOLD_WIDTH - 1 };
        let mut split = remaining.len().min(max);
        while !remaining.is_char_boundary(split) {
            split -= 1;
        }
        if !first {
            output.push_str("\r\n ");
        }
        output.push_str(&remaining[..split]);
        remaining = &remaining[split..];
        first = false;
    }
    output
}

/// One parameter value with its original quoting, so an untouched property
/// serializes exactly as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamValue {
    /// Decoded value: quotes removed and RFC 6868 carets resolved.
    pub text: String,
    pub quoted: bool,
}

impl ParamValue {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            quoted: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    /// Name as written; compare with [`Param::is`].
    pub name: String,
    pub values: Vec<ParamValue>,
}

impl Param {
    pub fn new(
        name: impl Into<String>,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            name: name.into(),
            values: values.into_iter().map(ParamValue::new).collect(),
        }
    }

    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    pub fn texts(&self) -> impl Iterator<Item = &str> {
        self.values.iter().map(|value| value.text.as_str())
    }
}

/// A parsed content line. `value` is the raw value text: escapes are left in
/// place so that untouched properties survive a round trip byte for byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentLine {
    pub group: Option<String>,
    pub name: String,
    pub params: Vec<Param>,
    pub value: String,
}

/// Split a logical line into group, name, parameters and raw value.
///
/// The value starts at the first `:` outside double quotes. Parameters are
/// `;`-separated; a bare token without `=` is a vCard 2.1 type shorthand and
/// is read as `TYPE=token`. Parameter values are `,`-separated unless quoted.
/// `caret` enables RFC 6868 decoding, which applies to vCard 4.0 only.
pub fn parse_content_line(line: &str, caret: bool) -> Result<ContentLine, VcardError> {
    let mut in_quotes = false;
    let mut colon = None;
    for (index, character) in line.char_indices() {
        match character {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon = Some(index);
                break;
            }
            _ => {}
        }
    }
    let Some(colon) = colon else {
        return Err(VcardError::Syntax(format!(
            "content line has no ':' separator: {}",
            snippet(line)
        )));
    };
    let (head, value) = (&line[..colon], &line[colon + 1..]);
    let mut head_parts = split_unquoted(head, ';').into_iter();
    let group_and_name = head_parts.next().unwrap_or_default();
    let (group, name) = match group_and_name.split_once('.') {
        Some((group, name)) => (Some(group.to_owned()), name.to_owned()),
        None => (None, group_and_name),
    };
    if name.is_empty() || !name.chars().all(is_name_char) {
        return Err(VcardError::Syntax(format!(
            "invalid property name in: {}",
            snippet(line)
        )));
    }
    if let Some(group) = &group
        && (group.is_empty() || !group.chars().all(is_name_char))
    {
        return Err(VcardError::Syntax(format!(
            "invalid property group in: {}",
            snippet(line)
        )));
    }
    let mut params = Vec::new();
    for raw_param in head_parts {
        if raw_param.is_empty() {
            continue;
        }
        let (param_name, raw_values) = match raw_param.split_once('=') {
            Some((param_name, raw_values)) => (param_name.to_owned(), raw_values),
            None => ("TYPE".to_owned(), raw_param.as_str()),
        };
        if param_name.is_empty() || !param_name.chars().all(is_name_char) {
            return Err(VcardError::Syntax(format!(
                "invalid parameter name in: {}",
                snippet(line)
            )));
        }
        let values = split_unquoted(raw_values, ',')
            .into_iter()
            .map(|raw_value| {
                let quoted =
                    raw_value.len() >= 2 && raw_value.starts_with('"') && raw_value.ends_with('"');
                let inner = if quoted {
                    &raw_value[1..raw_value.len() - 1]
                } else {
                    raw_value.as_str()
                };
                ParamValue {
                    text: if caret {
                        caret_decode(inner)
                    } else {
                        inner.to_owned()
                    },
                    quoted,
                }
            })
            .collect();
        params.push(Param {
            name: param_name,
            values,
        });
    }
    Ok(ContentLine {
        group,
        name,
        params,
        value: value.to_owned(),
    })
}

/// Serialize one logical line without folding. `caret` enables RFC 6868
/// encoding (vCard 4.0); without it a parameter value is written as is, with
/// line breaks removed, since vCard 3.0 has no escape for them.
pub fn serialize_content_line(line: &ContentLine, caret: bool) -> String {
    let mut output = String::new();
    if let Some(group) = &line.group {
        output.push_str(group);
        output.push('.');
    }
    output.push_str(&line.name);
    for param in &line.params {
        output.push(';');
        output.push_str(&param.name);
        output.push('=');
        for (index, value) in param.values.iter().enumerate() {
            if index > 0 {
                output.push(',');
            }
            let encoded = if caret {
                caret_encode(&value.text)
            } else {
                strip_line_breaks(&value.text)
            };
            let needs_quotes = value.quoted
                || encoded.contains([';', ',', ':'])
                || (encoded.is_empty() && param.values.len() > 1);
            if needs_quotes {
                output.push('"');
                output.push_str(&encoded);
                output.push('"');
            } else {
                output.push_str(&encoded);
            }
        }
    }
    output.push(':');
    output.push_str(&line.value);
    output
}

/// RFC 6868: `^n` is a newline, `^^` a caret, `^'` a double quote.
fn caret_decode(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '^' {
            output.push(character);
            continue;
        }
        match chars.peek() {
            Some('n' | 'N') => {
                chars.next();
                output.push('\n');
            }
            Some('^') => {
                chars.next();
                output.push('^');
            }
            Some('\'') => {
                chars.next();
                output.push('"');
            }
            _ => output.push('^'),
        }
    }
    output
}

fn caret_encode(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '^' => output.push_str("^^"),
            '\n' => output.push_str("^n"),
            '\r' => {}
            '"' => output.push_str("^'"),
            other => output.push(other),
        }
    }
    output
}

/// Split on `separator` outside double quotes. Quotes are kept in the pieces.
fn split_unquoted(input: &str, separator: char) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for character in input.chars() {
        match character {
            '"' => {
                in_quotes = !in_quotes;
                current.push(character);
            }
            c if c == separator && !in_quotes => pieces.push(std::mem::take(&mut current)),
            other => current.push(other),
        }
    }
    pieces.push(current);
    pieces
}

/// Split a raw value on `separator` where it is not preceded by a backslash.
/// Pieces keep their escapes; unescape them with [`unescape_text`].
pub fn split_escaped(value: &str, separator: char) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut current = String::new();
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        match character {
            '\\' => {
                current.push('\\');
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c == separator => pieces.push(std::mem::take(&mut current)),
            other => current.push(other),
        }
    }
    pieces.push(current);
    pieces
}

/// Decode a text value (RFC 6350 §3.4): `\\`, `\n`, `\,`, `\;`.
pub fn unescape_text(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            output.push(character);
            continue;
        }
        match chars.next() {
            Some('n' | 'N') => output.push('\n'),
            Some(next) => output.push(next),
            None => output.push('\\'),
        }
    }
    output
}

/// Encode a single text value. Commas and semicolons are escaped so the value
/// stays one list element and one component; every line break becomes `\n`,
/// which is also what blocks property injection through a value.
pub fn escape_text(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.replace("\r\n", "\n").chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            // RFC 6350 allows no control character but the tab.
            other
                if other.is_control()
                    && !matches!(other, '\t' | '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{85}') => {}
            // Word writes its soft line break as a vertical tab.
            '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{85}' => output.push_str("\\n"),
            ';' => output.push_str("\\;"),
            ',' => output.push_str("\\,"),
            other => output.push(other),
        }
    }
    output
}

/// Strip CR and LF from a raw value that is not text (URI, base64), so a
/// caller-supplied value cannot start a new content line.
pub fn strip_line_breaks(value: &str) -> String {
    value
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n'))
        .collect()
}

pub const fn is_name_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '-'
}

fn snippet(line: &str) -> String {
    let mut end = line.len().min(40);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    if end < line.len() {
        format!("{}...", &line[..end])
    } else {
        line.to_owned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_not_written() {
        assert_eq!(escape_text("a\u{7}b\tc\r\nd\u{b}e\u{7f}"), "ab\tc\\nd\\ne");
    }

    #[test]
    fn a_lone_carriage_return_is_a_line_break() {
        assert_eq!(escape_text("one\rtwo\r\nthree"), "one\\ntwo\\nthree");
    }

    #[test]
    fn unfolds_crlf_and_lf_and_tabs() {
        let lines = unfold("\u{feff}A:1\r\n b\nC:2\n\tc\n\nD:3");
        assert_eq!(lines, vec!["A:1b", "C:2c", "D:3"]);
    }

    #[test]
    fn folding_round_trips_and_respects_char_boundaries() {
        let line = format!("NOTE:{}", "界".repeat(80));
        let folded = fold(&line);
        assert!(folded.contains("\r\n "));
        for physical in folded.split("\r\n") {
            assert!(physical.len() <= FOLD_WIDTH);
        }
        assert_eq!(unfold(&folded), vec![line]);
    }

    #[test]
    fn parses_group_params_quotes_and_colon_in_quoted_param() {
        let parsed = parse_content_line(
            r#"item1.EMAIL;type=INTERNET,pref;X-Q="a:b;c":mail@example.test"#,
            true,
        )
        .unwrap();
        assert_eq!(parsed.group.as_deref(), Some("item1"));
        assert_eq!(parsed.name, "EMAIL");
        assert_eq!(parsed.params.len(), 2);
        assert!(parsed.params[0].is("TYPE"));
        assert_eq!(
            parsed.params[0].texts().collect::<Vec<_>>(),
            vec!["INTERNET", "pref"]
        );
        assert_eq!(parsed.params[1].values[0].text, "a:b;c");
        assert!(parsed.params[1].values[0].quoted);
        assert_eq!(parsed.value, "mail@example.test");
    }

    #[test]
    fn bare_type_shorthand_is_read_as_type() {
        let parsed = parse_content_line("TEL;HOME;VOICE:+1", false).unwrap();
        assert_eq!(parsed.params.len(), 2);
        assert!(parsed.params.iter().all(|param| param.is("TYPE")));
        assert_eq!(
            serialize_content_line(&parsed, false),
            "TEL;TYPE=HOME;TYPE=VOICE:+1"
        );
    }

    #[test]
    fn serialization_preserves_case_quoting_and_apple_parameters() {
        let line = r#"PHOTO;X-ABCROP-RECTANGLE="ABClipRect_1&0&0&96&96&7Dl7CtmIBQk9FI2ZQ0uPrA==";TYPE=JPEG;ENCODING=b:/9j/4QC+"#;
        let parsed = parse_content_line(line, false).unwrap();
        assert_eq!(serialize_content_line(&parsed, false), line);
    }

    #[test]
    fn caret_escapes_round_trip() {
        let parsed = parse_content_line("X-A;LABEL=^'quoted^' line^nnext ^^:v", true).unwrap();
        assert_eq!(parsed.params[0].values[0].text, "\"quoted\" line\nnext ^");
        assert_eq!(
            serialize_content_line(&parsed, true),
            "X-A;LABEL=^'quoted^' line^nnext ^^:v"
        );
        // vCard 3.0 has no caret coding: a caret is a caret, byte for byte.
        let v3 = parse_content_line("X-A;P=a^b^n:v", false).unwrap();
        assert_eq!(v3.params[0].values[0].text, "a^b^n");
        assert_eq!(serialize_content_line(&v3, false), "X-A;P=a^b^n:v");
    }

    #[test]
    fn rejects_lines_without_separator_or_with_bad_names() {
        assert!(parse_content_line("no separator here", true).is_err());
        assert!(parse_content_line("BAD NAME:x", true).is_err());
        assert!(parse_content_line(".EMAIL:x", true).is_err());
        assert!(parse_content_line("EMAIL;=x:y", true).is_err());
    }

    #[test]
    fn text_escaping_round_trips_and_blocks_injection() {
        let text = "a,b;c\\d\ne\r\nEMAIL:x";
        let escaped = escape_text(text);
        assert!(!escaped.contains('\n'));
        assert_eq!(unescape_text(&escaped), "a,b;c\\d\ne\nEMAIL:x");
        assert_eq!(
            split_escaped("a\\;b;c\\,d,e", ';'),
            vec!["a\\;b", "c\\,d,e"]
        );
        assert_eq!(split_escaped("", ';'), vec![""]);
    }
}
