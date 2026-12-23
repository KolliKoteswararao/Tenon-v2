//! Removal of invisible characters that can smuggle instructions past a human
//! reviewer. This cleans what is *forwarded*; lock hashes are always taken over
//! the raw definition, so adding hidden text still counts as drift.

use serde_json::{Map, Value};

/// Invisible characters. [`strip_hidden`] still keeps U+200C, U+200D and U+FE0F
/// where emoji, Indic or Arabic-script text depends on them.
pub fn is_hidden(c: char) -> bool {
    match c {
        '\t' | '\n' | '\r' => false,
        _ if c.is_control() => true,
        '\u{00AD}'                    // soft hyphen
        | '\u{034F}'                  // combining grapheme joiner
        | '\u{061C}'                  // arabic letter mark
        | '\u{115F}' | '\u{1160}'     // hangul fillers
        | '\u{17B4}' | '\u{17B5}'
        | '\u{180B}'..='\u{180F}'
        | '\u{200B}'..='\u{200F}'     // zero width and directional marks
        | '\u{202A}'..='\u{202E}'     // bidi embedding and override
        | '\u{2060}'..='\u{206F}'     // word joiner, invisible operators, isolates
        | '\u{3164}'
        | '\u{FE00}'..='\u{FE0F}'     // variation selectors
        | '\u{FEFF}'
        | '\u{FFA0}'
        | '\u{FFF9}'..='\u{FFFB}'
        | '\u{E0000}'..='\u{E007F}'   // tag characters ("ASCII smuggling")
        | '\u{E0100}'..='\u{E01EF}' => true,
        _ => false,
    }
}

const ZWNJ: char = '\u{200C}';
const ZWJ: char = '\u{200D}';
/// Asks for emoji presentation; part of many joined emoji sequences.
const VS16: char = '\u{FE0F}';

fn is_emoji(c: char) -> bool {
    matches!(
        c,
        '\u{2194}'..='\u{21AA}'
            | '\u{2300}'..='\u{23FF}'
            | '\u{2600}'..='\u{27BF}'
            | '\u{2B00}'..='\u{2BFF}'
            | '\u{1F000}'..='\u{1FAFF}'
    )
}

/// Devanagari through Sinhala, plus the Vedic and extended Devanagari blocks.
fn is_indic(c: char) -> bool {
    matches!(c, '\u{0900}'..='\u{0DFF}' | '\u{1CD0}'..='\u{1CFF}' | '\u{A8E0}'..='\u{A8FF}')
}

/// Arabic-script blocks, which Persian and Urdu share. U+061C and U+FEFF sit
/// inside them but are invisible controls, not letters.
fn is_arabic(c: char) -> bool {
    matches!(
        c,
        '\u{0600}'..='\u{06FF}'
            | '\u{0750}'..='\u{077F}'
            | '\u{08A0}'..='\u{08FF}'
            | '\u{FB50}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFC}'
    ) && c != '\u{061C}'
}

/// Whether an otherwise hidden character at `index` is doing visible work.
fn is_legitimate(chars: &[char], index: usize) -> bool {
    let previous = index.checked_sub(1).map(|i| chars[i]);
    let next = chars.get(index + 1).copied();
    match chars[index] {
        VS16 => previous.is_some_and(is_emoji),
        joiner @ (ZWJ | ZWNJ) => {
            // Any run of joiners, mixed or not, can encode hidden bits.
            if matches!(previous, Some(ZWJ | ZWNJ)) || matches!(next, Some(ZWJ | ZWNJ)) {
                return false;
            }
            if joiner == ZWNJ {
                let joins = |c| is_indic(c) || is_arabic(c);
                return previous.is_some_and(joins) || next.is_some_and(joins);
            }
            if previous.is_some_and(is_indic) || next.is_some_and(is_indic) {
                return true;
            }
            // An emoji sequence needs an emoji on both sides.
            let before = match previous {
                Some(VS16) => index.checked_sub(2).map(|i| chars[i]),
                other => other,
            };
            before.is_some_and(is_emoji) && next.is_some_and(is_emoji)
        }
        _ => false,
    }
}

/// Returns the cleaned text and the number of characters removed.
pub fn strip_hidden(text: &str) -> (String, usize) {
    let chars: Vec<char> = text.chars().collect();
    let clean: String = chars
        .iter()
        .enumerate()
        .filter(|&(index, &c)| !is_hidden(c) || is_legitimate(&chars, index))
        .map(|(_, &c)| c)
        .collect();
    let removed = chars.len() - clean.chars().count();
    (clean, removed)
}

/// Cleans every string and object key in a JSON value.
pub fn sanitize_value(value: &Value) -> (Value, usize) {
    let mut removed = 0;
    let clean = walk(value, &mut removed);
    (clean, removed)
}

fn walk(value: &Value, removed: &mut usize) -> Value {
    let mut clean = |text: &str| {
        let (out, n) = strip_hidden(text);
        *removed += n;
        out
    };
    match value {
        Value::String(text) => Value::String(clean(text)),
        Value::Array(items) => Value::Array(items.iter().map(|v| walk(v, removed)).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, item) in map {
                let (mut name, n) = strip_hidden(key);
                *removed += n;
                // Never let a hidden-character twin silently overwrite a key.
                while out.contains_key(&name) {
                    name.push('_');
                }
                out.insert(name, walk(item, removed));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}
