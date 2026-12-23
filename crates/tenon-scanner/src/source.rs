//! A source file with its masked views, and helpers that read them.
//!
//! Everything a rule asks about structure (where a bracket closes, where an
//! argument ends, whether a range holds a name) is worked out once per file, so
//! no rule rescans the file for each match and a hostile one stays linear.

use std::collections::HashMap;
use std::ops::Range;

use regex::Regex;

use crate::context;
use crate::lex::{Lang, mask_with};
use crate::paths::may_hold_jsx;

pub struct Source<'a> {
    pub path: &'a str,
    pub lang: Lang,
    pub code: String,
    /// Comments and regex literals blanked, strings kept.
    pub nc: String,
    /// The lexer could not finish, so both views are the raw text.
    pub raw: bool,
    pub mcp: bool,
    pub agent: bool,
    /// Offset of each opening bracket to its closing one.
    partners: HashMap<usize, usize>,
    /// Offset of each opening bracket to its first two top-level commas.
    commas: HashMap<usize, [Option<usize>; 2]>,
    /// Names used in code, in order, without literals and string prefixes.
    names: Vec<Range<usize>>,
}

/// Brackets and their top-level commas, in one pass.
type Brackets = (HashMap<usize, usize>, HashMap<usize, [Option<usize>; 2]>);

fn brackets(code: &str) -> Brackets {
    let mut partners = HashMap::new();
    let mut commas: HashMap<usize, [Option<usize>; 2]> = HashMap::new();
    let mut open: Vec<(u8, usize)> = Vec::new();
    for (i, &byte) in code.as_bytes().iter().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => open.push((byte, i)),
            b')' | b']' | b'}' => {
                let wanted = match byte {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                // A stray closer is ignored rather than unbalancing the rest.
                if open.last().is_some_and(|(left, _)| *left == wanted)
                    && let Some((_, at)) = open.pop()
                {
                    partners.insert(at, i);
                }
            }
            b',' => {
                if let Some((_, at)) = open.last() {
                    let found = commas.entry(*at).or_default();
                    if let Some(slot) = found.iter_mut().find(|slot| slot.is_none()) {
                        *slot = Some(i);
                    }
                }
            }
            _ => {}
        }
    }
    (partners, commas)
}

fn names(code: &str) -> Vec<Range<usize>> {
    let bytes = code.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !word(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && word(bytes[i]) {
            i += 1;
        }
        let name = &code[start..i];
        let prefix = matches!(bytes.get(i), Some(b'"' | b'\''));
        let literal = matches!(name, "true" | "false" | "null" | "None" | "True" | "False")
            || name.starts_with(|c: char| c.is_ascii_digit());
        // A lone `$` is the start of a template field, not a name.
        if !prefix && !literal && name != "$" {
            found.push(start..i);
        }
    }
    found
}

impl<'a> Source<'a> {
    pub fn new(path: &'a str, lang: Lang, raw: &str) -> Self {
        let masked = mask_with(raw, lang, may_hold_jsx(path));
        let (partners, commas) = brackets(&masked.code);
        Self {
            path,
            lang,
            mcp: context::is_mcp(&masked.no_comments),
            agent: context::is_agent(&masked.no_comments),
            raw: masked.unterminated,
            names: names(&masked.code),
            partners,
            commas,
            code: masked.code,
            nc: masked.no_comments,
        }
    }

    /// True when `offset` is code rather than the inside of a string.
    pub fn in_code(&self, offset: usize) -> bool {
        self.code.as_bytes().get(offset) == self.nc.as_bytes().get(offset)
    }

    /// Matches in the no-comments view that begin in code.
    pub fn code_matches<'s>(&'s self, regex: &'s Regex) -> impl Iterator<Item = regex::Match<'s>> {
        regex
            .find_iter(&self.nc)
            .filter(|m| self.in_code(m.start()))
    }

    /// The range between the parenthesis at or after `from` and its partner.
    pub fn args(&self, from: usize) -> Option<Range<usize>> {
        let open = from + self.code[from..].find('(')?;
        Some(open + 1..self.closing(open))
    }

    /// Offset of the bracket closing the one at `open`, or the end of file.
    pub fn closing(&self, open: usize) -> usize {
        self.partners.get(&open).copied().unwrap_or(self.code.len())
    }

    /// The first two arguments of the call whose arguments are `args`.
    pub fn leading_args(&self, args: &Range<usize>) -> [Option<Range<usize>>; 2] {
        let [first, second] = args
            .start
            .checked_sub(1)
            .and_then(|open| self.commas.get(&open))
            .copied()
            .unwrap_or_default();
        let end = |comma: Option<usize>| comma.unwrap_or(args.end);
        let one = args.start..end(first);
        [
            (first.is_some() || self.has_text(&one)).then_some(one),
            first.map(|comma| comma + 1..end(second)),
        ]
    }

    fn has_text(&self, range: &Range<usize>) -> bool {
        !self.nc[range.clone()].trim_start().is_empty()
    }

    /// The names used inside a range, in order.
    pub fn identifiers(&self, range: Range<usize>) -> impl Iterator<Item = (usize, &str)> {
        let from = self.names.partition_point(|n| n.start < range.start);
        self.names[from..]
            .iter()
            .take_while(move |n| n.start < range.end)
            .map(|n| (n.start, &self.code[n.clone()]))
    }

    /// Whether a value is assembled at run time.
    pub fn is_dynamic(&self, range: Range<usize>) -> bool {
        self.identifiers(range).next().is_some()
    }

    /// The character before `offset`, used to tell `eval(` from `x.eval(`.
    pub fn byte_before(&self, offset: usize) -> u8 {
        offset.checked_sub(1).map_or(0, |i| self.code.as_bytes()[i])
    }

    pub fn ends_with_before(&self, offset: usize, word: &str) -> bool {
        self.code[..offset].trim_end().ends_with(word)
    }

    /// Up to `limit` bytes either side of `offset`, on character boundaries.
    pub fn around(&self, offset: usize, before: usize, after: usize) -> Range<usize> {
        let mut start = offset.saturating_sub(before);
        let mut end = offset.saturating_add(after).min(self.nc.len());
        while !(self.nc.is_char_boundary(start) && self.code.is_char_boundary(start)) {
            start -= 1;
        }
        while !(self.nc.is_char_boundary(end) && self.code.is_char_boundary(end)) {
            end += 1;
        }
        start..end
    }
}
