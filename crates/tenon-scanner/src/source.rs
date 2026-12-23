//! A source file with its masked views, and helpers that read them.

use std::ops::Range;

use regex::Regex;

use crate::context;
use crate::lex::{Lang, mask};

pub struct Source<'a> {
    pub path: &'a str,
    pub lang: Lang,
    pub code: String,
    /// Comments and regex literals blanked, strings kept.
    pub nc: String,
    pub mcp: bool,
    pub agent: bool,
}

impl<'a> Source<'a> {
    pub fn new(path: &'a str, lang: Lang, raw: &str) -> Self {
        let masked = mask(raw, lang);
        Self {
            path,
            lang,
            mcp: context::is_mcp(&masked.no_comments),
            agent: context::is_agent(&masked.no_comments),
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
        Some(open + 1..self.closing(open, b'(', b')'))
    }

    /// Offset of the bracket closing the one at `open`, or the end of file.
    pub fn closing(&self, open: usize, left: u8, right: u8) -> usize {
        let mut depth = 0usize;
        for (i, &b) in self.code.as_bytes().iter().enumerate().skip(open) {
            if b == left {
                depth += 1;
            } else if b == right {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i;
                }
            }
        }
        self.code.len()
    }

    /// Splits an argument list at its top-level commas.
    pub fn split_args(&self, args: Range<usize>) -> Vec<Range<usize>> {
        let mut parts = Vec::new();
        let (mut depth, mut start) = (0i32, args.start);
        for i in args.clone() {
            match self.code.as_bytes()[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    parts.push(start..i);
                    start = i + 1;
                }
                _ => {}
            }
        }
        if !self.nc[start..args.end].trim().is_empty() {
            parts.push(start..args.end);
        }
        parts
    }

    /// Identifiers in a range of code, ignoring literals and string prefixes.
    pub fn identifiers(&self, range: Range<usize>) -> Vec<&str> {
        let bytes = self.code.as_bytes();
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
        let mut found = Vec::new();
        let mut i = range.start;
        while i < range.end {
            if !word(bytes[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < range.end && word(bytes[i]) {
                i += 1;
            }
            let name = &self.code[start..i];
            let prefix = matches!(bytes.get(i), Some(b'"' | b'\''));
            let literal = matches!(name, "true" | "false" | "null" | "None" | "True" | "False")
                || name.starts_with(|c: char| c.is_ascii_digit());
            // A lone `$` is the start of a template field, not a name.
            if !prefix && !literal && name != "$" {
                found.push(name);
            }
        }
        found
    }

    /// Whether a value is assembled at run time.
    pub fn is_dynamic(&self, range: Range<usize>) -> bool {
        !self.identifiers(range).is_empty()
    }

    /// The character before `offset`, used to tell `eval(` from `x.eval(`.
    pub fn byte_before(&self, offset: usize) -> u8 {
        offset.checked_sub(1).map_or(0, |i| self.code.as_bytes()[i])
    }

    pub fn ends_with_before(&self, offset: usize, word: &str) -> bool {
        self.code[..offset].trim_end().ends_with(word)
    }
}
