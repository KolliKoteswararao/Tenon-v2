//! Line-preserving lexical sanitizer.
//!
//! Produces two views of a source file with exactly the same byte length and
//! line breaks as the original, so an offset means the same thing in all three:
//!
//! * `code`: comments, string contents and regex literals are blanked.
//! * `no_comments`: comments and regex literals are blanked, strings are kept.
//!
//! Quote characters survive in both, and template/f-string interpolations stay
//! code.

use std::collections::HashSet;
use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Js,
    Python,
    Go,
    Rust,
}

#[derive(Debug)]
pub struct Masked {
    pub code: String,
    pub no_comments: String,
    /// A comment or string never closed, so nothing was blanked: both views
    /// are the raw text.
    pub unterminated: bool,
}

/// Deeper interpolation nesting than this is treated as plain text, so hostile
/// input cannot exhaust the stack.
const MAX_DEPTH: usize = 64;

/// How far a tag's type arguments are followed.
const MAX_TYPE_ARGUMENTS: usize = 256;

struct Lexer<'a> {
    src: &'a [u8],
    code: Vec<u8>,
    no_comments: Vec<u8>,
    unterminated: bool,
    /// The file may hold JSX, whose prose is neither strings nor comments.
    jsx: bool,
    /// Where a `<` turned out not to open an element. What follows it is lexed
    /// again as JavaScript, and must not be tried again from each level above.
    not_elements: HashSet<usize>,
}

fn blank(view: &mut [u8], range: Range<usize>) {
    for byte in &mut view[range] {
        if !matches!(*byte, b'\n' | b'\r') {
            *byte = b' ';
        }
    }
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || byte >= 0x80
}

/// What came before a `/`, which decides between division and a regex literal.
#[derive(Clone, Copy, PartialEq)]
enum Previous {
    Start,
    Punct(u8),
    Keyword,
    Value,
}

/// Whether a `<` here is where an expression starts, not a comparison or a
/// type argument.
fn may_open_element(previous: Previous) -> bool {
    match previous {
        Previous::Start | Previous::Keyword => true,
        // In a file that may hold JSX, `<` after any other operator can only
        // open an element.
        Previous::Punct(p) => !matches!(p, b')' | b']' | b'<'),
        Previous::Value => false,
    }
}

fn starts_name(byte: u8) -> bool {
    is_word(byte) && !byte.is_ascii_digit()
}

impl Lexer<'_> {
    fn at(&self, i: usize) -> u8 {
        self.src.get(i).copied().unwrap_or(0)
    }

    fn starts(&self, i: usize, pattern: &[u8]) -> bool {
        self.src[i.min(self.src.len())..].starts_with(pattern)
    }

    fn comment(&mut self, range: Range<usize>) {
        blank(&mut self.code, range.clone());
        blank(&mut self.no_comments, range);
    }

    fn string(&mut self, range: Range<usize>) {
        blank(&mut self.code, range);
    }

    fn line_end(&self, mut i: usize) -> usize {
        while i < self.src.len() && self.src[i] != b'\n' {
            i += 1;
        }
        i
    }

    /// End (exclusive) of a `/* */` comment starting at `i`.
    fn block_comment_end(&mut self, mut i: usize, nested: bool) -> usize {
        let mut depth = 0usize;
        while i < self.src.len() {
            if self.starts(i, b"/*") && (nested || depth == 0) {
                depth += 1;
                i += 2;
            } else if self.starts(i, b"*/") {
                depth = depth.saturating_sub(1);
                i += 2;
                if depth == 0 {
                    return i;
                }
            } else {
                i += 1;
            }
        }
        self.unterminated = true;
        i
    }

    /// Index of the closing delimiter of a string whose content starts at `i`.
    fn closing(&self, mut i: usize, quote: &[u8], escapes: bool, multiline: bool) -> Option<usize> {
        while i < self.src.len() {
            if escapes && self.src[i] == b'\\' {
                i += 2;
                continue;
            }
            if self.starts(i, quote) {
                return Some(i);
            }
            if !multiline && self.src[i] == b'\n' {
                return None;
            }
            i += 1;
        }
        None
    }

    /// End (exclusive) of a JS regex literal opening at `i`, if it is one.
    fn regex_end(&self, i: usize) -> Option<usize> {
        let mut in_class = false;
        let mut j = i + 1;
        while j < self.src.len() {
            match self.src[j] {
                b'\\' => j += 1,
                b'\n' => return None,
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => return Some(j + 1),
                _ => {}
            }
            j += 1;
        }
        None
    }

    fn name_end(&self, mut i: usize) -> usize {
        while is_word(self.at(i)) || matches!(self.at(i), b'-' | b'.' | b':') {
            i += 1;
        }
        i
    }

    fn space_end(&self, mut i: usize) -> usize {
        while self.at(i).is_ascii_whitespace() {
            i += 1;
        }
        i
    }

    /// Skips whitespace and comments inside a tag, blanking the comments.
    fn tag_space_end(&mut self, mut i: usize) -> usize {
        loop {
            i = self.space_end(i);
            let end = if self.starts(i, b"//") {
                self.line_end(i)
            } else if self.starts(i, b"/*") {
                self.block_comment_end(i, false)
            } else {
                return i;
            };
            self.comment(i..end);
            i = end;
        }
    }

    /// End of the JSX element or fragment opening at `i`, or `None` if what is
    /// there is not one (`<T,>(x)`, say).
    fn element(&mut self, i: usize, depth: usize) -> Option<usize> {
        if self.not_elements.contains(&i) {
            return None;
        }
        let end = self.tag(i, depth);
        if end.is_none() {
            self.not_elements.insert(i);
        }
        end
    }

    fn tag(&mut self, i: usize, depth: usize) -> Option<usize> {
        if self.at(i + 1) == b'>' {
            return Some(self.children(i + 2, depth));
        }
        if !starts_name(self.at(i + 1)) {
            return None;
        }
        let mut j = self.name_end(i + 1);
        // `<List<string> items={x}>`.
        if self.at(j) == b'<' {
            let mut open = 0usize;
            let limit = self.src.len().min(j + MAX_TYPE_ARGUMENTS);
            while j < limit {
                match self.src[j] {
                    b'<' => open += 1,
                    b'>' if self.src[j - 1] != b'=' => open -= 1,
                    _ => {}
                }
                j += 1;
                if open == 0 {
                    break;
                }
            }
        }
        let first = self.space_end(j);
        if self.starts(first, b"extends") && !is_word(self.at(first + 7)) {
            return None;
        }
        while j < self.src.len() {
            j = self.tag_space_end(j);
            if self.starts(j, b"/>") {
                return Some(j + 2);
            } else if self.at(j) == b'>' {
                return Some(self.children(j + 1, depth));
            } else if self.at(j) == b'{' && depth < MAX_DEPTH {
                j = self.js(j + 1, depth + 1) + 1;
            } else if starts_name(self.at(j)) {
                let after = self.name_end(j);
                j = self.tag_space_end(after);
                if self.at(j) != b'=' {
                    continue;
                }
                j = self.tag_space_end(j + 1);
                let quote = self.at(j);
                if matches!(quote, b'"' | b'\'') {
                    // An attribute value has no escapes and may span lines.
                    let end = self.closing(j + 1, &[quote], false, true)?;
                    self.string(j + 1..end);
                    j = end + 1;
                } else if quote == b'<' && depth < MAX_DEPTH {
                    j = self.element(j, depth + 1)?;
                } else if quote != b'{' {
                    return None;
                }
            } else {
                return None;
            }
        }
        None
    }

    /// Reads the children of an element from `i`, returning the index after its
    /// closing tag. Text is left as written; only `{...}` and tags are lexed.
    fn children(&mut self, mut i: usize, depth: usize) -> usize {
        while i < self.src.len() {
            let byte = self.src[i];
            if byte == b'{' && depth < MAX_DEPTH {
                i = self.js(i + 1, depth + 1) + 1;
            } else if self.starts(i, b"</") {
                while i < self.src.len() && self.src[i] != b'>' {
                    i += 1;
                }
                return (i + 1).min(self.src.len());
            } else if byte == b'<' {
                if depth >= MAX_DEPTH {
                    // Too deep to follow: hide nothing anywhere in the file.
                    self.unterminated = true;
                    return self.src.len();
                }
                i = self.element(i, depth + 1).unwrap_or(i + 1);
            } else {
                i += 1;
            }
        }
        self.src.len()
    }

    /// Lexes JS from `i`. Inside an interpolation, returns at the unmatched `}`.
    fn js(&mut self, mut i: usize, depth: usize) -> usize {
        let mut braces = 0usize;
        let mut previous = Previous::Start;
        // For each open parenthesis, whether it holds a control condition,
        // after whose `)` a `/` starts a regex rather than dividing.
        let mut parens = Vec::new();
        let mut control = false;
        while i < self.src.len() {
            let byte = self.src[i];
            if self.starts(i, b"//") {
                let end = self.line_end(i);
                self.comment(i..end);
                i = end;
            } else if self.starts(i, b"/*") {
                let end = self.block_comment_end(i, false);
                self.comment(i..end);
                i = end;
            } else if byte == b'<'
                && self.jsx
                && depth < MAX_DEPTH
                && may_open_element(previous)
                && let Some(end) = self.element(i, depth)
            {
                previous = Previous::Value;
                i = end;
            } else if byte == b'/' {
                let allowed = match previous {
                    Previous::Start | Previous::Keyword => true,
                    // `</tag>` and `{..} />` are JSX, not the start of a regex.
                    Previous::Punct(b'<') => false,
                    Previous::Punct(b'}') => self.at(i + 1) != b'>',
                    Previous::Punct(p) => !matches!(p, b')' | b']'),
                    Previous::Value => false,
                };
                match allowed.then(|| self.regex_end(i)).flatten() {
                    Some(end) => {
                        self.comment(i + 1..end - 1);
                        previous = Previous::Value;
                        i = end;
                    }
                    None => {
                        previous = Previous::Punct(b'/');
                        i += 1;
                    }
                }
            } else if byte == b'"' || byte == b'\'' {
                match self.closing(i + 1, &[byte], true, false) {
                    Some(end) => {
                        self.string(i + 1..end);
                        previous = Previous::Value;
                        i = end + 1;
                    }
                    // An apostrophe in JSX text, not a string.
                    None => {
                        previous = Previous::Punct(byte);
                        i += 1;
                    }
                }
            } else if byte == b'`' {
                i = self.template(i + 1, depth);
                previous = Previous::Value;
            } else if byte == b'(' {
                parens.push(control);
                control = false;
                previous = Previous::Punct(byte);
                i += 1;
            } else if byte == b')' {
                previous = if parens.pop() == Some(true) {
                    Previous::Keyword
                } else {
                    Previous::Punct(byte)
                };
                i += 1;
            } else if byte == b'{' {
                braces += 1;
                previous = Previous::Punct(byte);
                i += 1;
            } else if byte == b'}' {
                if braces == 0 && depth > 0 {
                    return i;
                }
                braces = braces.saturating_sub(1);
                previous = Previous::Punct(byte);
                i += 1;
            } else if is_word(byte) {
                let start = i;
                while i < self.src.len() && is_word(self.src[i]) {
                    i += 1;
                }
                let word = &self.src[start..i];
                // `for await (` is still a control condition.
                control = matches!(word, b"if" | b"while" | b"for" | b"with")
                    || (control && word == b"await");
                previous = match word {
                    b"return" | b"typeof" | b"instanceof" | b"in" | b"of" | b"new" | b"delete"
                    | b"void" | b"throw" | b"case" | b"do" | b"else" | b"yield" | b"await"
                    | b"default" => Previous::Keyword,
                    _ => Previous::Value,
                };
            } else {
                if !byte.is_ascii_whitespace() {
                    previous = Previous::Punct(byte);
                }
                i += 1;
            }
        }
        i
    }

    /// Lexes a template literal body; returns the index after the closing tick.
    fn template(&mut self, mut i: usize, depth: usize) -> usize {
        let mut text = i;
        while i < self.src.len() {
            match self.src[i] {
                b'\\' => i += 2,
                b'`' => {
                    self.string(text..i);
                    return i + 1;
                }
                b'$' if self.at(i + 1) == b'{' && depth < MAX_DEPTH => {
                    self.string(text..i);
                    i = self.js(i + 2, depth + 1) + 1;
                    text = i;
                }
                _ => i += 1,
            }
        }
        self.unterminated = true;
        self.src.len()
    }

    /// Lexes Python from `i`. Inside an f-string field, returns at its `}`.
    fn python(&mut self, mut i: usize, depth: usize) -> usize {
        let mut braces = 0usize;
        while i < self.src.len() {
            let byte = self.src[i];
            if byte == b'#' {
                let end = self.line_end(i);
                self.comment(i..end);
                i = end;
            } else if byte == b'"' || byte == b'\'' {
                i = self.python_string(i, depth);
            } else if byte == b'{' {
                braces += 1;
                i += 1;
            } else if byte == b'}' {
                if braces == 0 && depth > 0 {
                    return i;
                }
                braces = braces.saturating_sub(1);
                i += 1;
            } else {
                i += 1;
            }
        }
        i
    }

    fn python_string(&mut self, i: usize, depth: usize) -> usize {
        let quote = self.src[i];
        let triple = [quote; 3];
        let delimiter: &[u8] = if self.starts(i, &triple) {
            &triple
        } else {
            &triple[..1]
        };
        let formatted = self.src[..i]
            .iter()
            .rev()
            .take(2)
            .take_while(|b| b"rRbBuUfF".contains(b))
            .any(|b| matches!(b, b'f' | b'F'));
        let start = i + delimiter.len();
        let mut j = start;
        let mut text = start;
        while j < self.src.len() {
            if self.src[j] == b'\\' {
                j += 2;
            } else if self.starts(j, delimiter) {
                self.string(text..j);
                return j + delimiter.len();
            } else if delimiter.len() == 1 && self.src[j] == b'\n' {
                // Not a string after all: leave the line readable.
                return j;
            } else if formatted && (self.starts(j, b"{{") || self.starts(j, b"}}")) {
                j += 2;
            } else if formatted && self.src[j] == b'{' && depth < MAX_DEPTH {
                self.string(text..j);
                j = self.python(j + 1, depth + 1) + 1;
                text = j;
            } else {
                j += 1;
            }
        }
        self.unterminated = true;
        self.src.len()
    }

    fn go(&mut self) {
        let mut i = 0;
        while i < self.src.len() {
            let byte = self.src[i];
            if self.starts(i, b"//") {
                let end = self.line_end(i);
                self.comment(i..end);
                i = end;
            } else if self.starts(i, b"/*") {
                let end = self.block_comment_end(i, false);
                self.comment(i..end);
                i = end;
            } else if matches!(byte, b'"' | b'\'' | b'`') {
                let raw = byte == b'`';
                match self.closing(i + 1, &[byte], !raw, raw) {
                    Some(end) => {
                        self.string(i + 1..end);
                        i = end + 1;
                    }
                    None => {
                        self.unterminated |= raw;
                        i += 1;
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    fn rust(&mut self) {
        let mut i = 0;
        while i < self.src.len() {
            let byte = self.src[i];
            if self.starts(i, b"//") {
                let end = self.line_end(i);
                self.comment(i..end);
                i = end;
            } else if self.starts(i, b"/*") {
                let end = self.block_comment_end(i, true);
                self.comment(i..end);
                i = end;
            } else if byte == b'r' && matches!(self.at(i + 1), b'"' | b'#') {
                let hashes = self.src[i + 1..].iter().take_while(|&&b| b == b'#').count();
                if self.at(i + 1 + hashes) != b'"' {
                    i += 1 + hashes;
                    continue;
                }
                let mut delimiter = vec![b'"'];
                delimiter.resize(hashes + 1, b'#');
                let start = i + hashes + 2;
                let end = self.closing(start, &delimiter, false, true);
                self.unterminated |= end.is_none();
                let end = end.unwrap_or(self.src.len());
                self.string(start.min(end)..end);
                i = end + delimiter.len();
            } else if byte == b'"' {
                let end = self.closing(i + 1, b"\"", true, true);
                self.unterminated |= end.is_none();
                let end = end.unwrap_or(self.src.len());
                self.string((i + 1).min(end)..end);
                i = end + 1;
            } else if byte == b'\'' {
                // A char literal, unless it is a lifetime.
                let width = match self.at(i + 1) {
                    0xF0.. => 4,
                    0xE0.. => 3,
                    0xC0.. => 2,
                    _ => 1,
                };
                if self.at(i + 1) == b'\\' || self.at(i + 1 + width) == b'\'' {
                    let end = self
                        .closing(i + 1, b"'", true, false)
                        .unwrap_or_else(|| self.line_end(i));
                    self.string(i + 1..end);
                    i = end + 1;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
    }
}

pub fn mask(source: &str, lang: Lang) -> Masked {
    mask_with(source, lang, false)
}

/// [`mask`] for a file that may hold JSX.
pub fn mask_with(source: &str, lang: Lang, jsx: bool) -> Masked {
    let mut lexer = Lexer {
        src: source.as_bytes(),
        code: source.as_bytes().to_vec(),
        no_comments: source.as_bytes().to_vec(),
        unterminated: false,
        jsx,
        not_elements: HashSet::new(),
    };
    match lang {
        Lang::Js => {
            lexer.js(0, 0);
        }
        Lang::Python => {
            lexer.python(0, 0);
        }
        Lang::Go => lexer.go(),
        Lang::Rust => lexer.rust(),
    }
    // Blanked ranges start and end at ASCII delimiters, so no character is split.
    let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
    // Fail closed: text the lexer cannot make sense of is scanned as written,
    // so it can never hide the code after it.
    if lexer.unterminated {
        return Masked {
            code: source.to_string(),
            no_comments: source.to_string(),
            unterminated: true,
        };
    }
    Masked {
        code: text(lexer.code),
        no_comments: text(lexer.no_comments),
        unterminated: false,
    }
}
