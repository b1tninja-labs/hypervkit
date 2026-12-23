//! A bounded JSON reader and writer, written by hand. It accepts what its users need and refuses the rest: numbers are
//! integers from `i64::MIN` to `u64::MAX` (no fraction, no exponent, no leading zero), an object may not repeat a key,
//! a lone surrogate escape is refused, and the text is within the caller's [`Bounds`]. The writer escapes every control
//! character, so its output is one line.
//!
//! The reader came from the NDJSON worker protocol, which bounds `line`, `depth` and `values`. The control-plane
//! protocol's extended copy of it added `members`, `items`, `string` and `key`; those four were ported back here as
//! fields of [`Bounds`] (D11, step P3), and each of the two protocols passes its own limits.

use std::fmt::{self, Write as _};

/// The limits of one read. Each is the largest value accepted; `usize::MAX` leaves a limit out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Longest text, in bytes.
    pub line: usize,
    /// Deepest nesting of arrays and objects.
    pub depth: usize,
    /// Most values in one text.
    pub values: usize,
    /// Most members of one object.
    pub members: usize,
    /// Most items of one array.
    pub items: usize,
    /// Longest decoded string value, in bytes.
    pub string: usize,
    /// Longest decoded object key, in bytes.
    pub key: usize,
}

/// A JSON value. An object keeps its members in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer.
    Int(i128),
    /// A string.
    Str(String),
    /// An array.
    Array(Vec<Value>),
    /// An object.
    Object(Vec<(String, Value)>),
}

impl Value {
    /// A string value.
    #[must_use]
    pub fn str(s: impl Into<String>) -> Self {
        Self::Str(s.into())
    }

    /// An unsigned integer value.
    #[must_use]
    pub fn uint(n: u64) -> Self {
        Self::Int(i128::from(n))
    }

    /// An object from its members.
    #[must_use]
    pub fn object(members: Vec<(&str, Value)>) -> Self {
        Self::Object(
            members
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
        )
    }

    /// The member `key` of an object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The text of this value.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                // Writing to a String does not fail.
                let _ = write!(out, "{n}");
            }
            Self::Str(s) => write_str(out, s),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Self::Object(members) => {
                out.push('{');
                for (i, (key, value)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_str(out, key);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Why a text was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonError {
    /// Longer than [`Bounds::line`] bytes.
    TooLong,
    /// Not UTF-8.
    NotUtf8,
    /// The text ends inside a value.
    Truncated,
    /// Not JSON.
    Syntax,
    /// Nested deeper than [`Bounds::depth`].
    TooDeep,
    /// More than [`Bounds::values`] values.
    TooManyValues,
    /// An object with more than [`Bounds::members`] members.
    TooManyMembers,
    /// An array with more than [`Bounds::items`] items.
    TooManyItems,
    /// A string longer than [`Bounds::string`] bytes, or a key longer than [`Bounds::key`] bytes.
    StringTooLong,
    /// A number with a fraction or exponent, or out of range.
    Number,
    /// An object repeats a key.
    DuplicateKey,
    /// Bytes follow the value.
    Trailing,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "text too long",
            Self::NotUtf8 => "not UTF-8",
            Self::Truncated => "truncated JSON",
            Self::Syntax => "not JSON",
            Self::TooDeep => "nested too deeply",
            Self::TooManyValues => "too many values",
            Self::TooManyMembers => "too many object members",
            Self::TooManyItems => "too many array items",
            Self::StringTooLong => "string or key too long",
            Self::Number => "number is not an integer in range",
            Self::DuplicateKey => "duplicate object key",
            Self::Trailing => "bytes after the value",
        })
    }
}

impl std::error::Error for JsonError {}

/// Read one value that fills the whole text, within `bounds`.
///
/// # Errors
/// A [`JsonError`] naming the first rule the text breaks.
pub fn parse_with(bytes: &[u8], bounds: &Bounds) -> Result<Value, JsonError> {
    if bytes.len() > bounds.line {
        return Err(JsonError::TooLong);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| JsonError::NotUtf8)?;
    let mut p = Parser {
        text,
        at: 0,
        values: 0,
        bounds: *bounds,
    };
    let value = p.value(0)?;
    p.space();
    if p.at < p.text.len() {
        return Err(JsonError::Trailing);
    }
    Ok(value)
}

struct Parser<'a> {
    text: &'a str,
    /// Byte offset, always on a character boundary.
    at: usize,
    values: usize,
    bounds: Bounds,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn need(&self) -> Result<u8, JsonError> {
        self.peek().ok_or(JsonError::Truncated)
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), JsonError> {
        if self.need()? != byte {
            return Err(JsonError::Syntax);
        }
        self.at += 1;
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.values += 1;
        if self.values > self.bounds.values {
            return Err(JsonError::TooManyValues);
        }
        self.space();
        match self.need()? {
            b'{' => self.object(depth + 1),
            b'[' => self.array(depth + 1),
            b'"' => Ok(Value::Str(self.string(self.bounds.string)?)),
            b'-' | b'0'..=b'9' => self.number(),
            b't' => self.word("true", Value::Bool(true)),
            b'f' => self.word("false", Value::Bool(false)),
            b'n' => self.word("null", Value::Null),
            _ => Err(JsonError::Syntax),
        }
    }

    fn word(&mut self, word: &str, value: Value) -> Result<Value, JsonError> {
        let rest = &self.text.as_bytes()[self.at..];
        if rest.starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else if word.as_bytes().starts_with(rest) {
            Err(JsonError::Truncated)
        } else {
            Err(JsonError::Syntax)
        }
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let digits = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at == digits {
            self.need()?;
            return Err(JsonError::Syntax);
        }
        if self.at - digits > 1 && self.text.as_bytes()[digits] == b'0' {
            return Err(JsonError::Syntax);
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(JsonError::Number);
        }
        let n: i128 = self.text[start..self.at]
            .parse()
            .map_err(|_| JsonError::Number)?;
        if n < i128::from(i64::MIN) || n > i128::from(u64::MAX) {
            return Err(JsonError::Number);
        }
        Ok(Value::Int(n))
    }

    /// A string whose decoded form is at most `limit` bytes.
    fn string(&mut self, limit: usize) -> Result<String, JsonError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let c = self.text[self.at..]
                .chars()
                .next()
                .ok_or(JsonError::Truncated)?;
            self.at += c.len_utf8();
            match c {
                '"' => return Ok(out),
                '\\' => out.push(self.escape()?),
                c if c < ' ' => return Err(JsonError::Syntax),
                c => out.push(c),
            }
            if out.len() > limit {
                return Err(JsonError::StringTooLong);
            }
        }
    }

    fn escape(&mut self) -> Result<char, JsonError> {
        let byte = self.need()?;
        self.at += 1;
        Ok(match byte {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let high = self.hex4()?;
                let code = if (0xD800..0xDC00).contains(&high) {
                    self.expect(b'\\')?;
                    self.expect(b'u')?;
                    let low = self.hex4()?;
                    if !(0xDC00..0xE000).contains(&low) {
                        return Err(JsonError::Syntax);
                    }
                    0x1_0000 + ((high - 0xD800) << 10) + (low - 0xDC00)
                } else {
                    high
                };
                // A lone low surrogate is refused here.
                char::from_u32(code).ok_or(JsonError::Syntax)?
            }
            _ => return Err(JsonError::Syntax),
        })
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let mut n = 0;
        for _ in 0..4 {
            let digit = char::from(self.need()?)
                .to_digit(16)
                .ok_or(JsonError::Syntax)?;
            self.at += 1;
            n = n * 16 + digit;
        }
        Ok(n)
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > self.bounds.depth {
            return Err(JsonError::TooDeep);
        }
        self.at += 1;
        let mut items = Vec::new();
        self.space();
        if self.need()? == b']' {
            self.at += 1;
            return Ok(Value::Array(items));
        }
        loop {
            if items.len() == self.bounds.items {
                return Err(JsonError::TooManyItems);
            }
            items.push(self.value(depth)?);
            self.space();
            match self.need()? {
                b',' => self.at += 1,
                b']' => {
                    self.at += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > self.bounds.depth {
            return Err(JsonError::TooDeep);
        }
        self.at += 1;
        let mut members: Vec<(String, Value)> = Vec::new();
        self.space();
        if self.need()? == b'}' {
            self.at += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.space();
            if self.need()? != b'"' {
                return Err(JsonError::Syntax);
            }
            let key = self.string(self.bounds.key)?;
            if members.iter().any(|(k, _)| *k == key) {
                return Err(JsonError::DuplicateKey);
            }
            if members.len() == self.bounds.members {
                return Err(JsonError::TooManyMembers);
            }
            self.space();
            self.expect(b':')?;
            let value = self.value(depth)?;
            members.push((key, value));
            self.space();
            match self.need()? {
                b',' => self.at += 1,
                b'}' => {
                    self.at += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }
}
