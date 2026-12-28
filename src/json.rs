//! Zero-dependency JSON parser and canonical serializer with strict size and depth bounds.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::error::{BridgeError, BridgeResult};

/// Default maximum input size in bytes (1 MiB).
pub const DEFAULT_MAX_BYTES: usize = 1024 * 1024;
/// Default maximum container nesting depth.
pub const DEFAULT_MAX_DEPTH: usize = 32;

/// Bounds enforced by `parse_json_with_limits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
}

impl Default for JsonLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// Minimal JSON value representation.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Serializes this value to a compact deterministic JSON string.
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Float(f) => {
                if f.is_finite() {
                    let _ = write!(out, "{f:?}");
                } else {
                    out.push_str("null");
                }
            }
            Self::Str(s) => write_escaped_str(s, out),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses JSON using default size (`1 MiB`) and depth (`32`) limits.
pub fn parse_json(input: &str) -> BridgeResult<JsonValue> {
    parse_json_with_limits(input, JsonLimits::default())
}

/// Parses JSON while enforcing explicit byte-length and nesting-depth bounds.
pub fn parse_json_with_limits(input: &str, limits: JsonLimits) -> BridgeResult<JsonValue> {
    if limits.max_bytes == 0 || limits.max_depth == 0 {
        return Err(BridgeError::JsonError(
            "JSON limits must be greater than zero".to_string(),
        ));
    }
    if input.len() > limits.max_bytes {
        return Err(BridgeError::JsonError(format!(
            "input length {} exceeds limit {}",
            input.len(),
            limits.max_bytes
        )));
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        max_depth: limits.max_depth,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(BridgeError::JsonError(format!(
            "trailing characters at byte {}",
            parser.pos
        )));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> BridgeResult<JsonValue> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| BridgeError::JsonError("unexpected end of input".to_string()))?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(BridgeError::JsonError(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> BridgeResult<JsonValue> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(BridgeError::JsonError(format!(
                "invalid literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_string(&mut self) -> BridgeResult<String> {
        if self.next() != Some(b'"') {
            return Err(BridgeError::JsonError("expected '\"'".to_string()));
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or_else(|| {
                        BridgeError::JsonError("unterminated escape sequence".to_string())
                    })?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(BridgeError::JsonError(
                                        "missing low surrogate escape".to_string(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(BridgeError::JsonError(
                                        "invalid low surrogate".to_string(),
                                    ));
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp).ok_or_else(|| {
                                    BridgeError::JsonError("invalid unicode scalar".to_string())
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(BridgeError::JsonError(
                                    "unexpected lone low surrogate".to_string(),
                                ));
                            } else {
                                let ch = char::from_u32(code as u32).ok_or_else(|| {
                                    BridgeError::JsonError("invalid unicode escape".to_string())
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(BridgeError::JsonError(format!(
                                "invalid escape character at offset {}",
                                self.pos
                            )))
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(BridgeError::JsonError(
                        "unescaped control character in string".to_string(),
                    ));
                }
                first => {
                    // Valid UTF-8 because `self.bytes` came from `&str`.
                    let start = self.pos - 1;
                    let ch = std::str::from_utf8(&self.bytes[start..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| BridgeError::JsonError("invalid UTF-8".to_string()))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                    let _ = first;
                }
            }
        }
        Err(BridgeError::JsonError("unterminated string".to_string()))
    }

    fn parse_hex4(&mut self) -> BridgeResult<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(BridgeError::JsonError(
                "truncated \\uXXXX escape".to_string(),
            ));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| BridgeError::JsonError("invalid hex escape".to_string()))?;
        let val = u16::from_str_radix(slice, 16)
            .map_err(|_| BridgeError::JsonError("invalid hex escape".to_string()))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> BridgeResult<JsonValue> {
        let next_depth = depth + 1;
        if next_depth > self.max_depth {
            return Err(BridgeError::JsonError(format!(
                "JSON nesting depth exceeds limit {}",
                self.max_depth
            )));
        }
        self.pos += 1; // consume '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(next_depth)?;
            items.push(item);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => {
                    return Err(BridgeError::JsonError(format!(
                        "expected ',' or ']' at offset {}",
                        self.pos
                    )))
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> BridgeResult<JsonValue> {
        let next_depth = depth + 1;
        if next_depth > self.max_depth {
            return Err(BridgeError::JsonError(format!(
                "JSON nesting depth exceeds limit {}",
                self.max_depth
            )));
        }
        self.pos += 1; // consume '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(BridgeError::JsonError(format!(
                    "expected string key at offset {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(BridgeError::JsonError(format!(
                    "expected ':' at offset {}",
                    self.pos
                )));
            }
            let val = self.parse_value(next_depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => {
                    return Err(BridgeError::JsonError(format!(
                        "expected ',' or '}}' at offset {}",
                        self.pos
                    )))
                }
            }
        }
    }

    fn parse_number(&mut self) -> BridgeResult<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(BridgeError::JsonError(
                        "leading zeros are not allowed in JSON numbers".to_string(),
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(BridgeError::JsonError(format!(
                    "invalid number at offset {start}"
                )))
            }
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(BridgeError::JsonError(
                    "expected digit after decimal point".to_string(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(BridgeError::JsonError(
                    "expected digit in exponent".to_string(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| BridgeError::JsonError("invalid UTF-8 in number".to_string()))?;
        if !is_float {
            if let Ok(n) = slice.parse::<i64>() {
                return Ok(JsonValue::Int(n));
            }
        }
        let f: f64 = slice
            .parse()
            .map_err(|_| BridgeError::JsonError("number out of range".to_string()))?;
        if !f.is_finite() {
            return Err(BridgeError::JsonError(
                "non-finite floating point number".to_string(),
            ));
        }
        Ok(JsonValue::Float(f))
    }
}
