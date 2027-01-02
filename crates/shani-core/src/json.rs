//! Strict zero-dependency RFC 8259 JSON parser for security-sensitive inspection.
//!
//! Unlike substring extractors, this parser:
//! - Decodes all JSON escapes (including `\uXXXX` and UTF-16 surrogate pairs) in both keys and values.
//! - Preserves duplicate object keys in order so policy checks inspect every occurrence.
//! - Rejects malformed JSON, trailing garbage, unescaped control chars, lone surrogates, and excessive nesting.

const MAX_DEPTH: usize = 64;

/// A parsed JSON value preserving duplicate object keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Collect every string leaf inside this value (including elements of nested arrays/objects).
    pub fn collect_strings<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            JsonValue::String(s) => out.push(s.as_str()),
            JsonValue::Array(items) => {
                for item in items {
                    item.collect_strings(out);
                }
            }
            JsonValue::Object(entries) => {
                for (_, val) in entries {
                    val.collect_strings(out);
                }
            }
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
        }
    }

    /// Recursively collect all `(key, value)` pairs where `pred(key)` returns true.
    pub fn collect_entries_matching<'a, F>(&'a self, pred: &F, out: &mut Vec<(&'a str, &'a JsonValue)>)
    where
        F: Fn(&str) -> bool,
    {
        match self {
            JsonValue::Object(entries) => {
                for (k, v) in entries {
                    if pred(k.as_str()) {
                        out.push((k.as_str(), v));
                    }
                    v.collect_entries_matching(pred, out);
                }
            }
            JsonValue::Array(items) => {
                for item in items {
                    item.collect_entries_matching(pred, out);
                }
            }
            _ => {}
        }
    }

    /// Return all top-level object values matching `key` (preserving duplicates).
    pub fn top_level_values<'a>(&'a self, key: &str) -> Vec<&'a JsonValue> {
        match self {
            JsonValue::Object(entries) => entries
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, v)| v)
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Find the first string value for `key` (breadth-first-like recursive search).
    pub fn find_first_str(&self, key: &str) -> Option<&str> {
        match self {
            JsonValue::Object(entries) => {
                for (k, v) in entries {
                    if k == key {
                        if let JsonValue::String(s) = v {
                            return Some(s.as_str());
                        }
                    }
                }
                for (_, v) in entries {
                    if let Some(found) = v.find_first_str(key) {
                        return Some(found);
                    }
                }
                None
            }
            JsonValue::Array(items) => {
                for item in items {
                    if let Some(found) = item.find_first_str(key) {
                        return Some(found);
                    }
                }
                None
            }
            _ => None,
        }
    }
}

/// Parse a complete RFC 8259 JSON document, rejecting trailing non-whitespace tokens.
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes after JSON value at offset {}", parser.pos));
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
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

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err(format!("JSON nesting exceeds max depth {MAX_DEPTH}"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number().map(JsonValue::Number),
            Some(b) => Err(format!("unexpected byte 0x{b:02x} at offset {}", self.pos)),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.bump(); // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(format!("expected ':' after object key at offset {}", self.pos));
            }
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(entries)),
                _ => return Err(format!("expected ',' or '}}' in object at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.bump(); // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err(format!("expected ',' or ']' in array at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        let mut out = String::new();
        loop {
            let Some(b) = self.peek() else {
                return Err("unterminated JSON string".to_string());
            };
            match b {
                b'"' => {
                    self.bump();
                    return Ok(out);
                }
                b'\\' => {
                    self.bump();
                    let Some(esc) = self.bump() else {
                        return Err("unterminated escape sequence".to_string());
                    };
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
                                // High surrogate must be followed by low surrogate \uDC00..\uDFFF
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err("lone high UTF-16 surrogate".to_string());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low UTF-16 surrogate".to_string());
                                }
                                let scalar = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(scalar)
                                    .ok_or_else(|| "invalid Unicode scalar".to_string())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unexpected low UTF-16 surrogate".to_string());
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| "invalid Unicode escape".to_string())?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("invalid JSON escape '\\{}'", other as char)),
                    }
                }
                0x00..=0x1F => {
                    return Err(format!("unescaped control byte 0x{b:02x} in string"));
                }
                _ => {
                    // Decode full UTF-8 character safely from remaining slice.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unterminated JSON string".to_string())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid hex escape".to_string())?;
        let val = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex escape '\\u{s}'"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        match self.bump() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.bump();
                }
            }
            _ => return Err(format!("invalid number at offset {start}")),
        }
        if self.peek() == Some(b'.') {
            self.bump();
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fraction at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number utf8".to_string())?;
        Ok(slice.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_escaped_keys_and_surrogate_pairs() {
        let v = parse_json(r#"{"pa\u0074h":"/etc/passwd","m":"to\u006fls\/call","e":"\uD83D\uDE00"}"#)
            .unwrap();
        assert_eq!(v.find_first_str("path"), Some("/etc/passwd"));
        assert_eq!(v.find_first_str("m"), Some("tools/call"));
        assert_eq!(v.find_first_str("e"), Some("😀"));
    }

    #[test]
    fn preserves_duplicate_keys() {
        let v = parse_json(r#"{"path":"README.md","path":"/etc/shadow"}"#).unwrap();
        let vals = v.top_level_values("path");
        assert_eq!(vals.len(), 2);
        assert_eq!(vals[0], &JsonValue::String("README.md".into()));
        assert_eq!(vals[1], &JsonValue::String("/etc/shadow".into()));
    }

    #[test]
    fn rejects_malformed_and_truncated_json() {
        assert!(parse_json("").is_err());
        assert!(parse_json(r#"{"a":1"#).is_err());
        assert!(parse_json(r#"{"a":1} trailing"#).is_err());
        assert!(parse_json(r#"{"a":"\uD800"}"#).is_err());
        assert!(parse_json(r#"{"a":1,}"#).is_err());
    }
}
