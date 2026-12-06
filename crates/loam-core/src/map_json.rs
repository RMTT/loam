use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::error::CoreError;
use crate::map::{LoamMap, check_map_depth};
use crate::model::Value;

pub(crate) fn serialize_map_json(map: &LoamMap) -> Result<String, CoreError> {
    let mut out = String::new();
    write_json_map(&mut out, map, 0)?;
    Ok(out)
}

pub(crate) fn parse_map_json(input: &str) -> Result<LoamMap, CoreError> {
    let mut parser = JsonParser::new(input);
    parser.skip_ws();
    let map = parser.parse_object(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(CoreError::InvalidEncoding(
            "trailing characters after JSON object".to_string(),
        ));
    }
    Ok(map)
}

fn write_json_map(out: &mut String, map: &LoamMap, depth: usize) -> Result<(), CoreError> {
    check_map_depth(depth, "LoamMap")?;
    out.push('{');
    for (idx, (key, val)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, key);
        out.push(':');
        write_json_value(out, val, depth + 1)?;
    }
    out.push('}');
    Ok(())
}

fn write_json_value(out: &mut String, val: &Value, depth: usize) -> Result<(), CoreError> {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Integer(n) => {
            let _ = write!(out, "{n}");
        }
        Value::Real(f) => {
            if !f.is_finite() {
                return Err(CoreError::InvalidEncoding(
                    "LoamMap JSON projection does not support non-finite f64 (NaN/Infinity)"
                        .to_string(),
                ));
            }
            let normalized = if *f == 0.0 { 0.0 } else { *f };
            let s = normalized.to_string();
            out.push_str(&s);
            if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                out.push_str(".0");
            }
        }
        Value::Text(s) => write_json_str(out, s),
        Value::Bytes(_) => {
            return Err(CoreError::InvalidEncoding(
                "LoamMap JSON projection does not support Value::Bytes".to_string(),
            ));
        }
        Value::Map(child) => write_json_map(out, child, depth)?,
    }
    Ok(())
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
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

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), CoreError> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(other) => Err(CoreError::InvalidEncoding(format!(
                "expected '{}' in JSON, found '{}'",
                expected as char, other as char
            ))),
            None => Err(CoreError::InvalidEncoding(
                "unexpected EOF in JSON".to_string(),
            )),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<LoamMap, CoreError> {
        check_map_depth(depth, "JSON object")?;
        self.expect_byte(b'{')?;
        self.skip_ws();
        let mut entries = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(LoamMap::from(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            self.skip_ws();
            let val = self.parse_value(depth + 1)?;
            entries.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(LoamMap::from(entries));
                }
                _ => {
                    return Err(CoreError::InvalidEncoding(
                        "expected ',' or '}' in JSON object".to_string(),
                    ));
                }
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, CoreError> {
        match self.peek() {
            Some(b'{') => self.parse_object(depth).map(Value::Map),
            Some(b'"') => self.parse_string().map(Value::Text),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(Value::Null)
            }
            Some(b'[') => Err(CoreError::InvalidEncoding(
                "JSON arrays are not supported inside LoamMap".to_string(),
            )),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(CoreError::InvalidEncoding(format!(
                "unexpected JSON value token '{}'",
                other as char
            ))),
            None => Err(CoreError::InvalidEncoding(
                "unexpected EOF while parsing JSON value".to_string(),
            )),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), CoreError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(CoreError::InvalidEncoding(format!(
                "invalid JSON literal (expected '{}')",
                std::str::from_utf8(lit).unwrap_or("?")
            )))
        }
    }

    fn parse_string(&mut self) -> Result<String, CoreError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        let mut seg_start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    out.push_str(&self.src[seg_start..self.pos]);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.src[seg_start..self.pos]);
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        CoreError::InvalidEncoding("unterminated JSON escape".to_string())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex_u16()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(CoreError::InvalidEncoding(
                                        "unpaired high surrogate in JSON string".to_string(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex_u16()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(CoreError::InvalidEncoding(
                                        "invalid low surrogate in JSON string".to_string(),
                                    ));
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp).ok_or_else(|| {
                                    CoreError::InvalidEncoding(
                                        "invalid Unicode scalar in JSON string".to_string(),
                                    )
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(CoreError::InvalidEncoding(
                                    "unexpected low surrogate in JSON string".to_string(),
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    CoreError::InvalidEncoding(
                                        "invalid Unicode escape in JSON string".to_string(),
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(CoreError::InvalidEncoding(format!(
                                "invalid JSON escape '\\{}'",
                                other as char
                            )));
                        }
                    }
                    seg_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(CoreError::InvalidEncoding(
                        "unescaped control character in JSON string".to_string(),
                    ));
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(CoreError::InvalidEncoding(
            "unterminated JSON string".to_string(),
        ))
    }

    fn parse_hex_u16(&mut self) -> Result<u16, CoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(CoreError::InvalidEncoding(
                "truncated \\u escape in JSON string".to_string(),
            ));
        }
        let mut val: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(CoreError::InvalidEncoding(
                        "invalid hex digit in \\u escape".to_string(),
                    ));
                }
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<Value, CoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CoreError::InvalidEncoding(
                    "invalid JSON number".to_string(),
                ));
            }
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CoreError::InvalidEncoding(
                    "missing fractional digits in JSON number".to_string(),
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
                return Err(CoreError::InvalidEncoding(
                    "missing exponent digits in JSON number".to_string(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let token = &self.src[start..self.pos];
        if !is_float && let Ok(int_val) = token.parse::<i64>() {
            return Ok(Value::Integer(int_val));
        }
        let float_val = token
            .parse::<f64>()
            .map_err(|_| CoreError::InvalidEncoding(format!("invalid JSON number '{token}'")))?;
        if !float_val.is_finite() {
            return Err(CoreError::InvalidEncoding(format!(
                "non-finite JSON number '{token}'"
            )));
        }
        Ok(Value::Real(float_val))
    }
}
