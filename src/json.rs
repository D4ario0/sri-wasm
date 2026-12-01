//! A strict JSON reader (RFC 8259) for the inputs the JS side hands over.
//!
//! Numbers are integers only: money is in cents, and a fraction or exponent is a
//! caller bug worth an error, not a rounding. Objects keep their key order and
//! reject duplicate keys. [`Fields`] then reads an object field by field and
//! rejects any key it was not asked for, so a typo in a field name fails loudly.

use core::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError(pub String);

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JsonError {}

fn err<T>(msg: impl Into<String>) -> Result<T, JsonError> {
    Err(JsonError(msg.into()))
}

const MAX_DEPTH: usize = 32;

pub fn parse(input: &str) -> Result<Value, JsonError> {
    let mut p = Parser {
        s: input.as_bytes(),
        i: 0,
    };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return err(format!("unexpected data at byte {}", p.i));
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &[u8]) -> bool {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return err("JSON nested too deeply");
        }
        self.ws();
        match self.s.get(self.i) {
            None => err("unexpected end of JSON"),
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Value::Str),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ if self.eat(b"true") => Ok(Value::Bool(true)),
            _ if self.eat(b"false") => Ok(Value::Bool(false)),
            _ if self.eat(b"null") => Ok(Value::Null),
            _ => err(format!("unexpected character at byte {}", self.i)),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.i += 1;
        let mut fields: Vec<(String, Value)> = Vec::new();
        self.ws();
        if self.eat(b"}") {
            return Ok(Value::Object(fields));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return err(format!("expected a key at byte {}", self.i));
            }
            let key = self.string()?;
            if fields.iter().any(|(k, _)| *k == key) {
                return err(format!("duplicate key {key}"));
            }
            self.ws();
            if !self.eat(b":") {
                return err(format!("expected ':' at byte {}", self.i));
            }
            let value = self.value(depth + 1)?;
            fields.push((key, value));
            self.ws();
            if self.eat(b"}") {
                return Ok(Value::Object(fields));
            }
            if !self.eat(b",") {
                return err(format!("expected ',' or '}}' at byte {}", self.i));
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.eat(b"]") {
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.ws();
            if self.eat(b"]") {
                return Ok(Value::Array(items));
            }
            if !self.eat(b",") {
                return err(format!("expected ',' or ']' at byte {}", self.i));
            }
        }
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.i;
        self.eat(b"-");
        let digits = self.i;
        while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let int = &self.s[digits..self.i];
        if int.is_empty() || (int.len() > 1 && int[0] == b'0') {
            return err(format!("invalid number at byte {start}"));
        }
        if matches!(self.s.get(self.i), Some(b'.' | b'e' | b'E')) {
            return err(format!("only integers are accepted (byte {start})"));
        }
        let text = core::str::from_utf8(&self.s[start..self.i]).expect("ASCII");
        text.parse()
            .map(Value::Int)
            .or_else(|_| err(format!("number out of range at byte {start}")))
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while matches!(self.s.get(self.i), Some(&c) if c != b'"' && c != b'\\' && c >= 0x20) {
                self.i += 1;
            }
            // The input is a &str, and we only stop on ASCII bytes: always a char boundary.
            out.push_str(core::str::from_utf8(&self.s[start..self.i]).expect("UTF-8"));
            match self.s.get(self.i) {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = match self.s.get(self.i) {
                        Some(b'"') => '"',
                        Some(b'\\') => '\\',
                        Some(b'/') => '/',
                        Some(b'b') => '\u{8}',
                        Some(b'f') => '\u{c}',
                        Some(b'n') => '\n',
                        Some(b'r') => '\r',
                        Some(b't') => '\t',
                        Some(b'u') => {
                            let hi = self.hex4()?;
                            let code = if (0xd800..0xdc00).contains(&hi) {
                                self.i += 1; // past the high surrogate's last digit
                                if !self.eat(b"\\u") {
                                    return err("unpaired surrogate in string");
                                }
                                self.i -= 1; // hex4 expects to sit on the 'u'
                                let lo = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return err("unpaired surrogate in string");
                                }
                                0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                            } else {
                                hi
                            };
                            char::from_u32(code)
                                .ok_or(JsonError("unpaired surrogate in string".into()))?
                        }
                        _ => return err(format!("invalid escape at byte {}", self.i)),
                    };
                    self.i += 1;
                    out.push(c);
                }
                Some(_) => return err(format!("control character in string at byte {}", self.i)),
                None => return err("unterminated string"),
            }
        }
    }

    /// Reads `uXXXX` with the cursor on the `u`; leaves it on the last hex digit.
    fn hex4(&mut self) -> Result<u32, JsonError> {
        let hex = self
            .s
            .get(self.i + 1..self.i + 5)
            .ok_or(JsonError("truncated \\u escape".into()))?;
        let text = core::str::from_utf8(hex).map_err(|_| JsonError("invalid \\u escape".into()))?;
        let v =
            u32::from_str_radix(text, 16).map_err(|_| JsonError("invalid \\u escape".into()))?;
        self.i += 4;
        Ok(v)
    }
}

/// Reads one object's fields by name, then [`Fields::finish`] rejects leftovers.
pub struct Fields<'a> {
    path: String,
    fields: Vec<(&'a str, &'a Value)>,
}

impl<'a> Fields<'a> {
    pub fn new(value: &'a Value, path: &str) -> Result<Self, JsonError> {
        match value {
            Value::Object(fields) => Ok(Self {
                path: path.to_owned(),
                fields: fields.iter().map(|(k, v)| (k.as_str(), v)).collect(),
            }),
            _ => err(format!("{path} must be an object")),
        }
    }

    fn path(&self, key: &str) -> String {
        if self.path.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{key}", self.path)
        }
    }

    /// Removes and returns `key`; absent and `null` are both `None`.
    pub fn take(&mut self, key: &str) -> Option<&'a Value> {
        let i = self.fields.iter().position(|(k, _)| *k == key)?;
        let (_, v) = self.fields.remove(i);
        (*v != Value::Null).then_some(v)
    }

    pub fn opt_str(&mut self, key: &str) -> Result<Option<String>, JsonError> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Str(s)) => Ok(Some(s.clone())),
            Some(_) => err(format!("{} must be a string", self.path(key))),
        }
    }

    pub fn str(&mut self, key: &str) -> Result<String, JsonError> {
        self.opt_str(key)?
            .ok_or_else(|| JsonError(format!("{} is required", self.path(key))))
    }

    pub fn bool(&mut self, key: &str) -> Result<bool, JsonError> {
        match self.take(key) {
            Some(Value::Bool(b)) => Ok(*b),
            None => err(format!("{} is required", self.path(key))),
            Some(_) => err(format!("{} must be true or false", self.path(key))),
        }
    }

    /// A non-negative integer that fits `T`.
    pub fn uint<T: TryFrom<i64>>(&mut self, key: &str) -> Result<T, JsonError> {
        match self.take(key) {
            Some(Value::Int(n)) if *n >= 0 => T::try_from(*n)
                .map_err(|_| JsonError(format!("{} is out of range", self.path(key)))),
            None => err(format!("{} is required", self.path(key))),
            Some(_) => err(format!("{} must be a non-negative integer", self.path(key))),
        }
    }

    /// Each element of an array of objects, with its path; absent is empty.
    pub fn objects(&mut self, key: &str) -> Result<Vec<Fields<'a>>, JsonError> {
        let path = self.path(key);
        match self.take(key) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .enumerate()
                .map(|(i, v)| Fields::new(v, &format!("{path}[{i}]")))
                .collect(),
            Some(_) => err(format!("{path} must be an array")),
        }
    }

    pub fn object(&mut self, key: &str) -> Result<Fields<'a>, JsonError> {
        let path = self.path(key);
        let v = self
            .take(key)
            .ok_or_else(|| JsonError(format!("{path} is required")))?;
        Fields::new(v, &path)
    }

    /// Fails on any key not read.
    pub fn finish(self) -> Result<(), JsonError> {
        match self.fields.first() {
            None => Ok(()),
            Some((k, _)) => err(format!("unknown field {}", self.path(k))),
        }
    }
}

/// Writes `s` as a JSON string literal: quotes, backslashes and control
/// characters escaped, everything else as UTF-8.
pub fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_values() {
        let v = parse(r#" {"a": [1, -2, true, false, null], "b": {"c": "x"}} "#).unwrap();
        assert_eq!(
            v,
            Value::Object(vec![
                (
                    "a".into(),
                    Value::Array(vec![
                        Value::Int(1),
                        Value::Int(-2),
                        Value::Bool(true),
                        Value::Bool(false),
                        Value::Null
                    ])
                ),
                (
                    "b".into(),
                    Value::Object(vec![("c".into(), Value::Str("x".into()))])
                ),
            ])
        );
    }

    #[test]
    fn decodes_string_escapes() {
        let v = parse(r#""a\"b\\c\/d\n\t\u00f1\u00D1 \ud83c\udf9f ñ""#).unwrap();
        assert_eq!(v, Value::Str("a\"b\\c/d\n\tñÑ 🎟 ñ".into()));
    }

    #[test]
    fn rejects_invalid_json() {
        for bad in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "{\"a\" 1}",
            "{a:1}",
            "01",
            "1.5",
            "1e3",
            "-",
            "99999999999999999999",
            "\"unterminated",
            "\"bad \\x escape\"",
            "\"tab\there\"",
            "\"\\ud83c\"",
            "\"\\udf9f\"",
            "{\"a\":1,\"a\":2}",
            "[1] 2",
            "tru",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} should fail");
        }
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn fields_read_strictly() {
        let v = parse(
            r#"{"name": "x", "n": 5, "flag": true, "opt": null, "items": [{"k": 1}], "typo": 1}"#,
        )
        .unwrap();
        let mut f = Fields::new(&v, "").unwrap();
        assert_eq!(f.str("name").unwrap(), "x");
        assert_eq!(f.uint::<u8>("n").unwrap(), 5);
        assert!(f.bool("flag").unwrap());
        assert_eq!(f.opt_str("opt").unwrap(), None);
        assert_eq!(f.opt_str("missing").unwrap(), None);
        let mut items = f.objects("items").unwrap();
        assert_eq!(items[0].uint::<u32>("k").unwrap(), 1);
        assert_eq!(
            f.finish().unwrap_err(),
            JsonError("unknown field typo".into())
        );
    }

    #[test]
    fn field_errors_name_the_path() {
        let v = parse(r#"{"a": {"b": [{"c": -1}, {"c": 300}, {"c": "x"}]}}"#).unwrap();
        let mut root = Fields::new(&v, "").unwrap();
        let mut a = root.object("a").unwrap();
        let mut items = a.objects("b").unwrap();
        assert_eq!(
            items[0].uint::<u8>("c").unwrap_err().0,
            "a.b[0].c must be a non-negative integer"
        );
        assert_eq!(
            items[1].uint::<u8>("c").unwrap_err().0,
            "a.b[1].c is out of range"
        );
        assert_eq!(
            items[2].uint::<u8>("c").unwrap_err().0,
            "a.b[2].c must be a non-negative integer"
        );
        assert_eq!(a.str("missing").unwrap_err().0, "a.missing is required");
    }

    #[test]
    fn writes_strings_that_read_back() {
        let original = "comillas \" barra \\ salto\n tab\t nul\u{0} ñ 😀";
        let mut out = String::new();
        write_str(&mut out, original);
        assert_eq!(parse(&out).unwrap(), Value::Str(original.into()));
    }
}
