//! A minimal ASN.1 reader for the structures this crate parses: X.509
//! certificates and PKCS#12 files.
//!
//! Single-byte tags only (every tag used here is below 31). Definite lengths,
//! plus BER indefinite lengths and constructed OCTET STRINGs, which some PKCS#12
//! writers emit. Nothing here allocates except [`octets`] on a constructed string.

use std::borrow::Cow;

pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
const CONSTRUCTED: u8 = 0x20;
const CONSTRUCTED_OCTET_STRING: u8 = OCTET_STRING | CONSTRUCTED;
/// Nesting deeper than this is refused rather than recursed into.
const MAX_DEPTH: usize = 32;

/// Malformed or unexpected ASN.1; the message names what was expected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerError(pub &'static str);

pub type Result<T> = core::result::Result<T, DerError>;

/// One element: its tag, its contents, and its whole encoding.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub raw: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// A reader over this element's children.
    pub fn reader(&self) -> Reader<'a> {
        Reader::new(self.content)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    pub fn read(&mut self) -> Result<Tlv<'a>> {
        let (tlv, rest) = parse(self.buf, 0)?;
        self.buf = rest;
        Ok(tlv)
    }

    /// The next element, which must have `tag`.
    pub fn expect(&mut self, tag: u8, what: &'static str) -> Result<Tlv<'a>> {
        match self.peek_tag() {
            Some(t) if t == tag => self.read(),
            _ => Err(DerError(what)),
        }
    }

    /// The next element if it has `tag`; otherwise nothing is consumed.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>> {
        if self.peek_tag() == Some(tag) {
            self.read().map(Some)
        } else {
            Ok(None)
        }
    }
}

fn parse(buf: &[u8], depth: usize) -> Result<(Tlv<'_>, &[u8])> {
    if depth > MAX_DEPTH {
        return Err(DerError("ASN.1 nested too deeply"));
    }
    let [tag, first, rest @ ..] = buf else {
        return Err(DerError("truncated ASN.1 element"));
    };
    if tag & 0x1f == 0x1f {
        return Err(DerError("multi-byte ASN.1 tags are not supported"));
    }
    let header = buf.len() - rest.len();
    if *first == 0x80 {
        if tag & CONSTRUCTED == 0 {
            return Err(DerError("indefinite length on a primitive element"));
        }
        // Children until the end-of-contents marker 00 00.
        let mut inner = rest;
        loop {
            if let [0, 0, after @ ..] = inner {
                let content_len = rest.len() - inner.len();
                let total = header + content_len + 2;
                let tlv = Tlv {
                    tag: *tag,
                    content: &rest[..content_len],
                    raw: &buf[..total],
                };
                return Ok((tlv, after));
            }
            inner = parse(inner, depth + 1)?.1;
        }
    }
    let (len, rest) = if first & 0x80 == 0 {
        (*first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n > 4 || rest.len() < n {
            return Err(DerError("unsupported ASN.1 length"));
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(DerError("ASN.1 element longer than its input"));
    }
    let header = buf.len() - rest.len();
    let tlv = Tlv {
        tag: *tag,
        content: &rest[..len],
        raw: &buf[..header + len],
    };
    Ok((tlv, &rest[len..]))
}

/// The bytes of an OCTET STRING, joining the chunks of a constructed one.
pub fn octets<'a>(tlv: &Tlv<'a>) -> Result<Cow<'a, [u8]>> {
    match tlv.tag {
        OCTET_STRING => Ok(Cow::Borrowed(tlv.content)),
        // Also [0] IMPLICIT OCTET STRING, as in EncryptedContentInfo.
        0x80 => Ok(Cow::Borrowed(tlv.content)),
        CONSTRUCTED_OCTET_STRING | 0xa0 => {
            let mut out = Vec::new();
            let mut r = tlv.reader();
            while !r.is_empty() {
                out.extend_from_slice(&octets(&r.read()?)?);
            }
            Ok(Cow::Owned(out))
        }
        _ => Err(DerError("expected an OCTET STRING")),
    }
}

/// A non-negative INTEGER's magnitude, big-endian, without leading zeros.
pub fn unsigned<'a>(tlv: &Tlv<'a>) -> Result<&'a [u8]> {
    if tlv.tag != INTEGER || tlv.content.is_empty() {
        return Err(DerError("expected an INTEGER"));
    }
    if tlv.content[0] & 0x80 != 0 {
        return Err(DerError("negative INTEGER"));
    }
    let start = tlv
        .content
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(tlv.content.len());
    Ok(&tlv.content[start..])
}

/// A small non-negative INTEGER, such as a version or an iteration count.
pub fn small_uint(tlv: &Tlv<'_>) -> Result<u64> {
    let bytes = unsigned(tlv)?;
    if bytes.len() > 8 {
        return Err(DerError("INTEGER too large"));
    }
    Ok(bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64))
}

/// An OBJECT IDENTIFIER in dotted form, e.g. `2.5.4.3`.
pub fn oid_string(content: &[u8]) -> Result<String> {
    let mut arcs: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    for (i, &b) in content.iter().enumerate() {
        if value > (u64::MAX >> 7) {
            return Err(DerError("OID arc too large"));
        }
        value = (value << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (value / 40).min(2);
                arcs.extend([first, value - first * 40]);
            } else {
                arcs.push(value);
            }
            value = 0;
        } else if i == content.len() - 1 {
            return Err(DerError("truncated OID"));
        }
    }
    if arcs.is_empty() {
        return Err(DerError("empty OID"));
    }
    Ok(arcs
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_definite_lengths() {
        // SEQUENCE { INTEGER 5, OCTET STRING 300 bytes (long form) }
        let mut der = vec![
            0x30, 0x82, 0x01, 0x33, 0x02, 0x01, 0x05, 0x04, 0x82, 0x01, 0x2c,
        ];
        der.extend([0xab; 300]);
        let seq = Reader::new(&der).expect(SEQUENCE, "seq").unwrap();
        let mut r = seq.reader();
        assert_eq!(small_uint(&r.read().unwrap()).unwrap(), 5);
        assert_eq!(octets(&r.read().unwrap()).unwrap().len(), 300);
        assert!(r.is_empty());
    }

    #[test]
    fn reads_indefinite_lengths_and_constructed_octet_strings() {
        // SEQUENCE (indefinite) { OCTET STRING (constructed, indefinite) { "ab", "c" } }
        let der = [
            0x30, 0x80, 0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0, 0, 0, 0,
        ];
        let seq = Reader::new(&der).read().unwrap();
        assert_eq!(seq.raw.len(), der.len());
        let s = seq.reader().read().unwrap();
        assert_eq!(&*octets(&s).unwrap(), b"abc");
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(Reader::new(&[0x30]).read().is_err());
        assert!(Reader::new(&[0x30, 0x05, 0x01]).read().is_err());
        assert!(Reader::new(&[0x04, 0x80, 0, 0]).read().is_err());
        assert!(Reader::new(&[0x1f, 0x01, 0x00]).read().is_err());
        // Unterminated indefinite length.
        assert!(Reader::new(&[0x30, 0x80, 0x05, 0x00]).read().is_err());
        // Nesting bomb.
        let bomb: Vec<u8> = std::iter::repeat_n([0x30, 0x80], 100).flatten().collect();
        assert!(Reader::new(&bomb).read().is_err());
        assert!(unsigned(&Reader::new(&[0x02, 0x01, 0x80]).read().unwrap()).is_err());
    }

    #[test]
    fn decodes_oids() {
        assert_eq!(oid_string(&[0x55, 0x04, 0x03]).unwrap(), "2.5.4.3");
        assert_eq!(
            oid_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]).unwrap(),
            "1.2.840.113549.1.1.1"
        );
        assert_eq!(
            oid_string(&[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19]).unwrap(),
            "0.9.2342.19200300.100.1.25"
        );
        assert!(oid_string(&[0x55, 0x84]).is_err());
    }
}
