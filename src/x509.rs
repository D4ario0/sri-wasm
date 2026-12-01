//! The few fields of an X.509 certificate a XAdES signature needs: serial,
//! issuer, validity, RSA public key, and whether key usage allows signing.

use crate::der::{self, DerError, Reader, Result, Tlv};

const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const KEY_USAGE: &str = "2.5.29.15";

#[derive(Clone, Debug)]
pub struct Certificate<'a> {
    pub der: &'a [u8],
    /// Magnitude, big-endian.
    pub serial: &'a [u8],
    /// The issuer `Name` element, whole.
    pub issuer: Tlv<'a>,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    /// `(modulus, exponent)`, big-endian without leading zeros; `None` if not RSA.
    pub rsa: Option<(&'a [u8], &'a [u8])>,
    /// `(digitalSignature, nonRepudiation)`; `None` without a keyUsage extension.
    pub key_usage: Option<(bool, bool)>,
}

impl Certificate<'_> {
    /// No keyUsage extension means no restriction.
    pub fn can_sign(&self) -> bool {
        self.key_usage.is_none_or(|(ds, nr)| ds || nr)
    }
}

pub fn parse(der: &[u8]) -> Result<Certificate<'_>> {
    let mut outer = Reader::new(der);
    let cert = outer.expect(der::SEQUENCE, "expected a certificate")?;
    let mut c = cert.reader();
    let tbs = c.expect(der::SEQUENCE, "expected tbsCertificate")?;
    let mut t = tbs.reader();

    t.optional(0xa0)?; // [0] version
    let serial = der::unsigned(&t.read()?)?;
    t.expect(der::SEQUENCE, "expected the signature algorithm")?;
    let issuer = t.expect(der::SEQUENCE, "expected the issuer")?;
    let validity = t.expect(der::SEQUENCE, "expected validity")?;
    let mut v = validity.reader();
    let not_before = time(&v.read()?)?;
    let not_after = time(&v.read()?)?;
    t.expect(der::SEQUENCE, "expected the subject")?;
    let spki = t.expect(der::SEQUENCE, "expected subjectPublicKeyInfo")?;
    t.optional(0x81)?; // [1] issuerUniqueID
    t.optional(0x82)?; // [2] subjectUniqueID

    let mut key_usage = None;
    if let Some(exts) = t.optional(0xa3)? {
        let list = exts.reader().expect(der::SEQUENCE, "expected extensions")?;
        let mut r = list.reader();
        while !r.is_empty() {
            let ext = r.expect(der::SEQUENCE, "expected an extension")?;
            let mut e = ext.reader();
            let oid = der::oid_string(e.expect(der::OID, "expected an extension id")?.content)?;
            e.optional(0x01)?; // critical
            let value = e.expect(der::OCTET_STRING, "expected an extension value")?;
            if oid == KEY_USAGE {
                let bits =
                    Reader::new(value.content).expect(der::BIT_STRING, "expected keyUsage bits")?;
                let first = bits.content.get(1).copied().unwrap_or(0);
                key_usage = Some((first & 0x80 != 0, first & 0x40 != 0));
            }
        }
    }

    Ok(Certificate {
        der: cert.raw,
        serial,
        issuer,
        not_before,
        not_after,
        rsa: rsa_key(&spki)?,
        key_usage,
    })
}

fn rsa_key<'a>(spki: &Tlv<'a>) -> Result<Option<(&'a [u8], &'a [u8])>> {
    let mut s = spki.reader();
    let alg = s.expect(der::SEQUENCE, "expected the key algorithm")?;
    let oid = der::oid_string(
        alg.reader()
            .expect(der::OID, "expected the key algorithm id")?
            .content,
    )?;
    if oid != RSA_ENCRYPTION {
        return Ok(None);
    }
    let bits = s.expect(der::BIT_STRING, "expected the public key")?;
    let [0, key @ ..] = bits.content else {
        return Err(DerError("malformed RSA public key"));
    };
    let seq = Reader::new(key).expect(der::SEQUENCE, "expected RSAPublicKey")?;
    let mut k = seq.reader();
    let modulus = der::unsigned(&k.read()?)?;
    let exponent = der::unsigned(&k.read()?)?;
    Ok(Some((modulus, exponent)))
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) to Unix seconds.
fn time(tlv: &Tlv<'_>) -> Result<i64> {
    let s = tlv.content;
    let (year, rest) = match (tlv.tag, s.len()) {
        (der::UTC_TIME, 13) => {
            let yy = digits(&s[..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        (der::GENERALIZED_TIME, 15) => (digits(&s[..4])?, &s[4..]),
        _ => return Err(DerError("unsupported certificate time")),
    };
    if rest[10] != b'Z' {
        return Err(DerError("certificate time must be UTC"));
    }
    let (month, day) = (digits(&rest[0..2])?, digits(&rest[2..4])?);
    let (h, m, sec) = (
        digits(&rest[4..6])?,
        digits(&rest[6..8])?,
        digits(&rest[8..10])?,
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || sec > 60 {
        return Err(DerError("invalid certificate time"));
    }
    Ok(days_from_civil(year, month, day) * 86_400 + h * 3_600 + m * 60 + sec)
}

fn digits(b: &[u8]) -> Result<i64> {
    b.iter().try_fold(0i64, |acc, &c| {
        c.is_ascii_digit()
            .then(|| acc * 10 + i64::from(c - b'0'))
            .ok_or(DerError("invalid certificate time"))
    })
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A big-endian magnitude in decimal.
pub fn decimal(bytes: &[u8]) -> String {
    let mut n: Vec<u8> = bytes.to_vec();
    let mut out = Vec::new();
    while n.iter().any(|&b| b != 0) {
        let mut rem = 0u32;
        for b in n.iter_mut() {
            let cur = (rem << 8) | u32::from(*b);
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        out.push(b'0' + rem as u8);
    }
    if out.is_empty() {
        out.push(b'0');
    }
    out.reverse();
    String::from_utf8(out).expect("ASCII digits")
}

/// RFC 2253, as Go's `pkix.Name.String` and OpenSSL's `-nameopt RFC2253` print
/// it: most specific RDN first, comma-separated, short names for the common
/// attributes, and `oid=#hex` (the value's DER) for the rest.
pub fn rfc2253(name: &Tlv<'_>) -> Result<String> {
    let mut rdns = Vec::new();
    let mut r = name.reader();
    while !r.is_empty() {
        let set = r.expect(der::SET, "expected an RDN")?;
        let mut s = set.reader();
        let mut atvs = Vec::new();
        while !s.is_empty() {
            let atv = s.expect(der::SEQUENCE, "expected an attribute")?;
            let mut a = atv.reader();
            let oid = der::oid_string(a.expect(der::OID, "expected an attribute type")?.content)?;
            let value = a.read()?;
            atvs.push(match (short_name(&oid), directory_string(&value)) {
                (Some(short), Some(text)) => format!("{short}={}", escape(&text)),
                _ => format!("{oid}=#{}", hex(value.raw)),
            });
        }
        rdns.push(atvs.join("+"));
    }
    rdns.reverse();
    Ok(rdns.join(","))
}

fn short_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "0.9.2342.19200300.100.1.1" => "UID",
        "0.9.2342.19200300.100.1.25" => "DC",
        _ => return None,
    })
}

/// The text of a string value; `None` for types written as hex instead.
fn directory_string(tlv: &Tlv<'_>) -> Option<String> {
    match tlv.tag {
        // UTF8String, NumericString, PrintableString, IA5String
        0x0c | 0x12 | 0x13 | 0x16 => String::from_utf8(tlv.content.to_vec()).ok(),
        // TeletexString, read as Latin-1 the way OpenSSL does.
        0x14 => Some(tlv.content.iter().map(|&b| char::from(b)).collect()),
        // BMPString: UTF-16BE.
        0x1e if tlv.content.len().is_multiple_of(2) => {
            let (pairs, _) = tlv.content.as_chunks::<2>();
            let units = pairs.iter().map(|&p| u16::from_be_bytes(p));
            char::decode_utf16(units)
                .collect::<core::result::Result<String, _>>()
                .ok()
        }
        _ => None,
    }
}

fn escape(s: &str) -> String {
    let last = s.chars().count().saturating_sub(1);
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.chars().enumerate() {
        let special = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';')
            || (i == 0 && matches!(c, '#' | ' '))
            || (i == last && c == ' ');
        if special {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base64;

    fn pem(s: &str) -> Vec<u8> {
        base64::decode(
            &s.lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap()
    }

    #[test]
    fn reads_the_fixture_certificate() {
        // Expected values from `openssl x509` (tests/fixtures/make.sh).
        let der = pem(include_str!("../tests/fixtures/firma.pem"));
        let c = parse(&der).unwrap();
        assert_eq!(c.der, der.as_slice());
        assert_eq!(
            decimal(c.serial),
            "697909889119059965866539661378390418395519295003"
        );
        assert_eq!(
            rfc2253(&c.issuer).unwrap(),
            r"CN=AC PRUEBAS BOLETTEROS,OU=Firma Electronica,O=Boletteros Pruebas\, S.A.,C=EC"
        );
        assert_eq!((c.not_before, c.not_after), (1_796_059_436, 4_949_659_436));
        let (n, e) = c.rsa.unwrap();
        assert_eq!((n.len(), e), (256, &[1u8, 0, 1][..]));
        assert_eq!(c.key_usage, Some((true, true)));
        assert!(c.can_sign());
    }

    #[test]
    fn reads_key_usage_without_signing() {
        let c = pem(include_str!("../tests/fixtures/cifrado.pem"));
        let c = parse(&c).unwrap();
        assert_eq!(c.key_usage, Some((false, false)));
        assert!(!c.can_sign());
    }

    #[test]
    fn converts_times() {
        let t = |tag, s: &str| {
            time(
                &Reader::new(&[&[tag, s.len() as u8][..], s.as_bytes()].concat())
                    .read()
                    .unwrap(),
            )
        };
        assert_eq!(t(der::UTC_TIME, "700101000000Z"), Ok(0));
        assert_eq!(t(der::UTC_TIME, "491231235959Z"), Ok(2_524_607_999));
        assert_eq!(
            t(der::GENERALIZED_TIME, "20240229120000Z"),
            Ok(1_709_208_000)
        );
        assert!(t(der::UTC_TIME, "700101000000+").is_err());
    }

    #[test]
    fn prints_decimals() {
        assert_eq!(decimal(&[]), "0");
        assert_eq!(decimal(&[0x01, 0x00]), "256");
        assert_eq!(decimal(&[0xff; 8]), u64::MAX.to_string());
    }

    #[test]
    fn escapes_rfc2253_values() {
        assert_eq!(escape(r#"A, B+C"D\E<F>G;H"#), r#"A\, B\+C\"D\\E\<F\>G\;H"#);
        assert_eq!(escape("#lead trail "), r"\#lead trail\ ");
    }

    #[test]
    fn writes_unknown_attributes_as_hex_and_decodes_bmp_strings() {
        // Name { RDN { emailAddress IA5 "a@b" }, RDN { CN BMPString "Ñ" } }
        let email = [
            0x30, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01, 0x16,
            0x03, b'a', b'@', b'b',
        ];
        let cn = [
            0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x1e, 0x02, 0x00, 0xd1,
        ];
        let mut name = vec![
            0x30,
            (email.len() + cn.len() + 4) as u8,
            0x31,
            email.len() as u8,
        ];
        name.extend(email);
        name.extend([0x31, cn.len() as u8]);
        name.extend(cn);
        let tlv = Reader::new(&name).read().unwrap();
        assert_eq!(
            rfc2253(&tlv).unwrap(),
            "CN=Ñ,1.2.840.113549.1.9.1=#1603614062"
        );
    }
}
