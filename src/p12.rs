//! Reads the signing identity out of a PKCS#12 (.p12/.pfx) file.
//!
//! `pkcs12` opens the file (legacy 3DES/RC2 or modern PBES2/AES) and returns
//! every key and certificate; this module chooses the signer.
//!
//! The choice follows go_ec_sri_invoice_signer (MIT, see THIRD_PARTY.md): the
//! certificate is the one whose RSA modulus equals the private key's. Files carry
//! the issuing chain, not always signer first, and some carry a second,
//! encryption-only key; friendly names and bag order are not reliable. When
//! several key/certificate pairs match, only those whose certificate allows
//! signing (digitalSignature or nonRepudiation) remain.
//!
//! Pure: the caller passes the current time; nothing reads a clock.

use core::fmt;

use crate::der::{self, Reader};
use crate::{pkcs12, x509};

/// Everything signing needs from the p12.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningIdentity {
    /// PKCS#8 DER, ready for `crypto.subtle.importKey("pkcs8", …)`.
    pub private_key_pkcs8: Vec<u8>,
    /// The signer's certificate, DER.
    pub certificate_der: Vec<u8>,
    /// Issuer distinguished name in RFC 2253 form, for `ds:X509IssuerName`.
    pub issuer_name: String,
    /// Serial number in decimal, for `ds:X509SerialNumber`.
    pub serial_number: String,
    /// Validity bounds, Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    /// Big-endian, no leading zeros, for `ds:RSAKeyValue`.
    pub modulus: Vec<u8>,
    pub exponent: Vec<u8>,
}

impl fmt::Debug for SigningIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningIdentity")
            .field("private_key_pkcs8", &"<redacted>")
            .field("issuer_name", &self.issuer_name)
            .field("serial_number", &self.serial_number)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P12Error {
    WrongPassword,
    /// Not a PKCS#12 file, damaged, or using an algorithm this crate does not read.
    Unreadable(String),
    /// No RSA private key in the file.
    NoRsaKey,
    /// No certificate in the file belongs to any of its RSA keys.
    NoMatchingCertificate,
    /// Key/certificate pairs exist, but none of the certificates allows signing.
    NoSigningCertificate,
    /// More than one pair could sign; refusing to guess.
    Ambiguous,
    /// A certificate in the file could not be parsed.
    InvalidCertificate(String),
    NotYetValid {
        not_before: i64,
    },
    Expired {
        not_after: i64,
    },
}

impl fmt::Display for P12Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str("wrong p12 password"),
            Self::Unreadable(e) => write!(f, "cannot read the p12: {e}"),
            Self::NoRsaKey => f.write_str("the p12 has no RSA private key"),
            Self::NoMatchingCertificate => {
                f.write_str("no certificate in the p12 matches its private key")
            }
            Self::NoSigningCertificate => f.write_str("no certificate in the p12 allows signing"),
            Self::Ambiguous => f.write_str("the p12 holds more than one signing identity"),
            Self::InvalidCertificate(e) => write!(f, "invalid certificate in the p12: {e}"),
            Self::NotYetValid { not_before } => {
                write!(
                    f,
                    "the certificate is not valid until {not_before} (Unix seconds)"
                )
            }
            Self::Expired { not_after } => {
                write!(f, "the certificate expired at {not_after} (Unix seconds)")
            }
        }
    }
}

impl std::error::Error for P12Error {}

/// Opens the p12 with `password` and returns the identity that signs, checked to
/// be valid at `now` (Unix seconds).
pub fn read(p12: &[u8], password: &str, now: i64) -> Result<SigningIdentity, P12Error> {
    let contents = pkcs12::open(p12, password).map_err(|e| match e {
        pkcs12::Pkcs12Error::WrongPassword => P12Error::WrongPassword,
        other => P12Error::Unreadable(other.to_string()),
    })?;
    let keys: Vec<&[u8]> = contents.keys.iter().map(Vec::as_slice).collect();
    let certs: Vec<&[u8]> = contents.certificates.iter().map(Vec::as_slice).collect();
    select(&keys, &certs, now)
}

/// Pairs PKCS#8 keys with DER certificates by RSA modulus and picks the signer.
pub fn select(keys: &[&[u8]], certs: &[&[u8]], now: i64) -> Result<SigningIdentity, P12Error> {
    let keys: Vec<(&[u8], &[u8])> = keys
        .iter()
        .filter_map(|&k| rsa_modulus(k).map(|n| (k, n)))
        .collect();
    if keys.is_empty() {
        return Err(P12Error::NoRsaKey);
    }

    let mut pairs = Vec::new();
    for &der in certs {
        let cert = x509::parse(der).map_err(|e| P12Error::InvalidCertificate(e.0.to_owned()))?;
        let Some((modulus, _)) = cert.rsa else {
            continue;
        };
        if let Some((key, _)) = keys.iter().find(|(_, n)| *n == modulus) {
            pairs.push((*key, cert));
        }
    }
    if pairs.is_empty() {
        return Err(P12Error::NoMatchingCertificate);
    }
    if pairs.len() > 1 {
        pairs.retain(|(_, cert)| cert.can_sign());
    }
    let (key, cert) = match pairs.len() {
        0 => return Err(P12Error::NoSigningCertificate),
        1 => pairs.remove(0),
        _ => return Err(P12Error::Ambiguous),
    };

    if now < cert.not_before {
        return Err(P12Error::NotYetValid {
            not_before: cert.not_before,
        });
    }
    if now > cert.not_after {
        return Err(P12Error::Expired {
            not_after: cert.not_after,
        });
    }
    let (modulus, exponent) = cert.rsa.expect("paired certificates are RSA");
    Ok(SigningIdentity {
        private_key_pkcs8: key.to_vec(),
        certificate_der: cert.der.to_vec(),
        issuer_name: x509::rfc2253(&cert.issuer)
            .map_err(|e| P12Error::InvalidCertificate(e.0.to_owned()))?,
        serial_number: x509::decimal(cert.serial),
        not_before: cert.not_before,
        not_after: cert.not_after,
        modulus: modulus.to_vec(),
        exponent: exponent.to_vec(),
    })
}

/// The modulus of an RSA key in PKCS#8 (`PrivateKeyInfo` wrapping PKCS#1
/// `RSAPrivateKey`). `None` for anything that is not RSA.
fn rsa_modulus(pkcs8: &[u8]) -> Option<&[u8]> {
    const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
    let info = Reader::new(pkcs8).expect(der::SEQUENCE, "").ok()?;
    let mut i = info.reader();
    i.expect(der::INTEGER, "").ok()?;
    let algorithm = i.expect(der::SEQUENCE, "").ok()?;
    let oid = algorithm.reader().expect(der::OID, "").ok()?;
    if der::oid_string(oid.content).ok()? != RSA_ENCRYPTION {
        return None;
    }
    let private_key = i.expect(der::OCTET_STRING, "").ok()?;
    let rsa = Reader::new(private_key.content)
        .expect(der::SEQUENCE, "")
        .ok()?;
    let mut r = rsa.reader();
    r.expect(der::INTEGER, "").ok()?;
    der::unsigned(&r.read().ok()?).ok()
}

/// The identity in the p12 at `$SRI_P12`, opened with `$SRI_P12_PASSWORD`, valid now.
#[cfg(test)]
pub(crate) fn real_p12_identity() -> SigningIdentity {
    let path = std::env::var_os("SRI_P12").expect("set SRI_P12 to the p12's path");
    let password = std::env::var("SRI_P12_PASSWORD").expect("set SRI_P12_PASSWORD");
    let p12 = std::fs::read(path).expect("read SRI_P12");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    read(&p12, &password, now).unwrap_or_else(|e| panic!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base64;

    // Values printed by tests/fixtures/make.sh, from OpenSSL.
    const ISSUER: &str =
        r"CN=AC PRUEBAS BOLETTEROS,OU=Firma Electronica,O=Boletteros Pruebas\, S.A.,C=EC";
    const SERIAL: &str = "697909889119059965866539661378390418395519295003";
    const NOT_BEFORE: i64 = 1_796_059_436;
    const NOT_AFTER: i64 = 4_949_659_436;
    const NOW: i64 = NOT_BEFORE + 86_400;

    const MODERNO: &[u8] = include_bytes!("../tests/fixtures/moderno.p12");
    const LEGACY: &[u8] = include_bytes!("../tests/fixtures/legacy.p12");
    const FIRMA_KEY: &[u8] = include_bytes!("../tests/fixtures/firma.pk8");
    const CIFRADO_KEY: &[u8] = include_bytes!("../tests/fixtures/cifrado.pk8");

    fn pem(s: &str) -> Vec<u8> {
        base64::decode(
            &s.lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap()
    }
    fn firma() -> Vec<u8> {
        pem(include_str!("../tests/fixtures/firma.pem"))
    }
    fn cifrado() -> Vec<u8> {
        pem(include_str!("../tests/fixtures/cifrado.pem"))
    }
    fn ca() -> Vec<u8> {
        pem(include_str!("../tests/fixtures/ca.pem"))
    }

    #[test]
    fn reads_modern_and_legacy_p12s() {
        for p12 in [MODERNO, LEGACY] {
            let id = read(p12, "prueba", NOW).unwrap();
            assert_eq!(id.private_key_pkcs8, FIRMA_KEY);
            assert_eq!(id.certificate_der, firma());
            assert_eq!(id.issuer_name, ISSUER);
            assert_eq!(id.serial_number, SERIAL);
            assert_eq!((id.not_before, id.not_after), (NOT_BEFORE, NOT_AFTER));
            assert_eq!(id.exponent, [1, 0, 1]);
            assert_eq!(id.modulus.len(), 256);
        }
    }

    #[test]
    fn wrong_password_is_reported_as_such() {
        for p12 in [MODERNO, LEGACY] {
            assert_eq!(read(p12, "otra", NOW), Err(P12Error::WrongPassword));
        }
        assert!(matches!(
            read(b"nope", "prueba", NOW),
            Err(P12Error::Unreadable(_))
        ));
    }

    #[test]
    fn checks_validity_at_the_given_time() {
        assert_eq!(
            read(MODERNO, "prueba", NOT_BEFORE - 1),
            Err(P12Error::NotYetValid {
                not_before: NOT_BEFORE
            })
        );
        assert_eq!(
            read(MODERNO, "prueba", NOT_AFTER + 1),
            Err(P12Error::Expired {
                not_after: NOT_AFTER
            })
        );
    }

    #[test]
    fn pairs_by_modulus_regardless_of_order() {
        let (ca, firma) = (ca(), firma());
        let id = select(&[FIRMA_KEY], &[&ca, &firma], NOW).unwrap();
        assert_eq!(id.certificate_der, firma);
        let id = select(&[FIRMA_KEY], &[&firma, &ca], NOW).unwrap();
        assert_eq!(id.certificate_der, firma);
    }

    #[test]
    fn prefers_the_signing_pair_over_an_encryption_pair() {
        let (ca, firma, cifrado) = (ca(), firma(), cifrado());
        let id = select(&[CIFRADO_KEY, FIRMA_KEY], &[&ca, &cifrado, &firma], NOW).unwrap();
        assert_eq!(id.private_key_pkcs8, FIRMA_KEY);
        assert_eq!(id.certificate_der, firma);
    }

    #[test]
    fn refuses_files_without_a_usable_pair() {
        let (ca, firma, cifrado) = (ca(), firma(), cifrado());
        assert_eq!(select(&[], &[&firma], NOW), Err(P12Error::NoRsaKey));
        assert_eq!(
            select(&[FIRMA_KEY], &[&ca, &cifrado], NOW),
            Err(P12Error::NoMatchingCertificate)
        );
        // A lone pair is used as is; with two, the encryption-only one is dropped.
        assert!(select(&[CIFRADO_KEY], &[&cifrado], NOW).is_ok());
        assert_eq!(
            select(&[CIFRADO_KEY, CIFRADO_KEY], &[&cifrado, &cifrado], NOW),
            Err(P12Error::NoSigningCertificate)
        );
        assert_eq!(
            select(&[FIRMA_KEY, FIRMA_KEY], &[&firma, &firma], NOW),
            Err(P12Error::Ambiguous)
        );
    }

    #[test]
    fn unsupported_files_say_why() {
        let pbmac1 = include_bytes!("../tests/fixtures/pbmac1.p12");
        match read(pbmac1, "prueba", NOW) {
            Err(P12Error::Unreadable(why)) => assert!(why.contains("PBMAC1"), "{why}"),
            other => panic!("expected Unreadable, got {other:?}"),
        }
    }

    /// Opt-in checks against a real CA-issued p12, which is never committed or
    /// hard-coded. They print the issuer, serial and validity, never the key:
    ///
    /// ```sh
    /// read -rs SRI_P12_PASSWORD && export SRI_P12_PASSWORD
    /// SRI_P12=/path/to/firma.p12 cargo test real_p12 -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "needs SRI_P12 and SRI_P12_PASSWORD"]
    fn reads_a_real_p12() {
        let id = real_p12_identity();
        eprintln!("issuer:  {}", id.issuer_name);
        eprintln!("serial:  {}", id.serial_number);
        eprintln!(
            "valid:   {} .. {} (Unix seconds)",
            id.not_before, id.not_after
        );
        eprintln!("key:     RSA-{}", id.modulus.len() * 8);
        assert!(
            id.modulus.len() >= 256,
            "RSA keys under 2048 bits are not accepted"
        );
    }

    #[test]
    fn debug_hides_the_key() {
        let id = read(MODERNO, "prueba", NOW).unwrap();
        assert!(format!("{id:?}").contains("<redacted>"));
    }
}
