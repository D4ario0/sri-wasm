//! Opens a PKCS#12 file (RFC 7292) and returns its private keys (PKCS#8 DER)
//! and certificates (DER). Choosing among them is `p12`'s job.
//!
//! The container format, the PKCS#12 key derivation and the MAC check are here;
//! the ciphers and hashes are RustCrypto's (`des`, `rc2`, `aes`, `cbc`, `hmac`,
//! `pbkdf2`, `sha1`, `sha2`). Supported, which covers what Ecuadorian CAs and
//! OpenSSL write:
//! - MAC: HMAC-SHA1 or HMAC-SHA256 over the PKCS#12 KDF (PBMAC1 is refused by name);
//! - bags: keys (plain or shrouded), X.509 certificates, nested SafeContents;
//! - legacy PBE: SHA-1 with 3DES, RC2-40 or RC2-128;
//! - PBES2: PBKDF2 (HMAC-SHA1 or HMAC-SHA256) with AES-128/192/256-CBC or 3DES-CBC.

use core::fmt;

use cbc::cipher::{BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit, block_padding::Pkcs7};
use hmac::digest::KeyInit as MacKeyInit;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::der::{self, DerError, Reader, Tlv};

const DATA: &str = "1.2.840.113549.1.7.1";
const ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const SAFE_CONTENTS_BAG: &str = "1.2.840.113549.1.12.10.1.6";
const PBMAC1: &str = "1.2.840.113549.1.5.14";
const X509_CERTIFICATE: &str = "1.2.840.113549.1.9.22.1";
const SHA1_OID: &str = "1.3.14.3.2.26";
const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
const PBE_SHA1_3DES: &str = "1.2.840.113549.1.12.1.3";
const PBE_SHA1_RC2_128: &str = "1.2.840.113549.1.12.1.5";
const PBE_SHA1_RC2_40: &str = "1.2.840.113549.1.12.1.6";
const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
const HMAC_SHA1: &str = "1.2.840.113549.2.7";
const HMAC_SHA256: &str = "1.2.840.113549.2.9";
const AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
const AES192_CBC: &str = "2.16.840.1.101.3.4.1.22";
const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const DES_EDE3_CBC: &str = "1.2.840.113549.3.7";

/// SafeContents may nest; deeper than this is refused.
const MAX_NESTING: usize = 4;

/// Refuse key derivations costlier than this: a hostile file could otherwise
/// pin the CPU. Real files use 2 048 to a few hundred thousand.
const MAX_ITERATIONS: u64 = 2_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pkcs12Error {
    Malformed(&'static str),
    /// The MAC does not match, or decryption fails without a MAC to tell.
    WrongPassword,
    /// An algorithm outside the supported list, by OID.
    Unsupported(String),
}

impl fmt::Display for Pkcs12Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed p12: {what}"),
            Self::WrongPassword => f.write_str("wrong password"),
            Self::Unsupported(oid) => write!(f, "unsupported p12 algorithm {oid}"),
        }
    }
}

impl From<DerError> for Pkcs12Error {
    fn from(e: DerError) -> Self {
        Self::Malformed(e.0)
    }
}

type Result<T> = core::result::Result<T, Pkcs12Error>;

/// Everything the file holds that `p12` can use.
#[derive(Default)]
pub struct Contents {
    pub keys: Vec<Vec<u8>>,
    pub certificates: Vec<Vec<u8>>,
}

pub fn open(p12: &[u8], password: &str) -> Result<Contents> {
    let pfx = Reader::new(p12).expect(der::SEQUENCE, "expected a PFX")?;
    let mut r = pfx.reader();
    if der::small_uint(&r.read()?)? != 3 {
        return Err(Pkcs12Error::Malformed("unsupported PFX version"));
    }
    let auth_safe = data_content(&r.expect(der::SEQUENCE, "expected authSafe")?)?;
    let mac_data = r.optional(der::SEQUENCE)?;
    if let Some(mac_data) = &mac_data {
        verify_mac(mac_data, &auth_safe, password)?;
    }

    let mut contents = Contents::default();
    let list = Reader::new(&auth_safe).expect(der::SEQUENCE, "expected AuthenticatedSafe")?;
    let mut infos = list.reader();
    while !infos.is_empty() {
        let info = infos.expect(der::SEQUENCE, "expected a ContentInfo")?;
        let mut i = info.reader();
        let kind = der::oid_string(i.expect(der::OID, "expected a content type")?.content)?;
        let safe_contents = match kind.as_str() {
            DATA => data_content(&info)?,
            ENCRYPTED_DATA => {
                let explicit = i.expect(0xa0, "expected encrypted content")?;
                let encrypted_data = explicit
                    .reader()
                    .expect(der::SEQUENCE, "expected EncryptedData")?;
                let mut e = encrypted_data.reader();
                e.read()?; // version
                let eci = e.expect(der::SEQUENCE, "expected EncryptedContentInfo")?;
                let mut c = eci.reader();
                c.expect(der::OID, "expected a content type")?;
                let algorithm = c.expect(der::SEQUENCE, "expected an encryption algorithm")?;
                let ciphertext = der::octets(&c.read()?)?;
                decrypt(&algorithm, &ciphertext, password, mac_data.is_some())?.into()
            }
            _ => continue,
        };
        read_safe_contents(
            &safe_contents,
            password,
            mac_data.is_some(),
            0,
            &mut contents,
        )?;
    }
    Ok(contents)
}

/// The OCTET STRING inside a `data` ContentInfo.
fn data_content(info: &Tlv<'_>) -> Result<std::borrow::Cow<'static, [u8]>> {
    let mut i = info.reader();
    let kind = der::oid_string(i.expect(der::OID, "expected a content type")?.content)?;
    if kind != DATA {
        return Err(Pkcs12Error::Unsupported(kind));
    }
    let explicit = i.expect(0xa0, "expected content")?;
    let octets = der::octets(&explicit.reader().read()?)?;
    Ok(octets.into_owned().into())
}

fn read_safe_contents(
    bytes: &[u8],
    password: &str,
    has_mac: bool,
    depth: usize,
    out: &mut Contents,
) -> Result<()> {
    if depth > MAX_NESTING {
        return Err(Pkcs12Error::Malformed("SafeContents nested too deeply"));
    }
    let list = Reader::new(bytes).expect(der::SEQUENCE, "expected SafeContents")?;
    let mut bags = list.reader();
    while !bags.is_empty() {
        let bag = bags.expect(der::SEQUENCE, "expected a SafeBag")?;
        let mut b = bag.reader();
        let kind = der::oid_string(b.expect(der::OID, "expected a bag type")?.content)?;
        let value = b.expect(0xa0, "expected a bag value")?.reader().read()?;
        match kind.as_str() {
            KEY_BAG => out.keys.push(value.raw.to_vec()),
            SHROUDED_KEY_BAG => {
                let mut e = value.reader();
                let algorithm = e.expect(der::SEQUENCE, "expected a key encryption algorithm")?;
                let ciphertext = der::octets(&e.read()?)?;
                out.keys
                    .push(decrypt(&algorithm, &ciphertext, password, has_mac)?);
            }
            CERT_BAG => {
                let mut c = value.reader();
                let cert_type =
                    der::oid_string(c.expect(der::OID, "expected a certificate type")?.content)?;
                if cert_type == X509_CERTIFICATE {
                    let explicit = c.expect(0xa0, "expected a certificate")?;
                    out.certificates
                        .push(der::octets(&explicit.reader().read()?)?.into_owned());
                }
            }
            SAFE_CONTENTS_BAG => read_safe_contents(value.raw, password, has_mac, depth + 1, out)?,
            _ => {} // CRLs and secrets: nothing this crate uses.
        }
    }
    Ok(())
}

fn verify_mac(mac_data: &Tlv<'_>, auth_safe: &[u8], password: &str) -> Result<()> {
    let mut m = mac_data.reader();
    let digest_info = m.expect(der::SEQUENCE, "expected the MAC")?;
    let mut d = digest_info.reader();
    let algorithm = d.expect(der::SEQUENCE, "expected the MAC algorithm")?;
    let oid = der::oid_string(
        algorithm
            .reader()
            .expect(der::OID, "expected the MAC algorithm id")?
            .content,
    )?;
    let expected = d
        .expect(der::OCTET_STRING, "expected the MAC value")?
        .content;
    let salt = m
        .expect(der::OCTET_STRING, "expected the MAC salt")?
        .content;
    let iterations = match m.optional(der::INTEGER)? {
        Some(i) => iterations(&i)?,
        None => 1,
    };
    let password = bmp_password(password);
    let ok = match oid.as_str() {
        SHA1_OID => {
            let key = pkcs12_kdf::<Sha1>(&password, salt, 3, iterations, 20);
            let mut mac = <Hmac<Sha1> as MacKeyInit>::new_from_slice(&key)
                .expect("HMAC takes any key length");
            mac.update(auth_safe);
            mac.verify_slice(expected).is_ok()
        }
        SHA256_OID => {
            let key = pkcs12_kdf::<Sha256>(&password, salt, 3, iterations, 32);
            let mut mac = <Hmac<Sha256> as MacKeyInit>::new_from_slice(&key)
                .expect("HMAC takes any key length");
            mac.update(auth_safe);
            mac.verify_slice(expected).is_ok()
        }
        // RFC 9579. Written by OpenSSL 3.4+ with -pbmac1_pbkdf2; not by the CAs.
        PBMAC1 => {
            return Err(Pkcs12Error::Unsupported(format!(
                "PBMAC1 integrity ({PBMAC1})"
            )));
        }
        _ => return Err(Pkcs12Error::Unsupported(oid)),
    };
    if ok {
        Ok(())
    } else {
        Err(Pkcs12Error::WrongPassword)
    }
}

/// Decrypts `ciphertext` under the `AlgorithmIdentifier` `algorithm`. With a
/// verified MAC, a decryption failure means a damaged file, not a wrong password.
fn decrypt(
    algorithm: &Tlv<'_>,
    ciphertext: &[u8],
    password: &str,
    has_mac: bool,
) -> Result<Vec<u8>> {
    let mut a = algorithm.reader();
    let oid = der::oid_string(
        a.expect(der::OID, "expected an encryption algorithm id")?
            .content,
    )?;
    let params = a.expect(der::SEQUENCE, "expected encryption parameters")?;
    let plain = match oid.as_str() {
        PBE_SHA1_3DES | PBE_SHA1_RC2_128 | PBE_SHA1_RC2_40 => {
            let mut p = params.reader();
            let salt = p.expect(der::OCTET_STRING, "expected a salt")?.content;
            let rounds = iterations(&p.read()?)?;
            let password = bmp_password(password);
            let key_len = match oid.as_str() {
                PBE_SHA1_3DES => 24,
                PBE_SHA1_RC2_128 => 16,
                _ => 5,
            };
            let key = pkcs12_kdf::<Sha1>(&password, salt, 1, rounds, key_len);
            let iv = pkcs12_kdf::<Sha1>(&password, salt, 2, rounds, 8);
            if oid == PBE_SHA1_3DES {
                cbc_decrypt::<des::TdesEde3>(&key, &iv, ciphertext)
            } else {
                cbc_decrypt::<rc2::Rc2>(&key, &iv, ciphertext)
            }
        }
        PBES2 => pbes2(&params, ciphertext, password)?,
        _ => return Err(Pkcs12Error::Unsupported(oid)),
    };
    plain.ok_or(if has_mac {
        Pkcs12Error::Malformed("decryption failed")
    } else {
        Pkcs12Error::WrongPassword
    })
}

fn pbes2(params: &Tlv<'_>, ciphertext: &[u8], password: &str) -> Result<Option<Vec<u8>>> {
    let mut p = params.reader();
    let kdf = p.expect(der::SEQUENCE, "expected the PBES2 key derivation")?;
    let scheme = p.expect(der::SEQUENCE, "expected the PBES2 encryption scheme")?;

    let mut k = kdf.reader();
    let kdf_oid = der::oid_string(
        k.expect(der::OID, "expected the key derivation id")?
            .content,
    )?;
    if kdf_oid != PBKDF2 {
        return Err(Pkcs12Error::Unsupported(kdf_oid));
    }
    let kdf_params = k.expect(der::SEQUENCE, "expected PBKDF2 parameters")?;
    let mut kp = kdf_params.reader();
    let salt = kp
        .expect(der::OCTET_STRING, "expected the PBKDF2 salt")?
        .content;
    let rounds = u32::try_from(iterations(&kp.read()?)?).expect("capped by MAX_ITERATIONS");
    kp.optional(der::INTEGER)?; // keyLength: implied by the cipher
    let prf = match kp.optional(der::SEQUENCE)? {
        Some(alg) => der::oid_string(
            alg.reader()
                .expect(der::OID, "expected the PRF id")?
                .content,
        )?,
        None => HMAC_SHA1.to_owned(),
    };

    let mut s = scheme.reader();
    let cipher = der::oid_string(s.expect(der::OID, "expected the cipher id")?.content)?;
    let iv = s.expect(der::OCTET_STRING, "expected the IV")?.content;
    let key_len = match cipher.as_str() {
        AES128_CBC => 16,
        AES192_CBC | DES_EDE3_CBC => 24,
        AES256_CBC => 32,
        _ => return Err(Pkcs12Error::Unsupported(cipher)),
    };
    let mut key = vec![0u8; key_len];
    match prf.as_str() {
        HMAC_SHA1 => pbkdf2::pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, rounds, &mut key),
        HMAC_SHA256 => pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, rounds, &mut key),
        _ => return Err(Pkcs12Error::Unsupported(prf)),
    }
    Ok(match cipher.as_str() {
        AES128_CBC => cbc_decrypt::<aes::Aes128>(&key, iv, ciphertext),
        AES192_CBC => cbc_decrypt::<aes::Aes192>(&key, iv, ciphertext),
        AES256_CBC => cbc_decrypt::<aes::Aes256>(&key, iv, ciphertext),
        _ => cbc_decrypt::<des::TdesEde3>(&key, iv, ciphertext),
    })
}

/// CBC with PKCS#7 padding. `None` on a bad key/IV length or bad padding.
fn cbc_decrypt<C: BlockCipherDecrypt + KeyInit>(
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Option<Vec<u8>> {
    let cipher = cbc::Decryptor::<C>::new_from_slices(key, iv).ok()?;
    cipher.decrypt_padded_vec::<Pkcs7>(data).ok()
}

fn iterations(tlv: &Tlv<'_>) -> Result<u64> {
    let n = der::small_uint(tlv)?;
    if n == 0 || n > MAX_ITERATIONS {
        return Err(Pkcs12Error::Malformed("iteration count out of range"));
    }
    Ok(n)
}

/// The password as PKCS#12 wants it for its own KDF: UTF-16BE with a NUL terminator.
fn bmp_password(password: &str) -> Vec<u8> {
    password
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_be_bytes)
        .collect()
}

/// RFC 7292 appendix B.2. `id` is 1 for keys, 2 for IVs, 3 for MAC keys.
/// SHA-1 and SHA-256 both have a 64-byte block.
fn pkcs12_kdf<D: Digest>(
    password: &[u8],
    salt: &[u8],
    id: u8,
    iterations: u64,
    n: usize,
) -> Vec<u8> {
    const V: usize = 64;
    let fill = |s: &[u8]| -> Vec<u8> {
        if s.is_empty() {
            return Vec::new();
        }
        s.iter()
            .copied()
            .cycle()
            .take(V * s.len().div_ceil(V))
            .collect()
    };
    let mut i: Vec<u8> = [fill(salt), fill(password)].concat();
    let d = [id; V];
    let mut out = Vec::with_capacity(n);
    loop {
        let mut a = D::new()
            .chain_update(d)
            .chain_update(&i)
            .finalize()
            .to_vec();
        for _ in 1..iterations {
            a = D::digest(&a).to_vec();
        }
        out.extend_from_slice(&a);
        if out.len() >= n {
            out.truncate(n);
            return out;
        }
        // I_j = (I_j + B + 1) mod 2^(8V), where B is A repeated to V bytes.
        let b: Vec<u8> = a.iter().copied().cycle().take(V).collect();
        for block in i.chunks_mut(V) {
            let mut carry = 1u16;
            for (x, y) in block.iter_mut().zip(&b).rev() {
                let sum = u16::from(*x) + u16::from(*y) + carry;
                *x = sum as u8;
                carry = sum >> 8;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODERNO: &[u8] = include_bytes!("../tests/fixtures/moderno.p12");
    const LEGACY: &[u8] = include_bytes!("../tests/fixtures/legacy.p12");
    const FIRMA_KEY: &[u8] = include_bytes!("../tests/fixtures/firma.pk8");

    #[test]
    fn opens_modern_and_legacy_files() {
        for p12 in [MODERNO, LEGACY] {
            let c = open(p12, "prueba").unwrap();
            assert_eq!(c.keys, [FIRMA_KEY]);
            assert_eq!(c.certificates.len(), 2); // signer + CA
        }
    }

    #[test]
    fn wrong_password_fails_the_mac() {
        for p12 in [MODERNO, LEGACY] {
            assert_eq!(open(p12, "otra").err(), Some(Pkcs12Error::WrongPassword));
        }
    }

    #[test]
    fn damaged_files_fail() {
        let mut broken = MODERNO.to_vec();
        let mid = broken.len() / 2;
        broken[mid] ^= 0xff;
        assert!(open(&broken, "prueba").is_err());
        assert!(open(&MODERNO[..100], "prueba").is_err());
        assert!(open(b"not a p12", "prueba").is_err());
    }

    /// The same file with its outer layers in BER (indefinite lengths) and the
    /// authSafe as a chunked, constructed OCTET STRING, as some writers emit.
    /// The MAC covers the authSafe's bytes, not their encoding, so it still holds.
    #[test]
    fn opens_ber_encodings() {
        let pfx = Reader::new(MODERNO).read().unwrap();
        let mut r = pfx.reader();
        let version = r.read().unwrap();
        let auth = r.read().unwrap();
        let mac = r.read().unwrap();
        let mut a = auth.reader();
        let oid = a.read().unwrap();
        let inner = a.read().unwrap().reader().read().unwrap(); // OCTET STRING
        let chunks: Vec<u8> = inner
            .content
            .chunks(100)
            .flat_map(|c| [&[0x04, 0x81, c.len() as u8][..], c].concat())
            .collect();
        let octets = [&[0x24, 0x80][..], &chunks, &[0, 0]].concat();
        let explicit = [&[0xa0, 0x80][..], &octets, &[0, 0]].concat();
        let content_info = [&[0x30, 0x80][..], oid.raw, &explicit, &[0, 0]].concat();
        let ber = [
            &[0x30, 0x80][..],
            version.raw,
            &content_info,
            mac.raw,
            &[0, 0],
        ]
        .concat();

        let c = open(&ber, "prueba").unwrap();
        assert_eq!(c.keys, [FIRMA_KEY]);
        assert_eq!(open(&ber, "otra").err(), Some(Pkcs12Error::WrongPassword));
    }

    #[test]
    fn names_pbmac1_when_refusing_it() {
        let err = open(include_bytes!("../tests/fixtures/pbmac1.p12"), "prueba")
            .err()
            .unwrap();
        assert_eq!(
            err,
            Pkcs12Error::Unsupported(format!("PBMAC1 integrity ({PBMAC1})"))
        );
        assert!(err.to_string().contains("PBMAC1"));
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let len = content.len();
        let mut out = vec![tag];
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes: Vec<u8> = len
                .to_be_bytes()
                .into_iter()
                .skip_while(|&b| b == 0)
                .collect();
            out.push(0x80 | bytes.len() as u8);
            out.extend(bytes);
        }
        out.extend_from_slice(content);
        out
    }

    fn oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
        let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            let mut groups = vec![(arc & 0x7f) as u8];
            let mut rest = arc >> 7;
            while rest > 0 {
                groups.push(0x80 | (rest & 0x7f) as u8);
                rest >>= 7;
            }
            body.extend(groups.into_iter().rev());
        }
        tlv(der::OID, &body)
    }

    /// SafeBag { type, [0] value }.
    fn bag(kind: &str, value: &[u8]) -> Vec<u8> {
        tlv(der::SEQUENCE, &[oid(kind), tlv(0xa0, value)].concat())
    }

    fn safe_contents(bags: &[Vec<u8>]) -> Vec<u8> {
        tlv(der::SEQUENCE, &bags.concat())
    }

    #[test]
    fn reads_keys_and_certificates_in_nested_safe_contents() {
        let cert = tlv(der::SEQUENCE, b"not parsed here");
        let cert_bag = bag(
            CERT_BAG,
            &tlv(
                der::SEQUENCE,
                &[
                    oid(X509_CERTIFICATE),
                    tlv(0xa0, &tlv(der::OCTET_STRING, &cert)),
                ]
                .concat(),
            ),
        );
        let inner = safe_contents(&[bag(KEY_BAG, FIRMA_KEY), cert_bag]);
        let outer = safe_contents(&[bag(
            SAFE_CONTENTS_BAG,
            &safe_contents(&[bag(SAFE_CONTENTS_BAG, &inner)]),
        )]);

        let mut c = Contents::default();
        read_safe_contents(&outer, "prueba", true, 0, &mut c).unwrap();
        assert_eq!(c.keys, [FIRMA_KEY]);
        assert_eq!(c.certificates, [cert]);
    }

    #[test]
    fn refuses_safe_contents_nested_too_deeply() {
        let mut nested = safe_contents(&[bag(KEY_BAG, FIRMA_KEY)]);
        for _ in 0..=MAX_NESTING {
            nested = safe_contents(&[bag(SAFE_CONTENTS_BAG, &nested)]);
        }
        let mut c = Contents::default();
        assert_eq!(
            read_safe_contents(&nested, "prueba", true, 0, &mut c),
            Err(Pkcs12Error::Malformed("SafeContents nested too deeply"))
        );
    }

    #[test]
    fn refuses_excessive_iterations() {
        let int = |n: u64| {
            let bytes: Vec<u8> = n
                .to_be_bytes()
                .into_iter()
                .skip_while(|&b| b == 0)
                .collect();
            let bytes = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
                [&[0][..], &bytes].concat()
            } else {
                bytes
            };
            [&[der::INTEGER, bytes.len() as u8][..], &bytes].concat()
        };
        let read = |n| iterations(&Reader::new(&int(n)).read().unwrap());
        assert_eq!(read(2048), Ok(2048));
        assert!(read(0).is_err());
        assert!(read(MAX_ITERATIONS + 1).is_err());
    }

    /// RFC 7292's KDF checked against a known answer: OpenSSL's PKCS12_key_gen_uni
    /// for password "smeg", salt 0A58CF64530D823F, 1 iteration (from the
    /// BouncyCastle and OpenSSL test suites).
    #[test]
    fn kdf_matches_known_vectors() {
        let password = bmp_password("smeg");
        let salt = [0x0a, 0x58, 0xcf, 0x64, 0x53, 0x0d, 0x82, 0x3f];
        let key = pkcs12_kdf::<Sha1>(&password, &salt, 1, 1, 24);
        assert_eq!(
            hex(&key),
            "8aaae6297b6cb04642ab5b077851284eb7128f1a2a7fbca3"
        );
        let iv = pkcs12_kdf::<Sha1>(&password, &salt, 2, 1, 8);
        assert_eq!(hex(&iv), "79993dfe048d3b76");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
