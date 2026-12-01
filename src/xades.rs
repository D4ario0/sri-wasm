//! XAdES-BES enveloped signatures for SRI comprobantes, in two phases so the
//! RSA operation runs outside this crate (WebCrypto, non-extractable key):
//!
//! 1. [`prepare`] digests the comprobante, KeyInfo and SignedProperties, and
//!    returns the canonical `ds:SignedInfo` bytes to sign.
//! 2. The caller signs them with RSASSA-PKCS1-v1_5 and the same hash.
//! 3. [`Prepared::finish`] checks the signature against the certificate's public
//!    key, inserts it, and returns the signed document.
//!
//! Layout and rules follow go_ec_sri_invoice_signer (MIT, see THIRD_PARTY.md),
//! itself matched to the MITyC signer the SRI's own tools use:
//! - three references: SignedProperties, KeyInfo (`#Certificate…`), and the
//!   comprobante (`#<root id>`, enveloped-signature transform);
//! - inclusive C14N 1.0 everywhere; each signed node is digested with every
//!   namespace in scope rendered on it (`ds` from `ds:Signature`, `etsi` from
//!   `etsi:QualifyingProperties`, and any the comprobante root declares);
//! - `DataObjectFormat` is "contenido comprobante" / `text/xml`.
//!
//! One deliberate difference: the certificate digest in `etsi:CertDigest` uses
//! the selected hash. The Go signer labels it SHA-256 in SHA-256 mode but always
//! computes SHA-1.
//!
//! Pure: ids and signing time are inputs, so the same inputs give the same bytes.

use core::fmt;

use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::base64;
use crate::p12::SigningIdentity;
use crate::xml::{Element, XmlError};

pub const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const NS_ETSI: &str = "http://uri.etsi.org/01903/v1.3.2#";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SIGNED_PROPERTIES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";
const XML_DECLARATION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// What the SRI's own signer (MITyC) produces.
    Sha1,
    Sha256,
}

impl HashAlgorithm {
    fn digest_uri(self) -> &'static str {
        match self {
            Self::Sha1 => "http://www.w3.org/2000/09/xmldsig#sha1",
            Self::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
        }
    }

    fn signature_uri(self) -> &'static str {
        match self {
            Self::Sha1 => "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            Self::Sha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
        }
    }

    fn digest_b64(self, data: &[u8]) -> String {
        base64::encode(self.digest(data))
    }

    /// DER `DigestInfo` prefix for EMSA-PKCS1-v1_5 (RFC 8017 §9.2, note 1).
    fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
        }
    }
}

#[derive(Clone, Debug)]
pub struct Options<'a> {
    pub algorithm: HashAlgorithm,
    /// `YYYY-MM-DDTHH:MM:SS±HH:MM`, e.g. `2026-11-14T10:30:00-05:00`.
    pub signing_time: &'a str,
    /// Suffix for the signature's element ids (`Signature<id>`, `Certificate<id>`…).
    /// ASCII letters and digits; derive it from the document, e.g. its secuencial.
    pub id: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XadesError {
    /// The comprobante root has no `id` attribute for the signature to reference.
    MissingRootId,
    InvalidSigningTime,
    InvalidId,
    Xml(XmlError),
    /// The signature value does not verify with the certificate's public key:
    /// wrong key, wrong hash, or the bytes signed were not `signed_info()`.
    SignatureMismatch,
}

impl fmt::Display for XadesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRootId => f.write_str("the comprobante root has no id attribute"),
            Self::InvalidSigningTime => {
                f.write_str("signing time must be YYYY-MM-DDTHH:MM:SS±HH:MM")
            }
            Self::InvalidId => f.write_str("signature id must be ASCII letters and digits"),
            Self::Xml(e) => write!(f, "{e}"),
            Self::SignatureMismatch => {
                f.write_str("the signature value does not verify with the certificate's public key")
            }
        }
    }
}

impl std::error::Error for XadesError {}

impl From<XmlError> for XadesError {
    fn from(e: XmlError) -> Self {
        Self::Xml(e)
    }
}

/// A comprobante with its signature built, waiting for the signature value.
#[derive(Clone, Debug)]
pub struct Prepared {
    document: Element,
    signature: Element,
    signed_info: Vec<u8>,
    algorithm: HashAlgorithm,
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

/// Builds the XAdES-BES signature for `document` (the comprobante root, unsigned)
/// and returns what has to be signed.
pub fn prepare(
    document: Element,
    signer: &SigningIdentity,
    options: &Options<'_>,
) -> Result<Prepared, XadesError> {
    let Options {
        algorithm,
        signing_time,
        id,
    } = *options;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(XadesError::InvalidId);
    }
    if !is_signing_time(signing_time) {
        return Err(XadesError::InvalidSigningTime);
    }
    let root_id = document
        .get_attr("id")
        .ok_or(XadesError::MissingRootId)?
        .to_owned();

    let ids = Ids::new(id);
    let digest_uri = algorithm.digest_uri();

    // Namespaces in scope at each signed node, as a verifier sees them in place.
    let root_ns = document.namespace_decls();
    let with = |extra: &[(&'static str, &'static str)]| -> Vec<(&str, &str)> {
        root_ns
            .iter()
            .copied()
            .chain(extra.iter().copied())
            .collect()
    };
    let in_signature = with(&[("ds", NS_DS)]);
    let in_qualifying = with(&[("ds", NS_DS), ("etsi", NS_ETSI)]);

    // What the enveloped-signature transform leaves: the document without the signature.
    let document_digest = algorithm.digest_b64(document.canonical()?.as_bytes());

    let key_info = Element::new("ds:KeyInfo")
        .attr("Id", &ids.key_info)
        .child(Element::new("ds:X509Data").child(Element::leaf(
            "ds:X509Certificate",
            base64::encode(&signer.certificate_der),
        )))
        .child(
            Element::new("ds:KeyValue").child(
                Element::new("ds:RSAKeyValue")
                    .child(Element::leaf("ds:Modulus", base64::encode(&signer.modulus)))
                    .child(Element::leaf(
                        "ds:Exponent",
                        base64::encode(&signer.exponent),
                    )),
            ),
        );
    let key_info_digest = algorithm.digest_b64(key_info.canonical_in(&in_signature)?.as_bytes());

    let signed_properties = Element::new("etsi:SignedProperties")
        .attr("Id", &ids.signed_properties)
        .child(
            Element::new("etsi:SignedSignatureProperties")
                .child(Element::leaf("etsi:SigningTime", signing_time))
                .child(
                    Element::new("etsi:SigningCertificate").child(
                        Element::new("etsi:Cert")
                            .child(
                                Element::new("etsi:CertDigest")
                                    .child(
                                        Element::new("ds:DigestMethod")
                                            .attr("Algorithm", digest_uri),
                                    )
                                    .child(Element::leaf(
                                        "ds:DigestValue",
                                        algorithm.digest_b64(&signer.certificate_der),
                                    )),
                            )
                            .child(
                                Element::new("etsi:IssuerSerial")
                                    .child(Element::leaf("ds:X509IssuerName", &signer.issuer_name))
                                    .child(Element::leaf(
                                        "ds:X509SerialNumber",
                                        &signer.serial_number,
                                    )),
                            ),
                    ),
                ),
        )
        .child(
            Element::new("etsi:SignedDataObjectProperties").child(
                Element::new("etsi:DataObjectFormat")
                    .attr("ObjectReference", format!("#{}", ids.reference))
                    .child(Element::leaf("etsi:Description", "contenido comprobante"))
                    .child(Element::leaf("etsi:MimeType", "text/xml")),
            ),
        );
    let signed_properties_digest =
        algorithm.digest_b64(signed_properties.canonical_in(&in_qualifying)?.as_bytes());

    let reference = |uri: String, digest: String| {
        Element::new("ds:Reference")
            .attr("URI", uri)
            .child(Element::new("ds:DigestMethod").attr("Algorithm", digest_uri))
            .child(Element::leaf("ds:DigestValue", digest))
    };
    let signed_info = Element::new("ds:SignedInfo")
        .attr("Id", &ids.signed_info)
        .child(Element::new("ds:CanonicalizationMethod").attr("Algorithm", C14N))
        .child(Element::new("ds:SignatureMethod").attr("Algorithm", algorithm.signature_uri()))
        .child(
            reference(
                format!("#{}", ids.signed_properties),
                signed_properties_digest,
            )
            .attr("Type", SIGNED_PROPERTIES_TYPE),
        )
        .child(reference(format!("#{}", ids.key_info), key_info_digest))
        .child({
            let mut r =
                reference(format!("#{root_id}"), document_digest).attr("Id", &ids.reference);
            r.insert(
                0,
                Element::new("ds:Transforms")
                    .child(Element::new("ds:Transform").attr("Algorithm", ENVELOPED)),
            );
            r
        });
    let signed_info_bytes = signed_info.canonical_in(&in_signature)?.into_bytes();

    let signature = Element::new("ds:Signature")
        .attr("xmlns:ds", NS_DS)
        .attr("Id", &ids.signature)
        .child(signed_info)
        .child(key_info)
        .child(
            Element::new("ds:Object").attr("Id", &ids.object).child(
                Element::new("etsi:QualifyingProperties")
                    .attr("xmlns:etsi", NS_ETSI)
                    .attr("Target", format!("#{}", ids.signature))
                    .child(signed_properties),
            ),
        );

    Ok(Prepared {
        document,
        signature,
        signed_info: signed_info_bytes,
        algorithm,
        modulus: signer.modulus.clone(),
        exponent: signer.exponent.clone(),
    })
}

impl Prepared {
    /// The canonical `ds:SignedInfo`: sign exactly these bytes with
    /// RSASSA-PKCS1-v1_5 and the hash chosen in [`Options`].
    pub fn signed_info(&self) -> &[u8] {
        &self.signed_info
    }

    /// Inserts `signature_value` and returns the signed comprobante, XML
    /// declaration included. Send these bytes as they are: reformatting them
    /// breaks the signature.
    pub fn finish(mut self, signature_value: &[u8]) -> Result<String, XadesError> {
        if !rsa_pkcs1_v15_verifies(
            &self.modulus,
            &self.exponent,
            self.algorithm,
            &self.signed_info,
            signature_value,
        ) {
            return Err(XadesError::SignatureMismatch);
        }
        let id = self.signature.get_attr("Id").unwrap_or_default().to_owned();
        self.signature.insert(
            1,
            Element::leaf("ds:SignatureValue", base64::encode(signature_value)).attr(
                "Id",
                format!("SignatureValue{}", id.trim_start_matches("Signature")),
            ),
        );
        self.document.push(self.signature);
        Ok(format!("{XML_DECLARATION}{}", self.document.canonical()?))
    }
}

struct Ids {
    signature: String,
    signed_info: String,
    key_info: String,
    object: String,
    signed_properties: String,
    reference: String,
}

impl Ids {
    fn new(id: &str) -> Self {
        Self {
            signature: format!("Signature{id}"),
            signed_info: format!("Signature-SignedInfo{id}"),
            key_info: format!("Certificate{id}"),
            object: format!("Signature-Object{id}"),
            signed_properties: format!("Signature-SignedProperties{id}"),
            reference: format!("Reference-ID-{id}"),
        }
    }
}

/// `YYYY-MM-DDTHH:MM:SS±HH:MM`, shape only.
fn is_signing_time(s: &str) -> bool {
    const SHAPE: &[u8] = b"dddd-dd-ddTdd:dd:dd+dd:dd";
    let b = s.as_bytes();
    b.len() == SHAPE.len()
        && b.iter().zip(SHAPE).all(|(&c, &p)| match p {
            b'd' => c.is_ascii_digit(),
            b'+' => c == b'+' || c == b'-',
            _ => c == p,
        })
}

/// RSASSA-PKCS1-v1_5 verification (RFC 8017 §8.2.2). Public-key math only, so
/// timing does not matter.
fn rsa_pkcs1_v15_verifies(
    modulus: &[u8],
    exponent: &[u8],
    algorithm: HashAlgorithm,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let k = modulus.len();
    if signature.len() != k || k < 64 {
        return false;
    }
    // `mod_pow` refuses a signature not below the modulus.
    let Some(em) = crate::rsa::mod_pow(signature, exponent, modulus) else {
        return false;
    };

    let prefix = algorithm.digest_info_prefix();
    let hash = algorithm.digest(message);
    let t_len = prefix.len() + hash.len();
    if k < t_len + 11 {
        return false;
    }
    let mut expected = vec![0x00, 0x01];
    expected.resize(k - t_len - 1, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(prefix);
    expected.extend(hash);
    em == expected
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p12;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const MODERNO: &[u8] = include_bytes!("../tests/fixtures/moderno.p12");
    const NOW: i64 = 1_796_059_436 + 86_400;
    const TIME: &str = "2026-11-14T10:30:00-05:00";

    fn identity() -> SigningIdentity {
        p12::read(MODERNO, "prueba", NOW).unwrap()
    }

    fn factura() -> Element {
        Element::new("factura")
            .attr("id", "comprobante")
            .attr("version", "1.1.0")
            .child(
                Element::new("infoTributaria")
                    .child(Element::leaf("ambiente", "1"))
                    .child(Element::leaf(
                        "razonSocial",
                        "COMERCIAL ÑANDÚ & HIJOS <S.A.> \"x\"",
                    )),
            )
            .child(Element::new("infoAdicional"))
    }

    fn options(algorithm: HashAlgorithm) -> Options<'static> {
        Options {
            algorithm,
            signing_time: TIME,
            id: "123456",
        }
    }

    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
    }

    fn tool(bin: &str) -> Option<PathBuf> {
        std::env::var_os("PATH")
            .into_iter()
            .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
            .map(|d| d.join(bin))
            .find(|p| p.is_file())
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sri-wasm-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Signs with OpenSSL, an RSA implementation independent of this crate.
    fn openssl_sign(data: &[u8], key: &str, algorithm: HashAlgorithm) -> Vec<u8> {
        // Tests run in parallel threads of one process: every call gets its own files.
        static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = temp_dir("sign");
        let input = dir.join(format!("{n}.in"));
        let output = dir.join(format!("{n}.sig"));
        std::fs::write(&input, data).unwrap();
        let hash = match algorithm {
            HashAlgorithm::Sha1 => "-sha1",
            HashAlgorithm::Sha256 => "-sha256",
        };
        let status = Command::new(tool("openssl").expect("openssl"))
            // Fedora's crypto policy refuses SHA-1 signatures unless asked; the SRI still uses them.
            .env("OPENSSL_ENABLE_SHA1_SIGNATURES", "1")
            .args(["dgst", hash, "-sign"])
            .arg(fixtures().join(key))
            .args(["-keyform", "DER", "-out"])
            .arg(&output)
            .arg(&input)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::read(output).unwrap()
    }

    fn sign(document: Element, algorithm: HashAlgorithm) -> String {
        let prepared = prepare(document, &identity(), &options(algorithm)).unwrap();
        let sig = openssl_sign(prepared.signed_info(), "firma.pk8", algorithm);
        prepared.finish(&sig).unwrap()
    }

    /// xmlsec1 is an XMLDSig implementation independent of this crate; it plays
    /// the SRI validator, checking every reference digest and the RSA signature,
    /// and the certificate chain up to the test CA.
    fn xmlsec1_verify(signed: &str) {
        xmlsec1_verify_with(signed, Some(&fixtures().join("ca.pem")), true);
    }

    /// `trusted: None` skips the certificate chain check (`--insecure`): the
    /// signature and every reference digest are still verified.
    fn xmlsec1_verify_with(signed: &str, trusted: Option<&Path>, show_document: bool) {
        let Some(xmlsec1) = tool("xmlsec1") else {
            eprintln!("xmlsec1 not installed, skipping");
            return;
        };
        static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = temp_dir("verify").join(format!("{n}.xml"));
        std::fs::write(&path, signed).unwrap();
        let out = Command::new(xmlsec1)
            .env("OPENSSL_ENABLE_SHA1_SIGNATURES", "1")
            .args(["--verify", "--id-attr:id", "factura", "--id-attr:Id"])
            .arg(format!("{NS_ETSI}:SignedProperties"))
            .args(match trusted {
                Some(ca) => vec!["--trusted-pem".into(), ca.as_os_str().to_owned()],
                None => vec!["--insecure".into()],
            })
            .args(["--enabled-key-data", "x509,rsa"])
            .arg(&path)
            .output()
            .unwrap();
        let shown = if show_document {
            signed
        } else {
            "(document not shown)"
        };
        assert!(
            out.status.success(),
            "xmlsec1 rejected the signature:\n{}\n{shown}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Signs with a PKCS#8 key handed to OpenSSL on stdin, so it never touches disk.
    fn openssl_sign_piped(data: &[u8], key: &[u8], algorithm: HashAlgorithm) -> Vec<u8> {
        use std::io::Write;
        let hash = match algorithm {
            HashAlgorithm::Sha1 => "-sha1",
            HashAlgorithm::Sha256 => "-sha256",
        };
        let input = temp_dir("sign-piped").join(format!("{hash}.in"));
        std::fs::write(&input, data).unwrap();
        let mut child = Command::new(tool("openssl").expect("openssl"))
            .env("OPENSSL_ENABLE_SHA1_SIGNATURES", "1")
            .args(["dgst", hash, "-sign", "/dev/stdin", "-keyform", "DER"])
            .arg(&input)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(key).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        out.stdout
    }

    /// Opt-in: signs with the real p12 at `$SRI_P12` (see `p12::tests`), then
    /// `finish` checks the signature and xmlsec1 verifies the document.
    #[test]
    #[ignore = "needs SRI_P12 and SRI_P12_PASSWORD"]
    fn signs_with_a_real_p12() {
        let id = p12::real_p12_identity();
        for algorithm in [HashAlgorithm::Sha1, HashAlgorithm::Sha256] {
            let prepared = prepare(factura(), &id, &options(algorithm)).unwrap();
            let sig = openssl_sign_piped(prepared.signed_info(), &id.private_key_pkcs8, algorithm);
            let signed = prepared
                .finish(&sig)
                .unwrap_or_else(|e| panic!("{algorithm:?}: {e}"));
            xmlsec1_verify_with(&signed, None, false);
            eprintln!(
                "{algorithm:?}: signed and verified ({} bytes)",
                signed.len()
            );
        }
    }

    #[test]
    fn signed_documents_verify_with_xmlsec1() {
        if tool("openssl").is_none() {
            eprintln!("openssl not installed, skipping");
            return;
        }
        for algorithm in [HashAlgorithm::Sha1, HashAlgorithm::Sha256] {
            xmlsec1_verify(&sign(factura(), algorithm));
            // A namespace on the root is in scope for every signed node.
            let with_ns = factura().attr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
            xmlsec1_verify(&sign(with_ns, algorithm));
        }
    }

    /// The whole path: build a factura, sign it, verify the signature with
    /// xmlsec1 and the signed document against the (unofficial) factura XSD.
    #[test]
    fn signs_a_built_factura() {
        if tool("openssl").is_none() {
            return;
        }
        let built = crate::factura::build(&crate::factura::tests::boletteros()).unwrap();
        for algorithm in [HashAlgorithm::Sha1, HashAlgorithm::Sha256] {
            let signed = sign(built.documento.clone(), algorithm);
            xmlsec1_verify(&signed);
            let Some(xmllint) = tool("xmllint") else {
                continue;
            };
            let path = temp_dir("factura").join(format!("{algorithm:?}.xml"));
            std::fs::write(&path, &signed).unwrap();
            let out = Command::new(xmllint)
                .args(["--noout", "--schema"])
                .arg(fixtures().join("factura_v2.1.0.unofficial.xsd"))
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn layout_matches_the_reference_signer() {
        if tool("openssl").is_none() {
            return;
        }
        let signed = sign(factura(), HashAlgorithm::Sha1);
        assert!(signed.starts_with(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<factura id=\"comprobante\""
        ));
        for needle in [
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="Signature123456"><ds:SignedInfo Id="Signature-SignedInfo123456">"#,
            r##"<ds:Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#Signature-SignedProperties123456">"##,
            r##"<ds:Reference URI="#Certificate123456">"##,
            r##"<ds:Reference Id="Reference-ID-123456" URI="#comprobante"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform></ds:Transforms>"##,
            r#"</ds:SignedInfo><ds:SignatureValue Id="SignatureValue123456">"#,
            r#"<ds:KeyInfo Id="Certificate123456"><ds:X509Data><ds:X509Certificate>"#,
            r#"<ds:Exponent>AQAB</ds:Exponent>"#,
            r##"<etsi:QualifyingProperties xmlns:etsi="http://uri.etsi.org/01903/v1.3.2#" Target="#Signature123456">"##,
            r#"<etsi:SigningTime>2026-11-14T10:30:00-05:00</etsi:SigningTime>"#,
            r"<ds:X509IssuerName>CN=AC PRUEBAS BOLETTEROS,OU=Firma Electronica,O=Boletteros Pruebas\, S.A.,C=EC</ds:X509IssuerName>",
            r##"<etsi:DataObjectFormat ObjectReference="#Reference-ID-123456"><etsi:Description>contenido comprobante</etsi:Description><etsi:MimeType>text/xml</etsi:MimeType></etsi:DataObjectFormat>"##,
            "</ds:Signature></factura>",
        ] {
            assert!(signed.contains(needle), "missing {needle}\nin {signed}");
        }
    }

    #[test]
    fn cert_digest_uses_the_selected_hash() {
        let id = identity();
        for (algorithm, len) in [(HashAlgorithm::Sha1, 28), (HashAlgorithm::Sha256, 44)] {
            let p = prepare(factura(), &id, &options(algorithm)).unwrap();
            let sp = p.signature.canonical().unwrap();
            let cert_digest = sp.split("<etsi:CertDigest>").nth(1).unwrap();
            let value = cert_digest
                .split("<ds:DigestValue>")
                .nth(1)
                .unwrap()
                .split('<')
                .next()
                .unwrap();
            assert_eq!(value.len(), len);
            assert_eq!(value, base64::encode(algorithm.digest(&id.certificate_der)));
        }
    }

    #[test]
    fn same_inputs_give_the_same_bytes() {
        let id = identity();
        let a = prepare(factura(), &id, &options(HashAlgorithm::Sha1)).unwrap();
        let b = prepare(factura(), &id, &options(HashAlgorithm::Sha1)).unwrap();
        assert_eq!(a.signed_info(), b.signed_info());
    }

    #[test]
    fn finish_rejects_a_signature_that_does_not_verify() {
        if tool("openssl").is_none() {
            return;
        }
        let p = prepare(factura(), &identity(), &options(HashAlgorithm::Sha1)).unwrap();
        // Right key, wrong hash.
        let sha256 = openssl_sign(p.signed_info(), "firma.pk8", HashAlgorithm::Sha256);
        assert_eq!(
            p.clone().finish(&sha256),
            Err(XadesError::SignatureMismatch)
        );
        // Right hash, another key.
        let other = openssl_sign(p.signed_info(), "cifrado.pk8", HashAlgorithm::Sha1);
        assert_eq!(p.clone().finish(&other), Err(XadesError::SignatureMismatch));
        // Garbage and wrong length.
        assert_eq!(
            p.clone().finish(&[0u8; 256]),
            Err(XadesError::SignatureMismatch)
        );
        assert_eq!(
            p.clone().finish(&[1u8; 10]),
            Err(XadesError::SignatureMismatch)
        );
        // The genuine one still works.
        let ok = openssl_sign(p.signed_info(), "firma.pk8", HashAlgorithm::Sha1);
        assert!(p.finish(&ok).is_ok());
    }

    #[test]
    fn validates_inputs() {
        let id = identity();
        let opts = |signing_time, id| Options {
            algorithm: HashAlgorithm::Sha1,
            signing_time,
            id,
        };
        assert_eq!(
            prepare(Element::new("factura"), &id, &opts(TIME, "1")).unwrap_err(),
            XadesError::MissingRootId
        );
        for bad in [
            "2026-11-14T10:30:00",
            "2026-11-14 10:30:00-05:00",
            "2026-11-14T10:30:00Z",
        ] {
            assert_eq!(
                prepare(factura(), &id, &opts(bad, "1")).unwrap_err(),
                XadesError::InvalidSigningTime
            );
        }
        for bad in ["", "a-1", "x y", "ñ"] {
            assert_eq!(
                prepare(factura(), &id, &opts(TIME, bad)).unwrap_err(),
                XadesError::InvalidId
            );
        }
    }
}
