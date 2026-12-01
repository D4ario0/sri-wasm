//! JS bindings. Thin: parse primitives, call the core, map errors to `Error` messages.
//! These throw on invalid input; a TypeScript facade can turn that into `Result`s
//! once there is a consumer.

use wasm_bindgen::prelude::*;

use crate::clave::{Ambiente, ClaveAcceso, ClaveError, Fecha, TipoComprobante};
use crate::json::write_str;
use crate::p12::{self, SigningIdentity};
use crate::sri::{self, Mensaje};
use crate::{factura, xades};

fn js(e: ClaveError) -> JsError {
    JsError::new(&e.to_string())
}

/// Builds the 49-digit clave de acceso.
///
/// `fechaEmision` is `YYYY-MM-DD` (Ecuador day), `tipo` the two-digit SRI code
/// (`"01"` factura), `ambiente` 1 (pruebas) or 2 (producción).
#[wasm_bindgen(js_name = generarClaveAcceso)]
#[allow(clippy::too_many_arguments)]
pub fn generar_clave_acceso(
    #[wasm_bindgen(js_name = fechaEmision)] fecha_emision: &str,
    tipo: &str,
    ruc: &str,
    ambiente: u8,
    establecimiento: u16,
    #[wasm_bindgen(js_name = puntoEmision)] punto_emision: u16,
    secuencial: u32,
    #[wasm_bindgen(js_name = codigoNumerico)] codigo_numerico: u32,
) -> Result<String, JsError> {
    ClaveAcceso {
        fecha_emision: Fecha::parse_iso(fecha_emision).map_err(js)?,
        tipo: TipoComprobante::from_codigo(tipo).ok_or(js(ClaveError::TipoComprobante))?,
        ruc: ruc.to_owned(),
        ambiente: Ambiente::from_codigo(ambiente).ok_or(js(ClaveError::Ambiente))?,
        establecimiento,
        punto_emision,
        secuencial,
        codigo_numerico,
    }
    .generar()
    .map_err(js)
}

/// Throws with the reason when `clave` is not a valid clave de acceso.
#[wasm_bindgen(js_name = validarClaveAcceso)]
pub fn validar_clave_acceso(clave: &str) -> Result<(), JsError> {
    ClaveAcceso::parse(clave).map(drop).map_err(js)
}

/// The signer read out of a p12. Hand `privateKeyPkcs8` straight to
/// `crypto.subtle.importKey("pkcs8", …)` with `extractable: false`, then pass this
/// object to `prepareFactura`.
#[wasm_bindgen]
pub struct P12Identity(SigningIdentity);

#[wasm_bindgen]
impl P12Identity {
    #[wasm_bindgen(getter, js_name = privateKeyPkcs8)]
    pub fn private_key_pkcs8(&self) -> Vec<u8> {
        self.0.private_key_pkcs8.clone()
    }
    #[wasm_bindgen(getter, js_name = certificateDer)]
    pub fn certificate_der(&self) -> Vec<u8> {
        self.0.certificate_der.clone()
    }
    /// RFC 2253.
    #[wasm_bindgen(getter, js_name = issuerName)]
    pub fn issuer_name(&self) -> String {
        self.0.issuer_name.clone()
    }
    /// Decimal.
    #[wasm_bindgen(getter, js_name = serialNumber)]
    pub fn serial_number(&self) -> String {
        self.0.serial_number.clone()
    }
    /// Unix seconds.
    #[wasm_bindgen(getter, js_name = notBefore)]
    pub fn not_before(&self) -> f64 {
        self.0.not_before as f64
    }
    /// Unix seconds.
    #[wasm_bindgen(getter, js_name = notAfter)]
    pub fn not_after(&self) -> f64 {
        self.0.not_after as f64
    }
}

/// Opens a p12 and returns the identity that signs, valid at `nowUnixSeconds`.
/// Throws when the password is wrong, no key/certificate pair can sign, or the
/// certificate is outside its validity period.
#[wasm_bindgen(js_name = readP12)]
pub fn read_p12(
    p12: &[u8],
    password: &str,
    #[wasm_bindgen(js_name = nowUnixSeconds)] now_unix_seconds: f64,
) -> Result<P12Identity, JsError> {
    p12::read(p12, password, now_unix_seconds as i64)
        .map(P12Identity)
        .map_err(error)
}

/// A factura built and digested, waiting for its RSA signature.
#[wasm_bindgen]
pub struct PreparedFactura {
    prepared: xades::Prepared,
    clave_acceso: String,
    numero: String,
    algorithm: &'static str,
}

#[wasm_bindgen]
impl PreparedFactura {
    #[wasm_bindgen(getter, js_name = claveAcceso)]
    pub fn clave_acceso(&self) -> String {
        self.clave_acceso.clone()
    }
    /// `001-001-000000123`.
    #[wasm_bindgen(getter)]
    pub fn numero(&self) -> String {
        self.numero.clone()
    }
    /// The WebCrypto hash to sign with: `"SHA-1"` or `"SHA-256"`.
    #[wasm_bindgen(getter)]
    pub fn hash(&self) -> String {
        self.algorithm.to_owned()
    }
    /// The bytes to sign with RSASSA-PKCS1-v1_5 and `hash`.
    #[wasm_bindgen(getter, js_name = signedInfo)]
    pub fn signed_info(&self) -> Vec<u8> {
        self.prepared.signed_info().to_vec()
    }
    /// Checks `signature` against the certificate and returns the signed
    /// factura. Send exactly this string: reformatting it breaks the signature.
    pub fn finish(self, signature: &[u8]) -> Result<String, JsError> {
        self.prepared.finish(signature).map_err(error)
    }
}

/// Builds a factura from `input` (JSON, see `FacturaInput`) and prepares its
/// XAdES-BES signature. `signingTime` is `YYYY-MM-DDTHH:MM:SS±HH:MM`; `hash` is
/// `"SHA-1"` (what the SRI's own signer uses) or `"SHA-256"`.
#[wasm_bindgen(js_name = prepareFactura)]
pub fn prepare_factura(
    input: &str,
    identity: &P12Identity,
    #[wasm_bindgen(js_name = signingTime)] signing_time: &str,
    hash: &str,
) -> Result<PreparedFactura, JsError> {
    let (algorithm, name) = match hash {
        "SHA-1" => (xades::HashAlgorithm::Sha1, "SHA-1"),
        "SHA-256" => (xades::HashAlgorithm::Sha256, "SHA-256"),
        _ => return Err(JsError::new("hash must be \"SHA-1\" or \"SHA-256\"")),
    };
    let factura = factura::from_json(input).map_err(error)?;
    let built = factura::build(&factura).map_err(error)?;
    // Unique within the document, and stable for the same factura.
    let id = format!("{:09}", factura.secuencial);
    let options = xades::Options {
        algorithm,
        signing_time,
        id: &id,
    };
    let prepared = xades::prepare(built.documento, &identity.0, &options).map_err(error)?;
    Ok(PreparedFactura {
        prepared,
        clave_acceso: built.clave_acceso,
        numero: built.numero,
        algorithm: name,
    })
}

fn error(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

#[wasm_bindgen(typescript_custom_section)]
const FACTURA_INPUT: &str = r#"
/** What `prepareFactura` reads, as JSON. Money in integer cents; unknown fields are errors. */
export interface FacturaInput {
  ambiente: 1 | 2;
  establecimiento: number;
  puntoEmision: number;
  secuencial: number;
  /** 8 digits; derive it from the document so a resend keeps its clave de acceso. */
  codigoNumerico: number;
  /** YYYY-MM-DD, Ecuador day. */
  fechaEmision: string;
  emisor: {
    ruc: string;
    razonSocial: string;
    nombreComercial?: string | null;
    dirMatriz: string;
    dirEstablecimiento?: string | null;
    obligadoContabilidad: boolean;
    contribuyenteEspecial?: string | null;
    agenteRetencion?: string | null;
    contribuyenteRimpe?: string | null;
  };
  comprador: {
    /** Cédula (10 digits), RUC (13) or "9999999999999" (consumidor final). */
    identificacion: string;
    razonSocial: string;
    direccion?: string | null;
  };
  detalles: { codigoPrincipal: string; descripcion: string; cantidad: number; subtotalCents: number }[];
  /** 0, 5, 12, 14 or 15. */
  ivaPorcentaje: number;
  subtotalCents: number;
  ivaCents: number;
  totalCents: number;
  /** formaPago: SRI table 24, e.g. "19" credit card, "20" other through the financial system. */
  pagos: { formaPago: string; totalCents: number }[];
  infoAdicional?: { nombre: string; valor: string }[] | null;
}
"#;

// --- SRI web services -------------------------------------------------------
//
// Responses come back as plain objects (built as JSON, read by the host's own
// JSON.parse), so they can cross Queues, Workflows steps and postMessage.

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = JSON, js_name = parse)]
    fn json_parse(json: &str) -> JsValue;
}

/// A JSON object written key by key.
struct Obj(String);

impl Obj {
    fn new() -> Self {
        Self("{".into())
    }
    fn key(&mut self, key: &str) {
        if self.0.len() > 1 {
            self.0.push(',');
        }
        write_str(&mut self.0, key);
        self.0.push(':');
    }
    fn str(mut self, key: &str, value: &str) -> Self {
        self.key(key);
        write_str(&mut self.0, value);
        self
    }
    fn opt(mut self, key: &str, value: Option<&str>) -> Self {
        self.key(key);
        match value {
            Some(v) => write_str(&mut self.0, v),
            None => self.0.push_str("null"),
        }
        self
    }
    fn mensajes(mut self, mensajes: &[Mensaje]) -> Self {
        self.key("mensajes");
        self.0.push('[');
        for (i, m) in mensajes.iter().enumerate() {
            if i > 0 {
                self.0.push(',');
            }
            let m = Obj::new()
                .str("identificador", &m.identificador)
                .str("mensaje", &m.mensaje)
                .opt("informacionAdicional", m.informacion_adicional.as_deref())
                .str("tipo", &m.tipo);
            self.0.push_str(&m.finish());
        }
        self.0.push(']');
        self
    }
    fn finish(mut self) -> String {
        self.0.push('}');
        self.0
    }
    fn into_js(self) -> JsValue {
        json_parse(&self.finish())
    }
}

/// The recepción and autorización URLs for `ambiente` 1 (pruebas, celcer) or
/// 2 (producción, cel).
#[wasm_bindgen(js_name = sriEndpoints, unchecked_return_type = "SriEndpoints")]
pub fn sri_endpoints(ambiente: u8) -> Result<JsValue, JsError> {
    let e = sri::endpoints(Ambiente::from_codigo(ambiente).ok_or(js(ClaveError::Ambiente))?);
    Ok(Obj::new()
        .str("recepcion", e.recepcion)
        .str("autorizacion", e.autorizacion)
        .into_js())
}

/// The SOAP body for recepción (`validarComprobante`). Pass the string `finish`
/// returned, unchanged. POST it with `Content-Type: text/xml; charset=utf-8`.
#[wasm_bindgen(js_name = recepcionRequest)]
pub fn recepcion_request(#[wasm_bindgen(js_name = signedXml)] signed_xml: &str) -> String {
    sri::recepcion_request(signed_xml)
}

/// The SOAP body for autorización (`autorizacionComprobante`). Throws on an
/// invalid clave de acceso.
#[wasm_bindgen(js_name = autorizacionRequest)]
pub fn autorizacion_request(
    #[wasm_bindgen(js_name = claveAcceso)] clave_acceso: &str,
) -> Result<String, JsError> {
    sri::autorizacion_request(clave_acceso).map_err(error)
}

/// Reads a recepción response body. Throws on a SOAP fault or anything that is
/// not a recepción response (an HTML error page, a truncated body).
#[wasm_bindgen(js_name = parseRecepcion, unchecked_return_type = "RespuestaRecepcion")]
pub fn parse_recepcion(
    #[wasm_bindgen(js_name = responseXml)] response_xml: &str,
) -> Result<JsValue, JsError> {
    let r = sri::parse_recepcion(response_xml).map_err(error)?;
    Ok(Obj::new()
        .str("accion", r.accion.as_str())
        .str("estado", &r.estado)
        .mensajes(&r.mensajes)
        .into_js())
}

/// Reads an autorización response body and checks it is about `claveAcceso`.
/// Throws like `parseRecepcion`.
#[wasm_bindgen(js_name = parseAutorizacion, unchecked_return_type = "RespuestaAutorizacion")]
pub fn parse_autorizacion(
    #[wasm_bindgen(js_name = responseXml)] response_xml: &str,
    #[wasm_bindgen(js_name = claveAcceso)] clave_acceso: &str,
) -> Result<JsValue, JsError> {
    let a = sri::parse_autorizacion(response_xml, clave_acceso).map_err(error)?;
    Ok(Obj::new()
        .str("accion", a.accion.as_str())
        .opt("estado", a.estado.as_deref())
        .opt("numeroAutorizacion", a.numero_autorizacion.as_deref())
        .opt("fechaAutorizacion", a.fecha_autorizacion.as_deref())
        .opt("ambiente", a.ambiente.as_deref())
        .opt("comprobante", a.comprobante.as_deref())
        .mensajes(&a.mensajes)
        .into_js())
}

#[wasm_bindgen(typescript_custom_section)]
const SRI_TYPES: &str = r#"
export interface SriEndpoints {
  recepcion: string;
  autorizacion: string;
}

/** One SRI message; `identificador` is the code in the ficha técnica's §10 tables. */
export interface MensajeSri {
  identificador: string;
  mensaje: string;
  informacionAdicional: string | null;
  /** "ERROR", "ADVERTENCIA" or "INFORMATIVO". */
  tipo: string;
}

/**
 * What the response calls for:
 * - "consultar": the SRI has it; query autorización after a wait (it answers within 24 h).
 * - "reenviar": SRI internal error (50); send the same XML again later.
 * - "corregir": rejected; fix the cause and resend with the same clave de acceso. Read `mensajes`.
 * - "listo": authorized; store `comprobante`, `numeroAutorizacion` and `fechaAutorizacion`.
 */
export type AccionSri = "consultar" | "reenviar" | "corregir" | "listo";

export interface RespuestaRecepcion {
  accion: Exclude<AccionSri, "listo">;
  /** "RECIBIDA" or "DEVUELTA". */
  estado: string;
  mensajes: MensajeSri[];
}

export interface RespuestaAutorizacion {
  accion: Exclude<AccionSri, "reenviar">;
  /** "AUTORIZADO", "NO AUTORIZADO", …; null while the SRI has no result. */
  estado: string | null;
  numeroAutorizacion: string | null;
  fechaAutorizacion: string | null;
  /** "PRUEBAS" or "PRODUCCIÓN". */
  ambiente: string | null;
  /** The comprobante as the SRI holds it. */
  comprobante: string | null;
  mensajes: MensajeSri[];
}
"#;
