//! The SRI's two SOAP web services, as described in the ficha técnica
//! (comprobantes electrónicos, esquema offline, v2.32, §5 and §7):
//!
//! 1. Recepción, `validarComprobante`: takes the signed XML and answers
//!    `RECIBIDA` or `DEVUELTA` with messages.
//! 2. Autorización, `autorizacionComprobante`: queried by clave de acceso some
//!    seconds later (§7.4); answers with the authorization, or nothing yet.
//!
//! This module builds the request bodies and reads the responses. The caller
//! POSTs them (`Content-Type: text/xml; charset=utf-8`) to [`endpoints`] and
//! schedules retries; [`Accion`] says what the response calls for.

use core::fmt;

use crate::base64;
use crate::clave::{Ambiente, ClaveAcceso, ClaveError};
use crate::xml_reader::{self, Node, XmlError};

pub struct Endpoints {
    pub recepcion: &'static str,
    pub autorizacion: &'static str,
}

/// §7.2. The `?wsdl` suffix in the ficha is for fetching the WSDL; requests go
/// to the bare URL.
pub fn endpoints(ambiente: Ambiente) -> Endpoints {
    match ambiente {
        Ambiente::Pruebas => Endpoints {
            recepcion: "https://celcer.sri.gob.ec/comprobantes-electronicos-ws/RecepcionComprobantesOffline",
            autorizacion: "https://celcer.sri.gob.ec/comprobantes-electronicos-ws/AutorizacionComprobantesOffline",
        },
        Ambiente::Produccion => Endpoints {
            recepcion: "https://cel.sri.gob.ec/comprobantes-electronicos-ws/RecepcionComprobantesOffline",
            autorizacion: "https://cel.sri.gob.ec/comprobantes-electronicos-ws/AutorizacionComprobantesOffline",
        },
    }
}

const SOAP_ENV: &str = "http://schemas.xmlsoap.org/soap/envelope/";

/// The `validarComprobante` request. `signed` is sent byte for byte (base64,
/// as the `byte[] xml` parameter), so pass exactly what signing returned.
pub fn recepcion_request(signed: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <soapenv:Envelope xmlns:soapenv=\"{SOAP_ENV}\" xmlns:ec=\"http://ec.gob.sri.ws.recepcion\">\
         <soapenv:Header/><soapenv:Body><ec:validarComprobante><xml>{}</xml>\
         </ec:validarComprobante></soapenv:Body></soapenv:Envelope>",
        base64::encode(signed)
    )
}

/// The `autorizacionComprobante` request. Checks the clave first: a malformed
/// one only earns error 80 from the SRI.
pub fn autorizacion_request(clave_acceso: &str) -> Result<String, SriError> {
    ClaveAcceso::parse(clave_acceso).map_err(SriError::ClaveAcceso)?;
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <soapenv:Envelope xmlns:soapenv=\"{SOAP_ENV}\" xmlns:ec=\"http://ec.gob.sri.ws.autorizacion\">\
         <soapenv:Header/><soapenv:Body><ec:autorizacionComprobante>\
         <claveAccesoComprobante>{clave_acceso}</claveAccesoComprobante>\
         </ec:autorizacionComprobante></soapenv:Body></soapenv:Envelope>"
    ))
}

/// One entry of `mensajes`. `identificador` is the code in the ficha's §10
/// tables; `tipo` is `ERROR`, `ADVERTENCIA` or `INFORMATIVO`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mensaje {
    pub identificador: String,
    pub mensaje: String,
    pub informacion_adicional: Option<String>,
    pub tipo: String,
}

/// What to do next with the comprobante.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accion {
    /// The SRI has it: query autorización (again) after a wait. It answers
    /// within 24 hours of `RECIBIDA` (§7.5).
    Consultar,
    /// The SRI failed internally (error 50): send the same XML again later.
    Reenviar,
    /// Rejected. Fix the cause and send again with the same clave de acceso
    /// and secuencial (§5.10). Some causes are not in the document (RUC
    /// clausurado, establecimiento cerrado, …): read `mensajes`.
    Corregir,
    /// Authorized: store the response's comprobante and date.
    Listo,
}

impl Accion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Consultar => "consultar",
            Self::Reenviar => "reenviar",
            Self::Corregir => "corregir",
            Self::Listo => "listo",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recepcion {
    /// `RECIBIDA` or `DEVUELTA`.
    pub estado: String,
    pub mensajes: Vec<Mensaje>,
    pub accion: Accion,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Autorizacion {
    /// `AUTORIZADO`, `NO AUTORIZADO`, … `None` when the SRI has no result yet.
    pub estado: Option<String>,
    pub numero_autorizacion: Option<String>,
    pub fecha_autorizacion: Option<String>,
    /// `PRUEBAS` or `PRODUCCIÓN`.
    pub ambiente: Option<String>,
    /// The comprobante as the SRI holds it, byte for byte.
    pub comprobante: Option<String>,
    pub mensajes: Vec<Mensaje>,
    pub accion: Accion,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SriError {
    Xml(XmlError),
    /// A SOAP fault: the request itself was not understood.
    Fault {
        code: String,
        message: String,
    },
    /// Well-formed XML, but not the expected response.
    Unexpected(&'static str),
    ClaveAcceso(ClaveError),
    /// The autorización response is about another comprobante.
    OtraClave {
        consultada: String,
    },
}

impl fmt::Display for SriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xml(e) => write!(f, "unreadable SRI response: {e}"),
            Self::Fault { code, message } => write!(f, "SOAP fault {code}: {message}"),
            Self::Unexpected(what) => write!(f, "unexpected SRI response: {what}"),
            Self::ClaveAcceso(e) => write!(f, "invalid clave de acceso: {e}"),
            Self::OtraClave { consultada } => {
                write!(
                    f,
                    "the response is for another clave de acceso ({consultada})"
                )
            }
        }
    }
}

impl std::error::Error for SriError {}

/// The response element inside `Envelope/Body`, or the fault there.
fn response<'a>(envelope: &'a Node, name: &str) -> Result<&'a Node, SriError> {
    if envelope.name != "Envelope" {
        return Err(SriError::Unexpected("not a SOAP envelope"));
    }
    let body = envelope
        .child("Body")
        .ok_or(SriError::Unexpected("no SOAP body"))?;
    if let Some(fault) = body.child("Fault") {
        return Err(SriError::Fault {
            code: fault.child_value("faultcode").unwrap_or("").to_owned(),
            message: fault.child_value("faultstring").unwrap_or("").to_owned(),
        });
    }
    body.find(name)
        .ok_or(SriError::Unexpected("no response element"))
}

fn mensajes(parent: &Node) -> Result<Vec<Mensaje>, SriError> {
    let Some(list) = parent.child("mensajes") else {
        return Ok(Vec::new());
    };
    list.children_named("mensaje")
        .map(|m| {
            let field = |name| m.child_value(name).map(str::to_owned);
            Ok(Mensaje {
                identificador: field("identificador")
                    .ok_or(SriError::Unexpected("mensaje without identificador"))?,
                mensaje: field("mensaje").unwrap_or_default(),
                informacion_adicional: field("informacionAdicional"),
                tipo: field("tipo").unwrap_or_default(),
            })
        })
        .collect()
}

/// Error codes that mean the SRI already holds this clave (§10): 43 clave
/// registrada (a devuelta is not stored, so it was received before), and 70 en
/// procesamiento, which must not be resent (note 2).
const YA_RECIBIDA: [&str; 2] = ["43", "70"];
/// Error 50, error interno general.
const ERROR_INTERNO: &str = "50";

pub fn parse_recepcion(response_xml: &str) -> Result<Recepcion, SriError> {
    let envelope = xml_reader::parse(response_xml).map_err(SriError::Xml)?;
    let respuesta = response(&envelope, "RespuestaRecepcionComprobante")?;
    let estado = respuesta
        .child_value("estado")
        .ok_or(SriError::Unexpected("no estado"))?
        .to_owned();
    let mut all = Vec::new();
    if let Some(comprobantes) = respuesta.child("comprobantes") {
        for c in comprobantes.children_named("comprobante") {
            all.extend(mensajes(c)?);
        }
    }
    let has = |codes: &[&str]| {
        all.iter()
            .any(|m| codes.contains(&m.identificador.as_str()))
    };
    let accion = match estado.as_str() {
        "RECIBIDA" => Accion::Consultar,
        "DEVUELTA" if has(&YA_RECIBIDA) => Accion::Consultar,
        "DEVUELTA" if !all.is_empty() && all.iter().all(|m| m.identificador == ERROR_INTERNO) => {
            Accion::Reenviar
        }
        _ => Accion::Corregir,
    };
    Ok(Recepcion {
        estado,
        mensajes: all,
        accion,
    })
}

/// Reads an autorización response and checks it is about `clave_acceso`.
pub fn parse_autorizacion(
    response_xml: &str,
    clave_acceso: &str,
) -> Result<Autorizacion, SriError> {
    let envelope = xml_reader::parse(response_xml).map_err(SriError::Xml)?;
    let respuesta = response(&envelope, "RespuestaAutorizacionComprobante")?;
    let consultada = respuesta.child_value("claveAccesoConsultada").unwrap_or("");
    if consultada != clave_acceso {
        return Err(SriError::OtraClave {
            consultada: consultada.to_owned(),
        });
    }
    let autorizaciones: Vec<&Node> = respuesta
        .child("autorizaciones")
        .map(|a| a.children_named("autorizacion").collect())
        .unwrap_or_default();
    // An authorization wins; otherwise the SRI keeps only the last state (§5.11).
    let Some(a) = autorizaciones
        .iter()
        .find(|a| a.child_value("estado") == Some("AUTORIZADO"))
        .or(autorizaciones.last())
    else {
        return Ok(Autorizacion {
            estado: None,
            numero_autorizacion: None,
            fecha_autorizacion: None,
            ambiente: None,
            comprobante: None,
            mensajes: Vec::new(),
            accion: Accion::Consultar,
        });
    };
    let field = |name| a.child_value(name).map(str::to_owned);
    let estado = field("estado").ok_or(SriError::Unexpected("autorizacion without estado"))?;
    let accion = match estado.as_str() {
        "AUTORIZADO" => Accion::Listo,
        // Table 6 calls it "en procesamiento" (PPR); both spellings are seen.
        "EN PROCESO" | "EN PROCESAMIENTO" | "PPR" => Accion::Consultar,
        _ => Accion::Corregir,
    };
    Ok(Autorizacion {
        numero_autorizacion: field("numeroAutorizacion"),
        fecha_autorizacion: field("fechaAutorizacion"),
        ambiente: field("ambiente"),
        comprobante: field("comprobante"),
        mensajes: mensajes(a)?,
        estado: Some(estado),
        accion,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLAVE: &str = "2110202601179214673900110010010000001231234567818";

    #[test]
    fn builds_the_recepcion_request() {
        let signed = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><factura id=\"comprobante\">Peñafiel &amp; más</factura>";
        let body = recepcion_request(signed);
        let envelope = xml_reader::parse(&body).unwrap();
        let xml = envelope
            .find("validarComprobante")
            .unwrap()
            .child("xml")
            .unwrap();
        assert_eq!(base64::decode(xml.value()).unwrap(), signed.as_bytes());
        assert!(body.contains("xmlns:ec=\"http://ec.gob.sri.ws.recepcion\""));
    }

    #[test]
    fn builds_the_autorizacion_request() {
        let body = autorizacion_request(CLAVE).unwrap();
        let envelope = xml_reader::parse(&body).unwrap();
        let op = envelope.find("autorizacionComprobante").unwrap();
        assert_eq!(op.child_value("claveAccesoComprobante"), Some(CLAVE));
        assert!(body.contains("xmlns:ec=\"http://ec.gob.sri.ws.autorizacion\""));
        let wrong = format!("{}0", &CLAVE[..48]);
        assert!(matches!(
            autorizacion_request(&wrong),
            Err(SriError::ClaveAcceso(_))
        ));
    }

    #[test]
    fn endpoints_per_ambiente() {
        assert!(
            endpoints(Ambiente::Pruebas)
                .recepcion
                .starts_with("https://celcer.sri.gob.ec/")
        );
        assert!(
            endpoints(Ambiente::Produccion)
                .autorizacion
                .starts_with("https://cel.sri.gob.ec/")
        );
    }

    // The samples below are the ficha técnica's own (v2.32, §7.2), verbatim
    // apart from the elided comprobantes.

    #[test]
    fn reads_recibida() {
        let r = parse_recepcion(
            r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <ns2:validarComprobanteResponse xmlns:ns2="http://ec.gob.sri.ws.recepcion">
      <RespuestaRecepcionComprobante>
        <estado>RECIBIDA</estado>
        <comprobantes/>
      </RespuestaRecepcionComprobante>
    </ns2:validarComprobanteResponse>
  </soap:Body>
</soap:Envelope>"#,
        )
        .unwrap();
        assert_eq!(
            r,
            Recepcion {
                estado: "RECIBIDA".into(),
                mensajes: vec![],
                accion: Accion::Consultar
            }
        );
    }

    fn devuelta(codigo: &str) -> String {
        format!(
            r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
<soap:Body>
<ns2:validarComprobanteResponse xmlns:ns2="http://ec.gob.sri.ws.recepcion">
<RespuestaRecepcionComprobante>
<estado>DEVUELTA</estado>
<comprobantes>
<comprobante>
<claveAcceso>1702201205176001321000110010030001000011234567816</claveAcceso>
<mensajes>
<mensaje>
<identificador>{codigo}</identificador>
<mensaje>DOCUMENTO INVÁLIDO</mensaje>
<informacionAdicional>Se encontró el siguiente error en la estructura del comprobante: cvc-
complex-type.2.4.a: Invalid content was found starting with element 'totalSinImpuestos'. One
of '{{fechaEmisionDocSustento}}' is expected.</informacionAdicional>
<tipo>ERROR</tipo>
</mensaje>
</mensajes>
</comprobante>
</comprobantes>
</RespuestaRecepcionComprobante>
</ns2:validarComprobanteResponse>
</soap:Body>
</soap:Envelope>"#
        )
    }

    #[test]
    fn reads_devuelta() {
        let r = parse_recepcion(&devuelta("35")).unwrap();
        assert_eq!(r.estado, "DEVUELTA");
        assert_eq!(r.accion, Accion::Corregir);
        assert_eq!(r.mensajes.len(), 1);
        let m = &r.mensajes[0];
        assert_eq!(
            (
                m.identificador.as_str(),
                m.mensaje.as_str(),
                m.tipo.as_str()
            ),
            ("35", "DOCUMENTO INVÁLIDO", "ERROR")
        );
        assert!(
            m.informacion_adicional
                .as_deref()
                .unwrap()
                .ends_with("'{fechaEmisionDocSustento}' is expected.")
        );
    }

    #[test]
    fn devuelta_codes_decide_the_next_step() {
        for (codigo, accion) in [
            ("43", Accion::Consultar), // clave registrada: it was received before
            ("70", Accion::Consultar), // en procesamiento: never resend
            ("50", Accion::Reenviar),  // error interno general
            ("45", Accion::Corregir),  // secuencial registrado under another clave
            ("39", Accion::Corregir),
        ] {
            assert_eq!(
                parse_recepcion(&devuelta(codigo)).unwrap().accion,
                accion,
                "{codigo}"
            );
        }
    }

    /// The ficha's "comprobante autorizado" sample, one `<autorizacion>` per estado.
    fn respuesta(clave: &str, estados: &[&str]) -> String {
        let autorizaciones: String = estados
            .iter()
            .map(|estado| {
                format!(
                    r#"
         <autorizacion>
           <estado>{estado}</estado>
           <numeroAutorizacion>
              {clave}
           </numeroAutorizacion>
           <fechaAutorizacion>2012-03-05T16:57:34.997-05:00</fechaAutorizacion>
           <ambiente>PRUEBAS</ambiente>
           <comprobante><![CDATA[<?xml version="1.0" encoding="UTF-8"?>
                 <factura id="comprobante" version="1.0.0">
                     <!-- FACTURA FIRMADA DIGITALMENTE, VER ANEXO 3 -->
                 </factura>]]>
           </comprobante>
           <mensajes>
             <mensaje>
               <identificador>60</identificador>
               <mensaje>ESTE PROCESO FUE REALIZADO EN EL AMBIENTE DE
                   PRUEBAS
               </mensaje>
               <tipo>ADVERTENCIA</tipo>
             </mensaje>
           </mensajes>
         </autorizacion>"#
                )
            })
            .collect();
        format!(
            r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <ns2:autorizacionComprobanteResponse
xmlns:ns2="http://ec.gob.sri.ws.autorizacion">
     <RespuestaAutorizacionComprobante>
       <claveAccesoConsultada>
          {clave}
       </claveAccesoConsultada>
       <numeroComprobantes>{}</numeroComprobantes>
       <autorizaciones>{autorizaciones}
       </autorizaciones>
     </RespuestaAutorizacionComprobante>
   </ns2:autorizacionComprobanteResponse>
  </soap:Body>
</soap:Envelope>"#,
            estados.len()
        )
    }

    fn autorizacion(clave: &str, estado: &str) -> String {
        respuesta(clave, &[estado])
    }

    #[test]
    fn reads_autorizado() {
        let a = parse_autorizacion(&autorizacion(CLAVE, "AUTORIZADO"), CLAVE).unwrap();
        assert_eq!(a.accion, Accion::Listo);
        assert_eq!(a.estado.as_deref(), Some("AUTORIZADO"));
        assert_eq!(a.numero_autorizacion.as_deref(), Some(CLAVE));
        assert_eq!(
            a.fecha_autorizacion.as_deref(),
            Some("2012-03-05T16:57:34.997-05:00")
        );
        assert_eq!(a.ambiente.as_deref(), Some("PRUEBAS"));
        let comprobante = a.comprobante.unwrap();
        assert!(comprobante.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(comprobante.ends_with("</factura>"));
        assert_eq!(a.mensajes[0].identificador, "60");
        assert_eq!(a.mensajes[0].tipo, "ADVERTENCIA");
    }

    #[test]
    fn reads_an_escaped_comprobante_too() {
        let xml = autorizacion(CLAVE, "AUTORIZADO").replace(
            r#"<![CDATA[<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"&lt;?xml version="1.0" encoding="UTF-8"?&gt;<![CDATA["#,
        );
        let comprobante = parse_autorizacion(&xml, CLAVE)
            .unwrap()
            .comprobante
            .unwrap();
        assert!(comprobante.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    }

    #[test]
    fn rejected_states_need_a_fix() {
        // The ficha's own "no autorizado" sample says RECHAZADO.
        for estado in ["NO AUTORIZADO", "RECHAZADO"] {
            let a = parse_autorizacion(&autorizacion(CLAVE, estado), CLAVE).unwrap();
            assert_eq!(a.accion, Accion::Corregir, "{estado}");
        }
        let a = parse_autorizacion(&autorizacion(CLAVE, "EN PROCESO"), CLAVE).unwrap();
        assert_eq!(a.accion, Accion::Consultar);
    }

    #[test]
    fn nothing_yet_means_ask_again() {
        let a = parse_autorizacion(&respuesta(CLAVE, &[]), CLAVE).unwrap();
        assert_eq!((a.estado, a.accion), (None, Accion::Consultar));
    }

    #[test]
    fn an_authorization_wins_over_earlier_rejections() {
        let both = respuesta(CLAVE, &["NO AUTORIZADO", "AUTORIZADO"]);
        assert_eq!(
            parse_autorizacion(&both, CLAVE).unwrap().accion,
            Accion::Listo
        );
        // Otherwise the last state counts (§5.11).
        let two = respuesta(CLAVE, &["EN PROCESO", "NO AUTORIZADO"]);
        assert_eq!(
            parse_autorizacion(&two, CLAVE).unwrap().accion,
            Accion::Corregir
        );
    }

    #[test]
    fn refuses_a_response_for_another_clave() {
        let other = "0503201201176001321000110010030009900641234567814";
        assert_eq!(
            parse_autorizacion(&autorizacion(other, "AUTORIZADO"), CLAVE),
            Err(SriError::OtraClave {
                consultada: other.into()
            })
        );
    }

    #[test]
    fn reports_soap_faults_and_foreign_xml() {
        let fault = r#"<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body>
<S:Fault><faultcode>S:Client</faultcode><faultstring>Cannot find dispatch method</faultstring></S:Fault>
</S:Body></S:Envelope>"#;
        assert_eq!(
            parse_recepcion(fault),
            Err(SriError::Fault {
                code: "S:Client".into(),
                message: "Cannot find dispatch method".into()
            })
        );
        assert_eq!(
            parse_recepcion("<html><body>502 Bad Gateway</body></html>"),
            Err(SriError::Unexpected("not a SOAP envelope"))
        );
        assert!(matches!(
            parse_recepcion("Service Unavailable"),
            Err(SriError::Xml(_))
        ));
        // A recepción response is not an autorización one.
        assert_eq!(
            parse_autorizacion(&devuelta("35"), CLAVE),
            Err(SriError::Unexpected("no response element"))
        );
    }
}
