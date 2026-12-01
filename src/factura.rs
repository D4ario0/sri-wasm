//! Factura (codDoc 01), version 1.1.0, built as a canonical XML tree ready for
//! `xades::prepare`.
//!
//! Element order follows the SRI's schema as the reference implementations
//! write it (go_ec_sri_invoice_signer's SRI test template, open-api-facturacion-sri's
//! builder; see THIRD_PARTY.md). Version 1.1.0 allows six decimals in
//! `precioUnitario`, which a per-ticket commission split needs.
//!
//! Money is integer cents. Totals come from the caller, already computed (the
//! `InvoiceIssuer` port: issuers format, never recompute); this module checks
//! they add up and refuses them if not. Per-line IVA, which the caller does not
//! give, is the invoice IVA split across lines by largest remainder, so the
//! lines sum to the invoice total exactly.

use core::fmt;

use crate::clave::{Ambiente, ClaveAcceso, ClaveError, Fecha, TipoComprobante};
use crate::json::{self, Fields, JsonError};
use crate::xml::Element;

pub const VERSION: &str = "1.1.0";
/// Identificación the SRI reserves for "consumidor final".
pub const CONSUMIDOR_FINAL: &str = "9999999999999";
/// `codigo` of IVA among SRI taxes.
const IVA: &str = "2";
const MAX_CAMPOS_ADICIONALES: usize = 15;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Emisor {
    pub ruc: String,
    pub razon_social: String,
    pub nombre_comercial: Option<String>,
    pub dir_matriz: String,
    pub dir_establecimiento: Option<String>,
    pub obligado_contabilidad: bool,
    /// Resolution number, when the SRI designated the issuer.
    pub contribuyente_especial: Option<String>,
    /// Resolution number, when the issuer is a withholding agent.
    pub agente_retencion: Option<String>,
    /// The RIMPE legend, e.g. "CONTRIBUYENTE RÉGIMEN RIMPE".
    pub contribuyente_rimpe: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comprador {
    /// Cédula (10 digits), RUC (13) or [`CONSUMIDOR_FINAL`]. Checksums are the
    /// caller's job; only the shape is checked here, to pick the SRI type code.
    pub identificacion: String,
    pub razon_social: String,
    pub direccion: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detalle {
    pub codigo_principal: String,
    pub descripcion: String,
    pub cantidad: u32,
    /// The whole line before IVA.
    pub subtotal_cents: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pago {
    /// SRI table 24: `01` cash, `16` debit card, `19` credit card, `20` other
    /// through the financial system, …
    pub forma_pago: String,
    pub total_cents: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampoAdicional {
    pub nombre: String,
    pub valor: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Factura {
    pub ambiente: Ambiente,
    pub establecimiento: u16,
    pub punto_emision: u16,
    pub secuencial: u32,
    /// 8 digits for the clave de acceso; derive it from the document so a
    /// resend keeps its clave.
    pub codigo_numerico: u32,
    pub fecha_emision: Fecha,
    pub emisor: Emisor,
    pub comprador: Comprador,
    pub detalles: Vec<Detalle>,
    /// One rate for the whole invoice, in percent: 0, 5, 12, 14 or 15.
    pub iva_porcentaje: u8,
    pub subtotal_cents: u64,
    pub iva_cents: u64,
    pub total_cents: u64,
    pub pagos: Vec<Pago>,
    pub info_adicional: Vec<CampoAdicional>,
}

/// A factura ready to sign.
#[derive(Clone, Debug)]
pub struct Built {
    pub documento: Element,
    pub clave_acceso: String,
    /// `001-001-000000123`.
    pub numero: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FacturaError {
    Clave(ClaveError),
    /// A text field is empty or longer than the schema allows; names the field.
    Campo(&'static str),
    Identificacion,
    SinDetalles,
    Cantidad,
    IvaPorcentaje,
    Subtotal {
        lineas: u64,
        declarado: u64,
    },
    Iva {
        esperado: u64,
        declarado: u64,
    },
    Total {
        esperado: u64,
        declarado: u64,
    },
    SinPagos,
    FormaPago(String),
    Pagos {
        pagos: u64,
        total: u64,
    },
    DemasiadosCamposAdicionales,
}

impl fmt::Display for FacturaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clave(e) => write!(f, "{e}"),
            Self::Campo(name) => write!(f, "{name} is empty or too long"),
            Self::Identificacion => f.write_str(
                "identificación must be a cédula (10 digits), a RUC (13) or consumidor final",
            ),
            Self::SinDetalles => f.write_str("a factura needs at least one detalle"),
            Self::Cantidad => f.write_str("cantidad must be at least 1"),
            Self::IvaPorcentaje => f.write_str("IVA rate must be 0, 5, 12, 14 or 15"),
            Self::Subtotal { lineas, declarado } => {
                write!(
                    f,
                    "subtotal {declarado} does not match the lines' sum {lineas} (cents)"
                )
            }
            Self::Iva {
                esperado,
                declarado,
            } => {
                write!(
                    f,
                    "IVA {declarado} does not match the rounded rate × subtotal {esperado} (cents)"
                )
            }
            Self::Total {
                esperado,
                declarado,
            } => {
                write!(
                    f,
                    "total {declarado} does not match subtotal + IVA {esperado} (cents)"
                )
            }
            Self::SinPagos => f.write_str("a factura needs at least one pago"),
            Self::FormaPago(code) => write!(f, "unknown forma de pago {code}"),
            Self::Pagos { pagos, total } => {
                write!(f, "pagos add up to {pagos}, not the total {total} (cents)")
            }
            Self::DemasiadosCamposAdicionales => {
                write!(f, "at most {MAX_CAMPOS_ADICIONALES} campos adicionales")
            }
        }
    }
}

impl std::error::Error for FacturaError {}

impl From<ClaveError> for FacturaError {
    fn from(e: ClaveError) -> Self {
        Self::Clave(e)
    }
}

pub fn build(f: &Factura) -> Result<Built, FacturaError> {
    let e = &f.emisor;
    let c = &f.comprador;
    text("razonSocial", &e.razon_social, 300)?;
    opt_text("nombreComercial", &e.nombre_comercial, 300)?;
    text("dirMatriz", &e.dir_matriz, 300)?;
    opt_text("dirEstablecimiento", &e.dir_establecimiento, 300)?;
    opt_text("contribuyenteEspecial", &e.contribuyente_especial, 13)?;
    opt_text("agenteRetencion", &e.agente_retencion, 8)?;
    opt_text("contribuyenteRimpe", &e.contribuyente_rimpe, 300)?;
    text("razonSocialComprador", &c.razon_social, 300)?;
    opt_text("direccionComprador", &c.direccion, 300)?;
    let tipo_identificacion = tipo_identificacion(&c.identificacion)?;

    if f.detalles.is_empty() {
        return Err(FacturaError::SinDetalles);
    }
    for d in &f.detalles {
        text("codigoPrincipal", &d.codigo_principal, 25)?;
        text("descripcion", &d.descripcion, 300)?;
        if d.cantidad == 0 {
            return Err(FacturaError::Cantidad);
        }
    }
    let codigo_porcentaje = codigo_porcentaje(f.iva_porcentaje)?;
    let lineas: u64 = f.detalles.iter().map(|d| d.subtotal_cents).sum();
    if lineas != f.subtotal_cents {
        return Err(FacturaError::Subtotal {
            lineas,
            declarado: f.subtotal_cents,
        });
    }
    let iva = round_div(f.subtotal_cents * u64::from(f.iva_porcentaje), 100);
    if iva != f.iva_cents {
        return Err(FacturaError::Iva {
            esperado: iva,
            declarado: f.iva_cents,
        });
    }
    if f.subtotal_cents + f.iva_cents != f.total_cents {
        return Err(FacturaError::Total {
            esperado: f.subtotal_cents + f.iva_cents,
            declarado: f.total_cents,
        });
    }
    if f.pagos.is_empty() {
        return Err(FacturaError::SinPagos);
    }
    for p in &f.pagos {
        if !matches!(
            p.forma_pago.as_str(),
            "01" | "15" | "16" | "17" | "18" | "19" | "20" | "21"
        ) {
            return Err(FacturaError::FormaPago(p.forma_pago.clone()));
        }
    }
    let pagos: u64 = f.pagos.iter().map(|p| p.total_cents).sum();
    if pagos != f.total_cents {
        return Err(FacturaError::Pagos {
            pagos,
            total: f.total_cents,
        });
    }
    if f.info_adicional.len() > MAX_CAMPOS_ADICIONALES {
        return Err(FacturaError::DemasiadosCamposAdicionales);
    }
    for campo in &f.info_adicional {
        text("campoAdicional nombre", &campo.nombre, 300)?;
        text("campoAdicional", &campo.valor, 300)?;
    }

    let clave_acceso = ClaveAcceso {
        fecha_emision: f.fecha_emision,
        tipo: TipoComprobante::Factura,
        ruc: e.ruc.clone(),
        ambiente: f.ambiente,
        establecimiento: f.establecimiento,
        punto_emision: f.punto_emision,
        secuencial: f.secuencial,
        codigo_numerico: f.codigo_numerico,
    }
    .generar()?;
    let estab = format!("{:03}", f.establecimiento);
    let pto_emi = format!("{:03}", f.punto_emision);
    let secuencial = format!("{:09}", f.secuencial);
    let numero = format!("{estab}-{pto_emi}-{secuencial}");

    let info_tributaria = Element::new("infoTributaria")
        .child(Element::leaf("ambiente", f.ambiente.codigo().to_string()))
        .child(Element::leaf("tipoEmision", "1"))
        .child(Element::leaf("razonSocial", &e.razon_social))
        .child_opt(
            e.nombre_comercial
                .as_ref()
                .map(|v| Element::leaf("nombreComercial", v)),
        )
        .child(Element::leaf("ruc", &e.ruc))
        .child(Element::leaf("claveAcceso", &clave_acceso))
        .child(Element::leaf("codDoc", TipoComprobante::Factura.codigo()))
        .child(Element::leaf("estab", &estab))
        .child(Element::leaf("ptoEmi", &pto_emi))
        .child(Element::leaf("secuencial", &secuencial))
        .child(Element::leaf("dirMatriz", &e.dir_matriz))
        .child_opt(
            e.agente_retencion
                .as_ref()
                .map(|v| Element::leaf("agenteRetencion", v)),
        )
        .child_opt(
            e.contribuyente_rimpe
                .as_ref()
                .map(|v| Element::leaf("contribuyenteRimpe", v)),
        );

    let fecha = f.fecha_emision;
    let total_impuesto = Element::new("totalImpuesto")
        .child(Element::leaf("codigo", IVA))
        .child(Element::leaf("codigoPorcentaje", codigo_porcentaje))
        .child(Element::leaf("baseImponible", money(f.subtotal_cents)))
        .child(Element::leaf("valor", money(f.iva_cents)));
    let mut pagos = Element::new("pagos");
    for p in &f.pagos {
        pagos.push(
            Element::new("pago")
                .child(Element::leaf("formaPago", &p.forma_pago))
                .child(Element::leaf("total", money(p.total_cents))),
        );
    }
    let info_factura = Element::new("infoFactura")
        .child(Element::leaf(
            "fechaEmision",
            format!("{:02}/{:02}/{:04}", fecha.dia(), fecha.mes(), fecha.anio()),
        ))
        .child_opt(
            e.dir_establecimiento
                .as_ref()
                .map(|v| Element::leaf("dirEstablecimiento", v)),
        )
        .child_opt(
            e.contribuyente_especial
                .as_ref()
                .map(|v| Element::leaf("contribuyenteEspecial", v)),
        )
        .child(Element::leaf(
            "obligadoContabilidad",
            if e.obligado_contabilidad { "SI" } else { "NO" },
        ))
        .child(Element::leaf(
            "tipoIdentificacionComprador",
            tipo_identificacion,
        ))
        .child(Element::leaf("razonSocialComprador", &c.razon_social))
        .child(Element::leaf("identificacionComprador", &c.identificacion))
        .child_opt(
            c.direccion
                .as_ref()
                .map(|v| Element::leaf("direccionComprador", v)),
        )
        .child(Element::leaf("totalSinImpuestos", money(f.subtotal_cents)))
        .child(Element::leaf("totalDescuento", "0.00"))
        .child(Element::new("totalConImpuestos").child(total_impuesto))
        .child(Element::leaf("propina", "0.00"))
        .child(Element::leaf("importeTotal", money(f.total_cents)))
        .child(Element::leaf("moneda", "DOLAR"))
        .child(pagos);

    let line_iva = split_iva(&f.detalles, f.iva_porcentaje, f.iva_cents);
    let mut detalles = Element::new("detalles");
    for (d, iva) in f.detalles.iter().zip(line_iva) {
        detalles.push(
            Element::new("detalle")
                .child(Element::leaf("codigoPrincipal", &d.codigo_principal))
                .child(Element::leaf("descripcion", &d.descripcion))
                .child(Element::leaf("cantidad", format!("{}.00", d.cantidad)))
                .child(Element::leaf(
                    "precioUnitario",
                    unit_price(d.subtotal_cents, d.cantidad),
                ))
                .child(Element::leaf("descuento", "0.00"))
                .child(Element::leaf(
                    "precioTotalSinImpuesto",
                    money(d.subtotal_cents),
                ))
                .child(
                    Element::new("impuestos").child(
                        Element::new("impuesto")
                            .child(Element::leaf("codigo", IVA))
                            .child(Element::leaf("codigoPorcentaje", codigo_porcentaje))
                            .child(Element::leaf("tarifa", f.iva_porcentaje.to_string()))
                            .child(Element::leaf("baseImponible", money(d.subtotal_cents)))
                            .child(Element::leaf("valor", money(iva))),
                    ),
                ),
        );
    }

    let info_adicional = (!f.info_adicional.is_empty()).then(|| {
        let mut info = Element::new("infoAdicional");
        for campo in &f.info_adicional {
            info.push(Element::leaf("campoAdicional", &campo.valor).attr("nombre", &campo.nombre));
        }
        info
    });

    let documento = Element::new("factura")
        .attr("id", "comprobante")
        .attr("version", VERSION)
        .child(info_tributaria)
        .child(info_factura)
        .child(detalles)
        .child_opt(info_adicional);

    Ok(Built {
        documento,
        clave_acceso,
        numero,
    })
}

/// Reads a [`Factura`] from the JSON the TypeScript side sends: the same fields
/// in camelCase, `fechaEmision` as `YYYY-MM-DD`, `ambiente` as 1 or 2, money in
/// integer cents. Unknown fields are errors; optional ones may be absent or null.
pub fn from_json(input: &str) -> Result<Factura, JsonError> {
    let root = json::parse(input)?;
    let mut f = Fields::new(&root, "")?;

    let ambiente = Ambiente::from_codigo(f.uint("ambiente")?)
        .ok_or_else(|| JsonError("ambiente must be 1 (pruebas) or 2 (producción)".into()))?;
    let fecha = f.str("fechaEmision")?;
    let fecha_emision = Fecha::parse_iso(&fecha)
        .map_err(|_| JsonError("fechaEmision must be an existing YYYY-MM-DD day".into()))?;

    let mut e = f.object("emisor")?;
    let emisor = Emisor {
        ruc: e.str("ruc")?,
        razon_social: e.str("razonSocial")?,
        nombre_comercial: e.opt_str("nombreComercial")?,
        dir_matriz: e.str("dirMatriz")?,
        dir_establecimiento: e.opt_str("dirEstablecimiento")?,
        obligado_contabilidad: e.bool("obligadoContabilidad")?,
        contribuyente_especial: e.opt_str("contribuyenteEspecial")?,
        agente_retencion: e.opt_str("agenteRetencion")?,
        contribuyente_rimpe: e.opt_str("contribuyenteRimpe")?,
    };
    e.finish()?;

    let mut c = f.object("comprador")?;
    let comprador = Comprador {
        identificacion: c.str("identificacion")?,
        razon_social: c.str("razonSocial")?,
        direccion: c.opt_str("direccion")?,
    };
    c.finish()?;

    let mut detalles = Vec::new();
    for mut d in f.objects("detalles")? {
        detalles.push(Detalle {
            codigo_principal: d.str("codigoPrincipal")?,
            descripcion: d.str("descripcion")?,
            cantidad: d.uint("cantidad")?,
            subtotal_cents: d.uint("subtotalCents")?,
        });
        d.finish()?;
    }
    let mut pagos = Vec::new();
    for mut p in f.objects("pagos")? {
        pagos.push(Pago {
            forma_pago: p.str("formaPago")?,
            total_cents: p.uint("totalCents")?,
        });
        p.finish()?;
    }
    let mut info_adicional = Vec::new();
    for mut a in f.objects("infoAdicional")? {
        info_adicional.push(CampoAdicional {
            nombre: a.str("nombre")?,
            valor: a.str("valor")?,
        });
        a.finish()?;
    }

    let factura = Factura {
        ambiente,
        establecimiento: f.uint("establecimiento")?,
        punto_emision: f.uint("puntoEmision")?,
        secuencial: f.uint("secuencial")?,
        codigo_numerico: f.uint("codigoNumerico")?,
        fecha_emision,
        emisor,
        comprador,
        detalles,
        iva_porcentaje: f.uint("ivaPorcentaje")?,
        subtotal_cents: f.uint("subtotalCents")?,
        iva_cents: f.uint("ivaCents")?,
        total_cents: f.uint("totalCents")?,
        pagos,
        info_adicional,
    };
    f.finish()?;
    Ok(factura)
}

fn text(name: &'static str, value: &str, max_chars: usize) -> Result<(), FacturaError> {
    let n = value.chars().count();
    if n == 0 || n > max_chars || value.trim().is_empty() {
        return Err(FacturaError::Campo(name));
    }
    Ok(())
}

fn opt_text(
    name: &'static str,
    value: &Option<String>,
    max_chars: usize,
) -> Result<(), FacturaError> {
    value
        .as_deref()
        .map_or(Ok(()), |v| text(name, v, max_chars))
}

fn tipo_identificacion(id: &str) -> Result<&'static str, FacturaError> {
    if !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FacturaError::Identificacion);
    }
    match id.len() {
        13 if id == CONSUMIDOR_FINAL => Ok("07"),
        13 => Ok("04"),
        10 => Ok("05"),
        _ => Err(FacturaError::Identificacion),
    }
}

/// SRI table 17, IVA rates.
fn codigo_porcentaje(rate: u8) -> Result<&'static str, FacturaError> {
    Ok(match rate {
        0 => "0",
        12 => "2",
        14 => "3",
        15 => "4",
        5 => "5",
        _ => return Err(FacturaError::IvaPorcentaje),
    })
}

/// `n / d` rounded half up, for non-negative values.
fn round_div(n: u64, d: u64) -> u64 {
    (n + d / 2) / d
}

fn money(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

/// The line subtotal divided by the quantity, to six decimals, half up.
fn unit_price(subtotal_cents: u64, cantidad: u32) -> String {
    let micros = round_div(subtotal_cents * 10_000, u64::from(cantidad));
    format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000)
}

/// Splits `iva_cents` across lines in proportion to their subtotals: each line
/// gets its rate × subtotal rounded down, and the cents left go one each to the
/// lines with the largest remainders (earlier lines first on ties).
fn split_iva(detalles: &[Detalle], rate: u8, iva_cents: u64) -> Vec<u64> {
    let exact: Vec<u64> = detalles
        .iter()
        .map(|d| d.subtotal_cents * u64::from(rate))
        .collect();
    let mut shares: Vec<u64> = exact.iter().map(|e| e / 100).collect();
    let mut left = iva_cents - shares.iter().sum::<u64>();
    let mut order: Vec<usize> = (0..detalles.len()).collect();
    order.sort_by_key(|&i| (core::cmp::Reverse(exact[i] % 100), i));
    for i in order.into_iter().cycle() {
        if left == 0 {
            break;
        }
        shares[i] += 1;
        left -= 1;
    }
    shares
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn boletteros() -> Factura {
        Factura {
            ambiente: Ambiente::Pruebas,
            establecimiento: 1,
            punto_emision: 1,
            secuencial: 123,
            codigo_numerico: 12_345_678,
            fecha_emision: Fecha::new(2026, 10, 21).unwrap(),
            emisor: Emisor {
                ruc: "1792146739001".into(),
                razon_social: "BOLETTEROS S.A.S.".into(),
                nombre_comercial: Some("Boletteros".into()),
                dir_matriz: "Av. Amazonas N24 & Colón, Quito".into(),
                dir_establecimiento: None,
                obligado_contabilidad: true,
                contribuyente_especial: None,
                agente_retencion: None,
                contribuyente_rimpe: None,
            },
            comprador: Comprador {
                identificacion: "1710034065".into(),
                razon_social: "María José Peñafiel".into(),
                direccion: Some("Guayaquil".into()),
            },
            detalles: vec![Detalle {
                codigo_principal: "COMISION".into(),
                descripcion: "Servicio de Generacion de boleto electronico".into(),
                cantidad: 3,
                subtotal_cents: 100,
            }],
            iva_porcentaje: 15,
            subtotal_cents: 100,
            iva_cents: 15,
            total_cents: 115,
            pagos: vec![Pago {
                forma_pago: "19".into(),
                total_cents: 115,
            }],
            info_adicional: vec![
                CampoAdicional {
                    nombre: "Evento".into(),
                    valor: "Concierto <Acústico> & más".into(),
                },
                CampoAdicional {
                    nombre: "Email".into(),
                    valor: "maria@example.com".into(),
                },
            ],
        }
    }

    #[test]
    fn builds_the_expected_document() {
        let built = build(&boletteros()).unwrap();
        assert_eq!(
            built.clave_acceso,
            "2110202601179214673900110010010000001231234567818"
        );
        assert_eq!(built.numero, "001-001-000000123");
        let expected = concat!(
            r#"<factura id="comprobante" version="1.1.0">"#,
            "<infoTributaria><ambiente>1</ambiente><tipoEmision>1</tipoEmision>",
            "<razonSocial>BOLETTEROS S.A.S.</razonSocial><nombreComercial>Boletteros</nombreComercial>",
            "<ruc>1792146739001</ruc><claveAcceso>2110202601179214673900110010010000001231234567818</claveAcceso>",
            "<codDoc>01</codDoc><estab>001</estab><ptoEmi>001</ptoEmi><secuencial>000000123</secuencial>",
            "<dirMatriz>Av. Amazonas N24 &amp; Colón, Quito</dirMatriz></infoTributaria>",
            "<infoFactura><fechaEmision>21/10/2026</fechaEmision><obligadoContabilidad>SI</obligadoContabilidad>",
            "<tipoIdentificacionComprador>05</tipoIdentificacionComprador>",
            "<razonSocialComprador>María José Peñafiel</razonSocialComprador>",
            "<identificacionComprador>1710034065</identificacionComprador>",
            "<direccionComprador>Guayaquil</direccionComprador>",
            "<totalSinImpuestos>1.00</totalSinImpuestos><totalDescuento>0.00</totalDescuento>",
            "<totalConImpuestos><totalImpuesto><codigo>2</codigo><codigoPorcentaje>4</codigoPorcentaje>",
            "<baseImponible>1.00</baseImponible><valor>0.15</valor></totalImpuesto></totalConImpuestos>",
            "<propina>0.00</propina><importeTotal>1.15</importeTotal><moneda>DOLAR</moneda>",
            "<pagos><pago><formaPago>19</formaPago><total>1.15</total></pago></pagos></infoFactura>",
            "<detalles><detalle><codigoPrincipal>COMISION</codigoPrincipal>",
            "<descripcion>Servicio de Generacion de boleto electronico</descripcion>",
            "<cantidad>3.00</cantidad><precioUnitario>0.333333</precioUnitario><descuento>0.00</descuento>",
            "<precioTotalSinImpuesto>1.00</precioTotalSinImpuesto><impuestos><impuesto><codigo>2</codigo>",
            "<codigoPorcentaje>4</codigoPorcentaje><tarifa>15</tarifa><baseImponible>1.00</baseImponible>",
            "<valor>0.15</valor></impuesto></impuestos></detalle></detalles>",
            r#"<infoAdicional><campoAdicional nombre="Evento">Concierto &lt;Acústico&gt; &amp; más</campoAdicional>"#,
            r#"<campoAdicional nombre="Email">maria@example.com</campoAdicional></infoAdicional>"#,
            "</factura>",
        );
        assert_eq!(built.documento.canonical().unwrap(), expected);
    }

    /// A second opinion on element order and value formats: an XSD that
    /// teran-sri-ec ships (MIT, see THIRD_PARTY.md). It is not the SRI's
    /// official schema; the SRI test environment remains the authority.
    #[test]
    fn validates_against_the_unofficial_xsd() {
        let Some(xmllint) = std::env::var_os("PATH")
            .into_iter()
            .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
            .map(|d| d.join("xmllint"))
            .find(|p| p.is_file())
        else {
            eprintln!("xmllint not installed, skipping");
            return;
        };
        let xsd = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/factura_v2.1.0.unofficial.xsd");
        let dir = std::env::temp_dir().join(format!("sri-wasm-xsd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let mut full = boletteros();
        full.emisor.dir_establecimiento = Some("Sucursal".into());
        full.emisor.contribuyente_especial = Some("12345".into());
        full.emisor.agente_retencion = Some("1".into());
        full.emisor.contribuyente_rimpe = Some("CONTRIBUYENTE RÉGIMEN RIMPE".into());
        full.comprador.identificacion = "1710034065001".into();
        let mut minimal = boletteros();
        minimal.emisor.nombre_comercial = None;
        minimal.comprador.direccion = None;
        minimal.info_adicional.clear();

        for (name, f) in [
            ("full", full),
            ("minimal", minimal),
            ("default", boletteros()),
        ] {
            let xml = build(&f).unwrap().documento.canonical().unwrap();
            let path = dir.join(format!("{name}.xml"));
            std::fs::write(
                &path,
                format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{xml}"),
            )
            .unwrap();
            let out = std::process::Command::new(&xmllint)
                .args(["--noout", "--schema"])
                .arg(&xsd)
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn optional_fields_appear_in_schema_order() {
        let mut f = boletteros();
        f.emisor.dir_establecimiento = Some("Sucursal".into());
        f.emisor.contribuyente_especial = Some("12345".into());
        f.emisor.agente_retencion = Some("1".into());
        f.emisor.contribuyente_rimpe = Some("CONTRIBUYENTE RÉGIMEN RIMPE".into());
        f.info_adicional.clear();
        let xml = build(&f).unwrap().documento.canonical().unwrap();
        let order = [
            "<dirMatriz>",
            "<agenteRetencion>1<",
            "<contribuyenteRimpe>",
            "<fechaEmision>",
            "<dirEstablecimiento>Sucursal<",
            "<contribuyenteEspecial>12345<",
            "<obligadoContabilidad>",
        ];
        let positions: Vec<usize> = order
            .iter()
            .map(|s| xml.find(s).unwrap_or_else(|| panic!("{s}")))
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{xml}");
        assert!(!xml.contains("infoAdicional"));
    }

    #[test]
    fn picks_the_identification_type_by_shape() {
        assert_eq!(tipo_identificacion("1710034065"), Ok("05"));
        assert_eq!(tipo_identificacion("1710034065001"), Ok("04"));
        assert_eq!(tipo_identificacion(CONSUMIDOR_FINAL), Ok("07"));
        for bad in ["", "17100340", "A123456789", "17100340650011"] {
            assert_eq!(tipo_identificacion(bad), Err(FacturaError::Identificacion));
        }
    }

    #[test]
    fn checks_the_totals() {
        let mut f = boletteros();
        f.subtotal_cents = 101;
        assert_eq!(
            build(&f).unwrap_err(),
            FacturaError::Subtotal {
                lineas: 100,
                declarado: 101
            }
        );

        let mut f = boletteros();
        f.iva_cents = 16;
        assert_eq!(
            build(&f).unwrap_err(),
            FacturaError::Iva {
                esperado: 15,
                declarado: 16
            }
        );

        let mut f = boletteros();
        f.total_cents = 116;
        assert_eq!(
            build(&f).unwrap_err(),
            FacturaError::Total {
                esperado: 115,
                declarado: 116
            }
        );

        let mut f = boletteros();
        f.pagos = vec![Pago {
            forma_pago: "19".into(),
            total_cents: 100,
        }];
        assert_eq!(
            build(&f).unwrap_err(),
            FacturaError::Pagos {
                pagos: 100,
                total: 115
            }
        );
    }

    #[test]
    fn rejects_bad_fields() {
        let check = |change: fn(&mut Factura), err: FacturaError| {
            let mut f = boletteros();
            change(&mut f);
            assert_eq!(build(&f).unwrap_err(), err);
        };
        check(|f| f.detalles.clear(), FacturaError::SinDetalles);
        check(|f| f.detalles[0].cantidad = 0, FacturaError::Cantidad);
        check(|f| f.iva_porcentaje = 13, FacturaError::IvaPorcentaje);
        check(|f| f.pagos.clear(), FacturaError::SinPagos);
        check(
            |f| f.pagos[0].forma_pago = "99".into(),
            FacturaError::FormaPago("99".into()),
        );
        check(
            |f| f.emisor.razon_social = "  ".into(),
            FacturaError::Campo("razonSocial"),
        );
        check(
            |f| f.detalles[0].codigo_principal = "X".repeat(26),
            FacturaError::Campo("codigoPrincipal"),
        );
        check(
            |f| f.comprador.razon_social = "ñ".repeat(301),
            FacturaError::Campo("razonSocialComprador"),
        );
        check(
            |f| {
                let campo = f.info_adicional[0].clone();
                f.info_adicional = vec![campo; 16];
            },
            FacturaError::DemasiadosCamposAdicionales,
        );
        check(
            |f| f.secuencial = 0,
            FacturaError::Clave(ClaveError::Secuencial),
        );
    }

    pub(crate) const BOLETTEROS_JSON: &str = r#"{
        "ambiente": 1, "establecimiento": 1, "puntoEmision": 1, "secuencial": 123,
        "codigoNumerico": 12345678, "fechaEmision": "2026-10-21",
        "emisor": {
            "ruc": "1792146739001", "razonSocial": "BOLETTEROS S.A.S.", "nombreComercial": "Boletteros",
            "dirMatriz": "Av. Amazonas N24 & Colón, Quito", "dirEstablecimiento": null,
            "obligadoContabilidad": true
        },
        "comprador": { "identificacion": "1710034065", "razonSocial": "María José Peñafiel", "direccion": "Guayaquil" },
        "detalles": [{ "codigoPrincipal": "COMISION", "descripcion": "Servicio de Generacion de boleto electronico",
                       "cantidad": 3, "subtotalCents": 100 }],
        "ivaPorcentaje": 15, "subtotalCents": 100, "ivaCents": 15, "totalCents": 115,
        "pagos": [{ "formaPago": "19", "totalCents": 115 }],
        "infoAdicional": [
            { "nombre": "Evento", "valor": "Concierto <Acústico> & más" },
            { "nombre": "Email", "valor": "maria@example.com" }
        ]
    }"#;

    #[test]
    fn reads_json_into_the_same_factura() {
        assert_eq!(from_json(BOLETTEROS_JSON).unwrap(), boletteros());
    }

    #[test]
    fn json_errors_name_the_field() {
        let with = |from: &str, to: &str| {
            assert_eq!(BOLETTEROS_JSON.matches(from).count(), 1, "{from}");
            from_json(&BOLETTEROS_JSON.replace(from, to)).unwrap_err().0
        };
        assert!(
            with(r#""cantidad": 3"#, r#""cantidad": 3.5"#)
                .starts_with("only integers are accepted")
        );
        assert_eq!(
            with(r#""cantidad": 3"#, r#""cantidad": -3"#),
            "detalles[0].cantidad must be a non-negative integer"
        );
        assert_eq!(with(r#""ruc""#, r#""rucc""#), "emisor.ruc is required");
        assert_eq!(
            with(r#""direccion""#, r#""dirección""#),
            "unknown field comprador.dirección"
        );
        assert_eq!(
            with(r#""ambiente": 1"#, r#""ambiente": 3"#),
            "ambiente must be 1 (pruebas) or 2 (producción)"
        );
        assert_eq!(
            with("2026-10-21", "2026-02-30"),
            "fechaEmision must be an existing YYYY-MM-DD day"
        );
        assert_eq!(
            with(r#""ivaPorcentaje": 15"#, r#""ivaPorcentaje": 300"#),
            "ivaPorcentaje is out of range"
        );
        assert_eq!(
            with(
                r#""obligadoContabilidad": true"#,
                r#""obligadoContabilidad": "SI""#
            ),
            "emisor.obligadoContabilidad must be true or false"
        );
    }

    #[test]
    fn splits_iva_so_lines_add_up() {
        let line = |cents| Detalle {
            codigo_principal: "C".into(),
            descripcion: "D".into(),
            cantidad: 1,
            subtotal_cents: cents,
        };
        // 3 × 49.95 rounds to 150 overall: every line gets its remainder cent.
        assert_eq!(
            split_iva(&[line(333), line(333), line(333)], 15, 150),
            [50, 50, 50]
        );
        // 15.00 + 0.45 rounds to 15: the remainder goes nowhere.
        assert_eq!(split_iva(&[line(100), line(3)], 15, 15), [15, 0]);
        // 0.75 + 0.60 + 0.15 = 1.50: exact.
        assert_eq!(split_iva(&[line(5), line(4), line(1)], 15, 2), [1, 1, 0]);
        assert_eq!(split_iva(&[line(500)], 0, 0), [0]);
    }

    #[test]
    fn formats_amounts() {
        assert_eq!(money(0), "0.00");
        assert_eq!(money(5), "0.05");
        assert_eq!(money(123_456), "1234.56");
        assert_eq!(unit_price(100, 3), "0.333333");
        assert_eq!(unit_price(200, 3), "0.666667");
        assert_eq!(unit_price(1999, 1), "19.990000");
    }
}
