//! Clave de acceso: the 49-digit key that identifies a comprobante at the SRI.
//!
//! | Digits | Field |
//! | --- | --- |
//! | 0–7 | Fecha de emisión, `ddmmaaaa` |
//! | 8–9 | Tipo de comprobante |
//! | 10–22 | RUC del emisor |
//! | 23 | Ambiente: 1 pruebas, 2 producción |
//! | 24–29 | Serie: establecimiento (3) + punto de emisión (3) |
//! | 30–38 | Secuencial |
//! | 39–46 | Código numérico |
//! | 47 | Tipo de emisión: always 1 (normal) |
//! | 48 | Dígito verificador, módulo 11 |
//!
//! Ported from cacao-facturador-ec `src/sri/clave_acceso.rs` (MIT, see THIRD_PARTY.md).
//! Changes: the código numérico is an input, never random, so a resent document
//! keeps its key and the SRI reports it as already registered instead of creating
//! a duplicate; the nota de crédito (04) and nota de débito (05) codes, swapped
//! there, are fixed; parsing and validation are added.

use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaveError {
    Fecha,
    Ruc,
    Establecimiento,
    PuntoEmision,
    Secuencial,
    CodigoNumerico,
    Longitud,
    NoNumerica,
    DigitoVerificador,
    TipoComprobante,
    Ambiente,
    TipoEmision,
}

impl fmt::Display for ClaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fecha => "invalid date, expected an existing YYYY-MM-DD day",
            Self::Ruc => "RUC must be 13 digits",
            Self::Establecimiento => "establecimiento must be 1..=999",
            Self::PuntoEmision => "punto de emisión must be 1..=999",
            Self::Secuencial => "secuencial must be 1..=999999999",
            Self::CodigoNumerico => "código numérico must be 0..=99999999",
            Self::Longitud => "clave de acceso must be 49 characters",
            Self::NoNumerica => "clave de acceso must be all digits",
            Self::DigitoVerificador => "clave de acceso check digit does not match",
            Self::TipoComprobante => "unknown tipo de comprobante",
            Self::Ambiente => "ambiente must be 1 or 2",
            Self::TipoEmision => "tipo de emisión must be 1",
        })
    }
}

impl std::error::Error for ClaveError {}

/// A calendar day. The caller decides which day it is (Ecuador time); nothing here reads a clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fecha {
    anio: u16,
    mes: u8,
    dia: u8,
}

impl Fecha {
    pub fn new(anio: u16, mes: u8, dia: u8) -> Result<Self, ClaveError> {
        let valid = (1000..=9999).contains(&anio)
            && (1..=12).contains(&mes)
            && (1..=dias_del_mes(anio, mes)).contains(&dia);
        if valid {
            Ok(Self { anio, mes, dia })
        } else {
            Err(ClaveError::Fecha)
        }
    }

    /// Parses `YYYY-MM-DD`.
    pub fn parse_iso(s: &str) -> Result<Self, ClaveError> {
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return Err(ClaveError::Fecha);
        }
        let n = |r: core::ops::Range<usize>| digitos(&b[r]).ok_or(ClaveError::Fecha);
        Self::new(n(0..4)? as u16, n(5..7)? as u8, n(8..10)? as u8)
    }

    pub fn anio(self) -> u16 {
        self.anio
    }
    pub fn mes(self) -> u8 {
        self.mes
    }
    pub fn dia(self) -> u8 {
        self.dia
    }
}

fn dias_del_mes(anio: u16, mes: u8) -> u8 {
    let bisiesto =
        (anio.is_multiple_of(4) && !anio.is_multiple_of(100)) || anio.is_multiple_of(400);
    match mes {
        2 if bisiesto => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TipoComprobante {
    Factura,
    LiquidacionCompra,
    NotaCredito,
    NotaDebito,
    GuiaRemision,
    Retencion,
}

impl TipoComprobante {
    pub fn codigo(self) -> &'static str {
        match self {
            Self::Factura => "01",
            Self::LiquidacionCompra => "03",
            Self::NotaCredito => "04",
            Self::NotaDebito => "05",
            Self::GuiaRemision => "06",
            Self::Retencion => "07",
        }
    }

    pub fn from_codigo(codigo: &str) -> Option<Self> {
        Some(match codigo {
            "01" => Self::Factura,
            "03" => Self::LiquidacionCompra,
            "04" => Self::NotaCredito,
            "05" => Self::NotaDebito,
            "06" => Self::GuiaRemision,
            "07" => Self::Retencion,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ambiente {
    Pruebas,
    Produccion,
}

impl Ambiente {
    pub fn codigo(self) -> char {
        match self {
            Self::Pruebas => '1',
            Self::Produccion => '2',
        }
    }

    pub fn from_codigo(codigo: u8) -> Option<Self> {
        match codigo {
            1 => Some(Self::Pruebas),
            2 => Some(Self::Produccion),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaveAcceso {
    pub fecha_emision: Fecha,
    pub tipo: TipoComprobante,
    /// 13 digits.
    pub ruc: String,
    pub ambiente: Ambiente,
    pub establecimiento: u16,
    pub punto_emision: u16,
    pub secuencial: u32,
    /// Derive it deterministically from the document (e.g. from the order), so a
    /// resend produces the same clave.
    pub codigo_numerico: u32,
}

impl ClaveAcceso {
    /// The 49-digit clave, check digit included.
    pub fn generar(&self) -> Result<String, ClaveError> {
        if self.ruc.len() != 13 || !self.ruc.bytes().all(|c| c.is_ascii_digit()) {
            return Err(ClaveError::Ruc);
        }
        if !(1..=999).contains(&self.establecimiento) {
            return Err(ClaveError::Establecimiento);
        }
        if !(1..=999).contains(&self.punto_emision) {
            return Err(ClaveError::PuntoEmision);
        }
        if !(1..=999_999_999).contains(&self.secuencial) {
            return Err(ClaveError::Secuencial);
        }
        if self.codigo_numerico > 99_999_999 {
            return Err(ClaveError::CodigoNumerico);
        }

        let f = self.fecha_emision;
        let mut clave = format!(
            "{:02}{:02}{:04}{}{}{}{:03}{:03}{:09}{:08}1",
            f.dia,
            f.mes,
            f.anio,
            self.tipo.codigo(),
            self.ruc,
            self.ambiente.codigo(),
            self.establecimiento,
            self.punto_emision,
            self.secuencial,
            self.codigo_numerico,
        );
        debug_assert_eq!(clave.len(), 48);
        clave.push(char::from(b'0' + digito_verificador(clave.as_bytes())));
        Ok(clave)
    }

    /// Parses and validates a clave: length, digits, check digit and every field.
    pub fn parse(clave: &str) -> Result<Self, ClaveError> {
        let b = clave.as_bytes();
        if b.len() != 49 {
            return Err(ClaveError::Longitud);
        }
        if !b.iter().all(u8::is_ascii_digit) {
            return Err(ClaveError::NoNumerica);
        }
        if digito_verificador(&b[..48]) != b[48] - b'0' {
            return Err(ClaveError::DigitoVerificador);
        }
        if b[47] != b'1' {
            return Err(ClaveError::TipoEmision);
        }

        // All digits and at most 9 of them, so this cannot fail or overflow.
        let n = |r: core::ops::Range<usize>| digitos(&b[r]).unwrap_or_default();
        let parsed = Self {
            fecha_emision: Fecha::new(n(4..8) as u16, n(2..4) as u8, n(0..2) as u8)?,
            tipo: TipoComprobante::from_codigo(&clave[8..10]).ok_or(ClaveError::TipoComprobante)?,
            ruc: clave[10..23].to_owned(),
            ambiente: Ambiente::from_codigo(b[23] - b'0').ok_or(ClaveError::Ambiente)?,
            establecimiento: n(24..27) as u16,
            punto_emision: n(27..30) as u16,
            secuencial: n(30..39),
            codigo_numerico: n(39..47),
        };
        // Range checks (establecimiento 000, secuencial 0) live in one place.
        parsed.generar()?;
        Ok(parsed)
    }
}

/// Módulo 11 over ASCII digits: weights 2..=7 cycling from the right;
/// 11 − (sum mod 11), where 11 becomes 0 and 10 becomes 1.
fn digito_verificador(digits: &[u8]) -> u8 {
    let suma: u32 = digits
        .iter()
        .rev()
        .zip([2, 3, 4, 5, 6, 7].into_iter().cycle())
        .map(|(&c, peso)| u32::from(c - b'0') * peso)
        .sum();
    match 11 - suma % 11 {
        11 => 0,
        10 => 1,
        dv => dv as u8,
    }
}

/// Parses up to 9 ASCII digits; `None` on anything else.
fn digitos(b: &[u8]) -> Option<u32> {
    if b.is_empty() || b.len() > 9 {
        return None;
    }
    b.iter().try_fold(0u32, |acc, &c| {
        c.is_ascii_digit().then(|| acc * 10 + u32::from(c - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Check digits computed independently of this module.
    const BASE: &str = "21102026011792146739001100100200000012312345678";

    fn clave(codigo_numerico: u32) -> ClaveAcceso {
        ClaveAcceso {
            fecha_emision: Fecha::new(2026, 10, 21).unwrap(),
            tipo: TipoComprobante::Factura,
            ruc: "1792146739001".into(),
            ambiente: Ambiente::Pruebas,
            establecimiento: 1,
            punto_emision: 2,
            secuencial: 123,
            codigo_numerico,
        }
    }

    #[test]
    fn generates_known_clave() {
        assert_eq!(clave(12_345_678).generar().unwrap(), format!("{BASE}16"));
    }

    #[test]
    fn check_digit_maps_10_to_1_and_11_to_0() {
        assert_eq!(
            clave(3).generar().unwrap(),
            "2110202601179214673900110010020000001230000000311"
        );
        assert_eq!(
            clave(15).generar().unwrap(),
            "2110202601179214673900110010020000001230000001510"
        );
    }

    #[test]
    fn parse_round_trips() {
        for n in [0, 3, 15, 12_345_678, 99_999_999] {
            let c = clave(n);
            assert_eq!(ClaveAcceso::parse(&c.generar().unwrap()).unwrap(), c);
        }
    }

    #[test]
    fn parse_rejects_bad_claves() {
        let good = clave(12_345_678).generar().unwrap();
        let with = |i: usize, d: char| {
            let mut s = good.clone();
            s.replace_range(i..=i, &d.to_string());
            s
        };
        assert_eq!(ClaveAcceso::parse(&good[..48]), Err(ClaveError::Longitud));
        assert_eq!(
            ClaveAcceso::parse(&with(5, 'x')),
            Err(ClaveError::NoNumerica)
        );
        assert_eq!(
            ClaveAcceso::parse(&with(48, '7')),
            Err(ClaveError::DigitoVerificador)
        );
        // A wrong field with a correct check digit still fails on the field.
        let regen = |s: String| {
            let mut s = s[..48].to_owned();
            s.push(char::from(b'0' + digito_verificador(s.as_bytes())));
            s
        };
        assert_eq!(
            ClaveAcceso::parse(&regen(with(47, '2'))),
            Err(ClaveError::TipoEmision)
        );
        assert_eq!(
            ClaveAcceso::parse(&regen(with(23, '3'))),
            Err(ClaveError::Ambiente)
        );
        assert_eq!(
            ClaveAcceso::parse(&regen(with(9, '2'))),
            Err(ClaveError::TipoComprobante)
        );
        assert_eq!(
            ClaveAcceso::parse(&regen(format!("3002{}", &good[4..]))),
            Err(ClaveError::Fecha)
        );
    }

    #[test]
    fn generar_rejects_out_of_range_fields() {
        let check = |f: fn(&mut ClaveAcceso), e| {
            let mut c = clave(1);
            f(&mut c);
            assert_eq!(c.generar(), Err(e));
        };
        check(|c| c.ruc = "179214673900".into(), ClaveError::Ruc);
        check(|c| c.ruc = "17921467390a1".into(), ClaveError::Ruc);
        check(|c| c.establecimiento = 0, ClaveError::Establecimiento);
        check(|c| c.punto_emision = 1000, ClaveError::PuntoEmision);
        check(|c| c.secuencial = 0, ClaveError::Secuencial);
        check(
            |c| c.codigo_numerico = 100_000_000,
            ClaveError::CodigoNumerico,
        );
    }

    #[test]
    fn fecha_validates_calendar() {
        assert!(Fecha::parse_iso("2024-02-29").is_ok());
        assert_eq!(Fecha::parse_iso("2026-02-29"), Err(ClaveError::Fecha));
        assert_eq!(Fecha::parse_iso("2026-04-31"), Err(ClaveError::Fecha));
        assert_eq!(Fecha::parse_iso("2026-13-01"), Err(ClaveError::Fecha));
        assert_eq!(Fecha::parse_iso("21-10-2026"), Err(ClaveError::Fecha));
        assert_eq!(Fecha::parse_iso("2026-1-021"), Err(ClaveError::Fecha));
    }

    #[test]
    fn tipo_codes_match_sri_table() {
        for t in [
            TipoComprobante::Factura,
            TipoComprobante::LiquidacionCompra,
            TipoComprobante::NotaCredito,
            TipoComprobante::NotaDebito,
            TipoComprobante::GuiaRemision,
            TipoComprobante::Retencion,
        ] {
            assert_eq!(TipoComprobante::from_codigo(t.codigo()), Some(t));
        }
        assert_eq!(TipoComprobante::NotaCredito.codigo(), "04");
        assert_eq!(TipoComprobante::NotaDebito.codigo(), "05");
    }
}
