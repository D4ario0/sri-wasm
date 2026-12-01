import { beforeAll, describe, expect, it } from "vite-plus/test";
import {
  autorizacionRequest,
  generarClaveAcceso,
  parseAutorizacion,
  parseRecepcion,
  prepareFactura,
  readP12,
  recepcionRequest,
  sriEndpoints,
  validarClaveAcceso,
} from "../../pkg/sri_wasm.js";

/**
 * `cargo test` covers the logic, and checks the signatures with xmlsec1. What it
 * cannot show is that the built package runs in a JS runtime: the wasm loads,
 * and the two-phase signing works with that runtime's own SubtleCrypto
 * (non-extractable key, RSASSA-PKCS1-v1_5 with SHA-1 and SHA-256), and the SOAP
 * responses come back as plain objects.
 */

// Same factura as BOLETTEROS_JSON in src/factura.rs.
const factura = JSON.stringify({
  ambiente: 1,
  establecimiento: 1,
  puntoEmision: 1,
  secuencial: 123,
  codigoNumerico: 12345678,
  fechaEmision: "2026-10-21",
  emisor: {
    ruc: "1792146739001",
    razonSocial: "BOLETTEROS S.A.S.",
    nombreComercial: "Boletteros",
    dirMatriz: "Av. Amazonas N24 & Colón, Quito",
    dirEstablecimiento: null,
    obligadoContabilidad: true,
  },
  comprador: {
    identificacion: "1710034065",
    razonSocial: "María José Peñafiel",
    direccion: "Guayaquil",
  },
  detalles: [
    {
      codigoPrincipal: "COMISION",
      descripcion: "Servicio de Generacion de boleto electronico",
      cantidad: 3,
      subtotalCents: 100,
    },
  ],
  ivaPorcentaje: 15,
  subtotalCents: 100,
  ivaCents: 15,
  totalCents: 115,
  pagos: [{ formaPago: "19", totalCents: 115 }],
  infoAdicional: [
    { nombre: "Evento", valor: "Concierto <Acústico> & más" },
    { nombre: "Email", valor: "maria@example.com" },
  ],
});

const envelope = (service: string, operation: string, inner: string) =>
  `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
  `<ns2:${operation} xmlns:ns2="http://ec.gob.sri.ws.${service}">${inner}</ns2:${operation}>` +
  `</soap:Body></soap:Envelope>`;

const CLAVE = "2110202601179214673900110010010000001231234567818";
// Inside the fixture certificate's validity (1796059436..4949659436).
const NOW = 1_800_000_000;
const SIGNING_TIME = "2026-10-21T20:15:00-05:00";

// wasm-bindgen types returned bytes as Uint8Array<ArrayBufferLike>; they are
// always fresh copies in their own ArrayBuffer, which is what WebCrypto wants.
const bytes = (view: Uint8Array) => view as Uint8Array<ArrayBuffer>;

async function sign(p12: ArrayBuffer, hash: "SHA-1" | "SHA-256") {
  const identity = readP12(new Uint8Array(p12), "prueba", NOW);
  const key = await crypto.subtle.importKey(
    "pkcs8",
    bytes(identity.privateKeyPkcs8),
    { name: "RSASSA-PKCS1-v1_5", hash },
    false,
    ["sign"],
  );
  const prepared = prepareFactura(factura, identity, SIGNING_TIME, hash);
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, bytes(prepared.signedInfo));
  return { identity, prepared, signature: new Uint8Array(signature) };
}

export interface Fixtures {
  /** tests/fixtures/moderno.p12: PBES2/AES, SHA-256 MAC, password "prueba". */
  moderno: ArrayBuffer;
  /** tests/fixtures/legacy.p12: 3DES/RC2-40, SHA-1 MAC, password "prueba". */
  legacy: ArrayBuffer;
}

/**
 * The same checks in every JS runtime. Each entry file loads the wasm its own
 * way (that is half of what it tests), then calls this.
 */
export function runtimeSuite(runtime: string, load: () => Promise<Fixtures>) {
  let fx: Fixtures;
  beforeAll(async () => {
    fx = await load();
  });

  describe(`sri-wasm in ${runtime}`, () => {
    it("generates and validates a clave de acceso", () => {
      expect(generarClaveAcceso("2026-10-21", "01", "1792146739001", 1, 1, 1, 123, 12345678)).toBe(
        CLAVE,
      );
      expect(() => validarClaveAcceso(CLAVE)).not.toThrow();
      expect(() => validarClaveAcceso(CLAVE.slice(0, -1) + "0")).toThrow();
    });

    it("reads a modern p12", () => {
      const identity = readP12(new Uint8Array(fx.moderno), "prueba", NOW);
      expect(identity.serialNumber).toBe("697909889119059965866539661378390418395519295003");
      expect(identity.issuerName).toContain("Boletteros Pruebas\\, S.A.");
    });

    it("refuses a wrong password and an expired certificate", () => {
      expect(() => readP12(new Uint8Array(fx.moderno), "otra", NOW)).toThrow();
      expect(() => readP12(new Uint8Array(fx.moderno), "prueba", 4_949_659_437)).toThrow();
    });

    for (const [name, p12, hash] of [
      ["modern p12, SHA-256", () => fx.moderno, "SHA-256"],
      ["legacy p12, SHA-1", () => fx.legacy, "SHA-1"],
    ] as const) {
      it(`signs a factura with WebCrypto (${name})`, async () => {
        const { prepared, signature } = await sign(p12(), hash);
        expect(prepared.claveAcceso).toBe(CLAVE);
        expect(prepared.numero).toBe("001-001-000000123");
        expect(prepared.hash).toBe(hash);

        const xml = prepared.finish(signature);
        expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
        expect(xml).toContain(`<claveAcceso>${CLAVE}</claveAcceso>`);
        expect(xml).toContain("<ds:SignatureValue");
        expect(xml).toContain("Concierto &lt;Acústico&gt; &amp; más");
      });
    }

    it("refuses a signature that does not match the certificate", async () => {
      const { prepared, signature } = await sign(fx.moderno, "SHA-256");
      signature[10]! ^= 1;
      expect(() => prepared.finish(signature)).toThrow();
    });

    it("wraps the signed factura for recepción, byte for byte", async () => {
      const { prepared, signature } = await sign(fx.moderno, "SHA-256");
      const signed = prepared.finish(signature);
      const body = recepcionRequest(signed);
      const b64 = /<xml>([A-Za-z0-9+/=]+)<\/xml>/.exec(body)?.[1] ?? "";
      const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      expect(new TextDecoder().decode(bytes)).toBe(signed);
      expect(autorizacionRequest(CLAVE)).toContain(
        `<claveAccesoComprobante>${CLAVE}</claveAccesoComprobante>`,
      );
      expect(() => autorizacionRequest(CLAVE.slice(0, -1) + "0")).toThrow();
      expect(sriEndpoints(1).recepcion).toMatch(/^https:\/\/celcer\.sri\.gob\.ec\//);
    });

    it("reads SRI responses into plain objects", () => {
      const devuelta = parseRecepcion(
        envelope(
          "recepcion",
          "validarComprobanteResponse",
          `<RespuestaRecepcionComprobante><estado>DEVUELTA</estado><comprobantes><comprobante>
           <claveAcceso>${CLAVE}</claveAcceso><mensajes><mensaje><identificador>70</identificador>
           <mensaje>CLAVE DE ACCESO EN PROCESAMIENTO</mensaje><tipo>ERROR</tipo></mensaje></mensajes>
           </comprobante></comprobantes></RespuestaRecepcionComprobante>`,
        ),
      );
      expect(structuredClone(devuelta)).toEqual({
        accion: "consultar",
        estado: "DEVUELTA",
        mensajes: [
          {
            identificador: "70",
            mensaje: "CLAVE DE ACCESO EN PROCESAMIENTO",
            informacionAdicional: null,
            tipo: "ERROR",
          },
        ],
      });

      const autorizado = parseAutorizacion(
        envelope(
          "autorizacion",
          "autorizacionComprobanteResponse",
          `<RespuestaAutorizacionComprobante><claveAccesoConsultada>${CLAVE}</claveAccesoConsultada>
           <numeroComprobantes>1</numeroComprobantes><autorizaciones><autorizacion>
           <estado>AUTORIZADO</estado><numeroAutorizacion>${CLAVE}</numeroAutorizacion>
           <fechaAutorizacion>2026-10-21T20:15:32-05:00</fechaAutorizacion><ambiente>PRUEBAS</ambiente>
           <comprobante><![CDATA[<factura id="comprobante">Peñafiel &amp; más</factura>]]></comprobante>
           <mensajes/></autorizacion></autorizaciones></RespuestaAutorizacionComprobante>`,
        ),
        CLAVE,
      );
      expect(autorizado).toMatchObject({
        accion: "listo",
        estado: "AUTORIZADO",
        comprobante: '<factura id="comprobante">Peñafiel &amp; más</factura>',
        mensajes: [],
      });

      expect(() => parseRecepcion("<html>502 Bad Gateway</html>")).toThrow(/not a SOAP envelope/);
      // Our own request is an envelope, but not a response.
      expect(() => parseAutorizacion(autorizacionRequest(CLAVE), CLAVE)).toThrow(
        /no response element/,
      );
    });
  });
}
