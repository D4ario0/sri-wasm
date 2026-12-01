<p align="center"><img src="https://raw.githubusercontent.com/D4ario0/sri-wasm/main/banner.png" alt="sri-wasm" width="100%"></p>

# @d4ario0/sri-wasm

Building blocks for Ecuador's SRI electronic invoicing (offline scheme), written in Rust and compiled to WebAssembly. One ~87 KB (gzipped) module that runs in Cloudflare Workers, Node, Deno, Bun and browsers.

It is pure: no network, no clock, no randomness. You give it data and get back XML, bytes or plain objects; your code does the `fetch`, the retries and the secrets. The RSA signature runs in WebCrypto with a non-extractable key.

Unofficial; not affiliated with the SRI.

## What it covers

- **Clave de acceso**: generate and validate the 49-digit key.
- **Certificates**: read `.p12` files from Ecuadorian CAs, legacy (3DES/RC2) or modern (AES), pick the signing certificate, check its validity.
- **Factura v1.1.0**: build the XML from typed JSON, with totals checked.
- **XAdES-BES signing**: SHA-1 or SHA-256, verified with `xmlsec1`.
- **SRI web services**: recepción and autorización request bodies, and their responses parsed into plain objects with the next step (`accion`) to take.

Not yet: notas de crédito, other comprobantes, the RIDE (PDF), and validation against the SRI's official XSD.

## Usage

```ts
import {
  initSync,
  readP12,
  prepareFactura,
  recepcionRequest,
  parseRecepcion,
} from "@d4ario0/sri-wasm";
import { SRI_URL } from "@d4ario0/sri-wasm/urls";
import wasm from "@d4ario0/sri-wasm/sri_wasm_bg.wasm"; // a compiled WebAssembly.Module in Workers

initSync({ module: wasm });

const identity = readP12(p12Bytes, password, Date.now() / 1000);
const key = await crypto.subtle.importKey(
  "pkcs8",
  identity.privateKeyPkcs8,
  { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" },
  false,
  ["sign"],
);
const prepared = prepareFactura(
  JSON.stringify(factura),
  identity,
  "2026-10-21T20:15:00-05:00",
  "SHA-1",
);
const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, prepared.signedInfo);
const signedXml = prepared.finish(new Uint8Array(signature));

const res = await fetch(SRI_URL.staging.recepcion, {
  method: "POST",
  headers: { "Content-Type": "text/xml; charset=utf-8" },
  body: recepcionRequest(signedXml),
});
const { accion, mensajes } = parseRecepcion(await res.text()); // "consultar" | "reenviar" | "corregir"
```

The factura's shape is the `FacturaInput` type in the package's `.d.ts`.

SRI endpoints, as `SRI_URL` from `@d4ario0/sri-wasm/urls` (plain JS, no wasm load; `STAGING_SRI_URL` and `PROD_SRI_URL` in the Rust crate):

|              | Pruebas (celcer)                                                                         | Producción (cel)                                                                      |
| ------------ | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| Recepción    | `https://celcer.sri.gob.ec/comprobantes-electronicos-ws/RecepcionComprobantesOffline`    | `https://cel.sri.gob.ec/comprobantes-electronicos-ws/RecepcionComprobantesOffline`    |
| Autorización | `https://celcer.sri.gob.ec/comprobantes-electronicos-ws/AutorizacionComprobantesOffline` | `https://cel.sri.gob.ec/comprobantes-electronicos-ws/AutorizacionComprobantesOffline` |

## Building

Needs Rust with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` 0.2.130.

```sh
pnpm build          # → pkg/
pnpm test           # cargo test
pnpm test:workerd   # the built package inside workerd
pnpm test:browser   # the built package in Chromium and Firefox
```

Credits for ported code are in [THIRD_PARTY.md](THIRD_PARTY.md).
