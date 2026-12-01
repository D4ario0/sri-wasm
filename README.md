# @d4ario0/sri-wasm

Pure building blocks for SRI Ecuador electronic documents, written in Rust and compiled to wasm for the Workers. A building block for invoice issuers, not an issuer itself.

The wasm is ~225 KB, ~87 KB gzipped. In Node, warm: reading a p12 ~5 ms, `prepareFactura` ~0.2 ms, `finish` ~1 ms; the first call adds a few ms of compilation.

Test certificates and keys live in `tests/fixtures/`, made by `make.sh`. They are test-only: self-made CA, password `prueba`.

Two ignored tests run against a real CA-issued p12, given by path and never committed: one reads it, one signs a factura with it (SHA-1 and SHA-256) and verifies the result with `xmlsec1`. The key reaches OpenSSL through a pipe and never touches disk; only the issuer, serial and validity are printed.

```sh
read -rs SRI_P12_PASSWORD && export SRI_P12_PASSWORD
SRI_P12=/path/to/firma.p12 cargo test real_p12 -- --ignored --nocapture
```

## Rules

- **Pure.** No I/O, no clock, no randomness. Inputs in, bytes or strings out, synchronously. The TypeScript caller owns `fetch`, retries, `AbortSignal`, secrets, and what day it is.
- **Canonical by construction.** The crate writes the comprobante XML from typed structs, already in canonical form, rather than signing XML it is handed. That makes a general C14N implementation unnecessary.
- **WebCrypto signs.** The crate prepares the bytes to sign and assembles the signed document; the RSA operation runs in `crypto.subtle` with a non-extractable key.
- **Ported, not vendored.** Ideas and code from other projects come in piece by piece, with tests, and are credited in [THIRD_PARTY.md](THIRD_PARTY.md).

## Dependencies

File formats are this crate's own code: DER, X.509 (the fields a signature needs), the PKCS#12 container with its key derivation and MAC check, base64, XML. Cryptographic primitives are not: they come from small RustCrypto crates (`sha1`, `sha2`, `hmac`, `pbkdf2`, `des`, `rc2`, `aes`, `cbc`), and `wasm-bindgen` for the JS glue. Don't hand-roll a cipher or hash. Don't add a crate for anything that is only a format.

## Size

Measured with `twiggy` (`cargo install twiggy`; `twiggy top` on `target/wasm32-unknown-unknown/release/sri_wasm.wasm`). From 419 KB / 121 KB gzipped:

| Change | Raw | Gzip |
| --- | --- | --- |
| `wasm-bindgen --remove-name-section --remove-producers-section` (debug names were 21%) | 303 KB | 109 KB |
| `codegen-units = 1` | 282 KB | 104 KB |
| `opt-level = "z"` (~25% slower than `"s"`, i.e. ~1 ms per p12) | 244 KB | 92 KB |
| `aes` compact backend (`.cargo/config.toml`) | 239 KB | 91 KB |
| own RSA public-key operation in `rsa.rs`, instead of `num-bigint` (15%) | 206 KB | 79 KB |
| *added:* `sri` + `xml_reader` (SOAP requests and responses) | 225 KB | 87 KB |

Not taken: `wasm-opt -Oz` (−17 KB raw, nothing gzipped, needs binaryen) and `strip = true` (drops a section `wasm-bindgen` needs; remove names in `wasm-bindgen` instead). What is left: our code ~29%, `core`/`alloc` (formatting, collections) ~30%, string data ~10%, AES ~6%, SHA-2 ~4%, the allocator ~3%.

## Status

- [x] `clave`: build and parse the 49-digit clave de acceso.
- No `id` module: cédula and RUC are validated by the caller before anything reaches this crate. `comprobante` only maps an already-valid identificación to its `tipoIdentificacionComprador` code.
- [x] `p12` + `pkcs12`: read the p12, legacy (3DES/RC2, SHA-1 MAC) or modern (PBES2/AES, SHA-256 MAC), DER or BER; reject a wrong password by MAC; pair key and certificate by RSA modulus, prefer the pair that can sign, check validity at a given time. Returns the PKCS#8 key for WebCrypto and the issuer (RFC 2253), serial (decimal), modulus and exponent the signature needs.
- [x] `xml`: tree that serializes straight to inclusive C14N 1.0, including subtrees with inherited namespaces. Checked as a fixed point of `xmllint --c14n`.
- [x] `factura`: factura v1.1.0 from typed input (or strict JSON from JS), totals checked, per-line IVA split by largest remainder; validated against an unofficial factura XSD (`tests/fixtures`, see THIRD_PARTY.md). JS: `readP12` → `prepareFactura` → `crypto.subtle.sign` → `finish`.
- [ ] Validate against the SRI's official XSD (from its ficha técnica) instead of the unofficial one.
- [ ] Notas de crédito (refunds), on the same pieces.
- [x] `xades`: XAdES-BES in two phases, `prepare` (SignedInfo bytes) and `finish` (checks the RSA signature against the certificate, returns the signed XML). SHA-1 or SHA-256; verified by `xmlsec1`. Exposed to JS through `prepareFactura`.
- [ ] The ficha técnica (v2.32 §6.8) names RSA-SHA1 as the signing algorithm. Use SHA-1 unless the SRI test environment is shown to accept RSA-SHA256.
- [x] `sri` + `xml_reader`: recepción and autorización request bodies, and their responses read into plain objects with the next step (`accion`) from the ficha técnica's rules. Tested on the ficha's own sample responses. The reader refuses DTDs.
- [ ] Send a signed factura to the SRI test environment (`celcer.sri.gob.ec`). `cargo test` already verifies with `xmlsec1` (as the Go signer's interop tests do).

## Clave de acceso

```ts
import { generarClaveAcceso, validarClaveAcceso } from "@d4ario0/sri-wasm";

const clave = generarClaveAcceso("2026-10-21", "01", ruc, 1, 1, 1, secuencial, codigoNumerico);
validarClaveAcceso(clave); // throws with the reason when invalid
```

Derive `codigoNumerico` (8 digits) deterministically from the document, never at random. A resend then carries the same clave, and the SRI answers that it is already registered instead of creating a second document.

## SRI web services

Ficha técnica, esquema offline, v2.32 (§5, §7, §10). The crate builds the bodies and reads the responses; the caller does the `fetch` and the waiting.

```ts
import { sriEndpoints, recepcionRequest, parseRecepcion, autorizacionRequest, parseAutorizacion } from "@d4ario0/sri-wasm";

const { recepcion, autorizacion } = sriEndpoints(1); // 1 pruebas (celcer), 2 producción (cel)
const post = (url: string, body: string) =>
  fetch(url, { method: "POST", headers: { "Content-Type": "text/xml; charset=utf-8" }, body }).then((r) => r.text());

const sent = parseRecepcion(await post(recepcion, recepcionRequest(signedXml)));
// later, if sent.accion === "consultar":
const result = parseAutorizacion(await post(autorizacion, autorizacionRequest(claveAcceso)), claveAcceso);
```

`accion` is what the response calls for:

| `accion` | When | Then |
| --- | --- | --- |
| `consultar` | `RECIBIDA`; `DEVUELTA` with 43 (clave registrada) or 70 (en procesamiento); autorización has no result yet or is `EN PROCESO` | Query autorización after a wait. The SRI answers within 24 h of `RECIBIDA` (§7.5). Never resend on 70 (§10 note 2). |
| `reenviar` | `DEVUELTA` with only 50 (error interno general) | Send the same XML again later. |
| `corregir` | Any other `DEVUELTA`; `NO AUTORIZADO`/`RECHAZADO` | Fix the cause and resend with the **same** clave and secuencial (§5.10). Some causes are not in the document (RUC clausurado, establecimiento cerrado): read `mensajes`. |
| `listo` | `AUTORIZADO` | Store `comprobante` (the SRI's copy), `numeroAutorizacion` and `fechaAutorizacion`. |

The parsers throw on a SOAP fault, on anything that is not the expected response (an HTML error page, a truncated body), and when an autorización response is about another clave. A network error or a throw is the caller's to retry. After a timeout on recepción, send again: the clave is deterministic, so if the first send did arrive the SRI answers 43 or 70, which reads as `consultar`. Querying autorización instead would wait forever on a send that never arrived.

## Building

Needs the Rust toolchain, the wasm target, and the `wasm-bindgen` CLI at exactly the version pinned in `Cargo.toml`:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
pnpm build   # → pkg/
pnpm test    # cargo test, native
pnpm test:workerd   # pkg/ inside workerd, needs build first
pnpm test:browser   # pkg/ in headless Chromium and Firefox
```

`cargo test` covers the logic and checks signatures with `xmlsec1`. The two JS suites cover the runtimes: they run the built package through one shared suite (`tests/runtime/suite.ts`): loading the wasm, clave de acceso, p12 reading, and signing through that runtime's own SubtleCrypto for both hashes.

- `test:workerd` (`@cloudflare/vitest-plugin`): the `.wasm` is imported as a compiled module, as in a deployed Worker.
- `test:browser` (Vitest browser mode, Playwright): the `.wasm` is fetched by URL, as in a browser app. Needs the browsers once: `pnpm exec playwright install chromium-headless-shell firefox`. Vite refuses to serve `.p12` files, so fixtures reach the page through a `readFixture` command limited to `tests/fixtures/`. Not covered yet: WebKit/Safari.

`pkg/` is build output and is not committed. In a Worker, importing a `.wasm` file yields a compiled `WebAssembly.Module`, which `initSync` accepts:

```ts
import { initSync, generarClaveAcceso } from "@d4ario0/sri-wasm";
import wasm from "@d4ario0/sri-wasm/sri_wasm_bg.wasm";

initSync({ module: wasm });
```

Checked in Node, workerd and browsers (`test:workerd`, `test:browser`). Not yet checked: how each app's bundler (SvelteKit and Astro on Workers) resolves that `.wasm` import, on the worker that ends up running the invoice batch.

## Signing design

From the Go signer (see THIRD_PARTY.md), which is verified with `xmlsec1` and the SRI test environment:

- Inclusive C14N 1.0 (`REC-xml-c14n-20010315`), never exclusive. Since this crate writes canonical XML directly, that means start/end tag pairs for empty elements, attributes in canonical order, and C14N text and attribute escaping.
- Digest the comprobante in its canonical form, and send exactly the bytes that were digested.
- `SignedProperties`, `KeyInfo` and `SignedInfo` are digested with every namespace in scope written on them: `ds` is declared on `ds:Signature`, `etsi` on `etsi:QualifyingProperties`.
- Three references: SignedProperties, KeyInfo (`#Certificate…`), and the comprobante (`#comprobante`, enveloped-signature transform). `DataObjectFormat` is "contenido comprobante" / `text/xml`.
- Pick the certificate whose public key matches the private key; p12s from Ecuadorian CAs carry the chain, not always signer first. Reject expired certificates.
- Verify the signed document before returning it.
- Ids and `SigningTime` are inputs here, never random or read from a clock, so output is reproducible in tests.
