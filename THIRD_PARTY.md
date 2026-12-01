# Third-party sources

Code in this crate that was ported from other projects. Each ported file says so in its header, along with what changed.

## cacao-facturador-ec

- Source: https://github.com/Larevalot/cacao-facturador-ec
- License: MIT, Copyright (c) 2026 CacaoScript / Cacao Apps
- Ported: `src/sri/clave_acceso.rs` → `src/clave.rs`

## go_ec_sri_invoice_signer

- Source: https://github.com/nelsonmarro/go_ec_sri_invoice_signer
- License: MIT, Copyright (c) 2026 Nelson Marro
- Ported (idea, no code): matching the certificate to the key by public key, in `src/p12.rs`; RFC 2253 issuer names.
- Planned: the XAdES-BES layout, the `xmlsec1` interop test approach and its non-canonical input cases, the comprobante templates.

## open-api-facturacion-sri

- Source: https://github.com/AngeloBarzolaVillamar/open-api-facturacion-sri
- License: MIT, Copyright (c) 2026 Open API Facturación SRI | Angelo Barzola Villamar
- Ported: nothing yet. Planned: catalog codes, comprobante types, RIDE template. Not its identification validator: it enforces módulo 11 on private-company RUCs, which real RUCs in circulation fail (see `pkgs/corev2/src/lib/validators/ruc.ts`).

## teran-sri-ec

- Source: https://github.com/JonathanTeran/teran-sri-ec
- License: MIT (per its composer.json)
- Copied: `resources/xsd/factura_v2.1.0.xsd` → `tests/fixtures/factura_v2.1.0.unofficial.xsd`, test-only. It is a hand-written approximation of the SRI's schema, not the official file.

## SRI ficha técnica

- Source: SRI, "Ficha técnica comprobantes electrónicos esquema offline", v2.32, published on sri.gob.ec.
- A government specification, not code. `src/sri.rs` implements its §7 web services and §10 error rules; its tests quote the ficha's sample SOAP responses (§7.2).
- The request envelopes match the ones in cacao-facturador-ec's `src/sri/client.rs`.

## Reference only, nothing copied

- https://github.com/miguelangarano/open-factura: its LICENSE text names an unrelated copyright holder and `package.json` declares no license, so its terms are unclear.
- https://github.com/joselo/sri: no license. A Java signer (2015) over the MITyC XAdES library; the reference for the signature layout the SRI has accepted for years (enveloped XAdES-BES 1.3.2, RSA-SHA1, `DataObjectFormat` "contenido comprobante" / `text/xml` on `#comprobante`). Candidate test oracle, run outside the repo.

## MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
