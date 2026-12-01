//! Pure building blocks for SRI Ecuador electronic documents.
//!
//! No I/O, no clock, no randomness: every function takes its inputs and returns
//! bytes or strings. Network calls, retries and secrets belong to the caller.
//! `wasm` holds the JS bindings; everything else is plain Rust, tested with `cargo test`.

mod base64;
pub mod clave;
mod der;
pub mod factura;
mod json;
pub mod p12;
mod pkcs12;
mod rsa;
pub mod sri;
mod wasm;
mod x509;
pub mod xades;
pub mod xml;
mod xml_reader;
