#!/usr/bin/env sh
# Regenerates the TEST-ONLY certificates and keys in this folder. None of them
# can sign a real comprobante: the CA is self-made and the SRI does not trust it.
# Password of every .p12: prueba
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# CA. The comma in O checks RFC 2253 escaping of X509IssuerName.
openssl req -x509 -newkey rsa:2048 -nodes -days 36500 \
  -keyout "$tmp/ca.key" -out ca.pem \
  -subj "/C=EC/O=Boletteros Pruebas\, S.A./OU=Firma Electronica/CN=AC PRUEBAS BOLETTEROS"

# Signing certificate: 160-bit serial, larger than any machine integer.
openssl req -newkey rsa:2048 -nodes -keyout "$tmp/firma.key" -out "$tmp/firma.csr" \
  -subj "/C=EC/CN=FIRMANTE DE PRUEBA"
printf 'keyUsage=critical,digitalSignature,nonRepudiation\nbasicConstraints=CA:FALSE\n' > "$tmp/firma.ext"
openssl x509 -req -in "$tmp/firma.csr" -CA ca.pem -CAkey "$tmp/ca.key" -days 36500 \
  -set_serial 0x7a3f5c9e1b2d4f6081a3c5e7f90b1d3f5a7c9e1b -extfile "$tmp/firma.ext" -out firma.pem

# Encryption-only certificate, like the second key some Banco Central p12s carry.
openssl req -newkey rsa:2048 -nodes -keyout "$tmp/cifrado.key" -out "$tmp/cifrado.csr" \
  -subj "/C=EC/CN=FIRMANTE DE PRUEBA"
printf 'keyUsage=critical,keyEncipherment\nbasicConstraints=CA:FALSE\n' > "$tmp/cifrado.ext"
openssl x509 -req -in "$tmp/cifrado.csr" -CA ca.pem -CAkey "$tmp/ca.key" -days 36500 \
  -set_serial 2 -extfile "$tmp/cifrado.ext" -out cifrado.pem

# Keys as PKCS#8 DER, for tests that pair keys and certificates directly.
openssl pkcs8 -topk8 -nocrypt -outform DER -in "$tmp/firma.key" -out firma.pk8
openssl pkcs8 -topk8 -nocrypt -outform DER -in "$tmp/cifrado.key" -out cifrado.pk8

# The same identity in both encodings providers issue.
openssl pkcs12 -export -inkey "$tmp/firma.key" -in firma.pem -certfile ca.pem \
  -name "Signing Key" -passout pass:prueba -out moderno.p12
openssl pkcs12 -export -legacy -inkey "$tmp/firma.key" -in firma.pem -certfile ca.pem \
  -name "Signing Key" -passout pass:prueba -out legacy.p12

# PBMAC1 integrity (RFC 9579), which this crate does not read yet: the test
# checks it fails with a clear error. Built from the files above, so it can be
# regenerated on its own.
openssl pkey -inform DER -in firma.pk8 -out "$tmp/firma-pk8.pem"
openssl pkcs12 -export -pbmac1_pbkdf2 -inkey "$tmp/firma-pk8.pem" -in firma.pem -certfile ca.pem \
  -name "Signing Key" -passout pass:prueba -out pbmac1.p12

# Expected values for the tests.
echo "issuer:  $(openssl x509 -in firma.pem -noout -issuer -nameopt RFC2253)"
echo "serial:  $(openssl x509 -in firma.pem -noout -serial)"
echo "dates:   $(openssl x509 -in firma.pem -noout -dates | tr '\n' ' ')"
openssl pkcs12 -in legacy.p12 -info -noout -passin pass:prueba 2>&1 | grep -i 'pbe\|pbes\|mac' || true
openssl pkcs12 -in moderno.p12 -info -noout -passin pass:prueba 2>&1 | grep -i 'pbe\|pbes\|mac' || true
