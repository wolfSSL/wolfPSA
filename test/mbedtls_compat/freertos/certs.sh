#!/bin/sh
# Makes a test CA and a localhost server certificate (P-256) in <dir>/certs,
# and <dir>/ca_pem.h with the CA as the C string DEMO_CA_PEM.
set -eu

dir=${1:?usage: certs.sh <dir>}
c=$dir/certs
mkdir -p "$c"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$c/ca.key" -out "$c/ca.pem" -days 3650 \
    -subj "/CN=FreeRTOS wolfPSA test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$c/server.key" -out "$c/server.csr" \
    -subj "/CN=localhost" 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$c/server.ext"
openssl x509 -req -in "$c/server.csr" -CA "$c/ca.pem" -CAkey "$c/ca.key" \
    -CAcreateserial -out "$c/server.pem" -days 3650 \
    -extfile "$c/server.ext" 2>/dev/null

{
    printf '#define DEMO_CA_PEM \\\n'
    sed 's/.*/    "&\\n" \\/' "$c/ca.pem"
    printf '    ""\n'
} > "$dir/ca_pem.h"
