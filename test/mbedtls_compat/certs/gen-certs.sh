#!/bin/sh

# Chains for x509_crt_test.c that Mbed TLS's and wolfSSL's test data do not
# have, with CA:TRUE as FF. Needs OpenSSL 3. Only nc-root-leaf.key is kept.
#   pathlen-root0: a root with pathlen 0 above an intermediate
#   self-issued: a root with pathlen 1 above an intermediate and its
#     self-issued successor
#   sha3: ECDSA with SHA3-256
#   nc-root: a root with a critical nameConstraints for example.com above a
#     leaf for www.example.com
#   nc-int: the same with the nameConstraints on an intermediate
#   nc-noncrit: as nc-root, with the nameConstraints not critical

set -e
cd "$(dirname "$0")"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
DAYS=36500

# key <name>
key() {
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
        -out "$TMP/$1.key"
}

# root <name> <subject> <basicConstraints> <digest> [extension]
root() {
    key "$1"
    openssl req -new -x509 -key "$TMP/$1.key" -subj "$2" -days $DAYS \
        "-$4" -addext "basicConstraints=critical,$3" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" ${5:+-addext "$5"} \
        -out "$TMP/$1.pem"
}

# issue <name> <subject> <issuer> <basicConstraints> <digest> [extension]
issue() {
    key "$1"
    if [ "$4" = "CA:FALSE" ]; then
        usage="digitalSignature"
    else
        usage="keyCertSign,cRLSign"
    fi
    printf '%s\n' "basicConstraints=critical,$4" \
        "keyUsage=critical,$usage" "subjectKeyIdentifier=hash" \
        "authorityKeyIdentifier=keyid" ${6:+"$6"} > "$TMP/$1.ext"
    openssl req -new -key "$TMP/$1.key" -subj "$2" -out "$TMP/$1.csr"
    openssl x509 -req -in "$TMP/$1.csr" -CA "$TMP/$3.pem" \
        -CAkey "$TMP/$3.key" -set_serial "0x$(openssl rand -hex 8)" \
        -days $DAYS "-$5" -extfile "$TMP/$1.ext" -out "$TMP/$1.pem"
}

root root0 "/CN=Test Root pathlen 0" "CA:TRUE,pathlen:0" sha256
issue int0 "/CN=Test Intermediate" root0 "CA:TRUE" sha256
issue leaf0 "/CN=Test Leaf" int0 "CA:FALSE" sha256
cp "$TMP/root0.pem" pathlen-root0-ca.pem
cat "$TMP/leaf0.pem" "$TMP/int0.pem" > pathlen-root0-chain.pem

root root1 "/CN=Test Root pathlen 1" "CA:TRUE,pathlen:1" sha256
issue int1 "/CN=Test Intermediate" root1 "CA:TRUE" sha256
issue int1b "/CN=Test Intermediate" int1 "CA:TRUE" sha256
issue leaf1 "/CN=Test Leaf" int1b "CA:FALSE" sha256
cp "$TMP/root1.pem" self-issued-ca.pem
cat "$TMP/leaf1.pem" "$TMP/int1b.pem" "$TMP/int1.pem" > self-issued-chain.pem

root root3 "/CN=Test Root SHA3" "CA:TRUE" sha3-256
issue leaf3 "/CN=Test Leaf SHA3" root3 "CA:FALSE" sha3-256
cp "$TMP/root3.pem" sha3-ca.pem
cp "$TMP/leaf3.pem" sha3-leaf.pem

NC="nameConstraints=critical,permitted;DNS:example.com"
SAN="subjectAltName=DNS:www.example.com"
root root4 "/CN=Test Root nameConstraints" "CA:TRUE" sha256 "$NC"
issue leaf4 "/CN=www.example.com" root4 "CA:FALSE" sha256 "$SAN"
cp "$TMP/root4.pem" nc-root-ca.pem
cp "$TMP/leaf4.pem" nc-root-leaf.pem
openssl pkey -in "$TMP/leaf4.key" -out nc-root-leaf.key

root root5 "/CN=Test Root" "CA:TRUE" sha256
issue int5 "/CN=Test Intermediate nameConstraints" root5 "CA:TRUE" sha256 \
    "$NC"
issue leaf5 "/CN=www.example.com" int5 "CA:FALSE" sha256 "$SAN"
cp "$TMP/root5.pem" nc-int-ca.pem
cat "$TMP/leaf5.pem" "$TMP/int5.pem" > nc-int-chain.pem

root root6 "/CN=Test Root nameConstraints not critical" "CA:TRUE" sha256 \
    "nameConstraints=permitted;DNS:example.com"
issue leaf6 "/CN=www.example.com" root6 "CA:FALSE" sha256 "$SAN"
cp "$TMP/root6.pem" nc-noncrit-ca.pem
cp "$TMP/leaf6.pem" nc-noncrit-leaf.pem
