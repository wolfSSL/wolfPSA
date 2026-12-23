#!/bin/sh

# Run the Mbed TLS migration guide client, client-tls-mbedtls.c, and Mbed
# TLS's sample programs, built unchanged from MBEDTLS_PATH. A case with
# server options runs against its own wolfSSL example server. A program
# missing a feature macro prints "... not defined" and exits 0, so that
# output fails the case, and a case can require a line of output. A case
# whose wrapper, such as faketime, is not installed is skipped. Then Mbed
# TLS's server programs, against the wolfSSL example client and ssl_client1,
# and udp_proxy between the wolfSSL example DTLS client and server. Then
# strerror, on each error code in wolfPSA's headers. WRAP prefixes the
# programs. Run by the Makefile in this directory, which sets the paths.

: "${BUILD_DIR:?}" "${WOLFSSL_PATH:?}" "${WOLFSSL_SERVER:?}" \
    "${WOLFSSL_CLIENT:?}" "${MBEDTLS_PATH:?}" "${WOLFPSA_PATH:?}" \
    "${PSA_CONFIG_DIR:?}"

DATA=$MBEDTLS_PATH/framework/data_files
READY=$BUILD_DIR/server-ready
FAILS=0
SKIPS=0
# A sanitizer report fails a case, whatever the exit code
SANITIZER="ERROR: [A-Za-z]*Sanitizer"

if [ ! -f "$DATA/server5.crt" ]; then
    echo "$DATA not found, run git submodule update --init in $MBEDTLS_PATH"
    exit 1
fi

if [ "$MBEDTLS_THREADING_C" != 1 ]; then
    echo "SKIP: ssl_pthread_server: MBEDTLS_THREADING_C=1 not set"
    SKIPS=$((SKIPS + 1))
fi

# The example server and the programs run from the wolfSSL root, for its certs
start_server() {
    rm -f "$READY"
    (cd "$WOLFSSL_PATH" && exec "$WOLFSSL_SERVER" -R "$READY" $1) \
        >/dev/null 2>&1 &
    srv=$!
    i=0
    while [ ! -f "$READY" ] && [ $i -lt 50 ]; do
        i=$((i + 1))
        sleep 0.1
    done
}

# The migration guide client, on its port, with certs/server-cert.pem
C=client-tls-mbedtls
LO=127.0.0.1
TLS13="-p 11111 -d -v 4"
TLS12="-p 11111 -d -v 3"
# The server's only group
HYBRID="$TLS13 --pqc SecP256r1MLKEM768"
GOT="tls_get() returned"
P=programs/ssl
X=programs/x509
U=programs/util
# pem2der writes server5.crt as DER, compared with Mbed TLS's
DER=$BUILD_DIR/server5.crt.der
PEM2DER="filename=$DATA/server5.crt output_file=$DER"
rm -f "$DER"
K=tf-psa-crypto/programs/psa/key_ladder_demo
# key_ladder_demo wraps with labels a and b; only those labels unwrap
KL=$BUILD_DIR/key_ladder
KL_KEY="master=$KL/master.key"
KL_WRAP="wrap $KL_KEY label=a label=b input=$KL/input output=$KL/wrapped"
KL_UNWRAP="unwrap $KL_KEY label=a label=b input=$KL/wrapped output=$KL/output"
KL_OTHER="unwrap $KL_KEY label=ab input=$KL/wrapped output=$KL/other"
rm -rf "$KL"
mkdir -p "$KL"
echo "Some input to wrap" > "$KL/input"
ROOTS="$DATA/test-ca.crt $DATA/test-ca2.crt $DATA/test-ca-sha256.crt"
# mini_client's built-in CA, test-ca2 from 2013, encodes its name as only the
# older server5 certs do, and wolfSSL compares encoded names
SERVER5="-p 4433 -d -c $DATA/server5-expired.crt -k $DATA/server5.key"
# cert_app verifies these, which test-ca2.crt signed and crl-ec-sha256.pem
# revokes the second of
CERT5="mode=file filename=$DATA/server5.crt"
CERT6="mode=file filename=$DATA/server6.crt"
CA2="ca_file=$DATA/test-ca2.crt"
CA1="ca_file=$DATA/test-ca.crt"
CRL2="crl_file=$DATA/crl-ec-sha256.pem"
SERVER5_NOW="-p 4433 -d -c $DATA/server5.crt -k $DATA/server5.key"
SSL5="mode=ssl server_name=localhost $CA2"
# Inside both validity periods: the CA ends 2023-09-22, the server 2014-03-08
CA2_DATE="faketime 2014-01-01"
# Signed by test-ca-sha256.crt, in certs.c's mbedtls_test_cas_pem
SERVER2="-p 4433 -d -c $DATA/server2-sha256.crt -k $DATA/server2.key"
# The wolfSSL example server's own certificate, from another CA
SERVER_WOLF="-p 4433 -d"
VERIFY="Verifying peer X.509 certificate..."
# A CA that wolfSSL refuses to load, then the server's CA
BUNDLE=$BUILD_DIR/ca-bundle.pem
cat "$WOLFSSL_PATH/certs/test/expired/expired-ca.pem" \
    "$WOLFSSL_PATH/certs/ca-cert.pem" > "$BUNDLE"

# name|program|arguments|server options|wrapper|expected exit code|
# expected output|output not expected
while IFS='|' read -r name prog args sopts wrap expect want reject; do
    [ -z "$name" ] && continue
    if [ -n "$wrap" ] && ! command -v "${wrap%% *}" >/dev/null; then
        echo "SKIP: $name: ${wrap%% *} not found"
        SKIPS=$((SKIPS + 1))
        continue
    fi
    srv=
    [ -z "$sopts" ] || start_server "$sopts"
    out=$(cd "$WOLFSSL_PATH" && $wrap $WRAP "$BUILD_DIR/$prog" $args 2>&1)
    rc=$?
    if [ $rc -eq "$expect" ] &&
            ! echo "$out" | grep -q -e "not defined" -e "$SANITIZER" &&
            echo "$out" | grep -qF -- "$want" &&
            { [ -z "$reject" ] || ! echo "$out" | grep -qF -- "$reject"; }; then
        echo "PASS: $name"
    else
        echo "FAIL: $name: exit $rc: $out"
        FAILS=$((FAILS + 1))
    fi
    if [ -n "$srv" ]; then
        kill $srv 2>/dev/null
        wait $srv 2>/dev/null
    fi
done <<CASES
TLS 1.3|$C|$LO|$TLS13||0|$GOT 0
TLS 1.2|$C|$LO|$TLS12||0|$GOT 0
TLS 1.3 non-blocking|$C|-N $LO|$TLS13||0|$GOT 0
TLS 1.2 non-blocking|$C|-N $LO|$TLS12||0|$GOT 0
TLS 1.3, SecP256r1MLKEM768 only|$C|$LO|$HYBRID||0|$GOT 0
DER CA file|$C|-A certs/ca-cert.der $LO|$TLS13||0|$GOT 0
CA bundle, expired CA first|$C|-A $BUNDLE $LO|$TLS13||0|$GOT 0
wrong host, VERIFY_FAILED|$C|-S wrong.example.org $LO|$TLS13||1|$GOT -9984
wrong CA, VERIFY_FAILED|$C|-A certs/ca-ecc-cert.pem $LO|$TLS13||1|$GOT -9984
no CA file, PK_FILE_IO_ERROR|$C|-A certs/missing.pem $LO|$TLS13||1|$GOT -15872
not a certificate, X509_INVALID_FORMAT|$C|-A README.md $LO|$TLS13||1|$GOT -8576
IP address host|$C|-S $LO $LO|$TLS13||0|$GOT 0
wrong IP address host, VERIFY_FAILED|$C|-S 127.0.0.2 $LO|$TLS13||1|$GOT -9984
IPv6 address host, VERIFY_FAILED|$C|-S ::1 $LO|$TLS13||1|$GOT -9984
load_roots|$X/load_roots|iterations=10 $ROOTS|||0|10 iterations ->
crl_app|$X/crl_app|filename=$DATA/crl.pem|||0|serial number: 03 revocation
crl_app, INVALID_FORMAT|$X/crl_app|filename=$DATA/server5.crt|||1|returned -8576
cert_app|$X/cert_app|$CERT5 $CA2|||0|Verify requested for (Depth 1)|failed
cert_app, untrusted|$X/cert_app|$CERT5 $CA1|||0|not correctly signed by the
cert_app, revoked|$X/cert_app|$CERT6 $CA2 $CRL2|||0|revoked (is on a CRL)
cert_app ssl|$X/cert_app|$SSL5|$SERVER5_NOW||0|Peer certificate information
cert_app ssl, untrusted|$X/cert_app|$SSL5|$SERVER_WOLF||0|returned -9984
pem2der|$U/pem2der|$PEM2DER|||0|DER file ... ok
key_ladder_demo generate|$K|generate $KL_KEY|||0|
key_ladder_demo wrap|$K|$KL_WRAP|||0|
key_ladder_demo unwrap|$K|$KL_UNWRAP|||0|
key_ladder_demo, other labels, INVALID_SIGNATURE|$K|$KL_OTHER|||1|Error -149
mini_client|$P/mini_client||$SERVER5|$CA2_DATE|0|
mini_client, expired CA, ssl_handshake_failed|$P/mini_client||$SERVER5||7|
ssl_client1|$P/ssl_client1||$SERVER2||0|$VERIFY ok
ssl_client1, untrusted, OPTIONAL|$P/ssl_client1||$SERVER_WOLF||0|$VERIFY failed
CASES
rm -f "$READY"
if cmp -s "$DER" "$DATA/server5.crt.der"; then
    echo "PASS: pem2der output"
else
    echo "FAIL: pem2der output differs from server5.crt.der"
    FAILS=$((FAILS + 1))
fi
if cmp -s "$KL/input" "$KL/output"; then
    echo "PASS: key_ladder_demo output"
else
    echo "FAIL: key_ladder_demo output differs from its input"
    FAILS=$((FAILS + 1))
fi

# The server programs listen on port 4433 until stopped. The exit code of a
# server is not checked, only its log for sanitizer reports.
start_program() {
    rm -f "$LOG"
    (cd "$WOLFSSL_PATH" && exec $WRAP "$BUILD_DIR/$1" $2) >"$LOG" 2>&1 &
    srv=$!
    i=0
    while ! grep -q "Waiting for a remote connection" "$LOG" 2>/dev/null &&
            [ $i -lt 100 ]; do
        i=$((i + 1))
        sleep 0.1
    done
}

# Options for the wolfSSL example client, or a program
run_client() {
    case "$1" in
        -*) "$WOLFSSL_CLIENT" -p 4433 -g -A "$CAS" "$@" ;;
        *) $WRAP "$BUILD_DIR/$1" ;;
    esac
}

LOG=$BUILD_DIR/server.log
# The server's response contains mbedtls_ssl_get_ciphersuite()
RESPONSE="Successful connection using: TLS"
# The server programs send their certificate and the CAs of certs.c's
# mbedtls_test_cas_pem, and the wolfSSL client checks each of them
CAS=$BUILD_DIR/test-cas.pem
cat "$DATA/test-ca-sha256.crt" "$DATA/test-ca-sha1.crt" \
    "$DATA/test-ca2.crt" > "$CAS"
THREADED=
if [ "$MBEDTLS_THREADING_C" = 1 ]; then
    # ssl_pthread_server's limit, MAX_NUM_THREADS
    FIVE="-v 4&-v 3&-v 4&-v 3&$P/ssl_client1"
    THREADED="ssl_pthread_server, 5 clients at once|$P/ssl_pthread_server|$FIVE"
fi
# The servers set their cache only with MBEDTLS_SSL_CACHE_C
CACHED=
if grep -q '^#define MBEDTLS_SSL_CACHE_C' \
        "$PSA_CONFIG_DIR/crypto_config_generated.h"; then
    CACHED="ssl_server, TLS 1.2 session resumed from its cache|\
$P/ssl_server|-v 3 -r"
    if [ "$MBEDTLS_THREADING_C" = 1 ]; then
        # A new server for -r: a slot is free only once its thread is done
        CACHED="$CACHED
ssl_pthread_server, TLS 1.2 session resumed from its cache|\
$P/ssl_pthread_server|-v 3 -r"
    fi
else
    echo "SKIP: session resumption: MBEDTLS_SSL_CACHE_C not defined"
    SKIPS=$((SKIPS + 1))
fi

# Prints the output of a client that does not get the expected result. A
# client after ! must fail.
check_client() {
    want=0
    c=$1
    case "$c" in
        !*) want=1; c=${c#!} ;;
    esac
    resume=$RESPONSE
    # -r: the second connection must resume the first's session
    case " $c " in
        *" -r "*) resume="reused session id" ;;
    esac
    cout=$(cd "$WOLFSSL_PATH" && run_client $c 2>&1)
    rc=$?
    got=1
    if [ $rc -eq 0 ] && echo "$cout" | grep -qF -- "$RESPONSE" &&
            echo "$cout" | grep -qF -- "$resume"; then
        got=0
    fi
    if [ $got -ne $want ]; then
        printf '\nclient %s: exit %d: %s' "$c" $rc "$cout"
    fi
}

# name|program|clients, separated by ; and run one after another. Clients
# joined by & run at the same time.
while IFS='|' read -r name prog clients; do
    [ -z "$name" ] && continue
    start_program "$prog"
    out=
    IFS=';'
    for step in $clients; do
        IFS='&'
        pids=
        n=0
        for c in $step; do
            unset IFS
            check_client "$c" >"$LOG.$n" &
            pids="$pids $!"
            n=$((n + 1))
        done
        wait $pids
        for f in "$LOG".*; do
            out="$out$(cat "$f")"
        done
        rm -f "$LOG".*
    done
    unset IFS
    # ssl_fork_server's children exit at their next write, a second later
    i=0
    while pgrep -P $srv >/dev/null && [ $i -lt 50 ]; do
        i=$((i + 1))
        sleep 0.1
    done
    kill $srv 2>/dev/null
    wait $srv 2>/dev/null
    if [ -z "$out" ] && ! grep -q "$SANITIZER" "$LOG"; then
        echo "PASS: $name"
    else
        echo "FAIL: $name:$out
server: $(cat "$LOG")"
        FAILS=$((FAILS + 1))
    fi
done <<CASES
ssl_server, TLS 1.3 and 1.2|$P/ssl_server|-v 4;-v 3;$P/ssl_client1
ssl_server, reset after a failure|$P/ssl_server|!-v 4 -A certs/ca-cert.pem;-v 4
ssl_fork_server, TLS 1.3 and 1.2|$P/ssl_fork_server|-v 4;-v 3
$THREADED
$CACHED
CASES

# udp_proxy between the wolfSSL example DTLS client and server
start_server "-u $SERVER_WOLF"
peer=$srv
start_program programs/test/udp_proxy "server_addr=$LO listen_addr=$LO"
out=$(cd "$WOLFSSL_PATH" && "$WOLFSSL_CLIENT" -u -p 5556 2>&1)
rc=$?
kill $srv $peer 2>/dev/null
wait $srv $peer 2>/dev/null
if [ $rc -eq 0 ] && echo "$out" | grep -qF "I hear you" &&
        grep -qF "S <- C ClientHello" "$LOG" &&
        ! grep -q "$SANITIZER" "$LOG"; then
    echo "PASS: udp_proxy, DTLS 1.2"
else
    echo "FAIL: udp_proxy, DTLS 1.2: exit $rc: $out
proxy: $(cat "$LOG")"
    FAILS=$((FAILS + 1))
fi
rm -f "$LOG" "$READY"

# Run strerror on each numeric error code in the headers. It prints a
# description and exits with the code, so the exit status is its low byte.
codes=$(sed -n 's/^#define MBEDTLS_ERR_[^-]*\(-0x[0-9A-Fa-f]*\).*/\1/p' \
    "$WOLFPSA_PATH"/wolfpsa/mbedtls/*.h \
    "$WOLFPSA_PATH"/wolfpsa/mbedtls_compat/mbedtls/*.h)
DESCRIBED="^Last error was: -0x[0-9a-f]* - ."
out=
n=0
for code in $codes; do
    n=$((n + 1))
    line=$($WRAP "$BUILD_DIR/programs/util/strerror" "$code" 2>&1)
    rc=$?
    if [ $rc -ne $((code & 255)) ] ||
            ! printf '%s\n' "$line" | grep -q "$DESCRIBED" ||
            printf '%s\n' "$line" |
                grep -q -e "UNKNOWN ERROR CODE" -e "$SANITIZER"; then
        out="$out
$code: exit $rc: $line"
    fi
done
if [ $n -gt 0 ] && [ -z "$out" ]; then
    echo "PASS: strerror, $n error codes"
else
    echo "FAIL: strerror:$out"
    FAILS=$((FAILS + 1))
fi

if [ $FAILS -ne 0 ]; then
    echo "$FAILS failed"
    exit 1
fi
if [ $SKIPS -ne 0 ]; then
    echo "PASS: programs, $SKIPS skipped"
else
    echo "PASS: programs"
fi
