#!/bin/sh
# Runs eepp's tests of its Mbed TLS code in <dir>: HTTPS to openssl s_server
# on localhost with TLS 1.2 and 1.3, a trusted certificate, a wrong host name
# and an untrusted certificate, session resumption, a failed handshake that
# releases its connection, and SHA-256. A skipped test fails.
set -u

dir=${1:?usage: run.sh <dir>}
log=$dir/unit_tests.log
FAILS=0

cd "$dir/eepp/bin/unit_tests" || exit 1
for t in 'TLSSecurity.*' Http.failedTlsHandshakesReleaseConnectionState \
        'SHA256.*'; do
    EEPP_REQUIRE_TLS_TESTS=1 timeout 300 ./eepp-unit_tests --filter="$t" \
        > "$log" 2>&1
    rc=$?
    cat "$log"
    if [ $rc -ne 0 ] || grep -q SKIPPED "$log" || ! grep -q OK "$log"; then
        echo "FAIL: $t"
        FAILS=$((FAILS + 1))
    fi
done

[ $FAILS -eq 0 ] || exit 1
echo "PASS: eepp"
