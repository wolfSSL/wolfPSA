#!/bin/sh
# Runs Gauche's TLS test in <build>: a server thread on localhost with a
# self-signed certificate and an encrypted PKCS #8 key, clients that verify
# it, a 64 KB line, and polls. The output is in <build>/ext/tls/test.log.
set -u

build=${1:?usage: run.sh <build>}
log=$build/ext/tls/test.log

rm -f "$build/test.record"
# A client waits for a server thread that failed
timeout 120 make -s -C "$build/ext/tls" check
rc=$?
cat "$log"
if ! grep -q '<communication>' "$log"; then
    echo "The TLS tests did not run"
    rc=1
fi
make -s -C "$build/src" test-summary-check || rc=1
[ $rc -eq 0 ] && echo "PASS: Gauche TLS" || echo "FAIL: Gauche TLS"
exit $rc
