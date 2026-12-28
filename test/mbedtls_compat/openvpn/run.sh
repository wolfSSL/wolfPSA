#!/bin/sh
# Runs OpenVPN's make check in <build>: unit tests of its crypto, TLS and
# packet code, each data channel cipher over loopback, a TLS client and
# server, and servers on tun devices with clients over UDP and TCP
# (t_server_null.sh), and the clients in t_server_null.rc here.
# t_server_null.sh and t_net.sh run as root, with sudo when not root. A test
# script or program that skips fails, but for t_client.sh, which needs a
# server set up in t_client.rc. A cmocka skip() passes, as do the lwip
# clients of t_server_null.sh, skipped without lwipovpn. ASan's reports,
# from the servers too, are in <build>/asan, those of the servers readable
# only by root.
set -u

build=${1:?usage: run.sh <build>}
here=$(cd "$(dirname "$0")" && pwd)
reports=$build/asan
asan="${ASAN_OPTIONS:+$ASAN_OPTIONS:}log_path=$reports/asan"
sudo=
[ "$(id -u)" -eq 0 ] || sudo=sudo

rm -rf "$reports" "$build"/tests/t_server_null-*
mkdir -p "$reports"
# env, as sudo-rs ignores -E
{
    echo "RUN_SUDO=\"${sudo:+$sudo env ASAN_OPTIONS=$asan}\""
    cat "$here/t_server_null.rc"
} > "$build/tests/t_server_null.rc"
ASAN_OPTIONS=$asan make -k -C "$build" check VERBOSE=1
rc=$?
# Without cmocka, OpenVPN's configure leaves out the unit tests
for t in crypto ssl tls_crypt; do
    if [ ! -f "$build/tests/unit_tests/openvpn/${t}_testdriver.trs" ]; then
        echo "Not run: ${t}_testdriver"
        rc=1
    fi
done
skipped=$(find "$build/tests" -name '*.trs' ! -name t_client.trs \
    -exec grep -l '^:test-result: SKIP' {} +)
if [ -n "$skipped" ]; then
    echo "Skipped: $skipped"
    rc=1
fi
if $sudo grep -rq Sanitizer "$reports"; then
    $sudo cat "$reports"/*
    rc=1
fi
if [ $rc -eq 0 ]; then
    echo "PASS: OpenVPN"
else
    # t_server_null.sh shows only the logs of the clients that failed
    tail -n +1 "$build"/tests/t_server_null-*/*server-*.log 2>/dev/null
    echo "FAIL: OpenVPN"
fi
exit $rc
