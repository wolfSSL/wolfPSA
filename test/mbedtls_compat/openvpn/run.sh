#!/bin/sh
# Runs OpenVPN's make check in <build>: unit tests of its crypto, TLS and
# packet code, each data channel cipher over loopback, a TLS client and
# server, and servers on tun devices with clients over UDP and TCP
# (t_server_null.sh). t_server_null.sh and t_net.sh run as root, with sudo
# when not root. A test that skips fails, but for t_client.sh, which needs a
# server set up in t_client.rc. ASan's reports, from the servers too, are in
# <build>/asan, those of the servers readable only by root.
set -u

build=${1:?usage: run.sh <build>}
reports=$build/asan
sudo=
[ "$(id -u)" -eq 0 ] || sudo=sudo

rm -rf "$reports"
mkdir -p "$reports"
echo "RUN_SUDO=\"${sudo:+$sudo -E}\"" > "$build/tests/t_server_null.rc"
ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}log_path=$reports/asan" \
    make -k -C "$build" check VERBOSE=1
rc=$?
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
    echo "FAIL: OpenVPN"
fi
exit $rc
