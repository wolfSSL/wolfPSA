#!/bin/sh
# Builds OpenVPN and its tests from <src> in <build>, on Mbed TLS.
# MBEDTLS_CFLAGS, MBEDTLS_LIBS, CFLAGS and LDFLAGS come from the caller.
set -eu

usage='usage: build.sh <src> <build>'
src=${1:?$usage}
build=${2:?$usage}

# Runs a step with its output in <build>/<name>.log, shown on failure
step() {
    name=$1
    shift
    if ! "$@" > "$build/$name.log" 2>&1; then
        tail -n 100 "$build/$name.log"
        echo "$name failed, log: $build/$name.log"
        exit 1
    fi
}

rm -rf "$build"
mkdir -p "$build"
cd "$build"
# Arguments to make too, as the caller's make passes its command line
# variables down
set -- CFLAGS="${CFLAGS:-}" LDFLAGS="${LDFLAGS:-}"
# Without DCO, the kernel does not take over the servers' data channel
step configure "$src/configure" --with-crypto-library=mbedtls --disable-dco \
    MBEDTLS_CFLAGS="${MBEDTLS_CFLAGS:-}" MBEDTLS_LIBS="${MBEDTLS_LIBS:-}" "$@"
step make make "$@"
# The test programs, without running them
step make-tests make check TESTS= "$@"
