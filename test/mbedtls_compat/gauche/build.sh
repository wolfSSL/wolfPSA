#!/bin/sh
# Builds Gauche in <build>, a copy of <src>, its TLS module linked to
# <libwolfpsa.so> in place of Mbed TLS's three libraries. MBEDTLS_CFLAGS,
# CFLAGS and LDFLAGS come from the caller.
set -eu

usage='usage: build.sh <src> <build> <libwolfpsa.so>'
src=${1:?$usage}
build=${2:?$usage}
lib=${3:?$usage}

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
# A tarball builds in its own tree, or make looks for an installed gosh
cp -Rp "$src" "$build"
mkdir "$build/shim"
for n in mbedtls mbedx509 mbedcrypto; do
    ln -s "$lib" "$build/shim/lib$n.so"
done
cd "$build"
step configure ./configure --with-tls=mbedtls \
    MBEDTLS_CFLAGS="${MBEDTLS_CFLAGS:-}" CFLAGS="${CFLAGS:-}" \
    LDFLAGS="${LDFLAGS:-}" MBEDTLS_LDFLAGS="-L$build/shim -Wl,-rpath,$build/shim"
grep -q '^#define GAUCHE_USE_MBEDTLS 1' src/gauche/config.h || {
    tail -n 50 config.log
    echo "configure did not find the Mbed TLS headers and libraries"
    exit 1
}
step make make
