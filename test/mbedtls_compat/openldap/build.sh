#!/bin/sh
# Builds OpenLDAP's slapd and client tools from <src> in <build>, with
# <libwolfpsa.a> in place of Mbed TLS's three libraries. CPPFLAGS, CFLAGS and
# LDFLAGS come from the caller.
set -eu

usage='usage: build.sh <src> <build> <libwolfpsa.a>'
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
mkdir -p "$build/shim"
for n in mbedtls mbedx509 mbedcrypto; do
    ln -s "$lib" "$build/shim/lib$n.a"
done
cd "$build"
# Static only: libwolfpsa.a is not position independent. accesslog for the
# replication tests.
step configure "$src/configure" --with-tls=mbedtls --disable-shared \
    --without-cyrus-sasl --enable-accesslog CPPFLAGS="${CPPFLAGS:-}" \
    CFLAGS="${CFLAGS:-}" LDFLAGS="-L$build/shim ${LDFLAGS:-}" \
    LIBS="-lm -pthread"
step depend make depend
# Not doc, which needs soelim
for d in include libraries clients servers tests; do
    step "make-$d" make -C "$d"
done
