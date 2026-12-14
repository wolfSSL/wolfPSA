#!/bin/sh
# Builds premake and eepp's unit tests in <dir>, from fetch.sh, linked to
# <libwolfpsa.so>. CPPFLAGS has wolfPSA's include directories, which come
# before eepp's own. CFLAGS, CXXFLAGS and LDFLAGS come from the caller.
set -eu

usage='usage: build.sh <dir> <libwolfpsa.so>'
dir=${1:?$usage}
lib=${2:?$usage}
premake=$dir/premake-5.0.0-beta6-src

# Runs a step with its output in <dir>/<name>.log, shown on failure
step() {
    name=$1
    shift
    if ! "$@" > "$dir/$name.log" 2>&1; then
        tail -n 100 "$dir/$name.log"
        echo "$name failed, log: $dir/$name.log"
        exit 1
    fi
}

case $(uname -m) in
    x86_64) arch=x86_64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) echo "No eepp configuration for $(uname -m)"; exit 1 ;;
esac

# Not with eepp's flags: premake has its own copy of Mbed TLS
(
    unset CPPFLAGS CFLAGS CXXFLAGS LDFLAGS
    step premake make -C "$premake/build/gmake.unix" config=release
)
cd "$dir/eepp"
# Without SFTP: eepp's libssh2 calls Mbed TLS's crypto
step generate "$premake/bin/release/premake5" --disable-static-build \
    --with-backend=SDL3 --without-vfs-sftp gmake
libdir=$(dirname "$lib")
export LDFLAGS="-L$libdir -lwolfpsa -Wl,-rpath,$libdir ${LDFLAGS:-}"
step make make -C make/linux config="release_$arch" eepp-unit_tests
