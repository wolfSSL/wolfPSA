#!/bin/sh
# Clones eepp into <dir>/eepp with its submodules and removes its own copy of
# Mbed TLS. Downloads the source of the premake release eepp's CI uses into
# <dir>, as there is no release binary for every platform.
set -eu

dir=${1:?usage: fetch.sh <dir>}
premake=https://github.com/premake/premake-core/releases/download/v5.0.0-beta6
sum=8832890451889c7ca9ab62c507d86fc9bfde45094274e5e4f46f82a258b5789b

mkdir -p "$dir"
git init -q "$dir/eepp"
git -C "$dir/eepp" fetch -q --depth 1 https://github.com/SpartanJ/eepp.git \
    e236efa2aa20f81538d710179402dec5cfdd7769
git -C "$dir/eepp" checkout -q FETCH_HEAD
git -C "$dir/eepp" submodule -q update --init --depth 1
rm -r "$dir/eepp/src/thirdparty/mbedtls"

curl -sSfL -o "$dir/premake.zip" "$premake/premake-5.0.0-beta6-src.zip"
echo "$sum  $dir/premake.zip" | sha256sum -c --quiet -
unzip -q "$dir/premake.zip" -d "$dir"
rm "$dir/premake.zip"
