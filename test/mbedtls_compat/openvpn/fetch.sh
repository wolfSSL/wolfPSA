#!/bin/sh
# Clones OpenVPN 2.7.10 into <dir>, applies the patches here and makes its
# configure script.
set -eu

dir=${1:?usage: fetch.sh <dir>}
here=$(cd "$(dirname "$0")" && pwd)

git init -q "$dir"
git -C "$dir" fetch -q --depth 1 https://github.com/OpenVPN/openvpn.git \
    fa51f369c51806271a75be813169e368dc13885d
git -C "$dir" checkout -q FETCH_HEAD
for p in "$here"/*.patch; do
    git -C "$dir" apply "$p"
done
autoreconf -fi "$dir"
