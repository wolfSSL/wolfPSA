#!/bin/sh
# Clones OpenLDAP 2.7.2 into <dir> and applies the patches here.
set -eu

dir=${1:?usage: fetch.sh <dir>}
here=$(cd "$(dirname "$0")" && pwd)

git init -q "$dir"
git -C "$dir" fetch -q --depth 1 \
    https://git.openldap.org/openldap/openldap.git \
    5030280ed039f03fe7725a21f892d7f4e0b98076
git -C "$dir" checkout -q FETCH_HEAD
for p in "$here"/*.patch; do
    git -C "$dir" apply "$p"
done
