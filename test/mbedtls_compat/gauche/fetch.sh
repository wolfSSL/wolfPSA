#!/bin/sh
# Downloads Gauche 0.9.15-p2 into <dir>. Its TLS module is the same as on
# master but for one line; a release tarball builds without an installed gosh.
set -eu

dir=${1:?usage: fetch.sh <dir>}
url=https://practical-scheme.net/vault/Gauche-0.9.15-p2.tgz
sum=bb10ee63b15f5b8525b0815aa47364598b0ff08e415b829274103c2571948f65

mkdir -p "$dir"
curl -sSfL -o "$dir.tgz" "$url"
echo "$sum  $dir.tgz" | sha256sum -c --quiet -
tar xzf "$dir.tgz" -C "$dir" --strip-components=1
rm "$dir.tgz"
