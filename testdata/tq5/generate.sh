#!/bin/sh
# Regenerates testdata/tq5/VERSION/ from testdata/tq5/cases/*.case with
# TrustedQSL VERSION. Keys are disposable and the container has no network.
set -eu
if [ "$#" -ne 1 ]; then
    printf 'usage: sh testdata/tq5/generate.sh VERSION\n' >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
image=$(sh "$root/testdata/tqsl/image.sh" "$1")
tmp=$(mktemp -d "$root/testdata/tq5/.generate.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
podman run --rm --network=none --userns=keep-id \
    -v "$root/testdata/tq5:/fixtures:ro,Z" -v "$tmp:/output:Z" \
    "$image" sh /fixtures/run.sh
rm -rf "$root/testdata/tq5/$1"
mv "$tmp" "$root/testdata/tq5/$1"
chmod 755 "$root/testdata/tq5/$1"
