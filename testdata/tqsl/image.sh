#!/bin/sh
# Builds localhost/go-gabbi-tqsl:VERSION from Containerfile.VERSION if it is
# missing, then prints the tag. Build output goes to stderr.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -ne 1 ] || [ ! -f "$dir/Containerfile.$1" ]; then
    printf 'usage: sh testdata/tqsl/image.sh VERSION (one of:' >&2
    for f in "$dir"/Containerfile.*; do printf ' %s' "${f##*/Containerfile.}" >&2; done
    printf ')\n' >&2
    exit 2
fi
tag=localhost/go-gabbi-tqsl:$1
if ! podman image exists "$tag"; then
    podman build -t "$tag" -f "$dir/Containerfile.$1" "$dir" >&2
fi
printf '%s\n' "$tag"
