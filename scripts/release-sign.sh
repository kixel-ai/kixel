#!/bin/sh
set -eu

die() {
    echo "release signing: $*" >&2
    exit 1
}

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    die "usage: $0 DIST KEY [PUBLIC_KEY]"
fi

dist=$1
key=$2
public_key=${3-}

[ -d "$dist" ] || die "distribution directory does not exist: $dist"
[ -s "$key" ] || die "release signing key is missing or empty"

# Keep the key type explicit so a misconfigured secret cannot silently produce
# a release signed by a different algorithm.
if ! openssl ec -in "$key" -text -noout 2>/dev/null | grep -q 'ASN1 OID: prime256v1'; then
    die "release signing key is not a P-256 EC key"
fi

files=$(
    for path in "$dist"/*.tar.gz; do
        [ -f "$path" ] || continue
        basename "$path"
    done | LC_ALL=C sort
)
[ -n "$files" ] || die "no .tar.gz release assets found in $dist"

sums="$dist/SHA256SUMS"
signature="$dist/SHA256SUMS.sig"
printf '%s\n' "$files" | while IFS= read -r filename; do
    sha256sum "$dist/$filename" | awk -v name="$filename" '{ print $1 "  " name }'
done > "$sums"

temporary_public_key=$(mktemp)
cleanup() {
    rm -f "$temporary_public_key"
}
trap cleanup EXIT HUP INT TERM

openssl dgst -sha256 -sign "$key" -out "$signature" "$sums"
openssl pkey -in "$key" -pubout -out "$temporary_public_key" >/dev/null 2>&1
openssl dgst -sha256 -verify "$temporary_public_key" -signature "$signature" "$sums" >/dev/null

if [ -n "$public_key" ]; then
    openssl pkey -in "$key" -pubout -out "$public_key" >/dev/null 2>&1
fi
