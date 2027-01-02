#!/bin/sh
set -eu
export LC_ALL=C

die() {
    echo "release signing: $*" >&2
    exit 1
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum < "$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 < "$1"
    else
        die "neither sha256sum nor shasum is available"
    fi
}

is_sha256_hex() {
    case "$1" in
        *[!0123456789abcdef]*) return 1 ;;
    esac
    [ "${#1}" -eq 64 ]
}

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    die "usage: $0 DIST KEY [PUBLIC_KEY]"
fi

dist=$1
key=$2
public_key=${3-}

[ -d "$dist" ] || die "distribution directory does not exist: $dist"
[ -f "$key" ] && [ -s "$key" ] || die "release signing key is missing or empty"

# Keep the key type explicit so a misconfigured secret cannot silently produce
# a release signed by a different algorithm.
if ! openssl pkey -in "$key" -text -noout < /dev/null 2>/dev/null | grep -q 'ASN1 OID: prime256v1'; then
    die "release signing key is not a P-256 EC key"
fi

files=$(
    for path in "$dist"/*.tar.gz "$dist"/.*.tar.gz "$dist"/.tar.gz; do
        [ -e "$path" ] || [ -L "$path" ] || continue
        [ -f "$path" ] && [ ! -L "$path" ] || die "release archive is not a regular file: $path"
        name=${path##*/}
        # Bash 3.2 (macOS /bin/sh) needs the opening parenthesis inside $(...).
        case "$name" in
            (*[[:space:]]*|*\\*) die "invalid archive filename: $name" ;;
        esac
        printf '%s\n' "$name"
    done
)
[ -n "$files" ] || die "no .tar.gz release assets found in $dist"

sums="$dist/SHA256SUMS"
signature="$dist/SHA256SUMS.sig"
printf '%s\n' "$files" | sort | while IFS= read -r filename; do
    hash_line=$(sha256 "$dist/$filename")
    digest=${hash_line%% *}
    is_sha256_hex "$digest" || die "invalid SHA-256 output for $filename"
    printf '%s  %s\n' "$digest" "$filename"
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
