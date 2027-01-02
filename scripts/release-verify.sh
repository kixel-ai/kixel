#!/bin/sh
# Verify a signed release against the release public keys committed in this repo.
#
# scripts/release-signing.pub must mirror the keys https://kixel.ai/install
# trusts, which nothing here checks. To rotate, add the new key to the installer
# first, then to that file, then replace the RELEASE_SIGNING_KEY secret.
set -eu
export LC_ALL=C

die() {
    echo "release verification: $*" >&2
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

[ "$#" -eq 2 ] || die "usage: $0 DIST PUBLIC_KEYS_PEM"

dist=$1
public_keys=$2

[ -f "$dist/SHA256SUMS" ] && [ -s "$dist/SHA256SUMS" ] || die "SHA256SUMS is missing or empty in $dist"
[ -f "$dist/SHA256SUMS.sig" ] && [ -s "$dist/SHA256SUMS.sig" ] || die "SHA256SUMS.sig is missing or empty in $dist"
[ -f "$public_keys" ] && [ -s "$public_keys" ] || die "public key file is missing or empty: $public_keys"

temporary_key=$(mktemp)
listed_files=$(mktemp)
manifest=$(mktemp)
cleanup() {
    rm -f "$temporary_key" "$listed_files" "$manifest"
}
trap cleanup EXIT HUP INT TERM

# Verify and parse the same snapshot. Shell read can silently drop NULs.
tr -d '\000' < "$dist/SHA256SUMS" > "$manifest"
cmp -s "$manifest" "$dist/SHA256SUMS" || die "invalid binary SHA256SUMS"

cr=$(printf '\r')

# Every listed key must be usable, so a typo in one cannot hide behind a match
# on another.
count=0
inside=
verified=
while IFS= read -r line || [ -n "$line" ]; do
    line=${line%"$cr"}
    case $line in
        '-----BEGIN PUBLIC KEY-----')
            [ -z "$inside" ] || die "public key $count has no END line"
            inside=1
            count=$((count + 1))
            printf '%s\n' "$line" > "$temporary_key"
            continue
            ;;
    esac
    if [ -z "$inside" ]; then
        [ -z "$line" ] || die "unexpected content outside a PUBLIC KEY block after key $count"
        continue
    fi
    printf '%s\n' "$line" >> "$temporary_key"
    [ "$line" = '-----END PUBLIC KEY-----' ] || continue
    inside=

    openssl pkey -pubin -in "$temporary_key" -noout >/dev/null 2>&1 ||
        die "public key $count is malformed"
    openssl pkey -pubin -in "$temporary_key" -noout -text 2>/dev/null |
        grep -q 'ASN1 OID: prime256v1' || die "public key $count is not a P-256 key"
    if openssl dgst -sha256 -verify "$temporary_key" \
        -signature "$dist/SHA256SUMS.sig" "$manifest" >/dev/null 2>&1; then
        verified=$count
    fi
done < "$public_keys"

[ -z "$inside" ] || die "public key $count is truncated"
[ "$count" -gt 0 ] || die "no public key in $public_keys"
[ -n "$verified" ] || die "SHA256SUMS is not signed by any of the $count key(s) in $public_keys"

verified_files=0
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        *'  '*)
            digest=${line%%'  '*}
            filename=${line#*'  '}
            ;;
        *)
            die "malformed SHA256SUMS line: $line"
            ;;
    esac
    case "$filename" in
        */*|*\\*|*[[:space:]]*)
            die "invalid filename in SHA256SUMS: $filename"
            ;;
        *.tar.gz) ;;
        *) die "invalid filename in SHA256SUMS: $filename" ;;
    esac
    is_sha256_hex "$digest" || die "invalid SHA-256 digest in SHA256SUMS for $filename"
    if grep -qxF -- "$filename" "$listed_files"; then
        die "duplicate entry in SHA256SUMS: $filename"
    fi
    printf '%s\n' "$filename" >> "$listed_files"

    [ -f "$dist/$filename" ] && [ ! -L "$dist/$filename" ] || die "listed archive is missing: $filename"
    actual_line=$(sha256 "$dist/$filename")
    actual=${actual_line%% *}
    is_sha256_hex "$actual" || die "invalid SHA-256 output for $filename"
    [ "$actual" = "$digest" ] || die "checksum mismatch for $filename"
    verified_files=$((verified_files + 1))
done < "$manifest"

[ "$verified_files" -gt 0 ] || die "SHA256SUMS contains no entries"

for path in "$dist"/*.tar.gz "$dist"/.*.tar.gz "$dist"/.tar.gz; do
    [ -e "$path" ] || [ -L "$path" ] || continue
    name=${path##*/}
    [ -f "$path" ] && [ ! -L "$path" ] || die "release archive is not a regular file: $name"
    # grep interprets an embedded newline as a second pattern.
    case "$name" in
        *[[:space:]]*) die "invalid archive filename: $name" ;;
    esac
    grep -qxF -- "$name" "$listed_files" || die "unlisted release archive in $dist: $name"
done

echo "release verification: SHA256SUMS is signed by key $verified of $count in $public_keys ($verified_files archive(s) verified)"
