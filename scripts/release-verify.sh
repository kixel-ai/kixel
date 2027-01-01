#!/bin/sh
# Verify a signed release against the release public keys committed in this repo.
#
# scripts/release-signing.pub must mirror the keys https://kixel.ai/install
# trusts, which nothing here checks. To rotate, add the new key to the installer
# first, then to that file, then replace the RELEASE_SIGNING_KEY secret.
set -eu

die() {
    echo "release verification: $*" >&2
    exit 1
}

[ "$#" -eq 2 ] || die "usage: $0 DIST PUBLIC_KEYS_PEM"

dist=$1
public_keys=$2

[ -s "$dist/SHA256SUMS" ] || die "SHA256SUMS is missing or empty in $dist"
[ -s "$dist/SHA256SUMS.sig" ] || die "SHA256SUMS.sig is missing or empty in $dist"
[ -s "$public_keys" ] || die "public key file is missing or empty: $public_keys"

temporary_key=$(mktemp)
cleanup() {
    rm -f "$temporary_key"
}
trap cleanup EXIT HUP INT TERM

# Every listed key must be usable, so a typo in one cannot hide behind a match
# on another.
count=0
inside=
verified=
while IFS= read -r line || [ -n "$line" ]; do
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
        -signature "$dist/SHA256SUMS.sig" "$dist/SHA256SUMS" >/dev/null 2>&1; then
        verified=$count
    fi
done < "$public_keys"

[ -z "$inside" ] || die "public key $count is truncated"
[ "$count" -gt 0 ] || die "no public key in $public_keys"
[ -n "$verified" ] || die "SHA256SUMS is not signed by any of the $count key(s) in $public_keys"
echo "release verification: SHA256SUMS is signed by key $verified of $count in $public_keys"
