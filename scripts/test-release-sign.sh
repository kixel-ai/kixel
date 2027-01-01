#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
cleanup() {
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1"
    else
        echo "release signing: neither sha256sum nor shasum is available" >&2
        exit 1
    fi
}

verify_checksums() {
    while IFS='  ' read -r expected filename; do
        actual_line=$(sha256 "$dist/$filename")
        actual=${actual_line%% *}
        [ "$actual" = "$expected" ] || return 1
    done < "$dist/SHA256SUMS"
}

dist="$tmp/dist"
mkdir -p "$dist"
printf '%s\n' first > "$dist/kixel-v0.0.0-linux-aarch64.tar.gz"
printf '%s\n' second > "$dist/kixel-v0.0.0-linux-x86_64.tar.gz"
printf '%s\n' third > "$dist/kixel-v0.0.0-macos-aarch64.tar.gz"

openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/key.pem"
"$root/scripts/release-sign.sh" "$dist" "$tmp/key.pem" "$tmp/public.pem"

expected=$(cat <<'EOF'
kixel-v0.0.0-linux-aarch64.tar.gz
kixel-v0.0.0-linux-x86_64.tar.gz
kixel-v0.0.0-macos-aarch64.tar.gz
EOF
)
actual=$(awk '{ print $2 }' "$dist/SHA256SUMS")
[ "$actual" = "$expected" ] || {
    echo "release signing: checksum asset order is not deterministic" >&2
    exit 1
}

openssl dgst -sha256 -verify "$tmp/public.pem" \
    -signature "$dist/SHA256SUMS.sig" "$dist/SHA256SUMS" >/dev/null
verify_checksums

keys="$tmp/keys.pem"
verify="$root/scripts/release-verify.sh"

# refuse NAME DIAGNOSTIC [DIST [PUBLIC_KEYS]]
refuse() {
    if "$verify" "${3-$dist}" "${4-$keys}" >/dev/null 2>"$tmp/refusal"; then
        echo "release signing: $1 unexpectedly verified" >&2
        exit 1
    fi
    grep -q "$2" "$tmp/refusal" || {
        echo "release signing: $1 was refused for another reason: $(cat "$tmp/refusal")" >&2
        exit 1
    }
}

release="$tmp/public.pem"
other="$tmp/other-public.pem"
p384="$tmp/p384-public.pem"
openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/other.pem"
openssl pkey -in "$tmp/other.pem" -pubout -out "$other"
openssl ecparam -name secp384r1 -genkey -noout -out "$tmp/p384.pem"
openssl pkey -in "$tmp/p384.pem" -pubout -out "$p384"

"$verify" "$dist" "$release" >/dev/null
# A rotation lists both keys, in either order, and may separate them.
cat "$other" "$release" > "$keys"
"$verify" "$dist" "$keys" >/dev/null
{ cat "$release"; echo; cat "$other"; } > "$keys"
"$verify" "$dist" "$keys" >/dev/null
printf '%s' "$(cat "$release")" > "$keys"
"$verify" "$dist" "$keys" >/dev/null

refuse "a different key" "not signed by any of the 1 key" "$dist" "$other"
# Only a file whose every block is a P-256 key gets as far as this refusal.
refuse "a throwaway key against the committed keys" "not signed by any of the" \
    "$dist" "$root/scripts/release-signing.pub"

refuse "a missing key file" "missing or empty: $tmp/absent" "$dist" "$tmp/absent"
: > "$keys"
refuse "an empty key file" "missing or empty: $keys"
printf '\n\n' > "$keys"
refuse "a key file without keys" "no public key in"
sed '$d' "$release" > "$keys"
refuse "a truncated key" "key 1 is truncated"
cat "$release" >> "$keys"
refuse "an unclosed key before another" "key 1 has no END line"
{ echo garbage; cat "$release"; } > "$keys"
refuse "content before a key" "outside a PUBLIC KEY block after key 0"
{ cat "$release"; echo garbage; } > "$keys"
refuse "content after a key" "outside a PUBLIC KEY block after key 1"
{ cat "$release"; printf '%s\n' '-----BEGIN PUBLIC KEY-----' not-a-key '-----END PUBLIC KEY-----'; } > "$keys"
refuse "a malformed key beside the release key" "key 2 is malformed"
cat "$release" "$p384" > "$keys"
refuse "a P-384 key beside the release key" "key 2 is not a P-256 key"

mkdir "$tmp/unsigned"
refuse "a release without checksums" "SHA256SUMS is missing or empty" "$tmp/unsigned" "$release"
cp "$dist/SHA256SUMS" "$tmp/unsigned/SHA256SUMS"
refuse "a release without a signature" "SHA256SUMS.sig is missing or empty" "$tmp/unsigned" "$release"

printf '%s\n' tampered >> "$dist/kixel-v0.0.0-linux-x86_64.tar.gz"
if verify_checksums; then
    echo "release signing: tampered tarball unexpectedly passed checksum verification" >&2
    exit 1
fi

cp "$dist/SHA256SUMS" "$tmp/SHA256SUMS.valid"
printf '%s\n' tampered >> "$dist/SHA256SUMS"
if openssl dgst -sha256 -verify "$tmp/public.pem" \
    -signature "$dist/SHA256SUMS.sig" "$dist/SHA256SUMS" >/dev/null 2>&1; then
    echo "release signing: tampered checksum file unexpectedly verified" >&2
    exit 1
fi
cp "$tmp/SHA256SUMS.valid" "$dist/SHA256SUMS"

printf '\000' | dd of="$dist/SHA256SUMS.sig" bs=1 count=1 conv=notrunc 2>/dev/null
if openssl dgst -sha256 -verify "$tmp/public.pem" \
    -signature "$dist/SHA256SUMS.sig" "$dist/SHA256SUMS" >/dev/null 2>&1; then
    echo "release signing: tampered signature unexpectedly verified" >&2
    exit 1
fi

echo "release signing smoke test passed"
