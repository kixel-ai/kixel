#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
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
