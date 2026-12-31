#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
cleanup() {
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM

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
(cd "$dist" && sha256sum -c SHA256SUMS >/dev/null)

printf '%s\n' tampered >> "$dist/kixel-v0.0.0-linux-x86_64.tar.gz"
if (cd "$dist" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
    echo "release signing: tampered tarball unexpectedly passed checksum verification" >&2
    exit 1
fi

printf '\000' | dd of="$dist/SHA256SUMS.sig" bs=1 count=1 conv=notrunc 2>/dev/null
if openssl dgst -sha256 -verify "$tmp/public.pem" \
    -signature "$dist/SHA256SUMS.sig" "$dist/SHA256SUMS" >/dev/null 2>&1; then
    echo "release signing: tampered signature unexpectedly verified" >&2
    exit 1
fi

echo "release signing smoke test passed"
