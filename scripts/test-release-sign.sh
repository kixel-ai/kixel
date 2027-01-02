#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
tmp=$(mktemp -d)
cleanup() {
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM

sign="$root/scripts/release-sign.sh"
verify="$root/scripts/release-verify.sh"

dist="$tmp/dist"
mkdir -p "$dist"
printf '%s\n' first > "$dist/kixel-v0.0.0-linux-aarch64.tar.gz"
printf '%s\n' second > "$dist/kixel-v0.0.0-linux-x86_64.tar.gz"
printf '%s\n' third > "$dist/kixel-v0.0.0-macos-aarch64.tar.gz"

openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/key.pem"
"$sign" "$dist" "$tmp/key.pem" "$tmp/public.pem"

expected=$(cat <<'EOF'
kixel-v0.0.0-linux-aarch64.tar.gz
kixel-v0.0.0-linux-x86_64.tar.gz
kixel-v0.0.0-macos-aarch64.tar.gz
EOF
)
actual=$(
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            (*'  '*)
                digest=${line%%'  '*}
                filename=${line#*'  '}
                ;;
            (*)
                echo "release signing: unexpected SHA256SUMS line format: $line" >&2
                exit 1
                ;;
        esac
        case "$digest" in
            (*[!0123456789abcdef]*)
                echo "release signing: non-lowercase-hex digest in SHA256SUMS: $digest" >&2
                exit 1
                ;;
        esac
        [ "${#digest}" -eq 64 ] || {
            echo "release signing: digest length is not 64: $digest" >&2
            exit 1
        }
        printf '%s\n' "$filename"
    done < "$dist/SHA256SUMS"
)
[ "$actual" = "$expected" ] || {
    echo "release signing: checksum asset order is not deterministic" >&2
    exit 1
}

keys="$tmp/keys.pem"

# refuse NAME DIAGNOSTIC [DIST [PUBLIC_KEYS]]
refuse() {
    if "$verify" "${3-$dist}" "${4-$keys}" >/dev/null 2>"$tmp/refusal"; then
        echo "release signing: $1 unexpectedly verified" >&2
        exit 1
    fi
    grep -qF "$2" "$tmp/refusal" || {
        echo "release signing: $1 was refused for another reason: $(cat "$tmp/refusal")" >&2
        exit 1
    }
}

# refuse_sign NAME DIAGNOSTIC DIST KEY
refuse_sign() {
    if "$sign" "$3" "$4" >/dev/null 2>"$tmp/refusal"; then
        echo "release signing: $1 unexpectedly signed" >&2
        exit 1
    fi
    grep -qF "$2" "$tmp/refusal" || {
        echo "release signing: $1 was refused for another reason: $(cat "$tmp/refusal")" >&2
        exit 1
    }
}

# sign_custom_sums TARGET_DIR SUMS_CONTENT
sign_custom_sums() {
    mkdir -p "$1"
    cp "$dist"/*.tar.gz "$1/"
    printf '%s\n' "$2" > "$1/SHA256SUMS"
    openssl dgst -sha256 -sign "$tmp/key.pem" -out "$1/SHA256SUMS.sig" "$1/SHA256SUMS"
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
# CRLF-formatted public key PEM files must still parse cleanly.
awk '{ printf "%s\r\n", $0 }' "$release" > "$keys"
"$verify" "$dist" "$keys" >/dev/null

# release-sign.sh refusals
mkdir "$tmp/empty-dist"
mkdir "$tmp/bad-dist"
ln -s "$dist/kixel-v0.0.0-linux-aarch64.tar.gz" "$tmp/bad-dist/link.tar.gz"
refuse_sign "a symlink" "not a regular file" "$tmp/bad-dist" "$tmp/key.pem"
rm "$tmp/bad-dist/link.tar.gz"
touch "$tmp/bad-dist/bad name.tar.gz"
refuse_sign "an ambiguous archive name" "invalid archive filename" "$tmp/bad-dist" "$tmp/key.pem"

# Exercise the digest guard independently of the installed SHA-256 tool.
mkdir "$tmp/bin"
printf '%s\n' '#!/bin/sh' 'echo "deadbeef  -"' > "$tmp/bin/sha256sum"
chmod +x "$tmp/bin/sha256sum"
cp -R "$dist" "$tmp/bad-hash"
# Bash 3.2 as /bin/sh (macOS) keeps an assignment before a function call.
(
    PATH="$tmp/bin:$PATH"
    refuse_sign "a truncated hash" "invalid SHA-256 output" "$tmp/bad-hash" "$tmp/key.pem"
    refuse "a truncated hash" "invalid SHA-256 output" "$dist" "$release"
)

refuse_sign "a P-384 signing key" "not a P-256 EC key" "$dist" "$tmp/p384.pem"
refuse_sign "a public key passed as signing key" "not a P-256 EC key" "$dist" "$release"
refuse_sign "an empty dist directory" "no .tar.gz release assets found" "$tmp/empty-dist" "$tmp/key.pem"
refuse_sign "a missing dist directory" "distribution directory does not exist" "$tmp/no-such-dist" "$tmp/key.pem"
refuse_sign "a missing signing key" "release signing key is missing or empty" "$dist" "$tmp/no-such-key.pem"

# release-verify.sh key and signature refusals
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

# release-verify.sh archive and tamper refusals
cp -R "$dist" "$tmp/tampered-tar"
printf '%s\n' tampered >> "$tmp/tampered-tar/kixel-v0.0.0-linux-x86_64.tar.gz"
refuse "a tampered tarball" "checksum mismatch for kixel-v0.0.0-linux-x86_64.tar.gz" \
    "$tmp/tampered-tar" "$release"

cp -R "$dist" "$tmp/missing-tar"
rm "$tmp/missing-tar/kixel-v0.0.0-macos-aarch64.tar.gz"
refuse "a missing listed tarball" "listed archive is missing: kixel-v0.0.0-macos-aarch64.tar.gz" \
    "$tmp/missing-tar" "$release"

cp -R "$dist" "$tmp/unlisted-tar"
printf '%s\n' extra > "$tmp/unlisted-tar/kixel-v0.0.0-extra.tar.gz"
refuse "an unlisted tarball" "unlisted release archive in" \
    "$tmp/unlisted-tar" "$release"

cp -R "$dist" "$tmp/unlisted-hidden"
printf '%s\n' hidden > "$tmp/unlisted-hidden/.hidden.tar.gz"
refuse "a hidden unlisted tarball" "unlisted release archive in" \
    "$tmp/unlisted-hidden" "$release"

cp -R "$dist" "$tmp/dot-tar"
touch "$tmp/dot-tar/.tar.gz"
refuse "a bare .tar.gz" "unlisted release archive in" "$tmp/dot-tar" "$release"

cp -R "$dist" "$tmp/newline-tar"
touch "$tmp/newline-tar/kixel-v0.0.0-linux-x86_64.tar.gz
extra.tar.gz"
refuse "a multiline archive name" "invalid archive filename" "$tmp/newline-tar" "$release"

cp -R "$dist" "$tmp/link-tar"
archive=kixel-v0.0.0-linux-x86_64.tar.gz
rm "$tmp/link-tar/$archive"
ln -s "$dist/$archive" "$tmp/link-tar/$archive"
refuse "a listed symlink" "listed archive is missing" "$tmp/link-tar" "$release"

cp -R "$dist" "$tmp/dir-tar"
mkdir "$tmp/dir-tar/kixel-v0.0.0-dir.tar.gz"
refuse "a directory disguised as a tarball" "release archive is not a regular file" \
    "$tmp/dir-tar" "$release"

cp -R "$dist" "$tmp/tampered-sums"
printf '%s\n' tampered >> "$tmp/tampered-sums/SHA256SUMS"
refuse "a tampered checksum file" "not signed by any of the 1 key" \
    "$tmp/tampered-sums" "$release"

cp -R "$dist" "$tmp/tampered-sig"
printf '\000' | dd of="$tmp/tampered-sig/SHA256SUMS.sig" bs=1 count=1 conv=notrunc 2>/dev/null
refuse "a tampered signature" "not signed by any of the 1 key" \
    "$tmp/tampered-sig" "$release"

# Signed SHA256SUMS format refusals
first_line=$(head -n 1 "$dist/SHA256SUMS")
first_digest=${first_line%%'  '*}
first_file=${first_line#*'  '}
upper_digest=$(printf '%s' "$first_digest" | tr 'abcdef' 'ABCDEF')

cp -R "$dist" "$tmp/binary"
printf '\000' >> "$tmp/binary/SHA256SUMS"
openssl dgst -sha256 -sign "$tmp/key.pem" -out "$tmp/binary/SHA256SUMS.sig" "$tmp/binary/SHA256SUMS"
refuse "a signed NUL" "invalid binary SHA256SUMS" "$tmp/binary" "$release"

sign_custom_sums "$tmp/not-archive" "$first_digest  README"
refuse "a non-archive entry" "invalid filename in SHA256SUMS" "$tmp/not-archive" "$release"

sign_custom_sums "$tmp/bad-hex-len" "deadbeef  $first_file"
refuse "a signed truncated digest" "invalid SHA-256 digest in SHA256SUMS" \
    "$tmp/bad-hex-len" "$release"

sign_custom_sums "$tmp/bad-hex-upper" "$upper_digest  $first_file"
refuse "a signed uppercase digest" "invalid SHA-256 digest in SHA256SUMS" \
    "$tmp/bad-hex-upper" "$release"

sign_custom_sums "$tmp/bad-sep" "$first_digest $first_file"
refuse "a signed single-space separator" "malformed SHA256SUMS line" \
    "$tmp/bad-sep" "$release"

sign_custom_sums "$tmp/bad-path" "$first_digest  ../$first_file"
refuse "a signed path traversal filename" "invalid filename in SHA256SUMS" \
    "$tmp/bad-path" "$release"

sign_custom_sums "$tmp/bad-backslash" "$first_digest  ..\\$first_file"
refuse "a signed backslash filename" "invalid filename in SHA256SUMS" \
    "$tmp/bad-backslash" "$release"

sign_custom_sums "$tmp/dup-entry" "$(printf '%s\n%s' "$first_line" "$first_line")"
refuse "a signed duplicate checksum entry" "duplicate entry in SHA256SUMS" \
    "$tmp/dup-entry" "$release"

echo "release signing smoke test passed"
