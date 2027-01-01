#!/bin/sh
# Verify that the published installer would accept a signed release.
set -eu

die() {
    echo "release verification: $*" >&2
    exit 1
}

[ "$#" -eq 2 ] || die "usage: $0 DIST INSTALLER"

dist=$1
installer=$2

[ -s "$dist/SHA256SUMS" ] || die "SHA256SUMS is missing or empty in $dist"
[ -s "$dist/SHA256SUMS.sig" ] || die "SHA256SUMS.sig is missing or empty in $dist"
[ -s "$installer" ] || die "installer is missing or empty: $installer"

# The installer is only read as text, never run. Its KEYS="..." holds one base64
# public key per line.
keys=$(awk '
    !inside && /^KEYS="/ { inside = 1; found = 1; sub(/^KEYS="/, "") }
    inside {
        closing = index($0, "\"")
        print closing ? substr($0, 1, closing - 1) : $0
        if (closing) { closed = 1; exit }
    }
    END { if (!found || !closed) exit 1 }
' "$installer") || die "installer has no KEYS assignment"

temporary_key=$(mktemp)
cleanup() {
    rm -f "$temporary_key"
}
trap cleanup EXIT HUP INT TERM

count=0
verified=
while IFS= read -r key; do
    [ -n "$key" ] || continue
    count=$((count + 1))
    printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$key" > "$temporary_key"
    openssl pkey -pubin -in "$temporary_key" -noout >/dev/null 2>&1 ||
        die "installer key $count is not a public key"
    if openssl dgst -sha256 -verify "$temporary_key" \
        -signature "$dist/SHA256SUMS.sig" "$dist/SHA256SUMS" >/dev/null 2>&1; then
        verified=1
    fi
done <<EOF_KEYS
$keys
EOF_KEYS

[ "$count" -gt 0 ] || die "installer has no release key"
[ -n "$verified" ] || die "SHA256SUMS is not signed by any of the installer's $count release key(s)"
echo "release verification: the installer accepts this signature"
