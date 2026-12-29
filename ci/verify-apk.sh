#!/usr/bin/env bash
set -euo pipefail
python3 ci/apk-verify.py
tools=$(find "$ANDROID_HOME/build-tools" -name apksigner -type f | sort -V | tail -n 1)
test -n "$tools"
"$tools" verify --verbose --print-certs dist/*.apk | tee "$RUNNER_TEMP/apk-cert.txt"
# Build Tools print either a numbered signer or a signature-scheme label.
# Match only the signing certificate, never the public key or source stamp.
report="$RUNNER_TEMP/apk-cert.txt"
if ! grep -Fxq 'Number of signers: 1' "$report"; then
    echo '::error::Expected exactly one APK signer' >&2
    exit 1
fi
actual=$(sed -nE 's/^(Signer #1|V[1-4](\.[0-9]+)? Signer:) certificate SHA-256 digest: ([[:xdigit:]]{64})$/\3/p' "$report" |
    tr 'A-F' 'a-f' | sort -u)
if [[ ! "$CERT" =~ ^[[:xdigit:]]{64}$ || "$actual" != "${CERT,,}" ]]; then
    echo '::error::Missing or mismatched APK signing certificate SHA-256 digest' >&2
    exit 1
fi
echo 'APK signing certificate matches the release key'
aapt=$(dirname "$tools")/aapt
"$aapt" dump badging dist/*.apk > "$RUNNER_TEMP/apk-badging.txt"
grep -F "package: name='io.nekohasekai.sfa.quicv2.release' versionCode='$VERSION_CODE'" "$RUNNER_TEMP/apk-badging.txt"
sha256sum dist/*.apk
