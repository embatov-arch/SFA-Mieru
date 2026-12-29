#!/usr/bin/env bash
set -euo pipefail
python3 ci/apk-verify.py
tools=$(find "$ANDROID_HOME/build-tools" -name apksigner -type f | sort -V | tail -n 1)
test -n "$tools"
"$tools" verify --verbose --print-certs dist/*.apk | tee "$RUNNER_TEMP/apk-cert.txt"
grep -Fxi "Signer #1 certificate SHA-256 digest: $CERT" "$RUNNER_TEMP/apk-cert.txt"
aapt=$(dirname "$tools")/aapt
"$aapt" dump badging dist/*.apk > "$RUNNER_TEMP/apk-badging.txt"
grep -F "package: name='io.nekohasekai.sfa.quicv2.release' versionCode='$VERSION_CODE'" "$RUNNER_TEMP/apk-badging.txt"
sha256sum dist/*.apk
