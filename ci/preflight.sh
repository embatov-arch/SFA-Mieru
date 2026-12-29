#!/usr/bin/env bash
set -euo pipefail
: "${SFA_KEYSTORE:?missing signing keystore}" "${SFA_PASSWORD:?missing signing password}"
umask 077
k=$(mktemp)
trap 'rm -f "$k"' EXIT
printf '%s' "$SFA_KEYSTORE" | base64 -d > "$k"
cert=$(keytool -exportcert -keystore "$k" -storepass:env SFA_PASSWORD -alias sfa-quic | sha256sum | cut -d' ' -f1)
echo "cert=$cert" >> "$GITHUB_OUTPUT"
