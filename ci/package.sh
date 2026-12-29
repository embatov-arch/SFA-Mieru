#!/usr/bin/env bash
set -Eeuo pipefail
# Keep the existing Android flavor and identity script untouched.
python3 ci/android-app.py
# The release manifest only controls version.properties.
python3 - <<'VERSION'
from pathlib import Path
pins = dict(line.split('=', 1) for line in Path('ci/source-manifest.txt').read_text().splitlines())
path = Path('sing-box-for-android/version.properties')
text = path.read_text()
old_version = 'VERSION_NAME=1.15.0-alpha.17-zeptun-r1-a09bd80b'
if text.count('VERSION_CODE=757') != 1 or text.count(old_version) != 1 or int(pins['version_code']) <= 757:
    raise SystemExit('Unexpected Android version baseline')
text = text.replace('VERSION_CODE=757', 'VERSION_CODE=' + pins['version_code'], 1)
path.write_text(text.replace(old_version, old_version[:-8] + pins['r1'][:8], 1))
VERSION
mkdir -p out sing-box-for-android/app/libs
cp out/libbox.aar sing-box-for-android/app/libs/
cd sing-box-for-android
: "${SFA_KEYSTORE:?missing signing keystore}" "${SFA_PASSWORD:?missing signing password}"
umask 077
trap 'rm -f app/release.keystore local.properties' EXIT
printf '%s' "$SFA_KEYSTORE" | base64 -d > app/release.keystore
printf 'KEYSTORE_PASS=%s\nALIAS_NAME=sfa-quic\nALIAS_PASS=%s\n' "$SFA_PASSWORD" "$SFA_PASSWORD" > local.properties
unset SFA_KEYSTORE SFA_PASSWORD
chmod +x gradlew
./gradlew :app:assembleOtherRelease --no-daemon
files=(app/build/outputs/apk/other/release/*.apk)
test "${#files[@]}" -eq 1
cp "${files[0]}" ../out/release.apk
