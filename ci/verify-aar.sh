#!/usr/bin/env bash
set -euo pipefail
a=out/libbox.aar
unzip -tq "$a"
unzip -Z1 "$a" > "$RUNNER_TEMP/aar-files"
grep -Fx classes.jar "$RUNNER_TEMP/aar-files"
grep -Fx jni/arm64-v8a/libbox.so "$RUNNER_TEMP/aar-files"
so=$(mktemp)
trap 'rm -f "$so"' EXIT
unzip -p "$a" jni/arm64-v8a/libbox.so > "$so"
readelf -h "$so" | grep -E 'Machine:[[:space:]]+AArch64'
readelf -d "$so" > "$RUNNER_TEMP/r1-libbox-dynamic.txt"
if grep -Eq 'NEEDED.*\[(libzeptun|libssl|libcrypto|libngtcp2|libc\+\+_shared)[^]]*\]' "$RUNNER_TEMP/r1-libbox-dynamic.txt"; then
    echo 'Unexpected native dependency' >&2
    exit 1
fi
grep -aFq 'Zeptun R1 active on ' "$so"
grep -aFq "shared TCP/UDP ${R1:0:8}" "$so"
if grep -aEq 'mirzaquic/ngtcp2|with_ngtcp2|ngtcp2_conn_client_new' "$so"; then
    echo 'Unexpected custom TUIC transport in libbox' >&2
    exit 1
fi
echo "LIBBOX_ELF=PASS R1=${R1:0:8}"
