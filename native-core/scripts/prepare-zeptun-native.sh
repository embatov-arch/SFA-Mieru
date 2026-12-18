#!/usr/bin/env bash
set -Eeuo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
src=${1:?Usage: scripts/prepare-zeptun-native.sh /path/to/clean/zeptun}
test "$(git -C "$src" rev-parse HEAD)" = "7b584572a46facce35cbc2ba1657fa4ce1973d13" || { echo "Wrong Zeptun revision" >&2; exit 1; }
test -z "$(git -C "$src" status --porcelain)" || { echo "Zeptun checkout must be clean" >&2; exit 1; }
patch="$repo/third_party/zeptun/0001-native-udp.patch"
git -C "$src" apply --check "$patch"
git -C "$src" apply "$patch"
patch="$repo/third_party/zeptun/0002-native-tcp.patch"
git -C "$src" apply --check "$patch"
git -C "$src" apply "$patch"
patch="$repo/third_party/zeptun/0003-native-stream.patch"
git -C "$src" apply --check "$patch"
git -C "$src" apply "$patch"
echo "Applied TCP stream and UDP transport APIs. Validate: zig build test-ffi"

patch="$repo/third_party/zeptun/0004-network-monitor.patch"
git -C "$src" apply --check "$patch"
git -C "$src" apply "$patch"
