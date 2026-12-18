#!/usr/bin/env bash
set -Eeuo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
src=${1:?Usage: scripts/prepare-alpha17-router.sh /path/to/clean/sing-box}
test "$(git -C "$src" rev-parse HEAD)" = "fcb5e9cd7eff1c0db45843c2e446783df2f7683e" || { echo "Wrong sing-box revision; alpha.17 required" >&2; exit 1; }
test -z "$(git -C "$src" status --porcelain)" || { echo "sing-box checkout must be clean" >&2; exit 1; }
patch="$repo/third_party/sing-box/0001-native-handoff.patch"
git -C "$src" apply --check "$patch"
git -C "$src" apply "$patch"
gofmt -w "$src/route/native_handoff.go" "$src/route/native_handoff_test.go"
patch="$repo/third_party/sing-box/0002-native-platform-fd.patch"
git -C "$src" apply --check "$patch"
git -C "$src" apply "$patch"
gofmt -w "$src/experimental/libbox/service.go"
