#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BOX="$ROOT/sing-box"
test "$(git -C "$BOX" rev-parse HEAD)" = fcb5e9cd7eff1c0db45843c2e446783df2f7683e

rsync -a --delete --exclude=.git \
 "$ROOT/native-core/third_party/sing-box/" "$BOX/"

mkdir -p "$ROOT/mqvpn"
cp -a "$ROOT/native-core/third_party/mqvpn/." "$ROOT/mqvpn/"

git -C "$BOX" tag -f v1.15.0-alpha.17
