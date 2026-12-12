#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BOX="$ROOT/sing-box"
cd "$BOX"
test "$(git rev-parse HEAD)" = fcb5e9cd7eff1c0db45843c2e446783df2f7683e
git apply --check "$ROOT/ci/tuic-outbound.patch"
git apply "$ROOT/ci/tuic-outbound.patch"
cp "$ROOT"/modules/mirzaquic-overlay/*.go protocol/tuic/
go mod edit -require=mirzaquic/ngtcp2@v0.0.0 -replace="mirzaquic/ngtcp2=$ROOT/modules/mirzaquic"
git tag -f v1.15.0-alpha.17
# The overlay is for with_ngtcp2 builds, without other experimental modules.
go mod tidy
