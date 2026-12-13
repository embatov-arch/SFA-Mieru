#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT/sing-box"
test "$(git rev-parse HEAD)" = fcb5e9cd7eff1c0db45843c2e446783df2f7683e
git apply --check "$ROOT/ci/tuic-outbound.patch"
git apply "$ROOT/ci/tuic-outbound.patch"
cp "$ROOT"/modules/mirzaquic-purego-overlay/*.go protocol/tuic/
go mod edit -require=mirzaquic/purego@v0.0.0 -replace="mirzaquic/purego=$ROOT/modules/mirzaquic-purego"
