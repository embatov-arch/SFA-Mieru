#!/usr/bin/env bash
set -Eeuo pipefail

# Opt-in ABI verification; does not install or activate Zeptun.
cd "$(dirname "$0")/.."
case "$(uname -s):$(uname -m)" in
  Linux:x86_64)
    arch=x86_64
    digest=a49e17afea6d113b0924863a1426660deed192c7d8dab404a6541b844ee5fb17 ;;
  Linux:aarch64)
    arch=arm64
    digest=576738c417717be687c28272d7e2ea63e57a1b96bebafe159209b1f3348cd7c5 ;;
  *) echo "Unsupported ABI probe target" >&2; exit 1 ;;
esac
for cmd in curl sha256sum git go; do command -v "$cmd" >/dev/null; done
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
version=v1.1.3
url="https://github.com/Noisemux/zeptun/releases/download/$version"
curl --fail --location --retry 2 "$url/libzeptun-linux-$arch.a" -o "$work/libzeptun.a"
printf '%s  %s\n' "$digest" "$work/libzeptun.a" | sha256sum -c -
curl --fail --location --retry 2 "https://raw.githubusercontent.com/Noisemux/zeptun/$version/include/zeptun.h" -o "$work/zeptun.h"
test "$(git hash-object "$work/zeptun.h")" = 6383804975bea4b33a272089137bdee12998ca54
CGO_ENABLED=1 CGO_CFLAGS="-I$work" CGO_LDFLAGS="$work/libzeptun.a -lpthread -ldl -lm" \
  go test -count=1 -tags with_zeptun -v ./core/transport/zeptun
