#!/usr/bin/env bash
# Build the one native QUIC transport used by the TUIC outbound.
# Source pins match the existing SFA-Mieru native engine; no service changes.
set -Eeuo pipefail
W=${1:?Usage: scripts/build-native-ngtcp2.sh /absolute/build/work}
mkdir -p "$W/src" "$W/build" "$W/install"
W=$(cd "$W" && pwd)
fetch_pin() {
  local url="$1" sha="$2" dst="$3"
  if [ ! -d "$dst/.git" ]; then
    git init -q "$dst"
    git -C "$dst" remote add origin "$url"
  fi
  git -C "$dst" fetch --depth=1 origin "$sha"
  git -C "$dst" checkout --detach FETCH_HEAD
  test "$(git -C "$dst" rev-parse HEAD)" = "$sha"
}
fetch_pin https://github.com/google/boringssl.git ed9209cff8b5a2fbc6c10050f29b3355048bda85 "$W/src/boringssl"
fetch_pin https://github.com/ngtcp2/ngtcp2.git 6a22a4d7a111f6b52391910e40ad3681a09cfb9c "$W/src/ngtcp2"
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
python3 "$repo/scripts/prepare-ngtcp2-brutal.py" "$W/src/ngtcp2"
fetch_pin https://github.com/ngtcp2/nghttp3.git dc83309ca5fd2beb91cc5c030a2d30525e9f2a00 "$W/src/nghttp3"
# Fetch the exact structured-field parser gitlink recorded in nghttp3.
git -C "$W/src/nghttp3" submodule update --init --depth 1 lib/sfparse
test -f "$W/src/nghttp3/lib/sfparse/sfparse.c"
common=(-DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DBUILD_TESTING=OFF)
cmake -S "$W/src/boringssl" -B "$W/build/boringssl" -G Ninja "${common[@]}" -DBUILD_SHARED_LIBS=OFF
cmake --build "$W/build/boringssl" --target ssl crypto --parallel "$(nproc)"
ssl=$(find "$W/build/boringssl" -name libssl.a -type f -print -quit)
crypto=$(find "$W/build/boringssl" -name libcrypto.a -type f -print -quit)
test -f "$ssl" && test -f "$crypto"
cmake -S "$W/src/ngtcp2" -B "$W/build/ngtcp2" -G Ninja "${common[@]}" \
 -DCMAKE_INSTALL_PREFIX="$W/install" -DCMAKE_INSTALL_LIBDIR=lib \
 -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON \
 -DENABLE_BORINGSSL=ON -DENABLE_OPENSSL=OFF -DENABLE_GNUTLS=OFF \
 -DENABLE_PICOTLS=OFF -DENABLE_WOLFSSL=OFF \
 -DBORINGSSL_INCLUDE_DIR="$W/src/boringssl/include" \
 -DBORINGSSL_LIBRARIES="$ssl;$crypto"
cmake --build "$W/build/ngtcp2" --parallel "$(nproc)"
cmake --install "$W/build/ngtcp2"
ng="$W/install/lib/libngtcp2.a"
ngssl="$W/install/lib/libngtcp2_crypto_boringssl.a"
test -f "$ng" && test -f "$ngssl"
cmake -S "$W/src/nghttp3" -B "$W/build/nghttp3" -G Ninja "${common[@]}" \
 -DCMAKE_INSTALL_PREFIX="$W/install" -DCMAKE_INSTALL_LIBDIR=lib \
 -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON
cmake --build "$W/build/nghttp3" --parallel "$(nproc)"
cmake --install "$W/build/nghttp3"
h3="$W/install/lib/libnghttp3.a"
test -f "$h3"
sha256sum "$ng" "$ngssl" "$ssl" "$crypto" "$h3"
{
 printf 'export CGO_ENABLED=1\n'
 printf 'export CGO_CFLAGS=%q\n' "-O3 -I$W/install/include -I$W/src/boringssl/include"
 printf 'export CGO_LDFLAGS=%q\n' "$h3 $ngssl $ng $ssl $crypto -lstdc++ -lpthread -ldl -lm"
} > "$W/cgo.env"
