#!/usr/bin/env bash
set -Eeuo pipefail
TARGET=${1:?linux or android}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W="$ROOT/.native/$TARGET"
mkdir -p "$W/src" "$W/build" "$W/install"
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

fetch_pin https://github.com/ngtcp2/nghttp3.git dc83309ca5fd2beb91cc5c030a2d30525e9f2a00 "$W/src/nghttp3"
git -C "$W/src/nghttp3" submodule update --init --depth 1 lib/sfparse

python3 "$ROOT/native-core/scripts/prepare-ngtcp2-brutal.py" "$W/src/ngtcp2"

COMMON=(-DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DBUILD_TESTING=OFF)
case "$TARGET" in
 linux) EXTRA=(); RUNTIME='-lstdc++ -lpthread -ldl' ;;
 android)
  : "${ANDROID_NDK_HOME:?Android NDK required}"
  EXTRA=(-DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24 -DANDROID_STL=c++_static)
  TOOL="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang++"
  CXXSTATIC=$("$TOOL" -print-file-name=libc++_static.a)
  CXXABI=$("$TOOL" -print-file-name=libc++abi.a)
  test -f "$CXXSTATIC" && test -f "$CXXABI"
  RUNTIME="$CXXSTATIC $CXXABI -ldl -lm -llog"
  ;;
 *) echo "Unknown target: $TARGET" >&2; exit 2 ;;
esac
# Use the upstream default allocator without process-wide weak hooks that
# could otherwise accidentally bind to Cronet's copy of BoringSSL.
if [ "$TARGET" = android ]; then
  python3 "$ROOT/ci/boringssl-private-allocator.py" "$W/src/boringssl/crypto/mem.cc"
fi
cmake -S "$W/src/boringssl" -B "$W/build/boringssl" -G Ninja "${COMMON[@]}" "${EXTRA[@]}" -DBUILD_SHARED_LIBS=OFF
cmake --build "$W/build/boringssl" --target ssl crypto --parallel "$(nproc)"
SSL=$(find "$W/build/boringssl" -name libssl.a -type f -print -quit)
CRYPTO=$(find "$W/build/boringssl" -name libcrypto.a -type f -print -quit)
test -f "$SSL" && test -f "$CRYPTO"
cmake -S "$W/src/ngtcp2" -B "$W/build/ngtcp2" -G Ninja "${COMMON[@]}" "${EXTRA[@]}" \
 -DCMAKE_INSTALL_PREFIX="$W/install" -DCMAKE_INSTALL_LIBDIR=lib \
 -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON \
 -DENABLE_BORINGSSL=ON -DENABLE_OPENSSL=OFF -DENABLE_GNUTLS=OFF \
 -DENABLE_PICOTLS=OFF -DENABLE_WOLFSSL=OFF \
 -DBORINGSSL_INCLUDE_DIR="$W/src/boringssl/include" \
 -DBORINGSSL_LIBRARIES="$SSL;$CRYPTO"
cmake --build "$W/build/ngtcp2" --parallel "$(nproc)"
cmake --install "$W/build/ngtcp2"
NG="$W/install/lib/libngtcp2.a"
NGSSL="$W/install/lib/libngtcp2_crypto_boringssl.a"
test -f "$NG" && test -f "$NGSSL"

cmake -S "$W/src/nghttp3" -B "$W/build/nghttp3" -G Ninja "${COMMON[@]}" "${EXTRA[@]}" \
 -DCMAKE_INSTALL_PREFIX="$W/install" -DCMAKE_INSTALL_LIBDIR=lib \
 -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON

cmake --build "$W/build/nghttp3" --parallel "$(nproc)"
cmake --install "$W/build/nghttp3"

H3="$W/install/lib/libnghttp3.a"
test -f "$H3"

sha256sum "$NG" "$NGSSL" "$SSL" "$CRYPTO" "$H3"

if [ "$TARGET" = android ]; then
  bash "$ROOT/ci/isolate-android.sh" "$W" "$NGSSL" "$NG" "$SSL" "$CRYPTO" "$CXXSTATIC" "$CXXABI"
  LINK_FLAGS="$W/build/mirzaquic-private/libmirzaquic-private.a -ldl -lm -llog"
else
  LINK_FLAGS="$NGSSL $NG $SSL $CRYPTO $RUNTIME"
fi
{
 printf 'CGO_CFLAGS=-O3 -I%s/include -I%s/include\n' "$W/install" "$W/src/boringssl"
 printf 'CGO_LDFLAGS=%s\n' "$LINK_FLAGS"
} > "$W/cgo.env"
cat "$W/cgo.env" >> "${GITHUB_ENV:?Run in GitHub Actions}"
