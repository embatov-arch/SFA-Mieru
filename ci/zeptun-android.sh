#!/usr/bin/env bash
set -Eeuo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
Z="$RUNNER_TEMP/zeptun"
NDK="${ANDROID_NDK_HOME:?}"
SYS="$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot"

git clone https://github.com/Noisemux/zeptun.git "$Z"
git -C "$Z" checkout 7b584572a46facce35cbc2ba1657fa4ce1973d13

bash "$ROOT/native-core/scripts/prepare-zeptun-native.sh" "$Z"

cat > "$Z/android-libc.txt" <<LIBC
include_dir=$SYS/usr/include
sys_include_dir=$SYS/usr/include/aarch64-linux-android
crt_dir=$SYS/usr/lib/aarch64-linux-android/24
msvc_lib_dir=
kernel32_lib_dir=
gcc_dir=
LIBC

cd "$Z"

zig build \
  -Dtarget=aarch64-linux-android \
  -Doptimize=ReleaseFast \
  -Dandroid-libc="$Z/android-libc.txt"

test -s "$Z/zig-out/lib/libzeptun.a"

echo "CGO_CFLAGS=${CGO_CFLAGS:-} -I$Z/include" >> "$GITHUB_ENV"
echo "CGO_LDFLAGS=${CGO_LDFLAGS:-} -L$Z/zig-out/lib -lzeptun" >> "$GITHUB_ENV"

echo 'ZEPTUN_ANDROID_STATIC=READY'
