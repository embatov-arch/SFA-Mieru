#!/usr/bin/env bash
set -Eeuo pipefail
tool="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64"
sys="$tool/sysroot/usr"
pkg="$PWD/native-out"
mkdir -p "$pkg"
cp zeptun/include/zeptun.h "$pkg/"
(
    cd zeptun
    git apply ../r1/r1.patch
    # Link the PIC archive into libbox.so. Android pthreads require Bionic.
    python3 - <<'PY'
from pathlib import Path
p=Path('build.zig')
s=p.read_text()
old='    b.installArtifact(main.static_lib);'
assert s.count(old)==1
p.write_text(s.replace(old,old+'''
    const r1 = b.step("r1-static", "Android R1 archive for libbox");
    r1.dependOn(&b.addInstallArtifact(main.static_lib, .{}).step);'''))
PY
    cat > android-libc.txt <<CONF
include_dir=$sys/include
sys_include_dir=$sys/include/aarch64-linux-android
crt_dir=$sys/lib/aarch64-linux-android/24
cc_dir=$($tool/bin/aarch64-linux-android24-clang -print-resource-dir)/lib/linux
msvc_lib_dir=
kernel32_lib_dir=
darwin_sdk_dir=
CONF
    zig build r1-static -Dtarget=aarch64-linux-android -Doptimize=fast -Dmobile=true \
        -Dandroid-libc="$PWD/android-libc.txt"
    cp zig-out/lib/libzeptun.a "$pkg/"
)
"$tool/bin/llvm-nm" --defined-only "$pkg/libzeptun.a" > "$RUNNER_TEMP/r1-symbols.txt"
for symbol in zeptun_install_box zeptun_create_from_json zeptun_start zeptun_network_changed r1_join r1_new_pool r1_acquire r1_release r1_delete_pool; do
    grep -E " [Tt] ${symbol}$" "$RUNNER_TEMP/r1-symbols.txt"
done
sha256sum "$pkg/libzeptun.a"
