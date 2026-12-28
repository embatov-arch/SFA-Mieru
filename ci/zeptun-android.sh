#!/usr/bin/env bash
set -Eeuo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
test "$(git -C r1 rev-parse HEAD)" = e1f5b4af7aaaacf469b424758e6d5719855d716f
test "$(git -C zeptun rev-parse HEAD)" = ec93fcce9b5554bfc420f04fb22b5ed57cc1a41c
echo '5c8eedc36126eab44c2f9d72e29529dabe73da3b5ea5fbae72560bbec0872b4e  r1/r1.patch' | sha256sum -c -
tool="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64"
sys="$tool/sysroot/usr"
pkg="$root/sing-box/protocol/zeptun"
(
    cd sing-box
    git apply ../r1/core.patch
    mkdir "$pkg"
    cp ../r1/{inbound.go,router.go,bind.c} ../modules/zeptun/mobile.go ../zeptun/include/zeptun.h "$pkg/"
    git apply ../ci/r1-android.patch
    grep -F 'zeptun.RegisterInbound(registry)' include/registry.go
    if grep -F 'sing-box/protocol/tun"' include/registry.go; then exit 1; fi
)
(
    cd zeptun
    git apply ../r1/r1.patch
    python3 ../r1/bridge.py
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
for symbol in zeptun_install_box zeptun_create_from_json zeptun_start zeptun_network_changed; do
    grep -E " [Tt] ${symbol}$" "$RUNNER_TEMP/r1-symbols.txt"
done
sha256sum "$pkg/libzeptun.a"
