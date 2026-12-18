#!/usr/bin/env bash
# This script runs on the GitHub Android builder after the native dependencies
# have been compiled. Link the engine and its private dependencies together,
# then localize their definitions except the public MirzaQUIC C ABI.
set -Eeuo pipefail
W=${1:?native work directory}
NGSSL=${2:?}; NG=${3:?}; SSL=${4:?}; CRYPTO=${5:?}
CXXSTATIC=${6:?}; CXXABI=${7:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="${ANDROID_NDK_HOME:?}/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC="$BIN/aarch64-linux-android24-clang"
LD="$BIN/ld.lld"; NM="$BIN/llvm-nm"; OBJ="$BIN/llvm-objcopy"; AR="$BIN/llvm-ar"
SRC="$ROOT/sing-box/transport/ngtcp2"
ENGINE="$SRC/engine.c"
D="$W/build/mirzaquic-private"
mkdir -p "$D"
test -f "$ENGINE"

OBJECTS=()
for src in "$SRC"/*.c; do
  obj="$D/$(basename "${src%.c}").o"
  "$CC" -O3 -fPIC -ffunction-sections -fdata-sections \
    -I"$W/install/include" \
    -I"$W/src/boringssl/include" \
    -c "$src" -o "$obj"
  OBJECTS+=("$obj")
done

"$NM" --format=posix --extern-only --defined-only "${OBJECTS[@]}" \
  | awk '$1 ~ /^(mq_|xqc_|hy2_|tuic_)/ {print $1}' \
  | LC_ALL=C sort -u > "$D/exports.txt"
test -s "$D/exports.txt"
for api in mq_new mq_free mq_step mq_write_some mq_read mq_send_datagram mq_recv_datagram_out mq_wake_new; do
  grep -Fxq "$api" "$D/exports.txt"
done
# Resolve C++ and crypto references before localization; don't pull every
# unused archive member. NDK libunwind is included when available.
ARCHIVES=("$W/install/lib/libnghttp3.a" "$NGSSL" "$NG" "$SSL" "$CRYPTO" "$CXXSTATIC" "$CXXABI")
UNWIND=$("$CC" -print-file-name=libunwind.a)
if [ -f "$UNWIND" ]; then ARCHIVES+=("$UNWIND"); fi
# NDK compiler-rt supplies outlined ARM64 atomics, integer arithmetic,
# and emulated TLS. Resolve these before symbol localization as well.
BUILTINS=$("$CC" -print-libgcc-file-name)
test -f "$BUILTINS"
ARCHIVES+=("$BUILTINS")
printf 'ANDROID_COMPILER_RT=%s\n' "$BUILTINS"
sudo apt-get update -qq
sudo apt-get install -y lld
LD=/usr/bin/ld.lld
"$LD" --version
"$LD" --help | grep -- --force-group-allocation
"$LD" -r --force-group-allocation -o "$D/combined.o" "${OBJECTS[@]}" \
  --start-group "${ARCHIVES[@]}" --end-group
"$OBJ" --keep-global-symbols="$D/exports.txt" "$D/combined.o" "$D/private.o"
"$NM" --format=posix --extern-only --defined-only "$D/private.o" \
  | awk '{print $1}' | LC_ALL=C sort -u > "$D/actual-exports.txt"
diff -u "$D/exports.txt" "$D/actual-exports.txt"
"$NM" --undefined-only "$D/private.o" > "$D/undefined.txt"
# Do not weaken this check: even optional crypto hooks must not resolve
# against Cronet. The pinned source now uses its default allocator.
# Never allow unresolved BoringSSL/ngtcp2 calls to bind to Cronet by accident.
if grep -Eq '[[:space:]](SSL_|TLS_|EVP_|CRYPTO_|ERR_|X509_|BIO_|OPENSSL_|ngtcp2_|nghttp3_|_ZN4bssl)' "$D/undefined.txt"; then
  cat "$D/undefined.txt" >&2
  echo 'Unresolved private crypto/QUIC symbols' >&2; exit 1
fi
# The ARM64 builtins that the previous real build reported must be resolved
# inside this object, not accidentally picked from the other C++ runtime.
if grep -Eq '[[:space:]](__aarch64_[[:alnum:]_]+|__emutls_get_address|__lttf2|__udivti3|__umodti3)$' "$D/undefined.txt"; then
  cat "$D/undefined.txt" >&2
  echo 'Unresolved ARM64 compiler runtime symbols' >&2; exit 1
fi
"$AR" rcs "$D/libmirzaquic-private.a" "$D/private.o"
# Link the complete private object with Android system libraries once before
# gomobile; this detects unresolved runtime dependencies early.

# These callbacks are supplied by cgo during final libbox linking.
# Temporary symbols exist only in the standalone link check.
cat > "$D/check-callbacks.S" <<'ASM'
.text
.global mq_go_verify
mq_go_verify:
    brk #0
.global mq_go_server_certificate
mq_go_server_certificate:
    brk #0
.global mqGoRealmIntercept
mqGoRealmIntercept:
    brk #0
ASM

"$CC" -c "$D/check-callbacks.S" -o "$D/check-callbacks.o"

"$CC" "$D/check-callbacks.o" -shared -Wl,--no-undefined -Wl,--whole-archive "$D/libmirzaquic-private.a" \
  -Wl,--no-whole-archive -ldl -lm -llog -o "$D/link-check.so"
"$BIN/llvm-readelf" -h "$D/link-check.so" > "$D/link-check.elf.txt"
grep -Eq 'Machine:[[:space:]]+AArch64' "$D/link-check.elf.txt"
cat "$D/link-check.elf.txt"
# The engine is already in the archive: do not let cgo compile it a second time.
# The checkout is disposable and the tracked original remains in Git.
mkdir -p "$D/source-backup"
mv "$SRC"/*.c "$D/source-backup/"
printf 'MIRZAQUIC_PRIVATE_ABI_EXPORTS=%s\n' "$(wc -l < "$D/exports.txt")"
echo 'MIRZAQUIC_PRIVATE_LINK_CHECK=PASS'
sha256sum "$D/libmirzaquic-private.a"
