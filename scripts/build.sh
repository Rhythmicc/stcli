#!/usr/bin/env bash
# Cross-compile stcli binaries for all supported architectures using Zig.
# Run in a fresh workspace containing only this public source tree and Zig.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${STCLI_OUT_DIR:-$ROOT/dist}"
ZIG_BIN="${STCLI_ZIG:-${GPU_ID_ZIG:-$(command -v zig || true)}}"
: "${ZIG_BIN:?Set STCLI_ZIG (or GPU_ID_ZIG) or ensure zig is in PATH}"

mkdir -p "$OUT_DIR"

LINUX_FLAGS=(-O2 -g0 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -ffunction-sections -fdata-sections -Wl,-z,relro,-z,now -Wl,--gc-sections)
ZSTD_FLAGS=(-O2 -g0 -DZSTD_DISABLE_ASM -DZSTD_MULTITHREAD=0 -DZSTD_LEGACY_SUPPORT=0 -ffunction-sections -fdata-sections -w -c)

TMP_OBJ=$(mktemp -d)
trap 'rm -rf "$TMP_OBJ"' EXIT

build_linux() {
  local target="$1"
  local out="$2"
  "$ZIG_BIN" cc -target "$target" "${ZSTD_FLAGS[@]}" "$ROOT/vendor/zstd.c" -o "$TMP_OBJ/zstd-${out}.o"
  "$ZIG_BIN" cc -target "$target" "${LINUX_FLAGS[@]}" "$ROOT/src/gpu_id.c" "$TMP_OBJ/zstd-${out}.o" -ldl -o "$OUT_DIR/$out"
}

build_linux x86_64-linux-gnu.2.17 stcli-linux-x86_64
build_linux aarch64-linux-gnu.2.17 stcli-linux-aarch64
build_linux loongarch64-linux-gnu.2.36 stcli-linux-loongarch64
build_linux riscv64-linux-gnu.2.27 stcli-linux-riscv64

"$ZIG_BIN" cc -target x86_64-windows-gnu "${ZSTD_FLAGS[@]}" "$ROOT/vendor/zstd.c" -o "$TMP_OBJ/zstd-win.o"
"$ZIG_BIN" cc -target x86_64-windows-gnu -O2 -g0 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -Wl,--gc-sections \
  "$ROOT/src/gpu_id.c" "$TMP_OBJ/zstd-win.o" -lbcrypt -o "$OUT_DIR/stcli-windows-x86_64.exe"
rm -f "$OUT_DIR/stcli-windows-x86_64.pdb"
