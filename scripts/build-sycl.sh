#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${STCLI_OUT_DIR:-$ROOT/dist}"
mkdir -p "$OUT_DIR"

TMP_OBJ=$(mktemp -d)
trap 'rm -rf "$TMP_OBJ"' EXIT

gcc -O2 -g0 -DZSTD_DISABLE_ASM -DZSTD_MULTITHREAD=0 -DZSTD_LEGACY_SUPPORT=0 -w -c \
  "$ROOT/vendor/zstd.c" -o "$TMP_OBJ/zstd.o"
gcc -O2 -g0 -Wall -Wextra -Werror -DGPU_ID_SYCL -fstack-protector-strong \
  -D_FORTIFY_SOURCE=2 -c "$ROOT/src/gpu_id.c" -o "$TMP_OBJ/gpu_id_sycl_main.o"
icpx -std=c++17 -O2 -g0 -Wall -Wextra -Werror -fsycl \
  -fstack-protector-strong -Wl,-z,relro,-z,now \
  "$TMP_OBJ/gpu_id_sycl_main.o" "$TMP_OBJ/zstd.o" "$ROOT/src/gpu_id_sycl.cpp" -ldl \
  -o "$OUT_DIR/stcli-linux-x86_64-sycl"
