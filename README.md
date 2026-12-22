# stcli

English | [简体中文](README.zh-CN.md)

**stcli** is Solved Tech's open-source, offline command-line utility for GPU workstations and HPC clusters. It provides a single self-contained binary with zero network calls and no embedded private keys for:

- **GPU Device Identification (`stcli gpu-id`)** — Collects hardware-unique GPU identifiers across NVIDIA, AMD, Hygon, Moore Threads, MetaX, Intel, and Lisuan accelerators.
- **Offline License Management (`stcli apply` / `stcli list`)** — Validates, installs, and inspects compact `ST.` license codes for **PanguLU**, **LinglongAMG**, and **XianzhiKrylov**.
- **Matrix Benchmark Packaging (`stcli bench inspect` / `stcli bench pack`)** — Performs streaming validation on 1–32 sparse matrices (`.mtx`, `.csr`, `.bin`) and right-hand sides, and encrypts them into `.stbench` (`STBENCH2`) bundles with Zstandard + X25519/HKDF-SHA256/AES-256-GCM (< 16 MiB peak RAM).

---

## Installation

### Quick Install (Linux)

```sh
ARCH=$(uname -m | tr _ -)
curl -fLo stcli "https://store.solved-tech.com/device-tools/download/linux-${ARCH}/"
chmod +x stcli
./stcli --version
```

### Download from GitHub Releases

Prebuilt binaries, source tarballs, `SHA256SUMS`, and GitHub Build Provenance attestations are published on the [GitHub Releases](https://github.com/Rhythmicc/stcli/releases) page. Verify integrity before running:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

---

## Usage

Running `stcli` with no arguments prints usage help and exits with code `0`.

### 1. Collect GPU Device IDs

Run directly on the target GPU host (or inside a Slurm GPU allocation so device visibility matches the solver):

```sh
./stcli gpu-id
./stcli gpu-id --backend cuda   # Optional explicit backend: cuda|hip|musa|hcr|maca|intel|lisuan
```

Example Slurm invocation:

```sh
srun --immediate=5 -p a100 -N1 -n1 --mem=128M -t 00:01:00 ./stcli gpu-id --backend cuda
```

Each visible GPU is printed as two plain-text lines (header + license identifier with a 4-character Crockford Base32 integrity check):

```text
# cuda | NVIDIA GeForce RTX 5060 Ti
cuda-a1b2c3d4-e5f60718-9a0b1c2d-3e4f5061 [7K3P]
# hip | hygon | Z100
hip-c3d4e5f6-0718293a-b1c2d3e4-f5061223 [Q92T]
```

Paste the output directly into the Solved Tech Store device authorization page.

### 2. Install & Inspect Licenses

Licenses are stored per solver (`PanguLU`, `LinglongAMG`, `XianzhiKrylov`) in:

- User scope (default): `~/.solved-tech/<LibName>/*.key`
- System scope (`--system`): `/etc/solved-tech/<LibName>/*.key`

```sh
# Interactive paste (masks terminal echo with '*')
./stcli apply

# Pass directly as an argument or via stdin
./stcli apply 'ST....'
printf '%s' 'ST....' | ./stcli apply

# Install system-wide
sudo ./stcli apply --system

# Inspect installed licenses
./stcli list
./stcli list --system --json
```

`stcli apply` verifies the envelope and CRC-24 checksum, reconstructs the standard `.key` file, and atomically replaces any existing license for the same `(product, device)` pair without disturbing other GPUs.

### 3. Validate & Encrypt Benchmark Matrices

```sh
# Validate individual matrices (supports explicit matrix:rhs pairing)
./stcli bench inspect -m case1.mtx -m case2.mtx:case2_rhs.mtx

# Scan a directory (auto-pairs <name>_rhs.mtx, <name>_b.mtx, <name>.rhs, <name>.vec)
./stcli bench inspect --dir ./my_cases

# Stream-compress and encrypt into an STBENCH2 bundle for web resumable upload
./stcli bench pack --dir ./my_cases -o my_cases.stbench
./stcli bench pack -m a.mtx -m b.mtx:b_rhs.mtx -o bundle.stbench
```

By default, `bench inspect` and `bench pack` stream-validate every `.mtx` and RHS entry (catching out-of-bounds indices, 0-based indices, `NaN`/`Inf`, skew-symmetric diagonal entries, `nnz` mismatches, and RHS dimension mismatches) while preserving original file bytes verbatim. Useful flags:

- `--quick` — Validate headers and dimensions only (for pre-verified very large matrices).
- `--no-auto-rhs` — Disable automatic directory RHS pairing.
- `--json` — Emit machine-readable JSON summaries.

---

## Supported Platforms

### Prebuilt Binaries

| Binary | Target | Baseline |
| --- | --- | --- |
| `stcli-linux-x86_64` | Linux x86_64 | glibc 2.17+ |
| `stcli-linux-aarch64` | Linux ARM64 | glibc 2.17+ |
| `stcli-linux-loongarch64` | Linux LoongArch64 | glibc 2.36+ |
| `stcli-linux-riscv64` | Linux RISC-V 64 | glibc 2.27+ |
| `stcli-windows-x86_64.exe` | Windows x64 | Windows 10/11 (NVIDIA, AMD, Intel, Moore Threads, MetaX, Lisuan) |

### GPU Backends & Runtime Discovery

All Linux builds dynamically load vendor drivers at runtime (`dlopen`)—no vendor SDK headers are required at compile time.

| Backend | Accelerators | Linux Runtime | Windows Runtime | Linux SDK Env Roots |
| --- | --- | --- | --- | --- |
| `cuda` | NVIDIA | `libcuda.so.1`, `libnvidia-ml.so.1` | `nvcuda.dll`, `nvml.dll` | `CUDA_HOME`, `CUDA_PATH` |
| `hip` | AMD ROCm, Hygon DTK | `libamdhip64.so` (`.so.4`–`.so.7`) | `amdhip64_7.dll`, `amdhip64_6.dll`, `amdhip64.dll` | `ROCM_PATH`, `HIP_PATH`, `DTK_ROOT` |
| `musa` | Moore Threads | `libmusa.so.1` | `musa.dll` | `MUSA_HOME`, `MUSA_PATH` |
| `hcr` (`maca`) | MetaX MACA / HPCC | `libmcruntime.so`, `libmxsml.so.2`, `libhcruntime.so` | `mcruntime.dll`, `hcruntime.dll` | `MACA_PATH`, `HPCC_PATH` |
| `intel` | Intel GPU (Level Zero) | `libze_loader.so.1` | `ze_loader.dll` | `ONEAPI_ROOT` |
| `lisuan` | Lisuan (OpenCL) | `libOpenCL.so.1` | `OpenCL.dll` | — |

On Linux, every backend searches for its runtime library in a uniform, deterministic order:

1. `LD_LIBRARY_PATH` (directory-first)
2. Explicit SDK environment variables (`ROCM_PATH`, `MUSA_HOME`, `MACA_PATH`, etc.)
3. System dynamic linker (`ld.so.cache`)
4. Standard vendor directories (`/opt/rocm`, `/opt/dtk`, `/usr/local/musa`, `/opt/hpcc`, `/opt/maca`, `/opt/intel/oneapi`)
5. Versioned vendor directories (`/opt/rocm-*`, `/opt/dtk-*`, `/usr/local/musa-*`, `/opt/hpcc-*`, `/opt/maca-*`, newest first)

---

## Building from Source

### Native Linux Build

Requires only a C compiler (`gcc` or `clang`) and standard C library headers:

```sh
cc -O2 -g0 -DZSTD_DISABLE_ASM -DZSTD_MULTITHREAD=0 -DZSTD_LEGACY_SUPPORT=0 -w -c vendor/zstd.c -o zstd.o
cc -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  -Wl,-z,relro,-z,now src/gpu_id.c zstd.o -ldl -o stcli
```

### Multi-Architecture Cross-Compilation (Zig)

Install [Zig](https://ziglang.org/) (CI uses Zig `0.17.1`) and run:

```sh
bash scripts/build.sh
# Outputs all 5 targets to dist/ (override with STCLI_OUT_DIR=/path/to/out)
```

### Running Tests

```sh
STCLI_BINARY="$PWD/stcli" python3 tests/test_helper.py         # Linux mock-driver & backend discovery tests
STCLI_BINARY="$PWD/stcli" python3 tests/test_license_apply.py  # License installation & listing tests
STCLI_BINARY="$PWD/stcli" python3 tests/test_license_paste.py  # ST. codec & TTY paste tests
python3 tests/test_bench_pack.py                               # Crypto KATs & STBENCH2 roundtrip tests (requires cryptography + zstandard)
```

---

## Project Layout

```text
stcli/
├── src/        # Core C sources (GPU discovery, ST. license codec, STBENCH2 streaming packager)
├── vendor/     # Vendored single-file Zstandard v1.5.7 (BSD-3-Clause)
├── scripts/    # Zig multi-arch build and release manifest generator
└── tests/      # Mock driver fixtures, license tests, and STBENCH2 cryptographic test suite
```

---

## Security & Offline Design

- **Completely offline**: Zero network functionality, zero telemetry, and zero automatic uploads.
- **No private keys**: Contains no license-signing or bundle-decryption private keys (`bench pack` encrypts one-way using an embedded X25519 public key).
- **Verifiable releases**: Every GitHub Release is built cleanly in GitHub Actions with `SHA256SUMS`, `manifest.json`, and Sigstore Build Provenance attestations (`actions/attest-build-provenance`).

---

## License

- `stcli` source code is licensed under the **MIT License** (see [LICENSE](LICENSE)).
- Embedded Zstandard v1.5.7 (`vendor/zstd.*`) is licensed under the **BSD-3-Clause License** (see [vendor/ZSTD_LICENSE](vendor/ZSTD_LICENSE)).
