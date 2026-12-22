# stcli

[English](README.md) | 简体中文

**stcli** 是解得科技开源的离线命令行工具，面向 GPU 工作站与高性能计算集群。工具为单文件可执行程序，**完全离线、无网络通信、不含任何签名或解密私钥**，提供三项核心功能：

- **GPU 设备标识采集（`stcli gpu-id`）**：跨 NVIDIA、AMD、海光、摩尔线程、沐曦、Intel、砺算采集硬件唯一标识与校验码。
- **离线授权安装与查看（`stcli apply` / `stcli list`）**：校验、安装并管理 **PanguLU**、**LinglongAMG**、**XianzhiKrylov** 的 `ST.` 紧凑授权码。
- **稀疏矩阵校验与加密打包（`stcli bench inspect` / `stcli bench pack`）**：流式校验 1–32 个稀疏矩阵（`.mtx` / `.csr` / `.bin`）及右端项，并使用 Zstandard + X25519/HKDF-SHA256/AES-256-GCM（`STBENCH2`，峰值内存 < 16 MiB）加密打包为 `.stbench` 文件供网页端断点续传。

---

## 下载与安装

### Linux 快速安装

```sh
ARCH=$(uname -m | tr _ -)
curl -fLo stcli "https://store.solved-tech.com/device-tools/download/linux-${ARCH}/"
chmod +x stcli
./stcli --version
```

### 从 GitHub Releases 获取

所有预编译二进制、源码包、`SHA256SUMS` 与构建来源证明均公开发布在 [GitHub Releases](https://github.com/Rhythmicc/stcli/releases)。运行前可校验完整性：

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

---

## 使用指南

不带参数直接运行 `./stcli` 会输出帮助信息并正常退出（`0`）。

### 1. 采集 GPU 设备标识

在目标 GPU 主机（或 Slurm 分配到的 GPU 计算作业内）执行，保持与求解器一致的设备可见性：

```sh
./stcli gpu-id
./stcli gpu-id --backend cuda   # 可选显式指定后端：cuda|hip|musa|hcr|maca|intel|lisuan
```

Slurm 集群示例：

```sh
srun --immediate=5 -p a100 -N1 -n1 --mem=128M -t 00:01:00 ./stcli gpu-id --backend cuda
```

每张可见 GPU 输出两行纯文本（说明行 + 设备标识与 4 位 Crockford Base32 校验码）：

```text
# cuda | NVIDIA GeForce RTX 5060 Ti
cuda-a1b2c3d4-e5f60718-9a0b1c2d-3e4f5061 [7K3P]
# hip | hygon | Z100
hip-c3d4e5f6-0718293a-b1c2d3e4-f5061223 [Q92T]
```

将输出直接复制到解得科技商城「设备授权」页面粘贴即可。

### 2. 安装与查看离线授权

三款解法器（`PanguLU`、`LinglongAMG`、`XianzhiKrylov`）统一从以下目录读取授权文件：

- 用户目录（默认）：`~/.solved-tech/<LibName>/*.key`
- 系统目录（需 `--system`）：`/etc/solved-tech/<LibName>/*.key`

```sh
# 交互粘贴安装（终端内以 '*' 回显，校验通过后自动写入）
./stcli apply

# 通过命令行参数或标准输入导入
./stcli apply 'ST....'
printf '%s' 'ST....' | ./stcli apply

# 写入系统级目录
sudo ./stcli apply --system

# 查看已安装授权
./stcli list
./stcli list --system --json
```

`stcli apply` 会校验包络格式与 CRC-24 校验和、重建标准 `.key` 授权文件，并按 `(产品, 设备)` 原子替换同一设备的旧授权，不影响其他 GPU 卡。

### 3. 稀疏矩阵校验与离线加密打包

```sh
# 校验单个或多个矩阵（支持 matrix:rhs 显式配对）
./stcli bench inspect -m case1.mtx -m case2.mtx:case2_rhs.mtx

# 批量扫描目录（自动配对 <name>_rhs.mtx / <name>_b.mtx / <name>.rhs / <name>.vec）
./stcli bench inspect --dir ./my_cases

# 校验并流式压缩加密生成 STBENCH2 密文包
./stcli bench pack --dir ./my_cases -o my_cases.stbench
./stcli bench pack -m a.mtx -m b.mtx:b_rhs.mtx -o bundle.stbench
```

默认对每个 `.mtx` 与右端项逐行流式校验（拦截越界行列号、0-based 索引、`NaN`/`Inf`、斜对称对角元、`nnz` 数量不符与右端项维度不匹配），同时原样保留原始文件字节不做修改。常用选项：

- `--quick`：仅校验文件头与维度（适合已预先确认的超大矩阵）。
- `--no-auto-rhs`：关闭目录自动右端项配对。
- `--json`：输出机器可读 JSON 摘要。

---

## 支持平台

### 预编译二进制

| 文件名 | 目标平台 | 运行基线 |
| --- | --- | --- |
| `stcli-linux-x86_64` | Linux x86_64 | glibc 2.17+ |
| `stcli-linux-aarch64` | Linux ARM64 | glibc 2.17+ |
| `stcli-linux-loongarch64` | Linux LoongArch64 | glibc 2.36+ |
| `stcli-linux-riscv64` | Linux RISC-V 64 | glibc 2.27+ |
| `stcli-windows-x86_64.exe` | Windows x64 | Windows 10/11（NVIDIA / AMD / Intel / 摩尔线程 / 沐曦 / 砺算） |

### GPU 后端与运行时库发现

Linux 版本全部通过 `dlopen` 在运行时动态加载驱动，编译无需安装任何 GPU SDK 头文件。

| 后端 | 支持硬件 | Linux 运行时库 | Windows 运行时库 | Linux SDK 环境变量 |
| --- | --- | --- | --- | --- |
| `cuda` | NVIDIA | `libcuda.so.1`、`libnvidia-ml.so.1` | `nvcuda.dll`、`nvml.dll` | `CUDA_HOME`、`CUDA_PATH` |
| `hip` | AMD ROCm、海光 DTK | `libamdhip64.so`（`.so.4`–`.so.7`） | `amdhip64_7.dll`、`amdhip64_6.dll`、`amdhip64.dll` | `ROCM_PATH`、`HIP_PATH`、`DTK_ROOT` |
| `musa` | 摩尔线程 | `libmusa.so.1` | `musa.dll` | `MUSA_HOME`、`MUSA_PATH` |
| `hcr`（`maca`） | 沐曦 MACA / HPCC | `libmcruntime.so`、`libmxsml.so.2`、`libhcruntime.so` | `mcruntime.dll`、`hcruntime.dll` | `MACA_PATH`、`HPCC_PATH` |
| `intel` | Intel GPU（Level Zero） | `libze_loader.so.1` | `ze_loader.dll` | `ONEAPI_ROOT` |
| `lisuan` | 砺算（OpenCL） | `libOpenCL.so.1` | `OpenCL.dll` | — |

Linux 上所有后端按统一顺序查找运行时库：

1. `LD_LIBRARY_PATH`（按目录优先）
2. 厂商 SDK 环境变量（`ROCM_PATH`、`MUSA_HOME`、`MACA_PATH` 等）
3. 系统动态链接器（`ld.so.cache`）
4. 常见默认安装目录（`/opt/rocm`、`/opt/dtk`、`/usr/local/musa`、`/opt/hpcc`、`/opt/maca`、`/opt/intel/oneapi`）
5. 带版本号的厂商安装目录（`/opt/rocm-*`、`/opt/dtk-*`、`/usr/local/musa-*`、`/opt/hpcc-*`、`/opt/maca-*`，按版本号倒序优先）

---

## 从源码构建与测试

### Linux 本机编译

仅需 GCC 或 Clang 及标准 C 库开发文件：

```sh
cc -O2 -g0 -DZSTD_DISABLE_ASM -DZSTD_MULTITHREAD=0 -DZSTD_LEGACY_SUPPORT=0 -w -c vendor/zstd.c -o zstd.o
cc -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  -Wl,-z,relro,-z,now src/gpu_id.c zstd.o -ldl -o stcli
```

### Zig 跨平台构建

安装 [Zig](https://ziglang.org/)（CI 使用 `0.17.1`）后执行：

```sh
bash scripts/build.sh
# 默认输出 5 个平台产物至 dist/（可通过 STCLI_OUT_DIR 指定目录）
```

### 运行测试套件

```sh
STCLI_BINARY="$PWD/stcli" python3 tests/test_helper.py         # Linux 模拟驱动与多后端库发现测试
STCLI_BINARY="$PWD/stcli" python3 tests/test_license_apply.py  # 授权安装与查询测试
STCLI_BINARY="$PWD/stcli" python3 tests/test_license_paste.py  # ST. 编解码与终端粘贴测试
python3 tests/test_bench_pack.py                               # 密码学向量与 STBENCH2 加解密测试（需 cryptography + zstandard）
```

---

## 目录结构

```text
stcli/
├── src/        # 核心 C 源码（GPU 设备探测、ST. 授权编解码、STBENCH2 流式打包）
├── vendor/     # 内嵌单文件 Zstandard v1.5.7（BSD-3-Clause）
├── scripts/    # Zig 跨平台构建与 Release 清单生成脚本
└── tests/      # 模拟驱动夹具、授权测试与 STBENCH2 加密打包测试套件
```

---

## 离线与安全模型

- **完全离线**：不包含任何网络调用、遥测上报或自动上传逻辑。
- **零私钥内置**：不包含任何授权签名私钥或密文解密私钥（`bench pack` 仅使用内置 X25519 公钥单向加密）。
- **可独立验证**：每次发布均由 GitHub Actions 自动构建，随附 `SHA256SUMS`、`manifest.json` 与 Sigstore Build Provenance 构建来源证明。

---

## 开源许可

- `stcli` 主体源码采用 **MIT 许可证**（详见 [LICENSE](LICENSE)）。
- 内嵌单文件压缩库 Zstandard v1.5.7（`vendor/zstd.*`）采用 **BSD-3-Clause 许可证**（详见 [vendor/ZSTD_LICENSE](vendor/ZSTD_LICENSE)）。
