#!/usr/bin/env python3
"""Generate deterministic manifest.json and SHA256SUMS for a stcli release dist directory."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

DOWNLOAD_SPECS = [
    {
        'platform': 'linux-x86-64',
        'filename': 'stcli-linux-x86_64',
        'label': 'Linux · x86_64',
        'button_label': 'Linux 工具',
        'preview': False,
        'status': '按平台验证',
        'support': 'NVIDIA / AMD / 海光 / 摩尔线程 / 沐曦 / Intel / 砺算',
        'requirements': 'glibc 2.17+，需对应驱动运行时。',
    },
    {
        'platform': 'linux-aarch64',
        'filename': 'stcli-linux-aarch64',
        'label': 'Linux · ARM64',
        'button_label': 'ARM64 工具',
        'preview': True,
        'status': '待实机验证',
        'support': 'NVIDIA / AMD / 沐曦 / 通用 ARM64（鲲鹏 / 飞腾 / Grace 等）',
        'requirements': 'glibc 2.17+，需对应驱动运行时。',
    },
    {
        'platform': 'linux-loongarch64',
        'filename': 'stcli-linux-loongarch64',
        'label': 'Linux · LoongArch64',
        'button_label': 'LoongArch64 工具',
        'preview': True,
        'status': '待实机验证',
        'support': '龙芯 3C5000 / 3C6000 新世界（LoongArch64）',
        'requirements': 'glibc 2.36+，需对应驱动运行时。',
    },
    {
        'platform': 'linux-riscv64',
        'filename': 'stcli-linux-riscv64',
        'label': 'Linux · RISC-V 64',
        'button_label': 'RISC-V 64 工具',
        'preview': True,
        'status': '待实机验证',
        'support': 'RISC-V 64 Linux 服务器 / 开发板',
        'requirements': 'glibc 2.27+，需对应驱动运行时。',
    },
    {
        'platform': 'windows-x86-64',
        'filename': 'stcli-windows-x86_64.exe',
        'label': 'Windows · x64',
        'button_label': 'Windows EXE',
        'preview': True,
        'status': '预览版',
        'support': '面向 Windows 10/11 · NVIDIA',
        'requirements': '需 NVIDIA 驱动；待 Windows 实机验证。可双击运行，无需安装工具。',
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as fp:
        for chunk in iter(lambda: fp.read(256 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def size_label(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f'{num_bytes / (1024 * 1024):.1f} MB'
    return f'{round(num_bytes / 1024)} KB'


def parse_version(src_file: Path) -> str:
    match = re.search(r'^#define\s+VERSION\s+"([^"]+)"', src_file.read_text(encoding='utf-8'), re.MULTILINE)
    if not match:
        raise SystemExit(f'Could not find #define VERSION in {src_file}')
    return match.group(1)


def main() -> None:
    parser = argparse.ArgumentParser(description='Generate stcli release manifest.json and SHA256SUMS')
    parser.add_argument('--dist-dir', required=True, type=Path)
    parser.add_argument('--src-file', required=True, type=Path)
    parser.add_argument('--repo', default='')
    parser.add_argument('--tag', default='')
    parser.add_argument('--commit', default='')
    args = parser.parse_args()

    dist_dir = args.dist_dir.resolve()
    version = parse_version(args.src_file.resolve())
    source_filename = f'stcli-source-{version}.tar.gz'

    checksum_lines: list[str] = []
    downloads: list[dict] = []

    for spec in DOWNLOAD_SPECS:
        path = dist_dir / spec['filename']
        if not path.is_file():
            raise SystemExit(f'Missing required binary in dist: {path}')
        digest = sha256_file(path)
        size = path.stat().st_size
        checksum_lines.append(f'{digest}  {spec["filename"]}')
        downloads.append({
            **spec,
            'sha256': digest,
            'size': size,
            'size_label': size_label(size),
            'tool_version': version,
        })

    source_path = dist_dir / source_filename
    if not source_path.is_file():
        raise SystemExit(f'Missing source tarball in dist: {source_path}')
    source_sha = sha256_file(source_path)
    source_size = source_path.stat().st_size
    checksum_lines.append(f'{source_sha}  {source_filename}')

    readme_path = dist_dir / 'README.txt'
    if not readme_path.is_file():
        raise SystemExit(f'Missing README.txt in dist: {readme_path}')
    readme_sha = sha256_file(readme_path)
    checksum_lines.append(f'{readme_sha}  README.txt')

    manifest: dict = {
        'version': version,
        'downloads': downloads,
        'source': {
            'filename': source_filename,
            'sha256': source_sha,
            'version': version,
            'license': 'MIT',
            'size_bytes': source_size,
        },
        'tool_version': version,
    }
    if args.repo or args.tag or args.commit:
        tag = args.tag or f'v{version}'
        release_meta: dict[str, str] = {}
        if args.repo:
            release_meta['repo'] = args.repo
        if tag:
            release_meta['tag'] = tag
        if args.repo and tag:
            release_meta['url'] = f'https://github.com/{args.repo}/releases/tag/{tag}'
        if args.commit:
            release_meta['commit'] = args.commit
        manifest['release'] = release_meta

    (dist_dir / 'manifest.json').write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + '\n',
        encoding='utf-8',
    )
    (dist_dir / 'SHA256SUMS').write_text('\n'.join(checksum_lines) + '\n', encoding='utf-8')
    print(f'Generated manifest.json and SHA256SUMS for stcli {version} ({len(checksum_lines)} files)')


if __name__ == '__main__':
    main()
