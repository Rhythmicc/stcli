#!/usr/bin/env python3
"""Standalone tests for stcli 1.4.0 bench inspect/pack, pure-C crypto KATs & STBENCH2 interop."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from compression import zstd as _stdlib_zstd
except ImportError:
    _stdlib_zstd = None

try:
    import zstandard as _zstandard
except ImportError:
    _zstandard = None

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / 'src'
VENDOR_DIR = ROOT / 'vendor'

MAGIC_V2 = b'STBENCH2'
MAX_HEADER_BYTES = 1024 * 1024


class StbenchError(RuntimeError):
    pass


def _derive_key_v2(shared_secret: bytes, header_hash: bytes, key_id: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=header_hash,
        info=(b'stbench-v2:' + key_id.encode('utf-8')),
    ).derive(shared_secret)


def inspect_bundle_header(bundle_path: Path) -> dict:
    size = bundle_path.stat().st_size
    if size < 12 + 16:
        raise StbenchError('Bundle file too small')
    sha = hashlib.sha256()
    with bundle_path.open('rb') as fp:
        head = fp.read(12)
        if head[:8] != MAGIC_V2:
            raise StbenchError('Not a valid STBENCH2 bundle')
        header_len = struct.unpack('>I', head[8:12])[0]
        if header_len <= 0 or header_len > MAX_HEADER_BYTES or 12 + header_len + 16 > size:
            raise StbenchError('Corrupted STBENCH2 header length')
        header_bytes = fp.read(header_len)
        if len(header_bytes) != header_len:
            raise StbenchError('Truncated STBENCH2 header')
        sha.update(head)
        sha.update(header_bytes)
        for chunk in iter(lambda: fp.read(256 * 1024), b''):
            sha.update(chunk)
    header = json.loads(header_bytes.decode('utf-8'))
    return {
        'bundle_path': str(bundle_path),
        'bundle_size_bytes': size,
        'bundle_sha256': sha.hexdigest(),
        'key_id': str(header.get('key_id') or ''),
        'version': int(header.get('version') or 1),
        'compression': str(header.get('compression') or ''),
        'matrix_manifest': list(header.get('matrices') or []),
    }


def unpack_bundle(*, bundle_path: Path, privkey_pem: bytes, out_dir: Path, max_bytes: int = 512 * 1024 * 1024) -> dict:
    priv_key = serialization.load_pem_private_key(privkey_pem, password=None)
    if not isinstance(priv_key, X25519PrivateKey):
        raise StbenchError('Private key must be an X25519 PEM private key')

    with bundle_path.open('rb') as fp:
        head = fp.read(12)
        if len(head) != 12 or head[:8] != MAGIC_V2:
            raise StbenchError('Not a valid STBENCH2 bundle')
        header_len = struct.unpack('>I', head[8:12])[0]
        if header_len <= 0 or header_len > MAX_HEADER_BYTES:
            raise StbenchError('Corrupted STBENCH2 header length')
        header_bytes = fp.read(header_len)
        if len(header_bytes) != header_len:
            raise StbenchError('Truncated STBENCH2 header')
        try:
            header = json.loads(header_bytes.decode('utf-8'))
        except (UnicodeDecodeError, ValueError) as exc:
            raise StbenchError('Invalid JSON header in STBENCH2 bundle') from exc

        if header.get('version') != 2 or header.get('cipher') != 'aes-256-gcm-chunked' or header.get('compression') != 'zstd':
            raise StbenchError('Unsupported STBENCH2 parameters')

        eph_pub = X25519PublicKey.from_public_bytes(base64.b64decode(header['ephemeral_pub_b64'], validate=True))
        nonce_prefix = base64.b64decode(header['nonce_prefix_b64'], validate=True)
        key_id = str(header['key_id'])
        frame_plain_max = int(header.get('frame_plain_max', 1048576))
        header_hash = hashlib.sha256(head + header_bytes).digest()
        aesgcm = AESGCM(_derive_key_v2(priv_key.exchange(eph_pub), header_hash, key_id))

        if _stdlib_zstd is not None:
            zdec = _stdlib_zstd.ZstdDecompressor()
        elif _zstandard is not None:
            zdec = _zstandard.ZstdDecompressor().decompressobj()
        else:
            raise StbenchError('STBENCH2 requires Python 3.14 compression.zstd or zstandard package')

        out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        frame_idx = 0
        saw_final = False
        with tempfile.TemporaryFile(dir=str(out_dir)) as tar_tmp:
            while True:
                prefix = fp.read(5)
                if not prefix:
                    break
                if saw_final:
                    raise StbenchError('Trailing bytes after final STBENCH2 frame')
                if len(prefix) != 5:
                    raise StbenchError('Truncated STBENCH2 frame header')
                cipher_len = struct.unpack('>I', prefix[:4])[0]
                flags = prefix[4]
                if flags not in (0, 1) or cipher_len < 16 or cipher_len > frame_plain_max + 16:
                    raise StbenchError('Invalid STBENCH2 frame framing')
                ciphertext = fp.read(cipher_len)
                if len(ciphertext) != cipher_len:
                    raise StbenchError('Truncated STBENCH2 frame payload')
                nonce = nonce_prefix + struct.pack('>I', frame_idx)
                aad = header_hash + struct.pack('>QB', frame_idx, flags)
                try:
                    zchunk = aesgcm.decrypt(nonce, ciphertext, aad)
                except Exception as exc:
                    raise StbenchError(f'Frame {frame_idx} authentication failed') from exc
                if zchunk:
                    if _stdlib_zstd is not None:
                        plain = zdec.decompress(zchunk)
                        if plain:
                            tar_tmp.write(plain)
                        while not zdec.needs_input and not zdec.eof:
                            plain = zdec.decompress(b'')
                            if plain:
                                tar_tmp.write(plain)
                    else:
                        plain = zdec.decompress(zchunk)
                        if plain:
                            tar_tmp.write(plain)
                if flags == 1:
                    saw_final = True
                frame_idx += 1

            if not saw_final:
                raise StbenchError('Missing final STBENCH2 frame')
            tar_tmp.seek(0)
            out_resolved = out_dir.resolve()
            total = 0
            with tarfile.open(fileobj=tar_tmp, mode='r:') as tf:
                for member in tf.getmembers():
                    if not member.isfile() or member.name.startswith('/') or '..' in Path(member.name).parts:
                        raise StbenchError(f'Unsafe tar entry: {member.name}')
                    dest = (out_resolved / member.name).resolve()
                    if not dest.is_relative_to(out_resolved):
                        raise StbenchError(f'Tar path escape: {member.name}')
                    total += member.size
                    if total > max_bytes:
                        raise StbenchError('Extracted size limit exceeded')
                    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    src_fp = tf.extractfile(member)
                    assert src_fp is not None
                    dest.write_bytes(src_fp.read())
            manifest = json.loads((out_resolved / 'manifest.json').read_text(encoding='utf-8'))
            for item in manifest.get('matrices') or []:
                for path_key, sha_key in (('archive_matrix_path', 'sha256'), ('archive_rhs_path', 'rhs_sha256')):
                    rel = item.get(path_key) or ''
                    exp = (item.get(sha_key) or '').strip().lower()
                    if rel and exp:
                        actual = hashlib.sha256((out_resolved / rel).read_bytes()).hexdigest()
                        if actual != exp:
                            raise StbenchError(f'SHA-256 mismatch for {rel}')
            return manifest


SAMPLE_SPD_MTX = (
    '%%MatrixMarket matrix coordinate real symmetric\n'
    '% keep this original comment byte-for-byte\n'
    '4 4 6\n'
    '1 1 4.0\n'
    '2 1 -1.0\n'
    '2 2 4.0\n'
    '3 2 -1.0\n'
    '3 3 4.0\n'
    '4 4 4.0\n'
)

SAMPLE_COMPLEX_MTX = (
    '%%MatrixMarket matrix coordinate complex hermitian\n'
    '3 3 4\n'
    '1 1 5.0 0.0\n'
    '2 1 1.0 -2.0\n'
    '2 2 6.0 0.0\n'
    '3 3 7.0 0.0\n'
)

SAMPLE_PATTERN_MTX = (
    '%%MatrixMarket matrix coordinate pattern general\n'
    '3 3 3\n'
    '1 1\n'
    '2 2\n'
    '3 3\n'
)

SAMPLE_RHS_MTX = (
    '%%MatrixMarket matrix array real general\n'
    '4 1\n'
    '1.0\n'
    '2.5\n'
    '-3.25\n'
    '4.0\n'
)

SAMPLE_COMPLEX_RHS_MTX = (
    '%%MatrixMarket matrix array complex general\n'
    '3 1\n'
    '1.0 0.5\n'
    '-2.0 1.25\n'
    '0.0 -3.0\n'
)

KAT_C_SOURCE = r'''
#include <stdio.h>
#include <string.h>
#include "stcli_crypto.h"

static int hex2bytes(const char *hex, uint8_t *out, size_t max_len, size_t *len_out) {
    size_t n = strlen(hex);
    if (n % 2 != 0 || n / 2 > max_len) return 0;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = st_hex_nibble(hex[2*i]);
        int lo = st_hex_nibble(hex[2*i+1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *len_out = n / 2;
    return 1;
}

int main(void) {
    /* 1. RFC 7748 Section 6.1 X25519 KAT */
    uint8_t a_priv[32], b_priv[32], a_pub[32], b_pub[32], shared1[32], shared2[32];
    uint8_t exp_apub[32], exp_bpub[32], exp_shared[32];
    size_t n = 0;
    if (!hex2bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a_priv, 32, &n)) return 10;
    if (!hex2bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b_priv, 32, &n)) return 11;
    if (!hex2bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", exp_apub, 32, &n)) return 12;
    if (!hex2bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", exp_bpub, 32, &n)) return 13;
    if (!hex2bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", exp_shared, 32, &n)) return 14;

    if (!st_x25519_pubkey(a_pub, a_priv) || memcmp(a_pub, exp_apub, 32) != 0) return 15;
    if (!st_x25519_pubkey(b_pub, b_priv) || memcmp(b_pub, exp_bpub, 32) != 0) return 16;
    if (!st_x25519(shared1, a_priv, b_pub) || memcmp(shared1, exp_shared, 32) != 0) return 17;
    if (!st_x25519(shared2, b_priv, a_pub) || memcmp(shared2, exp_shared, 32) != 0) return 18;

    uint8_t zero[32];
    memset(zero, 0, sizeof(zero));
    if (st_x25519(shared1, a_priv, zero) != 0) return 19;

    /* 2. RFC 5869 Appendix A.1 HKDF-SHA256 KAT */
    uint8_t ikm[22], salt[13], info[10], okm[42], exp_okm[42];
    size_t ikm_len, salt_len, info_len, okm_len;
    if (!hex2bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ikm, sizeof(ikm), &ikm_len)) return 20;
    if (!hex2bytes("000102030405060708090a0b0c", salt, sizeof(salt), &salt_len)) return 21;
    if (!hex2bytes("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info), &info_len)) return 22;
    if (!hex2bytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", exp_okm, sizeof(exp_okm), &okm_len)) return 23;
    if (!st_hkdf_sha256(salt, salt_len, ikm, ikm_len, info, info_len, okm, 42)) return 24;
    if (memcmp(okm, exp_okm, 42) != 0) return 25;

    /* 3. NIST SP 800-38D AES-256-GCM Test Case 16 */
    uint8_t key[32], iv[12], aad[20], pt[60], ct[60], tag[16], exp_ct[60], exp_tag[16];
    size_t key_len, iv_len, aad_len, pt_len, ct_len, tag_len;
    if (!hex2bytes("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", key, 32, &key_len)) return 30;
    if (!hex2bytes("cafebabefacedbaddecaf888", iv, 12, &iv_len)) return 31;
    if (!hex2bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad, 20, &aad_len)) return 32;
    if (!hex2bytes("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                   "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", pt, 60, &pt_len)) return 33;
    if (!hex2bytes("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                   "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662", exp_ct, 60, &ct_len)) return 34;
    if (!hex2bytes("76fc6ece0f4e1768cddf8853bb2d551b", exp_tag, 16, &tag_len)) return 35;

    StAes256GcmKey gkey;
    st_aes256_gcm_init(&gkey, key);
    st_aes256_gcm_encrypt(&gkey, iv, aad, aad_len, pt, pt_len, ct, tag);
    if (memcmp(ct, exp_ct, 60) != 0) return 36;
    if (memcmp(tag, exp_tag, 16) != 0) return 37;

    puts("CRYPTO_KAT_OK");
    return 0;
}
'''


class StcliBenchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='stcli-bench-test-')
        cls.root = Path(cls.tmp.name)

        cls.priv_key = X25519PrivateKey.generate()
        cls.priv_pem = cls.priv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cls.pub_raw = cls.priv_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        cls.other_priv_pem = X25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        zstd_o = cls.root / 'zstd.o'
        subprocess.run(
            [
                'cc', '-O2', '-g0', '-DZSTD_DISABLE_ASM', '-DZSTD_MULTITHREAD=0',
                '-DZSTD_LEGACY_SUPPORT=0', '-w', '-c',
                str(VENDOR_DIR / 'zstd.c'), '-o', str(zstd_o),
            ],
            check=True,
        )
        cls.stcli_bin = cls.root / 'stcli-test'
        extra_libs = ['-ldl'] if os.name == 'posix' else []
        subprocess.run(
            [
                'cc', '-O2', '-Wall', '-Wextra', '-Werror',
                '-DST_BENCH_DEFAULT_KEY_ID="unit-test-key"',
                f'-DST_BENCH_DEFAULT_PUBKEY_HEX="{cls.pub_raw.hex()}"',
                str(SRC_DIR / 'gpu_id.c'), str(zstd_o), *extra_libs,
                '-o', str(cls.stcli_bin),
            ],
            check=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_stcli(self, *args: str, binary: Path | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(binary or self.stcli_bin), *args],
            capture_output=True,
            text=True,
        )

    def test_release_binary_smoke_if_provided(self):
        env_bin = os.environ.get('STCLI_BINARY')
        if not env_bin:
            return
        mat = self.root / 'smoke.mtx'
        mat.write_text(SAMPLE_SPD_MTX, encoding='utf-8')
        p = self.run_stcli('bench', 'inspect', '-m', str(mat), '--json', binary=Path(env_bin))
        self.assertEqual(p.returncode, 0, p.stderr)
        info = json.loads(p.stdout)
        self.assertTrue(info['ok'])
        self.assertEqual(info['count'], 1)

    def test_crypto_rfc_and_nist_known_answer_vectors(self):
        kat_c = self.root / 'kat.c'
        kat_bin = self.root / 'kat'
        kat_c.write_text(KAT_C_SOURCE, encoding='utf-8')
        subprocess.run(
            ['cc', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function', '-I', str(SRC_DIR), str(kat_c), '-o', str(kat_bin)],
            check=True,
        )
        proc = subprocess.run([str(kat_bin)], capture_output=True, text=True, check=True)
        self.assertEqual(proc.stdout.strip(), 'CRYPTO_KAT_OK')

    def test_rejects_pubkey_cli_flag_and_version_is_141(self):
        self.assertEqual(self.run_stcli('--version').stdout.strip(), '1.4.1')
        p = self.run_stcli('bench', 'pack', '--pubkey', 'x.pem', '-o', 'out.stbench')
        self.assertEqual(p.returncode, 2)

    def test_multi_matrix_dir_auto_rhs_and_cross_language_stbench2_roundtrip(self):
        d = self.root / 'cases_dir'
        d.mkdir()
        (d / 'alpha.mtx').write_text(SAMPLE_SPD_MTX, encoding='utf-8')
        (d / 'alpha_rhs.mtx').write_text(SAMPLE_RHS_MTX, encoding='utf-8')
        (d / 'beta.mtx').write_text(SAMPLE_COMPLEX_MTX, encoding='utf-8')
        (d / 'beta_b.mtx').write_text(SAMPLE_COMPLEX_RHS_MTX, encoding='utf-8')
        (d / 'gamma.mtx').write_text(SAMPLE_PATTERN_MTX, encoding='utf-8')
        (d / 'gamma.rhs').write_text('3\n1.0\n2.0\n3.0\n', encoding='utf-8')
        csr_bytes = b'CSR1' + struct.pack('<QQQ', 100, 100, 500) + b'\x01\x02\x03\x04' * 64
        (d / 'delta.csr').write_bytes(csr_bytes)

        insp = self.run_stcli('bench', 'inspect', '--dir', str(d), '--json')
        self.assertEqual(insp.returncode, 0, insp.stderr)
        meta = json.loads(insp.stdout)
        self.assertTrue(meta['ok'])
        self.assertEqual(meta['count'], 4)
        self.assertEqual([m['name'] for m in meta['matrices']], ['alpha', 'beta', 'delta', 'gamma'])
        by_name = {m['name']: m for m in meta['matrices']}
        self.assertTrue(by_name['alpha']['has_rhs'])
        self.assertTrue(by_name['beta']['has_rhs'])
        self.assertTrue(by_name['gamma']['has_rhs'])
        self.assertFalse(by_name['delta']['has_rhs'])

        out_bundle = self.root / 'multi.stbench'
        pack = self.run_stcli('bench', 'pack', '--dir', str(d), '-o', str(out_bundle), '--json')
        self.assertEqual(pack.returncode, 0, pack.stderr)
        pinfo = json.loads(pack.stdout)
        self.assertEqual(pinfo['format'], 'STBENCH2')
        self.assertEqual(pinfo['key_id'], 'unit-test-key')
        self.assertEqual(pinfo['bundle_sha256'], hashlib.sha256(out_bundle.read_bytes()).hexdigest())
        self.assertEqual(os.stat(out_bundle).st_mode & 0o777, 0o600)

        hdr_info = inspect_bundle_header(out_bundle)
        self.assertEqual(hdr_info['version'], 2)
        self.assertEqual(hdr_info['bundle_sha256'], pinfo['bundle_sha256'])
        self.assertEqual(len(hdr_info['matrix_manifest']), 4)

        unpack_dir = self.root / 'unpacked_multi'
        manifest = unpack_bundle(bundle_path=out_bundle, privkey_pem=self.priv_pem, out_dir=unpack_dir)
        self.assertEqual(manifest['version'], 2)
        self.assertEqual(len(manifest['matrices']), 4)
        m_map = {m['name']: m for m in manifest['matrices']}
        self.assertEqual((unpack_dir / m_map['alpha']['archive_matrix_path']).read_text(), SAMPLE_SPD_MTX)
        self.assertEqual((unpack_dir / m_map['alpha']['archive_rhs_path']).read_text(), SAMPLE_RHS_MTX)
        self.assertEqual((unpack_dir / m_map['beta']['archive_matrix_path']).read_text(), SAMPLE_COMPLEX_MTX)
        self.assertEqual((unpack_dir / m_map['beta']['archive_rhs_path']).read_text(), SAMPLE_COMPLEX_RHS_MTX)
        self.assertEqual((unpack_dir / m_map['delta']['archive_matrix_path']).read_bytes(), csr_bytes)

    def test_multiframe_streaming_and_tamper_resistance(self):
        big_csr = self.root / 'big_incompressible.csr'
        raw = b'CSR1' + struct.pack('<QQQ', 50000, 50000, 250000) + secrets.token_bytes(2600000)
        big_csr.write_bytes(raw)

        out_bundle = self.root / 'big.stbench'
        pack = self.run_stcli('bench', 'pack', '-m', str(big_csr), '-o', str(out_bundle), '--json')
        self.assertEqual(pack.returncode, 0, pack.stderr)
        pinfo = json.loads(pack.stdout)
        self.assertGreaterEqual(pinfo['frames'], 3)

        out_dir = self.root / 'unpacked_big'
        manifest = unpack_bundle(bundle_path=out_bundle, privkey_pem=self.priv_pem, out_dir=out_dir)
        self.assertEqual((out_dir / manifest['matrices'][0]['archive_matrix_path']).read_bytes(), raw)

        bundle_bytes = out_bundle.read_bytes()
        hdr_len = struct.unpack('>I', bundle_bytes[8:12])[0]
        frames_start = 12 + hdr_len

        with self.assertRaises(StbenchError):
            unpack_bundle(bundle_path=out_bundle, privkey_pem=self.other_priv_pem, out_dir=self.root / 't_key')

        t_hdr = bytearray(bundle_bytes)
        t_hdr[15] ^= 0x01
        p_hdr = self.root / 't_hdr.stbench'
        p_hdr.write_bytes(bytes(t_hdr))
        with self.assertRaises(StbenchError):
            unpack_bundle(bundle_path=p_hdr, privkey_pem=self.priv_pem, out_dir=self.root / 't_hdr_out')

        f0_len = struct.unpack('>I', bundle_bytes[frames_start:frames_start + 4])[0]
        f0_end = frames_start + 5 + f0_len
        f1_len = struct.unpack('>I', bundle_bytes[f0_end:f0_end + 4])[0]
        f1_end = f0_end + 5 + f1_len
        swapped = bundle_bytes[:frames_start] + bundle_bytes[f0_end:f1_end] + bundle_bytes[frames_start:f0_end] + bundle_bytes[f1_end:]
        p_swap = self.root / 't_swap.stbench'
        p_swap.write_bytes(swapped)
        with self.assertRaises(StbenchError):
            unpack_bundle(bundle_path=p_swap, privkey_pem=self.priv_pem, out_dir=self.root / 't_swap_out')

        p_trunc = self.root / 't_trunc.stbench'
        p_trunc.write_bytes(bundle_bytes[:f1_end])
        with self.assertRaises(StbenchError):
            unpack_bundle(bundle_path=p_trunc, privkey_pem=self.priv_pem, out_dir=self.root / 't_trunc_out')

        p_trail = self.root / 't_trail.stbench'
        p_trail.write_bytes(bundle_bytes + b'\x00')
        with self.assertRaises(StbenchError):
            unpack_bundle(bundle_path=p_trail, privkey_pem=self.priv_pem, out_dir=self.root / 't_trail_out')

    def test_deep_streaming_validation_errors(self):
        bad_dir = self.root / 'bad'
        bad_dir.mkdir()
        cases = {
            'bad_header.mtx': 'NOT A MATRIX\n',
            'oob.mtx': '%%MatrixMarket matrix coordinate real general\n3 3 1\n4 1 1.0\n',
            'zero_based.mtx': '%%MatrixMarket matrix coordinate real general\n3 3 1\n0 1 1.0\n',
            'nan_val.mtx': '%%MatrixMarket matrix coordinate real general\n3 3 1\n1 1 NaN\n',
            'inf_val.mtx': '%%MatrixMarket matrix coordinate real general\n3 3 1\n1 1 inf\n',
            'nnz_short.mtx': '%%MatrixMarket matrix coordinate real general\n3 3 2\n1 1 1.0\n',
            'nnz_extra.mtx': '%%MatrixMarket matrix coordinate real general\n3 3 1\n1 1 1.0\n2 2 2.0\n',
            'mid_blank.mtx': '%%MatrixMarket matrix coordinate real general\n3 3 2\n1 1 1.0\n\n2 2 2.0\n',
            'skew_diag.mtx': '%%MatrixMarket matrix coordinate real skew-symmetric\n3 3 1\n2 2 1.0\n',
            'nonsquare_sym.mtx': '%%MatrixMarket matrix coordinate real symmetric\n3 4 1\n1 1 1.0\n',
            'hermitian_real.mtx': '%%MatrixMarket matrix coordinate real hermitian\n3 3 1\n1 1 1.0\n',
        }
        for name, content in cases.items():
            f = bad_dir / name
            f.write_text(content, encoding='utf-8')
            p = self.run_stcli('bench', 'inspect', '-m', str(f))
            self.assertNotEqual(p.returncode, 0, f'Expected failure for {name}')

        p_quick = self.run_stcli('bench', 'inspect', '--quick', '-m', str(bad_dir / 'nan_val.mtx'))
        self.assertEqual(p_quick.returncode, 0, p_quick.stderr)

        ok_mat = bad_dir / 'ok.mtx'
        ok_mat.write_text(SAMPLE_SPD_MTX, encoding='utf-8')
        bad_rhs = bad_dir / 'bad_rhs.mtx'
        bad_rhs.write_text('%%MatrixMarket matrix array real general\n5 1\n1\n2\n3\n4\n5\n', encoding='utf-8')
        p_rhs = self.run_stcli('bench', 'inspect', '-m', f'{ok_mat}:{bad_rhs}')
        self.assertNotEqual(p_rhs.returncode, 0)
        self.assertIn('does not match matrix', p_rhs.stderr)

        many_dir = self.root / 'many'
        many_dir.mkdir()
        for i in range(33):
            (many_dir / f'm{i:02d}.mtx').write_text(SAMPLE_SPD_MTX, encoding='utf-8')
        p_many = self.run_stcli('bench', 'inspect', '--dir', str(many_dir))
        self.assertNotEqual(p_many.returncode, 0)
        self.assertIn('maximum is 32', p_many.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
