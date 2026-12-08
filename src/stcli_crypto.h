/* Zero-dependency portable C cryptography for stcli bench (STBENCH2):
 *   - OS CSPRNG (BCryptGenRandom / arc4random_buf / /dev/urandom)
 *   - SHA-256 (FIPS 180-4), HMAC-SHA256, HKDF-SHA256 (RFC 5869)
 *   - X25519 (RFC 7748 constant-time Montgomery ladder)
 *   - AES-256-GCM (NIST SP 800-38D, constant-time GHASH)
 *   - Base64 & hex helpers
 */
#ifndef STCLI_CRYPTO_H
#define STCLI_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#endif

static void st_memzero(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static int st_random_bytes(uint8_t *out, size_t len) {
    if (len == 0) return 1;
#ifdef _WIN32
    return BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 1 : 0;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(out, len);
    return 1;
#else
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 0;
        }
        if (n == 0) {
            close(fd);
            return 0;
        }
        got += (size_t)n;
    }
    close(fd);
    return 1;
#endif
}

static void st_put_u32be(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)((v >> 24) & 0xffu);
    out[1] = (uint8_t)((v >> 16) & 0xffu);
    out[2] = (uint8_t)((v >> 8) & 0xffu);
    out[3] = (uint8_t)(v & 0xffu);
}

static void st_put_u64be(uint8_t out[8], uint64_t v) {
    out[0] = (uint8_t)((v >> 56) & 0xffu);
    out[1] = (uint8_t)((v >> 48) & 0xffu);
    out[2] = (uint8_t)((v >> 40) & 0xffu);
    out[3] = (uint8_t)((v >> 32) & 0xffu);
    out[4] = (uint8_t)((v >> 24) & 0xffu);
    out[5] = (uint8_t)((v >> 16) & 0xffu);
    out[6] = (uint8_t)((v >> 8) & 0xffu);
    out[7] = (uint8_t)(v & 0xffu);
}

static uint32_t st_get_u32be(const uint8_t in[4]) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

/* ── SHA-256 (FIPS 180-4) ───────────────────────────────────────────────── */

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t buf[64];
    size_t buf_len;
} StSha256Ctx;

static const uint32_t ST_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t st_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void st_sha256_compress(StSha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = st_get_u32be(block + i * 4);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = st_rotr32(w[i - 15], 7) ^ st_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = st_rotr32(w[i - 2], 17) ^ st_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = st_rotr32(e, 6) ^ st_rotr32(e, 11) ^ st_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + ST_SHA256_K[i] + w[i];
        uint32_t S0 = st_rotr32(a, 2) ^ st_rotr32(a, 13) ^ st_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void st_sha256_init(StSha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->total_bytes = 0;
    ctx->buf_len = 0;
}

static void st_sha256_update(StSha256Ctx *ctx, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    ctx->total_bytes += (uint64_t)len;
    if (ctx->buf_len > 0) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, p, take);
        ctx->buf_len += take;
        p += take;
        len -= take;
        if (ctx->buf_len == 64u) {
            st_sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len >= 64u) {
        st_sha256_compress(ctx, p);
        p += 64u;
        len -= 64u;
    }
    if (len > 0) {
        memcpy(ctx->buf, p, len);
        ctx->buf_len = len;
    }
}

static void st_sha256_final(StSha256Ctx *ctx, uint8_t out[32]) {
    uint64_t total_bits = ctx->total_bytes * 8u;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, 64u - ctx->buf_len);
        st_sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    st_put_u64be(ctx->buf + 56u, total_bits);
    st_sha256_compress(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        st_put_u32be(out + i * 4, ctx->state[i]);
    }
    st_memzero(ctx, sizeof(*ctx));
}

static void st_sha256(const void *data, size_t len, uint8_t out[32]) {
    StSha256Ctx ctx;
    st_sha256_init(&ctx);
    st_sha256_update(&ctx, data, len);
    st_sha256_final(&ctx, out);
}

/* ── HMAC-SHA256 & HKDF-SHA256 (RFC 5869) ──────────────────────────────── */

static void st_hmac_sha256(
    const uint8_t *key, size_t key_len,
    const uint8_t *data, size_t data_len,
    uint8_t out[32]
) {
    uint8_t kblock[64];
    uint8_t pad[64];
    uint8_t inner[32];
    memset(kblock, 0, sizeof(kblock));
    if (key_len > 64u) {
        st_sha256(key, key_len, kblock);
    } else if (key_len > 0) {
        memcpy(kblock, key, key_len);
    }
    for (size_t i = 0; i < 64u; i++) pad[i] = kblock[i] ^ 0x36u;
    StSha256Ctx ctx;
    st_sha256_init(&ctx);
    st_sha256_update(&ctx, pad, 64u);
    if (data_len > 0) st_sha256_update(&ctx, data, data_len);
    st_sha256_final(&ctx, inner);

    for (size_t i = 0; i < 64u; i++) pad[i] = kblock[i] ^ 0x5cu;
    st_sha256_init(&ctx);
    st_sha256_update(&ctx, pad, 64u);
    st_sha256_update(&ctx, inner, 32u);
    st_sha256_final(&ctx, out);

    st_memzero(kblock, sizeof(kblock));
    st_memzero(pad, sizeof(pad));
    st_memzero(inner, sizeof(inner));
}

static int st_hkdf_sha256(
    const uint8_t *salt, size_t salt_len,
    const uint8_t *ikm, size_t ikm_len,
    const uint8_t *info, size_t info_len,
    uint8_t *okm, size_t okm_len
) {
    if (okm_len == 0 || okm_len > 255u * 32u) return 0;
    uint8_t zero_salt[32];
    memset(zero_salt, 0, sizeof(zero_salt));
    if (!salt || salt_len == 0) {
        salt = zero_salt;
        salt_len = 32u;
    }
    uint8_t prk[32];
    st_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);

    uint8_t prev[32];
    size_t prev_len = 0;
    size_t pos = 0;
    uint8_t counter = 1u;
    while (pos < okm_len) {
        /* T(counter) = HMAC(prk, T(counter-1) || info || counter) */
        uint8_t kblock[64], pad[64], inner[32], tblock[32];
        memset(kblock, 0, sizeof(kblock));
        memcpy(kblock, prk, 32u);
        for (size_t i = 0; i < 64u; i++) pad[i] = kblock[i] ^ 0x36u;
        StSha256Ctx ctx;
        st_sha256_init(&ctx);
        st_sha256_update(&ctx, pad, 64u);
        if (prev_len > 0) st_sha256_update(&ctx, prev, prev_len);
        if (info && info_len > 0) st_sha256_update(&ctx, info, info_len);
        st_sha256_update(&ctx, &counter, 1u);
        st_sha256_final(&ctx, inner);

        for (size_t i = 0; i < 64u; i++) pad[i] = kblock[i] ^ 0x5cu;
        st_sha256_init(&ctx);
        st_sha256_update(&ctx, pad, 64u);
        st_sha256_update(&ctx, inner, 32u);
        st_sha256_final(&ctx, tblock);

        size_t take = okm_len - pos;
        if (take > 32u) take = 32u;
        memcpy(okm + pos, tblock, take);
        memcpy(prev, tblock, 32u);
        prev_len = 32u;
        pos += take;
        counter++;

        st_memzero(kblock, sizeof(kblock));
        st_memzero(pad, sizeof(pad));
        st_memzero(inner, sizeof(inner));
        st_memzero(tblock, sizeof(tblock));
    }
    st_memzero(prk, sizeof(prk));
    st_memzero(prev, sizeof(prev));
    return 1;
}

/* ── X25519 (RFC 7748 constant-time Montgomery ladder, TweetNaCl GF) ───── */

typedef int64_t st_gf[16];

static void st_car25519(st_gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * (1LL << 16);
    }
}

static void st_sel25519(st_gf p, st_gf q, int b) {
    int64_t c = ~(int64_t)(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void st_pack25519(uint8_t o[32], const st_gf n) {
    st_gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    st_car25519(t);
    st_car25519(t);
    st_car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        st_sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
    }
}

static void st_unpack25519(st_gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void st_gf_add(st_gf o, const st_gf a, const st_gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void st_gf_sub(st_gf o, const st_gf a, const st_gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void st_gf_mul(st_gf o, const st_gf a, const st_gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    st_car25519(o);
    st_car25519(o);
}

static void st_gf_sq(st_gf o, const st_gf a) {
    st_gf_mul(o, a, a);
}

static void st_gf_inv(st_gf o, const st_gf i) {
    st_gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        st_gf_sq(c, c);
        if (a != 2 && a != 4) st_gf_mul(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}

static int st_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    st_gf x, a, b, c, d, e, f;
    static const st_gf C121665 = {0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

    memcpy(z, scalar, 32u);
    z[0] &= 248u;
    z[31] = (uint8_t)((z[31] & 127u) | 64u);
    st_unpack25519(x, point);

    for (int i = 0; i < 16; i++) {
        a[i] = 0; b[i] = x[i]; c[i] = 0; d[i] = 0;
    }
    a[0] = 1;
    d[0] = 1;

    for (int i = 254; i >= 0; i--) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        st_sel25519(a, b, r);
        st_sel25519(c, d, r);
        st_gf_add(e, a, c);
        st_gf_sub(a, a, c);
        st_gf_add(c, b, d);
        st_gf_sub(b, b, d);
        st_gf_sq(d, e);
        st_gf_sq(f, a);
        st_gf_mul(a, c, a);
        st_gf_mul(c, b, e);
        st_gf_add(e, a, c);
        st_gf_sub(a, a, c);
        st_gf_sq(b, a);
        st_gf_sub(c, d, f);
        st_gf_mul(a, c, C121665);
        st_gf_add(a, a, d);
        st_gf_mul(c, c, a);
        st_gf_mul(a, d, f);
        st_gf_mul(d, b, x);
        st_gf_sq(b, e);
        st_sel25519(a, b, r);
        st_sel25519(c, d, r);
    }
    st_gf_inv(c, c);
    st_gf_mul(a, a, c);
    st_pack25519(out, a);

    st_memzero(z, sizeof(z));
    st_memzero(a, sizeof(a));
    st_memzero(b, sizeof(b));
    st_memzero(c, sizeof(c));
    st_memzero(d, sizeof(d));
    st_memzero(e, sizeof(e));
    st_memzero(f, sizeof(f));

    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= out[i];
    return diff != 0 ? 1 : 0;
}

static int st_x25519_pubkey(uint8_t pub[32], const uint8_t priv[32]) {
    uint8_t basepoint[32];
    memset(basepoint, 0, sizeof(basepoint));
    basepoint[0] = 9u;
    return st_x25519(pub, priv, basepoint);
}

/* ── AES-256-GCM (NIST SP 800-38D) ─────────────────────────────────────── */

static const uint8_t ST_AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

typedef struct {
    uint8_t rk[240]; /* 15 round keys * 16 bytes for AES-256 */
    uint8_t h[16];   /* GHASH subkey H = AES_K(0^128) */
} StAes256GcmKey;

static uint8_t st_xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

static void st_aes256_encrypt_block_rk(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int round = 1; round <= 14; round++) {
        uint8_t t[16];
        /* SubBytes + ShiftRows */
        t[0]  = ST_AES_SBOX[s[0]];  t[1]  = ST_AES_SBOX[s[5]];
        t[2]  = ST_AES_SBOX[s[10]]; t[3]  = ST_AES_SBOX[s[15]];
        t[4]  = ST_AES_SBOX[s[4]];  t[5]  = ST_AES_SBOX[s[9]];
        t[6]  = ST_AES_SBOX[s[14]]; t[7]  = ST_AES_SBOX[s[3]];
        t[8]  = ST_AES_SBOX[s[8]];  t[9]  = ST_AES_SBOX[s[13]];
        t[10] = ST_AES_SBOX[s[2]];  t[11] = ST_AES_SBOX[s[7]];
        t[12] = ST_AES_SBOX[s[12]]; t[13] = ST_AES_SBOX[s[1]];
        t[14] = ST_AES_SBOX[s[6]];  t[15] = ST_AES_SBOX[s[11]];

        if (round < 14) {
            /* MixColumns */
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                uint8_t tmp = a0 ^ a1 ^ a2 ^ a3;
                s[4 * c]     = a0 ^ tmp ^ st_xtime(a0 ^ a1);
                s[4 * c + 1] = a1 ^ tmp ^ st_xtime(a1 ^ a2);
                s[4 * c + 2] = a2 ^ tmp ^ st_xtime(a2 ^ a3);
                s[4 * c + 3] = a3 ^ tmp ^ st_xtime(a3 ^ a0);
            }
        } else {
            memcpy(s, t, 16u);
        }
        const uint8_t *rkp = rk + round * 16;
        for (int i = 0; i < 16; i++) s[i] ^= rkp[i];
    }
    memcpy(out, s, 16u);
}

static void st_aes256_gcm_init(StAes256GcmKey *gkey, const uint8_t key[32]) {
    static const uint8_t rcon[8] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80};
    memcpy(gkey->rk, key, 32u);
    int rcon_idx = 0;
    for (int i = 8; i < 60; i++) {
        uint8_t t[4];
        memcpy(t, gkey->rk + (i - 1) * 4, 4u);
        if (i % 8 == 0) {
            uint8_t tmp = t[0];
            t[0] = ST_AES_SBOX[t[1]] ^ rcon[rcon_idx++];
            t[1] = ST_AES_SBOX[t[2]];
            t[2] = ST_AES_SBOX[t[3]];
            t[3] = ST_AES_SBOX[tmp];
        } else if (i % 8 == 4) {
            t[0] = ST_AES_SBOX[t[0]];
            t[1] = ST_AES_SBOX[t[1]];
            t[2] = ST_AES_SBOX[t[2]];
            t[3] = ST_AES_SBOX[t[3]];
        }
        for (int j = 0; j < 4; j++) {
            gkey->rk[i * 4 + j] = gkey->rk[(i - 8) * 4 + j] ^ t[j];
        }
    }
    uint8_t zero[16];
    memset(zero, 0, sizeof(zero));
    st_aes256_encrypt_block_rk(gkey->rk, zero, gkey->h);
}

/* Constant-time GF(2^128) multiplication per NIST SP 800-38D Section 6.3 */
static void st_ghash_mul(uint8_t y[16], const uint8_t h[16]) {
    uint64_t vh = ((uint64_t)st_get_u32be(h) << 32) | st_get_u32be(h + 4);
    uint64_t vl = ((uint64_t)st_get_u32be(h + 8) << 32) | st_get_u32be(h + 12);
    uint64_t zh = 0, zl = 0;
    for (int i = 0; i < 16; i++) {
        uint8_t byte = y[i];
        for (int bit = 7; bit >= 0; bit--) {
            uint64_t mask = (uint64_t)0 - (uint64_t)((byte >> bit) & 1u);
            zh ^= vh & mask;
            zl ^= vl & mask;
            uint64_t lsb = (uint64_t)0 - (vl & 1u);
            vl = (vl >> 1) | (vh << 63);
            vh = (vh >> 1) ^ (0xe100000000000000ULL & lsb);
        }
    }
    st_put_u64be(y, zh);
    st_put_u64be(y + 8, zl);
}

static void st_ghash_update(uint8_t y[16], const uint8_t h[16], const uint8_t *data, size_t len) {
    while (len >= 16u) {
        for (int i = 0; i < 16; i++) y[i] ^= data[i];
        st_ghash_mul(y, h);
        data += 16u;
        len -= 16u;
    }
    if (len > 0) {
        for (size_t i = 0; i < len; i++) y[i] ^= data[i];
        st_ghash_mul(y, h);
    }
}

static void st_aes256_gcm_encrypt(
    const StAes256GcmKey *gkey,
    const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct,
    uint8_t tag[16]
) {
    uint8_t j0[16];
    memcpy(j0, nonce, 12u);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1u;

    uint8_t ctr[16];
    memcpy(ctr, j0, 16u);
    uint32_t counter = 1u;

    size_t pos = 0;
    while (pos < pt_len) {
        counter++;
        st_put_u32be(ctr + 12u, counter);
        uint8_t ks[16];
        st_aes256_encrypt_block_rk(gkey->rk, ctr, ks);
        size_t take = pt_len - pos;
        if (take > 16u) take = 16u;
        for (size_t i = 0; i < take; i++) {
            ct[pos + i] = pt[pos + i] ^ ks[i];
        }
        pos += take;
    }

    uint8_t y[16];
    memset(y, 0, sizeof(y));
    if (aad && aad_len > 0) st_ghash_update(y, gkey->h, aad, aad_len);
    if (ct && pt_len > 0) st_ghash_update(y, gkey->h, ct, pt_len);

    uint8_t lens[16];
    st_put_u64be(lens, (uint64_t)aad_len * 8u);
    st_put_u64be(lens + 8u, (uint64_t)pt_len * 8u);
    st_ghash_update(y, gkey->h, lens, 16u);

    uint8_t s0[16];
    st_aes256_encrypt_block_rk(gkey->rk, j0, s0);
    for (int i = 0; i < 16; i++) tag[i] = y[i] ^ s0[i];
    st_memzero(s0, sizeof(s0));
    st_memzero(y, sizeof(y));
}

/* ── Hex & Base64 helpers ──────────────────────────────────────────────── */

static void st_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = HEX[(in[i] >> 4) & 0xfu];
        out[2 * i + 1] = HEX[in[i] & 0xfu];
    }
    out[2 * len] = '\0';
}

static int st_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int st_hex_decode_32(const char *hex, uint8_t out[32]) {
    if (!hex || strlen(hex) != 64u) return 0;
    for (size_t i = 0; i < 32u; i++) {
        int hi = st_hex_nibble(hex[2 * i]);
        int lo = st_hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static size_t st_b64_encode(const uint8_t *in, size_t len, char *out) {
    static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i + 3u <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | (uint32_t)in[i + 2];
        out[o++] = B64[(v >> 18) & 63u];
        out[o++] = B64[(v >> 12) & 63u];
        out[o++] = B64[(v >> 6) & 63u];
        out[o++] = B64[v & 63u];
        i += 3u;
    }
    size_t rem = len - i;
    if (rem == 1u) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64[(v >> 18) & 63u];
        out[o++] = B64[(v >> 12) & 63u];
        out[o++] = '=';
        out[o++] = '=';
    } else if (rem == 2u) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = B64[(v >> 18) & 63u];
        out[o++] = B64[(v >> 12) & 63u];
        out[o++] = B64[(v >> 6) & 63u];
        out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

#endif /* STCLI_CRYPTO_H */
