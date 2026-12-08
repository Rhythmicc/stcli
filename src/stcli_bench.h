/* Offline multi-matrix pre-upload processor for stcli 1.4.0.
 *
 * Commands:
 *   stcli bench inspect [options] [files...]
 *   stcli bench pack    [options] [files...] -o OUT.stbench
 *
 * Streams POSIX ustar tar -> Zstandard v1.5.7 -> chunked AES-256-GCM (STBENCH2)
 * using only the built-in X25519 public key (O(1) RAM < 16 MiB, zero network).
 */
#ifndef STCLI_BENCH_H
#define STCLI_BENCH_H

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#include <process.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#include "stcli_bench_key.h"
#include "stcli_crypto.h"
#include "../vendor/zstd.h"

#define ST_BENCH_MAGIC "STBENCH2"
#define ST_BENCH_MAGIC_LEN 8u
#define ST_BENCH_MAX_CASES 32
#define ST_BENCH_PATH_MAX 2048
#define ST_BENCH_NAME_MAX 256
#define ST_BENCH_FRAME_MAX (1024u * 1024u) /* 1 MiB AEAD frame */
#define ST_BENCH_IO_BUF (256u * 1024u)     /* 256 KiB streaming I/O buffer */
#define ST_BENCH_MAX_HEADER (1024u * 1024u)
#define ST_BENCH_MAX_BUNDLE_SOFT (4ULL * 1024ULL * 1024ULL * 1024ULL)

typedef struct {
    char matrix_path[ST_BENCH_PATH_MAX];
    char rhs_path[ST_BENCH_PATH_MAX];
    char name[ST_BENCH_NAME_MAX];
    char safe_name[ST_BENCH_NAME_MAX];
    char ext[32];
    char rhs_ext[32];
    char source_format[16]; /* "mtx" or "csr" */
    char value_type[16];    /* real, complex, integer, pattern */
    char symmetry[24];      /* general, symmetric, hermitian, skew-symmetric */
    char mtx_format[16];    /* coordinate, array, csr */
    uint64_t rows;
    uint64_t cols;
    uint64_t nnz;
    uint64_t file_size;
    uint64_t rhs_size;
    uint64_t rhs_cols;
    int has_rhs;
    char sha256[65];
    char rhs_sha256[65];
    char arc_matrix_path[320];
    char arc_rhs_path[320];
} StBenchCase;

/* ── Dynamic string builder ─────────────────────────────────────────────── */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} StStrBuf;

static void st_sb_init(StStrBuf *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    sb->oom = 0;
}

static void st_sb_free(StStrBuf *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static int st_sb_reserve(StStrBuf *sb, size_t extra) {
    if (sb->oom) return 0;
    if (extra > (size_t)-1 - sb->len - 1u) { sb->oom = 1; return 0; }
    size_t need = sb->len + extra + 1u;
    if (need <= sb->cap) return 1;
    size_t new_cap = sb->cap ? sb->cap * 2u : 1024u;
    while (new_cap < need) {
        if (new_cap > ((size_t)-1) / 2u) { new_cap = need; break; }
        new_cap *= 2u;
    }
    char *p = (char *)realloc(sb->data, new_cap);
    if (!p) { sb->oom = 1; return 0; }
    sb->data = p;
    sb->cap = new_cap;
    return 1;
}

static void st_sb_append_n(StStrBuf *sb, const char *s, size_t n) {
    if (!st_sb_reserve(sb, n)) return;
    if (n > 0) memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void st_sb_append(StStrBuf *sb, const char *s) {
    st_sb_append_n(sb, s, strlen(s));
}

static void st_sb_append_fmt(StStrBuf *sb, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) { sb->oom = 1; return; }
    if ((size_t)n < sizeof(tmp)) {
        st_sb_append_n(sb, tmp, (size_t)n);
        return;
    }
    if (!st_sb_reserve(sb, (size_t)n)) return;
    va_start(ap, fmt);
    vsnprintf(sb->data + sb->len, (size_t)n + 1u, fmt, ap);
    va_end(ap);
    sb->len += (size_t)n;
}

static void st_sb_append_json_str(StStrBuf *sb, const char *s) {
    st_sb_append_n(sb, "\"", 1u);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"') st_sb_append_n(sb, "\\\"", 2u);
        else if (c == '\\') st_sb_append_n(sb, "\\\\", 2u);
        else if (c == '\b') st_sb_append_n(sb, "\\b", 2u);
        else if (c == '\f') st_sb_append_n(sb, "\\f", 2u);
        else if (c == '\n') st_sb_append_n(sb, "\\n", 2u);
        else if (c == '\r') st_sb_append_n(sb, "\\r", 2u);
        else if (c == '\t') st_sb_append_n(sb, "\\t", 2u);
        else if (c < 0x20u) st_sb_append_fmt(sb, "\\u%04x", (unsigned)c);
        else { char ch = (char)c; st_sb_append_n(sb, &ch, 1u); }
    }
    st_sb_append_n(sb, "\"", 1u);
}

/* ── Path, stat & formatting helpers ───────────────────────────────────── */

static int st_bench_stat_path(const char *path, uint64_t *size_out, int *is_reg_out, int *is_dir_out) {
#ifdef _WIN32
    struct _stat64 st;
    if (_stat64(path, &st) != 0) return 0;
    if (size_out) *size_out = st.st_size >= 0 ? (uint64_t)st.st_size : 0;
    if (is_reg_out) *is_reg_out = (st.st_mode & _S_IFREG) != 0;
    if (is_dir_out) *is_dir_out = (st.st_mode & _S_IFDIR) != 0;
    return 1;
#else
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    if (size_out) *size_out = st.st_size >= 0 ? (uint64_t)st.st_size : 0;
    if (is_reg_out) *is_reg_out = S_ISREG(st.st_mode) ? 1 : 0;
    if (is_dir_out) *is_dir_out = S_ISDIR(st.st_mode) ? 1 : 0;
    return 1;
#endif
}

static int st_bench_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a++);
        int cb = tolower((unsigned char)*b++);
        if (ca != cb) return ca - cb;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static int st_bench_ends_with_ci(const char *s, const char *suffix) {
    size_t ls = strlen(s), lsf = strlen(suffix);
    if (ls < lsf) return 0;
    return st_bench_strcasecmp(s + ls - lsf, suffix) == 0;
}

static const char *st_bench_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    const char *bslash = strrchr(path, '\\');
    const char *sep = slash;
    if (bslash && (!sep || bslash > sep)) sep = bslash;
    return sep ? sep + 1 : path;
}

static void st_bench_split_stem_ext(const char *filename, char *stem, size_t stem_cap, char *ext_lower, size_t ext_cap) {
    const char *dot = strrchr(filename, '.');
    size_t stem_len = dot ? (size_t)(dot - filename) : strlen(filename);
    if (stem_len >= stem_cap) stem_len = stem_cap - 1u;
    memcpy(stem, filename, stem_len);
    stem[stem_len] = '\0';

    if (dot) {
        size_t i = 0;
        while (dot[i] && i + 1u < ext_cap) {
            ext_lower[i] = (char)tolower((unsigned char)dot[i]);
            i++;
        }
        ext_lower[i] = '\0';
    } else {
        ext_lower[0] = '\0';
    }
}

static void st_bench_sanitize_name(const char *name, int index_1, char *out, size_t cap) {
    size_t pos = 0;
    for (const unsigned char *p = (const unsigned char *)name; *p && pos + 1u < cap; p++) {
        unsigned char c = *p;
        if (isalnum(c) || c == '.' || c == '_' || c == '-') {
            out[pos++] = (char)c;
        } else {
            if (pos > 0 && out[pos - 1] != '_') out[pos++] = '_';
        }
    }
    while (pos > 0 && (out[pos - 1] == '_' || out[pos - 1] == '.')) pos--;
    size_t lead = 0;
    while (lead < pos && (out[lead] == '_' || out[lead] == '.')) lead++;
    if (lead > 0 && lead < pos) {
        memmove(out, out + lead, pos - lead);
        pos -= lead;
    } else if (lead >= pos) {
        pos = 0;
    }
    out[pos] = '\0';
    if (pos == 0) {
        snprintf(out, cap, "case_%d", index_1);
    }
}

static void st_bench_fmt_bytes(uint64_t bytes, char *out, size_t cap) {
    if (bytes >= 1024ULL * 1024ULL * 1024ULL) {
        snprintf(out, cap, "%.2f GiB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
    } else if (bytes >= 1024ULL * 1024ULL) {
        snprintf(out, cap, "%.2f MiB", (double)bytes / (1024.0 * 1024.0));
    } else if (bytes >= 1024ULL) {
        snprintf(out, cap, "%.1f KiB", (double)bytes / 1024.0);
    } else {
        snprintf(out, cap, "%" PRIu64 " B", bytes);
    }
}

/* Split "matrix_path[:rhs_path]" safely on both POSIX and Windows drive paths. */
static int st_bench_split_spec(
    const char *spec,
    char *mat_out, size_t mat_cap,
    char *rhs_out, size_t rhs_cap
) {
    int is_reg = 0, is_dir = 0;
    if (st_bench_stat_path(spec, NULL, &is_reg, &is_dir)) {
        if (strlen(spec) >= mat_cap) return 0;
        strcpy(mat_out, spec);
        rhs_out[0] = '\0';
        return 1;
    }
    /* Find a ':' separator that is NOT a Windows drive letter prefix (e.g. C:\...) */
    const char *split = NULL;
    size_t len = strlen(spec);
    for (size_t i = 0; i < len; i++) {
        if (spec[i] == ':') {
            if (i == 1u && isalpha((unsigned char)spec[0]) &&
                (spec[2] == '\\' || spec[2] == '/')) {
                continue; /* Windows drive letter in left path */
            }
            split = spec + i;
            break;
        }
    }
    if (!split) {
        if (len >= mat_cap) return 0;
        strcpy(mat_out, spec);
        rhs_out[0] = '\0';
        return 1;
    }
    size_t left_len = (size_t)(split - spec);
    size_t right_len = len - left_len - 1u;
    if (left_len == 0 || right_len == 0 || left_len >= mat_cap || right_len >= rhs_cap) return 0;
    memcpy(mat_out, spec, left_len);
    mat_out[left_len] = '\0';
    memcpy(rhs_out, split + 1, right_len);
    rhs_out[right_len] = '\0';
    return 1;
}

/* ── Buffered single-pass line reader + incremental SHA-256 ────────────── */

typedef struct {
    FILE *fp;
    uint8_t *buf;
    size_t buf_cap;
    size_t pos;
    size_t filled;
    int eof;
    int io_err;
    StSha256Ctx sha;
    uint64_t bytes_read;
} StLineReader;

static int st_lr_open(StLineReader *lr, const char *path) {
    memset(lr, 0, sizeof(*lr));
    lr->fp = fopen(path, "rb");
    if (!lr->fp) return 0;
    lr->buf = (uint8_t *)malloc(ST_BENCH_IO_BUF);
    if (!lr->buf) {
        fclose(lr->fp);
        lr->fp = NULL;
        return 0;
    }
    lr->buf_cap = ST_BENCH_IO_BUF;
    st_sha256_init(&lr->sha);
    return 1;
}

static void st_lr_close(StLineReader *lr) {
    if (lr->fp) { fclose(lr->fp); lr->fp = NULL; }
    free(lr->buf);
    lr->buf = NULL;
}

static int st_lr_refill(StLineReader *lr) {
    size_t n = fread(lr->buf, 1u, lr->buf_cap, lr->fp);
    if (n > 0) {
        st_sha256_update(&lr->sha, lr->buf, n);
        lr->bytes_read += (uint64_t)n;
        lr->pos = 0;
        lr->filled = n;
        return 1;
    }
    if (ferror(lr->fp)) lr->io_err = 1;
    lr->eof = 1;
    lr->pos = 0;
    lr->filled = 0;
    return 0;
}

/* Returns: 1 = line read (without trailing \r/\n), 0 = EOF, -1 = I/O error or line > cap-1 */
static int st_lr_readline(StLineReader *lr, char *out, size_t cap, int *truncated_out) {
    size_t out_len = 0;
    int got_any = 0;
    if (truncated_out) *truncated_out = 0;
    for (;;) {
        if (lr->pos >= lr->filled) {
            if (lr->eof || !st_lr_refill(lr)) {
                if (lr->io_err) return -1;
                if (!got_any) return 0;
                break;
            }
        }
        uint8_t *nl = (uint8_t *)memchr(lr->buf + lr->pos, '\n', lr->filled - lr->pos);
        size_t chunk = nl ? (size_t)(nl - (lr->buf + lr->pos)) : (lr->filled - lr->pos);
        got_any = 1;
        if (out_len + chunk < cap) {
            if (chunk > 0) memcpy(out + out_len, lr->buf + lr->pos, chunk);
            out_len += chunk;
        } else {
            size_t avail = (cap > out_len + 1u) ? (cap - 1u - out_len) : 0;
            if (avail > 0) {
                memcpy(out + out_len, lr->buf + lr->pos, avail);
                out_len += avail;
            }
            if (truncated_out) *truncated_out = 1;
        }
        lr->pos += chunk;
        if (nl) {
            lr->pos++; /* consume '\n' */
            break;
        }
    }
    if (out_len > 0 && out[out_len - 1u] == '\r') out_len--;
    out[out_len] = '\0';
    return 1;
}

static int st_lr_finish_hash(StLineReader *lr, char hex_out[65]) {
    while (!lr->eof && !lr->io_err) {
        if (!st_lr_refill(lr)) break;
    }
    if (lr->io_err) return 0;
    uint8_t digest[32];
    st_sha256_final(&lr->sha, digest);
    st_hex_encode(digest, 32u, hex_out);
    return 1;
}

/* ── Strict numeric token parsers ──────────────────────────────────────── */

static const char *st_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

static int st_is_blank_line(const char *s) {
    while (*s) {
        if (*s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') return 0;
        s++;
    }
    return 1;
}

static int st_parse_u64_tok(const char **pp, uint64_t *out) {
    const char *p = st_skip_ws(*pp);
    if (!isdigit((unsigned char)*p)) return 0;
    uint64_t v = 0;
    while (isdigit((unsigned char)*p)) {
        uint64_t d = (uint64_t)(*p - '0');
        if (v > (UINT64_MAX - d) / 10ULL) return 0;
        v = v * 10ULL + d;
        p++;
    }
    if (*p != '\0' && *p != ' ' && *p != '\t') return 0;
    *out = v;
    *pp = p;
    return 1;
}

static int st_parse_i64_tok(const char **pp, int64_t *out) {
    const char *p = st_skip_ws(*pp);
    if (*p == '\0') return 0;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(p, &end, 10);
    if (end == p || errno == ERANGE) return 0;
    if (*end != '\0' && *end != ' ' && *end != '\t') return 0;
    *out = (int64_t)v;
    *pp = end;
    return 1;
}

static int st_parse_finite_double_tok(const char **pp, double *out) {
    const char *p = st_skip_ws(*pp);
    if (*p == '\0') return 0;
    /* Reject hex floats ("0x...") and non-numeric strings explicitly */
    const char *q = p;
    if (*q == '+' || *q == '-') q++;
    if (!isdigit((unsigned char)*q) && *q != '.') return 0;
    if (*q == '0' && (q[1] == 'x' || q[1] == 'X')) return 0;
    char *end = NULL;
    errno = 0;
    double v = strtod(p, &end);
    if (end == p) return 0;
    if (*end != '\0' && *end != ' ' && *end != '\t') return 0;
    if (isnan(v) || isinf(v)) return 0;
    if (errno == ERANGE && v != 0.0) return 0; /* overflow to HUGE_VAL; allow underflow to 0.0 */
    *out = v;
    *pp = end;
    return 1;
}

/* ── Deep Matrix Market (.mtx) & CSR1 validator ────────────────────────── */

static int st_parse_mtx_header_line(
    const char *line,
    char fmt_out[16],
    char field_out[16],
    char sym_out[24]
) {
    char tok[5][32];
    int count = 0;
    const char *p = st_skip_ws(line);
    while (*p && count < 5) {
        size_t len = 0;
        while (*p && *p != ' ' && *p != '\t') {
            if (len + 1u < sizeof(tok[0])) tok[count][len++] = *p;
            p++;
        }
        tok[count][len] = '\0';
        count++;
        p = st_skip_ws(p);
    }
    if (count < 5) return 0;
    if (strcmp(tok[0], "%%MatrixMarket") != 0) return 0;
    if (st_bench_strcasecmp(tok[1], "matrix") != 0) return 0;

    for (int i = 2; i < 5; i++) {
        for (char *c = tok[i]; *c; c++) *c = (char)tolower((unsigned char)*c);
    }
    if (strcmp(tok[2], "coordinate") != 0 && strcmp(tok[2], "array") != 0) return 0;
    if (strcmp(tok[3], "real") != 0 && strcmp(tok[3], "complex") != 0 &&
        strcmp(tok[3], "integer") != 0 && strcmp(tok[3], "pattern") != 0) return 0;
    if (strcmp(tok[4], "general") != 0 && strcmp(tok[4], "symmetric") != 0 &&
        strcmp(tok[4], "hermitian") != 0 && strcmp(tok[4], "skew-symmetric") != 0) return 0;

    /* Invalid MatrixMarket combinations */
    if (strcmp(tok[2], "array") == 0 && strcmp(tok[3], "pattern") == 0) return 0;
    if (strcmp(tok[4], "hermitian") == 0 && strcmp(tok[3], "complex") != 0) return 0;

    snprintf(fmt_out, 16u, "%.15s", tok[2]);
    snprintf(field_out, 16u, "%.15s", tok[3]);
    snprintf(sym_out, 24u, "%.23s", tok[4]);
    return 1;
}

static int st_validate_mtx_data_entry(
    const char *line,
    int is_coord,
    const char *field,
    const char *symmetry,
    uint64_t rows,
    uint64_t cols,
    const char *filename,
    uint64_t line_no,
    char *err, size_t err_cap
) {
    const char *p = line;
    if (is_coord) {
        uint64_t r = 0, c = 0;
        if (!st_parse_u64_tok(&p, &r) || !st_parse_u64_tok(&p, &c)) {
            snprintf(err, err_cap, "%s:%" PRIu64 ": invalid coordinate row/col index", filename, line_no);
            return 0;
        }
        if (r < 1ULL || r > rows || c < 1ULL || c > cols) {
            snprintf(err, err_cap, "%s:%" PRIu64 ": index (%" PRIu64 ", %" PRIu64 ") out of bounds [1..%" PRIu64 ", 1..%" PRIu64 "]",
                     filename, line_no, r, c, rows, cols);
            return 0;
        }
        if (strcmp(symmetry, "skew-symmetric") == 0 && r == c) {
            snprintf(err, err_cap, "%s:%" PRIu64 ": skew-symmetric matrix cannot contain diagonal entry (%" PRIu64 ", %" PRIu64 ")",
                     filename, line_no, r, c);
            return 0;
        }
    }
    if (strcmp(field, "real") == 0) {
        double v = 0.0;
        if (!st_parse_finite_double_tok(&p, &v)) {
            snprintf(err, err_cap, "%s:%" PRIu64 ": invalid or non-finite real value (NaN/Inf)", filename, line_no);
            return 0;
        }
    } else if (strcmp(field, "complex") == 0) {
        double re = 0.0, im = 0.0;
        if (!st_parse_finite_double_tok(&p, &re) || !st_parse_finite_double_tok(&p, &im)) {
            snprintf(err, err_cap, "%s:%" PRIu64 ": invalid or non-finite complex value (expected 2 finite numbers)", filename, line_no);
            return 0;
        }
    } else if (strcmp(field, "integer") == 0) {
        int64_t iv = 0;
        if (!st_parse_i64_tok(&p, &iv)) {
            snprintf(err, err_cap, "%s:%" PRIu64 ": invalid integer value", filename, line_no);
            return 0;
        }
    }
    /* pattern: 0 value tokens */
    p = st_skip_ws(p);
    if (*p != '\0') {
        snprintf(err, err_cap, "%s:%" PRIu64 ": unexpected trailing token(s) on data line", filename, line_no);
        return 0;
    }
    return 1;
}

static int st_validate_matrix_file(StBenchCase *c, int quick, char *err, size_t err_cap) {
    uint64_t fsize = 0;
    int is_reg = 0, is_dir = 0;
    const char *base = st_bench_basename(c->matrix_path);
    if (!st_bench_stat_path(c->matrix_path, &fsize, &is_reg, &is_dir) || !is_reg) {
        snprintf(err, err_cap, "Matrix file not found or not a regular file: %s", c->matrix_path);
        return 0;
    }
    if (fsize == 0) {
        snprintf(err, err_cap, "Matrix file is empty: %s", base);
        return 0;
    }
    c->file_size = fsize;

    if (strcmp(c->ext, ".mtx") == 0) {
        StLineReader lr;
        if (!st_lr_open(&lr, c->matrix_path)) {
            snprintf(err, err_cap, "Failed to open matrix file: %s", c->matrix_path);
            return 0;
        }
        char line[4096];
        int trunc = 0;
        int rc = st_lr_readline(&lr, line, sizeof(line), &trunc);
        if (rc <= 0 || trunc) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s:1: unreadable or overly long MatrixMarket header", base);
            return 0;
        }
        if (!st_parse_mtx_header_line(line, c->mtx_format, c->value_type, c->symmetry)) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s:1: invalid MatrixMarket header", base);
            return 0;
        }
        uint64_t line_no = 1;
        int found_dim = 0;
        while ((rc = st_lr_readline(&lr, line, sizeof(line), &trunc)) > 0) {
            line_no++;
            if (line[0] == '%') continue;
            if (st_is_blank_line(line)) continue;
            if (trunc) {
                st_lr_close(&lr);
                snprintf(err, err_cap, "%s:%" PRIu64 ": dimension line too long", base, line_no);
                return 0;
            }
            const char *p = line;
            if (strcmp(c->mtx_format, "coordinate") == 0) {
                if (!st_parse_u64_tok(&p, &c->rows) || !st_parse_u64_tok(&p, &c->cols) || !st_parse_u64_tok(&p, &c->nnz)) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": invalid coordinate dimension line", base, line_no);
                    return 0;
                }
            } else {
                if (!st_parse_u64_tok(&p, &c->rows) || !st_parse_u64_tok(&p, &c->cols)) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": invalid array dimension line", base, line_no);
                    return 0;
                }
                if (c->rows > 0 && c->cols > UINT64_MAX / c->rows) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": array dimensions overflow", base, line_no);
                    return 0;
                }
                c->nnz = c->rows * c->cols;
            }
            if (*st_skip_ws(p) != '\0') {
                st_lr_close(&lr);
                snprintf(err, err_cap, "%s:%" PRIu64 ": unexpected trailing tokens on dimension line", base, line_no);
                return 0;
            }
            found_dim = 1;
            break;
        }
        if (rc < 0 || !found_dim) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s: missing MatrixMarket dimension line", base);
            return 0;
        }
        if (c->rows == 0 || c->cols == 0 || c->nnz == 0) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s:%" PRIu64 ": rows, cols, and nnz must all be positive", base, line_no);
            return 0;
        }
        if (strcmp(c->symmetry, "general") != 0 && c->rows != c->cols) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s:%" PRIu64 ": %s matrix must be square (got %" PRIu64 "x%" PRIu64 ")",
                     base, line_no, c->symmetry, c->rows, c->cols);
            return 0;
        }
        snprintf(c->source_format, sizeof(c->source_format), "mtx");

        if (!quick) {
            int is_coord = (strcmp(c->mtx_format, "coordinate") == 0);
            uint64_t expected = c->nnz;
            uint64_t seen = 0;
            while ((rc = st_lr_readline(&lr, line, sizeof(line), &trunc)) > 0) {
                line_no++;
                if (trunc) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": data line exceeds maximum length", base, line_no);
                    return 0;
                }
                if (st_is_blank_line(line)) {
                    if (seen < expected) {
                        st_lr_close(&lr);
                        snprintf(err, err_cap, "%s:%" PRIu64 ": unexpected empty line inside matrix data (after %" PRIu64 "/%" PRIu64 " entries)",
                                 base, line_no, seen, expected);
                        return 0;
                    }
                    continue;
                }
                if (seen >= expected) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": extra data beyond declared %" PRIu64 " entries",
                             base, line_no, expected);
                    return 0;
                }
                if (!st_validate_mtx_data_entry(line, is_coord, c->value_type, c->symmetry,
                                                c->rows, c->cols, base, line_no, err, err_cap)) {
                    st_lr_close(&lr);
                    return 0;
                }
                seen++;
            }
            if (rc < 0) {
                st_lr_close(&lr);
                snprintf(err, err_cap, "%s: I/O read error during validation", base);
                return 0;
            }
            if (seen != expected) {
                st_lr_close(&lr);
                snprintf(err, err_cap, "%s: entry count mismatch (declared %" PRIu64 ", found %" PRIu64 ")",
                         base, expected, seen);
                return 0;
            }
        }
        if (!st_lr_finish_hash(&lr, c->sha256)) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s: failed to compute SHA-256", base);
            return 0;
        }
        st_lr_close(&lr);
        return 1;
    }

    if (strcmp(c->ext, ".csr") == 0 || strcmp(c->ext, ".bin") == 0) {
        if (fsize <= 28ULL) {
            snprintf(err, err_cap, "%s: binary CSR1 file too small (%" PRIu64 " bytes)", base, fsize);
            return 0;
        }
        FILE *fp = fopen(c->matrix_path, "rb");
        if (!fp) {
            snprintf(err, err_cap, "Failed to open binary matrix file: %s", c->matrix_path);
            return 0;
        }
        uint8_t head[28];
        if (fread(head, 1u, 28u, fp) != 28u || memcmp(head, "CSR1", 4u) != 0) {
            fclose(fp);
            snprintf(err, err_cap, "%s: binary matrix must start with CSR1 header (4B magic + 3x uint64 LE)", base);
            return 0;
        }
        uint64_t vals[3] = {0, 0, 0};
        for (int k = 0; k < 3; k++) {
            uint64_t v = 0;
            for (int b = 0; b < 8; b++) v |= ((uint64_t)head[4 + k * 8 + b]) << (b * 8);
            vals[k] = v;
        }
        c->rows = vals[0];
        c->cols = vals[1];
        c->nnz = vals[2];
        if (c->rows == 0 || c->cols == 0 || c->nnz == 0) {
            fclose(fp);
            snprintf(err, err_cap, "%s: CSR1 header dimensions must be positive", base);
            return 0;
        }
        snprintf(c->source_format, sizeof(c->source_format), "csr");
        snprintf(c->mtx_format, sizeof(c->mtx_format), "csr");
        snprintf(c->value_type, sizeof(c->value_type), "real");
        snprintf(c->symmetry, sizeof(c->symmetry), "general");

        StSha256Ctx sha;
        st_sha256_init(&sha);
        st_sha256_update(&sha, head, 28u);
        uint8_t *io = (uint8_t *)malloc(ST_BENCH_IO_BUF);
        if (!io) { fclose(fp); snprintf(err, err_cap, "Out of memory"); return 0; }
        for (;;) {
            size_t n = fread(io, 1u, ST_BENCH_IO_BUF, fp);
            if (n > 0) st_sha256_update(&sha, io, n);
            if (n < ST_BENCH_IO_BUF) break;
        }
        int had_err = ferror(fp);
        free(io);
        fclose(fp);
        if (had_err) {
            snprintf(err, err_cap, "%s: I/O error reading CSR1 file", base);
            return 0;
        }
        uint8_t digest[32];
        st_sha256_final(&sha, digest);
        st_hex_encode(digest, 32u, c->sha256);
        return 1;
    }

    snprintf(err, err_cap, "%s: unsupported matrix format '%s' (expected .mtx, .csr, or .bin)", base, c->ext);
    return 0;
}

static int st_validate_rhs_file(StBenchCase *c, int quick, char *err, size_t err_cap) {
    uint64_t fsize = 0;
    int is_reg = 0, is_dir = 0;
    const char *base = st_bench_basename(c->rhs_path);
    if (!st_bench_stat_path(c->rhs_path, &fsize, &is_reg, &is_dir) || !is_reg) {
        snprintf(err, err_cap, "RHS file not found or not a regular file: %s", c->rhs_path);
        return 0;
    }
    if (fsize == 0) {
        snprintf(err, err_cap, "RHS file is empty: %s", base);
        return 0;
    }
    c->rhs_size = fsize;

    StLineReader lr;
    if (!st_lr_open(&lr, c->rhs_path)) {
        snprintf(err, err_cap, "Failed to open RHS file: %s", c->rhs_path);
        return 0;
    }

    char line[4096];
    int trunc = 0;
    if (strcmp(c->rhs_ext, ".mtx") == 0) {
        char rfmt[16], rfield[16], rsym[24];
        int rc = st_lr_readline(&lr, line, sizeof(line), &trunc);
        if (rc <= 0 || trunc || !st_parse_mtx_header_line(line, rfmt, rfield, rsym)) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s:1: invalid MatrixMarket header in RHS file", base);
            return 0;
        }
        if (strcmp(rfield, "pattern") == 0) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s:1: RHS cannot use pattern field", base);
            return 0;
        }
        if (strcmp(rfield, "complex") == 0 && strcmp(c->value_type, "complex") != 0) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s:1: complex RHS paired with non-complex matrix %s", base, c->name);
            return 0;
        }
        uint64_t line_no = 1;
        uint64_t rrows = 0, rcols = 0, rnnz = 0;
        int found_dim = 0;
        while ((rc = st_lr_readline(&lr, line, sizeof(line), &trunc)) > 0) {
            line_no++;
            if (line[0] == '%' || st_is_blank_line(line)) continue;
            if (trunc) {
                st_lr_close(&lr);
                snprintf(err, err_cap, "%s:%" PRIu64 ": RHS dimension line too long", base, line_no);
                return 0;
            }
            const char *p = line;
            if (strcmp(rfmt, "coordinate") == 0) {
                if (!st_parse_u64_tok(&p, &rrows) || !st_parse_u64_tok(&p, &rcols) || !st_parse_u64_tok(&p, &rnnz)) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": invalid RHS coordinate dimensions", base, line_no);
                    return 0;
                }
            } else {
                if (!st_parse_u64_tok(&p, &rrows) || !st_parse_u64_tok(&p, &rcols)) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": invalid RHS array dimensions", base, line_no);
                    return 0;
                }
                if (rrows > 0 && rcols > UINT64_MAX / rrows) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": RHS dimensions overflow", base, line_no);
                    return 0;
                }
                rnnz = rrows * rcols;
            }
            if (*st_skip_ws(p) != '\0') {
                st_lr_close(&lr);
                snprintf(err, err_cap, "%s:%" PRIu64 ": unexpected trailing token on RHS dimension line", base, line_no);
                return 0;
            }
            found_dim = 1;
            break;
        }
        if (rc < 0 || !found_dim) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s: missing RHS dimension line", base);
            return 0;
        }
        if (rrows != c->rows) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s:%" PRIu64 ": RHS row count (%" PRIu64 ") does not match matrix %s rows (%" PRIu64 ")",
                     base, line_no, rrows, c->name, c->rows);
            return 0;
        }
        if (rcols == 0) {
            st_lr_close(&lr);
            snprintf(err, err_cap, "%s:%" PRIu64 ": RHS column count must be positive", base, line_no);
            return 0;
        }
        c->rhs_cols = rcols;
        if (!quick) {
            int is_coord = (strcmp(rfmt, "coordinate") == 0);
            uint64_t seen = 0;
            while ((rc = st_lr_readline(&lr, line, sizeof(line), &trunc)) > 0) {
                line_no++;
                if (trunc) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": RHS data line too long", base, line_no);
                    return 0;
                }
                if (st_is_blank_line(line)) {
                    if (seen < rnnz) {
                        st_lr_close(&lr);
                        snprintf(err, err_cap, "%s:%" PRIu64 ": unexpected empty line in RHS data", base, line_no);
                        return 0;
                    }
                    continue;
                }
                if (seen >= rnnz) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": extra data beyond declared RHS entries (%" PRIu64 ")", base, line_no, rnnz);
                    return 0;
                }
                if (!st_validate_mtx_data_entry(line, is_coord, rfield, rsym, rrows, rcols, base, line_no, err, err_cap)) {
                    st_lr_close(&lr);
                    return 0;
                }
                seen++;
            }
            if (rc < 0 || seen != rnnz) {
                st_lr_close(&lr);
                snprintf(err, err_cap, "%s: RHS entry count mismatch (declared %" PRIu64 ", found %" PRIu64 ")", base, rnnz, seen);
                return 0;
            }
        }
    } else if (strcmp(c->rhs_ext, ".rhs") == 0 || strcmp(c->rhs_ext, ".vec") == 0 || strcmp(c->rhs_ext, ".txt") == 0) {
        c->rhs_cols = 1;
        if (!quick) {
            uint64_t line_no = 0;
            uint64_t count = 0;
            int first_is_row_header = 0;
            int is_complex_mat = (strcmp(c->value_type, "complex") == 0);
            int rc;
            while ((rc = st_lr_readline(&lr, line, sizeof(line), &trunc)) > 0) {
                line_no++;
                if (trunc) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": RHS line too long", base, line_no);
                    return 0;
                }
                if (line[0] == '%' || line[0] == '#') continue;
                if (st_is_blank_line(line)) continue;
                const char *p = line;
                if (count == 0) {
                    const char *probe = p;
                    uint64_t maybe_n = 0;
                    if (st_parse_u64_tok(&probe, &maybe_n) && *st_skip_ws(probe) == '\0' && maybe_n == c->rows) {
                        first_is_row_header = 1;
                    }
                }
                double v1 = 0.0, v2 = 0.0;
                if (!st_parse_finite_double_tok(&p, &v1)) {
                    st_lr_close(&lr);
                    snprintf(err, err_cap, "%s:%" PRIu64 ": invalid or non-finite RHS value", base, line_no);
                    return 0;
                }
                p = st_skip_ws(p);
                if (*p != '\0') {
                    if (!is_complex_mat || !st_parse_finite_double_tok(&p, &v2) || *st_skip_ws(p) != '\0') {
                        st_lr_close(&lr);
                        snprintf(err, err_cap, "%s:%" PRIu64 ": unexpected trailing token in plain-text RHS", base, line_no);
                        return 0;
                    }
                }
                count++;
            }
            if (rc < 0) {
                st_lr_close(&lr);
                snprintf(err, err_cap, "%s: I/O error reading RHS", base);
                return 0;
            }
            int ok_count = (count == c->rows) || (first_is_row_header && count == c->rows + 1ULL);
            if (!ok_count) {
                st_lr_close(&lr);
                snprintf(err, err_cap, "%s: RHS value count (%" PRIu64 ") does not match matrix %s rows (%" PRIu64 ")",
                         base, count, c->name, c->rows);
                return 0;
            }
        }
    } else {
        st_lr_close(&lr);
        snprintf(err, err_cap, "%s: unsupported RHS format '%s' (expected .mtx, .rhs, .vec, or .txt)", base, c->rhs_ext);
        return 0;
    }

    if (!st_lr_finish_hash(&lr, c->rhs_sha256)) {
        st_lr_close(&lr);
        snprintf(err, err_cap, "%s: failed to compute RHS SHA-256", base);
        return 0;
    }
    st_lr_close(&lr);
    return 1;
}

/* ── Directory scanning & multi-matrix collection ──────────────────────── */

typedef struct {
    char **items;
    size_t count;
    size_t cap;
} StStrList;

static void st_sl_free(StStrList *sl) {
    for (size_t i = 0; i < sl->count; i++) free(sl->items[i]);
    free(sl->items);
    sl->items = NULL;
    sl->count = 0;
    sl->cap = 0;
}

static int st_sl_push(StStrList *sl, const char *s) {
    if (sl->count == sl->cap) {
        size_t ncap = sl->cap ? sl->cap * 2u : 32u;
        char **p = (char **)realloc(sl->items, ncap * sizeof(char *));
        if (!p) return 0;
        sl->items = p;
        sl->cap = ncap;
    }
    size_t len = strlen(s);
    char *cp = (char *)malloc(len + 1u);
    if (!cp) return 0;
    memcpy(cp, s, len + 1u);
    sl->items[sl->count++] = cp;
    return 1;
}

static int st_cmp_cstr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static int st_list_dir_files(const char *dir, StStrList *out, char *err, size_t err_cap) {
    memset(out, 0, sizeof(*out));
#ifdef _WIN32
    char pattern[ST_BENCH_PATH_MAX];
    if (snprintf(pattern, sizeof(pattern), "%s\\*", dir) >= (int)sizeof(pattern)) {
        snprintf(err, err_cap, "Directory path too long: %s", dir);
        return 0;
    }
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        snprintf(err, err_cap, "Failed to open directory: %s", dir);
        return 0;
    }
    do {
        if (fd.cFileName[0] == '.') continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (!st_sl_push(out, fd.cFileName)) {
            FindClose(h);
            st_sl_free(out);
            snprintf(err, err_cap, "Out of memory");
            return 0;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *dp = opendir(dir);
    if (!dp) {
        snprintf(err, err_cap, "Failed to open directory: %s (%s)", dir, strerror(errno));
        return 0;
    }
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char full[ST_BENCH_PATH_MAX];
        if (snprintf(full, sizeof(full), "%s/%s", dir, de->d_name) >= (int)sizeof(full)) continue;
        int is_reg = 0, is_dir = 0;
        if (!st_bench_stat_path(full, NULL, &is_reg, &is_dir) || !is_reg) continue;
        if (!st_sl_push(out, de->d_name)) {
            closedir(dp);
            st_sl_free(out);
            snprintf(err, err_cap, "Out of memory");
            return 0;
        }
    }
    closedir(dp);
#endif
    if (out->count > 1u) {
        qsort(out->items, out->count, sizeof(char *), st_cmp_cstr);
    }
    return 1;
}

static int st_is_matrix_ext(const char *ext) {
    return strcmp(ext, ".mtx") == 0 || strcmp(ext, ".csr") == 0 || strcmp(ext, ".bin") == 0;
}

static int st_add_case(
    StBenchCase *cases, int *case_count,
    const char *mat_path, const char *rhs_path,
    char *err, size_t err_cap
) {
    if (*case_count >= ST_BENCH_MAX_CASES) {
        snprintf(err, err_cap, "Too many matrices (maximum is %d per bundle)", ST_BENCH_MAX_CASES);
        return 0;
    }
    for (int i = 0; i < *case_count; i++) {
        if (strcmp(cases[i].matrix_path, mat_path) == 0) {
            snprintf(err, err_cap, "Duplicate matrix path: %.256s", mat_path);
            return 0;
        }
    }
    StBenchCase *c = &cases[*case_count];
    memset(c, 0, sizeof(*c));
    if (strlen(mat_path) >= sizeof(c->matrix_path)) {
        snprintf(err, err_cap, "Matrix path too long: %.256s", mat_path);
        return 0;
    }
    strcpy(c->matrix_path, mat_path);
    const char *base = st_bench_basename(mat_path);
    st_bench_split_stem_ext(base, c->name, sizeof(c->name), c->ext, sizeof(c->ext));
    if (!c->name[0]) {
        snprintf(err, err_cap, "Invalid matrix filename: %.256s", mat_path);
        return 0;
    }
    for (int i = 0; i < *case_count; i++) {
        if (st_bench_strcasecmp(cases[i].name, c->name) == 0) {
            snprintf(err, err_cap, "Duplicate case name '%.128s' (from %.256s and %.256s)", c->name, cases[i].matrix_path, mat_path);
            return 0;
        }
    }
    st_bench_sanitize_name(c->name, *case_count + 1, c->safe_name, sizeof(c->safe_name));

    if (rhs_path && rhs_path[0]) {
        if (strlen(rhs_path) >= sizeof(c->rhs_path)) {
            snprintf(err, err_cap, "RHS path too long: %.256s", rhs_path);
            return 0;
        }
        strcpy(c->rhs_path, rhs_path);
        char rhs_stem[ST_BENCH_NAME_MAX];
        st_bench_split_stem_ext(st_bench_basename(rhs_path), rhs_stem, sizeof(rhs_stem), c->rhs_ext, sizeof(c->rhs_ext));
        c->has_rhs = 1;
    }
    (*case_count)++;
    return 1;
}

static int st_collect_dir(
    const char *dir, int auto_rhs,
    StBenchCase *cases, int *case_count,
    char *err, size_t err_cap
) {
    StStrList files;
    if (!st_list_dir_files(dir, &files, err, err_cap)) return 0;

    /* Pass 1: mark files that are companion RHS files of another matrix in the same directory */
    unsigned char *is_paired_rhs = (unsigned char *)calloc(files.count ? files.count : 1u, 1u);
    if (!is_paired_rhs) { st_sl_free(&files); snprintf(err, err_cap, "Out of memory"); return 0; }

    /* Identify RHS companions for <stem>_rhs.mtx, <stem>_b.mtx, <stem>.rhs, <stem>.vec */
    if (auto_rhs) {
        for (size_t i = 0; i < files.count; i++) {
            const char *fn = files.items[i];
            char stem[ST_BENCH_NAME_MAX], ext[32];
            st_bench_split_stem_ext(fn, stem, sizeof(stem), ext, sizeof(ext));
            if (strcmp(ext, ".rhs") == 0 || strcmp(ext, ".vec") == 0) {
                is_paired_rhs[i] = 1;
                continue;
            }
            if (strcmp(ext, ".mtx") == 0) {
                char base_stem[ST_BENCH_NAME_MAX];
                base_stem[0] = '\0';
                if (st_bench_ends_with_ci(stem, "_rhs") && strlen(stem) > 4u) {
                    size_t bl = strlen(stem) - 4u;
                    memcpy(base_stem, stem, bl);
                    base_stem[bl] = '\0';
                } else if (st_bench_ends_with_ci(stem, "_b") && strlen(stem) > 2u) {
                    size_t bl = strlen(stem) - 2u;
                    memcpy(base_stem, stem, bl);
                    base_stem[bl] = '\0';
                }
                if (base_stem[0]) {
                    /* Check if a matching matrix <base_stem>.(mtx|csr|bin) exists in this dir */
                    for (size_t j = 0; j < files.count; j++) {
                        if (j == i) continue;
                        char s2[ST_BENCH_NAME_MAX], e2[32];
                        st_bench_split_stem_ext(files.items[j], s2, sizeof(s2), e2, sizeof(e2));
                        if (st_is_matrix_ext(e2) && st_bench_strcasecmp(s2, base_stem) == 0) {
                            is_paired_rhs[i] = 1;
                            break;
                        }
                    }
                }
            }
        }
    }

    size_t dlen = strlen(dir);
    int has_trailing_sep = (dlen > 0 && (dir[dlen - 1u] == '/' || dir[dlen - 1u] == '\\'));
    const char *sep = has_trailing_sep ? "" : "/";

    for (size_t i = 0; i < files.count; i++) {
        if (is_paired_rhs[i]) continue;
        const char *fn = files.items[i];
        char stem[ST_BENCH_NAME_MAX], ext[32];
        st_bench_split_stem_ext(fn, stem, sizeof(stem), ext, sizeof(ext));
        if (!st_is_matrix_ext(ext)) continue;

        char mat_full[ST_BENCH_PATH_MAX];
        if (snprintf(mat_full, sizeof(mat_full), "%s%s%s", dir, sep, fn) >= (int)sizeof(mat_full)) {
            free(is_paired_rhs);
            st_sl_free(&files);
            snprintf(err, err_cap, "Path too long in directory: %s", dir);
            return 0;
        }
        char rhs_full[ST_BENCH_PATH_MAX];
        rhs_full[0] = '\0';
        if (auto_rhs) {
            static const char *const RHS_SUFFIXES[] = {"_rhs.mtx", "_b.mtx", ".rhs", ".vec", NULL};
            for (int k = 0; RHS_SUFFIXES[k]; k++) {
                char cand[ST_BENCH_NAME_MAX + 32];
                snprintf(cand, sizeof(cand), "%s%s", stem, RHS_SUFFIXES[k]);
                int matched = 0;
                for (size_t j = 0; j < files.count; j++) {
                    if (st_bench_strcasecmp(files.items[j], cand) == 0) {
                        snprintf(rhs_full, sizeof(rhs_full), "%s%s%s", dir, sep, files.items[j]);
                        matched = 1;
                        break;
                    }
                }
                if (matched) break;
            }
        }
        if (!st_add_case(cases, case_count, mat_full, rhs_full, err, err_cap)) {
            free(is_paired_rhs);
            st_sl_free(&files);
            return 0;
        }
    }
    free(is_paired_rhs);
    st_sl_free(&files);
    return 1;
}

/* ── POSIX ustar + GNU base-256 tar header builder ─────────────────────── */

static uint64_t st_tar_pad512(uint64_t n) {
    return (n + 511ULL) & ~511ULL;
}

static void st_tar_write_size(unsigned char field[12], uint64_t size) {
    if (size < 0100000000000ULL) { /* < 8 GiB: standard octal */
        snprintf((char *)field, 12u, "%011" PRIo64, size);
    } else {
        /* GNU tar base-256 big-endian extension for >= 8 GiB files */
        memset(field, 0, 12u);
        field[0] = 0x80u;
        for (int i = 11; i >= 4; i--) {
            field[i] = (unsigned char)(size & 0xffu);
            size >>= 8;
        }
    }
}

static int st_tar_build_header(unsigned char hdr[512], const char *name, uint64_t size) {
    if (strlen(name) >= 100u) return 0;
    memset(hdr, 0, 512u);
    memcpy(hdr + 0, name, strlen(name));
    memcpy(hdr + 100, "0000600", 7u);
    memcpy(hdr + 108, "0000000", 7u);
    memcpy(hdr + 116, "0000000", 7u);
    st_tar_write_size(hdr + 124, size);
    memcpy(hdr + 136, "00000000000", 11u);
    memset(hdr + 148, ' ', 8u);
    hdr[156] = '0'; /* regular file */
    memcpy(hdr + 257, "ustar", 6u);
    memcpy(hdr + 263, "00", 2u);
    unsigned sum = 0;
    for (int i = 0; i < 512; i++) sum += hdr[i];
    snprintf((char *)(hdr + 148), 8u, "%06o", sum);
    hdr[155] = ' ';
    return 1;
}

/* ── Streaming STBENCH2 writer (tar -> zstd -> 1 MiB AES-256-GCM frames) ─ */

typedef struct {
    FILE *out_fp;
    StSha256Ctx bundle_sha;
    uint64_t bytes_written;
    StAes256GcmKey gkey;
    uint8_t header_hash[32];
    uint8_t nonce_prefix[8];
    uint32_t frame_index;
    int final_emitted;
    ZSTD_CCtx *zctx;
    uint8_t *frame_plain;
    uint8_t *frame_cipher;
    size_t frame_len;
    uint64_t total_frames;
} StBenchStream;

static int st_bs_write_raw(StBenchStream *bs, const void *data, size_t len) {
    if (len == 0) return 1;
    if (fwrite(data, 1u, len, bs->out_fp) != len) return 0;
    st_sha256_update(&bs->bundle_sha, data, len);
    bs->bytes_written += (uint64_t)len;
    return 1;
}

static int st_bs_flush_frame(StBenchStream *bs, uint8_t flags) {
    if (bs->final_emitted) return 0;
    if (flags == 0x01u) bs->final_emitted = 1;

    uint8_t nonce[12];
    memcpy(nonce, bs->nonce_prefix, 8u);
    st_put_u32be(nonce + 8u, bs->frame_index);

    uint8_t aad[41];
    memcpy(aad, bs->header_hash, 32u);
    st_put_u64be(aad + 32u, (uint64_t)bs->frame_index);
    aad[40] = flags;

    uint8_t tag[16];
    st_aes256_gcm_encrypt(&bs->gkey, nonce, aad, sizeof(aad),
                          bs->frame_plain, bs->frame_len,
                          bs->frame_cipher, tag);

    uint8_t prefix[5];
    st_put_u32be(prefix, (uint32_t)(bs->frame_len + 16u));
    prefix[4] = flags;

    int ok = st_bs_write_raw(bs, prefix, 5u) &&
             st_bs_write_raw(bs, bs->frame_cipher, bs->frame_len) &&
             st_bs_write_raw(bs, tag, 16u);
    bs->frame_len = 0;
    bs->frame_index++;
    bs->total_frames++;
    return ok;
}

static int st_bs_feed_tar(StBenchStream *bs, const void *data, size_t len, ZSTD_EndDirective mode) {
    ZSTD_inBuffer zin = {data, len, 0};
    for (;;) {
        ZSTD_outBuffer zout = {bs->frame_plain, ST_BENCH_FRAME_MAX, bs->frame_len};
        size_t ret = ZSTD_compressStream2(bs->zctx, &zout, &zin, mode);
        if (ZSTD_isError(ret)) return 0;
        bs->frame_len = zout.pos;

        if (mode == ZSTD_e_end) {
            if (ret == 0 && zin.pos == zin.size) {
                /* All compressed bytes flushed; emit final frame */
                return st_bs_flush_frame(bs, 0x01u);
            }
            if (bs->frame_len == ST_BENCH_FRAME_MAX) {
                if (!st_bs_flush_frame(bs, 0x00u)) return 0;
            }
        } else {
            if (bs->frame_len == ST_BENCH_FRAME_MAX) {
                if (!st_bs_flush_frame(bs, 0x00u)) return 0;
            }
            if (zin.pos == zin.size) return 1;
        }
    }
}

static int st_bs_tar_add_mem(StBenchStream *bs, const char *arcname, const void *data, size_t len) {
    unsigned char hdr[512];
    if (!st_tar_build_header(hdr, arcname, (uint64_t)len)) return 0;
    if (!st_bs_feed_tar(bs, hdr, 512u, ZSTD_e_continue)) return 0;
    if (len > 0 && !st_bs_feed_tar(bs, data, len, ZSTD_e_continue)) return 0;
    size_t rem = len % 512u;
    if (rem > 0) {
        unsigned char pad[512];
        memset(pad, 0, 512u - rem);
        if (!st_bs_feed_tar(bs, pad, 512u - rem, ZSTD_e_continue)) return 0;
    }
    return 1;
}

static int st_bs_tar_add_file(StBenchStream *bs, const char *arcname, const char *path, uint64_t expected_size, uint8_t *io_buf) {
    unsigned char hdr[512];
    if (!st_tar_build_header(hdr, arcname, expected_size)) return 0;
    if (!st_bs_feed_tar(bs, hdr, 512u, ZSTD_e_continue)) return 0;

    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    uint64_t total = 0;
    for (;;) {
        size_t n = fread(io_buf, 1u, ST_BENCH_IO_BUF, fp);
        if (n > 0) {
            total += (uint64_t)n;
            if (total > expected_size) { fclose(fp); return 0; }
            if (!st_bs_feed_tar(bs, io_buf, n, ZSTD_e_continue)) { fclose(fp); return 0; }
        }
        if (n < ST_BENCH_IO_BUF) break;
    }
    int err = ferror(fp);
    fclose(fp);
    if (err || total != expected_size) return 0;

    uint64_t rem = expected_size % 512ULL;
    if (rem > 0) {
        unsigned char pad[512];
        memset(pad, 0, (size_t)(512ULL - rem));
        if (!st_bs_feed_tar(bs, pad, (size_t)(512ULL - rem), ZSTD_e_continue)) return 0;
    }
    return 1;
}

/* ── JSON serialization for manifest.json & STBENCH2 HEADER_JSON ───────── */

static void st_append_matrix_json(StStrBuf *sb, const StBenchCase *c, int include_archive_paths) {
    st_sb_append(sb, "{\"name\":");
    st_sb_append_json_str(sb, c->name);
    st_sb_append_fmt(sb, ",\"rows\":%" PRIu64 ",\"cols\":%" PRIu64 ",\"nnz\":%" PRIu64,
                     c->rows, c->cols, c->nnz);
    st_sb_append(sb, ",\"value_type\":");
    st_sb_append_json_str(sb, c->value_type);
    st_sb_append(sb, ",\"symmetry\":");
    st_sb_append_json_str(sb, c->symmetry);
    st_sb_append_fmt(sb, ",\"has_rhs\":%s", c->has_rhs ? "true" : "false");
    st_sb_append(sb, ",\"source_format\":");
    st_sb_append_json_str(sb, c->source_format);
    st_sb_append_fmt(sb, ",\"file_size_bytes\":%" PRIu64 ",\"rhs_size_bytes\":%" PRIu64,
                     c->file_size, c->has_rhs ? c->rhs_size : 0ULL);
    st_sb_append(sb, ",\"sha256\":");
    st_sb_append_json_str(sb, c->sha256);
    if (include_archive_paths) {
        st_sb_append(sb, ",\"rhs_sha256\":");
        st_sb_append_json_str(sb, c->has_rhs ? c->rhs_sha256 : "");
        st_sb_append(sb, ",\"archive_matrix_path\":");
        st_sb_append_json_str(sb, c->arc_matrix_path);
        st_sb_append(sb, ",\"archive_rhs_path\":");
        st_sb_append_json_str(sb, c->has_rhs ? c->arc_rhs_path : "");
    }
    st_sb_append(sb, "}");
}

static int st_open_private_tmp(const char *tmp_path, FILE **fp_out) {
#ifdef _WIN32
    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) return 0;
    *fp_out = fp;
    return 1;
#else
    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return 0;
    (void)fchmod(fd, 0600);
    FILE *fp = fdopen(fd, "wb");
    if (!fp) { close(fd); return 0; }
    *fp_out = fp;
    return 1;
#endif
}

static int st_atomic_rename(const char *src, const char *dst) {
#ifdef _WIN32
    return MoveFileExA(src, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? 1 : 0;
#else
    return rename(src, dst) == 0 ? 1 : 0;
#endif
}

static int st_bench_pack_cases(
    StBenchCase *cases, int case_count,
    const char *out_path, int zstd_level,
    uint64_t *bundle_size_out, uint64_t *uncompressed_out,
    char bundle_sha_out[65], uint64_t *frames_out,
    char *err, size_t err_cap
) {
    uint8_t builtin_pub[32];
    if (!st_hex_decode_32(ST_BENCH_DEFAULT_PUBKEY_HEX, builtin_pub)) {
        snprintf(err, err_cap, "Invalid built-in X25519 public key configuration");
        return 0;
    }

    for (int i = 0; i < case_count; i++) {
        snprintf(cases[i].arc_matrix_path, sizeof(cases[i].arc_matrix_path),
                 "matrices/%02d_%s%s", i + 1, cases[i].safe_name, cases[i].ext);
        if (cases[i].has_rhs) {
            snprintf(cases[i].arc_rhs_path, sizeof(cases[i].arc_rhs_path),
                     "matrices/%02d_%s_rhs%s", i + 1, cases[i].safe_name, cases[i].rhs_ext);
        } else {
            cases[i].arc_rhs_path[0] = '\0';
        }
    }

    /* 1. Build inner manifest.json */
    StStrBuf manifest_sb;
    st_sb_init(&manifest_sb);
    st_sb_append(&manifest_sb, "{\"version\":2,\"matrices\":[");
    for (int i = 0; i < case_count; i++) {
        if (i > 0) st_sb_append(&manifest_sb, ",");
        st_append_matrix_json(&manifest_sb, &cases[i], 1);
    }
    st_sb_append(&manifest_sb, "]}");
    if (manifest_sb.oom) {
        st_sb_free(&manifest_sb);
        snprintf(err, err_cap, "Out of memory building manifest");
        return 0;
    }

    /* 2. Exact deterministic inner tar archive size */
    uint64_t tar_bytes = 512ULL + st_tar_pad512((uint64_t)manifest_sb.len);
    for (int i = 0; i < case_count; i++) {
        tar_bytes += 512ULL + st_tar_pad512(cases[i].file_size);
        if (cases[i].has_rhs) {
            tar_bytes += 512ULL + st_tar_pad512(cases[i].rhs_size);
        }
    }
    tar_bytes += 1024ULL; /* two 512-byte EOF zero blocks */

    /* 3. Ephemeral X25519 key exchange & random nonce prefix */
    uint8_t eph_priv[32], eph_pub[32], shared[32], nonce_prefix[8], aes_key[32];
    memset(eph_priv, 0, sizeof(eph_priv));
    memset(eph_pub, 0, sizeof(eph_pub));
    memset(shared, 0, sizeof(shared));
    memset(nonce_prefix, 0, sizeof(nonce_prefix));
    memset(aes_key, 0, sizeof(aes_key));

    if (!st_random_bytes(eph_priv, sizeof(eph_priv)) ||
        !st_random_bytes(nonce_prefix, sizeof(nonce_prefix))) {
        st_sb_free(&manifest_sb);
        snprintf(err, err_cap, "OS CSPRNG failed to generate ephemeral key material");
        return 0;
    }
    if (!st_x25519_pubkey(eph_pub, eph_priv) || !st_x25519(shared, eph_priv, builtin_pub)) {
        st_memzero(eph_priv, sizeof(eph_priv));
        st_memzero(shared, sizeof(shared));
        st_sb_free(&manifest_sb);
        snprintf(err, err_cap, "X25519 key agreement failed");
        return 0;
    }

    char eph_pub_b64[64], nonce_prefix_b64[32];
    st_b64_encode(eph_pub, 32u, eph_pub_b64);
    st_b64_encode(nonce_prefix, 8u, nonce_prefix_b64);

    /* 4. Build plaintext STBENCH2 HEADER_JSON */
    StStrBuf hdr_sb;
    st_sb_init(&hdr_sb);
    st_sb_append(&hdr_sb, "{\"version\":2,\"key_id\":");
    st_sb_append_json_str(&hdr_sb, ST_BENCH_DEFAULT_KEY_ID);
    st_sb_append(&hdr_sb, ",\"cipher\":\"aes-256-gcm-chunked\",\"compression\":\"zstd\"");
    st_sb_append_fmt(&hdr_sb, ",\"frame_plain_max\":%u", (unsigned)ST_BENCH_FRAME_MAX);
    st_sb_append(&hdr_sb, ",\"ephemeral_pub_b64\":");
    st_sb_append_json_str(&hdr_sb, eph_pub_b64);
    st_sb_append(&hdr_sb, ",\"nonce_prefix_b64\":");
    st_sb_append_json_str(&hdr_sb, nonce_prefix_b64);
    st_sb_append_fmt(&hdr_sb, ",\"uncompressed_bytes\":%" PRIu64 ",\"matrices\":[", tar_bytes);
    for (int i = 0; i < case_count; i++) {
        if (i > 0) st_sb_append(&hdr_sb, ",");
        st_append_matrix_json(&hdr_sb, &cases[i], 0);
    }
    st_sb_append(&hdr_sb, "]}");
    if (hdr_sb.oom || hdr_sb.len == 0 || hdr_sb.len > ST_BENCH_MAX_HEADER) {
        st_memzero(eph_priv, sizeof(eph_priv));
        st_memzero(shared, sizeof(shared));
        st_sb_free(&manifest_sb);
        st_sb_free(&hdr_sb);
        snprintf(err, err_cap, "STBENCH2 header exceeded maximum size");
        return 0;
    }

    /* 5. Derive AES-256 key via HKDF-SHA256 bound to header_hash + key_id */
    uint8_t hdr_len_be[4];
    st_put_u32be(hdr_len_be, (uint32_t)hdr_sb.len);

    StSha256Ctx hctx;
    uint8_t header_hash[32];
    st_sha256_init(&hctx);
    st_sha256_update(&hctx, ST_BENCH_MAGIC, ST_BENCH_MAGIC_LEN);
    st_sha256_update(&hctx, hdr_len_be, 4u);
    st_sha256_update(&hctx, hdr_sb.data, hdr_sb.len);
    st_sha256_final(&hctx, header_hash);

    char info_str[128];
    snprintf(info_str, sizeof(info_str), "stbench-v2:%s", ST_BENCH_DEFAULT_KEY_ID);
    int kdf_ok = st_hkdf_sha256(header_hash, 32u, shared, 32u,
                                (const uint8_t *)info_str, strlen(info_str),
                                aes_key, 32u);
    st_memzero(eph_priv, sizeof(eph_priv));
    st_memzero(shared, sizeof(shared));
    if (!kdf_ok) {
        st_sb_free(&manifest_sb);
        st_sb_free(&hdr_sb);
        snprintf(err, err_cap, "HKDF-SHA256 key derivation failed");
        return 0;
    }

    /* 6. Open temporary output file beside target for atomic rename */
    char tmp_path[ST_BENCH_PATH_MAX + 64];
#ifdef _WIN32
    unsigned long pid = (unsigned long)_getpid();
#else
    unsigned long pid = (unsigned long)getpid();
#endif
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%lu", out_path, pid) >= (int)sizeof(tmp_path)) {
        st_memzero(aes_key, sizeof(aes_key));
        st_sb_free(&manifest_sb);
        st_sb_free(&hdr_sb);
        snprintf(err, err_cap, "Output path too long");
        return 0;
    }

    StBenchStream bs;
    memset(&bs, 0, sizeof(bs));
    if (!st_open_private_tmp(tmp_path, &bs.out_fp)) {
        st_memzero(aes_key, sizeof(aes_key));
        st_sb_free(&manifest_sb);
        st_sb_free(&hdr_sb);
        snprintf(err, err_cap, "Failed to create output file: %.512s (%.256s)", tmp_path, strerror(errno));
        return 0;
    }

    st_sha256_init(&bs.bundle_sha);
    st_aes256_gcm_init(&bs.gkey, aes_key);
    st_memzero(aes_key, sizeof(aes_key));
    memcpy(bs.header_hash, header_hash, 32u);
    memcpy(bs.nonce_prefix, nonce_prefix, 8u);

    bs.frame_plain = (uint8_t *)malloc(ST_BENCH_FRAME_MAX);
    bs.frame_cipher = (uint8_t *)malloc(ST_BENCH_FRAME_MAX);
    uint8_t *io_buf = (uint8_t *)malloc(ST_BENCH_IO_BUF);
    bs.zctx = ZSTD_createCCtx();

    int ok = (bs.frame_plain != NULL && bs.frame_cipher != NULL && io_buf != NULL && bs.zctx != NULL);
    if (ok) {
        if (ZSTD_isError(ZSTD_CCtx_setParameter(bs.zctx, ZSTD_c_compressionLevel, zstd_level))) ok = 0;
    }
    if (ok) {
        ok = st_bs_write_raw(&bs, ST_BENCH_MAGIC, ST_BENCH_MAGIC_LEN) &&
             st_bs_write_raw(&bs, hdr_len_be, 4u) &&
             st_bs_write_raw(&bs, hdr_sb.data, hdr_sb.len);
    }
    if (ok) {
        ok = st_bs_tar_add_mem(&bs, "manifest.json", manifest_sb.data, manifest_sb.len);
    }
    for (int i = 0; ok && i < case_count; i++) {
        ok = st_bs_tar_add_file(&bs, cases[i].arc_matrix_path, cases[i].matrix_path, cases[i].file_size, io_buf);
        if (ok && cases[i].has_rhs) {
            ok = st_bs_tar_add_file(&bs, cases[i].arc_rhs_path, cases[i].rhs_path, cases[i].rhs_size, io_buf);
        }
    }
    if (ok) {
        unsigned char eof_blocks[1024];
        memset(eof_blocks, 0, sizeof(eof_blocks));
        ok = st_bs_feed_tar(&bs, eof_blocks, sizeof(eof_blocks), ZSTD_e_end);
    }
    if (ok && (fflush(bs.out_fp) != 0 || ferror(bs.out_fp))) ok = 0;

    if (bs.out_fp) {
        if (fclose(bs.out_fp) != 0) ok = 0;
        bs.out_fp = NULL;
    }
    if (bs.zctx) ZSTD_freeCCtx(bs.zctx);
    st_memzero(&bs.gkey, sizeof(bs.gkey));
    free(bs.frame_plain);
    free(bs.frame_cipher);
    free(io_buf);
    st_sb_free(&manifest_sb);
    st_sb_free(&hdr_sb);

    if (!ok) {
        remove(tmp_path);
        snprintf(err, err_cap, "Failed while compressing/encrypting bundle to %s", out_path);
        return 0;
    }
    if (!st_atomic_rename(tmp_path, out_path)) {
        remove(tmp_path);
        snprintf(err, err_cap, "Failed to finalize output bundle: %s", out_path);
        return 0;
    }

    uint8_t digest[32];
    st_sha256_final(&bs.bundle_sha, digest);
    st_hex_encode(digest, 32u, bundle_sha_out);
    if (bundle_size_out) *bundle_size_out = bs.bytes_written;
    if (uncompressed_out) *uncompressed_out = tar_bytes;
    if (frames_out) *frames_out = bs.total_frames;
    return 1;
}

/* ── CLI usage & subcommands (`stcli bench inspect` / `pack`) ──────────── */

static void usage_bench(void) {
    printf("Usage:\n"
           "  stcli bench inspect [options] [matrix_files...]\n"
           "  stcli bench pack    [options] [matrix_files...] -o OUT.stbench\n\n"
           "Offline multi-matrix pre-upload validator, zstd compressor, and X25519+AES-256-GCM packager.\n\n"
           "Options:\n"
           "  -m, --matrix PATH[:RHS]   Add a matrix file (.mtx/.csr/.bin), optionally paired with RHS\n"
           "  -d, --dir DIR             Scan directory for matrices and auto-pair RHS files\n"
           "  -o, --out FILE            Output .stbench file path (required for 'pack')\n"
           "  --no-auto-rhs             Disable automatic RHS pairing in --dir mode\n"
           "  --quick                   Validate headers & dimensions only (skip per-line data scan)\n"
           "  --level N                 Zstandard compression level 1..9 (default: 3)\n"
           "  --json                    Emit machine-readable JSON output\n");
}

static void st_bench_print_cases_text(const StBenchCase *cases, int count) {
    uint64_t total_raw = 0;
    printf("%-24s %12s %12s %-18s %-10s %10s\n",
           "Case", "Rows", "NNZ", "Type", "RHS", "Size");
    printf("-------------------------------------------------------------------------------------------\n");
    for (int i = 0; i < count; i++) {
        char sz[32], ty[48];
        uint64_t item_sz = cases[i].file_size + (cases[i].has_rhs ? cases[i].rhs_size : 0ULL);
        total_raw += item_sz;
        st_bench_fmt_bytes(item_sz, sz, sizeof(sz));
        snprintf(ty, sizeof(ty), "%s/%s", cases[i].value_type, cases[i].symmetry);
        printf("%-24.24s %12" PRIu64 " %12" PRIu64 " %-18.18s %-10s %10s\n",
               cases[i].name, cases[i].rows, cases[i].nnz, ty,
               cases[i].has_rhs ? "provided" : "A*1", sz);
    }
    char total_sz[32];
    st_bench_fmt_bytes(total_raw, total_sz, sizeof(total_sz));
    printf("Total: %d matrix case(s), raw size %s\n", count, total_sz);
}

static int cmd_bench(int argc, char **argv) {
    if (argc < 1 || !strcmp(argv[0], "--help") || !strcmp(argv[0], "-h") || !strcmp(argv[0], "help")) {
        usage_bench();
        return 0;
    }
    int is_pack = 0;
    if (!strcmp(argv[0], "inspect")) {
        is_pack = 0;
    } else if (!strcmp(argv[0], "pack")) {
        is_pack = 1;
    } else {
        fprintf(stderr, "Unknown bench subcommand: %s. Use 'stcli bench --help'.\n", argv[0]);
        return 2;
    }

    const char *matrix_args[ST_BENCH_MAX_CASES];
    int matrix_arg_count = 0;
    const char *dir_args[ST_BENCH_MAX_CASES];
    int dir_arg_count = 0;
    const char *out_path = NULL;
    int auto_rhs = 1;
    int quick = 0;
    int json_mode = 0;
    int zstd_level = 3;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
            usage_bench();
            return 0;
        } else if ((!strcmp(a, "-m") || !strcmp(a, "--matrix")) && i + 1 < argc) {
            if (matrix_arg_count >= ST_BENCH_MAX_CASES) {
                fprintf(stderr, "Too many --matrix arguments (max %d).\n", ST_BENCH_MAX_CASES);
                return 2;
            }
            matrix_args[matrix_arg_count++] = argv[++i];
        } else if ((!strcmp(a, "-d") || !strcmp(a, "--dir")) && i + 1 < argc) {
            if (dir_arg_count >= ST_BENCH_MAX_CASES) {
                fprintf(stderr, "Too many --dir arguments.\n");
                return 2;
            }
            dir_args[dir_arg_count++] = argv[++i];
        } else if ((!strcmp(a, "-o") || !strcmp(a, "--out")) && i + 1 < argc) {
            out_path = argv[++i];
        } else if (!strcmp(a, "--no-auto-rhs")) {
            auto_rhs = 0;
        } else if (!strcmp(a, "--quick")) {
            quick = 1;
        } else if (!strcmp(a, "--json")) {
            json_mode = 1;
        } else if (!strcmp(a, "--level") && i + 1 < argc) {
            char *end = NULL;
            long lv = strtol(argv[++i], &end, 10);
            if (!end || *end != '\0' || lv < 1 || lv > 9) {
                fprintf(stderr, "Invalid --level value (expected integer 1..9).\n");
                return 2;
            }
            zstd_level = (int)lv;
        } else if (a[0] == '-') {
            fprintf(stderr, "Unknown option: %s. Use 'stcli bench --help'.\n", a);
            return 2;
        } else {
            if (matrix_arg_count >= ST_BENCH_MAX_CASES) {
                fprintf(stderr, "Too many matrix arguments (max %d).\n", ST_BENCH_MAX_CASES);
                return 2;
            }
            matrix_args[matrix_arg_count++] = a;
        }
    }

    if (is_pack && (!out_path || !out_path[0])) {
        fprintf(stderr, "Missing required option: -o / --out FILE.\n");
        return 2;
    }

    StBenchCase *cases = (StBenchCase *)calloc(ST_BENCH_MAX_CASES, sizeof(StBenchCase));
    if (!cases) {
        fprintf(stderr, "Out of memory.\n");
        return 1;
    }
    int case_count = 0;
    char err[1024];
    err[0] = '\0';

    for (int i = 0; i < matrix_arg_count; i++) {
        char mpath[ST_BENCH_PATH_MAX], rpath[ST_BENCH_PATH_MAX];
        if (!st_bench_split_spec(matrix_args[i], mpath, sizeof(mpath), rpath, sizeof(rpath))) {
            fprintf(stderr, "Invalid matrix argument: %s\n", matrix_args[i]);
            free(cases);
            return 2;
        }
        int is_reg = 0, is_dir = 0;
        if (rpath[0] == '\0' && st_bench_stat_path(mpath, NULL, &is_reg, &is_dir) && is_dir) {
            if (!st_collect_dir(mpath, auto_rhs, cases, &case_count, err, sizeof(err))) {
                fprintf(stderr, "ERROR: %s\n", err);
                free(cases);
                return 1;
            }
        } else {
            if (!st_add_case(cases, &case_count, mpath, rpath, err, sizeof(err))) {
                fprintf(stderr, "ERROR: %s\n", err);
                free(cases);
                return 1;
            }
        }
    }
    for (int i = 0; i < dir_arg_count; i++) {
        if (!st_collect_dir(dir_args[i], auto_rhs, cases, &case_count, err, sizeof(err))) {
            fprintf(stderr, "ERROR: %s\n", err);
            free(cases);
            return 1;
        }
    }

    if (case_count == 0) {
        fprintf(stderr, "ERROR: no matrix files specified or discovered.\n");
        free(cases);
        return 2;
    }

    /* Validate all matrices and RHS files */
    int invalid = 0;
    for (int i = 0; i < case_count; i++) {
        if (!st_validate_matrix_file(&cases[i], quick, err, sizeof(err))) {
            fprintf(stderr, "ERROR: %s\n", err);
            invalid++;
            continue;
        }
        if (cases[i].has_rhs) {
            if (!st_validate_rhs_file(&cases[i], quick, err, sizeof(err))) {
                fprintf(stderr, "ERROR: %s\n", err);
                invalid++;
            }
        }
    }
    if (invalid > 0) {
        free(cases);
        return 1;
    }

    if (!is_pack) {
        if (json_mode) {
            StStrBuf sb;
            st_sb_init(&sb);
            st_sb_append_fmt(&sb, "{\"ok\":true,\"count\":%d,\"quick\":%s,\"matrices\":[",
                             case_count, quick ? "true" : "false");
            for (int i = 0; i < case_count; i++) {
                if (i > 0) st_sb_append(&sb, ",");
                st_append_matrix_json(&sb, &cases[i], 0);
            }
            st_sb_append(&sb, "]}\n");
            fputs(sb.data ? sb.data : "", stdout);
            st_sb_free(&sb);
        } else {
            st_bench_print_cases_text(cases, case_count);
        }
        free(cases);
        return 0;
    }

    uint64_t bundle_size = 0, uncomp_size = 0, frames = 0;
    char bundle_sha[65];
    if (!st_bench_pack_cases(cases, case_count, out_path, zstd_level,
                             &bundle_size, &uncomp_size, bundle_sha, &frames,
                             err, sizeof(err))) {
        fprintf(stderr, "ERROR: %s\n", err);
        free(cases);
        return 1;
    }

    if (json_mode) {
        StStrBuf sb;
        st_sb_init(&sb);
        st_sb_append(&sb, "{\"ok\":true,\"format\":\"STBENCH2\",\"key_id\":");
        st_sb_append_json_str(&sb, ST_BENCH_DEFAULT_KEY_ID);
        st_sb_append(&sb, ",\"bundle_path\":");
        st_sb_append_json_str(&sb, out_path);
        st_sb_append_fmt(&sb, ",\"bundle_size_bytes\":%" PRIu64 ",\"uncompressed_bytes\":%" PRIu64 ",\"frames\":%" PRIu64,
                         bundle_size, uncomp_size, frames);
        st_sb_append(&sb, ",\"bundle_sha256\":");
        st_sb_append_json_str(&sb, bundle_sha);
        st_sb_append(&sb, ",\"matrices\":[");
        for (int i = 0; i < case_count; i++) {
            if (i > 0) st_sb_append(&sb, ",");
            st_append_matrix_json(&sb, &cases[i], 0);
        }
        st_sb_append(&sb, "]}\n");
        fputs(sb.data ? sb.data : "", stdout);
        st_sb_free(&sb);
    } else {
        st_bench_print_cases_text(cases, case_count);
        char bsz[32], usz[32];
        st_bench_fmt_bytes(bundle_size, bsz, sizeof(bsz));
        st_bench_fmt_bytes(uncomp_size, usz, sizeof(usz));
        double ratio = uncomp_size > 0 ? (double)bundle_size * 100.0 / (double)uncomp_size : 100.0;
        printf("\nPacked STBENCH2 bundle: %s\n", out_path);
        printf("  Key ID:       %s\n", ST_BENCH_DEFAULT_KEY_ID);
        printf("  Bundle size:  %s (%.1f%% of %s, %" PRIu64 " frame(s))\n", bsz, ratio, usz, frames);
        printf("  SHA-256:      %s\n", bundle_sha);
        if (bundle_size > ST_BENCH_MAX_BUNDLE_SOFT) {
            fprintf(stderr, "WARNING: bundle exceeds 4 GiB default server quota.\n");
        }
    }

    free(cases);
    return 0;
}

#endif /* STCLI_BENCH_H */
