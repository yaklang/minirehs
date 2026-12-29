#include "http_head_fast.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) && !defined(RAGEL_SCALAR_STATS)
#include <arm_neon.h>
#define RAGEL_HTTP_NEON 1
#elif defined(__AVX2__) && defined(RAGEL_ENABLE_AVX2_RAW) && !defined(RAGEL_SCALAR_STATS)
#include <immintrin.h>
#define RAGEL_HTTP_AVX2 1
#endif

#define RAGEL_HTTP_LIKELY(x)   __builtin_expect(!!(x), 1)
#define RAGEL_HTTP_UNLIKELY(x) __builtin_expect(!!(x), 0)

static void *http_dup(const void *src, size_t nbytes) {
    if (!src || nbytes == 0) return NULL;
    void *dst = malloc(nbytes);
    if (!dst) return NULL;
    memcpy(dst, src, nbytes);
    return dst;
}

static inline uint64_t http_load64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline int http_is_ows(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

ragel_c_http_plan *ragel_http_plan_new(void) {
    return (ragel_c_http_plan *)calloc(1, sizeof(ragel_c_http_plan));
}

void ragel_http_plan_free(ragel_c_http_plan *p) {
    if (!p) return;
    free(p->fields);
    for (int32_t i = 0; i < p->num_exacts; i++) {
        free(p->exacts[i].next);
        free(p->exacts[i].out);
    }
    for (int32_t i = 0; i < p->num_terms; i++) {
        free(p->terms[i].trans);
        free(p->terms[i].out_lo);
        free(p->terms[i].out_hi);
    }
    free(p);
}

int ragel_http_plan_init(
    ragel_c_http_plan *p,
    const uint8_t *key_at32,
    const uint16_t *key_first1024,
    const ragel_c_http_field *fields,
    int32_t num_fields,
    const uint8_t *token_fold256,
    uint64_t token_seed,
    uint8_t token_delim,
    const uint32_t *val_table256
) {
    if (!p || !key_at32 || !key_first1024 || !fields || num_fields <= 0 ||
        !token_fold256 || !val_table256) {
        return -1;
    }
    ragel_c_http_field *f = (ragel_c_http_field *)http_dup(fields, (size_t)num_fields * sizeof(ragel_c_http_field));
    if (!f) return -1;

    memcpy(p->key_at, key_at32, 32);
    memcpy(p->key_first, key_first1024, 32u * 32u * sizeof(uint16_t));
    p->fields = f;
    p->num_fields = num_fields;
    memcpy(p->token_fold, token_fold256, 256);
    p->token_seed = token_seed;
    p->token_delim = token_delim;
    memcpy(p->val_table, val_table256, 256u * sizeof(uint32_t));

    memset(p->val_lo_lut, 0, sizeof(p->val_lo_lut));
    memset(p->val_hi_lut, 0, sizeof(p->val_hi_lut));
    p->val_has_high = 0;
    for (int h = 0; h < 8; h++) {
        p->val_hi_lut[h] = (uint8_t)(1u << h);
    }
    for (int c = 0; c < 128; c++) {
        if (p->val_table[c] != 0) {
            p->val_lo_lut[c & 15] |= (uint8_t)(1u << (c >> 4));
        }
    }
    for (int c = 128; c < 256; c++) {
        if (p->val_table[c] != 0) {
            p->val_has_high = 1u;
            break;
        }
    }
    return 0;
}

int ragel_http_plan_add_exact(
    ragel_c_http_plan *p,
    uint16_t field_id,
    const uint16_t *cls256,
    int32_t width,
    const uint16_t *next,
    int32_t next_len,
    const uint16_t *out,
    int32_t out_len
) {
    if (!p || !cls256 || width <= 0 || !next || next_len <= 0 || !out || out_len <= 0) return -1;
    if ((int32_t)field_id <= 0 || (int32_t)field_id >= p->num_fields) return -1;
    if (p->num_exacts >= RAGEL_HTTP_MAX_EXACTS) return -1;

    uint16_t *nx = (uint16_t *)http_dup(next, (size_t)next_len * sizeof(uint16_t));
    uint16_t *ou = (uint16_t *)http_dup(out, (size_t)out_len * sizeof(uint16_t));
    if (!nx || !ou) {
        free(nx);
        free(ou);
        return -1;
    }
    int32_t idx = p->num_exacts++;
    memcpy(p->exacts[idx].cls, cls256, 256u * sizeof(uint16_t));
    p->exacts[idx].width = width;
    p->exacts[idx].next = nx;
    p->exacts[idx].out = ou;
    p->fields[field_id].exact_idx = (uint8_t)(idx + 1);
    return 0;
}

int ragel_http_plan_add_terms(
    ragel_c_http_plan *p,
    uint16_t field_id,
    const uint8_t *alpha256,
    uint8_t row_shift,
    uint8_t out_shift,
    const uint16_t *trans,
    int32_t trans_len,
    const uint64_t *out_lo,
    const uint64_t *out_hi,
    int32_t out_len
) {
    if (!p || !alpha256 || !trans || trans_len <= 0 || !out_lo || !out_hi || out_len <= 0) return -1;
    if ((int32_t)field_id <= 0 || (int32_t)field_id >= p->num_fields) return -1;
    if (p->num_terms >= RAGEL_HTTP_MAX_TERMS) return -1;

    uint16_t *tr = (uint16_t *)http_dup(trans, (size_t)trans_len * sizeof(uint16_t));
    uint64_t *ol = (uint64_t *)http_dup(out_lo, (size_t)out_len * sizeof(uint64_t));
    uint64_t *oh = (uint64_t *)http_dup(out_hi, (size_t)out_len * sizeof(uint64_t));
    if (!tr || !ol || !oh) {
        free(tr);
        free(ol);
        free(oh);
        return -1;
    }
    int32_t idx = p->num_terms++;
    memcpy(p->terms[idx].alpha, alpha256, 256);
    p->terms[idx].row_shift = (uint8_t)(row_shift & 15u);
    p->terms[idx].out_shift = (uint8_t)(out_shift & 15u);
    p->terms[idx].trans = tr;
    p->terms[idx].out_lo = ol;
    p->terms[idx].out_hi = oh;
    p->fields[field_id].terms_idx = (uint8_t)(idx + 1);
    return 0;
}

static inline uint16_t http_prefix_match(
    const ragel_c_http_plan *p,
    const uint8_t *b,
    int32_t blen,
    int32_t *out_n
) {
    if (blen <= 0) return 0;
    uint32_t g = (uint32_t)(b[0] & 31u);
    uint8_t at = p->key_at[g];
    if (blen <= (int32_t)at) return 0;
    const ragel_c_http_field *fields = p->fields;
    uint16_t id = p->key_first[g][b[at] & 31u];
    if (id == 0) return 0;
    if (RAGEL_HTTP_LIKELY(blen >= 8)) {
        uint64_t w0 = http_load64(b);
        do {
            const ragel_c_http_field *f = &fields[id];
            int32_t n = (int32_t)f->key_len;
            if (n <= blen && (w0 | f->fold[0]) == f->word[0]) {
                if (n <= 8) {
                    *out_n = n;
                    return id;
                }
                int32_t off1 = n - 8;
                if (off1 > 8) off1 = 8;
                if ((http_load64(b + off1) | f->fold[1]) == f->word[1]) {
                    if (n <= 16) {
                        *out_n = n;
                        return id;
                    }
                    int32_t off2 = n - 8;
                    if (off2 > 16) off2 = 16;
                    if ((http_load64(b + off2) | f->fold[2]) == f->word[2]) {
                        if (n <= 24) {
                            *out_n = n;
                            return id;
                        }
                        int32_t off3 = n - 8;
                        if (off3 > 24) off3 = 24;
                        if ((http_load64(b + off3) | f->fold[3]) == f->word[3]) {
                            *out_n = n;
                            return id;
                        }
                    }
                }
            }
            id = f->next;
        } while (id != 0);
        return 0;
    }
    do {
        const ragel_c_http_field *f = &fields[id];
        int32_t n = (int32_t)f->key_len;
        if (n <= blen) {
            int ok = 1;
            for (int32_t i = 0; i < n; i++) {
                uint8_t fold_b = (uint8_t)(f->fold[0] >> (unsigned)(i * 8));
                uint8_t word_b = (uint8_t)(f->word[0] >> (unsigned)(i * 8));
                if ((uint8_t)(b[i] | fold_b) != word_b) {
                    ok = 0;
                    break;
                }
            }
            if (ok) {
                *out_n = n;
                return id;
            }
        }
        id = f->next;
    } while (id != 0);
    return 0;
}

static inline int32_t http_find_nl(const uint8_t *b, int32_t n) {
    const uint8_t *hit = (const uint8_t *)memchr(b, '\n', (size_t)n);
    return hit ? (int32_t)(hit - b) : n;
}

typedef struct {
#ifdef RAGEL_HTTP_NEON
    uint8x16_t v_nl;
    uint8x16_t v_zero;
#elif defined(RAGEL_HTTP_AVX2)
    __m256i v_nl;
    __m256i v_zero;
#else
    uint8_t _unused;
#endif
} http_simd_ctx;

static inline void http_simd_init(http_simd_ctx *ctx, const ragel_c_http_plan *p) {
    (void)p;
#ifdef RAGEL_HTTP_NEON
    ctx->v_nl = vdupq_n_u8('\n');
    ctx->v_zero = vdupq_n_u8(0);
#elif defined(RAGEL_HTTP_AVX2)
    ctx->v_nl = _mm256_set1_epi8('\n');
    ctx->v_zero = _mm256_setzero_si256();
#else
    (void)ctx;
#endif
}

static inline int32_t http_scan_plain_nomark(
    const http_simd_ctx *ctx,
    const uint8_t *b,
    int32_t n,
    uint8_t *out_nul
) {
    int32_t i = 0;
    uint8_t nul = 0;
#ifdef RAGEL_HTTP_NEON
    for (; i <= n - 16; i += 16) {
        uint8x16_t v = vld1q_u8(b + i);
        uint8x16_t m = vorrq_u8(vceqq_u8(v, ctx->v_nl), vceqq_u8(v, ctx->v_zero));
        uint8x8_t nib = vshrn_n_u16(vreinterpretq_u16_u8(m), 4);
        uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(nib), 0);
        if (RAGEL_HTTP_UNLIKELY(mask != 0)) {
            while (mask != 0) {
                int32_t lane = (int32_t)(__builtin_ctzll(mask) >> 2);
                if (b[i + lane] == '\n') {
                    *out_nul |= nul;
                    return i + lane;
                }
                nul = 1u;
                mask &= ~(UINT64_C(0xF) << (unsigned)(lane << 2));
            }
        }
    }
#elif defined(RAGEL_HTTP_AVX2)
    for (; i <= n - 32; i += 32) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(const void *)(b + i));
        __m256i m = _mm256_or_si256(_mm256_cmpeq_epi8(v, ctx->v_nl), _mm256_cmpeq_epi8(v, ctx->v_zero));
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(m);
        if (RAGEL_HTTP_UNLIKELY(mask != 0)) {
            while (mask != 0) {
                int32_t lane = __builtin_ctz(mask);
                if (b[i + lane] == '\n') {
                    *out_nul |= nul;
                    return i + lane;
                }
                nul = 1u;
                mask &= mask - 1u;
            }
        }
    }
#else
    (void)ctx;
    for (; i <= n - 8; i += 8) {
        uint64_t v = http_load64(b + i);
        uint64_t m_nl = ((v ^ UINT64_C(0x0a0a0a0a0a0a0a0a)) - UINT64_C(0x0101010101010101)) &
                        ~(v ^ UINT64_C(0x0a0a0a0a0a0a0a0a)) & UINT64_C(0x8080808080808080);
        uint64_t m_z = (v - UINT64_C(0x0101010101010101)) & ~v & UINT64_C(0x8080808080808080);
        if (RAGEL_HTTP_UNLIKELY((m_nl | m_z) != 0)) {
            if (m_nl != 0) {
                int32_t nl_pos = (int32_t)(__builtin_ctzll(m_nl) >> 3);
                uint64_t before = (m_nl & (0u - m_nl)) - 1u;
                if ((m_z & before) != 0) nul = 1u;
                *out_nul |= nul;
                return i + nl_pos;
            }
            nul = 1u;
        }
    }
#endif
    for (; i < n; i++) {
        uint8_t c = b[i];
        if (c == '\n') break;
        if (c == 0) nul = 1u;
    }
    *out_nul |= nul;
    return i;
}

static inline int32_t http_scan_plain_marked(
    const http_simd_ctx *ctx,
    const ragel_c_http_plan *p,
    const uint8_t *b,
    int32_t n,
    uint16_t val_mask,
    uint32_t *out_seen
) {
    (void)ctx;
    (void)val_mask;
    const uint32_t *vt = p->val_table;
    uint32_t seen = *out_seen;
    int32_t i = 0;
    for (; i <= n - 8; i += 8) {
        const uint8_t *q = b + i;
        uint32_t q0 = vt[q[0]], q1 = vt[q[1]], q2 = vt[q[2]], q3 = vt[q[3]];
        uint32_t q4 = vt[q[4]], q5 = vt[q[5]], q6 = vt[q[6]], q7 = vt[q[7]];
        uint32_t f2 = q0 | q1;
        uint32_t f4 = f2 | (q2 | q3);
        uint32_t g = f4 | ((q4 | q5) | (q6 | q7));
        if (RAGEL_HTTP_LIKELY((g & RAGEL_HTTP_MARK_LF) == 0)) {
            seen |= g;
            continue;
        }
        if ((f4 & RAGEL_HTTP_MARK_LF) == 0) {
            seen |= f4;
            i += 4;
        } else if ((f2 & RAGEL_HTTP_MARK_LF) == 0) {
            seen |= f2;
            i += 2;
        }
        for (; i < n; i++) {
            uint32_t sym = vt[b[i]];
            if (sym & RAGEL_HTTP_MARK_LF) {
                *out_seen = seen;
                return i;
            }
            seen |= sym;
        }
        *out_seen = seen;
        return i;
    }
    for (; i < n; i++) {
        uint32_t sym = vt[b[i]];
        if (sym & RAGEL_HTTP_MARK_LF) break;
        seen |= sym;
    }
    *out_seen = seen;
    return i;
}

static inline void http_frame_plain_value(
    const http_simd_ctx *ctx,
    const ragel_c_http_plan *p,
    const ragel_c_http_field *f,
    const uint8_t *line,
    int32_t rem,
    int32_t val_off,
    ragel_c_http_ev *ev
) {
    uint16_t val_mask = f ? f->value_mask : 0u;
    uint8_t exact_idx = f ? f->exact_idx : 0u;

    if (exact_idx == 0) {
        const uint8_t *vptr = line + val_off;
        int32_t vlen = rem - val_off;
        int32_t nl;
        uint8_t nul = 0;
        uint16_t tags = 0;
        if (val_mask == 0) {
            nl = http_scan_plain_nomark(ctx, vptr, vlen, &nul);
        } else {
            uint32_t seen = 0;
            nl = http_scan_plain_marked(ctx, p, vptr, vlen, val_mask, &seen);
            nul = (seen & RAGEL_HTTP_MARK_NUL) != 0 ? 1u : 0u;
            tags = (uint16_t)(seen & val_mask);
        }
        int32_t end = nl;
        while (end > 0 && vptr[end - 1] == '\r') end--;
        int32_t s = 0, e = end;
        if (s < e && vptr[s] == ' ') s++;
        while (s < e && http_is_ows(vptr[s])) s++;
        while (e > s && http_is_ows(vptr[e - 1])) e--;

        uint32_t fl = RAGEL_HTTP_EV_VALID;
        if (nl < vlen) {
            fl |= RAGEL_HTTP_EV_TERMINATED;
            if (!nul && nl - end >= 1) fl |= RAGEL_HTTP_EV_FAST_PLAIN;
        }
        if (nul) fl |= RAGEL_HTTP_EV_HAS_NUL;
        ev->line_end = ev->line_start + val_off + end;
        ev->next_pos = ev->line_start + val_off + ((nl < vlen) ? (nl + 1) : vlen);
        ev->val_start = val_off + s;
        ev->val_end = val_off + e;
        ev->flags = fl;
        ev->value_tags = tags;
        ev->exact_id = 0;
        return;
    }

    const ragel_c_http_exact *ex = &p->exacts[exact_idx - 1];
    const uint32_t *vt = p->val_table;

    int32_t i = val_off;
    int32_t end = val_off;
    int32_t v_start = val_off;
    int32_t v_end = val_off;
    uint32_t seen = 0;
    uint16_t exact_id = 0;
    uint16_t miss = ex->out[0];
    int terminated = 0;

    if (i < rem && line[i] == ' ') {
        end = i + 1;
        i++;
        v_start = i;
        v_end = i;
    }
    while (i < rem && http_is_ows(line[i])) {
        uint8_t b = line[i];
        if (b == '\n') {
            terminated = 1;
            goto exact_done;
        }
        seen |= vt[b];
        if (b != '\r') end = i + 1;
        i++;
        v_start = i;
        v_end = i;
    }

    {
        uint16_t node = 1u;
        int32_t width = ex->width;
        const uint16_t *cls = ex->cls;
        const uint16_t *nx = ex->next;
        const uint16_t *ou = ex->out;
        while (i < rem && node != 0) {
            uint8_t b = line[i];
            if (b == '\n') {
                terminated = 1;
                goto exact_done;
            }
            seen |= vt[b];
            if (b != '\r') end = i + 1;
            node = nx[(size_t)node * (size_t)width + cls[b]];
            if (!http_is_ows(b)) {
                exact_id = ou[node];
                v_end = i + 1;
            }
            i++;
        }
    }

    if (i < rem) {
        if (RAGEL_HTTP_LIKELY(line[i] == '\n')) {
            terminated = 1;
            goto exact_done;
        }
        const uint8_t *tail = line + i;
        int32_t tlen = rem - i;
        int32_t nl;
        if (val_mask == 0 || (seen & (uint32_t)val_mask) == (uint32_t)val_mask) {
            uint8_t nul = 0;
            nl = http_scan_plain_nomark(ctx, tail, tlen, &nul);
            if (nul) seen |= RAGEL_HTTP_MARK_NUL;
        } else {
            nl = http_scan_plain_marked(ctx, p, tail, tlen, val_mask, &seen);
        }
        terminated = (nl < tlen);
        int32_t tend = nl;
        while (tend > 0 && tail[tend - 1] == '\r') tend--;
        if (tend > 0) {
            end = i + tend;
        }
        int32_t tv = tend;
        while (tv > 0 && http_is_ows(tail[tv - 1])) tv--;
        if (tv > 0) {
            v_end = i + tv;
            exact_id = miss;
        }
        i += nl;
    }

exact_done:
    if (v_start > end) {
        v_start = end;
        v_end = end;
    }
    uint32_t fl = RAGEL_HTTP_EV_VALID | RAGEL_HTTP_EV_EXACT_KNOWN;
    if (terminated) fl |= RAGEL_HTTP_EV_TERMINATED;
    if (seen & RAGEL_HTTP_MARK_NUL) fl |= RAGEL_HTTP_EV_HAS_NUL;
    ev->line_end = ev->line_start + end;
    ev->next_pos = ev->line_start + (terminated ? (i + 1) : rem);
    ev->val_start = v_start;
    ev->val_end = v_end;
    ev->flags = fl;
    ev->value_tags = (uint16_t)(seen & val_mask);
    ev->exact_id = exact_id;
}

static inline void http_frame_length_value(
    const ragel_c_http_plan *p,
    const ragel_c_http_field *f,
    const uint8_t *line,
    int32_t rem,
    int32_t val_off,
    int64_t length_limit,
    ragel_c_http_ev *ev
) {
    const ragel_c_http_exact *ex = f->exact_idx ? &p->exacts[f->exact_idx - 1] : NULL;
    const uint32_t *vt = p->val_table;
    uint32_t fl = RAGEL_HTTP_EV_VALID;
    if (ex) fl |= RAGEL_HTTP_EV_EXACT_KNOWN;

    uint16_t node = 1u;
    int32_t end = val_off, start = val_off, last = val_off;
    uint32_t seen = 0;
    uint8_t gap = 0, zero = 0;
    uint8_t invalid_len = 0, too_large = 0;
    int64_t length = 0;
    uint16_t exact_id = 0;
    int terminated = 0;
    int32_t i = val_off;

    for (; i < rem; i++) {
        uint8_t b = line[i];
        if (b == '\n') {
            terminated = 1;
            break;
        }
        if (b != '\r') end = i + 1;
        seen |= vt[b];
        int padding = http_is_ows(b);
        if (padding && i == start) {
            start = i + 1;
            last = i + 1;
            continue;
        }
        if (ex && node != 0) {
            node = ex->next[(size_t)node * (size_t)ex->width + ex->cls[b]];
        }
        if (padding) {
            gap = 1u;
            continue;
        }
        if (ex) exact_id = ex->out[node];
        if (i == start) zero = (b == '0') ? 1u : 0u;
        last = i + 1;
        if (gap || b < '0' || b > '9') {
            invalid_len = 1u;
        } else if (!invalid_len && !too_large) {
            int64_t d = (int64_t)(b - '0');
            if (length > (INT64_MAX - d) / 10) {
                too_large = 1u;
                length = INT64_MAX;
            } else {
                length = length * 10 + d;
                if (length_limit >= 0 && length > length_limit) {
                    too_large = 1u;
                }
            }
        }
    }

    int32_t nv = last - start;
    uint8_t status = 0;
    if (nv > 1 && zero) fl |= RAGEL_HTTP_EV_LEADING_ZERO;
    if (invalid_len) fl |= RAGEL_HTTP_EV_INV_LENGTH;
    if (too_large) {
        fl |= RAGEL_HTTP_EV_TOO_LARGE;
        status |= RAGEL_HTTP_STATUS_OVERFLOW;
    }
    if (nv == 0 || invalid_len) {
        status |= (uint8_t)(RAGEL_HTTP_STATUS_INVALID | RAGEL_HTTP_STATUS_RECOVERED);
    }

    if (start > end) start = end;
    if (last > end) last = end;
    if (terminated) fl |= RAGEL_HTTP_EV_TERMINATED;
    if (seen & RAGEL_HTTP_MARK_NUL) fl |= RAGEL_HTTP_EV_HAS_NUL;
    fl |= ((uint32_t)status << 16);

    ev->line_end = ev->line_start + end;
    ev->next_pos = ev->line_start + (terminated ? (i + 1) : rem);
    ev->val_start = start;
    ev->val_end = last;
    ev->flags = fl;
    ev->value_tags = (uint16_t)(seen & f->value_mask);
    ev->exact_id = exact_id;
    ev->aux0 = (uint64_t)length;
}

static inline void http_frame_terms_value(
    const ragel_c_http_plan *p,
    const ragel_c_http_field *f,
    const uint8_t *line,
    int32_t rem,
    int32_t val_off,
    ragel_c_http_ev *ev
) {
    const ragel_c_http_exact *ex = f->exact_idx ? &p->exacts[f->exact_idx - 1] : NULL;
    const ragel_c_http_terms *tm = &p->terms[f->terms_idx - 1];
    const uint32_t *vt = p->val_table;
    uint32_t fl = RAGEL_HTTP_EV_VALID;
    if (ex) fl |= RAGEL_HTTP_EV_EXACT_KNOWN;

    const int is_transfer = (f->action_kind == RAGEL_HTTP_KIND_TRANSFER);
    uint16_t node = 1u;
    uint16_t exact_id = 0;
    uint16_t live_st = 0;
    uint64_t live_lo = 0, live_hi = 0, saved_lo = 0, saved_hi = 0;
    int32_t end = val_off, start = val_off, v_end = val_off;
    uint32_t seen = 0;
    uint8_t cr = 0, ctl = 0, space = 0, double_space = 0, gap = 0;
    int terminated = 0;
    int32_t i = val_off;

    for (; i < rem; i++) {
        uint8_t b = line[i];
        if (b == '\n') {
            terminated = 1;
            break;
        }
        if (b != '\r') end = i + 1;
        seen |= vt[b];
        if (is_transfer) {
            if (b == '\r') {
                cr = 1u;
            } else {
                if (cr || b < 0x20u) ctl = 1u;
                if (i == val_off + 1 && space && b == ' ') double_space = 1u;
                space = (b == ' ') ? 1u : 0u;
            }
        }
        int padding = http_is_ows(b);
        if (padding && start == i) {
            start = i + 1;
            v_end = i + 1;
            continue;
        }
        if (ex) {
            if (node != 0) {
                node = ex->next[(size_t)node * (size_t)ex->width + ex->cls[b]];
            }
            if (!padding) exact_id = ex->out[node];
        }
        if (padding) {
            if (!gap) {
                saved_lo = live_lo;
                saved_hi = live_hi;
                gap = 1u;
            }
        } else {
            v_end = i + 1;
            gap = 0;
        }
        uint32_t row = (uint32_t)live_st;
        if (tm->row_shift != 0) row <<= tm->row_shift;
        uint16_t nxt = tm->trans[row | tm->alpha[b]];
        live_st = nxt;
        uint32_t out_idx = (uint32_t)(nxt >> tm->out_shift);
        live_lo |= tm->out_lo[out_idx];
        live_hi |= tm->out_hi[out_idx];
    }

    if (start > end) {
        start = end;
        v_end = end;
    }
    int32_t nv = v_end - start;
    uint64_t out_lo = gap ? saved_lo : live_lo;
    uint64_t out_hi = gap ? saved_hi : live_hi;
    uint8_t status = 0;
    if (is_transfer) {
        int has_chunked = (out_lo & UINT64_C(1)) != 0;
        if (has_chunked) fl |= RAGEL_HTTP_EV_HAS_CHUNKED;
        if (nv == 7 && has_chunked) fl |= RAGEL_HTTP_EV_CHUNKED;
        if (nv == 8 && (out_lo & UINT64_C(2)) != 0) fl |= RAGEL_HTTP_EV_IDENTITY;
        if (ctl) fl |= RAGEL_HTTP_EV_CTRL_BYTE;
        if (double_space) fl |= RAGEL_HTTP_EV_DOUBLE_SPACE;
        if (space) fl |= RAGEL_HTTP_EV_TRAILING_SPACE;
        if (nv == 0) status |= (uint8_t)(RAGEL_HTTP_STATUS_INVALID | RAGEL_HTTP_STATUS_RECOVERED);
    }

    if (terminated) fl |= RAGEL_HTTP_EV_TERMINATED;
    if (seen & RAGEL_HTTP_MARK_NUL) fl |= RAGEL_HTTP_EV_HAS_NUL;
    fl |= ((uint32_t)status << 16);

    ev->line_end = ev->line_start + end;
    ev->next_pos = ev->line_start + (terminated ? (i + 1) : rem);
    ev->val_start = start;
    ev->val_end = v_end;
    ev->flags = fl;
    ev->value_tags = (uint16_t)(seen & f->value_mask);
    ev->exact_id = exact_id;
    ev->aux0 = out_lo;
    ev->aux1 = out_hi;
}

void ragel_http_frame_headers(
    const ragel_c_http_plan *p,
    const ragel_c_cookie_grammar *cg,
    const uint8_t *data,
    int32_t data_len,
    int64_t length_limit,
    uint8_t frame_flags,
    int32_t max_unknown_name,
    int32_t max_cookies,
    ragel_c_http_batch_buf *buf
) {
    if (!buf) return;
    buf->consumed = 0;
    buf->num_headers = 0;
    buf->num_cookies = 0;
    buf->reached_empty = 0;
    if (!p || !p->fields || !data || data_len <= 0) {
        return;
    }

    const uint8_t want_hash = (frame_flags & RAGEL_HTTP_FLAG_WANT_HASH) ? 1u : 0u;
    const uint8_t stop_cookie_on_fb = (frame_flags & RAGEL_HTTP_FLAG_STOP_COOKIE_ON_FALLBACK) ? 1u : 0u;
    const uint8_t stream_cookies = (frame_flags & RAGEL_HTTP_FLAG_STREAM_COOKIES) ? 1u : 0u;
    const uint64_t *col_mask4 = (frame_flags & RAGEL_HTTP_FLAG_HAS_COL_MASK) ? buf->col_mask : NULL;

    http_simd_ctx simd;
    http_simd_init(&simd, p);

    ragel_c_http_ev *hdr_out = buf->hdrs;
    ragel_c_cookie_ev *cookie_out = buf->cookies;
    if (max_cookies > RAGEL_HTTP_BATCH_CKS) max_cookies = RAGEL_HTTP_BATCH_CKS;

    int32_t pos = 0;
    int32_t nh = 0;
    int32_t nc = 0;

    while (pos < data_len && nh < RAGEL_HTTP_BATCH_HDRS) {
        const uint8_t *line = data + pos;
        int32_t rem = data_len - pos;
        ragel_c_http_ev *ev = &hdr_out[nh];
        ev->line_start = pos;

        if (line[0] == '\n') {
            ev->line_end = pos;
            ev->next_pos = pos + 1;
            ev->delimiter = -1;
            ev->flags = RAGEL_HTTP_EV_EMPTY | RAGEL_HTTP_EV_TERMINATED;
            nh++;
            pos = ev->next_pos;
            buf->reached_empty = 1u;
            break;
        }
        if (line[0] == '\r') {
            int32_t r = 1;
            while (r < rem && line[r] == '\r') r++;
            if (r == rem || line[r] == '\n') {
                ev->line_end = pos;
                ev->next_pos = (r < rem) ? (pos + r + 1) : data_len;
                ev->delimiter = -1;
                ev->flags = RAGEL_HTTP_EV_EMPTY | ((r < rem) ? RAGEL_HTTP_EV_TERMINATED : 0u);
                nh++;
                pos = ev->next_pos;
                buf->reached_empty = 1u;
                break;
            }
        }

        int32_t key_n = 0;
        uint16_t id = http_prefix_match(p, line, rem, &key_n);
        if (RAGEL_HTTP_LIKELY(id != 0)) {
            const ragel_c_http_field *f = &p->fields[id];
            int need_fallback = 0;
            if (col_mask4 != NULL && ((col_mask4[id >> 6] & (UINT64_C(1) << (id & 63u))) != 0)) {
                need_fallback = 1;
            } else if (f->action_kind == RAGEL_HTTP_KIND_MEDIA || f->action_kind == RAGEL_HTTP_KIND_SET_COOKIE) {
                need_fallback = 1;
            } else if ((f->action_kind == RAGEL_HTTP_KIND_TRANSFER || f->action_kind == RAGEL_HTTP_KIND_LITERALS) &&
                       f->terms_idx == 0) {
                need_fallback = 1;
            }

            if (RAGEL_HTTP_UNLIKELY(need_fallback)) {
                int32_t nl = http_find_nl(line + key_n, rem - key_n);
                int32_t abs_nl = key_n + nl;
                ev->next_pos = pos + ((abs_nl < rem) ? (abs_nl + 1) : rem);
                ev->flags = RAGEL_HTTP_EV_FALLBACK | ((abs_nl < rem) ? RAGEL_HTTP_EV_TERMINATED : 0u);
                nh++;
                pos = ev->next_pos;
                continue;
            }

            ev->id = id;
            ev->delimiter = (int16_t)(key_n - 1);

            if (f->is_cookie && stream_cookies) {
                if (cg != NULL && nc < max_cookies) {
                    ragel_c_cookie_cursor ccur;
                    ccur.pos = 0;
                    ccur.wire_start = -1;
                    ccur.wire_end = 0;
                    ccur.wire_active = 1u;
                    ccur.wire_done = 0u;
                    ccur.wire_nul = 0u;
                    ccur._pad = 0u;

                    int32_t got = ragel_cookie_drain(
                        cg,
                        line + key_n,
                        rem - key_n,
                        &ccur,
                        cookie_out + nc,
                        max_cookies - nc
                    );
                    if (RAGEL_HTTP_LIKELY(ccur.wire_done)) {
                        int32_t end = key_n + ccur.pos;
                        int terminated = (end < rem);
                        int32_t next_off = terminated ? (end + 1) : rem;
                        while (end > key_n && line[end - 1] == '\r') end--;
                        uint32_t fl = RAGEL_HTTP_EV_VALID | RAGEL_HTTP_EV_INLINE_COOKIE;
                        if (terminated) fl |= RAGEL_HTTP_EV_TERMINATED;
                        if (ccur.wire_nul) fl |= RAGEL_HTTP_EV_HAS_NUL;
                        ev->line_end = pos + end;
                        ev->next_pos = pos + next_off;
                        ev->flags = fl;
                        ev->value_tags = 0;
                        ev->exact_id = 0;
                        if (ccur.wire_start < 0) {
                            ev->val_start = end;
                            ev->val_end = end;
                        } else {
                            ev->val_start = key_n + ccur.wire_start;
                            ev->val_end = key_n + ccur.wire_end;
                        }
                        ev->cookie_first = (uint16_t)nc;
                        ev->cookie_count = (uint16_t)got;
                        nc += got;
                        nh++;
                        pos = ev->next_pos;
                        continue;
                    }
                }
                if (stop_cookie_on_fb) {
                    cg = NULL;
                }
                int32_t nl = http_find_nl(line + key_n, rem - key_n);
                int32_t abs_nl = key_n + nl;
                ev->next_pos = pos + ((abs_nl < rem) ? (abs_nl + 1) : rem);
                ev->flags = RAGEL_HTTP_EV_FALLBACK | ((abs_nl < rem) ? RAGEL_HTTP_EV_TERMINATED : 0u);
                nh++;
                pos = ev->next_pos;
                continue;
            }

            if (RAGEL_HTTP_LIKELY(f->action_kind == RAGEL_HTTP_KIND_PLAIN)) {
                http_frame_plain_value(&simd, p, f, line, rem, key_n, ev);
            } else if (f->action_kind == RAGEL_HTTP_KIND_LENGTH) {
                http_frame_length_value(p, f, line, rem, key_n, length_limit, ev);
            } else {
                http_frame_terms_value(p, f, line, rem, key_n, ev);
            }
            nh++;
            pos = ev->next_pos;
            continue;
        }

        int32_t limit_n = rem < max_unknown_name ? rem : max_unknown_name;
        const uint8_t *fold = p->token_fold;
        uint64_t h = p->token_seed;
        int32_t k = 0;
        if (want_hash) {
            for (; k < limit_n; k++) {
                uint8_t fl = fold[line[k]];
                if (fl == 0) break;
                h = (h ^ (uint64_t)fl) * UINT64_C(0x100000001b3);
            }
        } else {
            for (; k < limit_n; k++) {
                if (fold[line[k]] == 0) break;
            }
        }
        if (k > 0 && k < rem && line[k] == p->token_delim) {
            ev->id = 0;
            ev->delimiter = (int16_t)k;
            ev->aux0 = want_hash ? h : 0u;
            http_frame_plain_value(&simd, p, NULL, line, rem, k + 1, ev);
            nh++;
            pos = ev->next_pos;
            continue;
        }

        int32_t nl = http_find_nl(line, rem);
        ev->next_pos = pos + ((nl < rem) ? (nl + 1) : rem);
        ev->flags = RAGEL_HTTP_EV_FALLBACK | ((nl < rem) ? RAGEL_HTTP_EV_TERMINATED : 0u);
        nh++;
        pos = ev->next_pos;
    }

    buf->consumed = pos;
    buf->num_headers = nh;
    buf->num_cookies = nc;
}
