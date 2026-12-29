// When the next transition is unchanged by consuming x at the root,
// x may also be skipped. Keep any output at x or y, and always process
// the last byte in a block normally. Nibble collisions only add work.
static inline void raw_compile_pairs(ragel_c_prog *p) {
    const uint16_t *tr = p->ac_trans16;
    const uint8_t *a = p->ac_alpha_map;
    int count = 0;
    for (int x = 0; x < 128; ++x)
        count += tr[a[x]] != 0;
    p->raw_nonascii_starts = 0;
    for (int x = 128; x < 256; ++x) {
        unsigned c = a[x];
        uint16_t v = c < p->ac_ascii_stride ? tr[c] : p->ac_trans_hi16[c - p->ac_ascii_stride];
        p->raw_nonascii_starts |= v != 0;
    }
    p->raw_dense = count > 8;
    if (!p->raw_dense)
        return;
    for (int x = 0; x < 128; ++x) {
        uint16_t s = tr[a[x]];
        if (!s)
            continue;
        uint8_t tag = (uint8_t)(1u << (x & 7));
        for (int y = 0; y < 128; ++y) {
            uint16_t t = tr[((uint32_t)(s & 0x7fff) * p->ac_ascii_stride) + a[y]];
            if (s < 0x8000 && t < 0x8000 && t == tr[a[y]])
                continue;
            p->raw_first_lo[x & 15] |= tag;
            p->raw_first_hi[x >> 4] |= tag;
            p->raw_next_lo[y & 15] |= tag;
            p->raw_next_hi[y >> 4] |= tag;
        }
    }
}

// Independent raw AC scans have no products, tries, independent
// starters or decoders. Use a mask for possible root transitions, and
// separate exact masks for whitespace, quotes and brackets. Keep all
// transitions before a non-ASCII byte on the ordinary DFA path.
#if RAGEL_RAW_WIDTH == 16
#include <arm_neon.h>
#define RAGEL_RAW_NEON 1
static inline uint32_t raw_bits_pair(uint8x16_t a, uint8x16_t b) {
    static const uint8_t bits[16] = {1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128};
    uint8x16_t weights = vld1q_u8(bits);
    uint8x16_t s = vpaddq_u8(vandq_u8(a, weights), vandq_u8(b, weights));
    s = vpaddq_u8(s, s);
    s = vpaddq_u8(s, s);
    return vgetq_lane_u32(vreinterpretq_u32_u8(s), 0);
}
static inline uint32_t raw_bits(uint8x16_t v) {
    return (uint16_t)raw_bits_pair(v, v);
}
static inline uint32_t raw_mask(uint8x16_t lo, uint8x16_t hi, const uint8_t *table) {
    return raw_bits(vtstq_u8(vqtbl1q_u8(vld1q_u8(table), lo), hi));
}
#elif RAGEL_RAW_WIDTH == 32
#include <immintrin.h>
#define RAGEL_RAW_AVX2 1
#define RAW_AVX __attribute__((target("avx2,popcnt")))
static inline RAW_AVX __m256i raw_table(const uint8_t *t) {
    return _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)t));
}
static inline RAW_AVX uint32_t raw_mask(__m256i lo, __m256i hi, const uint8_t *t) {
    __m256i v = _mm256_and_si256(_mm256_shuffle_epi8(raw_table(t), lo), hi);
    return ~(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, _mm256_setzero_si256()));
}
#endif

#if defined(RAGEL_RAW_NEON) || defined(RAGEL_RAW_AVX2)
static const uint8_t raw_high[16] = {1, 2, 4, 8, 16, 32, 64, 128, 0, 0, 0, 0, 0, 0, 0, 0};
// valid is a low-bit prefix. It excludes any uncommitted output byte.
// Spaces and newlines after the last nonblank stay pending across blocks.
static inline void raw_observe(ragel_c_scan_state *st, const uint8_t *data, int32_t i, uint32_t ws,
                               uint32_t spaces, uint32_t nl, uint32_t qb, uint32_t valid) {
    if (valid) {
        if ((ws & valid) == 0) {
            st->ws_run = 0;
            if (st->line_state == 1) st->indented_lines++;
            st->line_state = 2;
        } else {
            for (uint32_t m = valid, k = 0; m; m >>= 1, k++) {
                if (ws & (UINT32_C(1) << k)) {
                    uint8_t b = data[k];
                    int32_t run = ++st->ws_run;
                    if (run > st->max_ws_run) st->max_ws_run = run;
                    if (b == '\n') st->line_state = 0;
                    else if ((b == ' ' || b == '\t') && st->line_state == 0) st->line_state = 1;
                } else {
                    st->ws_run = 0;
                    if (st->line_state == 1) st->indented_lines++;
                    st->line_state = 2;
                }
            }
        }
    }
    uint32_t plain = valid & ~ws;
    if (plain) {
        uint32_t last = 31u - (uint32_t)__builtin_clz(plain);
        if (st->first_non_ws < 0) {
            uint32_t first = (uint32_t)__builtin_ctz(plain);
            st->first_non_ws = i + (int32_t)first;
            st->first_byte = data[first];
            spaces &= UINT32_MAX << first;
            nl &= UINT32_MAX << first;
        }
        st->last_non_ws = i + (int32_t)last;
        st->last_byte = data[last];
        uint32_t before = (UINT32_C(1) << last) - 1;
        st->blanks_committed += st->blanks_seen + __builtin_popcount(spaces & before);
        st->nl_committed += st->nl_seen + __builtin_popcount(nl & before);
        st->blanks_seen = __builtin_popcount(spaces & valid & ~before);
        st->nl_seen = __builtin_popcount(nl & valid & ~before);
    } else if (st->first_non_ws >= 0) {
        st->blanks_seen += __builtin_popcount(spaces & valid);
        st->nl_seen += __builtin_popcount(nl & valid);
    }
    if (!st->need_quote_bracket)
        return;
    for (qb &= valid; qb; qb &= qb - 1) {
        uint8_t b = data[__builtin_ctz(qb)];
        switch (b) {
        case '\'':
        case '"':
        case '`':
            if (!st->cur_quote_byte)
                st->cur_quote_byte = b;
            else if (st->cur_quote_byte == b)
                st->cur_quote_byte = 0;
            break;
        case '(':
        case '[':
        case '{':
            st->cur_bracket_depth++;
            break;
        case ')':
        case ']':
        case '}':
            if (st->cur_bracket_depth > 0)
                st->cur_bracket_depth--;
            break;
        }
    }
}
#ifdef RAGEL_RAW_AVX2
RAW_AVX
#endif
static RAGEL_NOINLINE int32_t raw_prefix_blocks(const ragel_c_prog *p, const uint8_t *data, int32_t n,
                                                ragel_c_scan_state *st) {
    uint32_t state = 0;
    const uint16_t *trans = p->ac_trans16;
    const uint8_t *map = p->ac_alpha_map;
    int32_t i = 0;
    enum { width = RAGEL_RAW_WIDTH };
    for (; i <= n - width; i += width) {
#ifdef RAGEL_RAW_NEON
        uint8x16_t b = vld1q_u8(data + i);
        uint8x16_t lo = vandq_u8(b, vdupq_n_u8(15));
        uint8x16_t idx = vshrq_n_u8(b, 4);
        uint8x16_t hi = vqtbl1q_u8(vld1q_u8(raw_high), idx);
        uint32_t non_ascii = raw_bits(vcltq_s8(vreinterpretq_s8_u8(b), vdupq_n_s8(0)));
        uint32_t starts = raw_mask(lo, hi, p->raw_starts);
        if (p->raw_dense) {
            uint8x16_t first =
                vandq_u8(vqtbl1q_u8(vld1q_u8(p->raw_first_lo), lo), vqtbl1q_u8(vld1q_u8(p->raw_first_hi), idx));
            uint8x16_t next =
                vandq_u8(vqtbl1q_u8(vld1q_u8(p->raw_next_lo), lo), vqtbl1q_u8(vld1q_u8(p->raw_next_hi), idx));
            starts &= raw_bits(vtstq_u8(first, vextq_u8(next, next, 1))) | (non_ascii >> 1) | 0x8000;
        }
        uint32_t spaces = raw_bits(vceqq_u8(b, vdupq_n_u8(' ')));
        uint32_t nl = raw_bits(vceqq_u8(b, vdupq_n_u8('\n')));
        uint32_t ws = spaces | raw_bits(vcleq_u8(vsubq_u8(b, vdupq_n_u8(9)), vdupq_n_u8(4)));
#else
        __m256i b = _mm256_loadu_si256((const __m256i *)(data + i)), mask = _mm256_set1_epi8(15);
        __m256i lo = _mm256_and_si256(b, mask);
        __m256i idx = _mm256_and_si256(_mm256_srli_epi16(b, 4), mask);
        __m256i hi = _mm256_shuffle_epi8(raw_table(raw_high), idx);
        uint32_t non_ascii = (uint32_t)_mm256_movemask_epi8(b);
        uint32_t starts = raw_mask(lo, hi, p->raw_starts);
        if (p->raw_dense) {
            __m256i first = _mm256_and_si256(_mm256_shuffle_epi8(raw_table(p->raw_first_lo), lo),
                                             _mm256_shuffle_epi8(raw_table(p->raw_first_hi), idx));
            __m256i next = _mm256_and_si256(_mm256_shuffle_epi8(raw_table(p->raw_next_lo), lo),
                                            _mm256_shuffle_epi8(raw_table(p->raw_next_hi), idx));
            next = _mm256_alignr_epi8(_mm256_permute2x128_si256(next, next, 1), next, 1);
            __m256i v = _mm256_and_si256(first, next);
            starts &= ~(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, _mm256_setzero_si256())) |
                      (non_ascii >> 1) | UINT32_C(0x80000000);
        }
        uint32_t spaces = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(b, _mm256_set1_epi8(' ')));
        uint32_t nl = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(b, _mm256_set1_epi8('\n')));
        __m256i small = _mm256_sub_epi8(b, _mm256_set1_epi8(9));
        uint32_t ws = spaces | (uint32_t)_mm256_movemask_epi8(
                                   _mm256_cmpeq_epi8(_mm256_min_epu8(small, _mm256_set1_epi8(4)), small));
#endif
        // Non-ASCII never starts a match for some programs. It can
        // still extend an active prefix, including across block edges.
        if (p->raw_nonascii_starts)
            starts |= non_ascii;
        uint32_t qb = raw_mask(lo, hi, p->raw_qb);
        for (uint32_t j = 0; j < width; j++) {
            if (!state && !(starts & (UINT32_C(1) << j))) {
                uint32_t live = starts & (UINT32_MAX << j);
                if (!live)
                    break;
                j = (uint32_t)__builtin_ctz(live);
            }
            unsigned sym = map[data[i + j]];
            uint16_t tr = sym < p->ac_ascii_stride
                ? trans[((size_t)state * p->ac_ascii_stride) + sym]
                : p->ac_trans_hi16[((size_t)state * p->ac_hi_stride) + (sym - p->ac_ascii_stride)];
            if (tr >= 0x8000) {
                raw_observe(st, data + i, i, ws, spaces, nl, qb, (UINT32_C(1) << j) - 1);
                st->ac_state = (int32_t)state;
                return i + (int32_t)j;
            }
            state = tr;
        }
        raw_observe(st, data + i, i, ws, spaces, nl, qb, UINT32_MAX >> (32 - width));
    }
    st->ac_state = (int32_t)state;
    return i;
}
#endif
