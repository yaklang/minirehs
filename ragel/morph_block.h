static inline void ragel_syntax_commit(ragel_c_scan_state *st, int32_t end, uint64_t window) {
    uint64_t w = st->syntax_prev + window;
    if (end >= 64 && (st->syntax_end == 0 || (w >> 56) > (st->syntax_best >> 56))) {
        st->syntax_best = w;
        st->syntax_end = end;
    }
    st->syntax_prev = window;
}

// Called only after the byte has committed. This is also the reference
// for partial chunks and modes with optional counters.
static inline RAGEL_FORCEINLINE uint32_t ragel_observe_byte(
    ragel_c_scan_state *restrict st, uint8_t b, int32_t i, uint32_t history,
    uint32_t *restrict freq256, const uint8_t *restrict role_lut,
    int64_t *restrict roles, int collect_morph, int has_role_lut, int need_qb, int syntax
) {
    int64_t *head_roles6 = roles;
    int64_t *tail_roles6 = roles ? roles + 6 : NULL;
    int64_t *trans36 = roles ? roles + 12 : NULL;
    // Trim accumulator
    if (RAGEL_UNLIKELY(ragel_trim_ws_lut[b])) {
        int32_t run = ++st->ws_run;
        if (run > st->max_ws_run) st->max_ws_run = run;
        if (b == '\n') st->line_state = 0;
        else if ((b == ' ' || b == '\t') && st->line_state == 0) st->line_state = 1;
        if (st->first_non_ws >= 0) {
            if (b == ' ') st->blanks_seen++;
            else if (b == '\n') st->nl_seen++;
        }
    } else {
        st->ws_run = 0;
        if (st->line_state == 1) st->indented_lines++;
        st->line_state = 2;
        if (RAGEL_UNLIKELY(st->first_non_ws < 0)) {
            st->first_non_ws = i;
            st->first_byte = b;
        } else if (RAGEL_UNLIKELY((st->blanks_seen | st->nl_seen) != 0)) {
            st->blanks_committed += st->blanks_seen;
            st->nl_committed += st->nl_seen;
            st->blanks_seen = 0;
            st->nl_seen = 0;
        }
        st->last_non_ws = i;
        st->last_byte = b;
    }

    // Morphology
    if (collect_morph) {
        freq256[b]++;
        st->raw_byte_mask[b >> 6] |= 1ULL << (b & 63);
        if (has_role_lut) {
            int role = (int)role_lut[b];
            if (i < st->half) head_roles6[role]++;
            else tail_roles6[role]++;
            int32_t pr = st->prev_role;
            if (RAGEL_LIKELY(pr >= 0)) {
                trans36[pr * 6 + role]++;
                st->token_switches += role != pr;
            }
            st->prev_role = role;
        }
        st->repeat_adj += (history & 511u) == b;
        st->periodic_adj += (((history >> 18) & 511u) == b) |
            ((((history >> 9) & 511u) == b) & ((b | 1) == '/'));
        history = (history << 9) | b;
        if (RAGEL_UNLIKELY(b >= 0x80 || st->utf8_state != 0)) {
            // Measure the gaps on the uncommon path. No new counter
            // update for ordinary ASCII. Include the final gap in Go.
            if (b >= 0x80) {
                int32_t run = i - st->ascii_start;
                if (run > st->longest_ascii) st->longest_ascii = run;
                st->ascii_start = i + 1;
            }
            if (st->utf8_state != 12) {
                st->utf8_state = ragel_utf8_trans[st->utf8_state + ragel_utf8_class[b]];
            }
        }
        uint8_t mb = ragel_morph_lut[b];
        if (RAGEL_LIKELY(mb <= 2)) {
            // For two letter classes (1, 2) only mixed-case
            // neighbours have product 2. Nonletters have class 0.
            int pair = mb * st->prev_case;
            st->alpha_adj += pair != 0;
            st->case_flips += pair == 2;
            st->prev_case = mb;
        } else {
            ragel_morph_bracket_quote(st, mb, b);
        }
    } else if (need_qb) {
        uint8_t mb = ragel_morph_lut[b];
        if (RAGEL_UNLIKELY(mb >= 3)) {
            if (mb == 9) {
                if (st->cur_quote_byte == 0) st->cur_quote_byte = b;
                else if (st->cur_quote_byte == b) st->cur_quote_byte = 0;
            } else if (mb == 3 || mb == 5 || mb == 7) {
                st->cur_bracket_depth++;
            } else {
                if (st->cur_bracket_depth > 0) st->cur_bracket_depth--;
            }
        }
    }

    // Two packed 32-byte blocks. Go finishes the partial window at EOF.
    if (syntax) {
        st->syntax_cur += ragel_syntax_lut[b];
        if ((i & 31) == 31) {
            ragel_syntax_commit(st, i + 1, st->syntax_cur);
            st->syntax_cur = 0;
        }
    }
    return history;
}

#ifdef RAGEL_BLOCK_STATS

#ifdef RAGEL_RAW_NEON
static inline RAGEL_FORCEINLINE int ragel_morph_utf8_common(
    ragel_c_scan_state *st, uint8x16_t b, uint32_t high_bytes
) {
    // Ordinary two- and three-byte leads demand exactly the next
    // one or two continuation lanes. Restricted second bytes,
    // four-byte scalars and illegal leads use the original DFA.
    uint8x16_t rare = vorrq_u8(vceqq_u8(vorrq_u8(b, vdupq_n_u8(1)), vdupq_n_u8(0xc1)),
                                vcgeq_u8(b, vdupq_n_u8(0xf0)));
    rare = vorrq_u8(rare, vorrq_u8(vceqq_u8(b, vdupq_n_u8(0xe0)),
                                    vceqq_u8(b, vdupq_n_u8(0xed))));
    if (st->utf8_state <= 36 && !vmaxvq_u8(rare)) {
        uint32_t leads = raw_bits_pair(vcgeq_u8(b, vdupq_n_u8(0xc0)),
                                       vcgeq_u8(b, vdupq_n_u8(0xe0)));
        uint32_t starts = leads & UINT16_MAX;
        uint32_t carry = st->utf8_state == 36 ? 3 : st->utf8_state != 0;
        uint32_t need = (starts << 1) | ((leads >> 16) << 2) | carry;
        uint32_t left = need >> 16;
        st->utf8_state = (uint16_t)need != (high_bytes ^ starts) ? 12 :
                         (left == 3 ? 36 : left ? 24 : 0);
        return 1;
    }
    return 0;
}
#endif

#ifdef RAGEL_RAW_AVX2
static inline RAW_AVX uint32_t ragel_range_mask(__m256i v, int first, int n) {
    // Subtraction modulo 256 followed by a sign bias implements an
    // unsigned half-open range with a single signed byte comparison.
    __m256i d = _mm256_sub_epi8(v, _mm256_set1_epi8((char)(first - 128)));
    return (uint32_t)_mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_set1_epi8((char)(n - 128)), d));
}
#endif
#ifdef RAGEL_RAW_NEON
static inline RAGEL_FORCEINLINE void ragel_morph_vector(const ragel_c_prog *p, ragel_c_scan_state *st,
    const uint8_t *d, int32_t pos, uint8x16_t b, uint8x16_t hist) {
#else
static inline RAW_AVX void ragel_morph_events(
    const ragel_c_prog *p, ragel_c_scan_state *st, const uint8_t *d, int32_t pos
) {
#endif
    enum { width = RAGEL_RAW_WIDTH };
#ifdef RAGEL_RAW_NEON
    uint8x16_t low = vandq_u8(b, vdupq_n_u8(15));
    uint8x16_t high = vqtbl1q_u8(vld1q_u8(raw_high), vshrq_n_u8(b, 4));
    uint32_t special = raw_bits_pair(vtstq_u8(vqtbl1q_u8(vld1q_u8(p->raw_qb), low), high),
                                      vcltq_s8(vreinterpretq_s8_u8(b), vdupq_n_s8(0)));
    uint32_t qb = (uint16_t)special;
    uint32_t high_bytes = special >> 16;

    // Form all three shifted views from the same two registers.
    uint8x16_t last = vextq_u8(hist, b, 15);
    uint8x16_t repeat = vceqq_u8(b, last);
    uint8x16_t dot_slash = vceqq_u8(vorrq_u8(b, vdupq_n_u8(1)), vdupq_n_u8('/'));
    uint8x16_t r2 = vandq_u8(vceqq_u8(b, vextq_u8(hist, b, 14)), dot_slash);
    uint8x16_t r3 = vceqq_u8(b, vextq_u8(hist, b, 13));
    uint8x16_t folded = vorrq_u8(b, vdupq_n_u8(32));
    uint8x16_t prev = vorrq_u8(last, vdupq_n_u8(32));
    uint8x16_t alpha = vcltq_u8(vsubq_u8(folded, vdupq_n_u8('a')), vdupq_n_u8(26));
    uint8x16_t pair = vandq_u8(alpha, vcltq_u8(vsubq_u8(prev, vdupq_n_u8('a')), vdupq_n_u8(26)));
    if (pos < 3) {
        static const uint8_t lanes[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
        uint8x16_t at = vaddq_u8(vld1q_u8(lanes), vdupq_n_u8((uint8_t)pos));
        repeat = vandq_u8(repeat, vcgtq_u8(at, vdupq_n_u8(0)));
        pair = vandq_u8(pair, vcgtq_u8(at, vdupq_n_u8(0)));
        r2 = vandq_u8(r2, vcgtq_u8(at, vdupq_n_u8(1)));
        r3 = vandq_u8(r3, vcgtq_u8(at, vdupq_n_u8(2)));
    }
    uint8x16_t flip = vandq_u8(pair, vtstq_u8(veorq_u8(last, b), vdupq_n_u8(32)));
    st->alpha_adj += vaddvq_u8(vshrq_n_u8(pair, 7));
    st->case_flips += vaddvq_u8(vshrq_n_u8(flip, 7));
    st->repeat_adj += vaddvq_u8(vshrq_n_u8(repeat, 7));
    st->periodic_adj += vaddvq_u8(vshrq_n_u8(vorrq_u8(r2, r3), 7));

    // A full non-whitespace block anchors both trim boundaries. Only
    // pending separators from the previous block can enter its counts.
    if (vminvq_u8(b) > ' ') {
        st->ws_run = 0;
        if (st->line_state == 1) st->indented_lines++;
        st->line_state = 2;
        if (st->first_non_ws < 0) {
            st->first_non_ws = pos;
            st->first_byte = d[0];
        }
        st->last_non_ws = pos + width - 1;
        st->last_byte = d[width - 1];
        if (st->blanks_seen != 0 || st->nl_seen != 0) {
            st->blanks_committed += st->blanks_seen;
            st->nl_committed += st->nl_seen;
            st->blanks_seen = st->nl_seen = 0;
        }
    } else {
        uint8x16_t blank = vceqq_u8(b, vdupq_n_u8(' '));
        uint8x16_t line = vceqq_u8(b, vdupq_n_u8(10));
        uint32_t ws = raw_bits(vorrq_u8(blank, vcleq_u8(vsubq_u8(b, vdupq_n_u8(9)), vdupq_n_u8(4))));
        uint32_t counts = raw_bits_pair(blank, line);
        uint32_t spaces = (uint16_t)counts, nl = counts >> 16;
        /* Inline fast path for ordinary single-space ASCII chunks (avoids 16-iter loop & bl clobber!). */
        if (RAGEL_LIKELY(ws != 0u && nl == 0u && st->line_state == 2u && st->first_non_ws >= 0 &&
                         (ws & (ws << 1)) == 0u && !(st->ws_run != 0 && (ws & 1u)))) {
            if (st->max_ws_run < 1) st->max_ws_run = 1;
            st->ws_run = (int32_t)((ws >> 15) & 1u);
            uint32_t plain = 0xffffu & ~ws;
            uint32_t last_p = 31u - (uint32_t)__builtin_clz(plain);
            st->last_non_ws = pos + (int32_t)last_p;
            st->last_byte = d[last_p];
            uint32_t before = (UINT32_C(1) << last_p) - 1u;
            st->blanks_committed += st->blanks_seen + __builtin_popcount(spaces & before);
            st->nl_committed += st->nl_seen;
            st->blanks_seen = __builtin_popcount(spaces & ~before);
            st->nl_seen = 0;
        } else {
            /* Fully inline slow whitespace handler (no bl call -> preserves all NEON registers!). */
            if (ws == 0u) {
                st->ws_run = 0;
                if (st->line_state == 1) st->indented_lines++;
                st->line_state = 2;
            } else {
                for (uint32_t k = 0; k < 16u; k++) {
                    if (ws & (UINT32_C(1) << k)) {
                        uint8_t ch = d[k];
                        int32_t run = ++st->ws_run;
                        if (run > st->max_ws_run) st->max_ws_run = run;
                        if (ch == '\n') st->line_state = 0;
                        else if ((ch == ' ' || ch == '\t') && st->line_state == 0) st->line_state = 1;
                    } else {
                        st->ws_run = 0;
                        if (st->line_state == 1) st->indented_lines++;
                        st->line_state = 2;
                    }
                }
            }
            uint32_t plain = 0xffffu & ~ws;
            if (plain) {
                uint32_t last_p = 31u - (uint32_t)__builtin_clz(plain);
                if (st->first_non_ws < 0) {
                    uint32_t first_p = (uint32_t)__builtin_ctz(plain);
                    st->first_non_ws = pos + (int32_t)first_p;
                    st->first_byte = d[first_p];
                    spaces &= UINT32_MAX << first_p;
                    nl &= UINT32_MAX << first_p;
                }
                st->last_non_ws = pos + (int32_t)last_p;
                st->last_byte = d[last_p];
                uint32_t before = (UINT32_C(1) << last_p) - 1u;
                st->blanks_committed += st->blanks_seen + __builtin_popcount(spaces & before);
                st->nl_committed += st->nl_seen + __builtin_popcount(nl & before);
                st->blanks_seen = __builtin_popcount(spaces & ~before);
                st->nl_seen = __builtin_popcount(nl & ~before);
            } else if (st->first_non_ws >= 0) {
                st->blanks_seen += __builtin_popcount(spaces);
                st->nl_seen += __builtin_popcount(nl);
            }
        }
    }
#else
    __m256i b = _mm256_loadu_si256((const __m256i *)d);
    __m256i low = _mm256_and_si256(b, _mm256_set1_epi8(15));
    __m256i idx = _mm256_and_si256(_mm256_srli_epi16(b, 4), _mm256_set1_epi8(15));
    __m256i high = _mm256_shuffle_epi8(raw_table(raw_high), idx);
    uint32_t qb = raw_mask(low, high, p->raw_qb);
    uint32_t spaces = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(b, _mm256_set1_epi8(' ')));
    uint32_t nl = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(b, _mm256_set1_epi8(10)));
    uint32_t ws = spaces | ragel_range_mask(b, 9, 5);
    uint32_t lower = ragel_range_mask(b, 'a', 26);
    uint32_t upper = ragel_range_mask(b, 'A', 26);
    uint32_t r1 = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(b, _mm256_loadu_si256((const __m256i *)(d-1))));
    uint32_t r2 = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(b, _mm256_loadu_si256((const __m256i *)(d-2))));
    r2 &= (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_or_si256(b, _mm256_set1_epi8(1)), _mm256_set1_epi8('/')));
    uint32_t r3 = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(b, _mm256_loadu_si256((const __m256i *)(d-3))));
    uint32_t high_bytes = (uint32_t)_mm256_movemask_epi8(b);
    uint32_t alpha = lower | upper;
    uint32_t pair = alpha & ((alpha << 1) | (st->prev_case != 0));
    uint32_t flip = lower ^ ((lower << 1) | (st->prev_case == 1));
    st->alpha_adj += __builtin_popcount(pair);
    st->case_flips += __builtin_popcount(pair & flip);
    if (pos < 3) {
        if (!pos) r1 &= ~1u;
        if (pos < 2) r2 &= UINT32_MAX << (2 - pos);
        r3 &= UINT32_MAX << (3 - pos);
    }
    st->repeat_adj += __builtin_popcount(r1);
    st->periodic_adj += __builtin_popcount(r2 | r3);
    raw_observe(st, d, pos, ws, spaces, nl, 0, UINT32_MAX >> (32 - width));
#endif
    for (; qb; qb &= qb - 1) {
        uint8_t c = d[__builtin_ctz(qb)];
        ragel_morph_bracket_quote(st, ragel_morph_lut[c], c);
    }
#ifdef RAGEL_RAW_NEON
    uint8_t mb = ragel_morph_lut[d[width - 1]];
    st->prev_case = mb <= 2 ? mb : 0;
#else
    st->prev_case = (lower >> (width - 1)) | ((upper >> (width - 1)) << 1);
#endif
    // Count ASCII runs even after a malformed byte made the UTF-8
    // error permanent. Avoid a branch for every byte of a binary block.
    if (RAGEL_UNLIKELY(high_bytes != 0)) {
        int lo = __builtin_ctz(high_bytes);
        int hi = 31 - __builtin_clz(high_bytes);
        int32_t run = (pos + lo) - st->ascii_start;
        if (run > st->longest_ascii) st->longest_ascii = run;
        if (RAGEL_UNLIKELY(hi - lo - 1 > st->longest_ascii)) {
            st->ascii_start = pos + lo + 1;
            for (uint32_t bits = high_bytes & (high_bytes - 1u); bits; bits &= bits - 1u) {
                int32_t at = pos + __builtin_ctz(bits);
                int32_t gap = at - st->ascii_start;
                if (gap > st->longest_ascii) st->longest_ascii = gap;
                st->ascii_start = at + 1;
            }
        } else {
            st->ascii_start = pos + hi + 1;
        }
    }
    // An ASCII byte can invalidate a multibyte sequence from the last block.
    if (st->utf8_state != 12 && (high_bytes || st->utf8_state != 0)) {
#ifdef RAGEL_RAW_NEON
        if (ragel_morph_utf8_common(st, b, high_bytes)) return;
#endif
        for (int j = 0; j < width; ++j) {
            st->utf8_state = ragel_utf8_trans[st->utf8_state + ragel_utf8_class[d[j]]];
            if (st->utf8_state == 12) break;
        }
    }
}

#ifdef RAGEL_RAW_NEON
// Convert 8 presence tests to halfwords. Each lane is either all ones
// or all zeros, so unzipping the low halves loses no information.
static inline uint16x8_t ragel_present8(const uint32_t *freq) {
    uint32x4_t zero = vdupq_n_u32(0);
    uint32x4_t a = vcgtq_u32(vld1q_u32(freq), zero);
    uint32x4_t b = vcgtq_u32(vld1q_u32(freq + 4), zero);
    return vuzp1q_u16(vreinterpretq_u16_u32(a), vreinterpretq_u16_u32(b));
}

// The frequency table is cumulative across native tiles and callbacks.
// Build the occupancy mask once after all packed increments. The event
// reducer leaves ascii_start just after the last non-ASCII byte, even
// for malformed UTF-8. Earlier occupied words are already in the mask.
static inline void ragel_morph_occupancy(ragel_c_scan_state *st,
                                          const uint32_t *freq, int32_t start) {
    int words = st->ascii_start > start ? 4 : 2;
    for (int w = 0; w < words; w++) {
        uint64_t bits = 0;
        for (int j = 0; j < 64; j += 16) {
            const uint32_t *t = freq + w * 64 + j;
            uint8x16_t a = vreinterpretq_u8_u16(ragel_present8(t));
            uint8x16_t b = vreinterpretq_u8_u16(ragel_present8(t + 8));
            bits |= (uint64_t)raw_bits(vuzp1q_u8(a, b)) << j;
        }
        st->raw_byte_mask[w] |= bits;
    }
}

// The NEON event and role reducers share the same 16 committed bytes.
// Only a resume needs up to three preceding bytes from the same field.
static inline uint8x16_t ragel_morph_history(const uint8_t *d, int32_t pos) {
    uint8x16_t history = vdupq_n_u8(0);
    if (pos >= 1) history[15] = d[-1];
    if (pos >= 2) history[14] = d[-2];
    if (pos >= 3) history[13] = d[-3];
    return history;
}

static inline uint8x16x4_t ragel_role_table(const uint8_t *t) {
    return (uint8x16x4_t){{vld1q_u8(t), vld1q_u8(t + 16), vld1q_u8(t + 32), vld1q_u8(t + 48)}};
}

// TBX replaces exactly the lanes in the selected quarter of the
// caller's LUT. The event reducer records the last high byte even
// when the UTF-8 state is already invalid.
static inline RAGEL_FORCEINLINE uint8x16_t ragel_morph_roles(const uint8_t *lut, uint8x16_t b, int high) {
    uint8x16_t tags = vqtbl4q_u8(ragel_role_table(lut), b);
    tags = vqtbx4q_u8(tags, ragel_role_table(lut + 64), vsubq_u8(b, vdupq_n_u8(64)));
    if (RAGEL_UNLIKELY(high)) {
        tags = vqtbx4q_u8(tags, ragel_role_table(lut + 128), vsubq_u8(b, vdupq_n_u8(128)));
        tags = vqtbx4q_u8(tags, ragel_role_table(lut + 192), vsubq_u8(b, vdupq_n_u8(192)));
    }
    return tags;
}

// One 16-bit position mask per role, in lanes 0..5. The two spare
// lanes are never read as roles. Pairwise sums pack disjoint bits.
static inline uint16x8_t ragel_role_masks(uint8x16_t tags) {
    static const uint8_t bits[16] = {1,2,4,8,16,32,64,128,1,2,4,8,16,32,64,128};
    uint8x16_t weights = vld1q_u8(bits);
#define ROLE_BITS(r) vandq_u8(vceqq_u8(tags, vdupq_n_u8(r)), weights)
    uint8x16_t x = vpaddq_u8(ROLE_BITS(0), ROLE_BITS(1));
    uint8x16_t y = vpaddq_u8(ROLE_BITS(2), ROLE_BITS(3));
    uint8x16_t z = vpaddq_u8(ROLE_BITS(4), ROLE_BITS(5));
#undef ROLE_BITS
    return vreinterpretq_u16_u8(vpaddq_u8(vpaddq_u8(x, y), vpaddq_u8(z, z)));
}

static inline uint16x8_t ragel_count_roles(uint16x8_t acc, uint16x8_t masks) {
    return vpadalq_u8(acc, vcntq_u8(vreinterpretq_u8_u16(masks)));
}

#ifdef RAGEL_RAW_NEON
static inline RAGEL_FORCEINLINE void ragel_morph_vector_acc(
    const ragel_c_prog *p, ragel_c_scan_state *restrict st,
    const uint8_t *d, int32_t pos, uint8x16_t b, uint8x16_t hist,
    uint8x16_t *acc_alpha, uint8x16_t *acc_flip, uint8x16_t *acc_rep, uint8x16_t *acc_per,
    int no_ws, int no_qb, int no_high
) {
    enum { width = RAGEL_RAW_WIDTH };
    uint32_t qb = 0u;
    uint32_t high_bytes = 0u;
    if (!no_qb || !no_high) {
        if (!no_qb) {
            uint8x16_t low = vandq_u8(b, vdupq_n_u8(15));
            uint8x16_t high = vqtbl1q_u8(vld1q_u8(raw_high), vshrq_n_u8(b, 4));
            uint8x16_t qbm = vtstq_u8(vqtbl1q_u8(vld1q_u8(p->raw_qb), low), high);
            if (!no_high) {
                uint32_t special = raw_bits_pair(qbm, vcltq_s8(vreinterpretq_s8_u8(b), vdupq_n_s8(0)));
                qb = (uint16_t)special;
                high_bytes = special >> 16;
            } else {
                qb = raw_bits(qbm);
            }
        } else {
            high_bytes = raw_bits(vcltq_s8(vreinterpretq_s8_u8(b), vdupq_n_s8(0)));
        }
    }

    // Form all three shifted views from the same two registers.
    uint8x16_t last = vextq_u8(hist, b, 15);
    uint8x16_t repeat = vceqq_u8(b, last);
    uint8x16_t dot_slash = vceqq_u8(vorrq_u8(b, vdupq_n_u8(1)), vdupq_n_u8('/'));
    uint8x16_t r2 = vandq_u8(vceqq_u8(b, vextq_u8(hist, b, 14)), dot_slash);
    uint8x16_t r3 = vceqq_u8(b, vextq_u8(hist, b, 13));
    uint8x16_t folded = vorrq_u8(b, vdupq_n_u8(32));
    uint8x16_t prev = vorrq_u8(last, vdupq_n_u8(32));
    uint8x16_t alpha = vcltq_u8(vsubq_u8(folded, vdupq_n_u8('a')), vdupq_n_u8(26));
    uint8x16_t pair = vandq_u8(alpha, vcltq_u8(vsubq_u8(prev, vdupq_n_u8('a')), vdupq_n_u8(26)));
    if (RAGEL_UNLIKELY(pos < 3)) {
        static const uint8_t lanes[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
        uint8x16_t at = vaddq_u8(vld1q_u8(lanes), vdupq_n_u8((uint8_t)pos));
        repeat = vandq_u8(repeat, vcgtq_u8(at, vdupq_n_u8(0)));
        pair = vandq_u8(pair, vcgtq_u8(at, vdupq_n_u8(0)));
        r2 = vandq_u8(r2, vcgtq_u8(at, vdupq_n_u8(1)));
        r3 = vandq_u8(r3, vcgtq_u8(at, vdupq_n_u8(2)));
    }
    uint8x16_t flip = vandq_u8(pair, vtstq_u8(veorq_u8(last, b), vdupq_n_u8(32)));
    *acc_alpha = vsubq_u8(*acc_alpha, pair);
    *acc_flip = vsubq_u8(*acc_flip, flip);
    *acc_rep = vsubq_u8(*acc_rep, repeat);
    *acc_per = vsubq_u8(*acc_per, vorrq_u8(r2, r3));

    if (!no_ws) {
        // A full non-whitespace block anchors both trim boundaries. Only
        // pending separators from the previous block can enter its counts.
        if (vminvq_u8(b) > ' ') {
            st->ws_run = 0;
            if (st->line_state == 1) st->indented_lines++;
            st->line_state = 2;
            if (st->first_non_ws < 0) {
                st->first_non_ws = pos;
                st->first_byte = d[0];
            }
            st->last_non_ws = pos + width - 1;
            st->last_byte = d[width - 1];
            if (st->blanks_seen != 0 || st->nl_seen != 0) {
                st->blanks_committed += st->blanks_seen;
                st->nl_committed += st->nl_seen;
                st->blanks_seen = st->nl_seen = 0;
            }
        } else {
            uint8x16_t blank = vceqq_u8(b, vdupq_n_u8(' '));
            uint8x16_t line = vceqq_u8(b, vdupq_n_u8(10));
            uint32_t ws = raw_bits(vorrq_u8(blank, vcleq_u8(vsubq_u8(b, vdupq_n_u8(9)), vdupq_n_u8(4))));
            uint32_t counts = raw_bits_pair(blank, line);
            uint32_t spaces = (uint16_t)counts, nl = counts >> 16;
            if (RAGEL_LIKELY(ws != 0u && nl == 0u && st->line_state == 2u && st->first_non_ws >= 0 &&
                             (ws & (ws << 1)) == 0u && !(st->ws_run != 0 && (ws & 1u)))) {
                if (st->max_ws_run < 1) st->max_ws_run = 1;
                st->ws_run = (int32_t)((ws >> 15) & 1u);
                uint32_t plain = 0xffffu & ~ws;
                uint32_t last_p = 31u - (uint32_t)__builtin_clz(plain);
                st->last_non_ws = pos + (int32_t)last_p;
                st->last_byte = d[last_p];
                uint32_t before = (UINT32_C(1) << last_p) - 1u;
                st->blanks_committed += st->blanks_seen + __builtin_popcount(spaces & before);
                st->nl_committed += st->nl_seen;
                st->blanks_seen = __builtin_popcount(spaces & ~before);
                st->nl_seen = 0;
            } else {
                if (ws == 0u) {
                    st->ws_run = 0;
                    if (st->line_state == 1) st->indented_lines++;
                    st->line_state = 2;
                } else {
                    for (uint32_t k = 0; k < 16u; k++) {
                        if (ws & (UINT32_C(1) << k)) {
                            uint8_t ch = d[k];
                            int32_t run = ++st->ws_run;
                            if (run > st->max_ws_run) st->max_ws_run = run;
                            if (ch == '\n') st->line_state = 0;
                            else if ((ch == ' ' || ch == '\t') && st->line_state == 0) st->line_state = 1;
                        } else {
                            st->ws_run = 0;
                            if (st->line_state == 1) st->indented_lines++;
                            st->line_state = 2;
                        }
                    }
                }
                uint32_t plain = 0xffffu & ~ws;
                if (plain) {
                    uint32_t last_p = 31u - (uint32_t)__builtin_clz(plain);
                    if (st->first_non_ws < 0) {
                        uint32_t first_p = (uint32_t)__builtin_ctz(plain);
                        st->first_non_ws = pos + (int32_t)first_p;
                        st->first_byte = d[first_p];
                        spaces &= UINT32_MAX << first_p;
                        nl &= UINT32_MAX << first_p;
                    }
                    st->last_non_ws = pos + (int32_t)last_p;
                    st->last_byte = d[last_p];
                    uint32_t before = (UINT32_C(1) << last_p) - 1u;
                    st->blanks_committed += st->blanks_seen + __builtin_popcount(spaces & before);
                    st->nl_committed += st->nl_seen + __builtin_popcount(nl & before);
                    st->blanks_seen = __builtin_popcount(spaces & ~before);
                    st->nl_seen = __builtin_popcount(nl & ~before);
                } else if (st->first_non_ws >= 0) {
                    st->blanks_seen += __builtin_popcount(spaces);
                    st->nl_seen += __builtin_popcount(nl);
                }
            }
        }
    }
    if (!no_qb) {
        for (; qb; qb &= qb - 1) {
            uint8_t c = d[__builtin_ctz(qb)];
            ragel_morph_bracket_quote(st, ragel_morph_lut[c], c);
        }
    }
    if (!no_high) {
        if (RAGEL_UNLIKELY(high_bytes != 0)) {
            int lo = __builtin_ctz(high_bytes);
            int hi = 31 - __builtin_clz(high_bytes);
            int32_t run = (pos + lo) - st->ascii_start;
            if (run > st->longest_ascii) st->longest_ascii = run;
            if (RAGEL_UNLIKELY(hi - lo - 1 > st->longest_ascii)) {
                st->ascii_start = pos + lo + 1;
                for (uint32_t bits = high_bytes & (high_bytes - 1u); bits; bits &= bits - 1u) {
                    int32_t at = pos + __builtin_ctz(bits);
                    int32_t gap = at - st->ascii_start;
                    if (gap > st->longest_ascii) st->longest_ascii = gap;
                    st->ascii_start = at + 1;
                }
            } else {
                st->ascii_start = pos + hi + 1;
            }
        }
        if (st->utf8_state != 12 && (high_bytes || st->utf8_state != 0)) {
            if (ragel_morph_utf8_common(st, b, high_bytes)) return;
            for (int j = 0; j < width; ++j) {
                st->utf8_state = ragel_utf8_trans[st->utf8_state + ragel_utf8_class[d[j]]];
                if (st->utf8_state == 12) break;
            }
        }
    }
}
#endif

static RAGEL_NOINLINE uint8x16_t ragel_morph_tile_plain(
    const ragel_c_prog *p, ragel_c_scan_state *restrict st, uint32_t *restrict freq,
    int64_t *restrict roles, const uint8_t *restrict lut, const uint8_t *restrict d,
    int32_t pos, int32_t n, uint8x16_t history
) {
    static const uint16_t index[8] = {0,1,2,3,4,5,6,7};
    uint16x8_t prior = vceqq_u16(vld1q_u16(index), vdupq_n_u16((uint16_t)st->prev_role));
    uint16x8_t rows[6] = {0}, head = vdupq_n_u16(0), tail = head;
    uint8x16_t tags = vdupq_n_u8(0);
    uint8x16_t acc_alpha = vdupq_n_u8(0), acc_flip = acc_alpha, acc_rep = acc_alpha, acc_per = acc_alpha;
    int adjacent = n - (st->prev_role < 0);
    const uint64_t ws_m0 = (UINT64_C(1) << ' ') | (UINT64_C(0x1f) << 9);
    const uint64_t qb_m0 = (UINT64_C(1) << '(') | (UINT64_C(1) << ')') |
                           (UINT64_C(1) << '\'') | (UINT64_C(1) << '"');
    const uint64_t qb_m1 = (UINT64_C(1) << ('[' - 64)) | (UINT64_C(1) << (']' - 64)) |
                           (UINT64_C(1) << ('{' - 64)) | (UINT64_C(1) << ('}' - 64)) |
                           (UINT64_C(1) << ('`' - 64));
    const int no_ws = (st->mask_known != 0u) && ((st->raw_byte_mask[0] & ws_m0) == 0u);
    const int no_qb = (st->mask_known != 0u) &&
                      (((st->raw_byte_mask[0] & qb_m0) | (st->raw_byte_mask[1] & qb_m1)) == 0u);
    const int no_high = (st->mask_known != 0u) &&
                        ((st->raw_byte_mask[2] | st->raw_byte_mask[3]) == 0u) &&
                        (st->utf8_state == 0u);
    if (no_ws && no_qb && no_high) {
        for (int32_t j = 0; j < n; j += 16) {
            int32_t at = pos + j;
            const uint8_t *dj = d + j;
            uint8x16_t b = vld1q_u8(dj);
            ragel_morph_vector_acc(p, st, dj, at, b, history, &acc_alpha, &acc_flip, &acc_rep, &acc_per, 1, 1, 1);
            history = b;
            tags = ragel_morph_roles(lut, b, 0);
            uint16x8_t masks = ragel_role_masks(tags);
            uint16x8_t prev = vsliq_n_u16(vshrq_n_u16(prior, 15), masks, 1);
            prior = masks;
#define COUNT_ROW(r) rows[r] = ragel_count_roles(rows[r], vandq_u16(masks, vdupq_laneq_u16(prev, r)))
            COUNT_ROW(0); COUNT_ROW(1); COUNT_ROW(2);
            COUNT_ROW(3); COUNT_ROW(4); COUNT_ROW(5);
#undef COUNT_ROW
            if (at + 16 <= st->half) {
                head = ragel_count_roles(head, masks);
            } else if (at >= st->half) {
                tail = ragel_count_roles(tail, masks);
            } else {
                uint16x8_t cut = vdupq_n_u16((1u << (st->half - at)) - 1u);
                head = ragel_count_roles(head, vandq_u16(masks, cut));
                tail = ragel_count_roles(tail, vbicq_u16(masks, cut));
            }
            for (int k = 0; k < 16; k += 4) {
                freq[dj[k]]++;
                freq[dj[k + 1]]++;
                freq[dj[k + 2]]++;
                freq[dj[k + 3]]++;
            }
        }
    } else {
        for (int32_t j = 0; j < n; j += 16) {
            int32_t at = pos + j;
            const uint8_t *dj = d + j;
            uint8x16_t b = vld1q_u8(dj);
            ragel_morph_vector_acc(p, st, dj, at, b, history, &acc_alpha, &acc_flip, &acc_rep, &acc_per, no_ws, no_qb, no_high);
            history = b;
            tags = ragel_morph_roles(lut, b, no_high ? 0 : (st->ascii_start > at));
            uint16x8_t masks = ragel_role_masks(tags);
            uint16x8_t prev = vsliq_n_u16(vshrq_n_u16(prior, 15), masks, 1);
            prior = masks;
#define COUNT_ROW(r) rows[r] = ragel_count_roles(rows[r], vandq_u16(masks, vdupq_laneq_u16(prev, r)))
            COUNT_ROW(0); COUNT_ROW(1); COUNT_ROW(2);
            COUNT_ROW(3); COUNT_ROW(4); COUNT_ROW(5);
#undef COUNT_ROW
            if (at + 16 <= st->half) {
                head = ragel_count_roles(head, masks);
            } else if (at >= st->half) {
                tail = ragel_count_roles(tail, masks);
            } else {
                uint16x8_t cut = vdupq_n_u16((1u << (st->half - at)) - 1u);
                head = ragel_count_roles(head, vandq_u16(masks, cut));
                tail = ragel_count_roles(tail, vbicq_u16(masks, cut));
            }
            for (int k = 0; k < 16; k += 4) {
                freq[dj[k]]++;
                freq[dj[k + 1]]++;
                freq[dj[k + 2]]++;
                freq[dj[k + 3]]++;
            }
        }
    }
    if (no_ws) {
        st->ws_run = 0;
        if (st->line_state == 1) st->indented_lines++;
        st->line_state = 2;
        if (st->first_non_ws < 0) {
            st->first_non_ws = pos;
            st->first_byte = d[0];
        }
        st->last_non_ws = pos + n - 1;
        st->last_byte = d[n - 1];
        if (st->blanks_seen != 0 || st->nl_seen != 0) {
            st->blanks_committed += st->blanks_seen;
            st->nl_committed += st->nl_seen;
            st->blanks_seen = st->nl_seen = 0;
        }
    }
    st->alpha_adj += (int32_t)vaddlvq_u8(acc_alpha);
    st->case_flips += (int32_t)vaddlvq_u8(acc_flip);
    st->repeat_adj += (int32_t)vaddlvq_u8(acc_rep);
    st->periodic_adj += (int32_t)vaddlvq_u8(acc_per);
    {
        uint8_t mb = ragel_morph_lut[d[n - 1]];
        st->prev_case = mb <= 2 ? mb : 0;
    }
    for (int r = 0; r < 6; ++r) {
        for (int c = 0; c < 6; ++c) roles[12 + r * 6 + c] += rows[r][c];
        adjacent -= rows[r][r];
        roles[r] += head[r];
        roles[6 + r] += tail[r];
    }
    st->token_switches += adjacent;
    st->prev_role = tags[15];
    return history;
}

static RAGEL_NOINLINE uint8x16_t ragel_morph_tile(
    const ragel_c_prog *p, ragel_c_scan_state *restrict st, uint32_t *restrict freq,
    int64_t *restrict roles, const uint8_t *restrict lut, const uint8_t *restrict d,
    int32_t pos, int32_t n, int syntax, uint8x16_t history, int fused_sketch
) {
    static const uint16_t index[8] = {0,1,2,3,4,5,6,7};
    uint16x8_t prior = vceqq_u16(vld1q_u16(index), vdupq_n_u16((uint16_t)st->prev_role));
    uint16x8_t rows[6] = {0}, head = vdupq_n_u16(0), tail = head;
    uint8x16_t tags = vdupq_n_u8(0);
    uint8x16_t acc_alpha = vdupq_n_u8(0), acc_flip = acc_alpha, acc_rep = acc_alpha, acc_per = acc_alpha;
    uint64_t window = st->syntax_cur;
    int adjacent = n - (st->prev_role < 0);
    const uint64_t ws_m0 = (UINT64_C(1) << ' ') | (UINT64_C(0x1f) << 9);
    const uint64_t qb_m0 = (UINT64_C(1) << '(') | (UINT64_C(1) << ')') |
                           (UINT64_C(1) << '\'') | (UINT64_C(1) << '"');
    const uint64_t qb_m1 = (UINT64_C(1) << ('[' - 64)) | (UINT64_C(1) << (']' - 64)) |
                           (UINT64_C(1) << ('{' - 64)) | (UINT64_C(1) << ('}' - 64)) |
                           (UINT64_C(1) << ('`' - 64));
    const int no_ws = (st->mask_known != 0u) && ((st->raw_byte_mask[0] & ws_m0) == 0u);
    const int no_qb = (st->mask_known != 0u) &&
                      (((st->raw_byte_mask[0] & qb_m0) | (st->raw_byte_mask[1] & qb_m1)) == 0u);
    const int no_high = (st->mask_known != 0u) &&
                        ((st->raw_byte_mask[2] | st->raw_byte_mask[3]) == 0u) &&
                        (st->utf8_state == 0u);
#if defined(__aarch64__) && defined(__AARCH64EL__)
    int32_t bins[4][12];
    uint64_t last = 0;
    if (fused_sketch) {
        memset(bins, 0, sizeof bins);
        last = st->sketch.g3;
    }
#endif
    if (no_ws && no_qb && no_high && !syntax) {
        for (int32_t j = 0; j < n; j += 16) {
            int32_t at = pos + j;
            const uint8_t *dj = d + j;
            uint8x16_t b = vld1q_u8(dj);
            ragel_morph_vector_acc(p, st, dj, at, b, history, &acc_alpha, &acc_flip, &acc_rep, &acc_per, 1, 1, 1);
            history = b;
#if defined(__aarch64__) && defined(__AARCH64EL__)
            if (fused_sketch) {
                uint8x16_t upper = vcltq_u8(vsubq_u8(b, vdupq_n_u8('A')), vdupq_n_u8(26));
                uint8x16_t folded = vorrq_u8(b, vandq_u8(upper, vdupq_n_u8(32)));
                uint32x4_t g = vreinterpretq_u32_u8(vrev32q_u8(folded));
                if (RAGEL_UNLIKELY(st->sketch.cnt < 3)) {
                    for (int k = 0; k < 4; k++) sketch_byte(&st->sketch, dj[k]);
                    last = st->sketch.g3;
                } else {
                    last = sketch_group4(bins, last, vgetq_lane_u32(g, 0));
                    st->sketch.cnt += 4;
                }
                last = sketch_group4(bins, last, vgetq_lane_u32(g, 1));
                last = sketch_group4(bins, last, vgetq_lane_u32(g, 2));
                last = sketch_group4(bins, last, vgetq_lane_u32(g, 3));
                st->sketch.cnt += 12;
            }
#endif
            tags = ragel_morph_roles(lut, b, 0);
            uint16x8_t masks = ragel_role_masks(tags);
            uint16x8_t prev = vsliq_n_u16(vshrq_n_u16(prior, 15), masks, 1);
            prior = masks;
#define COUNT_ROW(r) rows[r] = ragel_count_roles(rows[r], vandq_u16(masks, vdupq_laneq_u16(prev, r)))
            COUNT_ROW(0); COUNT_ROW(1); COUNT_ROW(2);
            COUNT_ROW(3); COUNT_ROW(4); COUNT_ROW(5);
#undef COUNT_ROW
            if (at + 16 <= st->half) {
                head = ragel_count_roles(head, masks);
            } else if (at >= st->half) {
                tail = ragel_count_roles(tail, masks);
            } else {
                uint16x8_t cut = vdupq_n_u16((1u << (st->half - at)) - 1u);
                head = ragel_count_roles(head, vandq_u16(masks, cut));
                tail = ragel_count_roles(tail, vbicq_u16(masks, cut));
            }
            for (int k = 0; k < 16; k += 4) {
                freq[dj[k]]++;
                freq[dj[k + 1]]++;
                freq[dj[k + 2]]++;
                freq[dj[k + 3]]++;
            }
        }
    } else {
        for (int32_t j = 0; j < n; j += 16) {
            int32_t at = pos + j;
            const uint8_t *dj = d + j;
            uint8x16_t b = vld1q_u8(dj);
            ragel_morph_vector_acc(p, st, dj, at, b, history, &acc_alpha, &acc_flip, &acc_rep, &acc_per, no_ws, no_qb, no_high);
            history = b;
#if defined(__aarch64__) && defined(__AARCH64EL__)
            if (fused_sketch) {
                uint8x16_t upper = vcltq_u8(vsubq_u8(b, vdupq_n_u8('A')), vdupq_n_u8(26));
                uint8x16_t folded = vorrq_u8(b, vandq_u8(upper, vdupq_n_u8(32)));
                uint32x4_t g = vreinterpretq_u32_u8(vrev32q_u8(folded));
                if (RAGEL_UNLIKELY(st->sketch.cnt < 3)) {
                    for (int k = 0; k < 4; k++) sketch_byte(&st->sketch, dj[k]);
                    last = st->sketch.g3;
                } else {
                    last = sketch_group4(bins, last, vgetq_lane_u32(g, 0));
                    st->sketch.cnt += 4;
                }
                last = sketch_group4(bins, last, vgetq_lane_u32(g, 1));
                last = sketch_group4(bins, last, vgetq_lane_u32(g, 2));
                last = sketch_group4(bins, last, vgetq_lane_u32(g, 3));
                st->sketch.cnt += 12;
            }
#endif
            tags = ragel_morph_roles(lut, b, no_high ? 0 : (st->ascii_start > at));
            uint16x8_t masks = ragel_role_masks(tags);
            uint16x8_t prev = vsliq_n_u16(vshrq_n_u16(prior, 15), masks, 1);
            prior = masks;
#define COUNT_ROW(r) rows[r] = ragel_count_roles(rows[r], vandq_u16(masks, vdupq_laneq_u16(prev, r)))
            COUNT_ROW(0); COUNT_ROW(1); COUNT_ROW(2);
            COUNT_ROW(3); COUNT_ROW(4); COUNT_ROW(5);
#undef COUNT_ROW
            if (at + 16 <= st->half) {
                head = ragel_count_roles(head, masks);
            } else if (at >= st->half) {
                tail = ragel_count_roles(tail, masks);
            } else {
                uint16x8_t cut = vdupq_n_u16((1u << (st->half - at)) - 1u);
                head = ragel_count_roles(head, vandq_u16(masks, cut));
                tail = ragel_count_roles(tail, vbicq_u16(masks, cut));
            }

            if (RAGEL_UNLIKELY(syntax)) {
                if ((at & 31) > 16) {
                    for (int k = 0; k < 16; ++k) {
                        uint8_t c = dj[k];
                        freq[c]++;
                        window += ragel_syntax_lut[c];
                        if (((at + k) & 31) == 31) {
                            ragel_syntax_commit(st, at + k + 1, window);
                            window = 0;
                        }
                    }
                } else {
                    for (int k = 0; k < 16; ++k) {
                        uint8_t c = dj[k];
                        freq[c]++;
                        window += ragel_syntax_lut[c];
                    }
                    if ((at & 31) == 16) {
                        ragel_syntax_commit(st, at + 16, window);
                        window = 0;
                    }
                }
            } else {
                for (int k = 0; k < 16; k += 4) {
                    freq[dj[k]]++;
                    freq[dj[k + 1]]++;
                    freq[dj[k + 2]]++;
                    freq[dj[k + 3]]++;
                }
            }
        }
    }
    if (no_ws) {
        st->ws_run = 0;
        if (st->line_state == 1) st->indented_lines++;
        st->line_state = 2;
        if (st->first_non_ws < 0) {
            st->first_non_ws = pos;
            st->first_byte = d[0];
        }
        st->last_non_ws = pos + n - 1;
        st->last_byte = d[n - 1];
        if (st->blanks_seen != 0 || st->nl_seen != 0) {
            st->blanks_committed += st->blanks_seen;
            st->nl_committed += st->nl_seen;
            st->blanks_seen = st->nl_seen = 0;
        }
    }
    st->alpha_adj += (int32_t)vaddlvq_u8(acc_alpha);
    st->case_flips += (int32_t)vaddlvq_u8(acc_flip);
    st->repeat_adj += (int32_t)vaddlvq_u8(acc_rep);
    st->periodic_adj += (int32_t)vaddlvq_u8(acc_per);
    {
        uint8_t mb = ragel_morph_lut[d[n - 1]];
        st->prev_case = mb <= 2 ? mb : 0;
    }
#if defined(__aarch64__) && defined(__AARCH64EL__)
    if (fused_sketch) {
        st->sketch.g3 = last & 0xffffff;
        for (int k = 0; k < 12; k++)
            st->sketch.acc[k] += (float)(bins[0][k] + bins[1][k] + bins[2][k] + bins[3][k]) * 0.25f;
    }
#endif
    st->syntax_cur = window;
    for (int r = 0; r < 6; ++r) {
        for (int c = 0; c < 6; ++c) roles[12 + r * 6 + c] += rows[r][c];
        adjacent -= rows[r][r];
        roles[r] += head[r];
        roles[6 + r] += tail[r];
    }
    st->token_switches += adjacent;
    st->prev_role = tags[15];
    return history;
}
#endif

// Keep caller-supplied role alphabets, half-boundaries and the original
// packed syntax-window addition order, even for a mid-window resumption.
static inline void ragel_morph_bins(ragel_c_scan_state *restrict st,
    uint32_t *restrict freq, int64_t *restrict roles, const uint8_t *restrict lut,
    const uint8_t *restrict d, int32_t pos, int32_t n, int syntax, int skip_mask
) {
    int pr = st->prev_role;
    int32_t end = pos + n;
#ifndef RAGEL_RAW_NEON
    (void)skip_mask;
    if (n >= 1024) {
        uint32_t f1[256] = {0}, f2[256] = {0}, f3[256] = {0};
        while (pos < end) {
            int32_t limit = end;
            if (pos < st->half && st->half < limit) limit = st->half;
            if (syntax && limit - pos > 32 - (pos & 31)) limit = pos + (32 - (pos & 31));
            int64_t *counts = roles + (pos < st->half ? 0 : 6);
            uint64_t window = st->syntax_cur;
            int switches = 0;
            for (; limit - pos >= 4; pos += 4, d += 4) {
                uint8_t b0 = d[0], b1 = d[1], b2 = d[2], b3 = d[3];
                int r0 = lut[b0], r1 = lut[b1], r2 = lut[b2], r3 = lut[b3];
                freq[b0]++;
                f1[b1]++;
                f2[b2]++;
                f3[b3]++;
                if (syntax) {
                    window += ragel_syntax_lut[b0] + ragel_syntax_lut[b1] +
                              ragel_syntax_lut[b2] + ragel_syntax_lut[b3];
                }
                if (RAGEL_LIKELY(pr >= 0)) {
                    roles[12 + pr * 6 + r0]++;
                    switches += pr != r0;
                }
                if (!((r1 ^ r0) | (r2 ^ r1) | (r3 ^ r2))) {
                    counts[r0] += 4;
                    roles[12 + r0 * 7] += 3;
                } else {
                    counts[r0]++;
                    counts[r1]++;
                    counts[r2]++;
                    counts[r3]++;
                    roles[12 + r0 * 6 + r1]++;
                    roles[12 + r1 * 6 + r2]++;
                    roles[12 + r2 * 6 + r3]++;
                    switches += (r1 != r0) + (r2 != r1) + (r3 != r2);
                }
                pr = r3;
            }
            for (; pos < limit; ++pos) {
                uint8_t b = *d++;
                int role = lut[b];
                freq[b]++;
                counts[role]++;
                if (RAGEL_LIKELY(pr >= 0)) {
                    roles[12 + pr * 6 + role]++;
                    switches += pr != role;
                }
                pr = role;
                if (syntax) window += ragel_syntax_lut[b];
            }
            st->token_switches += switches;
            if (syntax) {
                st->syntax_cur = window;
                if (!(pos & 31)) {
                    ragel_syntax_commit(st, pos, window);
                    st->syntax_cur = 0;
                }
            }
        }
        for (int w = 0; w < 4; ++w) {
            uint64_t m = st->raw_byte_mask[w];
            int base = w * 64;
            for (int k = 0; k < 64; ++k) {
                uint32_t tot = freq[base + k] + f1[base + k] + f2[base + k] + f3[base + k];
                freq[base + k] = tot;
                if (tot != 0) m |= UINT64_C(1) << k;
            }
            st->raw_byte_mask[w] = m;
        }
        st->prev_role = pr;
        return;
    }

#endif
#ifdef RAGEL_RAW_NEON
    if (skip_mask) {
        while (pos < end) {
            int32_t limit = end;
            if (pos < st->half && st->half < limit) limit = st->half;
            if (syntax && limit - pos > 32 - (pos & 31)) limit = pos + (32 - (pos & 31));
            int64_t *counts = roles + (pos < st->half ? 0 : 6);
            uint64_t window = st->syntax_cur;
            int switches = 0;
            for (; limit - pos >= 4; pos += 4, d += 4) {
                uint8_t b0 = d[0], b1 = d[1], b2 = d[2], b3 = d[3];
                int r0 = lut[b0], r1 = lut[b1], r2 = lut[b2], r3 = lut[b3];
                freq[b0]++;
                freq[b1]++;
                freq[b2]++;
                freq[b3]++;
                if (syntax) {
                    window += ragel_syntax_lut[b0] + ragel_syntax_lut[b1] +
                              ragel_syntax_lut[b2] + ragel_syntax_lut[b3];
                }
                if (RAGEL_LIKELY(pr >= 0)) {
                    roles[12 + pr * 6 + r0]++;
                    switches += pr != r0;
                }
                if (!((r1 ^ r0) | (r2 ^ r1) | (r3 ^ r2))) {
                    counts[r0] += 4;
                    roles[12 + r0 * 7] += 3;
                } else {
                    counts[r0]++;
                    counts[r1]++;
                    counts[r2]++;
                    counts[r3]++;
                    roles[12 + r0 * 6 + r1]++;
                    roles[12 + r1 * 6 + r2]++;
                    roles[12 + r2 * 6 + r3]++;
                    switches += (r1 != r0) + (r2 != r1) + (r3 != r2);
                }
                pr = r3;
            }
            for (; pos < limit; ++pos) {
                uint8_t b = *d++;
                int role = lut[b];
                freq[b]++;
                counts[role]++;
                if (RAGEL_LIKELY(pr >= 0)) {
                    roles[12 + pr * 6 + role]++;
                    switches += pr != role;
                }
                pr = role;
                if (syntax) window += ragel_syntax_lut[b];
            }
            st->token_switches += switches;
            if (syntax) {
                st->syntax_cur = window;
                if (!(pos & 31)) {
                    ragel_syntax_commit(st, pos, window);
                    st->syntax_cur = 0;
                }
            }
        }
        st->prev_role = pr;
        return;
    }
    // Independent OR accumulators avoid a serial read/modify/write
    // chain for bytes in the same quarter of the alphabet.
    uint64_t mask[4][4] = {{0}};
#else
    uint64_t mask[4] = {0};
#endif
    while (pos < end) {
        int32_t limit = end;
        if (pos < st->half && st->half < limit) limit = st->half;
        if (syntax && limit - pos > 32 - (pos & 31)) limit = pos + (32 - (pos & 31));
        int64_t *counts = roles + (pos < st->half ? 0 : 6);
        uint64_t window = st->syntax_cur;
        int switches = 0;
        for (; limit - pos >= 4; pos += 4, d += 4) {
            uint8_t b0 = d[0], b1 = d[1], b2 = d[2], b3 = d[3];
            int r0 = lut[b0], r1 = lut[b1], r2 = lut[b2], r3 = lut[b3];
            freq[b0]++;
            freq[b1]++;
            freq[b2]++;
            freq[b3]++;
#ifdef RAGEL_RAW_NEON
            if (!skip_mask) {
                mask[0][b0 >> 6] |= UINT64_C(1) << (b0 & 63);
                mask[1][b1 >> 6] |= UINT64_C(1) << (b1 & 63);
                mask[2][b2 >> 6] |= UINT64_C(1) << (b2 & 63);
                mask[3][b3 >> 6] |= UINT64_C(1) << (b3 & 63);
            }
#else
            mask[b0 >> 6] |= UINT64_C(1) << (b0 & 63);
            mask[b1 >> 6] |= UINT64_C(1) << (b1 & 63);
            mask[b2 >> 6] |= UINT64_C(1) << (b2 & 63);
            mask[b3 >> 6] |= UINT64_C(1) << (b3 & 63);
#endif
            if (syntax) {
                window += ragel_syntax_lut[b0] + ragel_syntax_lut[b1] +
                          ragel_syntax_lut[b2] + ragel_syntax_lut[b3];
            }
            if (RAGEL_LIKELY(pr >= 0)) {
                roles[12 + pr * 6 + r0]++;
                switches += pr != r0;
            }
            if (!((r1 ^ r0) | (r2 ^ r1) | (r3 ^ r2))) {
                counts[r0] += 4;
                roles[12 + r0 * 7] += 3;
            } else {
                counts[r0]++;
                counts[r1]++;
                counts[r2]++;
                counts[r3]++;
                roles[12 + r0 * 6 + r1]++;
                roles[12 + r1 * 6 + r2]++;
                roles[12 + r2 * 6 + r3]++;
                switches += (r1 != r0) + (r2 != r1) + (r3 != r2);
            }
            pr = r3;
        }
        for (; pos < limit; ++pos) {
            uint8_t b = *d++;
            int role = lut[b];
            freq[b]++;
#ifdef RAGEL_RAW_NEON
            if (!skip_mask) mask[0][b >> 6] |= UINT64_C(1) << (b & 63);
#else
            mask[b >> 6] |= UINT64_C(1) << (b & 63);
#endif
            counts[role]++;
            if (RAGEL_LIKELY(pr >= 0)) {
                roles[12 + pr * 6 + role]++;
                switches += pr != role;
            }
            pr = role;
            if (syntax) window += ragel_syntax_lut[b];
        }
        st->token_switches += switches;
        if (syntax) {
            st->syntax_cur = window;
            if (!(pos & 31)) {
                ragel_syntax_commit(st, pos, window);
                st->syntax_cur = 0;
            }
        }
    }
#ifdef RAGEL_RAW_NEON
    if (!skip_mask) {
        for (int j = 0; j < 4; ++j)
            st->raw_byte_mask[j] |= mask[0][j] | mask[1][j] | mask[2][j] | mask[3][j];
    }
#else
    for (int j = 0; j < 4; ++j) st->raw_byte_mask[j] |= mask[j];
#endif
    st->prev_role = pr;
}

// Out-of-line triage histogram path (no role alphabet or syntax window)
// so its 3 KiB multi-bank scratch array never inflates ragel_morph_chunk's stack frame.
static RAGEL_NOINLINE void ragel_morph_triage(
    ragel_c_scan_state *restrict st, uint32_t *restrict freq,
    const uint8_t *restrict d, unsigned full
) {
    if (full >= 1024) {
        uint32_t f1[256] = {0}, f2[256] = {0}, f3[256] = {0};
        unsigned j = 0;
        for (; j + 4 <= full; j += 4) {
            freq[d[j]]++;
            f1[d[j + 1]]++;
            f2[d[j + 2]]++;
            f3[d[j + 3]]++;
        }
        for (; j < full; ++j) freq[d[j]]++;
        for (int w = 0; w < 4; ++w) {
            uint64_t m = st->raw_byte_mask[w];
            int base = w * 64;
            for (int k = 0; k < 64; ++k) {
                uint32_t tot = freq[base + k] + f1[base + k] + f2[base + k] + f3[base + k];
                freq[base + k] = tot;
                if (tot != 0) m |= UINT64_C(1) << k;
            }
            st->raw_byte_mask[w] = m;
        }
    } else {
        uint64_t mask[4][4] = {{0}};
        unsigned j = 0;
        for (; j + 4 <= full; j += 4) {
            uint8_t b0 = d[j], b1 = d[j + 1], b2 = d[j + 2], b3 = d[j + 3];
            freq[b0]++;
            freq[b1]++;
            freq[b2]++;
            freq[b3]++;
            mask[0][b0 >> 6] |= UINT64_C(1) << (b0 & 63);
            mask[1][b1 >> 6] |= UINT64_C(1) << (b1 & 63);
            mask[2][b2 >> 6] |= UINT64_C(1) << (b2 & 63);
            mask[3][b3 >> 6] |= UINT64_C(1) << (b3 & 63);
        }
        for (; j < full; ++j) {
            uint8_t b = d[j];
            freq[b]++;
            mask[0][b >> 6] |= UINT64_C(1) << (b & 63);
        }
        for (int w = 0; w < 4; ++w)
            st->raw_byte_mask[w] |= mask[0][w] | mask[1][w] | mask[2][w] | mask[3][w];
    }
}

#ifdef RAGEL_RAW_AVX2
RAW_AVX
#endif
static RAGEL_NOINLINE void ragel_morph_chunk(
    const ragel_c_prog *p, ragel_c_scan_state *st, uint32_t *freq,
    int64_t *roles, const uint8_t *lut, const uint8_t *d, int32_t pos, unsigned n, int syntax, int fused_sketch
) {
    unsigned full = n & ~(RAGEL_RAW_WIDTH - 1u);
    const int skip_mask = (st->mask_known && pos == 0 && (int32_t)n == st->n);
#ifdef RAGEL_RAW_NEON
    uint8x16_t history = ragel_morph_history(d, pos);
    if (lut && full >= 2 * RAGEL_RAW_WIDTH) {
        // Cap tiles to 4080 bytes (255x16B) so 8-bit NEON adjacency accumulators never overflow.
        for (unsigned at = 0; at < full;) {
            unsigned size = full - at;
            if (size > 4080u) size = 4080u;
            if (!fused_sketch && !syntax) {
                history = ragel_morph_tile_plain(p, st, freq, roles, lut, d + at,
                                                 pos + (int32_t)at, (int32_t)size, history);
            } else {
                history = ragel_morph_tile(p, st, freq, roles, lut, d + at,
                                           pos + (int32_t)at, (int32_t)size, syntax, history, fused_sketch);
            }
            at += size;
        }
        if (!skip_mask) {
            ragel_morph_occupancy(st, freq, pos);
        }
    } else
#endif
    if (full) {
#ifdef RAGEL_RAW_NEON
        for (unsigned at = 0; at < full; at += RAGEL_RAW_WIDTH) {
            uint8x16_t b = vld1q_u8(d + at);
            ragel_morph_vector(p, st, d + at, pos + (int32_t)at, b, history);
            history = b;
#if defined(__aarch64__) && defined(__AARCH64EL__)
            if (fused_sketch) {
                int32_t bins[4][12];
                memset(bins, 0, sizeof bins);
                uint8x16_t upper = vcltq_u8(vsubq_u8(b, vdupq_n_u8('A')), vdupq_n_u8(26));
                uint8x16_t folded = vorrq_u8(b, vandq_u8(upper, vdupq_n_u8(32)));
                uint32x4_t g = vreinterpretq_u32_u8(vrev32q_u8(folded));
                uint64_t last = st->sketch.g3;
                if (st->sketch.cnt < 3) {
                    for (int k = 0; k < 4; k++) sketch_byte(&st->sketch, d[at + (unsigned)k]);
                    last = st->sketch.g3;
                } else {
                    last = sketch_group4(bins, last, vgetq_lane_u32(g, 0));
                    st->sketch.cnt += 4;
                }
                last = sketch_group4(bins, last, vgetq_lane_u32(g, 1));
                last = sketch_group4(bins, last, vgetq_lane_u32(g, 2));
                last = sketch_group4(bins, last, vgetq_lane_u32(g, 3));
                st->sketch.cnt += 12;
                st->sketch.g3 = last & 0xffffffu;
                for (int k = 0; k < 12; k++) {
                    st->sketch.acc[k] += (float)(bins[0][k] + bins[1][k] + bins[2][k] + bins[3][k]) * 0.25f;
                }
            }
#endif
        }
#else
        // Only the adjacency loads need a padded left boundary.
        // A callback at offset 1 or 2 still owns its previous bytes.
        unsigned at = 0;
        if (pos < 3) {
            uint8_t first[3 + RAGEL_RAW_WIDTH] = {0};
            if (pos >= 1) first[2] = d[-1];
            if (pos >= 2) first[1] = d[-2];
            memcpy(first + 3, d, RAGEL_RAW_WIDTH);
            ragel_morph_events(p, st, first + 3, pos);
            at = RAGEL_RAW_WIDTH;
        }
        for (; at < full; at += RAGEL_RAW_WIDTH)
            ragel_morph_events(p, st, d + at, pos + (int32_t)at);
#endif
        if (lut) {
            ragel_morph_bins(st, freq, roles, lut, d, pos, (int32_t)full, syntax, skip_mask);
        } else {
            ragel_morph_triage(st, freq, d, full);
        }
    }
    if (full != n) {
        uint32_t prev = 0x04020100u;
#ifdef RAGEL_RAW_NEON
        if (pos + (int32_t)full >= 3) prev = (prev << 9) | history[13];
        if (pos + (int32_t)full >= 2) prev = (prev << 9) | history[14];
        if (pos + (int32_t)full >= 1) prev = (prev << 9) | history[15];
#else
        for (int j = 3; j; --j) {
            if (pos + (int32_t)full >= j)
                prev = (prev << 9) | d[(int32_t)full - j];
        }
#endif
        if (RAGEL_LIKELY(lut != NULL && !syntax)) {
            if (fused_sketch) {
                for (unsigned j = full; j < n; ++j) {
                    uint8_t b = d[j];
                    prev = ragel_observe_byte(st, b, pos + (int32_t)j, prev, freq, lut, roles, 1, 1, 0, 0);
                    sketch_byte(&st->sketch, b);
                }
            } else {
                const uint64_t ws_m0 = (UINT64_C(1) << ' ') | (UINT64_C(0x1f) << 9);
                const uint64_t qb_m0 = (UINT64_C(1) << '(') | (UINT64_C(1) << ')') |
                                       (UINT64_C(1) << '\'') | (UINT64_C(1) << '"');
                const uint64_t qb_m1 = (UINT64_C(1) << ('[' - 64)) | (UINT64_C(1) << (']' - 64)) |
                                       (UINT64_C(1) << ('{' - 64)) | (UINT64_C(1) << ('}' - 64)) |
                                       (UINT64_C(1) << ('`' - 64));
                const int no_ws = (st->mask_known != 0u) && ((st->raw_byte_mask[0] & ws_m0) == 0u);
                const int no_qb = (st->mask_known != 0u) &&
                                  (((st->raw_byte_mask[0] & qb_m0) | (st->raw_byte_mask[1] & qb_m1)) == 0u);
                const int no_high = (st->mask_known != 0u) &&
                                    ((st->raw_byte_mask[2] | st->raw_byte_mask[3]) == 0u) &&
                                    (st->utf8_state == 0u);
                int32_t pr = st->prev_role;
                int32_t switches = 0, rep = 0, per = 0, a_adj = 0, c_flips = 0;
                uint8_t p_case = st->prev_case;
                const int32_t half = st->half;
                if (no_ws && no_qb && no_high) {
                    st->ws_run = 0;
                    if (st->line_state == 1) st->indented_lines++;
                    st->line_state = 2;
                    if (RAGEL_UNLIKELY(st->first_non_ws < 0)) {
                        st->first_non_ws = pos + (int32_t)full;
                        st->first_byte = d[full];
                    } else if (RAGEL_UNLIKELY((st->blanks_seen | st->nl_seen) != 0)) {
                        st->blanks_committed += st->blanks_seen;
                        st->nl_committed += st->nl_seen;
                        st->blanks_seen = 0;
                        st->nl_seen = 0;
                    }
                    st->last_non_ws = pos + (int32_t)n - 1;
                    st->last_byte = d[n - 1];
                    for (unsigned j = full; j < n; ++j) {
                        uint8_t b = d[j];
                        int32_t at = pos + (int32_t)j;
                        freq[b]++;
                        int role = (int)lut[b];
                        roles[(at < half ? 0 : 6) + role]++;
                        if (RAGEL_LIKELY(pr >= 0)) {
                            roles[12 + pr * 6 + role]++;
                            switches += (role != pr);
                        }
                        pr = role;
                        rep += ((prev & 511u) == b);
                        per += ((((prev >> 18) & 511u) == b) |
                                ((((prev >> 9) & 511u) == b) & ((b | 1u) == '/')));
                        prev = (prev << 9) | b;
                        uint8_t mb = ragel_morph_lut[b];
                        int pair = (int)mb * (int)p_case;
                        a_adj += (pair != 0);
                        c_flips += (pair == 2);
                        p_case = mb;
                    }
                } else {
                    for (unsigned j = full; j < n; ++j) {
                        uint8_t b = d[j];
                        int32_t at = pos + (int32_t)j;
                        if (RAGEL_UNLIKELY(ragel_trim_ws_lut[b])) {
                            int32_t run = ++st->ws_run;
                            if (run > st->max_ws_run) st->max_ws_run = run;
                            if (b == '\n') st->line_state = 0;
                            else if ((b == ' ' || b == '\t') && st->line_state == 0) st->line_state = 1;
                            if (st->first_non_ws >= 0) {
                                if (b == ' ') st->blanks_seen++;
                                else if (b == '\n') st->nl_seen++;
                            }
                        } else {
                            st->ws_run = 0;
                            if (st->line_state == 1) st->indented_lines++;
                            st->line_state = 2;
                            if (RAGEL_UNLIKELY(st->first_non_ws < 0)) {
                                st->first_non_ws = at;
                                st->first_byte = b;
                            } else if (RAGEL_UNLIKELY((st->blanks_seen | st->nl_seen) != 0)) {
                                st->blanks_committed += st->blanks_seen;
                                st->nl_committed += st->nl_seen;
                                st->blanks_seen = 0;
                                st->nl_seen = 0;
                            }
                            st->last_non_ws = at;
                            st->last_byte = b;
                        }
                        freq[b]++;
                        if (!skip_mask) {
                            st->raw_byte_mask[b >> 6] |= UINT64_C(1) << (b & 63);
                        }
                        int role = (int)lut[b];
                        roles[(at < half ? 0 : 6) + role]++;
                        if (RAGEL_LIKELY(pr >= 0)) {
                            roles[12 + pr * 6 + role]++;
                            switches += (role != pr);
                        }
                        pr = role;
                        rep += ((prev & 511u) == b);
                        per += ((((prev >> 18) & 511u) == b) |
                                ((((prev >> 9) & 511u) == b) & ((b | 1u) == '/')));
                        prev = (prev << 9) | b;
                        if (!no_high && RAGEL_UNLIKELY(b >= 0x80u || st->utf8_state != 0u)) {
                            if (b >= 0x80u) {
                                int32_t run = at - st->ascii_start;
                                if (run > st->longest_ascii) st->longest_ascii = run;
                                st->ascii_start = at + 1;
                            }
                            if (st->utf8_state != 12u) {
                                st->utf8_state = ragel_utf8_trans[st->utf8_state + ragel_utf8_class[b]];
                            }
                        }
                        uint8_t mb = ragel_morph_lut[b];
                        if (no_qb || RAGEL_LIKELY(mb <= 2u)) {
                            int pair = (int)mb * (int)p_case;
                            a_adj += (pair != 0);
                            c_flips += (pair == 2);
                            p_case = mb;
                        } else {
                            ragel_morph_bracket_quote(st, mb, b);
                            p_case = 0u;
                        }
                    }
                }
                st->prev_role = pr;
                st->token_switches += switches;
                st->repeat_adj += rep;
                st->periodic_adj += per;
                st->alpha_adj += a_adj;
                st->case_flips += c_flips;
                st->prev_case = p_case;
            }
        } else {
            for (unsigned j = full; j < n; ++j) {
                uint8_t b = d[j];
                prev = ragel_observe_byte(st, b, pos + (int32_t)j, prev, freq, lut, roles, 1, lut != NULL, 0, syntax);
                if (fused_sketch) sketch_byte(&st->sketch, b);
            }
        }
    }
}
#endif
