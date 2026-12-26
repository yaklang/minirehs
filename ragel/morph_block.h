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
        if (st->first_non_ws >= 0) {
            if (b == ' ') st->blanks_seen++;
            else if (b == '\n') st->nl_seen++;
        }
    } else {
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
            uint64_t w = st->syntax_prev + st->syntax_cur;
            if (i >= 63 && (st->syntax_end == 0 || (w >> 56) > (st->syntax_best >> 56))) {
                st->syntax_best = w;
                st->syntax_end = i + 1;
            }
            st->syntax_prev = st->syntax_cur;
            st->syntax_cur = 0;
        }
    }
    return history;
}

#ifdef RAGEL_BLOCK_STATS

#ifdef RAGEL_RAW_NEON
static RAGEL_NOINLINE int ragel_morph_utf8_common(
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

// The previous three bytes precede d in the same bounded scratch array.
// Ignore their padding at the start of a stream. No load crosses either
// end of the array, including on the final full vector.
#ifdef RAGEL_RAW_AVX2
static inline RAW_AVX uint32_t ragel_range_mask(__m256i v, int first, int n) {
    // Subtraction modulo 256 followed by a sign bias implements an
    // unsigned half-open range with a single signed byte comparison.
    __m256i d = _mm256_sub_epi8(v, _mm256_set1_epi8((char)(first - 128)));
    return (uint32_t)_mm256_movemask_epi8(_mm256_cmpgt_epi8(_mm256_set1_epi8((char)(n - 128)), d));
}
RAW_AVX
#endif
static inline void ragel_morph_events(
    const ragel_c_prog *p, ragel_c_scan_state *st, const uint8_t *d, int32_t pos
) {
    enum { width = RAGEL_RAW_WIDTH };
#ifdef RAGEL_RAW_NEON
    const uint8x16_t b = vld1q_u8(d);
    uint8x16_t low = vandq_u8(b, vdupq_n_u8(15));
    uint8x16_t high = vqtbl1q_u8(vld1q_u8(raw_high), vshrq_n_u8(b, 4));
    uint32_t special = raw_bits_pair(vtstq_u8(vqtbl1q_u8(vld1q_u8(p->raw_qb), low), high),
                                      vcltq_s8(vreinterpretq_s8_u8(b), vdupq_n_s8(0)));
    uint32_t qb = (uint16_t)special;
    uint32_t high_bytes = special >> 16;

    // The three prefix bytes are valid look-behind except at the
    // start of a field. Keep adjacency masks in vector registers.
    uint8x16_t last = vld1q_u8(d - 1);
    uint8x16_t repeat = vceqq_u8(b, last);
    uint8x16_t dot_slash = vceqq_u8(vorrq_u8(b, vdupq_n_u8(1)), vdupq_n_u8('/'));
    uint8x16_t r2 = vandq_u8(vceqq_u8(b, vld1q_u8(d - 2)), dot_slash);
    uint8x16_t r3 = vceqq_u8(b, vld1q_u8(d - 3));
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
        raw_observe(st, d, pos, ws, spaces, nl, 0, UINT32_MAX >> (32 - width));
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

static RAGEL_NOINLINE void ragel_morph_packed(ragel_c_scan_state *restrict st,
    uint32_t *restrict freq, int64_t *restrict roles, const uint8_t *restrict lut,
    const uint8_t *restrict d, int32_t pos, int32_t n, int syntax
) {
    int pr = st->prev_role;
    int32_t end = pos + n;
    // Six ten-bit lanes fit in a word. For this path n < 1024,
    // so even a constant byte cannot carry into a neighboring lane.
    // A separate row set per unrolled lane breaks repeated-role chains.
    uint64_t edges[4][7] = {{0}}, halves[2] = {0};
    int adjacent = n - (pr < 0);
    while (pos < end) {
        int32_t limit = end;
        if (pos < st->half && st->half < limit) limit = st->half;
        if (syntax && limit - pos > 32 - (pos & 31)) limit = pos + (32 - (pos & 31));
        uint64_t counts = 0;
        unsigned side = (pos >= st->half);
        uint64_t window = st->syntax_cur;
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
            uint64_t u0 = UINT64_C(1) << (r0 * 10);
            uint64_t u1 = UINT64_C(1) << (r1 * 10);
            uint64_t u2 = UINT64_C(1) << (r2 * 10);
            uint64_t u3 = UINT64_C(1) << (r3 * 10);
            counts += u0 + u1 + u2 + u3;
            edges[0][pr + 1] += u0;
            edges[1][r0 + 1] += u1;
            edges[2][r1 + 1] += u2;
            edges[3][r2 + 1] += u3;
            pr = r3;
        }
        for (; pos < limit; ++pos) {
            uint8_t b = *d++;
            int role = lut[b];
            freq[b]++;
            uint64_t u = UINT64_C(1) << (role * 10);
            counts += u;
            edges[0][pr + 1] += u;
            pr = role;
            if (syntax) window += ragel_syntax_lut[b];
        }
        halves[side] += counts;
        if (syntax) {
            st->syntax_cur = window;
            if (!(pos & 31)) {
                uint64_t w = st->syntax_prev + window;
                if (pos >= 64 && (st->syntax_end == 0 || (w >> 56) > (st->syntax_best >> 56))) {
                    st->syntax_best = w;
                    st->syntax_end = pos;
                }
                st->syntax_prev = window;
                st->syntax_cur = 0;
            }
        }
    }

    // Row zero receives the first byte if there is no predecessor.
    // Every real adjacency except the diagonal is a token switch.
    for (int r = 0; r < 6; r++) {
        uint64_t row = edges[0][r + 1] + edges[1][r + 1] +
                       edges[2][r + 1] + edges[3][r + 1];
        for (int c = 0; c < 6; c++)
            roles[12 + r * 6 + c] += (int64_t)((row >> (c * 10)) & 1023);
        adjacent -= (int)((row >> (r * 10)) & 1023);
        roles[r] += (int64_t)((halves[0] >> (r * 10)) & 1023);
        roles[6 + r] += (int64_t)((halves[1] >> (r * 10)) & 1023);
    }
    st->token_switches += adjacent;
    st->prev_role = pr;
}
#endif

// Keep caller-supplied role alphabets, half-boundaries and the original
// packed syntax-window addition order, even for a mid-window resumption.
static inline void ragel_morph_bins(ragel_c_scan_state *restrict st,
    uint32_t *restrict freq, int64_t *restrict roles, const uint8_t *restrict lut,
    const uint8_t *restrict d, int32_t pos, int32_t n, int syntax
) {
    int pr = st->prev_role;
    int32_t end = pos + n;
#ifdef RAGEL_RAW_NEON
    // One vector is cheaper to update directly. From two vectors on,
    // share packed counters across the entire committed span.
    if (n >= 2 * RAGEL_RAW_WIDTH) {
        int32_t start = pos;
        while (n > 0) {
            int size = n < 1024 ? n : 1008;
            ragel_morph_packed(st, freq, roles, lut, d, pos, size, syntax);
            n -= size;
            pos += size;
            d += size;
        }
        ragel_morph_occupancy(st, freq, start);
        return;
    }
#else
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
                    uint64_t w = st->syntax_prev + window;
                    if (pos >= 64 && (st->syntax_end == 0 || (w >> 56) > (st->syntax_best >> 56))) {
                        st->syntax_best = w;
                        st->syntax_end = pos;
                    }
                    st->syntax_prev = window;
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
            mask[0][b0 >> 6] |= UINT64_C(1) << (b0 & 63);
            mask[1][b1 >> 6] |= UINT64_C(1) << (b1 & 63);
            mask[2][b2 >> 6] |= UINT64_C(1) << (b2 & 63);
            mask[3][b3 >> 6] |= UINT64_C(1) << (b3 & 63);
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
            mask[0][b >> 6] |= UINT64_C(1) << (b & 63);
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
                uint64_t w = st->syntax_prev + window;
                if (pos >= 64 && (st->syntax_end == 0 || (w >> 56) > (st->syntax_best >> 56))) {
                    st->syntax_best = w;
                    st->syntax_end = pos;
                }
                st->syntax_prev = window;
                st->syntax_cur = 0;
            }
        }
    }
#ifdef RAGEL_RAW_NEON
    for (int j = 0; j < 4; ++j)
        st->raw_byte_mask[j] |= mask[0][j] | mask[1][j] | mask[2][j] | mask[3][j];
#else
    for (int j = 0; j < 4; ++j) st->raw_byte_mask[j] |= mask[j];
#endif
    st->prev_role = pr;
}

#ifdef RAGEL_RAW_AVX2
RAW_AVX
#endif
static RAGEL_NOINLINE void ragel_morph_chunk(
    const ragel_c_prog *p, ragel_c_scan_state *st, uint32_t *freq,
    int64_t *roles, const uint8_t *lut, const uint8_t *d, int32_t pos, unsigned n, int syntax
) {
    unsigned full = n & ~(RAGEL_RAW_WIDTH - 1u);
    if (full) {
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
        if (lut) {
            ragel_morph_bins(st, freq, roles, lut, d, pos, (int32_t)full, syntax);
        } else {
            // Triage has no role alphabet or syntax window.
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
    }
    if (full != n) {
        uint32_t history = 0x04020100u;
        for (int j = 3; j; --j) {
            if (pos + (int32_t)full >= j)
                history = (history << 9) | d[(int32_t)full - j];
        }
        for (unsigned j = full; j < n; ++j)
            history = ragel_observe_byte(st, d[j], pos + (int32_t)j, history, freq, lut, roles, 1, lut != NULL, 0, syntax);
    }
}
#endif
