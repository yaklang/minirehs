#include "stream_fast.h"
#include "raw_block.h"
#include <stdlib.h>
#include <string.h>

static const uint8_t ragel_utf8_class[256] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    8, 8, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    10, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 3, 3, 11, 6, 6, 6, 5, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
};

static const uint8_t ragel_utf8_trans[108] = {
    0, 12, 24, 36, 60, 96, 84, 12, 12, 12, 48, 72,
    12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
    12, 0, 12, 12, 12, 12, 12, 0, 12, 0, 12, 12,
    12, 24, 12, 12, 12, 12, 12, 24, 12, 24, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 24, 12, 12, 12, 12,
    12, 24, 12, 12, 12, 12, 12, 12, 12, 24, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12,
    12, 36, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12,
    12, 36, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
};

static double ragel_win24_log2_24 = 4.58496250072115608138;
static double ragel_win24_clog2c[25] = {
    0.0,
    0.0,
    2.0,
    4.75488750216346824414,
    8.0,
    11.60964047443681173935,
    15.50977500432693648828,
    19.65148445440322814149,
    24.0,
    28.52932501298080946485,
    33.21928094887362347870,
    38.05374780501027591383,
    43.01955000865387297656,
    48.10571633583419081457,
    53.30296890880645628298,
    58.60335893412777220780,
    64.0,
    69.48686830125576994382,
    75.05865002596161892970,
    80.71062297719933571476,
    86.43856189774724695741,
    92.23868587219147021048,
    98.10749561002055182766,
    104.04193632037705279479,
    110.03910001730774595312,
};

void ragel_c_set_win24_lut(double log2_24, const double *clog2c25) {
    ragel_win24_log2_24 = log2_24;
    if (clog2c25 != NULL) {
        memcpy(ragel_win24_clog2c, clog2c25, 25 * sizeof(double));
    }
}

static uint8_t ragel_tables_ready = 0;
static uint8_t ragel_lower_lut[256];
#ifdef RAGEL_BLOCK_STATS
// Stage zero is fixed for a field once it forks. Compile each spelling
// into a byte, its *emitted* lead class and monotone side effects. Only
// contextual bytes need a separate dispatch. Keep the source width at
// the call site, since the raw track still consumes each input byte.
enum {
    EMIT_LEAD = 3u << 8, EMIT_TRIPLE = 1u << 10, EMIT_UPPER = 1u << 11,
    EMIT_SPACE = 1u << 12, EMIT_PERCENT = 1u << 13, EMIT_DISPATCH = 1u << 15
};
static uint16_t ragel_emit_lut[2][256];
static uint16_t ragel_pct_hi[256], ragel_pct_lo[256], ragel_pct_action[512];
static uint32_t ragel_entity_pairs[32];

static void ragel_compile_emissions(void) {
    // Both ASCII cases share the low five bits. Aliases only keep
    // extra candidates for the full decoder. Numeric entities use '#'.
#define ADD_ENTITY_PAIR(name, value) \
    ragel_entity_pairs[(name)[1] & 31] |= UINT32_C(1) << ((name)[2] & 31);
    RAGEL_SD_NAMED_ENTITIES(ADD_ENTITY_PAIR)
#undef ADD_ENTITY_PAIR
    for (unsigned b = 0; b < 256; ++b) {
        uint8_t lower = ragel_lower_lut[b];
        unsigned cell = lower | ((unsigned)ragel_sd_lead[lower] << 8);
        if (lower != b) cell |= EMIT_UPPER;
        if (ragel_sd_lead[b] && b != '+') cell |= EMIT_DISPATCH;
        if (b == '%') cell |= EMIT_PERCENT;
        if (b == 0xe2 || b == 0xe5 || b == 0xef) cell |= EMIT_TRIPLE;
        ragel_emit_lut[0][b] = ragel_emit_lut[1][b] = (uint16_t)cell;
    }
    ragel_emit_lut[1]['+'] = EMIT_SPACE | ' ';

    // High and low spellings share an invalid bit. Entries 256..511
    // stay zero. Reuse the decoder's exact predicate for the remaining
    // pairs, including the exclusions for controls and compound forms.
    static const uint8_t hex[] = "0123456789abcdef";
    for (unsigned b = 0; b < 256; ++b) {
        int d = sd_unhex((uint8_t)b);
        ragel_pct_hi[b] = d < 0 ? 256 : d << 4;
        ragel_pct_lo[b] = d < 0 ? 256 : d;
        uint8_t text[3] = {'%', hex[b >> 4], hex[b & 15]};
        uint8_t decoded = ragel_sd_percent_byte(text, 3);
        // An encoded plus stays a plus in either mode.
        if (decoded)
            ragel_pct_action[b] = ragel_emit_lut[0][decoded] & (255u | EMIT_LEAD | EMIT_UPPER);
    }
}

static inline unsigned ragel_pct_lookup(const uint8_t *src) {
    return ragel_pct_action[ragel_pct_hi[src[1]] | ragel_pct_lo[src[2]]];
}

static inline int ragel_entity_possible(const uint8_t *src, int32_t n) {
    return n >= 4 && (src[1] == '#' ||
           (ragel_entity_pairs[src[1] & 31] & (UINT32_C(1) << (src[2] & 31))));
}
#endif
static uint8_t ragel_trim_ws_lut[256];
static uint8_t ragel_morph_lut[256];
static uint8_t ragel_b64_body_lut[256];
static uint8_t ragel_hex_lut[256];
static uint8_t ragel_alpha_lut[256];
static uint8_t ragel_word_lut[256];

static uint64_t ragel_syntax_lut[256];

#ifdef RAGEL_RAW_NEON
// High nibble: longest closed length. Low nibble: its first byte
// in a 16-byte block. The zero entry describes an empty interior.
static uint8_t ragel_b64_runs[1u << 14];

static void ragel_b64_init_runs(void) {
    // Closed interior runs occupy at most the middle 14 positions.
    // Removing the leftmost run leaves a previously summarized mask.
    for (unsigned bits = 1; bits < (1u << 14); bits++) {
        unsigned low = bits & (0u - bits);
        unsigned end = bits + low;
        unsigned other = ragel_b64_runs[bits & end];
        unsigned first = __builtin_ctz(low);
        unsigned len = __builtin_ctz(end) - first;
        ragel_b64_runs[bits] = len >= (other >> 4) ? (uint8_t)((len << 4) | (first + 1)) : (uint8_t)other;
    }
}
#endif

int ragel_c_init_tables(const uint64_t *syntax_table) {
    if (ragel_tables_ready) {
        return 0;
    }
    for (int i = 0; i < 256; i++) {
        uint8_t b = (uint8_t)i;
        ragel_syntax_lut[i] = syntax_table[i];
        ragel_lower_lut[i] = (b >= 'A' && b <= 'Z') ? (uint8_t)(b + ('a' - 'A')) : b;
        ragel_trim_ws_lut[i] = (b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f') ? 1 : 0;
        ragel_morph_lut[i] = 0;
        if (b >= 'a' && b <= 'z') {
            ragel_morph_lut[i] = 1;
            ragel_alpha_lut[i] = 1;
            ragel_word_lut[i] = 1;
        } else if (b >= 'A' && b <= 'Z') {
            ragel_morph_lut[i] = 2;
            ragel_alpha_lut[i] = 1;
            ragel_word_lut[i] = 1;
        } else if (b >= '0' && b <= '9') {
            ragel_word_lut[i] = 1;
        } else if (b == '_') {
            ragel_word_lut[i] = 1;
        }
        if ((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
            ragel_hex_lut[i] = 1;
        }
        if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
            b == '+' || b == '/' || b == '-' || b == '_') {
            ragel_b64_body_lut[i] = 1;
        }
    }
    ragel_morph_lut['('] = 3;
    ragel_morph_lut[')'] = 4;
    ragel_morph_lut['['] = 5;
    ragel_morph_lut[']'] = 6;
    ragel_morph_lut['{'] = 7;
    ragel_morph_lut['}'] = 8;
    ragel_morph_lut['\''] = 9;
    ragel_morph_lut['"'] = 9;
    ragel_morph_lut['`'] = 9;
#ifdef RAGEL_BLOCK_STATS
    ragel_compile_emissions();
#endif
#ifdef RAGEL_RAW_NEON
    ragel_b64_init_runs();
#endif
    ragel_sd_init_classes();
    ragel_tables_ready = 1;
    return 0;
}

static void *ragel_dup_buf(const void *src, size_t nbytes) {
    if (nbytes == 0 || src == NULL) return NULL;
    void *dst = malloc(nbytes);
    if (!dst) return NULL;
    memcpy(dst, src, nbytes);
    return dst;
}

ragel_c_prog *ragel_c_prog_alloc(void) {
    return (ragel_c_prog *)calloc(1, sizeof(ragel_c_prog));
}

static void ragel_free_trie(ragel_c_trie *t) {
    free(t->trans);
    free(t->out_start);
    free(t->out_end);
    free(t->out_flat);
}

void ragel_c_prog_free(ragel_c_prog *p) {
    if (!p) return;
    free(p->ac_trans16);
    free(p->ac_trans_hi16);
    free(p->ac_trans32);
    free(p->ac_out_start);
    free(p->ac_out_end);
    free(p->ac_plan);
    free(p->ac_out_flat);
    free(p->pure_binds);
    free(p->guards);
    free(p->flag_pool);
    free(p->slot_pool);
    free(p->mask_pool);
    free(p->raw_bytes_pool);
    free(p->init_words_pool);
    free(p->chains);
    free(p->entry_pool);
    free(p->adv_pool);
    free(p->starter_flat);
    free(p->starter_probe);
    if (p->glushkovs) {
        for (uint32_t i = 0; i < p->glushkovs_len; i++) {
            free(p->glushkovs[i].reach_flat);
            free(p->glushkovs[i].exc_flw);
            free(p->glushkovs[i].cond_first);
            free(p->glushkovs[i].cond_follow_start);
            free(p->glushkovs[i].cond_follow_end);
            free(p->glushkovs[i].cond_follow_flat);
            free(p->glushkovs[i].cond_accept);
        }
        free(p->glushkovs);
    }
    ragel_free_trie(&p->raw_soi);
    ragel_free_trie(&p->trim_soi);
    ragel_free_trie(&p->sol_strict);
    ragel_free_trie(&p->sol_indent);
    for (int i = 0; i < p->num_prods && i < RAGEL_MAX_PRODS; i++) {
        free(p->prods[i].trans);
        free(p->prods[i].trans2);
        free(p->prods[i].eff_table);
        free(p->prods[i].effects);
        free(p->prods[i].eof_start);
        free(p->prods[i].eof_end);
    }
    for (int i = 0; i < RAGEL_MAX_PRODS; i++) {
        free(p->s_dfas[i].trans);
        free(p->s_dfas[i].trans2);
        free(p->s_dfas[i].eff_table);
        free(p->s_dfas[i].effects);
        free(p->s_dfas[i].eof_start);
        free(p->s_dfas[i].eof_end);
    }
    free(p->ac_class_pair_col);
    free(p->plain_pred2);
    free(p->ac_hot2);
    free(p->morph_prog.vocab_tab);
    free(p->morph_prog.steps);
    free(p->morph_prog.vocab_start_lo);
    free(p->morph_prog.vocab_start_hi);
    free(p->morph_prog.start_pool);
    free(p);
}

static int ragel_ac_valid_shape(uint16_t stride, const uint8_t *alpha_map, uint32_t len) {
    if (!alpha_map || !stride || stride > 256 || !len || len % stride) return 0;
    for (unsigned b = 0; b < 256; ++b) {
        if (alpha_map[b] >= stride) return 0;
    }
    return 1;
}

int ragel_c_prog_set_ac16(ragel_c_prog *p, uint16_t stride, const uint8_t *alpha_map, const uint16_t *trans, uint32_t trans_len) {
    if (!p || !trans || !ragel_ac_valid_shape(stride, alpha_map, trans_len)) return -1;
#if RAGEL_RAW_WIDTH
    // Pair compilation reads at most two transitions from the root.
    for (unsigned x = 0; x < 128; ++x) {
        if ((trans[alpha_map[x]] & 0x7fffu) >= trans_len / stride) return -1;
    }
#endif
    uint32_t n_states = trans_len / stride;
    uint16_t max_ascii = 0;
    for (unsigned x = 0; x < 128; ++x) {
        if (alpha_map[x] > max_ascii) max_ascii = alpha_map[x];
    }
    uint16_t a_stride = (uint16_t)(max_ascii + 1);
    int split_ok = a_stride < stride;
    if (split_ok) {
        for (unsigned x = 128; x < 256; ++x) {
            if (alpha_map[x] != 0 && alpha_map[x] < a_stride) {
                split_ok = 0;
                break;
            }
        }
    }
    uint16_t *cp = NULL;
    uint16_t *hi = NULL;
    if (split_ok) {
        uint16_t h_stride = (uint16_t)(stride - a_stride);
        cp = (uint16_t *)malloc((size_t)n_states * a_stride * sizeof(uint16_t));
        hi = (uint16_t *)malloc((size_t)n_states * h_stride * sizeof(uint16_t));
        if (!cp || !hi) {
            free(cp);
            free(hi);
            return -1;
        }
        for (uint32_t s = 0; s < n_states; ++s) {
            const uint16_t *src = trans + (size_t)s * stride;
            memcpy(cp + (size_t)s * a_stride, src, (size_t)a_stride * sizeof(uint16_t));
            memcpy(hi + (size_t)s * h_stride, src + a_stride, (size_t)h_stride * sizeof(uint16_t));
        }
        p->ac_ascii_stride = a_stride;
        p->ac_hi_stride = h_stride;
        p->ac_trans_hi16 = hi;
    } else {
        cp = (uint16_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint16_t));
        if (!cp) return -1;
        p->ac_ascii_stride = stride;
        p->ac_hi_stride = 0;
        p->ac_trans_hi16 = NULL;
    }
    p->ac_use32 = 0;
    p->ac_stride = stride;
    memcpy(p->ac_alpha_map, alpha_map, 256);
    p->ac_trans16 = cp;
    p->ac16_cells = trans_len;
#if RAGEL_RAW_WIDTH
    raw_compile_pairs(p);
    for (uint32_t x = 0; x < 128; ++x) {
        if (cp[alpha_map[x]]) p->raw_starts[x&15] |= 1u << (x >> 4);
        if (ragel_morph_lut[x] >= 3) p->raw_qb[x&15] |= 1u << (x >> 4);
    }
#endif
    return 0;
}

int ragel_c_prog_set_ac32(ragel_c_prog *p, uint16_t stride, const uint8_t *alpha_map, const uint32_t *trans, uint32_t trans_len) {
    if (!p || !trans || !ragel_ac_valid_shape(stride, alpha_map, trans_len)) return -1;
    uint32_t *cp = (uint32_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint32_t));
    if (!cp) return -1;
    p->ac_use32 = 1;
    p->ac_stride = stride;
    memcpy(p->ac_alpha_map, alpha_map, 256);
    p->ac_trans32 = cp;
    return 0;
}

// Bit 15 marks a direct flag (5 bits of length and 10 of ID).
// With bit 15 clear, bit 14 marks a unit counter (5 bits of length,
// 7 of ID and an optional start guard) or a local group of leaf
// bindings. With both clear, bit 13 marks a runner's first-byte
// range. Ordinary plans encode purity and a runner bound.
enum {
    AC_DIRECT_FLAG = 1u << 15, AC_FLAG_BITS = 10, AC_FLAG_MASK = (1u << AC_FLAG_BITS) - 1u,
    AC_LOCAL_BIND = 1u << 14, AC_SLOT_BITS = 7, AC_SLOT_MASK = (1u << AC_SLOT_BITS) - 1u,
    AC_LOCAL_MASK = AC_DIRECT_FLAG | AC_LOCAL_BIND,
    AC_LOCAL_GROUP = AC_LOCAL_BIND | (1u << 13), AC_COUNT_UNGUARDED = 1u << 12,
    AC_GROUP_KIND_MASK = AC_DIRECT_FLAG | AC_LOCAL_GROUP,
    AC_GROUP_TRIM = 1u << 12,
    AC_GROUP_RDFA = 1u << 11,
    AC_GROUP_HAS_LEAF = 1u << 10,
    AC_LITERAL_LEN_MASK = (1u << 5) - 1u,
    AC_PREFIX_RANGE = 1u << 13, AC_RANGE_BITS = 6, AC_RANGE_MASK = (1u << AC_RANGE_BITS) - 1u
};

// A singleton, unconditional spawn can sometimes die on the very next
// byte. Bound that set using the same chain and reach masks as a one-word
// runner. A hole in the interval merely falls back to the normal step.
static uint16_t ragel_first_range(const ragel_c_glushkov *g, uint64_t init) {
    if (g->has_zw || g->nword != 1 || !g->reach_flat || (init & g->exc_mask[0])) return 0;
    uint64_t target = (init << 1) & g->chain_tgt[0];
    unsigned lo = 256, hi = 0;
    for (unsigned b = 0; b < 256; ++b) {
        if (!(g->reach_flat[b] & target)) continue;
        if (lo == 256) lo = b;
        hi = b;
    }
    if (lo >= 128 || hi - lo > AC_RANGE_MASK) return 0;
    return AC_PREFIX_RANGE | (lo << AC_RANGE_BITS) | (hi - lo);
}

// A suffix group is indivisible. Flags, counters and categories are
// local to the track. Evaluate the ordered group before product effects.
// Neither chain storage nor changes to scanner control are allowed.
// Trim-suffix entries (no-ops when followed by non-trim bytes) and
// restart-DFA entries (no-ops when guarded out or immediately dead on the
// next byte) are classified into AC_GROUP_* sub-bits for ragel_prefix_effects.
static int ragel_local_leaf(const ragel_c_ac_out *out,
                            const ragel_c_pure_bind *binds, uint32_t binds_len,
                            const ragel_c_guard *guards, uint32_t guards_len,
                            uint16_t *group_bits) {
    if (out->kind == RAGEL_AC_TRIM_SUFFIX) {
        *group_bits |= AC_GROUP_TRIM;
        return 1;
    }
    if (out->kind == RAGEL_AC_YIELD) {
        if (out->bind_start >= out->bind_end || out->bind_end > binds_len) return 0;
        for (uint32_t j = out->bind_start; j < out->bind_end; ++j) {
            const ragel_c_pure_bind *b = &binds[j];
            if (b->adv_start != b->adv_end || b->ent_start != b->ent_end ||
                b->g_op || b->capture_end || b->mutates_fence ||
                b->can_complete_chain || b->guard_end > guards_len) return 0;
            if (b->has_action) {
                if (!b->restart_dfa || b->restart_dfa > RAGEL_MAX_PRODS) return 0;
                for (uint32_t g = b->guard_start; g < b->guard_end; ++g) {
                    unsigned kind = guards[g].kind;
                    if (kind == RAGEL_GUARD_OFFSET_BELOW_REG ||
                        kind == RAGEL_GUARD_FLAG_CLEAR ||
                        kind == RAGEL_GUARD_CHAIN_UNFENCED_HIT ||
                        kind > RAGEL_GUARD_TAG_ATTRIBUTE) return 0;
                }
                *group_bits |= AC_GROUP_RDFA;
            } else {
                if (b->restart_dfa) return 0;
                for (uint32_t g = b->guard_start; g < b->guard_end; ++g) {
                    unsigned kind = guards[g].kind;
                    if (kind == RAGEL_GUARD_CHAIN_UNFENCED_HIT || kind > RAGEL_GUARD_TAG_ATTRIBUTE) return 0;
                }
                *group_bits |= AC_GROUP_HAS_LEAF;
            }
        }
        return 1;
    }
    if (out->kind != RAGEL_AC_PURE_LEAF || out->bind_end > binds_len) return 0;
    for (uint32_t j = out->bind_start; j < out->bind_end; ++j) {
        const ragel_c_pure_bind *b = &binds[j];
        if (b->adv_start != b->adv_end || b->ent_start != b->ent_end ||
            b->g_op || b->has_action || b->capture_end || b->restart_dfa ||
            b->mutates_fence || b->can_complete_chain || b->guard_end > guards_len) return 0;
        for (uint32_t g = b->guard_start; g < b->guard_end; ++g) {
            unsigned kind = guards[g].kind;
            if (kind == RAGEL_GUARD_CHAIN_UNFENCED_HIT || kind > RAGEL_GUARD_TAG_ATTRIBUTE) return 0;
        }
    }
    *group_bits |= AC_GROUP_HAS_LEAF;
    return 1;
}

int ragel_c_prog_set_ac_outputs(
    ragel_c_prog *p,
    const uint32_t *out_start, const uint32_t *out_end, uint32_t num_states,
    const ragel_c_ac_out *out_flat, uint32_t out_flat_len,
    const ragel_c_pure_bind *binds, uint32_t binds_len,
    const ragel_c_guard *guards, uint32_t guards_len,
    const uint16_t *flags, uint32_t flags_len,
    const ragel_c_slot_delta *slots, uint32_t slots_len,
    const uint64_t *masks, uint32_t masks_len,
    const uint8_t *raw_bytes, uint32_t raw_bytes_len,
    const uint64_t *init_words, uint32_t init_words_len
) {
    if (!p) return -1;
    if (num_states > 0) {
        p->ac_out_start = (uint32_t *)ragel_dup_buf(out_start, (size_t)num_states * sizeof(uint32_t));
        p->ac_out_end = (uint32_t *)ragel_dup_buf(out_end, (size_t)num_states * sizeof(uint32_t));
        p->ac_plan = (uint16_t *)calloc((size_t)num_states, sizeof(*p->ac_plan));
        if (!p->ac_out_start || !p->ac_out_end || !p->ac_plan) return -1;
        p->ac_num_states = num_states;
    }
    if (out_flat_len > 0) {
        p->ac_out_flat = (ragel_c_ac_out *)ragel_dup_buf(out_flat, (size_t)out_flat_len * sizeof(ragel_c_ac_out));
        if (!p->ac_out_flat) return -1;
        p->ac_out_flat_len = out_flat_len;
    }
    for (uint32_t s = 0; s < num_states; s++) {
        uint32_t os = out_start[s];
        uint32_t oe = out_end[s];
        if (os < oe) {
            // Count all possible spawns, including those after a guarded
            // output. Saturate at capacity + 1 so overflow always yields.
            uint8_t pure = 1, spawns = 0;
            int local = 1;
            uint16_t group_bits = 0;
            for (uint32_t oi = os; oi < oe; oi++) {
                if (local) local = ragel_local_leaf(&out_flat[oi], binds, binds_len, guards, guards_len, &group_bits);
                uint8_t k = out_flat[oi].kind;
                if (k == RAGEL_AC_GLUSHKOV && out_flat[oi].can_continue && spawns <= RAGEL_INLINE_RUNNERS)
                    spawns++;
                if (k == RAGEL_AC_PURE_LEAF || k == RAGEL_AC_TRIM_SUFFIX) {
                    continue;
                }
                if (k == RAGEL_AC_GLUSHKOV && p->glushkovs != NULL &&
                    out_flat[oi].g_idx < p->glushkovs_len &&
                    p->glushkovs[out_flat[oi].g_idx].pure_ok) {
                    continue;
                }
                pure = 0;
            }
            // Keep one compact instruction for single flags and counts.
            // Other local groups reuse the original, ordered binding ranges.
            p->ac_plan[s] = local ? (uint16_t)(AC_LOCAL_GROUP | group_bits) : (uint16_t)(pure | (spawns << 1));
            const ragel_c_ac_out *ent = &out_flat[os];
            if (oe == os + 1 && pure && spawns == 1 && ent->kind == RAGEL_AC_GLUSHKOV &&
                !ent->has_pre_class && !ent->case_exact && !ent->lead_zw && !ent->has_cond_accept &&
                !ent->instant_accept && ent->nword == 1 && ent->init_words_off < init_words_len) {
                uint16_t range = ragel_first_range(&p->glushkovs[ent->g_idx], init_words[ent->init_words_off]);
                if (range) p->ac_plan[s] = range;
                continue;
            }
            if (!local || group_bits != AC_GROUP_HAS_LEAF || oe != os + 1 || ent->case_exact ||
                ent->lit_len > AC_LITERAL_LEN_MASK || ent->bind_end != ent->bind_start + 1 ||
                ent->bind_start >= binds_len) continue;
            const ragel_c_pure_bind *pb = &binds[ent->bind_start];
            if (pb->primary_cat) continue; // Retain the ordered category and bigram writes.
            if (pb->flag_start + 1 == pb->flag_end && pb->flag_start < flags_len &&
                pb->slot_start == pb->slot_end && pb->guard_start == pb->guard_end) {
                unsigned flag = flags[pb->flag_start];
                if (flag <= AC_FLAG_MASK && flag < RAGEL_MAX_FLAGS)
                    p->ac_plan[s] = AC_DIRECT_FLAG | (ent->lit_len << AC_FLAG_BITS) | flag;
            } else if (pb->flag_start == pb->flag_end && pb->slot_start + 1 == pb->slot_end &&
                       pb->slot_start < slots_len) {
                const ragel_c_slot_delta *d = &slots[pb->slot_start];
                if (d->slot > AC_SLOT_MASK || d->slot >= RAGEL_MAX_SLOTS || d->delta != 1) continue;
                unsigned count = AC_LOCAL_BIND | (ent->lit_len << AC_SLOT_BITS) | d->slot;
                if (pb->guard_start == pb->guard_end)
                    p->ac_plan[s] = count | AC_COUNT_UNGUARDED;
                else if (pb->guard_start + 1 == pb->guard_end && pb->guard_start < guards_len &&
                         guards[pb->guard_start].kind == RAGEL_GUARD_OFFSET_BELOW_REG)
                    p->ac_plan[s] = count;
            }
        }
    }
    if (binds_len > 0) {
        p->pure_binds = (ragel_c_pure_bind *)ragel_dup_buf(binds, (size_t)binds_len * sizeof(ragel_c_pure_bind));
        if (!p->pure_binds) return -1;
        p->pure_binds_len = binds_len;
    }
    if (guards_len > 0) {
        p->guards = (ragel_c_guard *)ragel_dup_buf(guards, (size_t)guards_len * sizeof(ragel_c_guard));
        if (!p->guards) return -1;
        p->guards_len = guards_len;
    }
    if (flags_len > 0) {
        p->flag_pool = (uint16_t *)ragel_dup_buf(flags, (size_t)flags_len * sizeof(uint16_t));
        if (!p->flag_pool) return -1;
        p->flag_pool_len = flags_len;
    }
    if (slots_len > 0) {
        p->slot_pool = (ragel_c_slot_delta *)ragel_dup_buf(slots, (size_t)slots_len * sizeof(ragel_c_slot_delta));
        if (!p->slot_pool) return -1;
        p->slot_pool_len = slots_len;
    }
    if (masks_len > 0) {
        p->mask_pool = (uint64_t *)ragel_dup_buf(masks, (size_t)masks_len * sizeof(uint64_t));
        if (!p->mask_pool) return -1;
        p->mask_pool_len = masks_len;
    }
    if (raw_bytes_len > 0) {
        p->raw_bytes_pool = (uint8_t *)ragel_dup_buf(raw_bytes, (size_t)raw_bytes_len);
        if (!p->raw_bytes_pool) return -1;
        p->raw_bytes_pool_len = raw_bytes_len;
    }
    if (init_words_len > 0) {
        p->init_words_pool = (uint64_t *)ragel_dup_buf(init_words, (size_t)init_words_len * sizeof(uint64_t));
        if (!p->init_words_pool) return -1;
        p->init_words_pool_len = init_words_len;
    }
    return 0;
}

int ragel_c_prog_set_chains(
    ragel_c_prog *p,
    const ragel_c_chain_meta *chains, uint32_t num_chains, uint32_t total_step_slots,
    const uint16_t *entries, uint32_t entries_len,
    const ragel_c_advance_edge *advs, uint32_t advs_len
) {
    if (!p) return -1;
    p->total_step_slots = total_step_slots;
    if (num_chains > 0) {
        p->chains = (ragel_c_chain_meta *)ragel_dup_buf(chains, (size_t)num_chains * sizeof(ragel_c_chain_meta));
        if (!p->chains) return -1;
        p->num_chains = num_chains;
    }
    if (entries_len > 0) {
        p->entry_pool = (uint16_t *)ragel_dup_buf(entries, (size_t)entries_len * sizeof(uint16_t));
        if (!p->entry_pool) return -1;
        p->entry_pool_len = entries_len;
    }
    if (advs_len > 0) {
        p->adv_pool = (ragel_c_advance_edge *)ragel_dup_buf(advs, (size_t)advs_len * sizeof(ragel_c_advance_edge));
        if (!p->adv_pool) return -1;
        p->adv_pool_len = advs_len;
    }
    return 0;
}

// Program-local properties are populated after the AC alphabet and
// shared read-only by all modes. Keep both decoder lead bits: after a
// fork even a continuation or a plus can require the full step.
enum {
    BYTE_AC_SHIFT = 8,
    BYTE_LEAD_SHIFT = 16,
    BYTE_B64 = 1u << 18,
    BYTE_TRIM = 1u << 19,
    BYTE_LINE = 1u << 20,
    BYTE_SPACE = 1u << 21,
    BYTE_PLUS = 1u << 22,
    BYTE_B64_LEAD0 = 1u << 23,
    BYTE_PROD_SHIFT = 24,
    BYTE_SD_FORK = 1u << 31
};

void ragel_c_prog_set_starters(ragel_c_prog *p, const uint64_t *accept1, const uint8_t *first, const uint8_t *second) {
    if (!p) return;
    memcpy(p->starter_accept1_mask, accept1, sizeof(p->starter_accept1_mask));
    for (unsigned b = 0; b < 256; ++b) {
        p->byte_props[b] = first[b] | ((uint32_t)p->ac_alpha_map[b] << BYTE_AC_SHIFT) |
            ((uint32_t)ragel_sd_lead[b] << BYTE_LEAD_SHIFT) |
            (ragel_b64_body_lut[b] ? BYTE_B64 : 0) | (ragel_trim_ws_lut[b] ? BYTE_TRIM : 0) |
            ((b == '\r' || b == '\n') ? BYTE_LINE : 0) | (b == ' ' ? BYTE_SPACE : 0) |
            (b == '+' ? BYTE_PLUS : 0) |
            (ragel_sd_lead[b] == RAGEL_SD_FORK ? BYTE_SD_FORK : 0);
    }
    memcpy(p->starter_second, second, sizeof(p->starter_second));
}

int ragel_c_prog_set_starter_nfas(
    ragel_c_prog *p,
    const uint32_t *starter_start256, const uint32_t *starter_end256,
    const ragel_c_starter *starter_flat, uint32_t starter_flat_len,
    const uint8_t *probe, uint32_t probe_rows,
    uint32_t num_glushkovs
) {
    if (!p) return -1;
    if (starter_start256 && starter_end256) {
        memcpy(p->starter_start, starter_start256, 256 * sizeof(uint32_t));
        memcpy(p->starter_end, starter_end256, 256 * sizeof(uint32_t));
    }
    if (starter_flat_len > 0 && starter_flat != NULL) {
        p->starter_flat = (ragel_c_starter *)ragel_dup_buf(starter_flat, (size_t)starter_flat_len * sizeof(ragel_c_starter));
        if (!p->starter_flat) return -1;
        p->starter_flat_len = starter_flat_len;
    }
    if (probe_rows) {
        p->starter_probe = (uint8_t *)ragel_dup_buf(probe, (size_t)probe_rows * 256);
        if (!p->starter_probe) return -1;
    }
    if (num_glushkovs > 0) {
        p->glushkovs = (ragel_c_glushkov *)calloc((size_t)num_glushkovs, sizeof(ragel_c_glushkov));
        if (!p->glushkovs) return -1;
        p->glushkovs_len = num_glushkovs;
    }
    return 0;
}

int ragel_c_prog_set_glushkov(
    ragel_c_prog *p, uint32_t g_idx, uint8_t nword, uint8_t has_zw,
    uint8_t pure_ok, uint32_t bind_start, uint32_t bind_end, uint32_t rune_prefix,
    const uint64_t *first8,
    const uint64_t *chain_tgt8, const uint64_t *exc_mask8, const uint64_t *last_any8,
    const uint64_t *reach_flat, uint32_t reach_len,
    const uint64_t *exc_flw, uint32_t exc_flw_rows,
    const ragel_c_zw_edge *cond_first, uint32_t cond_first_len,
    const uint32_t *cond_follow_start, const uint32_t *cond_follow_end, uint32_t cond_follow_npos,
    const ragel_c_zw_edge *cond_follow_flat, uint32_t cond_follow_flat_len,
    const ragel_c_zw_edge *cond_accept, uint32_t cond_accept_len
) {
    if (!p || g_idx >= p->glushkovs_len || nword == 0 || nword > 8) return -1;
    ragel_c_glushkov *g = &p->glushkovs[g_idx];
    g->nword = nword;
    g->has_zw = has_zw;
    g->pure_ok = pure_ok;
    g->bind_start = bind_start;
    g->bind_end = bind_end;
    g->rune_prefix = rune_prefix;
    if (first8) memcpy(g->first, first8, 8 * sizeof(uint64_t));
    memcpy(g->chain_tgt, chain_tgt8, 8 * sizeof(uint64_t));
    memcpy(g->exc_mask, exc_mask8, 8 * sizeof(uint64_t));
    memcpy(g->last_any, last_any8, 8 * sizeof(uint64_t));
    if (reach_len > 0) {
        g->reach_flat = (uint64_t *)ragel_dup_buf(reach_flat, (size_t)reach_len * sizeof(uint64_t));
        if (!g->reach_flat) return -1;
    }
    if (exc_flw_rows > 0 && exc_flw != NULL) {
        g->exc_flw = (uint64_t *)ragel_dup_buf(exc_flw, (size_t)exc_flw_rows * (size_t)nword * sizeof(uint64_t));
        if (!g->exc_flw) return -1;
        g->exc_flw_rows = exc_flw_rows;
    }
    if (cond_first_len > 0 && cond_first != NULL) {
        g->cond_first = (ragel_c_zw_edge *)ragel_dup_buf(cond_first, (size_t)cond_first_len * sizeof(ragel_c_zw_edge));
        if (!g->cond_first) return -1;
        g->cond_first_len = cond_first_len;
    }
    if (cond_follow_npos > 0 && cond_follow_flat_len > 0 && cond_follow_start != NULL && cond_follow_end != NULL && cond_follow_flat != NULL) {
        g->cond_follow_start = (uint32_t *)ragel_dup_buf(cond_follow_start, (size_t)cond_follow_npos * sizeof(uint32_t));
        g->cond_follow_end = (uint32_t *)ragel_dup_buf(cond_follow_end, (size_t)cond_follow_npos * sizeof(uint32_t));
        g->cond_follow_flat = (ragel_c_zw_edge *)ragel_dup_buf(cond_follow_flat, (size_t)cond_follow_flat_len * sizeof(ragel_c_zw_edge));
        if (!g->cond_follow_start || !g->cond_follow_end || !g->cond_follow_flat) return -1;
        g->cond_follow_npos = cond_follow_npos;
        g->cond_follow_flat_len = cond_follow_flat_len;
        for (uint32_t pos = 0; pos < cond_follow_npos && pos < 512; pos++) {
            if (cond_follow_start[pos] < cond_follow_end[pos]) {
                g->cond_follow_mask[pos >> 6] |= 1ULL << (pos & 63);
            }
        }
    }
    if (cond_accept_len > 0 && cond_accept != NULL) {
        g->cond_accept = (ragel_c_zw_edge *)ragel_dup_buf(cond_accept, (size_t)cond_accept_len * sizeof(ragel_c_zw_edge));
        if (!g->cond_accept) return -1;
        g->cond_accept_len = cond_accept_len;
    }
    return 0;
}

int ragel_c_prog_set_trie(
    ragel_c_prog *p, int which, uint8_t track_mask, uint8_t soi_track_mask,
    uint8_t shift, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const uint32_t *out_start, const uint32_t *out_end, uint32_t num_states,
    const ragel_c_trie_out *out_flat, uint32_t out_flat_len
) {
    if (!p || !alpha_map || !trans || trans_len == 0) return -1;
    ragel_c_trie *t = NULL;
    switch (which) {
        case 0: t = &p->raw_soi; break;
        case 1: t = &p->trim_soi; break;
        case 2: t = &p->sol_strict; p->any_sol_trie = 1; p->sol_track_mask |= track_mask; break;
        case 3: t = &p->sol_indent; p->any_sol_trie = 1; p->sol_track_mask |= track_mask; break;
        default: return -1;
    }
    t->trans = (uint32_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint32_t));
    if (!t->trans) return -1;
    t->trans_len = trans_len;
    if (num_states > 0) {
        t->out_start = (uint32_t *)ragel_dup_buf(out_start, (size_t)num_states * sizeof(uint32_t));
        t->out_end = (uint32_t *)ragel_dup_buf(out_end, (size_t)num_states * sizeof(uint32_t));
        if (!t->out_start || !t->out_end) return -1;
        t->num_states = num_states;
    }
    if (out_flat_len > 0) {
        t->out_flat = (ragel_c_trie_out *)ragel_dup_buf(out_flat, (size_t)out_flat_len * sizeof(ragel_c_trie_out));
        if (!t->out_flat) return -1;
        t->out_flat_len = out_flat_len;
    }
    t->enabled = 1;
    t->track_mask = track_mask;
    t->soi_track_mask = soi_track_mask;
    t->alpha_shift = shift;
    memcpy(t->alpha_map, alpha_map, 256);
    p->any_trie_enabled = 1;
    return 0;
}

// Five-bit alphabets have 1024 pair columns. Fold identical columns
// into a byte index when that saves space, then transpose into a
// power-of-two state-major layout [state << trans2_shift | col] so
// hot states stay L1D-resident without integer multiplies.
static int ragel_pack_product(ragel_c_prod *pr) {
    enum { MAX_WIDTH = 1024, MAX_COLUMNS = 256 };
    if ((pr->alpha_shift != 5 && pr->alpha_shift != 4) || pr->num_states < 2) return 0;
    const unsigned width = 1u << (2u * pr->alpha_shift);
    const unsigned max_cols = (pr->alpha_shift == 5) ? 256u : 128u;
    uint8_t index[MAX_WIDTH];
    unsigned representatives[MAX_COLUMNS], count = 0;
    const unsigned n = pr->num_states;
    const size_t bytes = n * sizeof(*pr->trans2);
    uint32_t hashes[MAX_COLUMNS];
    for (unsigned c = 0; c < width; ++c) {
        const uint16_t *column = pr->trans2 + c * n;
        uint32_t hash = 0;
        for (unsigned i = 0; i < n; ++i) hash += (i + 1u) * column[i];
        unsigned j;
        for (j = 0; j < count; ++j) {
            if (hashes[j] == hash &&
                !memcmp(column, pr->trans2 + representatives[j] * n, bytes)) break;
        }
        if (j == count) {
            if (count == max_cols) return 0;
            hashes[count] = hash;
            representatives[count++] = c;
        }
        index[c] = (uint8_t)j;
    }
    uint8_t sh = 0u;
    while ((1u << sh) < count) sh++;
    const size_t stride2 = (size_t)1u << sh;
    uint16_t *packed = (uint16_t *)malloc((size_t)n * stride2 * sizeof(uint16_t) + width);
    if (!packed) return 0;
    pr->pair_index = (uint8_t *)(packed + (size_t)n * stride2);
    memcpy(pr->pair_index, index, width);
    for (unsigned s = 0; s < n; ++s) {
        uint16_t *dst = packed + (size_t)s * stride2;
        for (unsigned c = 0; c < count; ++c) {
            dst[c] = pr->trans2[(size_t)representatives[c] * n + s];
        }
        for (size_t c = count; c < stride2; ++c) {
            dst[c] = 0xFFFFu;
        }
    }
    free(pr->trans2);
    pr->trans2 = packed;
    pr->trans2_shift = sh;
    return 1;
}

static void ragel_transpose_trans2_inplace(ragel_c_prod *pr, uint8_t sh) {
    const size_t n = pr->num_states;
    const size_t stride2 = (size_t)1u << sh;
    uint16_t *sm = (uint16_t *)malloc(n * stride2 * sizeof(uint16_t));
    if (!sm) {
        free(pr->trans2);
        pr->trans2 = NULL;
        return;
    }
    for (size_t s = 0; s < n; ++s) {
        uint16_t *dst = sm + s * stride2;
        for (size_t col = 0; col < stride2; ++col) {
            dst[col] = pr->trans2[col * n + s];
        }
    }
    free(pr->trans2);
    pr->trans2 = sm;
    pr->trans2_shift = sh;
}

int ragel_c_prog_add_prod(
    ragel_c_prog *p, uint8_t shift, uint16_t dead_state, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const ragel_c_dfa_trans_eff *eff_table, uint32_t eff_table_len,
    const ragel_c_dfa_eff *effects, uint32_t effects_len
) {
    if (!p || !alpha_map || !trans || trans_len == 0 || p->num_prods >= RAGEL_MAX_PRODS) return -1;
    /* Product compilation excludes Go callbacks and control transfers.
     * Enforce that contract here so the commit loop never needs to roll back. */
    for (uint32_t i = 0; i < eff_table_len; ++i) {
        if (!eff_table[i].pure_ok) return -1;
    }
    ragel_c_prod *pr = &p->prods[p->num_prods++];
    pr->trans = (uint32_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint32_t));
    if (!pr->trans) return -1;
    pr->trans_len = trans_len;
    if (eff_table_len > 0) {
        pr->eff_table = (ragel_c_dfa_trans_eff *)ragel_dup_buf(eff_table, (size_t)eff_table_len * sizeof(ragel_c_dfa_trans_eff));
        if (!pr->eff_table) return -1;
        pr->eff_table_len = eff_table_len;
    }
    if (effects_len > 0) {
        pr->effects = (ragel_c_dfa_eff *)ragel_dup_buf(effects, (size_t)effects_len * sizeof(ragel_c_dfa_eff));
        if (!pr->effects) return -1;
        pr->effects_len = effects_len;
    }
    pr->alpha_shift = shift;
    pr->dead_state = dead_state;
    memcpy(pr->alpha_map, alpha_map, 256);
    pr->num_states = trans_len >> shift;
    if (pr->num_states > 0 && pr->num_states <= 1024 && shift <= 5) {
        uint32_t stride = 1u << shift;
        uint32_t stride2 = 1u << (2u * shift);
        pr->trans2 = (uint16_t *)malloc((size_t)pr->num_states * (size_t)stride2 * sizeof(uint16_t));
        if (pr->trans2) {
            // A pair selects a contiguous column before the previous
            // state is ready. Build one first-symbol group at a time.
            const uint32_t n = pr->num_states;
            for (uint32_t c0 = 0; c0 < stride; ++c0) {
                uint16_t *group = pr->trans2 + c0 * stride * n;
                for (uint32_t s = 0; s < n; ++s) {
                    uint32_t v0 = pr->trans[s * stride + c0];
                    if (s == dead_state || (v0 & 0x80000000u) || v0 == dead_state) {
                        for (uint32_t c1 = 0; c1 < stride; ++c1) {
                            group[c1 * n + s] = 0xFFFFu;
                        }
                    } else {
                        const uint32_t *next_row = pr->trans + (size_t)v0 * stride;
                        for (uint32_t c1 = 0; c1 < stride; ++c1) {
                            uint32_t v1 = next_row[c1];
                            group[c1 * n + s] = ((v1 & 0x80000000u) || v1 == dead_state)
                                ? 0xFFFFu : (uint16_t)v1;
                        }
                    }
                }
            }
        }
    }
    int packed_sm = 0;
    if (p->num_prods <= 2 && pr->trans2) packed_sm = ragel_pack_product(pr);
    if (!packed_sm && pr->trans2) ragel_transpose_trans2_inplace(pr, (uint8_t)(2u * shift));
    if (p->num_prods == 2 && shift <= 7) {
        for (unsigned b = 0; b < 256; ++b)
            p->byte_props[b] |= ((uint32_t)(alpha_map[b] & 0x7fu)) << BYTE_PROD_SHIFT;
    }
    return 0;
}

int ragel_c_prog_set_standalone_dfa(
    ragel_c_prog *p, uint32_t dfa_id, uint8_t shift, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const ragel_c_dfa_trans_eff *eff_table, uint32_t eff_table_len,
    const ragel_c_dfa_eff *effects, uint32_t effects_len
) {
    if (!p || !alpha_map || !trans || trans_len == 0 || dfa_id >= RAGEL_MAX_PRODS) return -1;
    for (uint32_t i = 0; i < eff_table_len; ++i) {
        if (!eff_table[i].pure_ok) return -1;
    }
    ragel_c_prod *pr = &p->s_dfas[dfa_id];
    pr->trans = (uint32_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint32_t));
    if (!pr->trans) return -1;
    pr->trans_len = trans_len;
    if (eff_table_len > 0) {
        pr->eff_table = (ragel_c_dfa_trans_eff *)ragel_dup_buf(eff_table, (size_t)eff_table_len * sizeof(ragel_c_dfa_trans_eff));
        if (!pr->eff_table) return -1;
        pr->eff_table_len = eff_table_len;
    }
    if (effects_len > 0) {
        pr->effects = (ragel_c_dfa_eff *)ragel_dup_buf(effects, (size_t)effects_len * sizeof(ragel_c_dfa_eff));
        if (!pr->effects) return -1;
        pr->effects_len = effects_len;
    }
    pr->alpha_shift = shift;
    pr->dead_state = RAGEL_DEAD_DFA_STATE;
    memcpy(pr->alpha_map, alpha_map, 256);
    pr->num_states = trans_len >> shift;
    if (pr->num_states > 0 && pr->num_states <= 1024 && shift <= 5) {
        uint32_t stride = 1u << shift;
        uint32_t stride2 = 1u << (2u * shift);
        pr->trans2 = (uint16_t *)malloc((size_t)pr->num_states * (size_t)stride2 * sizeof(uint16_t));
        if (pr->trans2) {
            const uint32_t n = pr->num_states;
            for (uint32_t c0 = 0; c0 < stride; ++c0) {
                uint16_t *group = pr->trans2 + c0 * stride * n;
                for (uint32_t s = 0; s < n; ++s) {
                    uint32_t v0 = pr->trans[s * stride + c0];
                    if (s == pr->dead_state || (v0 & 0x80000000u) || v0 == pr->dead_state) {
                        for (uint32_t c1 = 0; c1 < stride; ++c1) {
                            group[c1 * n + s] = 0xFFFFu;
                        }
                    } else {
                        const uint32_t *next_row = pr->trans + (size_t)v0 * stride;
                        for (uint32_t c1 = 0; c1 < stride; ++c1) {
                            uint32_t v1 = next_row[c1];
                            group[c1 * n + s] = ((v1 & 0x80000000u) || v1 == pr->dead_state)
                                ? 0xFFFFu : (uint16_t)v1;
                        }
                    }
                }
            }
            int packed_sm = ragel_pack_product(pr);
            if (!packed_sm && pr->trans2) ragel_transpose_trans2_inplace(pr, (uint8_t)(2u * shift));
        }
    }
    p->pure_dfa_mask |= 1ULL << dfa_id;
    return 0;
}

int ragel_c_prog_set_dfa_eof(
    ragel_c_prog *p, int is_prod, uint32_t idx,
    const uint32_t *eof_start, const uint32_t *eof_end, uint32_t eof_len
) {
    if (!p || !eof_start || !eof_end || eof_len == 0 || idx >= RAGEL_MAX_PRODS) return -1;
    ragel_c_prod *pr = is_prod ? &p->prods[idx] : &p->s_dfas[idx];
    pr->eof_start = (uint32_t *)ragel_dup_buf(eof_start, (size_t)eof_len * sizeof(uint32_t));
    pr->eof_end = (uint32_t *)ragel_dup_buf(eof_end, (size_t)eof_len * sizeof(uint32_t));
    if (!pr->eof_start || !pr->eof_end) return -1;
    pr->eof_len = eof_len;
    if (is_prod) {
        p->eof_prod_mask |= 1ULL << idx;
    } else {
        p->eof_dfa_mask |= 1ULL << idx;
    }
    return 0;
}

void ragel_c_prog_set_eof_tables(
    ragel_c_prog *p, uint8_t all_pure, uint64_t impure_dfa_mask,
    const uint16_t *exact_map, uint32_t exact_len,
    const uint16_t *suffix_map, uint32_t suffix_len
) {
    if (!p) return;
    p->eof_all_pure = all_pure;
    p->impure_eof_dfa_mask = impure_dfa_mask;
    if (exact_map && exact_len > 0) {
        if (exact_len > RAGEL_PENDING_WORDS * 64) exact_len = RAGEL_PENDING_WORDS * 64;
        memcpy(p->exact_flag_map, exact_map, (size_t)exact_len * sizeof(uint16_t));
        p->exact_flag_len = (uint8_t)exact_len;
    }
    if (suffix_map && suffix_len > 0) {
        if (suffix_len > RAGEL_PENDING_WORDS * 64) suffix_len = RAGEL_PENDING_WORDS * 64;
        memcpy(p->suffix_flag_map, suffix_map, (size_t)suffix_len * sizeof(uint16_t));
        p->suffix_flag_len = (uint8_t)suffix_len;
    }
}

int ragel_c_prog_set_morpheme_prog(
    ragel_c_prog *p,
    uint32_t num_rules, uint32_t num_words,
    uint32_t vocab_mask, uint16_t vocab_max_len,
    const ragel_c_morph_vocab_entry *vocab_tab, uint32_t vocab_tab_len,
    const ragel_c_morph_step *steps, uint32_t steps_len,
    const uint32_t *vocab_start_lo, const uint32_t *vocab_start_hi, uint32_t vocab_start_len,
    const ragel_c_morph_start_mask *start_pool, uint32_t start_pool_len,
    const uint64_t *start_first16, const uint64_t *start_any16,
    const uint32_t *class_start_lo64, const uint32_t *class_start_hi64,
    const uint32_t *ch_start_lo128, const uint32_t *ch_start_hi128,
    const uint64_t *fam_start_flat
) {
    if (!p || num_words > RAGEL_MORPH_MAX_WORDS || num_rules > RAGEL_MORPH_MAX_RULES) return -1;
    ragel_c_morph_prog *mp = &p->morph_prog;
    mp->num_rules = num_rules;
    mp->num_words = num_words;
    mp->vocab_mask = vocab_mask;
    mp->vocab_max_len = vocab_max_len;
    mp->vocab_start_len = vocab_start_len;
    mp->start_pool_len = start_pool_len;
    if (vocab_tab_len > 0) {
        mp->vocab_tab = (ragel_c_morph_vocab_entry *)ragel_dup_buf(vocab_tab, (size_t)vocab_tab_len * sizeof(ragel_c_morph_vocab_entry));
        if (!mp->vocab_tab) return -1;
    }
    if (steps_len > 0) {
        mp->steps = (ragel_c_morph_step *)ragel_dup_buf(steps, (size_t)steps_len * sizeof(ragel_c_morph_step));
        if (!mp->steps) return -1;
    }
    if (vocab_start_len > 0) {
        mp->vocab_start_lo = (uint32_t *)ragel_dup_buf(vocab_start_lo, (size_t)vocab_start_len * sizeof(uint32_t));
        mp->vocab_start_hi = (uint32_t *)ragel_dup_buf(vocab_start_hi, (size_t)vocab_start_len * sizeof(uint32_t));
        if (!mp->vocab_start_lo || !mp->vocab_start_hi) return -1;
    }
    if (start_pool_len > 0) {
        mp->start_pool = (ragel_c_morph_start_mask *)ragel_dup_buf(start_pool, (size_t)start_pool_len * sizeof(ragel_c_morph_start_mask));
        if (!mp->start_pool) return -1;
    }
    if (start_first16) memcpy(mp->start_first, start_first16, sizeof(mp->start_first));
    if (start_any16) memcpy(mp->start_any, start_any16, sizeof(mp->start_any));
    if (class_start_lo64) memcpy(mp->class_start_lo, class_start_lo64, sizeof(mp->class_start_lo));
    if (class_start_hi64) memcpy(mp->class_start_hi, class_start_hi64, sizeof(mp->class_start_hi));
    if (ch_start_lo128) memcpy(mp->ch_start_lo, ch_start_lo128, sizeof(mp->ch_start_lo));
    if (ch_start_hi128) memcpy(mp->ch_start_hi, ch_start_hi128, sizeof(mp->ch_start_hi));
    if (fam_start_flat) memcpy(mp->fam_start, fam_start_flat, sizeof(mp->fam_start));
    mp->max_lb_offset = 0;
    for (uint32_t i = 0; i < steps_len; i++) {
        if (steps[i].lb_offset > mp->max_lb_offset) mp->max_lb_offset = steps[i].lb_offset;
    }
    mp->start_first_words = 0;
    for (uint32_t f = 0; f < 16; f++) mp->fam_start_words[f] = 0;
    for (uint32_t w = 0; w < num_words; w++) {
        if (mp->start_first[w] != 0) mp->start_first_words |= (uint16_t)(1u << w);
        for (uint32_t f = 0; f < 16; f++) {
            uint64_t m = mp->fam_start[f][w] | (f != RAGEL_MF_EOF ? mp->start_any[w] : 0);
            if (m != 0) mp->fam_start_words[f] |= (uint16_t)(1u << w);
        }
    }
    return 0;
}

// A low bit shared by two adjacent bytes means the first may start an
// event. Keep the starter classes in the low byte. A decoder that needs
// more context (e.g. an entity) always gets the exact scalar check.
enum {
    PAIR_START = 255u,
    PAIR_LINE = 1u << 8,
    PAIR_HEX = 1u << 9,
    PAIR_COMMENT = 1u << 10,
    PAIR_DQUOTE = 1u << 11,
    PAIR_SQUOTE = 1u << 12,
    PAIR_BRACE = 1u << 13,
    PAIR_OTHER = 1u << 14,
    PAIR_DECODE = PAIR_HEX | PAIR_COMMENT | PAIR_DQUOTE | PAIR_SQUOTE | PAIR_BRACE | PAIR_OTHER,
    // Bit 15 in each half is outside the event mask.
    PAIR_SPACE = 15, PAIR_PLUS = 31,
    PAIR_AC = 32, PAIR_P0 = 40, PAIR_P1 = 48, PAIR_ROOT = 56, PAIR_P2 = 56
};

static void ragel_compile_plain(ragel_c_prog *p) {
    const int use_p2 = (p->plain_pred2 != NULL);
    for (unsigned b = 0; b < 256; b++) {
        unsigned prop = p->byte_props[b];
        unsigned head = prop & PAIR_START;
        if (prop & BYTE_LINE) head |= PAIR_LINE;
        if (prop & BYTE_SD_FORK) {
            switch (b) {
                // Mirror sd_has_utf8_norm_at for leads with a narrow
                // continuation set. Share bits with ASCII pairs. An
                // alias only requests a closer look by the decoder.
                case '0': case 0xe5: head |= PAIR_HEX; break;
                case '/': case 0xe0: case 0xe2: case 0xf0: head |= PAIR_COMMENT; break;
                case '"': head |= PAIR_DQUOTE; break;
                case 0x27: head |= PAIR_SQUOTE; break;
                case '$': case 0xc4: case 0xef: head |= PAIR_BRACE; break;
                default: head |= PAIR_OTHER; break;
            }
        }
        unsigned tail = p->starter_second[b] | PAIR_LINE | PAIR_OTHER;
        if ((b | 32u) == 'x' || b == 0x98) tail |= PAIR_HEX;
        if (b == '*' || b == 0x80) tail |= PAIR_COMMENT;
        if (b == '"') tail |= PAIR_DQUOTE;
        if (b == 0x27) tail |= PAIR_SQUOTE;
        if (b == '{' || b == 0x8a || b == 0x8d || b == 0xbb || b == 0xbc || b == 0xbf)
            tail |= PAIR_BRACE;
        // When plain_pred2 is present, bits 56..63 carry prods[2].alpha_map[b]
        // (PAIR_P2) so 2-byte product loops never reload data[i]/alpha_map.
        // Without plain_pred2, bits 56..63 hold the root AC transition (PAIR_ROOT).
        uint64_t hi8 = use_p2
            ? (p->num_prods > 2 ? (uint64_t)p->prods[2].alpha_map[b] : UINT64_C(0))
            : (uint64_t)(uint8_t)ragel_ac16_at(p, 0, p->ac_alpha_map[b]);
        p->plain_props[b] = head | (tail << 16) |
            ((uint64_t)p->ac_alpha_map[b] << PAIR_AC) |
            ((uint64_t)p->prods[0].alpha_map[b] << PAIR_P0) |
            ((uint64_t)p->prods[1].alpha_map[b] << PAIR_P1) |
            ((uint64_t)(b == ' ') << PAIR_SPACE) | ((uint64_t)(b == '+') << PAIR_PLUS) |
            (hi8 << PAIR_ROOT);
    }
}

#ifdef RAGEL_BLOCK_STATS
// Compact 2-step AC root predictor [cx * ac_ascii_stride + cy] -> next_state.
// Fits cleanly in L1D (~12 KiB for stride=78 vs 512 KiB for full 64K byte pairs)
// while keeping exact 2-step AC speculation and eliminating the second pair load.
static void ragel_compile_adjacent(ragel_c_prog *p) {
    if (p->plain_pred2 || !p->ac_trans16 || p->ac_num_states == 0 ||
        p->ac_ascii_stride == 0 || p->ac_ascii_stride > 256) return;
    const uint32_t s = p->ac_ascii_stride;
    uint16_t *table = malloc((size_t)s * s * sizeof(*table));
    if (!table) return;
    for (uint32_t cx = 0; cx < s; cx++) {
        uint32_t root = ragel_ac16_at(p, 0, (uint8_t)cx) & 0x7fffu;
        for (uint32_t cy = 0; cy < s; cy++) {
            table[cx * s + cy] = (uint16_t)(ragel_ac16_at(p, root, (uint8_t)cy) & 0x7fffu);
        }
    }
    p->plain_pred2 = table;
}
#endif

void ragel_c_prog_finalize(ragel_c_prog *p) {
    if (!p) return;
    // Tries are installed before the standalone tables. Keep the Go
    // callback for targets with unsupported transitions or no native table.
    ragel_c_trie *prefixes[] = {&p->raw_soi, &p->trim_soi, &p->sol_strict};
    for (size_t k = 0; k < sizeof(prefixes) / sizeof(prefixes[0]); ++k) {
        ragel_c_trie *t = prefixes[k];
        for (uint32_t i = 0; i < t->out_flat_len; ++i) {
            ragel_c_trie_out *e = t->out_flat + i;
            if (e->enter_dfa && e->enter_dfa <= RAGEL_MAX_PRODS)
                e->pure_ok = (p->pure_dfa_mask >> (e->enter_dfa - 1)) & 1u;
        }
    }

    // Union of the second and third byte sets of anchored prefixes.
    // Accepting states admit every suffix, including for callback actions.
    // Leading whitespace may postpone the first trim transition. Merging
    // both tries and folding modulo 32 can only retain extra candidates.
    for (unsigned b = 0; b < 256; ++b) {
        uint64_t follow = ragel_trim_ws_lut[b] ? UINT64_MAX : 0;
        for (unsigned k = 0; k < 3; ++k) {
            const ragel_c_trie *t = prefixes[k];
            // Match resetCore: an after-break-only strict trie starts
            // dead on every track. Its first-byte outputs must not keep
            // unrelated SOI tries alive. CR/LF still restart it normally.
            if (!t->trans || (t == &p->sol_strict && !t->soi_track_mask)) continue;
            uint32_t first = t->trans[t->alpha_map[b]];
            if (first & 0x80000000u) {
                follow = UINT64_MAX;
                break;
            }
            if ((uint16_t)first == RAGEL_DEAD_DFA_STATE) continue;
            const uint32_t *row = t->trans + ((uint32_t)(uint16_t)first << t->alpha_shift);
            for (unsigned c = 0; c < 256; ++c) {
                uint32_t next = row[t->alpha_map[c]];
                if ((uint16_t)next == RAGEL_DEAD_DFA_STATE) continue;
                follow |= UINT64_C(1) << (c & 31);
                if ((next & 0x80000000u) || (follow >> 32) == UINT32_MAX) {
                    follow |= UINT64_C(0xffffffff00000000);
                    continue;
                }
                const uint32_t *last = t->trans + ((uint32_t)(uint16_t)next << t->alpha_shift);
                for (unsigned z = 0; z < 256; ++z) {
                    if ((uint16_t)last[t->alpha_map[z]] != RAGEL_DEAD_DFA_STATE)
                        follow |= UINT64_C(1) << ((z & 31) + 32);
                }
            }
        }
        p->soi_possible[b] = follow;
    }

    memset(p->raw_b64_nibble, 0, sizeof(p->raw_b64_nibble));
    for (int x = 0; x < 128; ++x) {
        if (ragel_b64_body_lut[x]) {
            p->raw_b64_nibble[x & 15] |= (uint8_t)(1u << (x >> 4));
        }
    }

    p->b64_pfx0 = 0;
    memset(p->b64_pfx_mask, 0, sizeof(p->b64_pfx_mask));
    for (unsigned b = 0; b < 256; ++b) {
        p->byte_props[b] &= ~BYTE_B64_LEAD0;
    }
    if (p->b64_pfx_len == 3) {
        p->b64_pfx0 = p->b64_pfx[0];
        p->byte_props[p->b64_pfx0] |= BYTE_B64_LEAD0;
        for (int k = 0; k < 3; ++k) {
            uint8_t c = p->b64_pfx[k];
            p->b64_pfx_mask[c >> 6] |= UINT64_C(1) << (c & 63);
        }
    }

    memset(p->pct_alias_lead_mask, 0, sizeof(p->pct_alias_lead_mask));
    if (p->pct_alias_count > RAGEL_MAX_PCT_ALIASES) {
        p->pct_alias_count = RAGEL_MAX_PCT_ALIASES;
    }
    for (uint8_t k = 0; k < p->pct_alias_count; ++k) {
        uint8_t c0 = p->pct_aliases[k].p1[0];
        p->pct_alias_lead_mask[c0 >> 6] |= UINT64_C(1) << (c0 & 63);
    }

    if (p->ac_use32 || !p->ac_trans16) return;

#ifdef RAGEL_BLOCK_STATS
    ragel_compile_adjacent(p);
#endif
    ragel_compile_plain(p);
    // Product loops keep the intermediate state and need no compressed
    // pair matrix. Only build one when all AC-only transitions fit.
    if (p->ac_num_states == 0 || p->ac_num_states > 96u) return;
    uint32_t n_cls = p->ac_stride;
    if (n_cls > 180u) return;
    p->ac_num_classes = (uint8_t)n_cls;

    // Column-compressed two-byte transitions for small machines.
    uint32_t hot_lim = p->ac_num_states;
    uint32_t n_pairs = n_cls * n_cls;
    enum { HT_SIZE = 65536, HT_MASK = HT_SIZE - 1 };

    uint16_t *cols_buf = (uint16_t *)malloc((size_t)n_pairs * (size_t)hot_lim * sizeof(uint16_t));
    uint32_t *ht_slot = (uint32_t *)malloc((size_t)HT_SIZE * sizeof(uint32_t));
    uint64_t *ht_hash = (uint64_t *)malloc((size_t)HT_SIZE * sizeof(uint64_t));
    uint16_t *class_pair_col = (uint16_t *)malloc((size_t)n_pairs * sizeof(uint16_t));
    uint16_t *tmp_col = (uint16_t *)malloc((size_t)hot_lim * sizeof(uint16_t));

    if (!cols_buf || !ht_slot || !ht_hash || !class_pair_col || !tmp_col) {
        free(cols_buf);
        free(ht_slot);
        free(ht_hash);
        free(class_pair_col);
        free(tmp_col);
        return;
    }
    memset(ht_slot, 0xFF, (size_t)HT_SIZE * sizeof(uint32_t));

    uint32_t n_cols = 0;
    const size_t col_bytes = (size_t)hot_lim * sizeof(uint16_t);
    for (uint32_t c0 = 0; c0 < n_cls; ++c0) {
        for (uint32_t c1 = 0; c1 < n_cls; ++c1) {
            uint64_t h = 14695981039346656037ULL;
            for (uint32_t s = 0; s < hot_lim; ++s) {
                uint16_t t1 = ragel_ac16_at(p, s, c0);
                uint16_t v = (t1 & 0x8000u) ? 0x8000u : ragel_ac16_at(p, t1, c1);
                tmp_col[s] = v;
                h ^= (uint64_t)v;
                h *= 1099511628211ULL;
            }
            uint32_t idx = (uint32_t)(h ^ (h >> 32)) & HT_MASK;
            uint16_t cid_out = 0;
            int found = 0;
            while (ht_slot[idx] != 0xFFFFFFFFu) {
                uint32_t cid = ht_slot[idx];
                if (ht_hash[idx] == h &&
                    memcmp(cols_buf + (size_t)cid * hot_lim, tmp_col, col_bytes) == 0) {
                    cid_out = (uint16_t)cid;
                    found = 1;
                    break;
                }
                idx = (idx + 1u) & HT_MASK;
            }
            if (!found) {
                uint32_t cid = n_cols++;
                memcpy(cols_buf + (size_t)cid * hot_lim, tmp_col, col_bytes);
                ht_slot[idx] = cid;
                ht_hash[idx] = h;
                cid_out = (uint16_t)cid;
            }
            class_pair_col[c0 * n_cls + c1] = cid_out;
        }
    }

    if (n_cols > 4096u) {
        free(cols_buf);
        free(ht_slot);
        free(ht_hash);
        free(class_pair_col);
        free(tmp_col);
        return;
    }

    p->ac_hot2 = (uint16_t *)malloc((size_t)hot_lim * (size_t)n_cols * sizeof(uint16_t));
    if (!p->ac_hot2) {
        free(cols_buf);
        free(ht_slot);
        free(ht_hash);
        free(class_pair_col);
        free(tmp_col);
        return;
    }

    for (uint32_t s = 0; s < hot_lim; ++s) {
        uint16_t *dst_row = p->ac_hot2 + (size_t)s * n_cols;
        for (uint32_t cid = 0; cid < n_cols; ++cid) {
            dst_row[cid] = cols_buf[(size_t)cid * hot_lim + s];
        }
    }

    free(cols_buf);
    free(ht_slot);
    free(ht_hash);
    free(tmp_col);

    p->ac_class_pair_col = class_pair_col;
    p->ac_pair_cols = (uint16_t)n_cols;
}

// ==================== Glushkov Runners, Starters, & ZW Helpers ====================

static inline uint8_t ragel_compute_zw_flags(const uint8_t *buf, int32_t n, int32_t boundary) {
    uint8_t m = 0;
    if (boundary == 0) {
        m |= RAGEL_ZW_BEGIN_TEXT | RAGEL_ZW_BEGIN_LINE;
    } else if (buf[boundary - 1] == '\n') {
        m |= RAGEL_ZW_BEGIN_LINE;
    }
    if (boundary == n) {
        m |= RAGEL_ZW_END_TEXT | RAGEL_ZW_END_LINE;
    } else if (buf[boundary] == '\n') {
        m |= RAGEL_ZW_END_LINE;
    }
    int left_word = (boundary > 0) && (ragel_word_lut[buf[boundary - 1]] != 0);
    int right_word = (boundary < n) && (ragel_word_lut[buf[boundary]] != 0);
    if (left_word != right_word) {
        m |= RAGEL_ZW_WORD_BOUND;
    } else {
        m |= RAGEL_ZW_NO_WORD_BND;
    }
    return m;
}

static inline int ragel_check_cond_accept(const ragel_c_glushkov *gp, const uint64_t *words, uint8_t nw, uint8_t post_zw) {
    for (uint32_t ci = 0; ci < gp->cond_accept_len; ci++) {
        const ragel_c_zw_edge *ca = &gp->cond_accept[ci];
        if ((post_zw & ca->req_mask) == ca->req_mask) {
            for (uint8_t w = 0; w < nw; w++) {
                if ((words[w] & ca->bits[w]) != 0) return 1;
            }
        }
    }
    return 0;
}

static void ragel_spawn_runner(
    ragel_c_runner *runners, uint8_t *num_runners,
    uint16_t g_idx, uint8_t nword, int32_t start, const uint64_t *state
) {
    int n_cur = (int)(*num_runners);
    int same_g = 0;
    int oldest_same = -1;
    for (int i = 0; i < n_cur; i++) {
        ragel_c_runner *r = &runners[i];
        if (r->g_idx == g_idx) {
            if (r->start == start) {
                for (uint8_t w = 0; w < nword; w++) {
                    r->state[w] |= state[w];
                }
                return;
            }
            if (oldest_same < 0) oldest_same = i;
            same_g++;
        }
    }
    if (same_g >= 6 && oldest_same >= 0) {
        ragel_c_runner *r = &runners[oldest_same];
        for (uint8_t w = 0; w < nword; w++) {
            r->state[w] |= state[w];
        }
        return;
    }
    ragel_c_runner nr;
    nr.g_idx = g_idx;
    nr.nword = nword;
    nr.pad = 0;
    nr.start = start;
    memset(nr.state, 0, sizeof(nr.state));
    for (uint8_t w = 0; w < nword; w++) {
        nr.state[w] = state[w];
    }
    // The precheck reserves a slot even for spawns which ultimately
    // merge. Only Go handles a full bank and its replacement policy.
    runners[n_cur] = nr;
    *num_runners = (uint8_t)(n_cur + 1);
}

typedef struct {
    uint8_t  next_count;
    uint8_t  acc_count;
    uint16_t acc_g_idx[RAGEL_MAX_STEP_ACCEPTS];
    int32_t  acc_start[RAGEL_MAX_STEP_ACCEPTS];
} ragel_runner_step_res;

static inline void ragel_copy_runner_compact(ragel_c_runner *dst, const ragel_c_runner *src) {
    if (RAGEL_LIKELY(src->nword <= 1)) {
        dst->g_idx = src->g_idx;
        dst->nword = src->nword;
        dst->pad = 0;
        dst->start = src->start;
        dst->state[0] = src->state[0];
    } else {
        // Only initialized state words are live.
        dst->g_idx = src->g_idx;
        dst->nword = src->nword;
        dst->pad = 0;
        dst->start = src->start;
        for (int w = 0; w < src->nword; w++) dst->state[w] = src->state[w];
    }
}

// Starts are evidence, not inputs to a consuming transition. Compare only
// the live words of the same program. Never merge or reorder the starts.
static inline int ragel_runners_equal(
    const ragel_c_runner *runners, int count, uint16_t g_idx, int nw, const uint64_t *state
) {
    for (int i = 0; i < count; ++i) {
        const ragel_c_runner *r = &runners[i];
        if (r->g_idx != g_idx || r->nword != nw) return 0;
        if (nw == 2) {
            if (r->state[0] != state[0] || r->state[1] != state[1]) return 0;
        } else if (memcmp(r->state, state, (size_t)nw * sizeof(uint64_t))) {
            return 0;
        }
    }
    return 1;
}

// Following the ordinary edges depends on the active positions only.
// The byte-specific reach test, and any acceptance, stay with the caller.
static inline RAGEL_FORCEINLINE void ragel_runner_follow(
    const ragel_c_glushkov *gp, int nw,
    const uint64_t *restrict cur, uint64_t *restrict next
) {
    uint64_t carry = 0;
    for (int w = 0; w < nw; w++) {
        next[w] = ((cur[w] << 1) | carry) & gp->chain_tgt[w];
        carry = cur[w] >> 63;
    }
    for (int w = 0; w < nw; w++) {
        uint64_t exc = cur[w] & gp->exc_mask[w];
        while (exc != 0) {
            int bit = __builtin_ctzll(exc);
            exc &= exc - 1;
            uint32_t pos = (uint32_t)(w * 64 + bit);
            if (pos < gp->exc_flw_rows) {
                const uint64_t *flw = gp->exc_flw + (size_t)pos * (size_t)nw;
                for (int ww = 0; ww < nw; ww++) next[ww] |= flw[ww];
            }
        }
    }
}

// Run after all other speculative checks. Keep the original states on
// a yield and replace them only when this entire byte can be committed.
// The temporary bank never survives a call or occupies a dormant lane.
static RAGEL_NOINLINE int ragel_advance_runners(
    const ragel_c_prog *prog, const uint8_t *data, int32_t i, int32_t n, uint8_t b,
    ragel_c_runner *runners, uint8_t num_runners,
    ragel_runner_step_res *out
) {
    ragel_c_runner next_runners[RAGEL_INLINE_RUNNERS];
    uint8_t write_idx = 0;
    uint8_t acc_cnt = 0;
    uint8_t pre_zw = 0, post_zw = 0;
    int has_pre_zw = 0, has_post_zw = 0;

    for (uint8_t ri = 0; ri < num_runners; ri++) {
        const ragel_c_runner *rp = &runners[ri];
        uint16_t g_idx = rp->g_idx;
        if (g_idx >= prog->glushkovs_len) return 1;
        const ragel_c_glushkov *gp = &prog->glushkovs[g_idx];

        if (RAGEL_LIKELY(gp->nword == 1 && !gp->has_zw)) {
            uint64_t next;
            ragel_runner_follow(gp, 1, rp->state, &next);
            next &= gp->reach_flat[b];
            if (next != 0) {
                int accepted = (next & gp->last_any[0]) != 0;
                if (!accepted) {
                    ragel_c_runner *dst = &next_runners[write_idx++];
                    dst->g_idx = g_idx;
                    dst->nword = 1;
                    dst->pad = 0;
                    dst->start = rp->start;
                    dst->state[0] = next;
                } else {
                    if (!gp->pure_ok || acc_cnt >= RAGEL_MAX_STEP_ACCEPTS) {
                        return 1;
                    }
                    out->acc_g_idx[acc_cnt] = g_idx;
                    out->acc_start[acc_cnt] = rp->start;
                    acc_cnt++;
                }
            }
            continue;
        }

        int accepted = 0;
        int alive = 0;
        int nw = (int)gp->nword;
        uint64_t next[8];

        if (!gp->has_zw) {
            if (nw == 2) ragel_runner_follow(gp, 2, rp->state, next);
            else ragel_runner_follow(gp, nw, rp->state, next);
            const uint64_t *rk = gp->reach_flat + (size_t)b * (size_t)nw;
            uint64_t any_nz = 0;
            for (int w = 0; w < nw; w++) {
                next[w] &= rk[w];
                any_nz |= next[w];
            }
            if (any_nz != 0) {
                alive = 1;
                for (int w = 0; w < nw; w++) {
                    if ((next[w] & gp->last_any[w]) != 0) accepted = 1;
                }
            }
        } else {
            if (!has_pre_zw) {
                pre_zw = ragel_compute_zw_flags(data, n, i);
                has_pre_zw = 1;
            }
            uint64_t carry = 0;
            for (int w = 0; w < nw; w++) {
                next[w] = ((rp->state[w] << 1) | carry) & gp->chain_tgt[w];
                carry = rp->state[w] >> 63;
            }
            for (int w = 0; w < nw; w++) {
                uint64_t exc = rp->state[w] & gp->exc_mask[w];
                while (exc != 0) {
                    int bit = __builtin_ctzll(exc);
                    exc &= exc - 1;
                    uint32_t pos = (uint32_t)(w * 64 + bit);
                    if (pos < gp->exc_flw_rows) {
                        const uint64_t *flw = gp->exc_flw + (size_t)pos * (size_t)nw;
                        for (int ww = 0; ww < nw; ww++) next[ww] |= flw[ww];
                    }
                }
                uint64_t m_cond = rp->state[w] & gp->cond_follow_mask[w];
                while (m_cond != 0) {
                    int bit = __builtin_ctzll(m_cond);
                    m_cond &= m_cond - 1;
                    uint32_t pos = (uint32_t)(w * 64 + bit);
                    if (pos < gp->cond_follow_npos) {
                        uint32_t cfs = gp->cond_follow_start[pos];
                        uint32_t cfe = gp->cond_follow_end[pos];
                        for (uint32_t ci = cfs; ci < cfe; ci++) {
                            const ragel_c_zw_edge *cf = &gp->cond_follow_flat[ci];
                            if ((pre_zw & cf->req_mask) == cf->req_mask) {
                                for (int ww = 0; ww < nw; ww++) next[ww] |= cf->bits[ww];
                            }
                        }
                    }
                }
            }
            const uint64_t *rk = gp->reach_flat + (size_t)b * (size_t)nw;
            uint64_t any_nz = 0;
            for (int w = 0; w < nw; w++) {
                next[w] &= rk[w];
                any_nz |= next[w];
            }
            if (any_nz != 0) {
                alive = 1;
                for (int w = 0; w < nw; w++) {
                    if ((next[w] & gp->last_any[w]) != 0) accepted = 1;
                }
                if (!accepted && gp->cond_accept_len > 0) {
                    if (!has_post_zw) {
                        post_zw = ragel_compute_zw_flags(data, n, i + 1);
                        has_post_zw = 1;
                    }
                    accepted = ragel_check_cond_accept(gp, next, (uint8_t)nw, post_zw);
                }
            }
        }

        if (alive && !accepted) {
            // If even the first runner already equals its successor, all
            // identical runners survive this byte in place, without events.
            if (ri == 0 && num_runners > 1 && !gp->has_zw &&
                ragel_runners_equal(runners, num_runners, g_idx, nw, next)) {
                out->next_count = num_runners;
                out->acc_count = 0;
                return 0;
            }
            ragel_c_runner *dst = &next_runners[write_idx++];
            dst->g_idx = g_idx;
            dst->nword = (uint8_t)nw;
            dst->pad = 0;
            dst->start = rp->start;
            for (int w = 0; w < nw; w++) dst->state[w] = next[w];
        }
        if (accepted) {
            if (!gp->pure_ok || acc_cnt >= RAGEL_MAX_STEP_ACCEPTS) {
                return 1;
            }
            out->acc_g_idx[acc_cnt] = g_idx;
            out->acc_start[acc_cnt] = rp->start;
            acc_cnt++;
        }
    }
    for (uint8_t r = 0; r < write_idx; r++) {
        ragel_copy_runner_compact(&runners[r], &next_runners[r]);
    }
    out->next_count = write_idx;
    out->acc_count = acc_cnt;
    return 0;
}

static RAGEL_NOINLINE int ragel_starters_precheck(
    const ragel_c_prog *prog, const uint8_t *data, int32_t i, int32_t n, uint8_t b,
    ragel_c_starter_evt *evts, uint8_t *out_evt_count
) {
    *out_evt_count = 0;
    if (!prog->starter_flat || !prog->glushkovs) return 1;

    uint32_t ss = prog->starter_start[b];
    uint32_t se = prog->starter_end[b];
    uint8_t pre_zw = 0, post_zw = 0;
    int has_pre_zw = 0, has_post_zw = 0;
    uint8_t evt_cnt = 0;

    for (uint32_t si = ss; si < se; si++) {
        const ragel_c_starter *st_trig = &prog->starter_flat[si];
        if (!st_trig->can_accept1) {
            if (i + 1 >= n) continue;
            uint8_t bn = data[i + 1];
            if (((st_trig->next_valid[bn >> 6] >> (bn & 63)) & 1ULL) == 0) continue;
            // Bounded lookahead only. Running out of visible bytes or
            // table space must keep the runner, even on a decoded prefix.
            uint8_t probe = st_trig->probe;
            const int32_t depth = st_trig->probe_limit;
            int32_t limit = n - i - 1 < depth ? n - i - 1 : depth;
            for (int32_t j = 1; probe >= 2 && j <= limit; ++j)
                probe = prog->starter_probe[((unsigned)(probe - 2) << 8) | data[i + j]];
            if (!probe) continue;
        }
        if (st_trig->g_idx >= prog->glushkovs_len) return 1;
        const ragel_c_glushkov *gp = &prog->glushkovs[st_trig->g_idx];
        int nw = (int)gp->nword;
        if (nw <= 0 || !gp->reach_flat) return 1;

        uint64_t init[8];
        const uint64_t *r0 = gp->reach_flat + (size_t)b * (size_t)nw;
        if (RAGEL_LIKELY(!st_trig->has_zw)) {
            if (RAGEL_LIKELY(nw == 1)) {
                init[0] = st_trig->init_bits[0] & r0[0];
                if (init[0] == 0) continue;
                int accepted = (init[0] & gp->last_any[0]) != 0;
                if (evt_cnt >= RAGEL_MAX_STARTER_EVENTS || (accepted && !gp->pure_ok)) return 1;
                ragel_c_starter_evt *ev = &evts[evt_cnt++];
                ev->is_accept = (uint8_t)accepted;
                ev->nword = 1;
                ev->g_idx = st_trig->g_idx;
                ev->init[0] = init[0];
                continue;
            }
            for (int w = 0; w < nw; w++) init[w] = gp->first[w] & r0[w];
        } else {
            if (!has_pre_zw) {
                pre_zw = ragel_compute_zw_flags(data, n, i);
                has_pre_zw = 1;
            }
            for (int w = 0; w < nw; w++) init[w] = gp->first[w];
            for (uint32_t ci = 0; ci < gp->cond_first_len; ci++) {
                const ragel_c_zw_edge *cf = &gp->cond_first[ci];
                if ((pre_zw & cf->req_mask) == cf->req_mask) {
                    for (int w = 0; w < nw; w++) init[w] |= cf->bits[w];
                }
            }
            for (int w = 0; w < nw; w++) init[w] &= r0[w];
        }

        uint64_t any_nz = 0;
        int accepted = 0;
        for (int w = 0; w < nw; w++) {
            any_nz |= init[w];
            if ((init[w] & gp->last_any[w]) != 0) accepted = 1;
        }
        if (any_nz == 0) continue;

        if (!accepted && gp->has_zw && gp->cond_accept_len > 0) {
            if (!has_post_zw) {
                post_zw = ragel_compute_zw_flags(data, n, i + 1);
                has_post_zw = 1;
            }
            accepted = ragel_check_cond_accept(gp, init, (uint8_t)nw, post_zw);
        }

        if (evt_cnt >= RAGEL_MAX_STARTER_EVENTS) return 1;
        if (accepted && !gp->pure_ok) return 1;

        ragel_c_starter_evt *ev = &evts[evt_cnt++];
        ev->is_accept = (uint8_t)accepted;
        ev->nword = (uint8_t)nw;
        ev->g_idx = st_trig->g_idx;
        for (int w = 0; w < nw; w++) ev->init[w] = init[w];
    }
    *out_evt_count = evt_cnt;
    return 0;
}

// Keep the same bounded, track-relative coordinates as inTagAttribute.
static int ragel_in_tag_attribute(const uint8_t *buf, int32_t n, int32_t from, int32_t to,
                                  int32_t back, uint8_t width, uint16_t reach) {
    if (from < 2 || to <= from || to > n || !width || to - from > reach) return 0;
    int32_t lo = from > back ? from - back : 0;
    for (int32_t k = from - 1; k >= lo; --k) {
        if (buf[k] == '>') return 0;
        if (buf[k] != '<' || k + 1 == from || (unsigned)((buf[k+1] | 32) - 'a') >= 26) continue;
        int32_t j = k + 2;
        for (; j < from && j - k <= width; ++j) {
            uint8_t c = buf[j];
            if ((unsigned)((c | 32) - 'a') >= 26 && (unsigned)(c - '0') >= 10 && c != '-' && c != ':') break;
        }
        uint8_t b = buf[j];
        if (to - j <= reach && (b <= ' ' || b == '/' || b == '"' || b == 0x27)) return 1;
    }
    return 0;
}

static inline int ragel_below_limit(const ragel_c_guard *g, const int32_t *regs, int32_t from) {
    int32_t limit = g->arg_reg < RAGEL_MAX_REGS ? regs[g->arg_reg] : 0;
    return from < (limit > 0 ? limit : g->arg_limit);
}

// The packed arena mirrors trackRuntime.init. Only a guard or a committed
// binding needs the chain counters. Keep the individual histories and
// counters out of the byte loop and its calls into the action dispatcher.
static inline size_t ragel_chain_count_offset(const ragel_c_prog *prog) {
    size_t hist = (size_t)prog->total_step_slots * RAGEL_STEP_HIST_SLOTS;
    return 3 * hist + 6 * (size_t)prog->num_chains;
}

static RAGEL_NOINLINE int ragel_eval_c_guards(
    const ragel_c_prog *prog,
    const ragel_c_scan_state *st,
    uint32_t gstart, uint32_t gend,
    const uint8_t *buf, int32_t n,
    const uint64_t *flags16,
    const int32_t *regs128,
    const int32_t *chain_arena,
    int for_yield_precheck,
    int ctx_uncertain,
    int chain_uncertain,
    int32_t m_from, int32_t m_to
) {
    for (uint32_t gi = gstart; gi < gend; gi++) {
        const ragel_c_guard *g = &prog->guards[gi];
        switch (g->kind) {
            case RAGEL_GUARD_LINE_START:
                if (m_from > 0) {
                    uint8_t prev = buf[m_from - 1];
                    if (prev != '\n' && prev != '\r' && prev != '\t') {
                        if (!(prev == ' ' && m_from >= 2 && (buf[m_from - 2] == ' ' || buf[m_from - 2] == '\n' || buf[m_from - 2] == '\t'))) {
                            return 0;
                        }
                    }
                }
                break;
            case RAGEL_GUARD_NEWLINE_START:
                if (m_from > 0 && buf[m_from - 1] != '\n') return 0;
                break;
            case RAGEL_GUARD_EXACT_LINE_START:
                if (m_from > 0 && buf[m_from - 1] != '\n' && buf[m_from - 1] != '\r') return 0;
                break;
            case RAGEL_GUARD_PREV_NOT:
                if (m_from > 0 && buf[m_from - 1] == g->arg_byte) return 0;
                break;
            case RAGEL_GUARD_NEXT_NOT:
                if (m_to < n && buf[m_to] == g->arg_byte) return 0;
                break;
            case RAGEL_GUARD_NOT_ENTITY_SEMI:
                if (m_from >= 0 && m_from < n && buf[m_from] == ';') {
                    int32_t lo = m_from - 9;
                    if (lo < 0) lo = 0;
                    for (int32_t k = m_from - 1; k >= lo; k--) {
                        uint8_t c = buf[k];
                        if (c == '&') {
                            if (m_from - k >= 3) return 0;
                            break;
                        }
                        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '#')) {
                            break;
                        }
                    }
                }
                break;
            case RAGEL_GUARD_PREV_IN_SET: {
                if (m_from <= 0) return 0;
                uint8_t pb = buf[m_from - 1];
                const uint64_t *m = prog->mask_pool + ((size_t)g->mask_idx << 2);
                if (((m[pb >> 6] >> (pb & 63)) & 1ULL) == 0) return 0;
                break;
            }
            case RAGEL_GUARD_NEXT_IN_SET: {
                if (m_to >= n) return 0;
                uint8_t nb = buf[m_to];
                const uint64_t *m = prog->mask_pool + ((size_t)g->mask_idx << 2);
                if (((m[nb >> 6] >> (nb & 63)) & 1ULL) == 0) return 0;
                break;
            }
            case RAGEL_GUARD_PREV_BOUNDARY:
                if (m_from > 0) {
                    uint8_t pb = buf[m_from - 1];
                    const uint64_t *m = prog->mask_pool + ((size_t)g->mask_idx << 2);
                    if (((m[pb >> 6] >> (pb & 63)) & 1ULL) == 0) return 0;
                }
                break;
            case RAGEL_GUARD_NEXT_BOUNDARY:
                if (m_to < n) {
                    uint8_t nb = buf[m_to];
                    const uint64_t *m = prog->mask_pool + ((size_t)g->mask_idx << 2);
                    if (((m[nb >> 6] >> (nb & 63)) & 1ULL) == 0) return 0;
                }
                break;
            case RAGEL_GUARD_MIN_REMAINING:
                if (n - m_to < g->arg_limit) return 0;
                break;
            case RAGEL_GUARD_OFFSET_BELOW_REG:
                if (!ragel_below_limit(g, regs128, m_from)) return 0;
                break;
            case RAGEL_GUARD_TRACK:
                if ((g->arg_byte & (uint8_t)(1u << st->track_kind)) == 0) return 0;
                break;
            case RAGEL_GUARD_NOT_IN_FENCE:
                if (for_yield_precheck && ctx_uncertain) break;
                if ((st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0) return 0;
                break;
            case RAGEL_GUARD_FLAG_CLEAR:
                if (g->arg_reg < RAGEL_MAX_FLAGS) {
                    if ((flags16[g->arg_reg >> 6] & (1ULL << (g->arg_reg & 63))) != 0) return 0;
                }
                break;
            case RAGEL_GUARD_FLAG_SET:
                if (g->arg_reg < RAGEL_MAX_FLAGS) {
                    if ((flags16[g->arg_reg >> 6] & (1ULL << (g->arg_reg & 63))) == 0) {
                        if (for_yield_precheck && ctx_uncertain) break;
                        return 0;
                    }
                }
                break;
            case RAGEL_GUARD_AT_END:
                if (m_to != n) return 0;
                break;
            case RAGEL_GUARD_MAX_END:
                if (m_to > g->arg_limit) return 0;
                break;
            case RAGEL_GUARD_AT_END_OR_OFFSET: {
                int32_t lim = g->arg_limit < n ? g->arg_limit : n;
                if (m_to != lim) return 0;
                break;
            }
            case RAGEL_GUARD_CHAIN_UNFENCED_HIT: {
                if (for_yield_precheck && (chain_uncertain || !chain_arena || !prog->num_chains)) break;
                if (!chain_arena || g->arg_reg >= prog->num_chains) return 0;
                const uint16_t *hits = (const uint16_t *)(chain_arena + ragel_chain_count_offset(prog));
                if (hits[prog->num_chains + g->arg_reg] == 0) return 0;
                break;
            }
            case RAGEL_GUARD_TAG_ATTRIBUTE:
                if (!ragel_in_tag_attribute(buf, n, m_from, m_to, g->arg_limit, g->arg_byte, g->arg_reg)) return 0;
                break;
            case RAGEL_GUARD_PREV_TRIM_IN_SET: {
                if (m_from < g->arg_limit) break;
                int32_t k = m_from;
                int32_t min_k = m_from > 40 ? m_from - 40 : 0;
                while (k > min_k && (buf[k - 1] == ' ' || buf[k - 1] == '\t')) {
                    k--;
                }
                if (k == 0) {
                    if (!g->arg_byte) return 0;
                    break;
                }
                uint8_t pb = buf[k - 1];
                const uint64_t *m = prog->mask_pool + ((size_t)g->mask_idx << 2);
                if (((m[pb >> 6] >> (pb & 63)) & 1ULL) == 0) return 0;
                break;
            }
            default:
                break;
        }
    }
    return 1;
}

// Use the compiler's own aligned UTF-8 byte ranges. A failed prefix must
// skip the trigger on both the speculative and committing paths.
static inline int ragel_prefix_width(
    const ragel_c_prog *prog, const ragel_c_ac_out *ent,
    const uint8_t *data, int32_t pos
) {
    if (pos <= 0) return 0;
    uint8_t b = data[pos - 1];
    const uint64_t *pm = prog->mask_pool + ((size_t)ent->pre_mask_idx << 2);
    if ((pm[b >> 6] >> (b & 63)) & 1ULL) return 1;
    if (b < 128) return 0;
    uint32_t off = prog->glushkovs[ent->g_idx].rune_prefix;
    if (!off) return 0;
    const uint8_t *p = prog->raw_bytes_pool + (off - 1);
    int count = *p++;
    for (int j = 0; j < count; j++) {
        int width = *p++;
        if (width <= pos) {
            int k = 0;
            while (k < width) {
                uint8_t x = data[pos - width + k];
                if (x < p[2*k] || x > p[2*k+1]) break;
                k++;
            }
            if (k == width) return width;
        }
        p += width * 2;
    }
    return 0;
}

static inline int32_t ragel_ac_start(const ragel_c_prog *p, const ragel_c_ac_out *out,
                                     const uint8_t *data, int32_t end) {
    int32_t from = end - (int32_t)out->lit_len;
    if (from >= 0 && out->case_exact &&
        memcmp(data + from, p->raw_bytes_pool + out->raw_off, out->lit_len) != 0) return -1;
    return from;
}

static inline int ragel_ac_range_sets_flag(
    const ragel_c_prog *prog, uint32_t os, uint32_t oe, uint16_t flag_id
) {
    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_ac_out *ent = &prog->ac_out_flat[oi];
        if (ent->kind != RAGEL_AC_PURE_LEAF && ent->kind != RAGEL_AC_YIELD) continue;
        for (uint32_t bi = ent->bind_start; bi < ent->bind_end; bi++) {
            const ragel_c_pure_bind *pb = &prog->pure_binds[bi];
            for (uint32_t fi = pb->flag_start; fi < pb->flag_end; fi++) {
                if (prog->flag_pool[fi] == flag_id) return 1;
            }
        }
    }
    return 0;
}

static inline int ragel_match_prev_step_to(
    const int32_t *buf, uint32_t idx, int32_t m_from, int32_t m_to, int32_t max_gap
);

static RAGEL_NOINLINE int ragel_ac_check_yield(
    const ragel_c_prog *prog, const ragel_c_scan_state *st,
    const uint8_t *data, int32_t i, int32_t n, int32_t next_ac,
    uint8_t starter_evt_cnt, const uint64_t *flags16, const int32_t *regs128,
    const int32_t *chain_arena
) {
    uint32_t os = prog->ac_out_start[next_ac];
    uint32_t oe = prog->ac_out_end[next_ac];
    uint8_t post_zw = 0;
    int has_post_zw = 0;
    int ctx_uncertain = (st->num_runners != 0) || (starter_evt_cnt != 0);
    int chain_uncertain = ctx_uncertain;
    // A match-end write is a commit effect, never a speculative one.
    // If another callback might read that write through a register
    // guard, yield before this byte. Pure bindings see the normal order.
    unsigned captured = 0;
    unsigned captured_multi = 0;

    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_ac_out *ent = &prog->ac_out_flat[oi];
        if (ent->kind == RAGEL_AC_TRIM_SUFFIX) {
            continue;
        }
        if (ent->kind == RAGEL_AC_PURE_LEAF) {
            if (ent->mutates_fence) ctx_uncertain = 1;
            if (ent->can_complete_chain) chain_uncertain = 1;
            continue;
        }
        int32_t m_from = ragel_ac_start(prog, ent, data, i + 1);
        if (m_from < 0) continue;
        if (ent->kind == RAGEL_AC_YIELD) {
            if (ent->bind_start >= ent->bind_end) {
                return 1;
            }
            for (uint32_t bi = ent->bind_start; bi < ent->bind_end; bi++) {
                const ragel_c_pure_bind *pb = &prog->pure_binds[bi];
                if (!pb->has_action) {
                    if (pb->mutates_fence) ctx_uncertain = 1;
                    if (pb->can_complete_chain) chain_uncertain = 1;
                    continue;
                }
                if (captured) {
                    for (uint32_t gi = pb->guard_start; gi < pb->guard_end; gi++)
                        if (prog->guards[gi].kind == RAGEL_GUARD_OFFSET_BELOW_REG &&
                            prog->guards[gi].arg_reg == captured - 1) return 1;
                }
                if (pb->guard_start < pb->guard_end) {
                    int flag_ctx_uncertain = ctx_uncertain;
                    if (!flag_ctx_uncertain) {
                        for (uint32_t gi = pb->guard_start; gi < pb->guard_end; gi++) {
                            if (prog->guards[gi].kind == RAGEL_GUARD_FLAG_SET &&
                                ragel_ac_range_sets_flag(prog, os, oe, prog->guards[gi].arg_reg)) {
                                flag_ctx_uncertain = 1;
                                break;
                            }
                        }
                    }
                    if (!ragel_eval_c_guards(prog, st, pb->guard_start, pb->guard_end, data, n,
                                             flags16, regs128, chain_arena, 1, flag_ctx_uncertain, chain_uncertain, m_from, i + 1)) {
                        continue;
                    }
                }
                if (pb->capture_end) {
                    if (pb->capture_cap) {
                        int32_t cnt = regs128[pb->capture_count - 1];
                        if (!captured_multi && cnt >= 0 && (unsigned)cnt < pb->capture_cap) {
                            captured_multi = pb->capture_end;
                            if (!captured && cnt == 0) {
                                captured = pb->capture_end;
                            }
                            continue;
                        }
                    } else if (!captured && !regs128[pb->capture_end - 1]) {
                        captured = pb->capture_end;
                        continue;
                    }
                }
                if (pb->restart_dfa) {
                    continue;
                }
                if (pb->edge_adv_only) {
                    if (ctx_uncertain || chain_uncertain || !chain_arena || !prog->num_chains) return 1;
                    if ((st->ctx & RAGEL_CTX_CODE_FENCE_MASK) == 0) {
                        size_t n_hist = (size_t)prog->total_step_slots * RAGEL_STEP_HIST_SLOTS;
                        const int32_t *step_unf_to = chain_arena + n_hist;
                        for (uint32_t ai = pb->adv_start; ai < pb->adv_end; ai++) {
                            const ragel_c_advance_edge *adv = &prog->adv_pool[ai];
                            uint32_t cid = adv->chain_id;
                            if (cid >= prog->num_chains) continue;
                            const ragel_c_chain_meta *cm = &prog->chains[cid];
                            uint32_t reach = adv->step_idx;
                            while (reach + 1u < cm->total_steps && (cm->opt_mask & (1u << (reach + 1u))) != 0u) {
                                reach++;
                            }
                            if (reach + 1u == cm->total_steps &&
                                ragel_match_prev_step_to(step_unf_to, cm->step_base + adv->step_idx - 1u, m_from, i + 1, adv->max_gap)) {
                                return 1;
                            }
                        }
                    }
                    if (pb->mutates_fence) ctx_uncertain = 1;
                    if (pb->can_complete_chain) chain_uncertain = 1;
                    continue;
                }
                return 1;
            }
            continue;
        }
        if (ent->kind == RAGEL_AC_GLUSHKOV) {
            if (ent->g_idx >= prog->glushkovs_len) return 1;
            const ragel_c_glushkov *gp = &prog->glushkovs[ent->g_idx];
            if (gp->pure_ok) {
                if (ent->mutates_fence) ctx_uncertain = 1;
                if (ent->can_complete_chain) chain_uncertain = 1;
                continue;
            }
            if (ent->has_pre_class) {
                int width = ragel_prefix_width(prog, ent, data, m_from);
                if (!width) continue;
                m_from -= width;
            }
            if (ent->lead_zw != 0) {
                uint8_t m_zw = ragel_compute_zw_flags(data, n, m_from);
                if ((m_zw & ent->lead_zw) != ent->lead_zw) continue;
            }
            int acc = (int)ent->instant_accept;
            if (!acc && ent->has_cond_accept) {
                if (!has_post_zw) {
                    post_zw = ragel_compute_zw_flags(data, n, i + 1);
                    has_post_zw = 1;
                }
                const uint64_t *iw = prog->init_words_pool + ent->init_words_off;
                acc = ragel_check_cond_accept(gp, iw, ent->nword, post_zw);
            }
            if (acc) {
                return 1;
            }
        }
    }
    return 0;
}

static inline int ragel_match_prev_step_to(
    const int32_t *buf, uint32_t idx, int32_t m_from, int32_t m_to, int32_t max_gap
) {
    uint32_t off = idx << 2;
    for (uint32_t s = 0; s < RAGEL_STEP_HIST_SLOTS; s++) {
        int32_t t = buf[off + s];
        if (t < 0) return 0;
        int32_t gap = m_from - t;
        if (gap >= -1 && m_to > t) {
            return (max_gap <= 0 || gap <= max_gap) ? 1 : 0;
        }
    }
    return 0;
}

static inline int ragel_match_prev_step_to_with_start(
    const int32_t *buf, const int32_t *starts, uint32_t idx,
    int32_t m_from, int32_t m_to, int32_t max_gap, int32_t *out_start
) {
    uint32_t off = idx << 2;
    for (uint32_t s = 0; s < RAGEL_STEP_HIST_SLOTS; s++) {
        int32_t t = buf[off + s];
        if (t < 0) return 0;
        int32_t gap = m_from - t;
        if (gap >= -1 && m_to > t) {
            if (max_gap <= 0 || gap <= max_gap) {
                *out_start = starts[off + s];
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

static inline void ragel_record_step_to(int32_t *buf, uint32_t idx, int32_t m_to) {
    uint32_t off = idx << 2;
    int32_t t0 = buf[off];
    if (m_to <= t0) return;
    if (t0 < 0) {
        buf[off] = m_to;
        return;
    }
    int32_t t1 = buf[off + 1];
    int32_t t2 = buf[off + 2];
    int32_t t3 = buf[off + 3];
    if (t3 < 0) {
        if (t2 >= 0) buf[off + 3] = t2;
        else if (t1 >= 0) buf[off + 3] = t1;
        else buf[off + 3] = t0;
    }
    if (t2 < 0 || m_to - t0 >= 2) {
        buf[off + 2] = t0;
    } else if (t1 >= 0 && t0 - t1 >= 2) {
        buf[off + 2] = t1;
    }
    buf[off + 1] = t0;
    buf[off] = m_to;
}

static inline void ragel_record_step_to_with_start(
    int32_t *buf, int32_t *starts, uint32_t idx, int32_t m_to, int32_t start_from
) {
    uint32_t off = idx << 2;
    int32_t t0 = buf[off];
    if (m_to < t0) return;
    if (m_to == t0) {
        if (start_from >= 0 && (starts[off] < 0 || start_from < starts[off])) {
            starts[off] = start_from;
        }
        return;
    }
    if (t0 < 0) {
        buf[off] = m_to;
        starts[off] = start_from;
        return;
    }
    int32_t s0 = starts[off];
    int32_t s1 = starts[off + 1];
    int32_t s2 = starts[off + 2];
    int32_t t1 = buf[off + 1];
    int32_t t2 = buf[off + 2];
    int32_t t3 = buf[off + 3];
    if (t3 < 0) {
        if (t2 >= 0) {
            buf[off + 3] = t2;
            starts[off + 3] = s2;
        } else if (t1 >= 0) {
            buf[off + 3] = t1;
            starts[off + 3] = s1;
        } else {
            buf[off + 3] = t0;
            starts[off + 3] = s0;
        }
    }
    if (t2 < 0 || m_to - t0 >= 2) {
        buf[off + 2] = t0;
        starts[off + 2] = s0;
    } else if (t1 >= 0 && t0 - t1 >= 2) {
        buf[off + 2] = t1;
        starts[off + 2] = s1;
    }
    buf[off + 1] = t0;
    starts[off + 1] = s0;
    buf[off] = m_to;
    starts[off] = start_from;
}

static inline uint32_t ragel_propagate_opt_steps(
    int32_t *buf, uint32_t base, uint32_t k, uint32_t L, uint32_t opt_mask, int32_t m_to
) {
    ragel_record_step_to(buf, base + k, m_to);
    uint32_t cur = k;
    while (cur + 1 < L && ((opt_mask & (1U << (cur + 1))) != 0)) {
        cur++;
        ragel_record_step_to(buf, base + cur, m_to);
    }
    return cur;
}

static inline uint32_t ragel_propagate_opt_steps_with_start(
    int32_t *buf, int32_t *starts, uint32_t base, uint32_t k, uint32_t L,
    uint32_t opt_mask, int32_t m_to, int32_t start_from
) {
    ragel_record_step_to_with_start(buf, starts, base + k, m_to, start_from);
    uint32_t cur = k;
    while (cur + 1 < L && ((opt_mask & (1U << (cur + 1))) != 0)) {
        cur++;
        ragel_record_step_to_with_start(buf, starts, base + cur, m_to, start_from);
    }
    return cur;
}

// Same recurrence, cap and delayed interval selection as chainPositions.add.
// The scan may hand the track back to Go between any two completions.
static inline void ragel_record_position(ragel_c_positions *p, int32_t from, int32_t to) {
    if (p->state != 1) return;
    if (from < 0 || to <= from || (p->count && to < p->last_to)) {
        p->state = 2;
        return;
    }
    if (!p->count) {
        p->sum = (uint64_t)to;
        p->distance = p->squares = 0;
        p->first_from = p->last_from = from;
        p->first_to = p->last_to = to;
        p->free_at = 0;
        p->count = 1;
        p->chosen = 0;
        return;
    }
    if (to == p->last_to) {
        if (from < p->last_from) {
            p->last_from = from;
            if (p->count == 1) p->first_from = from;
        }
        return;
    }
    if (p->count == 0xffffU) {
        p->state = 2;
        return;
    }
    if (p->last_from >= p->free_at) {
        p->free_at = p->last_to;
        p->chosen++;
    }
    uint64_t gap = (uint64_t)(to - p->last_to);
    p->distance += (uint64_t)p->count * (uint64_t)to - p->sum;
    p->sum += (uint64_t)to;
    p->squares += gap * gap;
    p->count++;
    p->last_from = from;
    p->last_to = to;
}

// Match Go's int32 counters even when repeated effects wrap around.
static inline void ragel_add_counter(int32_t *dst, int32_t delta) {
    uint32_t sum = (uint32_t)*dst + (uint32_t)delta;
    memcpy(dst, &sum, sizeof(sum));
}

// Shared by general bindings and the local suffix dispatcher. A later
// binding can guard on a flag written by an earlier binding in the group.
static inline RAGEL_FORCEINLINE void ragel_leaf_writes(
    const ragel_c_prog *prog, const ragel_c_pure_bind *pb, int32_t m_from,
    ragel_c_scan_state *st, ragel_c_track_fixed *tf, uint8_t is_fenced
) {
    uint64_t *restrict flags16 = tf->flags;
    uint64_t *restrict unf_flags16 = tf->unf_flags;
    int32_t *restrict slots128 = tf->slots;
    uint16_t *restrict cat_hits16 = tf->cat_hits;
    uint16_t *restrict bigram256 = &tf->bigram[0][0];

    // Committed flag and counter writes.
    for (uint32_t fi = pb->flag_start; fi < pb->flag_end; fi++) {
        uint16_t f = prog->flag_pool[fi];
        if (f < RAGEL_MAX_FLAGS) {
            uint16_t w = f >> 6;
            uint64_t bit = 1ULL << (f & 63);
            flags16[w] |= bit;
            if (!is_fenced) unf_flags16[w] |= bit;
            st->dirty_flag_words |= 1U << w;
        }
    }
    for (uint32_t si = pb->slot_start; si < pb->slot_end; si++) {
        const ragel_c_slot_delta *sd = &prog->slot_pool[si];
        if (sd->slot < RAGEL_MAX_SLOTS) {
            ragel_add_counter(&slots128[sd->slot], sd->delta);
            st->dirty_slot_mask[sd->slot >> 6] |= 1ULL << (sd->slot & 63);
        }
    }

    // Categories and adjacent category pairs are ordered by origin.
    if (pb->primary_cat > 0) {
        uint8_t cat = pb->primary_cat - 1;
        if (cat < RAGEL_MAX_CATEGORIES) {
            if (m_from != st->prev_cat_from || !st->has_prev_cat || cat != st->prev_cat) {
                if (cat_hits16[cat] < 0xffffU) {
                    cat_hits16[cat]++;
                }
                st->dirty_cat_mask |= (uint16_t)(1U << cat);
                if (st->has_prev_cat) {
                    uint32_t bidx = ((uint32_t)st->prev_cat << 4) | (uint32_t)cat;
                    if (bigram256[bidx] < 0xffffU) {
                        bigram256[bidx]++;
                    }
                    st->dirty_bigram_row |= (uint16_t)(1U << st->prev_cat);
                }
                st->prev_cat = cat;
                st->prev_cat_from = m_from;
                st->has_prev_cat = 1;
            }
        }
    }
}

static RAGEL_NOINLINE void ragel_apply_pure_binds(
    const ragel_c_prog *prog, const uint8_t *data,
    uint32_t bind_start, uint32_t bind_end,
    int32_t m_from, int32_t m_to,
    ragel_c_scan_state *st, ragel_c_track_fixed *tf, int32_t *chain_arena
) {
    const int32_t n = st->n;
    int32_t *restrict regs128 = tf->regs;

    for (uint32_t bi = bind_start; bi < bind_end; bi++) {
        const ragel_c_pure_bind *pb = &prog->pure_binds[bi];
        if (pb->has_action && !pb->capture_end && !pb->restart_dfa && !pb->edge_adv_only) continue;
        if (pb->guard_start < pb->guard_end) {
            if (!ragel_eval_c_guards(prog, st, pb->guard_start, pb->guard_end, data, n,
                                     tf->flags, regs128, chain_arena, 0, 0, 0, m_from, m_to)) {
                continue;
            }
        }

        if (pb->capture_end) {
            if (pb->capture_cap) {
                unsigned cr = pb->capture_count - 1;
                int32_t cnt = regs128[cr];
                if (cnt >= 0 && (unsigned)cnt < pb->capture_cap) {
                    unsigned r = (pb->capture_end - 1) + (unsigned)cnt;
                    regs128[r] = m_to;
                    st->dirty_reg_mask[r >> 6] |= UINT64_C(1) << (r & 63);
                    regs128[cr] = cnt + 1;
                    st->dirty_reg_mask[cr >> 6] |= UINT64_C(1) << (cr & 63);
                }
            } else {
                unsigned r = pb->capture_end - 1;
                regs128[r] = m_to;
                st->dirty_reg_mask[r >> 6] |= UINT64_C(1) << (r & 63);
            }
            continue;
        }
        if (pb->restart_dfa) {
            unsigned d = pb->restart_dfa - 1;
            uint64_t bit = UINT64_C(1) << d;
            st->dfa_states[d] = 0;
            st->new_dfa_mask |= bit;
            st->restart_dfa_mask |= bit;
            continue;
        }
        // 1. Inline ContextFlag Gate transitions
        if (pb->g_op != RAGEL_GATE_NONE) {
            uint16_t gf = pb->g_flag;
            switch (pb->g_op) {
                case RAGEL_GATE_TOGGLE:
                    st->ctx ^= gf;
                    if ((gf & RAGEL_CTX_CODE_FENCE_MASK) != 0) st->total_fence_toggles++;
                    break;
                case RAGEL_GATE_ENTER:
                    if ((st->ctx & gf) == 0) {
                        st->ctx |= gf;
                        if ((gf & RAGEL_CTX_CODE_FENCE_MASK) != 0) st->total_fence_toggles++;
                    }
                    break;
                case RAGEL_GATE_EXIT:
                    if ((st->ctx & gf) != 0) {
                        st->ctx &= (uint16_t)(~gf);
                        if ((gf & RAGEL_CTX_CODE_FENCE_MASK) != 0) st->total_fence_toggles++;
                    }
                    break;
                default:
                    break;
            }
        }

        uint8_t is_fenced = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;

        ragel_leaf_writes(prog, pb, m_from, st, tf, is_fenced);

        // Leaf-only binds never need to unpack the chain arena.
        if (pb->adv_start >= pb->adv_end && pb->ent_start >= pb->ent_end) continue;
        if (!chain_arena || !prog->num_chains) continue;
        ragel_c_positions *positions = &tf->positions;
        size_t n_hist = (size_t)prog->total_step_slots * RAGEL_STEP_HIST_SLOTS;
        size_t nc = (size_t)prog->num_chains;
        size_t i32_words = ragel_chain_count_offset(prog);
        size_t u16_words = (3 * nc + 1) >> 1;
        int32_t *restrict step_last_to = chain_arena;
        int32_t *restrict step_unfenced_to = chain_arena + n_hist;
        int32_t *restrict step_unf_start = chain_arena + 2 * n_hist;
        int32_t *restrict last_hit_end = chain_arena + 3 * n_hist;
        int32_t *restrict last_unfenced_end = last_hit_end + nc;
        int32_t *restrict unfenced_span_from = last_hit_end + 2 * nc;
        int32_t *restrict unfenced_span_to = last_hit_end + 3 * nc;
        int32_t *restrict first_span_from = last_hit_end + 4 * nc;
        int32_t *restrict first_span_to = last_hit_end + 5 * nc;
        uint16_t *chain_u16 = (uint16_t *)(chain_arena + i32_words);
        uint16_t *restrict chain_hits = chain_u16;
        uint16_t *restrict unfenced_hits = chain_u16 + nc;
        uint16_t *restrict fenced_hits = chain_u16 + 2 * nc;
        uint8_t *chain_u8 = (uint8_t *)(chain_arena + i32_words + u16_words);
        uint8_t *restrict max_step_reached = chain_u8;
        uint8_t *restrict max_unfenced_step = chain_u8 + nc;

        // 3. Advance active multi-step chains
        for (uint32_t ai = pb->adv_start; ai < pb->adv_end; ai++) {
            const ragel_c_advance_edge *adv = &prog->adv_pool[ai];
            uint32_t cid = adv->chain_id;
            if (cid >= prog->num_chains) continue;
            const ragel_c_chain_meta *cm = &prog->chains[cid];
            uint32_t base = cm->step_base;
            uint32_t k = adv->step_idx;
            uint32_t L = cm->total_steps;
            uint32_t opt_mask = cm->opt_mask;

            if (ragel_match_prev_step_to(step_last_to, base + k - 1, m_from, m_to, adv->max_gap)) {
                if ((cid >> 6) < RAGEL_DIRTY_CHAIN_WORDS) {
                    st->dirty_chain_mask[cid >> 6] |= 1ULL << (cid & 63);
                }
                uint32_t reach_k = ragel_propagate_opt_steps(step_last_to, base, k, L, opt_mask, m_to);
                if ((uint8_t)(reach_k + 1) > max_step_reached[cid]) {
                    max_step_reached[cid] = (uint8_t)(reach_k + 1);
                }
                if (reach_k + 1 == L && m_to > last_hit_end[cid]) {
                    last_hit_end[cid] = m_to;
                    if (chain_hits[cid] < 0xffffU) chain_hits[cid]++;
                    if (is_fenced && fenced_hits[cid] < 0xffffU) fenced_hits[cid]++;
                }
            }

            if (!is_fenced) {
                int32_t orig_start = -1;
                if (ragel_match_prev_step_to_with_start(step_unfenced_to, step_unf_start, base + k - 1, m_from, m_to, adv->max_gap, &orig_start)) {
                    if ((cid >> 6) < RAGEL_DIRTY_CHAIN_WORDS) {
                        st->dirty_chain_mask[cid >> 6] |= 1ULL << (cid & 63);
                    }
                    if (orig_start < 0) orig_start = m_from;
                    uint32_t reach_uk = ragel_propagate_opt_steps_with_start(step_unfenced_to, step_unf_start, base, k, L, opt_mask, m_to, orig_start);
                    if ((uint8_t)(reach_uk + 1) >= max_unfenced_step[cid]) {
                        if ((uint8_t)(reach_uk + 1) > max_unfenced_step[cid] || unfenced_span_from[cid] < 0) {
                            unfenced_span_from[cid] = orig_start;
                            unfenced_span_to[cid] = m_to;
                        }
                        max_unfenced_step[cid] = (uint8_t)(reach_uk + 1);
                    }
                    if (reach_uk + 1 == L && m_to > last_unfenced_end[cid]) {
                        if (unfenced_hits[cid] == 0) {
                            first_span_from[cid] = orig_start;
                            first_span_to[cid] = m_to;
                        }
                        last_unfenced_end[cid] = m_to;
                        unfenced_span_from[cid] = orig_start;
                        unfenced_span_to[cid] = m_to;
                        ragel_record_position(positions, orig_start, m_to);
                        if (unfenced_hits[cid] < 0xffffU) unfenced_hits[cid]++;
                    }
                }
            }
        }

        // 4. Shared entry triggers (step 0)
        for (uint32_t ei = pb->ent_start; ei < pb->ent_end; ei++) {
            uint32_t cid = prog->entry_pool[ei];
            if (cid >= prog->num_chains) continue;
            const ragel_c_chain_meta *cm = &prog->chains[cid];
            uint32_t base = cm->step_base;
            uint32_t L = cm->total_steps;
            uint32_t opt_mask = cm->opt_mask;
            if ((cid >> 6) < RAGEL_DIRTY_CHAIN_WORDS) {
                st->dirty_chain_mask[cid >> 6] |= 1ULL << (cid & 63);
            }

            uint32_t reach0 = ragel_propagate_opt_steps(step_last_to, base, 0, L, opt_mask, m_to);
            if ((uint8_t)(reach0 + 1) > max_step_reached[cid]) {
                max_step_reached[cid] = (uint8_t)(reach0 + 1);
            }
            if (reach0 + 1 == L && m_to > last_hit_end[cid]) {
                last_hit_end[cid] = m_to;
                if (chain_hits[cid] < 0xffffU) chain_hits[cid]++;
                if (is_fenced && fenced_hits[cid] < 0xffffU) fenced_hits[cid]++;
            }

            if (!is_fenced) {
                uint32_t reach_u0 = ragel_propagate_opt_steps_with_start(step_unfenced_to, step_unf_start, base, 0, L, opt_mask, m_to, m_from);
                if ((uint8_t)(reach_u0 + 1) > max_unfenced_step[cid]) {
                    max_unfenced_step[cid] = (uint8_t)(reach_u0 + 1);
                    unfenced_span_from[cid] = m_from;
                    unfenced_span_to[cid] = m_to;
                } else if ((uint8_t)(reach_u0 + 1) == max_unfenced_step[cid] && max_unfenced_step[cid] < (uint8_t)L &&
                           m_to == unfenced_span_to[cid] && (unfenced_span_from[cid] < 0 || m_from < unfenced_span_from[cid])) {
                    unfenced_span_from[cid] = m_from;
                }
                if (reach_u0 + 1 == L && m_to > last_unfenced_end[cid]) {
                    if (unfenced_hits[cid] == 0) {
                        first_span_from[cid] = m_from;
                        first_span_to[cid] = m_to;
                    }
                    last_unfenced_end[cid] = m_to;
                    unfenced_span_from[cid] = m_from;
                    unfenced_span_to[cid] = m_to;
                    ragel_record_position(positions, m_from, m_to);
                    if (unfenced_hits[cid] < 0xffffU) unfenced_hits[cid]++;
                } else if (reach_u0 + 1 == L && m_to == last_unfenced_end[cid] && m_to == unfenced_span_to[cid] && m_from < unfenced_span_from[cid]) {
                    if (unfenced_hits[cid] == 1 && m_to == first_span_to[cid] && m_from < first_span_from[cid]) {
                        first_span_from[cid] = m_from;
                    }
                    unfenced_span_from[cid] = m_from;
                    ragel_record_position(positions, m_from, m_to);
                }
            }
        }
    }
}

static RAGEL_NOINLINE void ragel_ac_commit(
    const ragel_c_prog *prog, const uint8_t *data, int32_t i, int32_t ac_state,
    ragel_c_scan_state *st, ragel_c_track_fixed *tf, int32_t *chain_arena
) {
    const int32_t n = st->n;
    ragel_c_runner *runners = st->runners;
    uint64_t *pend_suffix_flags = tf->pend_suffix_flags;
    uint64_t *pend_suffix_unf = tf->pend_suffix_unf;

    uint32_t os = prog->ac_out_start[ac_state];
    uint32_t oe = prog->ac_out_end[ac_state];
    uint8_t post_zw = 0;
    int has_post_zw = 0;

    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_ac_out *ent = &prog->ac_out_flat[oi];
        int32_t m_from = ragel_ac_start(prog, ent, data, i + 1);
        if (m_from < 0) continue;
        if (ent->kind == RAGEL_AC_TRIM_SUFFIX) {
            uint8_t w = ent->suffix_bit >> 6;
            uint64_t bit = 1ULL << (ent->suffix_bit & 63);
            pend_suffix_flags[w] |= bit;
            if ((st->ctx & RAGEL_CTX_CODE_FENCE_MASK) == 0) pend_suffix_unf[w] |= bit;
            st->has_pending_trim = 1;
            continue;
        }
        if (ent->kind == RAGEL_AC_GLUSHKOV) {
            if (ent->has_pre_class) {
                int width = ragel_prefix_width(prog, ent, data, m_from);
                if (!width) continue;
                m_from -= width;
            }
            if (ent->lead_zw != 0) {
                uint8_t m_zw = ragel_compute_zw_flags(data, n, m_from);
                if ((m_zw & ent->lead_zw) != ent->lead_zw) continue;
            }
            const ragel_c_glushkov *gp = &prog->glushkovs[ent->g_idx];
            const uint64_t *iw = prog->init_words_pool + ent->init_words_off;
            int acc = (int)ent->instant_accept;
            if (!acc && ent->has_cond_accept) {
                if (!has_post_zw) {
                    post_zw = ragel_compute_zw_flags(data, n, i + 1);
                    has_post_zw = 1;
                }
                acc = ragel_check_cond_accept(gp, iw, ent->nword, post_zw);
            }
            if (acc) {
                ragel_apply_pure_binds(
                    prog, data, gp->bind_start, gp->bind_end, m_from, i + 1, st, tf, chain_arena);
            } else if (ent->can_continue) {
                ragel_spawn_runner(runners, &st->num_runners, ent->g_idx, ent->nword, m_from, iw);
            }
            continue;
        }
        ragel_apply_pure_binds(
            prog, data, ent->bind_start, ent->bind_end, m_from, i + 1, st, tf, chain_arena);
    }
}

typedef struct {
    uint16_t raw_soi, trim_soi, sol_strict, sol_indent;
    uint8_t  in_lead_trim, in_line_indent, trim_only;
    int32_t  trim_start, sol_strict_start, sol_indent_start;
    uint16_t raw_soi_hit, trim_soi_hit, sol_strict_hit, sol_indent_hit;
} ragel_trie_step_res;

static inline int ragel_trie_state_pure(const ragel_c_trie *t, uint16_t state, uint8_t tbit, int32_t start_idx, const ragel_c_scan_state *st) {
    uint32_t os = t->out_start[state];
    uint32_t oe = t->out_end[state];
    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_trie_out *ent = &t->out_flat[oi];
        if ((ent->track_mask & tbit) == 0) continue;
        if (ent->after_break && start_idx == 0) continue;
        if (ent->max_len && st->n > ent->max_len) continue;
        if (ent->skip_sub && (st->skip_sub_mask & (UINT64_C(1) << (ent->skip_sub - 1)))) continue;
        if (!ent->pure_ok) return 0;
    }
    return 1;
}

// A dead prefix trie cannot become active between line boundaries.
// Recompute liveness only on entry and after an actual trie transition.
static inline int ragel_trie_live(const ragel_c_scan_state *st) {
    return st->in_lead_trim || st->in_line_indent ||
        (uint16_t)(st->raw_soi_state & st->trim_soi_state &
                   st->sol_strict_state & st->sol_indent_state) != RAGEL_DEAD_DFA_STATE;
}

static RAGEL_NOINLINE int ragel_tries_precheck(
    const ragel_c_prog *prog, const ragel_c_scan_state *st, uint8_t b, int32_t i,
    ragel_trie_step_res *out
) {
    uint16_t raw_soi = st->raw_soi_state;
    uint16_t trim_soi = st->trim_soi_state;
    uint8_t in_lead_trim = st->in_lead_trim;
    uint16_t sol_strict = st->sol_strict_state;
    uint16_t sol_indent = st->sol_indent_state;
    uint8_t in_line_indent = st->in_line_indent;

    // After the start of a trimmed token, only its prefix trie may be
    // left. A line break can restart the line tries. Stage a silent
    // transition until the other machines accept this byte.
    out->trim_only = 0;
    if (trim_soi != RAGEL_DEAD_DFA_STATE && !in_lead_trim && !in_line_indent &&
        (uint16_t)(raw_soi & sol_strict & sol_indent) == RAGEL_DEAD_DFA_STATE &&
        b != '\r' && b != '\n' && (prog->trim_soi.track_mask & (1u << st->track_kind))) {
        const ragel_c_trie *tr = &prog->trim_soi;
        uint32_t v = tr->trans[((uint32_t)trim_soi << tr->alpha_shift) | tr->alpha_map[b]];
        if (!(v & 0x80000000u)) {
            out->trim_only = 1;
            out->trim_soi = (uint16_t)v;
            return 0;
        }
    }

    out->raw_soi = raw_soi;
    out->trim_soi = trim_soi;
    out->in_lead_trim = in_lead_trim;
    out->trim_start = st->trim_start_idx;
    out->sol_strict = sol_strict;
    out->sol_strict_start = st->sol_strict_start;
    out->sol_indent = sol_indent;
    out->sol_indent_start = st->sol_indent_start;
    out->in_line_indent = in_line_indent;
    out->raw_soi_hit = RAGEL_DEAD_DFA_STATE;
    out->trim_soi_hit = RAGEL_DEAD_DFA_STATE;
    out->sol_strict_hit = RAGEL_DEAD_DFA_STATE;
    out->sol_indent_hit = RAGEL_DEAD_DFA_STATE;

    uint8_t tbit = (uint8_t)(1u << st->track_kind);
    if ((prog->raw_soi.track_mask & tbit) && raw_soi != RAGEL_DEAD_DFA_STATE) {
        uint32_t v = prog->raw_soi.trans[((uint32_t)raw_soi << prog->raw_soi.alpha_shift) | prog->raw_soi.alpha_map[b]];
        out->raw_soi = (uint16_t)v;
        if (v & 0x80000000U) {
            if (!ragel_trie_state_pure(&prog->raw_soi, out->raw_soi, tbit, 0, st)) return 1;
            out->raw_soi_hit = out->raw_soi;
        }
    }
    if (prog->trim_soi.track_mask & tbit) {
        if (in_lead_trim) {
            if (!ragel_trim_ws_lut[b]) {
                out->in_lead_trim = 0;
                out->trim_start = i;
                if (trim_soi != RAGEL_DEAD_DFA_STATE) {
                    uint32_t v = prog->trim_soi.trans[((uint32_t)trim_soi << prog->trim_soi.alpha_shift) | prog->trim_soi.alpha_map[b]];
                    out->trim_soi = (uint16_t)v;
                    if (v & 0x80000000U) {
                        if (!ragel_trie_state_pure(&prog->trim_soi, out->trim_soi, tbit, out->trim_start, st)) return 1;
                        out->trim_soi_hit = out->trim_soi;
                    }
                }
            }
        } else if (trim_soi != RAGEL_DEAD_DFA_STATE) {
            uint32_t v = prog->trim_soi.trans[((uint32_t)trim_soi << prog->trim_soi.alpha_shift) | prog->trim_soi.alpha_map[b]];
            out->trim_soi = (uint16_t)v;
            if (v & 0x80000000U) {
                if (!ragel_trie_state_pure(&prog->trim_soi, out->trim_soi, tbit, out->trim_start, st)) return 1;
                out->trim_soi_hit = out->trim_soi;
            }
        }
    }
    if (prog->sol_strict.track_mask & tbit) {
        if (sol_strict != RAGEL_DEAD_DFA_STATE) {
            uint32_t v = prog->sol_strict.trans[((uint32_t)sol_strict << prog->sol_strict.alpha_shift) | prog->sol_strict.alpha_map[b]];
            out->sol_strict = (uint16_t)v;
            if (v & 0x80000000U) {
                if (!ragel_trie_state_pure(&prog->sol_strict, out->sol_strict, tbit, out->sol_strict_start, st)) return 1;
                out->sol_strict_hit = out->sol_strict;
            }
        }
        if (b == '\n' || b == '\r') {
            out->sol_strict = 0;
            out->sol_strict_start = i + 1;
        }
    }
    if (prog->sol_indent.track_mask & tbit) {
        if (b == '\n' || b == '\r') {
            if (sol_indent != RAGEL_DEAD_DFA_STATE && !in_line_indent) {
                uint32_t v = prog->sol_indent.trans[((uint32_t)sol_indent << prog->sol_indent.alpha_shift) | prog->sol_indent.alpha_map[b]];
                out->sol_indent = (uint16_t)v;
                if (v & 0x80000000U) {
                    if (!ragel_trie_state_pure(&prog->sol_indent, out->sol_indent, tbit, out->sol_indent_start, st)) return 1;
                    out->sol_indent_hit = out->sol_indent;
                }
            }
            out->sol_indent = 0;
            out->in_line_indent = 1;
            out->sol_indent_start = i + 1;
        } else if (in_line_indent) {
            if (b != ' ' && b != '\t') {
                out->in_line_indent = 0;
                out->sol_indent_start = i;
                uint32_t v = prog->sol_indent.trans[prog->sol_indent.alpha_map[b]];
                out->sol_indent = (uint16_t)v;
                if (v & 0x80000000U) {
                    if (!ragel_trie_state_pure(&prog->sol_indent, out->sol_indent, tbit, out->sol_indent_start, st)) return 1;
                    out->sol_indent_hit = out->sol_indent;
                }
            }
        } else if (sol_indent != RAGEL_DEAD_DFA_STATE) {
            uint32_t v = prog->sol_indent.trans[((uint32_t)sol_indent << prog->sol_indent.alpha_shift) | prog->sol_indent.alpha_map[b]];
            out->sol_indent = (uint16_t)v;
            if (v & 0x80000000U) {
                if (!ragel_trie_state_pure(&prog->sol_indent, out->sol_indent, tbit, out->sol_indent_start, st)) return 1;
                out->sol_indent_hit = out->sol_indent;
            }
        }
    }
    return 0;
}

static RAGEL_NOINLINE uint64_t ragel_trie_apply_one(
    const ragel_c_trie *t, uint16_t state, int is_exact_soi, int32_t start_idx, uint8_t in_fence,
    ragel_c_scan_state *st,
    uint64_t *flags16, uint64_t *unf_flags16,
    uint64_t *pend_exact_flags, uint64_t *pend_exact_unf
) {
    uint64_t enter = 0;
    uint8_t tbit = (uint8_t)(1u << st->track_kind);
    uint32_t os = t->out_start[state];
    uint32_t oe = t->out_end[state];
    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_trie_out *ent = &t->out_flat[oi];
        if ((ent->track_mask & tbit) == 0) continue;
        if (ent->after_break && start_idx == 0) continue;
        if (ent->max_len && st->n > ent->max_len) continue;
        if (ent->skip_sub && (st->skip_sub_mask & (UINT64_C(1) << (ent->skip_sub - 1)))) continue;
        if (ent->enter_dfa) enter |= UINT64_C(1) << (ent->enter_dfa - 1);
        if (is_exact_soi && ent->exact_trim) {
            uint8_t w = ent->exact_bit >> 6;
            uint64_t bit = 1ULL << (ent->exact_bit & 63);
            pend_exact_flags[w] |= bit;
            if (!in_fence) pend_exact_unf[w] |= bit;
            st->has_pending_trim = 1;
            continue;
        }
        if (ent->has_flag && ent->flag < RAGEL_MAX_FLAGS) {
            uint16_t w = ent->flag >> 6;
            uint64_t bit = 1ULL << (ent->flag & 63);
            flags16[w] |= bit;
            if (!in_fence) unf_flags16[w] |= bit;
            st->dirty_flag_words |= 1U << w;
        }
    }
    return enter;
}

static RAGEL_NOINLINE uint64_t ragel_tries_commit(
    const ragel_c_prog *prog, const ragel_trie_step_res *tres, uint8_t in_fence,
    ragel_c_scan_state *st, uint64_t active_dfa,
    uint64_t *flags16, uint64_t *unf_flags16,
    uint64_t *pend_exact_flags, uint64_t *pend_exact_unf
) {
    uint64_t enter = 0;
    st->raw_soi_state = tres->raw_soi;
    st->trim_soi_state = tres->trim_soi;
    st->in_lead_trim = tres->in_lead_trim;
    st->trim_start_idx = tres->trim_start;
    st->sol_strict_state = tres->sol_strict;
    st->sol_strict_start = tres->sol_strict_start;
    st->sol_indent_state = tres->sol_indent;
    st->sol_indent_start = tres->sol_indent_start;
    st->in_line_indent = tres->in_line_indent;
    if (tres->raw_soi_hit != RAGEL_DEAD_DFA_STATE) {
        enter |= ragel_trie_apply_one(&prog->raw_soi, tres->raw_soi_hit, 0, 0, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    if (tres->trim_soi_hit != RAGEL_DEAD_DFA_STATE) {
        enter |= ragel_trie_apply_one(&prog->trim_soi, tres->trim_soi_hit, 1, tres->trim_start, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    if (tres->sol_strict_hit != RAGEL_DEAD_DFA_STATE) {
        enter |= ragel_trie_apply_one(&prog->sol_strict, tres->sol_strict_hit, 0, tres->sol_strict_start, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    if (tres->sol_indent_hit != RAGEL_DEAD_DFA_STATE) {
        ragel_trie_apply_one(&prog->sol_indent, tres->sol_indent_hit, 0, tres->sol_indent_start, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    enter &= ~active_dfa;
    if (enter) {
        st->new_dfa_mask |= enter;
        for (uint64_t bits = enter; bits; bits &= bits - 1)
            st->dfa_states[__builtin_ctzll(bits)] = 0;
    }
    return enter;
}

static inline void ragel_dfa_effects_arr(
    const ragel_c_dfa_eff *effects, uint32_t eff_start, uint32_t eff_end, ragel_c_scan_state *st,
    uint8_t in_fence, uint64_t *flags16, uint64_t *unf_flags16, int32_t *slots128, int32_t *regs128,
    uint8_t *parked
) {
    for (uint32_t ei = eff_start; ei < eff_end; ei++) {
        const ragel_c_dfa_eff *eff = &effects[ei];
        switch (eff->op) {
            case RAGEL_DFA_EFF_SET_FLAG:
                if (eff->id < RAGEL_MAX_FLAGS) {
                    uint16_t w = eff->id >> 6;
                    uint64_t bit = 1ULL << (eff->id & 63);
                    flags16[w] |= bit;
                    if (!in_fence) unf_flags16[w] |= bit;
                    st->dirty_flag_words |= 1U << w;
                }
                break;
            case RAGEL_DFA_EFF_CLEAR_FLAG:
                if (eff->id < RAGEL_MAX_FLAGS) {
                    uint16_t w = eff->id >> 6;
                    uint64_t bit = 1ULL << (eff->id & 63);
                    flags16[w] &= ~bit;
                    unf_flags16[w] &= ~bit;
                }
                break;
            case RAGEL_DFA_EFF_ADD_SLOT:
                if (eff->id < RAGEL_MAX_SLOTS) {
                    ragel_add_counter(&slots128[eff->id], eff->val);
                    st->dirty_slot_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                }
                break;
            case RAGEL_DFA_EFF_SET_SLOT_MAX:
                if (eff->id < RAGEL_MAX_SLOTS && eff->val > slots128[eff->id]) {
                    slots128[eff->id] = eff->val;
                    st->dirty_slot_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                }
                break;
            case RAGEL_DFA_EFF_SET_REG:
                if (eff->id < RAGEL_MAX_REGS) {
                    regs128[eff->id] = eff->val;
                    st->dirty_reg_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                }
                break;
            case RAGEL_DFA_EFF_ADD_REG:
                if (eff->id < RAGEL_MAX_REGS) {
                    ragel_add_counter(&regs128[eff->id], eff->val);
                    st->dirty_reg_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                }
                break;
            case RAGEL_DFA_EFF_SET_REG_MAX:
                if (eff->id < RAGEL_MAX_REGS && eff->val > regs128[eff->id]) {
                    regs128[eff->id] = eff->val;
                    st->dirty_reg_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                }
                break;
            case RAGEL_DFA_EFF_PARK:
                if (parked) *parked = 1;
                break;
            default:
                break;
        }
    }
}

static inline void ragel_dfa_effects_range(
    const ragel_c_prod *pr, uint32_t eff_start, uint32_t eff_end, ragel_c_scan_state *st,
    uint8_t in_fence, uint64_t *flags16, uint64_t *unf_flags16, int32_t *slots128, int32_t *regs128,
    uint8_t *parked
) {
    ragel_dfa_effects_arr(pr->effects, eff_start, eff_end, st, in_fence, flags16, unf_flags16, slots128, regs128, parked);
}

// Products admitted by the native compiler have only ordered flag,
// slot and register writes. A selected edge does not need another
// transition lookup in the general dispatcher.
static RAGEL_NOINLINE void ragel_dfa_effects(
    const ragel_c_prod *pr, const ragel_c_dfa_trans_eff *ed, ragel_c_scan_state *st,
    uint8_t in_fence, uint64_t *flags16, uint64_t *unf_flags16, int32_t *slots128, int32_t *regs128,
    uint8_t *parked
) {
    ragel_dfa_effects_range(pr, ed->eff_start, ed->eff_end, st, in_fence, flags16, unf_flags16, slots128, regs128, parked);
}

static inline void ragel_apply_pending_map(
    uint64_t mask, int w, const uint16_t *map, uint8_t map_len,
    uint64_t *dst_flags, uint32_t *dirty_words
) {
    while (mask != 0) {
        int bit = __builtin_ctzll(mask);
        mask &= mask - 1;
        uint32_t idx = (uint32_t)(w * 64 + bit);
        if (idx < (uint32_t)map_len) {
            uint16_t f = map[idx];
            uint16_t fw = f >> 6;
            if (fw < RAGEL_FLAG_WORDS) {
                dst_flags[fw] |= 1ULL << (f & 63);
                *dirty_words |= 1U << fw;
            }
        }
    }
}

static inline void ragel_apply_track_eof(
    const ragel_c_prog *prog, ragel_c_scan_state *st, ragel_c_track_fixed *tf,
    const uint8_t *data, int32_t n, const uint64_t *mask4
) {
    if (RAGEL_UNLIKELY(st->has_pending_trim)) {
        for (int w = 0; w < RAGEL_PENDING_WORDS; w++) {
            uint64_t pm = tf->pend_exact_flags[w];
            if (pm) ragel_apply_pending_map(pm, w, prog->exact_flag_map, prog->exact_flag_len, tf->flags, &st->dirty_flag_words);
            uint64_t pum = tf->pend_exact_unf[w];
            if (pum) ragel_apply_pending_map(pum, w, prog->exact_flag_map, prog->exact_flag_len, tf->unf_flags, &st->dirty_flag_words);
            uint64_t sm = tf->pend_suffix_flags[w];
            if (sm) ragel_apply_pending_map(sm, w, prog->suffix_flag_map, prog->suffix_flag_len, tf->flags, &st->dirty_flag_words);
            uint64_t sum = tf->pend_suffix_unf[w];
            if (sum) ragel_apply_pending_map(sum, w, prog->suffix_flag_map, prog->suffix_flag_len, tf->unf_flags, &st->dirty_flag_words);
        }
    }
    uint8_t in_fence = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
    uint64_t epm = prog->eof_prod_mask;
    while (epm != 0) {
        int pi = __builtin_ctzll(epm);
        epm &= epm - 1;
        const ragel_c_prod *pr = &prog->prods[pi];
        uint16_t ps = st->prod_states[pi];
        if (ps < pr->eof_len) {
            uint32_t es = pr->eof_start[ps];
            uint32_t ee = pr->eof_end[ps];
            if (es < ee) {
                ragel_dfa_effects_range(pr, es, ee, st, in_fence, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
            }
        }
    }
    uint64_t edm = (st->dfa_entered_mask | st->new_dfa_mask) & prog->eof_dfa_mask;
    while (edm != 0) {
        int id = __builtin_ctzll(edm);
        edm &= edm - 1;
        const ragel_c_prod *pr = &prog->s_dfas[id];
        uint16_t ds = st->dfa_states[id];
        if (ds != RAGEL_DEAD_DFA_STATE && ds < pr->eof_len) {
            uint32_t es = pr->eof_start[ds];
            uint32_t ee = pr->eof_end[ds];
            if (es < ee) {
                ragel_dfa_effects_range(pr, es, ee, st, in_fence, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
            }
        }
    }
    (void)data; (void)n; (void)mask4;
    st->eof_done = 1;
}

/* Only pure transitions reach this loop. Apply each active product once,
 * in index order, after the byte's trie, runner, AC and fence effects. */
static RAGEL_NOINLINE uint64_t ragel_dfa_bank_commit(
    const ragel_c_prod *bank, uint16_t *states, ragel_c_scan_state *st, uint64_t active_prod, uint8_t b,
    uint8_t in_fence, uint64_t *flags16, uint64_t *unf_flags16, int32_t *slots128, int32_t *regs128
) {
    uint64_t pm = active_prod;
    while (pm != 0) {
        int pi = __builtin_ctzll(pm);
        pm &= pm - 1;
        const ragel_c_prod *pr = &bank[pi];
        uint16_t cur = states[pi];
        if (cur == pr->dead_state) {
            active_prod &= ~(1ULL << pi);
            continue;
        }
        uint32_t v = pr->trans[((uint32_t)cur << pr->alpha_shift) | pr->alpha_map[b]];
        uint16_t ns = (uint16_t)v;
        uint8_t parked = 0;
        if (RAGEL_UNLIKELY(v & 0x80000000U)) {
            const ragel_c_dfa_trans_eff *ed = &pr->eff_table[v & 0x7fffffffU];
            ns = ed->next_state;
            ragel_dfa_effects(pr, ed, st, in_fence, flags16, unf_flags16, slots128, regs128, &parked);
        }
        states[pi] = ns;
        if (ns == pr->dead_state || parked) active_prod &= ~(1ULL << pi);
    }
    return active_prod;
}

#define ragel_prods_commit(prog, st, active_prod, b, in_fence, flags16, unf_flags16, slots128, regs128) \
    ragel_dfa_bank_commit((prog)->prods, (st)->prod_states, st, active_prod, b, in_fence, flags16, unf_flags16, slots128, regs128)

static inline uint32_t ragel_prod_next(const ragel_c_prod *pr, uint16_t state, uint8_t b) {
    return pr->trans[((uint32_t)state << pr->alpha_shift) | pr->alpha_map[b]];
}

static inline RAGEL_FORCEINLINE uint64_t ragel_prods_step(
    const ragel_c_prog *prog, ragel_c_scan_state *st, uint64_t active_prod, uint8_t b,
    uint8_t in_fence, uint64_t *flags16, uint64_t *unf_flags16, int32_t *slots128, int32_t *regs128
) {
    /* Small sets of product machines dominate the raw stream. Read all
     * their candidate states before mutating any. Effects take the
     * original ordered commit path from an unmodified start state. */
    if ((active_prod & (active_prod - 1)) == 0) {
        // Called with a nonempty mask. One live product needs no staging.
        unsigned index = (unsigned)__builtin_ctzll(active_prod);
        const ragel_c_prod *p = &prog->prods[index];
        uint32_t x = ragel_prod_next(p, st->prod_states[index], b);
        if (RAGEL_LIKELY(!(x >> 31))) {
            st->prod_states[index] = (uint16_t)x;
            return x == p->dead_state ? 0 : active_prod;
        }
    } else if (RAGEL_LIKELY(active_prod == 3)) {
        const ragel_c_prod *p = prog->prods;
        uint32_t x = ragel_prod_next(&p[0], st->prod_states[0], b);
        uint32_t y = ragel_prod_next(&p[1], st->prod_states[1], b);
        if (RAGEL_LIKELY(((x | y) >> 31) == 0)) {
            st->prod_states[0] = (uint16_t)x;
            st->prod_states[1] = (uint16_t)y;
            return (x != p[0].dead_state) | ((y != p[1].dead_state) << 1);
        }
    } else if (RAGEL_LIKELY(active_prod == 7)) {
        // All three live. Their pure transitions are independent.
        const ragel_c_prod *p = prog->prods;
        uint32_t x = ragel_prod_next(&p[0], st->prod_states[0], b);
        uint32_t y = ragel_prod_next(&p[1], st->prod_states[1], b);
        uint32_t z = ragel_prod_next(&p[2], st->prod_states[2], b);
        if (RAGEL_LIKELY(((x | y | z) >> 31) == 0)) {
            st->prod_states[0] = (uint16_t)x;
            st->prod_states[1] = (uint16_t)y;
            st->prod_states[2] = (uint16_t)z;
            return (x != p[0].dead_state) | ((y != p[1].dead_state) << 1) | ((z != p[2].dead_state) << 2);
        }
    } else if (active_prod <= 7) {
        uint32_t next[3] = {0, 0, 0};
        for (unsigned pi = 0; pi < 3; ++pi) {
            if (active_prod & (1U << pi)) {
                next[pi] = ragel_prod_next(&prog->prods[pi], st->prod_states[pi], b);
            }
        }
        if (RAGEL_LIKELY(((next[0] | next[1] | next[2]) >> 31) == 0)) {
            for (unsigned pi = 0; pi < 3; ++pi) {
                if (active_prod & (1U << pi)) {
                    st->prod_states[pi] = (uint16_t)next[pi];
                    if (next[pi] == prog->prods[pi].dead_state) active_prod &= ~(1ULL << pi);
                }
            }
            return active_prod;
        }
    }
    return ragel_prods_commit(prog, st, active_prod, b, in_fence, flags16, unf_flags16, slots128, regs128);
}

static inline RAGEL_FORCEINLINE uint64_t ragel_dfas_step(
    const ragel_c_prog *prog, ragel_c_scan_state *st, uint64_t active_dfa, uint8_t b,
    uint8_t in_fence, uint64_t *flags16, uint64_t *unf_flags16, int32_t *slots128, int32_t *regs128
) {
    if ((active_dfa & (active_dfa - 1)) == 0) {
        unsigned index = (unsigned)__builtin_ctzll(active_dfa);
        const ragel_c_prod *p = &prog->s_dfas[index];
        uint16_t cur = st->dfa_states[index];
        if (RAGEL_UNLIKELY(cur == p->dead_state)) return 0;
        uint32_t x = ragel_prod_next(p, cur, b);
        if (RAGEL_LIKELY(!(x >> 31))) {
            st->dfa_states[index] = (uint16_t)x;
            return x == p->dead_state ? 0 : active_dfa;
        }
    }
    return ragel_dfa_bank_commit(prog->s_dfas, st->dfa_states, st, active_dfa, b,
                                 in_fence, flags16, unf_flags16, slots128, regs128);
}

#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
static inline double ragel_win24_finish(double sum) {
    /* STDC FP_CONTRACT OFF forbids FMA contraction without a stack spill barrier. */
    double scaled = sum * (1.0 / 24.0);
    double h = ragel_win24_log2_24 - scaled;
    return h < 0.0 ? 0.0 : h;
}
#pragma STDC FP_CONTRACT DEFAULT
#else
static inline double ragel_win24_finish(double sum) {
    /* volatile rounding barrier: forbid FMA contraction (GCC defaults to -ffp-contract=fast on
     * arm64), keeping C99 bit-exact with the Pure-Go float64() barrier on every GOARCH. */
    volatile double scaled = sum * (1.0 / 24.0);
    double h = ragel_win24_log2_24 - scaled;
    return h < 0.0 ? 0.0 : h;
}
#endif

// All consumers see the windows in input order, including the first
// and last quantized values when content statistics are requested.
static inline void ragel_win24_commit(ragel_c_scan_state *st, ragel_c_content *content, double h) {
    if (content) {
        uint32_t q = (uint32_t)(h * 4096 + 0.5);
        if (!content->windows) content->first_window = q;
        content->windows++;
        content->last_window = q;
        content->window_sum += q;
        content->window_squares += (uint64_t)q * q;
    }
    if (h < st->min_win_entropy) st->min_win_entropy = h;
    if (h > st->max_win_entropy) st->max_win_entropy = h;
    st->has_win_entropy = 1;
}

static RAGEL_NOINLINE double ragel_win24_entropy(const uint8_t *seg, uint8_t *f) {
    // Map each byte to its one-based first position. Only a repeat
    // sets a nonzero bit: a singleton contributes exactly +0. Visit
    // those bits in order to preserve the original floating-point sum.
    uint8_t counts[32] = {0};
    uint32_t repeated = 0;
#if defined(__clang__)
#pragma clang loop unroll(full)
#elif defined(__GNUC__) && __GNUC__ >= 8
#pragma GCC unroll 24
#endif
    for (unsigned i = 1; i <= 24; i++) {
        uint8_t b = seg[i - 1], first = f[b];
        uint8_t slot = first ? first : (uint8_t)i;
        f[b] = slot;
        counts[slot]++;
        repeated |= 1u << first;
    }
    memset(f, 0, 256);
    double sum = 0.0;
    for (repeated &= ~1u; repeated; repeated &= repeated - 1) {
        unsigned slot = __builtin_ctz(repeated);
        sum += ragel_win24_clog2c[counts[slot]];
    }
    return ragel_win24_finish(sum);
}


/* Outside a run, non-body bytes have no effect. Inside a run, a body
 * byte extends it implicitly through its position. Padding and partial
 * priority prefixes require a transition for either input class (0 or 1).
 * Recompute this local cache on every return from the Go slow path. */
static inline uint8_t ragel_b64_skip_class(const ragel_c_scan_state *st) {
    if (st->b64_cur_pad | st->b64_pfx_active | st->b64_pfx_pos) return 2;
    return (uint8_t)(st->b64_cur_start >= 0);
}

static RAGEL_NOINLINE void ragel_b64_prefix(const ragel_c_prog *p, ragel_c_scan_state *st, uint8_t b, int32_t i, uint8_t in_fence) {
    if (!st->b64_pfx_matched) {
        if (st->b64_pfx_active) {
            if (ragel_b64_body_lut[b]) {
                st->b64_pfx_end = i + 1;
            } else {
                int32_t l = st->b64_pfx_end - st->b64_pfx_start;
                if (l >= 12 && l <= 320) {
                    st->b64_pfx_matched = 1;
                }
                st->b64_pfx_active = 0;
                st->b64_pfx_pos = 0;
            }
        }
        if (!st->b64_pfx_matched && !st->b64_pfx_active) {
            const uint8_t p0 = p->b64_pfx[0];
            const uint8_t p1 = p->b64_pfx[1];
            const uint8_t p2 = p->b64_pfx[2];
            int32_t pp = st->b64_pfx_pos;
            if (pp == 0) {
                if (b == p0) st->b64_pfx_pos = 1;
            } else if (pp == 1) {
                if (b == p1) st->b64_pfx_pos = 2;
                else if (b == p0) st->b64_pfx_pos = 1;
                else st->b64_pfx_pos = 0;
            } else {
                if (b == p2) {
                    st->b64_pfx_active = 1;
                    st->b64_pfx_start = i - 2;
                    st->b64_pfx_end = i + 1;
                    st->b64_pfx_in_fence = in_fence;
                    st->b64_pfx_pos = 0;
                } else if (p0 == p1 && b == p0) {
                    st->b64_pfx_pos = 2;
                } else if (b == p0) {
                    st->b64_pfx_pos = 1;
                } else {
                    st->b64_pfx_pos = 0;
                }
            }
        }
    }
}

static inline RAGEL_FORCEINLINE void ragel_b64_step(const ragel_c_prog *p, ragel_c_scan_state *st, uint8_t b, int32_t i, uint8_t in_fence) {
    if (p->b64_pfx_len == 3 && (b == p->b64_pfx0 || st->b64_pfx_pos || st->b64_pfx_active))
        ragel_b64_prefix(p, st, b, i, in_fence);

    if (ragel_b64_body_lut[b]) {
        if (st->b64_cur_pad > 0) {
            int32_t l = i - st->b64_cur_start;
            if (l >= 12 && l > st->b64_best_to - st->b64_best_from) {
                st->b64_best_from = st->b64_cur_start;
                st->b64_best_to = i;
                st->b64_best_in_fence = st->b64_cur_in_fence;
            }
            st->b64_cur_start = i;
            st->b64_cur_pad = 0;
            st->b64_cur_in_fence = in_fence;
        } else if (st->b64_cur_start < 0) {
            st->b64_cur_start = i;
            st->b64_cur_in_fence = in_fence;
        }
    } else if (b == '=') {
        if (st->b64_cur_start >= 0 && st->b64_cur_pad < 2) {
            st->b64_cur_pad++;
            if (st->b64_cur_pad == 2) {
                int32_t end = i + 1;
                int32_t l = end - st->b64_cur_start;
                if (l >= 12 && l > st->b64_best_to - st->b64_best_from) {
                    st->b64_best_from = st->b64_cur_start;
                    st->b64_best_to = end;
                    st->b64_best_in_fence = st->b64_cur_in_fence;
                }
                st->b64_cur_start = -1;
                st->b64_cur_pad = 0;
            }
        }
    } else if (st->b64_cur_start >= 0) {
        int32_t l = i - st->b64_cur_start;
        if (st->b64_cur_pad > 0) {
            if (l >= 12 && l > st->b64_best_to - st->b64_best_from) {
                st->b64_best_from = st->b64_cur_start;
                st->b64_best_to = i;
                st->b64_best_in_fence = st->b64_cur_in_fence;
            }
        } else if (l > st->b64_best_to - st->b64_best_from) {
            st->b64_best_from = st->b64_cur_start;
            st->b64_best_to = i;
            st->b64_best_in_fence = st->b64_cur_in_fence;
        }
        st->b64_cur_start = -1;
        st->b64_cur_pad = 0;
    }
}

static inline RAGEL_FORCEINLINE void ragel_morph_bracket_quote(ragel_c_scan_state *st, uint8_t mb, uint8_t b) {
    st->prev_case = 0;
    switch (mb) {
        case 3:
            st->round_depth++;
            if (st->round_depth > st->raw_max_nest) st->raw_max_nest = st->round_depth;
            st->cur_bracket_depth++;
            break;
        case 4:
            if (st->round_depth > 0) st->round_depth--;
            else st->bracket_imb++;
            if (st->cur_bracket_depth > 0) st->cur_bracket_depth--;
            break;
        case 5:
            st->sq_depth++;
            if (st->sq_depth > st->raw_max_nest) st->raw_max_nest = st->sq_depth;
            st->cur_bracket_depth++;
            break;
        case 6:
            if (st->sq_depth > 0) st->sq_depth--;
            else st->bracket_imb++;
            if (st->cur_bracket_depth > 0) st->cur_bracket_depth--;
            break;
        case 7:
            st->curly_depth++;
            if (st->curly_depth > st->raw_max_nest) st->raw_max_nest = st->curly_depth;
            st->cur_bracket_depth++;
            break;
        case 8:
            if (st->curly_depth > 0) st->curly_depth--;
            else st->bracket_imb++;
            if (st->cur_bracket_depth > 0) st->cur_bracket_depth--;
            break;
        case 9:
            if (st->cur_quote_byte == 0) st->cur_quote_byte = b;
            else if (st->cur_quote_byte == b) st->cur_quote_byte = 0;
            break;
    }
}



#ifdef RAGEL_BLOCK_STATS
#ifdef RAGEL_RAW_NEON
// Consecutive 24-byte windows at stride 12 share one complete half.
// Retain that half's bytes, frequencies and preceding occurrence tags
// in registers. Each new half supplies just 12 bytes, including at EOF.
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif
static RAGEL_NOINLINE void ragel_win24_run(
    const uint8_t *data, uint8_t *last, ragel_c_scan_state *st, unsigned windows, ragel_c_content *content
) {
    // Zero means unseen. Reuse caller's zeroed 256-byte histogram to avoid
    // stack zeroing; defer log2 finish to two calls when content == NULL.
    uint8x16_t left = vdupq_n_u8(0), left_freq = left, left_prev = left;
    double min_sum = 1e30, max_sum = -1.0;
    const uint8x16_t one = vdupq_n_u8(1);
    for (unsigned j = 0; j <= windows; ++j) {
        const uint8_t *rp = data + 12 * j;
        uint8x16_t right = vdupq_n_u8(0);
        memcpy(&right, rp, 12);
        uint8_t tag = (uint8_t)(j + 1);
        uint64_t p_lo = 0, p_hi = 0;
#define WIN24_RP_LO(k) do { uint8_t _b = rp[k]; p_lo |= (uint64_t)last[_b] << ((k) * 8); last[_b] = tag; } while (0)
#define WIN24_RP_HI(k) do { uint8_t _b = rp[8 + (k)]; p_hi |= (uint64_t)last[_b] << ((k) * 8); last[_b] = tag; } while (0)
        WIN24_RP_LO(0); WIN24_RP_LO(1); WIN24_RP_LO(2); WIN24_RP_LO(3);
        WIN24_RP_LO(4); WIN24_RP_LO(5); WIN24_RP_LO(6); WIN24_RP_LO(7);
        WIN24_RP_HI(0); WIN24_RP_HI(1); WIN24_RP_HI(2); WIN24_RP_HI(3);
#undef WIN24_RP_LO
#undef WIN24_RP_HI
        uint8x16_t right_prev = vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(p_lo), vcreate_u64(p_hi)));
        // Pure NEON lane broadcasts + balanced reduction tree (avoids GPR->NEON
        // dup stalls and the 12-deep serial vsubq dependency chain).
#define WIN24_ER(k) vceqq_u8(right, vdupq_laneq_u8(right, k))
#define WIN24_EL(k) vceqq_u8(left,  vdupq_laneq_u8(right, k))
        uint8x16_t r0 = vaddq_u8(vaddq_u8(WIN24_ER(0), WIN24_ER(1)), WIN24_ER(2));
        uint8x16_t r1 = vaddq_u8(vaddq_u8(WIN24_ER(3), WIN24_ER(4)), WIN24_ER(5));
        uint8x16_t r2 = vaddq_u8(vaddq_u8(WIN24_ER(6), WIN24_ER(7)), WIN24_ER(8));
        uint8x16_t r3 = vaddq_u8(vaddq_u8(WIN24_ER(9), WIN24_ER(10)), WIN24_ER(11));
        uint8x16_t right_freq = vreinterpretq_u8_s8(
            vnegq_s8(vreinterpretq_s8_u8(vaddq_u8(vaddq_u8(r0, r1), vaddq_u8(r2, r3))))
        );
        if (j) {
            uint8x16_t l0 = vaddq_u8(vaddq_u8(WIN24_EL(0), WIN24_EL(1)), WIN24_EL(2));
            uint8x16_t l1 = vaddq_u8(vaddq_u8(WIN24_EL(3), WIN24_EL(4)), WIN24_EL(5));
            uint8x16_t l2 = vaddq_u8(vaddq_u8(WIN24_EL(6), WIN24_EL(7)), WIN24_EL(8));
            uint8x16_t l3 = vaddq_u8(vaddq_u8(WIN24_EL(9), WIN24_EL(10)), WIN24_EL(11));
            uint8x16_t total = vsubq_u8(left_freq, vaddq_u8(vaddq_u8(l0, l1), vaddq_u8(l2, l3)));
            // A previous tag below j means first occurrence in this
            // window. For a first occurrence on the right, its local
            // frequency already covers the whole window.
            uint8x16_t start = vdupq_n_u8((uint8_t)j);
            uint32_t mask = raw_bits_pair(
                vandq_u8(vcltq_u8(left_prev, start), vcgtq_u8(total, one)),
                vandq_u8(vcltq_u8(right_prev, start), vcgtq_u8(right_freq, one))
            ) & 0x0fff0fffu;
            uint8_t freq[32];
            vst1q_u8(freq, total);
            vst1q_u8(freq + 16, right_freq);
            freq[31] = 0;
            // Visit only repeated bytes in exact first-occurrence order;
            // 4-way sentinel unroll reduces unpredictable loop-exit branches.
            double sum = 0.0;
            if (mask) {
                const uint32_t sent = 1u << 31;
                do {
                    uint32_t b0 = (uint32_t)__builtin_ctz(mask); mask &= mask - 1;
                    uint32_t b1 = (uint32_t)__builtin_ctz(mask | sent); mask &= mask - 1;
                    uint32_t b2 = (uint32_t)__builtin_ctz(mask | sent); mask &= mask - 1;
                    uint32_t b3 = (uint32_t)__builtin_ctz(mask | sent); mask &= mask - 1;
                    sum += ragel_win24_clog2c[freq[b0]];
                    sum += ragel_win24_clog2c[freq[b1]];
                    sum += ragel_win24_clog2c[freq[b2]];
                    sum += ragel_win24_clog2c[freq[b3]];
                } while (mask);
            }
            if (content != NULL) {
                ragel_win24_commit(st, content, ragel_win24_finish(sum));
            } else {
                if (sum < min_sum) min_sum = sum;
                if (sum > max_sum) max_sum = sum;
            }
        }
#undef WIN24_ER
#undef WIN24_EL
        left = right;
        left_freq = right_freq;
        left_prev = right_prev;
    }
    memset(last, 0, 256);
    if (content == NULL) {
        ragel_win24_commit(st, NULL, ragel_win24_finish(max_sum));
        ragel_win24_commit(st, NULL, ragel_win24_finish(min_sum));
    }
}
#if defined(__clang__)
#pragma STDC FP_CONTRACT DEFAULT
#endif
#endif

// In each band of twelve, a byte belongs to one or two adjacent windows.
// Accumulate the suffix counts from right to left. Each byte of counts
// is a separate counter, with at most 24 increments and no carry.
static inline RAGEL_FORCEINLINE void ragel_win24_band(
    const uint8_t *data, unsigned base, uint32_t lanes,
    uint8_t *next, uint32_t *counts, uint64_t *left, uint64_t *right
) {
#if defined(__clang__)
#pragma clang loop unroll_count(12)
#elif defined(__GNUC__) && __GNUC__ >= 8
#pragma GCC unroll 12
#endif
    for (unsigned i = base + 12; i > base;) {
        --i;
        unsigned b = data[i], p = next[b];
        next[b] = (uint8_t)i;
        counts[i] = counts[p] + lanes;
        // Discard the successor when it is in this window. Otherwise
        // discard i itself, since it has no later equal byte here.
        if (left) *left |= UINT64_C(1) << (p < base + 12 ? p : i);
        if (right) *right |= UINT64_C(1) << (p < base + 24 ? p : i);
    }
}

// Up to four windows at stride twelve cover sixty bytes. Slot 63
// is the empty suffix, also used when a reduction finishes early.
static RAGEL_NOINLINE void ragel_win24_overlap(
    const uint8_t *data, ragel_c_scan_state *st, int four, ragel_c_content *content
) {
    uint8_t next[256];
    uint32_t counts[64];
    uint64_t a = 0, b = 0, c = 0, d = 0;
    memset(next, 63, sizeof(next));
    counts[63] = 0;
    // The fourth lane is ignored if only three windows are complete.
    if (four) ragel_win24_band(data, 48, 0x01000000u, next, counts, &d, NULL);
    ragel_win24_band(data, 36, 0x01010000u, next, counts, &c, &d);
    ragel_win24_band(data, 24, 0x00010100u, next, counts, &b, &c);
    ragel_win24_band(data, 12, 0x00000101u, next, counts, &a, &b);
    ragel_win24_band(data,  0, 0x00000001u, next, counts, NULL, &a);

    // Only the first occurrence of a repeated byte survives. Retire it
    // in original byte order, separately for each floating-point sum.
    const uint64_t mask = 0xffffffu, sentinel = UINT64_C(1) << 63;
    a = ~a & mask;
    b = ~b & (mask << 12);
    c = ~c & (mask << 24);
    d = four ? ~d & (mask << 36) : 0;
    double sa = 0, sb = 0, sc = 0, sd = 0;
    while (a | b | c | d) {
        sa += ragel_win24_clog2c[counts[__builtin_ctzll(a | sentinel)] & 255u];
        sb += ragel_win24_clog2c[(counts[__builtin_ctzll(b | sentinel)] >> 8) & 255u];
        sc += ragel_win24_clog2c[(counts[__builtin_ctzll(c | sentinel)] >> 16) & 255u];
        sd += ragel_win24_clog2c[counts[__builtin_ctzll(d | sentinel)] >> 24];
        a &= a - 1;
        b &= b - 1;
        c &= c - 1;
        d &= d - 1;
    }
    if (content != NULL) {
        const double h[4] = {ragel_win24_finish(sa), ragel_win24_finish(sb),
                             ragel_win24_finish(sc), ragel_win24_finish(sd)};
        for (unsigned j = 0; j < 3u + four; ++j)
            ragel_win24_commit(st, content, h[j]);
    } else {
        double lo = sa < sb ? sa : sb;
        double hi = sa > sb ? sa : sb;
        if (sc < lo) lo = sc;
        if (sc > hi) hi = sc;
        if (four) {
            if (sd < lo) lo = sd;
            if (sd > hi) hi = sd;
        }
        ragel_win24_commit(st, NULL, ragel_win24_finish(hi));
        ragel_win24_commit(st, NULL, ragel_win24_finish(lo));
    }
}

// Advance two independent histograms in the same loop. Both windows
// must already be committed, even when they overlap. The slot numbers
// and floating-point additions stay local to each window.
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif
static RAGEL_NOINLINE int32_t ragel_win24_strided(
    const uint8_t *data, int32_t wi, int32_t limit, int32_t step,
    uint8_t *f, ragel_c_scan_state *st, ragel_c_content *content
) {
    uint8_t g[256] = {0};
    double min_sum = 1e30, max_sum = -1.0;
    int any = 0;
    while (wi >= 23 && wi < limit && step < limit - wi) {
        const uint8_t *a = data + (wi - 23);
        const uint8_t *b = data + (wi + step - 23);
        uint8_t left[32] = {0}, right[32] = {0};
        uint32_t ma = 0, mb = 0;
#if defined(__clang__)
#pragma clang loop unroll_count(4)
#elif defined(__GNUC__) && __GNUC__ >= 8
#pragma GCC unroll 4
#endif
        for (unsigned i = 1; i <= 24; ++i) {
            uint8_t x = a[i - 1], y = b[i - 1];
            unsigned p = f[x], q = g[y];
            unsigned l = p ? p : i, r = q ? q : i;
            f[x] = (uint8_t)l;
            g[y] = (uint8_t)r;
            left[l]++;
            right[r]++;
            ma |= 1u << p;
            mb |= 1u << q;
        }
        memset(f, 0, 256);
        memset(g, 0, 256);
        double sa = 0.0, sb = 0.0;
        ma &= ~1u;
        mb &= ~1u;
        while (ma | mb) {
            sa += ragel_win24_clog2c[left[__builtin_ctz(ma | (1u << 31))]];
            sb += ragel_win24_clog2c[right[__builtin_ctz(mb | (1u << 31))]];
            ma &= ma - 1;
            mb &= mb - 1;
        }
        if (content != NULL) {
            ragel_win24_commit(st, content, ragel_win24_finish(sa));
            ragel_win24_commit(st, content, ragel_win24_finish(sb));
        } else {
            double lo = sa < sb ? sa : sb;
            double hi = sa > sb ? sa : sb;
            if (lo < min_sum) min_sum = lo;
            if (hi > max_sum) max_sum = hi;
            any = 1;
        }
        int32_t next = wi + step;
        wi = step <= INT32_MAX - next ? next + step : -1;
    }
    if (any) {
        ragel_win24_commit(st, NULL, ragel_win24_finish(max_sum));
        ragel_win24_commit(st, NULL, ragel_win24_finish(min_sum));
    }
    return wi;
}
#if defined(__clang__)
#pragma STDC FP_CONTRACT DEFAULT
#endif
#endif


static inline uint64_t sketch_hash3(uint64_t g3) {
    uint64_t h = (g3 ^ 0x517cc1b727220a95ULL) * 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    return h ^ (h >> 31);
}

static inline uint64_t sketch_hash4(uint64_t g4) {
    uint64_t h = (g4 ^ 0x9e3779b97f4a7c15ULL) * 0x94d049bb133111ebULL;
    return h ^ (h >> 29);
}

static inline RAGEL_FORCEINLINE void sketch_byte(ragel_c_sketch *s, uint8_t b) {
    uint8_t lb = ragel_lower_lut[b];
    if (RAGEL_LIKELY(s->cnt >= 3)) {
        uint64_t h = sketch_hash3(s->g3);
        uint64_t g4 = (s->g3 << 8) | lb;
        uint64_t h4 = sketch_hash4(g4);
        s->acc[h % 12] += (h & 32) ? -1.0f : 1.0f;
        s->acc[h4 % 12] += (h4 & 64) ? -0.75f : 0.75f;
        s->g3 = g4 & 0xffffff;
    } else if (s->cnt == 0) {
        s->b0 = lb;
    } else if (s->cnt == 1) {
        s->b1 = lb;
    } else {
        s->g3 = (uint64_t)s->b0 << 16 | (uint64_t)s->b1 << 8 | lb;
    }
    s->cnt++;
}

#if defined(RAGEL_RAW_NEON) && defined(__aarch64__) && defined(__AARCH64EL__)
// Keep the 3-gram and 4-gram updates in independent accumulators.
// Both lanes still contribute exact integer quarters to the same 12 bins.
static inline RAGEL_FORCEINLINE void sketch_lane_pair(int32_t *q3, int32_t *q4, uint32_t g4) {
    uint64_t h = sketch_hash3(g4 >> 8);
    q3[h % 12] += (h & 32) ? -4 : 4;
    uint64_t h4 = sketch_hash4(g4);
    q4[h4 % 12] += (h4 & 64) ? -3 : 3;
}

static inline RAGEL_FORCEINLINE uint64_t sketch_group4(int32_t q[4][12], uint64_t prev, uint32_t next) {
    uint64_t g = (prev << 32) | next;
    sketch_lane_pair(q[0], q[1], (uint32_t)(g >> 24));
    sketch_lane_pair(q[2], q[3], (uint32_t)(g >> 16));
    sketch_lane_pair(q[0], q[1], (uint32_t)(g >> 8));
    sketch_lane_pair(q[2], q[3], (uint32_t)g);
    return g;
}
#else
static inline void sketch_lane(int32_t *q, uint32_t g4) {
    uint64_t h = sketch_hash3(g4 >> 8);
    q[h % 12] += (h & 32) ? -4 : 4;
    uint64_t h4 = sketch_hash4(g4);
    q[h4 % 12] += (h4 & 64) ? -3 : 3;
}
#endif

// A byte contributes at most 7 quarters. Through 2^24 quarters all
// intermediate sums are exactly representable in float32, even if both
// grams always collide. Count the entire stream across yields. Once a
// block could cross the bound preserve the original order on every byte.
#ifdef RAGEL_RAW_AVX2
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
static inline int ragel_has_avx2_sketch(void) {
    static int cached = -1;
    int v = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (RAGEL_UNLIKELY(v < 0)) {
        __builtin_cpu_init();
        v = (__builtin_cpu_supports("avx2") && __builtin_cpu_supports("popcnt")) ? 1 : 0;
        __atomic_store_n(&cached, v, __ATOMIC_RELAXED);
    }
    return v;
}
#endif
#if defined(__x86_64__) && !defined(_WIN32) && (defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 7))
#define RAGEL_SKETCH_AVX512 1
static inline int ragel_has_avx512_sketch(void) {
    static int cached = -1;
    int v = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (RAGEL_UNLIKELY(v < 0)) {
        __builtin_cpu_init();
        v = (__builtin_cpu_supports("avx512f") &&
             __builtin_cpu_supports("avx512dq") &&
             __builtin_cpu_supports("avx512bw") &&
             __builtin_cpu_supports("avx512vl") &&
             __builtin_cpu_supports("popcnt")) ? 1 : 0;
        __atomic_store_n(&cached, v, __ATOMIC_RELAXED);
    }
    return v;
}

__attribute__((target("avx512f,avx512dq,avx512bw,avx512vl,popcnt")))
static inline __m512i sketch_rem12_avx512(__m512i h) {
    const __m512i mask28 = _mm512_set1_epi64(0x0fffffffLL);
    const __m512i magic3 = _mm512_set1_epi64(0x55555556LL);
    const __m512i mask2  = _mm512_set1_epi64(3LL);
    __m512i x = _mm512_srli_epi64(h, 2);
    __m512i u = _mm512_add_epi64(
                    _mm512_add_epi64(_mm512_and_si512(x, mask28),
                                     _mm512_and_si512(_mm512_srli_epi64(x, 28), mask28)),
                    _mm512_srli_epi64(x, 56));
    __m512i q = _mm512_srli_epi64(_mm512_mul_epu32(u, magic3), 32);
    __m512i r = _mm512_sub_epi64(_mm512_sub_epi64(u, q), _mm512_slli_epi64(q, 1));
    return _mm512_or_si512(_mm512_slli_epi64(r, 2), _mm512_and_si512(h, mask2));
}

__attribute__((target("avx512f,avx512dq,avx512bw,avx512vl,popcnt")))
static RAGEL_NOINLINE unsigned ragel_sketch_avx512_64(
    ragel_c_sketch *s, const uint8_t *src, unsigned len, int32_t out_q[12]
) {
    const __m512i c1 = _mm512_set1_epi64((long long)0x517cc1b727220a95ULL);
    const __m512i c2 = _mm512_set1_epi64((long long)0xbf58476d1ce4e5b9ULL);
    const __m512i c3 = _mm512_set1_epi64((long long)0x94d049bb133111ebULL);
    const __m512i c4 = _mm512_set1_epi64((long long)0x9e3779b97f4a7c15ULL);
    const __m512i m_s3 = _mm512_set1_epi64(32LL);
    const __m512i m_s4 = _mm512_set1_epi64(64LL);
    const __m512i m_idx = _mm512_set1_epi8(0x0f);

    const __m128i shuf_0 = _mm_setr_epi8(3, 2, 1, 0,  4, 3, 2, 1,  5, 4, 3, 2,  6, 5, 4, 3);
    const __m128i shuf_1 = _mm_setr_epi8(7, 6, 5, 4,  8, 7, 6, 5,  9, 8, 7, 6, 10, 9, 8, 7);
    const __m128i shuf_2 = _mm_setr_epi8(8, 7, 6, 5,  9, 8, 7, 6, 10, 9, 8, 7, 11,10, 9, 8);
    const __m128i shuf_3 = _mm_setr_epi8(12,11,10,9, 13,12,11,10, 14,13,12,11, 15,14,13,12);
    const __m128i v_A1 = _mm_set1_epi8('A' - 1);
    const __m128i v_Z1 = _mm_set1_epi8('Z' + 1);
    const __m128i v_32 = _mm_set1_epi8(32);

    uint64_t g = s->g3;
    __m128i prev = _mm_setr_epi8(
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        (char)((g >> 16) & 0xffu),
        (char)((g >> 8) & 0xffu),
        (char)(g & 0xffu));

    int32_t q3[12] = {0};
    int32_t q4[12] = {0};
    unsigned done = 0;

#define SKETCH512_STEP16(SH_A, SH_B, FIRST) do { \
        __m128i raw16 = _mm_loadu_si128((const __m128i *)src); \
        src += 16; \
        __m128i is_up = _mm_and_si128(_mm_cmpgt_epi8(raw16, v_A1), _mm_cmpgt_epi8(v_Z1, raw16)); \
        __m128i low16 = _mm_add_epi8(raw16, _mm_and_si128(is_up, v_32)); \
        __m128i w_lo = _mm_alignr_epi8(low16, prev, 13); \
        prev = low16; \
        __m256i g01 = _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_shuffle_epi8(w_lo, shuf_0)), _mm_shuffle_epi8(w_lo, shuf_1), 1); \
        __m256i g23 = _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_shuffle_epi8(low16, shuf_2)), _mm_shuffle_epi8(low16, shuf_3), 1); \
        __m512i g4_a = _mm512_cvtepu32_epi64(g01); \
        __m512i g4_b = _mm512_cvtepu32_epi64(g23); \
        __m512i g3_a = _mm512_srli_epi64(g4_a, 8); \
        __m512i g3_b = _mm512_srli_epi64(g4_b, 8); \
        __m512i h3_a = _mm512_mullo_epi64(_mm512_xor_si512(g3_a, c1), c2); \
        __m512i h3_b = _mm512_mullo_epi64(_mm512_xor_si512(g3_b, c1), c2); \
        h3_a = _mm512_xor_si512(h3_a, _mm512_srli_epi64(h3_a, 27)); \
        h3_b = _mm512_xor_si512(h3_b, _mm512_srli_epi64(h3_b, 27)); \
        h3_a = _mm512_mullo_epi64(h3_a, c3); \
        h3_b = _mm512_mullo_epi64(h3_b, c3); \
        h3_a = _mm512_xor_si512(h3_a, _mm512_srli_epi64(h3_a, 31)); \
        h3_b = _mm512_xor_si512(h3_b, _mm512_srli_epi64(h3_b, 31)); \
        __m512i h4_a = _mm512_mullo_epi64(_mm512_xor_si512(g4_a, c4), c3); \
        __m512i h4_b = _mm512_mullo_epi64(_mm512_xor_si512(g4_b, c4), c3); \
        h4_a = _mm512_xor_si512(h4_a, _mm512_srli_epi64(h4_a, 29)); \
        h4_b = _mm512_xor_si512(h4_b, _mm512_srli_epi64(h4_b, 29)); \
        __m512i b3_a = _mm512_or_si512(sketch_rem12_avx512(h3_a), _mm512_slli_epi64(_mm512_and_si512(h3_a, m_s3), 2)); \
        __m512i b3_b = _mm512_or_si512(sketch_rem12_avx512(h3_b), _mm512_slli_epi64(_mm512_and_si512(h3_b, m_s3), 2)); \
        __m512i b4_a = _mm512_or_si512(sketch_rem12_avx512(h4_a), _mm512_slli_epi64(_mm512_and_si512(h4_a, m_s4), 1)); \
        __m512i b4_b = _mm512_or_si512(sketch_rem12_avx512(h4_b), _mm512_slli_epi64(_mm512_and_si512(h4_b, m_s4), 1)); \
        __m512i p3 = _mm512_or_si512((SH_A) ? _mm512_slli_epi64(b3_a, (SH_A)) : b3_a, _mm512_slli_epi64(b3_b, (SH_B))); \
        __m512i p4 = _mm512_or_si512((SH_A) ? _mm512_slli_epi64(b4_a, (SH_A)) : b4_a, _mm512_slli_epi64(b4_b, (SH_B))); \
        if (FIRST) { acc3 = p3; acc4 = p4; } \
        else { acc3 = _mm512_or_si512(acc3, p3); acc4 = _mm512_or_si512(acc4, p4); } \
    } while (0)

    for (; len >= 64; len -= 64, done += 64) {
        __m512i acc3, acc4;
        SKETCH512_STEP16(0,  8,  1);
        SKETCH512_STEP16(16, 24, 0);
        SKETCH512_STEP16(32, 40, 0);
        SKETCH512_STEP16(48, 56, 0);

        uint64_t neg3 = (uint64_t)_mm512_movepi8_mask(acc3);
        uint64_t neg4 = (uint64_t)_mm512_movepi8_mask(acc4);
        __m512i idx3 = _mm512_and_si512(acc3, m_idx);
        __m512i idx4 = _mm512_and_si512(acc4, m_idx);

        for (int b = 0; b < 12; ++b) {
            __m512i vb = _mm512_set1_epi8((char)b);
            uint64_t m3 = (uint64_t)_mm512_cmpeq_epi8_mask(idx3, vb);
            uint64_t m4 = (uint64_t)_mm512_cmpeq_epi8_mask(idx4, vb);
            q3[b] += __builtin_popcountll(m3) - 2 * __builtin_popcountll(m3 & neg3);
            q4[b] += __builtin_popcountll(m4) - 2 * __builtin_popcountll(m4 & neg4);
        }
    }
#undef SKETCH512_STEP16

    for (int b = 0; b < 12; ++b) {
        out_q[b] += q3[b] * 4 + q4[b] * 3;
    }
    uint32_t tail32 = (uint32_t)_mm_extract_epi32(prev, 3);
    s->g3 = (uint64_t)(__builtin_bswap32(tail32) & 0xffffffu);
    s->cnt += (int32_t)done;
    return done;
}
#endif

RAW_AVX
static inline __m256i sketch_mul64_avx2(__m256i x, __m256i c_lo, __m256i c_swap) {
    const __m256i hi_mask = _mm256_set1_epi64x((long long)0xffffffff00000000ULL);
    __m256i lo64 = _mm256_mul_epu32(x, c_lo);
    __m256i cr = _mm256_mullo_epi32(x, c_swap);
    __m256i cr_hi = _mm256_add_epi64(_mm256_slli_epi64(cr, 32), _mm256_and_si256(cr, hi_mask));
    return _mm256_add_epi64(lo64, cr_hi);
}

RAW_AVX
static inline __m256i sketch_rem12_avx2(__m256i h) {
    const __m256i mask28 = _mm256_set1_epi64x(0x0fffffffLL);
    const __m256i magic3 = _mm256_set1_epi64x(0x55555556LL);
    const __m256i mask2  = _mm256_set1_epi64x(3LL);
    __m256i x = _mm256_srli_epi64(h, 2);
    __m256i u = _mm256_add_epi64(
                    _mm256_add_epi64(_mm256_and_si256(x, mask28),
                                     _mm256_and_si256(_mm256_srli_epi64(x, 28), mask28)),
                    _mm256_srli_epi64(x, 56));
    __m256i q = _mm256_srli_epi64(_mm256_mul_epu32(u, magic3), 32);
    __m256i r = _mm256_sub_epi64(_mm256_sub_epi64(u, q), _mm256_slli_epi64(q, 1));
    return _mm256_or_si256(_mm256_slli_epi64(r, 2), _mm256_and_si256(h, mask2));
}

RAW_AVX
static RAGEL_NOINLINE unsigned ragel_sketch_avx2_8(
    ragel_c_sketch *s, const uint8_t *src, unsigned len, int32_t q[4][16]
) {
    const __m256i c1 = _mm256_set1_epi64x((long long)0x517cc1b727220a95ULL);
    const __m256i c2_lo = _mm256_set1_epi64x((long long)(0xbf58476d1ce4e5b9ULL & 0xffffffffULL));
    const __m256i c2_sw = _mm256_set1_epi64x((long long)((0xbf58476d1ce4e5b9ULL >> 32) | (0xbf58476d1ce4e5b9ULL << 32)));
    const __m256i c3_lo = _mm256_set1_epi64x((long long)(0x94d049bb133111ebULL & 0xffffffffULL));
    const __m256i c3_sw = _mm256_set1_epi64x((long long)((0x94d049bb133111ebULL >> 32) | (0x94d049bb133111ebULL << 32)));
    const __m256i c4 = _mm256_set1_epi64x((long long)0x9e3779b97f4a7c15ULL);
    const __m256i m_s3 = _mm256_set1_epi64x(32LL);
    const __m256i m_s4 = _mm256_set1_epi64x(64LL);
    const __m256i m_idx = _mm256_set1_epi8(0x0f);

    const __m128i shuf_a = _mm_setr_epi8(3, 2, 1, 0,  4, 3, 2, 1,  5, 4, 3, 2,  6, 5, 4, 3);
    const __m128i shuf_b = _mm_setr_epi8(7, 6, 5, 4,  8, 7, 6, 5,  9, 8, 7, 6, 10, 9, 8, 7);
    const __m128i v_A1 = _mm_set1_epi8('A' - 1);
    const __m128i v_Z1 = _mm_set1_epi8('Z' + 1);
    const __m128i v_32 = _mm_set1_epi8(32);

    uint64_t g = s->g3;
    __m128i prev = _mm_setr_epi8(
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        (char)((g >> 16) & 0xffu),
        (char)((g >> 8) & 0xffu),
        (char)(g & 0xffu));

    int32_t q3[12] = {0};
    int32_t q4[12] = {0};
    unsigned done = 0;

#define SKETCH256_STEP8(SH_A, SH_B, FIRST) do { \
        __m128i raw8 = _mm_loadl_epi64((const __m128i *)src); \
        src += 8; \
        __m128i is_up = _mm_and_si128(_mm_cmpgt_epi8(raw8, v_A1), _mm_cmpgt_epi8(v_Z1, raw8)); \
        __m128i low8 = _mm_add_epi8(raw8, _mm_and_si128(is_up, v_32)); \
        __m128i w128 = _mm_alignr_epi8(low8, prev, 13); \
        prev = _mm_slli_si128(low8, 8); \
        __m256i g4_a = _mm256_cvtepu32_epi64(_mm_shuffle_epi8(w128, shuf_a)); \
        __m256i g4_b = _mm256_cvtepu32_epi64(_mm_shuffle_epi8(w128, shuf_b)); \
        __m256i g3_a = _mm256_srli_epi64(g4_a, 8); \
        __m256i g3_b = _mm256_srli_epi64(g4_b, 8); \
        __m256i h3_a = sketch_mul64_avx2(_mm256_xor_si256(g3_a, c1), c2_lo, c2_sw); \
        __m256i h3_b = sketch_mul64_avx2(_mm256_xor_si256(g3_b, c1), c2_lo, c2_sw); \
        h3_a = _mm256_xor_si256(h3_a, _mm256_srli_epi64(h3_a, 27)); \
        h3_b = _mm256_xor_si256(h3_b, _mm256_srli_epi64(h3_b, 27)); \
        h3_a = sketch_mul64_avx2(h3_a, c3_lo, c3_sw); \
        h3_b = sketch_mul64_avx2(h3_b, c3_lo, c3_sw); \
        h3_a = _mm256_xor_si256(h3_a, _mm256_srli_epi64(h3_a, 31)); \
        h3_b = _mm256_xor_si256(h3_b, _mm256_srli_epi64(h3_b, 31)); \
        __m256i h4_a = sketch_mul64_avx2(_mm256_xor_si256(g4_a, c4), c3_lo, c3_sw); \
        __m256i h4_b = sketch_mul64_avx2(_mm256_xor_si256(g4_b, c4), c3_lo, c3_sw); \
        h4_a = _mm256_xor_si256(h4_a, _mm256_srli_epi64(h4_a, 29)); \
        h4_b = _mm256_xor_si256(h4_b, _mm256_srli_epi64(h4_b, 29)); \
        __m256i b3_a = _mm256_or_si256(sketch_rem12_avx2(h3_a), _mm256_slli_epi64(_mm256_and_si256(h3_a, m_s3), 2)); \
        __m256i b3_b = _mm256_or_si256(sketch_rem12_avx2(h3_b), _mm256_slli_epi64(_mm256_and_si256(h3_b, m_s3), 2)); \
        __m256i b4_a = _mm256_or_si256(sketch_rem12_avx2(h4_a), _mm256_slli_epi64(_mm256_and_si256(h4_a, m_s4), 1)); \
        __m256i b4_b = _mm256_or_si256(sketch_rem12_avx2(h4_b), _mm256_slli_epi64(_mm256_and_si256(h4_b, m_s4), 1)); \
        __m256i p3 = _mm256_or_si256((SH_A) ? _mm256_slli_epi64(b3_a, (SH_A)) : b3_a, _mm256_slli_epi64(b3_b, (SH_B))); \
        __m256i p4 = _mm256_or_si256((SH_A) ? _mm256_slli_epi64(b4_a, (SH_A)) : b4_a, _mm256_slli_epi64(b4_b, (SH_B))); \
        if (FIRST) { acc3 = p3; acc4 = p4; } \
        else { acc3 = _mm256_or_si256(acc3, p3); acc4 = _mm256_or_si256(acc4, p4); } \
    } while (0)

    for (; len >= 32; len -= 32, done += 32) {
        __m256i acc3, acc4;
        SKETCH256_STEP8(0,  8,  1);
        SKETCH256_STEP8(16, 24, 0);
        SKETCH256_STEP8(32, 40, 0);
        SKETCH256_STEP8(48, 56, 0);

        uint32_t neg3 = (uint32_t)_mm256_movemask_epi8(acc3);
        uint32_t neg4 = (uint32_t)_mm256_movemask_epi8(acc4);
        __m256i idx3 = _mm256_and_si256(acc3, m_idx);
        __m256i idx4 = _mm256_and_si256(acc4, m_idx);

        for (int b = 0; b < 12; ++b) {
            __m256i vb = _mm256_set1_epi8((char)b);
            uint32_t m3 = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(idx3, vb));
            uint32_t m4 = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(idx4, vb));
            q3[b] += __builtin_popcount(m3) - 2 * __builtin_popcount(m3 & neg3);
            q4[b] += __builtin_popcount(m4) - 2 * __builtin_popcount(m4 & neg4);
        }
    }
#undef SKETCH256_STEP8

    for (int b = 0; b < 12; ++b) {
        q[0][b] += q3[b] * 4 + q4[b] * 3;
    }

    uint32_t idx3[8], idx4[8];
    for (; len >= 8; src += 8, len -= 8, done += 8) {
        __m128i raw8 = _mm_loadl_epi64((const __m128i *)src);
        __m128i is_up = _mm_and_si128(_mm_cmpgt_epi8(raw8, v_A1), _mm_cmpgt_epi8(v_Z1, raw8));
        __m128i low8 = _mm_add_epi8(raw8, _mm_and_si128(is_up, v_32));
        __m128i w128 = _mm_alignr_epi8(low8, prev, 13);
        prev = _mm_slli_si128(low8, 8);

        __m256i g4_a = _mm256_cvtepu32_epi64(_mm_shuffle_epi8(w128, shuf_a));
        __m256i g4_b = _mm256_cvtepu32_epi64(_mm_shuffle_epi8(w128, shuf_b));
        __m256i g3_a = _mm256_srli_epi64(g4_a, 8);
        __m256i g3_b = _mm256_srli_epi64(g4_b, 8);

        __m256i h3_a = sketch_mul64_avx2(_mm256_xor_si256(g3_a, c1), c2_lo, c2_sw);
        __m256i h3_b = sketch_mul64_avx2(_mm256_xor_si256(g3_b, c1), c2_lo, c2_sw);
        h3_a = _mm256_xor_si256(h3_a, _mm256_srli_epi64(h3_a, 27));
        h3_b = _mm256_xor_si256(h3_b, _mm256_srli_epi64(h3_b, 27));
        h3_a = sketch_mul64_avx2(h3_a, c3_lo, c3_sw);
        h3_b = sketch_mul64_avx2(h3_b, c3_lo, c3_sw);
        h3_a = _mm256_xor_si256(h3_a, _mm256_srli_epi64(h3_a, 31));
        h3_b = _mm256_xor_si256(h3_b, _mm256_srli_epi64(h3_b, 31));

        __m256i h4_a = sketch_mul64_avx2(_mm256_xor_si256(g4_a, c4), c3_lo, c3_sw);
        __m256i h4_b = sketch_mul64_avx2(_mm256_xor_si256(g4_b, c4), c3_lo, c3_sw);
        h4_a = _mm256_xor_si256(h4_a, _mm256_srli_epi64(h4_a, 29));
        h4_b = _mm256_xor_si256(h4_b, _mm256_srli_epi64(h4_b, 29));

        __m256i r3_a = sketch_rem12_avx2(h3_a);
        __m256i r3_b = sketch_rem12_avx2(h3_b);
        __m256i r4_a = sketch_rem12_avx2(h4_a);
        __m256i r4_b = sketch_rem12_avx2(h4_b);

        _mm256_storeu_si256((__m256i *)idx3, _mm256_or_si256(r3_a, _mm256_slli_epi64(r3_b, 32)));
        _mm256_storeu_si256((__m256i *)idx4, _mm256_or_si256(r4_a, _mm256_slli_epi64(r4_b, 32)));

        unsigned m3_a = (unsigned)_mm256_movemask_pd(_mm256_castsi256_pd(_mm256_slli_epi64(h3_a, 58)));
        unsigned m3_b = (unsigned)_mm256_movemask_pd(_mm256_castsi256_pd(_mm256_slli_epi64(h3_b, 58)));
        unsigned m4_a = (unsigned)_mm256_movemask_pd(_mm256_castsi256_pd(_mm256_slli_epi64(h4_a, 57)));
        unsigned m4_b = (unsigned)_mm256_movemask_pd(_mm256_castsi256_pd(_mm256_slli_epi64(h4_b, 57)));

        q[0][idx3[0]] += (m3_a & 1u) ? -4 : 4;
        q[1][idx4[0]] += (m4_a & 1u) ? -3 : 3;
        q[2][idx3[2]] += (m3_a & 2u) ? -4 : 4;
        q[3][idx4[2]] += (m4_a & 2u) ? -3 : 3;
        q[0][idx3[4]] += (m3_a & 4u) ? -4 : 4;
        q[1][idx4[4]] += (m4_a & 4u) ? -3 : 3;
        q[2][idx3[6]] += (m3_a & 8u) ? -4 : 4;
        q[3][idx4[6]] += (m4_a & 8u) ? -3 : 3;

        q[0][idx3[1]] += (m3_b & 1u) ? -4 : 4;
        q[1][idx4[1]] += (m4_b & 1u) ? -3 : 3;
        q[2][idx3[3]] += (m3_b & 2u) ? -4 : 4;
        q[3][idx4[3]] += (m4_b & 2u) ? -3 : 3;
        q[0][idx3[5]] += (m3_b & 4u) ? -4 : 4;
        q[1][idx4[5]] += (m4_b & 4u) ? -3 : 3;
        q[2][idx3[7]] += (m3_b & 8u) ? -4 : 4;
        q[3][idx4[7]] += (m4_b & 8u) ? -3 : 3;
    }
    uint32_t tail32 = (uint32_t)_mm_extract_epi32(prev, 3);
    s->g3 = (uint64_t)(__builtin_bswap32(tail32) & 0xffffffu);
    s->cnt += (int32_t)done;
    return done;
}
#endif

RAGEL_NOINLINE void ragel_sketch_block(ragel_c_sketch *s, const uint8_t *src, unsigned len) {
    const unsigned limit = (1u << 24) / 7;
    if (len >= 12 && len <= limit && (unsigned)s->cnt <= limit - len) {
        while (s->cnt < 3) {
            sketch_byte(s, *src++);
            len--;
        }
#ifdef RAGEL_RAW_AVX2
        if (len >= 16 && ragel_has_avx2_sketch()) {
            int32_t q[4][16] = {{0}};
#ifdef RAGEL_SKETCH_AVX512
            if (len >= 64 && ragel_has_avx512_sketch()) {
                unsigned adv512 = ragel_sketch_avx512_64(s, src, len, q[0]);
                src += adv512;
                len -= adv512;
            }
#endif
            if (len >= 8) {
                unsigned adv = ragel_sketch_avx2_8(s, src, len, q);
                src += adv;
                len -= adv;
            }
            for (int j = 0; j < 12; j++) {
                s->acc[j] += (float)(q[0][j] + q[1][j] + q[2][j] + q[3][j]) * 0.25f;
            }
            for (unsigned i = 0; i < len; ++i) sketch_byte(s, src[i]);
            return;
        }
#endif
        int32_t q[4][12] = {{0}};
        uint64_t g = s->g3;
        s->cnt += (int32_t)(len & ~3u);
#if defined(RAGEL_RAW_NEON) && defined(__aarch64__) && defined(__AARCH64EL__)
        // ASCII case folding only. vrev32 preserves the rolling key byte order.
        for (; len >= 16; src += 16, len -= 16) {
            uint8x16_t vec = vld1q_u8(src);
            uint8x16_t upper = vcltq_u8(vsubq_u8(vec, vdupq_n_u8('A')), vdupq_n_u8(26));
            vec = vorrq_u8(vec, vandq_u8(upper, vdupq_n_u8(32)));
            uint32x4_t groups = vreinterpretq_u32_u8(vrev32q_u8(vec));
            g = sketch_group4(q, g, vgetq_lane_u32(groups, 0));
            g = sketch_group4(q, g, vgetq_lane_u32(groups, 1));
            g = sketch_group4(q, g, vgetq_lane_u32(groups, 2));
            g = sketch_group4(q, g, vgetq_lane_u32(groups, 3));
        }
        for (; len >= 4; src += 4, len -= 4) {
            uint32_t next = (uint32_t)ragel_lower_lut[src[0]] << 24 |
                (uint32_t)ragel_lower_lut[src[1]] << 16 |
                (uint32_t)ragel_lower_lut[src[2]] << 8 | ragel_lower_lut[src[3]];
            g = sketch_group4(q, g, next);
        }
#else
        for (; len >= 4; src += 4, len -= 4) {
            g = (g << 32) | (uint64_t)ragel_lower_lut[src[0]] << 24 |
                (uint64_t)ragel_lower_lut[src[1]] << 16 |
                (uint64_t)ragel_lower_lut[src[2]] << 8 | ragel_lower_lut[src[3]];
            sketch_lane(q[0], (uint32_t)(g >> 24));
            sketch_lane(q[1], (uint32_t)(g >> 16));
            sketch_lane(q[2], (uint32_t)(g >> 8));
            sketch_lane(q[3], (uint32_t)g);
        }
#endif
        s->g3 = g & 0xffffff;
        for (int j = 0; j < 12; j++)
            s->acc[j] += (float)(q[0][j] + q[1][j] + q[2][j] + q[3][j]) * 0.25f;
    }
    for (unsigned i = 0; i < len; ++i) sketch_byte(s, src[i]);
}

void ragel_sketch_block_c(ragel_c_sketch *s, const uint8_t *src, unsigned len) {
    ragel_sketch_block(s, src, len);
}

void ragel_sketch_bytes_bins(const uint8_t *src, uint32_t len, float *out12) {
    if (!src || len < 3u || !out12) return;
    ragel_c_sketch s;
    memset(&s, 0, sizeof(s));
    ragel_sketch_block(&s, src, len);
    uint64_t h3 = sketch_hash3(s.g3);
    s.acc[h3 % 12u] += (h3 & 32u) ? -1.0f : 1.0f;
    memcpy(out12, s.acc, sizeof(s.acc));
}

void ragel_sketch_packed_bins(const uint32_t *keys, uint32_t packed, float *out12) {
    if (!keys || packed < 5u || !out12) return;
    int32_t q[4][12] = {{0}};
    uint32_t prev = keys[0];
    {
        uint64_t h3 = sketch_hash3((uint64_t)(prev >> 8));
        q[0][h3 % 12u] += (h3 & 32u) ? -4 : 4;
        uint64_t h4 = sketch_hash4((uint64_t)prev);
        q[1][h4 % 12u] += (h4 & 64u) ? -3 : 3;
    }
    uint64_t g = (uint64_t)(prev & 0xffffffu);
    uint32_t left = packed - 4u;
    uint32_t wi = 1u;
    for (; left >= 4u; wi++, left -= 4u) {
        uint32_t next = keys[wi];
#if defined(RAGEL_RAW_NEON) && defined(__aarch64__) && defined(__AARCH64EL__)
        g = sketch_group4(q, g, next);
#else
        g = (g << 32) | (uint64_t)next;
        sketch_lane(q[0], (uint32_t)(g >> 24));
        sketch_lane(q[1], (uint32_t)(g >> 16));
        sketch_lane(q[2], (uint32_t)(g >> 8));
        sketch_lane(q[3], (uint32_t)g);
#endif
    }
    uint32_t g3 = (uint32_t)(g & 0xffffffu);
    if (left > 0u) {
        uint32_t k = keys[wi];
        uint64_t word = ((uint64_t)g3 << 32) | ((uint64_t)k << ((4u - left) * 8u));
        for (uint32_t j = 1u; j <= left; j++) {
            uint32_t g4 = (uint32_t)(word >> ((4u - j) * 8u));
            uint64_t h3 = sketch_hash3((uint64_t)(g4 >> 8));
            q[0][h3 % 12u] += (h3 & 32u) ? -4 : 4;
            uint64_t h4 = sketch_hash4((uint64_t)g4);
            q[1][h4 % 12u] += (h4 & 64u) ? -3 : 3;
            g3 = g4 & 0xffffffu;
        }
    }
    {
        uint64_t h3 = sketch_hash3((uint64_t)g3);
        q[0][h3 % 12u] += (h3 & 32u) ? -4 : 4;
    }
    for (int j = 0; j < 12; j++) {
        out12[j] = (float)(q[0][j] + q[1][j] + q[2][j] + q[3][j]) * 0.25f;
    }
}

#include "morph_block.h"

static inline void ragel_commit_raw(
    ragel_c_scan_state *st, const ragel_c_sd_state *sd, uint32_t *keys,
    const uint8_t *src, unsigned len
) {
    if (st->defer_raw_sketch == 3) return;
    if (!st->defer_raw_sketch) {
        // s0_changed is sticky. Once the decoder emits a byte, EOF
        // cannot change this edit back into an empty or raw view.
        if (st->prefer_norm_sketch && sd && sd->s0_changed && sd->norm_out > 0) return;
        ragel_sketch_block(&st->sketch, src, len);
        return;
    }
    uint32_t key = (uint32_t)st->sketch.g3;
    unsigned n = (unsigned)st->sketch.cnt;
    if (st->defer_raw_sketch == 2) {
        uint32_t *dst_keys = st->ext_raw_keys ? (uint32_t *)st->ext_raw_keys : keys;
        unsigned dst_cap = st->ext_raw_keys ? st->ext_raw_keys_cap : RAGEL_RAW_SKETCH_KEYS;
        unsigned k = 0;
#ifdef RAGEL_RAW_NEON
        // Complete a partial word before emitting four independent keys.
        // Each word is the last rolling key of one four-byte group.
        unsigned lead = (0u - n) & 3u;
        if (len >= 16 + lead && n + len <= 4u * dst_cap) {
            for (; k < lead; k++, n++) {
                key = key << 8 | ragel_lower_lut[src[k]];
                dst_keys[n / 4] = key;
            }
            for (; k + 16 <= len; k += 16, n += 16) {
                uint8x16_t in = vld1q_u8(src + k);
                uint8x16_t az = vcltq_u8(vsubq_u8(in, vdupq_n_u8('A')), vdupq_n_u8(26));
                uint8x16_t out = vorrq_u8(in, vandq_u8(az, vdupq_n_u8(32)));
                vst1q_u32(dst_keys + n / 4, vreinterpretq_u32_u8(vrev32q_u8(out)));
            }
            key = dst_keys[n / 4 - 1];
        }
#endif
        for (; k < len; k++, n++) {
            key = key << 8 | ragel_lower_lut[src[k]];
            if (n / 4 < dst_cap)
                dst_keys[n / 4] = key;
        }
        st->sketch.g3 = key;
        st->sketch.cnt = (int32_t)n;
        return;
    }
    for (unsigned k = 0; k < len; k++, n++) {
        key = key << 8 | ragel_lower_lut[src[k]];
        if (n >= 2 && n - 2 < RAGEL_RAW_SKETCH_KEYS)
            keys[n - 2] = key;
    }
    st->sketch.g3 = key;
    st->sketch.cnt = (int32_t)n;
}

static RAGEL_NOINLINE void ragel_clear_pending_trim(
    ragel_c_scan_state *st,
    uint64_t *pend_exact_flags, uint64_t *pend_exact_unf,
    uint64_t *pend_suffix_flags, uint64_t *pend_suffix_unf
) {
    st->has_pending_trim = 0;
    for (int pw = 0; pw < RAGEL_PENDING_WORDS; pw++) {
        pend_exact_flags[pw] = 0;
        pend_exact_unf[pw] = 0;
        pend_suffix_flags[pw] = 0;
        pend_suffix_unf[pw] = 0;
    }
}

// ==================== Register-Clean Main Entry & Batch Entry ====================

static inline void content_finish_word(ragel_c_content *a) {
    uint32_t n = a->word;
    if (!n) return;
    a->word = 0;
    a->words++;
    a->word_squares += (uint64_t)n * n;
    if (n > a->max_word) a->max_word = n;
    int i = n > 15 ? 7 : n > 9 ? 6 : n > 6 ? 5 : n > 4 ? 4 : (int)n - 1;
    a->word_lengths[i]++;
}

static inline void content_unicode(ragel_c_content *a, uint8_t b) {
    if (b >= 0xc0) {
        a->rem = b >= 0xf0 ? 3 : b >= 0xe0 ? 2 : 1;
        a->scalar = b & (63u >> a->rem);
        return;
    }
    if (a->rem == 0) return;
    a->scalar = (a->scalar << 6) | (b & 63);
    if (--a->rem != 0) return;
    uint32_t c = a->scalar;
    a->non_ascii++;
    if ((c >= 0x3400 && c <= 0x4dbf) || (c >= 0x4e00 && c <= 0x9fff) ||
        (c >= 0x20000 && c <= 0x2ee5f) || (c >= 0x30000 && c <= 0x3347f)) {
        a->han++;
        a->han_run++;
        if (a->han_run > a->max_han) a->max_han = a->han_run;
        return;
    }
    a->han_run = 0;
    if ((c >= 0xc0 && c <= 0x24f && c != 0xd7 && c != 0xf7) ||
        (c >= 0x1e00 && c <= 0x1eff)) a->latin_extended++;
    if (c == 0x3002 || c == 0xff01 || c == 0xff1f || c == 0x61f) a->sentence_marks++;
    if ((c >= 0x3001 && c <= 0x3003) || (c >= 0x3008 && c <= 0x301f) ||
        c == 0xff0c || c == 0xff1a || c == 0xff1b || c == 0x60c) a->wide_punctuation++;
}

static inline void content_push(ragel_c_content *a, uint8_t b) {
    uint8_t p = a->prev;
    a->prev = b;
    if (a->quote) {
        if (a->escaped) {
            a->escaped = 0;
            a->quoted++;
        } else if (b == a->quote) {
            a->quote = 0;
        } else {
            a->escaped = b == '\\';
            a->quoted++;
        }
    } else if (b == '\'' || b == '"' || b == 96) {
        a->quote = b;
    }
    if (b >= 128) {
        content_finish_word(a);
        content_unicode(a, b);
        return;
    }
    a->han_run = 0;
    if ((b | 32) >= 'a' && (b | 32) <= 'z') {
        a->word++;
        if (p >= 'a' && p <= 'z' && b <= 'Z') a->camel++;
        if (p >= '0' && p <= '9') a->alpha_digit++;
        if (p == '_') a->underscore++;
        return;
    }
    if (a->word) {
        if (b >= '0' && b <= '9') a->alpha_digit++;
        if (b == '(') a->call_starts++;
        content_finish_word(a);
    }
    if (b == '.' || b == '?' || b == '!') a->sentence_marks++;
    if (p == '\n' && (b == ' ' || b == '\t')) a->indented++;
    if ((b == '=' && (p == '=' || p == '!' || p == '<' || p == '>' || p == ':')) ||
        (b == '>' && (p == '=' || p == '-')) || (p == b && (b == '|' || b == '&'))) a->operator_pairs++;
    if ((p == '/' && (b == '/' || b == '*')) || (p == '*' && b == '/') ||
        (p == '-' && b == '-')) a->comment_pairs++;
}

// Mirrors layoutAccum.push. Overflow invalidates the entire observation.
static inline void layout_push(ragel_c_layout *a, int32_t i, uint8_t b) {
    if (i >= UINT8_MAX) {
        a->limit = 0;
    } else if ((uint8_t)(b - '0') < 10) {
        a->digits++;
    } else if ((uint8_t)((b | 32) - 'a') >= 26) {
        uint8_t k = a->count;
        if (k == a->limit) {
            a->limit = 0;
            return;
        }
        if (k < sizeof(a->offsets)) {
            a->offsets[k] = (uint8_t)i;
            a->digits_before[k] = a->digits;
        } else {
            size_t j = k - sizeof(a->offsets);
            a->extra_offsets[j] = (uint8_t)i;
            a->extra_digits[j] = a->digits;
        }
        a->count = k + 1;
    }
}

// Same short-word key as syntaxLexer.push. No lookbehind or reread, and
// at most a pending word and a punctuation token for one committed byte.
static inline void syntax_push(ragel_c_syntax_lexer *l, uint8_t b, uint32_t i,
                               uint32_t lane, ragel_c_cgo_scratch *out) {
    const uint64_t number = UINT64_C(1) << 62;
    const int letter = (unsigned)((b | 32) - 'a') < 26;
    const int digit = (unsigned)(b - '0') < 10;
    if (letter || digit || b == '_' || b >= 0x80) {
        if (!l->key) {
            l->start = i;
            l->hint = b;
            l->unit = 0;
            l->key = digit ? number : 1;
            if (digit) return;
        } else {
            enum { BAD_HEX = 256, EXPONENT = 512, NEEDS_DIGITS = 1024, LEADING_ZERO = 2048,
                   DURATION = 4096, MINUTES = 8192 };
            uint32_t pos = i - l->start;
            if (pos == 1 && (uint8_t)l->hint == '0' && (b | 32) == 'x') {
                l->unit = 0x8000;
            } else if (pos >= 2 && (uint8_t)l->hint == '0' && (l->unit & 0x8000) != 0) {
                if (!digit && (unsigned)((b | 32) - 'a') >= 6)
                    l->hint |= BAD_HEX;
                else
                    l->unit = 0x8001;
            } else if (pos <= 4) {
                if (!digit && (unsigned)((b | 32) - 'a') >= 6)
                    l->hint |= BAD_HEX;
                else if ((uint8_t)l->hint == 'u' || ((uint8_t)l->hint | 32) == 'x' || l->key == number)
                    l->unit = (uint16_t)((l->unit << 4) | (digit ? b - '0' : (b | 32) - 'a' + 10));
            }
            if (l->key == number) {
                if (digit) {
                    if ((uint8_t)l->hint == '0') l->hint |= LEADING_ZERO;
                    return;
                }
                if ((b | 32) == 'e') l->hint |= EXPONENT | NEEDS_DIGITS;
                switch (b) {
                case 'm': l->hint |= MINUTES | DURATION; break;
                case 's': case 'h': case 'd': case 'w': case 'y': l->hint |= DURATION; break;
                }
            } else if (l->hint & DURATION) {
                if (b != 's' || !(l->hint & MINUTES)) l->hint &= ~DURATION;
                l->hint &= ~MINUTES;
            } else if (l->hint & EXPONENT) {
                l->hint &= ~NEEDS_DIGITS;
                if (!digit) l->hint &= ~EXPONENT;
            }
        }
        if (b >= 128) l->hint |= 16384;
        else if ((unsigned)(b - 'a') < 26) l->hint |= 32768;
        if (!letter || l->key >= number || i - l->start >= 10) {
            const uint64_t upper = ((UINT64_C(1) << 60) - 1) / 63 * 32;
            const uint64_t marker = UINT64_C(1) << 61;
            uint64_t event = l->key & marker;
            if (l->key < number && i - l->start == 10 &&
                ((l->key & ~upper) >> 48) == ((1 << 12) | (15 << 6) | 14))
                event = marker;
            l->key = (number + 1) | event |
                (((l->key ^ b) * UINT64_C(1099511628211)) & (marker - 1));
        } else {
            l->key = (l->key << 6) | ((b ^ 32) & 63);
        }
        return;
    }
    if (l->key) {
        out->events.tokens[out->token_count++] = (ragel_c_syntax_token){
            l->key | (UINT64_C(1) << 63), l->start | lane, i, l->hint, l->unit
        };
        l->key = 0;
    }
    if (b == '\t')
        l->tabs++;
    else if (b != ' ')
        out->events.tokens[out->token_count++] = (ragel_c_syntax_token){ b, i | lane, i + 1, 0, 0 };
}

// The top two bits of "from" distinguish raw tokens (00), a one-time
// fork (01), derived tokens (10) and source edits (11). Byte offsets
// are bounded by MaxSyntaxBytes. No input bytes cross the ABI.
static inline void syntax_field_edit(ragel_c_cgo_scratch *out, uint32_t pos,
                                     unsigned in, unsigned width) {
    out->events.tokens[out->token_count++] = (ragel_c_syntax_token){
        (in << 8) | width, 3u << 30, pos, 0, 0
    };
}

static inline int syntax_hex(uint8_t b) {
    if ((unsigned)(b - '0') < 10) return b - '0';
    if ((unsigned)((b | 32) - 'a') < 6) return (b | 32) - 'a' + 10;
    return -1;
}

// After the shared prefix only decoder output contributes bytes.
static inline void syntax_field_byte(ragel_c_field_lexer *l, uint8_t b, ragel_c_cgo_scratch *out) {
    if (l->profile || out->st.lexer_mode == 1) out->field_bytes[out->field_count++] = b;
    syntax_push(&l->lexer, b, l->pos++, 2u << 30, out);
}

// An edit plus at most two field tokens. Multibyte UTF-8 units all
// continue the same word and cannot emit punctuation.
static inline void syntax_field_rune(ragel_c_field_lexer *l, uint32_t i, uint32_t u,
                                     ragel_c_cgo_scratch *out) {
    unsigned n = u < 0x80 ? 1 : u < 0x800 ? 2 : u < 0x10000 ? 3 : 4;
    syntax_field_edit(out, l->pos, i - l->from + 1, n);
    if (n == 1) {
        syntax_field_byte(l, (uint8_t)u, out);
        return;
    }
    uint8_t first = (uint8_t)((n == 2 ? 0xc0 : n == 3 ? 0xe0 : 0xf0)
                              | (u >> (6 * (n - 1))));
    syntax_field_byte(l, first, out);
    for (int shift = 6 * ((int)n - 2); shift >= 0; shift -= 6)
        syntax_field_byte(l, 0x80 | ((u >> shift) & 63), out);
}

// A negative result rejects the reference, zero waits for more bytes.
// See fieldLexer.reference for the shared carry layout.
static inline int32_t syntax_reference(ragel_c_field_lexer *l, uint8_t b) {
    if (b == ';') {
        uint32_t u = l->units;
        if (l->bits == 0) {
            switch (u) {
            case ('a' << 16) | ('m' << 8) | 'p': return '&';
            case ('l' << 8) | 't': return '<';
            case ('g' << 8) | 't': return '>';
            case ('q' << 24) | ('u' << 16) | ('o' << 8) | 't': return '"';
            case ('a' << 24) | ('p' << 16) | ('o' << 8) | 's': return '\'';
            default: return -1;
            }
        }
        if (u == 0 || (u >= 0x80 && u <= 0x9f) || (u >= 0xd800 && u <= 0xdfff)) return -1;
        return (int32_t)u;
    }
    if (l->bits == 0) {
        if (b == '#' && !l->pad) l->bits = 1;
        else if (b >= 'a' && b <= 'z' && l->pad < 4) {
            l->units = (l->units << 8) | b;
            l->pad++;
        } else return -1;
        return 0;
    }
    if (l->bits == 1) {
        if (b == 'x' || b == 'X') { l->bits = 16; return 0; }
        l->bits = 10;
    }
    int x = syntax_hex(b);
    if (x < 0 || x >= l->bits || l->pad >= 8) return -1;
    l->pad++;
    l->units = l->units * l->bits + (uint32_t)x;
    return l->units > 0x10ffff ? -1 : 0;
}

static inline void syntax_field_push(ragel_c_track_fixed *tf, uint8_t b, uint32_t i,
                                     ragel_c_cgo_scratch *out) {
    // State and encoding numbers match fieldLexer in syntax_field.go.
    enum { PREFIX, TEXT, ESCAPE, HEX1, HEX2, HEX3, HEX4, LOW_SLASH, LOW_U, FAILED, REFERENCE };
    enum { FORM = 2, JSON_STRING, PERCENT_BASE64, DOUBLE_PERCENT, HTML_REFERENCES };
    ragel_c_field_lexer *l = &tf->field_lex;
    const int json = l->mode == JSON_STRING;
    if (l->state == FAILED) return;
    if (l->state == PREFIX) {
        if (json ? b != '\\' && b != '"' && b >= 0x20
                 : l->mode == HTML_REFERENCES ? b != '&'
                 : l->mode != PERCENT_BASE64 && b != '%' && (l->mode != FORM || b != '+')) return;
        out->events.tokens[out->token_count++] = (ragel_c_syntax_token){0, 1u << 30, 0, 0, 0};
        l->lexer = tf->lexer;
        l->pos = i;
        l->state = TEXT;
    }
    if (l->mode == HTML_REFERENCES) {
        if (l->state == REFERENCE) {
            int32_t u = syntax_reference(l, b);
            if (u < 0) l->state = FAILED;
            if (u > 0) {
                l->state = TEXT;
                syntax_field_rune(l, i, (uint32_t)u, out);
            }
        } else if (b == '&') {
            l->from = i;
            l->state = REFERENCE;
            l->units = l->bits = l->pad = 0;
        } else syntax_field_byte(l, b, out);
        return;
    }
    switch (l->state) {
    case TEXT:
        if (l->mode != DOUBLE_PERCENT || !l->bits) l->from = i;
        if (json) {
            if (b == '\\') { l->from = i; l->state = ESCAPE; return; }
            if (b == '"' || b < 0x20) { l->from = i; l->state = FAILED; return; }
        } else if (b == '%') {
            l->state = HEX3;
            l->value = 0;
            return;
        } else if (l->mode == FORM && b == '+') {
            syntax_field_edit(out, l->pos, 1, 1);
            b = ' ';
        }
        break;
    case LOW_SLASH:
        l->state = b == '\\' ? LOW_U : FAILED;
        return;
    case LOW_U:
        l->state = b == 'u' ? HEX1 : FAILED;
        l->value = 0;
        return;
    case ESCAPE:
        switch (b) {
        case 'u': l->state = HEX1; l->value = 0; return;
        case '\\': case '/': case '"': break;
        case 'b': b = '\b'; break;
        case 'f': b = '\f'; break;
        case 'n': b = '\n'; break;
        case 'r': b = '\r'; break;
        case 't': b = '\t'; break;
        default: l->state = FAILED; return;
        }
        syntax_field_edit(out, l->pos, 2, 1);
        l->state = TEXT;
        break;
    default: {
        int x = syntax_hex(b);
        if (x < 0) { l->state = FAILED; return; }
        l->value = (uint16_t)((l->value << 4) | x);
        if (l->state != HEX4) { l->state++; return; }
        l->state = TEXT;
        if (!json) {
            if (l->mode != DOUBLE_PERCENT)
                syntax_field_edit(out, l->mode == PERCENT_BASE64 ? l->units : l->pos, 3, 1);
            b = (uint8_t)l->value;
            break;
        }
        uint32_t u = l->value;
        if (l->high) {
            if (u < 0xdc00 || u > 0xdfff) { l->state = FAILED; return; }
            u = 0x10000 + ((l->high - 0xd800) << 10) + (u - 0xdc00);
            l->high = 0;
        } else if (u >= 0xd800 && u <= 0xdbff) {
            l->high = l->value;
            l->state = LOW_SLASH;
            return;
        } else if (u >= 0xdc00 && u <= 0xdfff) { l->state = FAILED; return; }
        syntax_field_rune(l, i, u, out);
        return;
    }
    }
    if (l->mode == DOUBLE_PERCENT) {
        if (l->bits) {
            int x = syntax_hex(b);
            if (x < 0) { l->state = FAILED; return; }
            if (l->bits == 1) {
                l->bits = 2;
                l->pad = (uint8_t)(x << 4);
                return;
            }
            l->bits = 0;
            b = (uint8_t)(l->pad | x);
        } else if (b == '%') {
            l->bits = 1;
            return;
        }
        if (i != l->from) syntax_field_edit(out, l->pos, i - l->from + 1, 1);
    } else if (l->mode == PERCENT_BASE64) {
        const uint32_t k = l->units & 3;
        uint8_t v;
        if (b == '=') {
            if (k < 2 || l->bits || l->pad == 2) l->state = FAILED;
            else { l->pad = (uint8_t)(k - 1); l->units++; }
            return;
        }
        if (l->pad) { l->state = FAILED; return; }
        if ((unsigned)(b - 'A') < 26) v = b - 'A';
        else if ((unsigned)(b - 'a') < 26) v = b - 'a' + 26;
        else if ((unsigned)(b - '0') < 10) v = b - '0' + 52;
        else if (b == '+') v = 62;
        else if (b == '/') v = 63;
        else { l->state = FAILED; return; }
        l->units++;
        b = l->bits | (v >> (6 - 2 * k));
        l->bits = (uint8_t)(v << (2 + 2 * k));
        if (!k) return;
    }
    syntax_field_byte(l, b, out);
}

#ifdef RAGEL_BLOCK_STATS
// Negative proof only. A live subset at the end of a visible
// decoder span, or at the shortest individual probe limit, must
// leave the byte unconsumed for ordered starter dispatch.
static inline int ragel_starter_possible(const ragel_c_prog *p, const uint8_t *d, int32_t n) {
    unsigned s = p->starter_union[d[0]];
    int32_t limit = n - 1 < p->starter_depth ? n - 1 : p->starter_depth;
    for (int32_t j = 1; s >= 2 && j <= limit; ++j)
        s = p->starter_probe[((p->starter_base + s - 2) << 8) | d[j]];
    return s != 0;
}

static inline int ragel_plain_can_ignore_fork(const uint8_t *data, int32_t i, int32_t dec_limit, uint8_t b) {
    switch (b) {
        case '0':
            return dec_limit - i < 8 || (data[i + 1] | 32u) != 'x';
        case '/':
            return dec_limit - i < 4 || data[i + 1] != '*';
        case '"':
        case 0x27:
            return dec_limit >= RAGEL_SD_QUOTE_LIMIT || i + 1 >= dec_limit || data[i + 1] != b;
        case '$':
            return dec_limit - i < 5 || data[i + 1] != '{';
        case '<':
            return dec_limit - i < 3 || data[i + 2] != '>';
        case '&':
            return !ragel_entity_possible(data + i, dec_limit - i) ||
                   !ragel_sd_has_amp_entity(data, i, dec_limit);
        default:
            return 0;
    }
}

#if defined(RAGEL_RAW_AVX2) || defined(RAGEL_RAW_NEON)
// Only changes between token and delimiter, padding and priority-prefix leads can
// change an idle tracker. While padding or a priority prefix is live, the next byte
// must be delivered too. Resume skipping as soon as the state settles.
static inline uint8_t ragel_b64_block(const ragel_c_prog *p, ragel_c_scan_state *st, const uint8_t *data,
                                      int32_t i, int32_t limit, uint8_t fence,
                                      uint8_t body, uint32_t bits, uint32_t special,
                                      uint32_t mask) {
    uint32_t edges = (bits ^ ((bits << 1) | (uint32_t)(body == 1))) & mask;
    if (RAGEL_UNLIKELY(body > 1 || special)) {
        if (st->b64_pfx_active && !st->b64_cur_pad && st->b64_cur_start >= 0 && bits == mask) {
            // No delimiter, so neither the final priority-prefix length nor its
            // validity is known yet. Keep both starts and their fences.
            st->b64_pfx_end = i + (mask == UINT32_MAX ? 32 : 16);
            return 2;
        }
        uint32_t events = edges | special | (body > 1);
        while (events) {
            unsigned bit = (unsigned)__builtin_ctz(events);
            events &= events - 1;
            int32_t at = i + (int32_t)bit;
            uint8_t b = data[at];
            if (((bits >> bit) & 1u) != body ||
                (p->b64_pfx_len == 3 && b == p->b64_pfx0 && limit - at > 2 &&
                 data[at + 1] == p->b64_pfx[1] && data[at + 2] == p->b64_pfx[2])) {
                ragel_b64_step(p, st, b, at, fence);
                body = ragel_b64_skip_class(st);
                if (body > 1) events |= ((2u << bit) & mask);
            }
        }
        return body;
    }
#ifdef RAGEL_RAW_NEON
    if (mask == UINT16_MAX) {
        if (!edges) return body;
        if (bits == UINT16_MAX) {
            st->b64_cur_start = i;
            st->b64_cur_in_fence = fence;
            return 1;
        }
        // Clear the leading ones and the open suffix before scanning interior runs.
        // Only the leading run can carry a start and fence from a
        // previous block. A tie always keeps the earlier witness.
        unsigned gaps = bits ^ UINT16_MAX;
        int32_t suffix = (int32_t)__builtin_clz(gaps) - 16;
        unsigned middle = ((bits & (bits + 1u)) >> 1) & (0x3fffu >> suffix);
        int32_t end = i + (int32_t)__builtin_ctz(gaps);
        int32_t start = body ? st->b64_cur_start : i;
        uint8_t first_fence = body ? st->b64_cur_in_fence : fence;
        int32_t best_len = st->b64_best_to - st->b64_best_from;
        int32_t min_need = end - start;
        if (best_len > min_need) min_need = best_len;
        if (middle && min_need < 14) {
            unsigned probe = middle;
            if (min_need >= 1) {
                probe &= probe >> 1;
                if (min_need >= 3 && probe) {
                    probe &= probe >> 2;
                    if (min_need >= 7 && probe) {
                        probe &= probe >> 4;
                    }
                }
            }
            if (probe) {
                unsigned m = middle;
                do {
                    unsigned low = m & (0u - m);
                    unsigned nxt = m + low;
                    int32_t first = (int32_t)__builtin_ctz(low);
                    int32_t run_len = (int32_t)__builtin_ctz(nxt) - first;
                    if (run_len > min_need) {
                        start = i + first + 1;
                        end = start + run_len;
                        first_fence = fence;
                        min_need = run_len;
                    }
                    m &= nxt;
                } while (m);
            }
        }
        if (end - start > best_len) {
            st->b64_best_from = start;
            st->b64_best_to = end;
            st->b64_best_in_fence = first_fence;
        }
        if (edges & bits) st->b64_cur_in_fence = fence;
        st->b64_cur_start = suffix ? i + (16 - suffix) : -1;
        return suffix != 0;
    }
#endif
    while (edges) {
        unsigned bit = (unsigned)__builtin_ctz(edges);
        edges &= edges - 1;
        int32_t at = i + (int32_t)bit;
        if ((bits >> bit) & 1u) {
            st->b64_cur_start = at;
            st->b64_cur_in_fence = fence;
        } else if (st->b64_cur_start >= 0) {
            int32_t len = at - st->b64_cur_start;
            if (len > st->b64_best_to - st->b64_best_from) {
                st->b64_best_from = st->b64_cur_start;
                st->b64_best_to = at;
                st->b64_best_in_fence = st->b64_cur_in_fence;
            }
            st->b64_cur_start = -1;
        }
    }
    return (uint8_t)((bits >> (mask == UINT32_MAX ? 31 : 15)) & 1u);
}
#endif

#ifdef RAGEL_RAW_AVX2
RAW_AVX
static void ragel_b64_avx2_range(
    const ragel_c_prog *p, ragel_c_scan_state *st, const uint8_t *data,
    int32_t pos, int32_t end, int32_t dec_limit, int32_t n, uint8_t in_fence, uint8_t *b64_class,
    int mask_valid
) {
    uint8_t body = *b64_class;
    int32_t i = pos;
    const uint64_t *m = st->raw_byte_mask;
    const int has_pfx = p->b64_pfx_len == 3 &&
        (!mask_valid ||
         ((m[0] & p->b64_pfx_mask[0]) == p->b64_pfx_mask[0] &&
          (m[1] & p->b64_pfx_mask[1]) == p->b64_pfx_mask[1] &&
          (m[2] & p->b64_pfx_mask[2]) == p->b64_pfx_mask[2] &&
          (m[3] & p->b64_pfx_mask[3]) == p->b64_pfx_mask[3]));
    const int has_eq = !mask_valid || ((m[0] & (UINT64_C(1) << '=')) != 0u);

    if (end - i >= 32 && (!has_pfx || n - i > 32)) {
        const __m256i mask15 = _mm256_set1_epi8(15);
        const __m256i zero = _mm256_setzero_si256();
        const __m256i tbl_hi = raw_table(raw_high);
        const __m256i tbl_b64 = raw_table(p->raw_b64_nibble);
        const __m256i v_eq = _mm256_set1_epi8('=');
        const __m256i v_p0 = _mm256_set1_epi8((char)p->b64_pfx[0]);
        const __m256i v_p1 = _mm256_set1_epi8((char)p->b64_pfx[1]);

        while (end - i >= 32 && (!has_pfx || n - i > 32)) {
            __m256i v = _mm256_loadu_si256((const __m256i *)(data + i));
            uint32_t hi_m = (uint32_t)_mm256_movemask_epi8(v);
            __m256i lo = _mm256_and_si256(v, mask15);
            __m256i idx = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask15);
            __m256i hi = _mm256_shuffle_epi8(tbl_hi, idx);
            __m256i bm = _mm256_and_si256(_mm256_shuffle_epi8(tbl_b64, lo), hi);
            uint32_t b64m = (~(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(bm, zero))) & ~hi_m;
            uint32_t eq_m = has_eq ? (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_eq)) : 0u;
            uint32_t pfx_m = 0;
            if (has_pfx) {
                __m256i vn = _mm256_loadu_si256((const __m256i *)(data + i + 1));
                pfx_m = (uint32_t)_mm256_movemask_epi8(_mm256_and_si256(_mm256_cmpeq_epi8(v, v_p0), _mm256_cmpeq_epi8(vn, v_p1)));
            }
            body = ragel_b64_block(p, st, data, i, dec_limit, in_fence, body, b64m,
                                   eq_m | pfx_m, UINT32_MAX);
            i += 32;
        }
    }

    for (; i < end; ++i) {
        uint8_t b = data[i];
        uint32_t info = p->byte_props[b];
        if ((info & BYTE_B64) != (uint32_t)body * BYTE_B64 ||
            (has_pfx && (info & BYTE_B64_LEAD0) && dec_limit - i > 2 && data[i + 1] == p->b64_pfx[1] && data[i + 2] == p->b64_pfx[2])) {
            ragel_b64_step(p, st, b, i, in_fence);
            body = ragel_b64_skip_class(st);
        }
    }
    *b64_class = body;
}
#elif defined(RAGEL_RAW_NEON)
static inline RAGEL_FORCEINLINE uint8_t ragel_b64_fast32(
    const ragel_c_prog *p, ragel_c_scan_state *st, const uint8_t *data,
    int32_t i, int32_t dec_limit, uint8_t in_fence, uint8_t body, uint32_t bits
) {
    if (bits == UINT32_MAX) {
        if (body == 0u) {
            st->b64_cur_start = i;
            st->b64_cur_in_fence = in_fence;
            return 1u;
        } else if (RAGEL_LIKELY(body == 1u)) {
            return 1u;
        }
        body = ragel_b64_block(p, st, data, i, dec_limit, in_fence, body, UINT16_MAX, 0u, UINT16_MAX);
        return ragel_b64_block(p, st, data, i + 16, dec_limit, in_fence, body, UINT16_MAX, 0u, UINT16_MAX);
    } else if (bits == 0u) {
        if (body == 1u) {
            int32_t len = i - st->b64_cur_start;
            if (len > st->b64_best_to - st->b64_best_from) {
                st->b64_best_from = st->b64_cur_start;
                st->b64_best_to = i;
                st->b64_best_in_fence = st->b64_cur_in_fence;
            }
            st->b64_cur_start = -1;
            return 0u;
        } else if (RAGEL_LIKELY(body == 0u)) {
            return 0u;
        }
        body = ragel_b64_block(p, st, data, i, dec_limit, in_fence, body, 0u, 0u, UINT16_MAX);
        return ragel_b64_block(p, st, data, i + 16, dec_limit, in_fence, body, 0u, 0u, UINT16_MAX);
    } else if (body <= 1u) {
        if (body == 0u && (bits & 0x80000000u) == 0u &&
            (int32_t)__builtin_popcount(bits) <= st->b64_best_to - st->b64_best_from) {
            return 0u;
        }
        uint32_t gaps = ~bits;
        int32_t lead = (int32_t)__builtin_ctz(gaps);
        int32_t suffix = (int32_t)__builtin_clz(gaps);
        int32_t end = i + lead;
        int32_t start = body ? st->b64_cur_start : i;
        uint8_t first_fence = body ? st->b64_cur_in_fence : in_fence;
        int32_t best_len = st->b64_best_to - st->b64_best_from;
        int32_t min_need = end - start;
        if (best_len > min_need) min_need = best_len;
        uint32_t middle = ((bits & (bits + 1u)) >> 1) & (0x3fffffffu >> suffix);
        if (middle && min_need < 30) {
            uint32_t probe = middle;
            if (min_need >= 1) {
                probe &= probe >> 1;
                if (min_need >= 3 && probe) {
                    probe &= probe >> 2;
                    if (min_need >= 7 && probe) {
                        probe &= probe >> 4;
                        if (min_need >= 15 && probe) {
                            probe &= probe >> 8;
                        }
                    }
                }
            }
            if (probe) {
                uint32_t m = middle;
                do {
                    uint32_t low = m & (0u - m);
                    uint32_t nxt = m + low;
                    int32_t first = (int32_t)__builtin_ctz(low);
                    int32_t run_len = (int32_t)__builtin_ctz(nxt) - first;
                    if (run_len > min_need) {
                        start = i + first + 1;
                        end = start + run_len;
                        first_fence = in_fence;
                        min_need = run_len;
                    }
                    m &= nxt;
                } while (m);
            }
        }
        if (end - start > best_len) {
            st->b64_best_from = start;
            st->b64_best_to = end;
            st->b64_best_in_fence = first_fence;
        }
        if (suffix) {
            st->b64_cur_start = i + (32 - suffix);
            st->b64_cur_in_fence = in_fence;
            return 1u;
        }
        st->b64_cur_start = -1;
        return 0u;
    }
    body = ragel_b64_block(p, st, data, i, dec_limit, in_fence, body, bits & UINT16_MAX, 0u, UINT16_MAX);
    return ragel_b64_block(p, st, data, i + 16, dec_limit, in_fence, body, bits >> 16, 0u, UINT16_MAX);
}

static void ragel_b64_neon_range(
    const ragel_c_prog *p, ragel_c_scan_state *st, const uint8_t *data,
    int32_t pos, int32_t end, int32_t dec_limit, int32_t n, uint8_t in_fence, uint8_t *b64_class,
    int mask_valid
) {
    uint8_t body = *b64_class;
    int32_t i = pos;
    const uint64_t *m = st->raw_byte_mask;
    const int has_pfx = p->b64_pfx_len == 3 &&
        (!mask_valid ||
         ((m[0] & p->b64_pfx_mask[0]) == p->b64_pfx_mask[0] &&
          (m[1] & p->b64_pfx_mask[1]) == p->b64_pfx_mask[1] &&
          (m[2] & p->b64_pfx_mask[2]) == p->b64_pfx_mask[2] &&
          (m[3] & p->b64_pfx_mask[3]) == p->b64_pfx_mask[3]));
    const int has_eq = !mask_valid || ((m[0] & (UINT64_C(1) << '=')) != 0u);

    if (end - i >= 16) {
        const uint8x16_t mask15 = vdupq_n_u8(15);
        const uint8x16_t tbl_hi = vld1q_u8(raw_high);
        const uint8x16_t tbl_b64 = vld1q_u8(p->raw_b64_nibble);
        if (!has_pfx && !has_eq) {
            while (end - i >= 32) {
                uint8x16_t v0 = vld1q_u8(data + i);
                uint8x16_t v1 = vld1q_u8(data + i + 16);
                uint8x16_t b64m0 = vtstq_u8(vqtbl1q_u8(tbl_b64, vandq_u8(v0, mask15)),
                                            vqtbl1q_u8(tbl_hi, vshrq_n_u8(v0, 4)));
                uint8x16_t b64m1 = vtstq_u8(vqtbl1q_u8(tbl_b64, vandq_u8(v1, mask15)),
                                            vqtbl1q_u8(tbl_hi, vshrq_n_u8(v1, 4)));
                body = ragel_b64_fast32(p, st, data, i, dec_limit, in_fence, body, raw_bits_pair(b64m0, b64m1));
                i += 32;
            }
            while (end - i >= 16) {
                uint8x16_t v = vld1q_u8(data + i);
                uint8x16_t lo = vandq_u8(v, mask15);
                uint8x16_t hi = vqtbl1q_u8(tbl_hi, vshrq_n_u8(v, 4));
                uint8x16_t b64m = vtstq_u8(vqtbl1q_u8(tbl_b64, lo), hi);
                uint32_t bits = raw_bits(b64m);
                body = ragel_b64_block(p, st, data, i, dec_limit, in_fence, body, bits, 0u, UINT16_MAX);
                i += 16;
            }
        } else if (!has_pfx) {
            const uint8x16_t v_eq = vdupq_n_u8('=');
            while (end - i >= 32) {
                uint8x16_t v0 = vld1q_u8(data + i);
                uint8x16_t v1 = vld1q_u8(data + i + 16);
                uint8x16_t b64m0 = vtstq_u8(vqtbl1q_u8(tbl_b64, vandq_u8(v0, mask15)),
                                            vqtbl1q_u8(tbl_hi, vshrq_n_u8(v0, 4)));
                uint8x16_t b64m1 = vtstq_u8(vqtbl1q_u8(tbl_b64, vandq_u8(v1, mask15)),
                                            vqtbl1q_u8(tbl_hi, vshrq_n_u8(v1, 4)));
                uint8x16_t eq0 = vceqq_u8(v0, v_eq);
                uint8x16_t eq1 = vceqq_u8(v1, v_eq);
                if (RAGEL_LIKELY(vmaxvq_u8(vorrq_u8(eq0, eq1)) == 0u)) {
                    body = ragel_b64_fast32(p, st, data, i, dec_limit, in_fence, body, raw_bits_pair(b64m0, b64m1));
                } else {
                    uint32_t both0 = raw_bits_pair(b64m0, eq0);
                    uint32_t both1 = raw_bits_pair(b64m1, eq1);
                    body = ragel_b64_block(p, st, data, i, dec_limit, in_fence, body, both0 & UINT16_MAX, both0 >> 16, UINT16_MAX);
                    body = ragel_b64_block(p, st, data, i + 16, dec_limit, in_fence, body, both1 & UINT16_MAX, both1 >> 16, UINT16_MAX);
                }
                i += 32;
            }
            while (end - i >= 16) {
                uint8x16_t v = vld1q_u8(data + i);
                uint8x16_t lo = vandq_u8(v, mask15);
                uint8x16_t hi = vqtbl1q_u8(tbl_hi, vshrq_n_u8(v, 4));
                uint8x16_t b64m = vtstq_u8(vqtbl1q_u8(tbl_b64, lo), hi);
                uint8x16_t special = vceqq_u8(v, v_eq);
                uint32_t both = raw_bits_pair(b64m, special);
                body = ragel_b64_block(p, st, data, i, dec_limit, in_fence, body, both & UINT16_MAX,
                                       both >> 16, UINT16_MAX);
                i += 16;
            }
        } else if (n - i > 16) {
            const uint8x16_t v_eq = vdupq_n_u8('=');
            const uint8x16_t v_p0 = vdupq_n_u8(p->b64_pfx[0]);
            const uint8x16_t v_p1 = vdupq_n_u8(p->b64_pfx[1]);
            while (end - i >= 32 && n - i > 32) {
                uint8x16_t v0 = vld1q_u8(data + i);
                uint8x16_t v1 = vld1q_u8(data + i + 16);
                uint8x16_t v0n = vld1q_u8(data + i + 1);
                uint8x16_t v1n = vld1q_u8(data + i + 17);
                uint8x16_t b64m0 = vtstq_u8(vqtbl1q_u8(tbl_b64, vandq_u8(v0, mask15)),
                                            vqtbl1q_u8(tbl_hi, vshrq_n_u8(v0, 4)));
                uint8x16_t b64m1 = vtstq_u8(vqtbl1q_u8(tbl_b64, vandq_u8(v1, mask15)),
                                            vqtbl1q_u8(tbl_hi, vshrq_n_u8(v1, 4)));
                uint8x16_t sp0 = vandq_u8(vceqq_u8(v0, v_p0), vceqq_u8(v0n, v_p1));
                uint8x16_t sp1 = vandq_u8(vceqq_u8(v1, v_p0), vceqq_u8(v1n, v_p1));
                if (has_eq) {
                    sp0 = vorrq_u8(sp0, vceqq_u8(v0, v_eq));
                    sp1 = vorrq_u8(sp1, vceqq_u8(v1, v_eq));
                }
                if (RAGEL_LIKELY(vmaxvq_u8(vorrq_u8(sp0, sp1)) == 0u)) {
                    body = ragel_b64_fast32(p, st, data, i, dec_limit, in_fence, body, raw_bits_pair(b64m0, b64m1));
                } else {
                    uint32_t both0 = raw_bits_pair(b64m0, sp0);
                    uint32_t both1 = raw_bits_pair(b64m1, sp1);
                    body = ragel_b64_block(p, st, data, i, dec_limit, in_fence, body, both0 & UINT16_MAX, both0 >> 16, UINT16_MAX);
                    body = ragel_b64_block(p, st, data, i + 16, dec_limit, in_fence, body, both1 & UINT16_MAX, both1 >> 16, UINT16_MAX);
                }
                i += 32;
            }
            while (end - i >= 16 && n - i > 16) {
                uint8x16_t v = vld1q_u8(data + i);
                uint8x16_t lo = vandq_u8(v, mask15);
                uint8x16_t hi = vqtbl1q_u8(tbl_hi, vshrq_n_u8(v, 4));
                uint8x16_t b64m = vtstq_u8(vqtbl1q_u8(tbl_b64, lo), hi);
                uint8x16_t vn = vld1q_u8(data + i + 1);
                uint8x16_t special = vandq_u8(vceqq_u8(v, v_p0), vceqq_u8(vn, v_p1));
                if (has_eq) special = vorrq_u8(special, vceqq_u8(v, v_eq));
                uint32_t both = raw_bits_pair(b64m, special);
                body = ragel_b64_block(p, st, data, i, dec_limit, in_fence, body, both & UINT16_MAX,
                                       both >> 16, UINT16_MAX);
                i += 16;
            }
        }
    }

    for (; i < end; ++i) {
        uint8_t b = data[i];
        uint32_t info = p->byte_props[b];
        if ((info & BYTE_B64) != (uint32_t)body * BYTE_B64 ||
            (has_pfx && (info & BYTE_B64_LEAD0) && dec_limit - i > 2 && data[i + 1] == p->b64_pfx[1] && data[i + 2] == p->b64_pfx[2])) {
            ragel_b64_step(p, st, b, i, in_fence);
            body = ragel_b64_skip_class(st);
        }
    }
    *b64_class = body;
}
#endif

static RAGEL_NOINLINE void ragel_b64_range(
    const ragel_c_prog *p, ragel_c_scan_state *st, const uint8_t *data,
    int32_t pos, int32_t end, int32_t dec_limit, int32_t n, uint8_t in_fence, uint8_t *b64_class,
    int mask_valid
) {
#ifdef RAGEL_RAW_AVX2
    ragel_b64_avx2_range(p, st, data, pos, end, dec_limit, n, in_fence, b64_class, mask_valid);
#elif defined(RAGEL_RAW_NEON)
    ragel_b64_neon_range(p, st, data, pos, end, dec_limit, n, in_fence, b64_class, mask_valid);
#else
    (void)n;
    (void)mask_valid;
    const uint32_t *restrict props = p->byte_props;
    uint8_t body = *b64_class;
    for (int32_t k = pos; k < end; ++k) {
        uint8_t b = data[k];
        uint32_t info = props[b];
        if ((info & BYTE_B64) != (uint32_t)body * BYTE_B64 ||
            ((info & BYTE_B64_LEAD0) && dec_limit - k > 2 && data[k + 1] == p->b64_pfx[1] && data[k + 2] == p->b64_pfx[2])) {
            ragel_b64_step(p, st, b, k, in_fence);
            body = ragel_b64_skip_class(st);
        }
    }
    *b64_class = body;
#endif
}

#ifdef RAGEL_BLOCK_STATS
// Called after morphology has committed a superset of the full peek
// window and before any of it was passed to the Base64 tracker.
// When no configured priority prefix can match and no uppercase byte is
// present, no candidate is eligible. For a single unpadded body, leave
// length and decoding to finish.
static inline int ragel_b64_whole(const ragel_c_prog *p, ragel_c_scan_state *st, int32_t dec_limit, uint8_t in_fence) {
    if (dec_limit < 12) return 1;
    const uint64_t *mask = st->raw_byte_mask;
    const uint64_t upper = UINT64_C(0x3ffffff) << ('A' - 64);
    const int may_pfx = p->b64_pfx_len == 3 &&
        (mask[0] & p->b64_pfx_mask[0]) == p->b64_pfx_mask[0] &&
        (mask[1] & p->b64_pfx_mask[1]) == p->b64_pfx_mask[1] &&
        (mask[2] & p->b64_pfx_mask[2]) == p->b64_pfx_mask[2] &&
        (mask[3] & p->b64_pfx_mask[3]) == p->b64_pfx_mask[3];
    if (!may_pfx) {
        if (!(mask[1] & upper)) return 1;
        if (dec_limit < 16) return 1;
        const uint64_t punct0 = (UINT64_C(1) << '+') | (UINT64_C(1) << '-') |
                                (UINT64_C(1) << '/') | (UINT64_C(1) << '=');
        const uint64_t punct1 = UINT64_C(1) << ('_' - 64);
        if (dec_limit < 24 && !(mask[0] & punct0) && !(mask[1] & punct1)) return 1;
    }
    const uint64_t low = (UINT64_C(0x3ff) << '0') | (UINT64_C(1) << '+') |
                         (UINT64_C(1) << '-') | (UINT64_C(1) << '/');
    const uint64_t high = upper | (UINT64_C(0x3ffffff) << ('a' - 64)) | (UINT64_C(1) << ('_' - 64));
    if (may_pfx || ((mask[0] & ~low) | (mask[1] & ~high) | mask[2] | mask[3])) return 0;
    st->b64_cur_start = 0;
    st->b64_cur_in_fence = in_fence;
    return 1;
}
#endif

// Advance one distinct state in registers. Stop before any acceptance or
// new start so the normal stepper can report every origin individually.
static RAGEL_NOINLINE int32_t ragel_plain_runner_prefix(
    const ragel_c_prog *restrict p, const uint8_t *restrict data, int32_t pos, int32_t end,
    int32_t *restrict ac, uint64_t active_prod, uint8_t any_sol,
    ragel_c_scan_state *restrict st, ragel_c_sd_state *restrict sd, int decode, int forked
) {
    ragel_c_runner *rp = &st->runners[0];
    if (rp->g_idx >= p->glushkovs_len) return pos;
    const ragel_c_glushkov *restrict gp = &p->glushkovs[rp->g_idx];
    const int nw = (int)gp->nword;
    if (nw < 1 || nw > 4 || gp->has_zw || !p->ac_trans16 || active_prod > 7) return pos;
    if (st->num_runners > 1 &&
        !ragel_runners_equal(rp + 1, st->num_runners - 1, rp->g_idx, nw, rp->state)) return pos;

    uint64_t r0 = rp->state[0];
    uint64_t r1 = nw > 1 ? rp->state[1] : 0;
    uint64_t r2 = nw > 2 ? rp->state[2] : 0;
    uint64_t r3 = nw > 3 ? rp->state[3] : 0;
    uint64_t follow[4] = {0};
    uint64_t changed = 1;
    const uint64_t *restrict reach_flat = gp->reach_flat;

    uint32_t ac_state = (uint32_t)*ac;
    const uint32_t *restrict props = p->byte_props;
    const uint8_t *restrict st2 = p->starter_second;
    const uint32_t stop_line = any_sol ? BYTE_LINE : 0;
    const int32_t dec_limit = st->dec_limit;
    uint32_t seen = 0;
    int32_t i = pos;

    const ragel_c_prod *restrict pr0 = &p->prods[0];
    const ragel_c_prod *restrict pr1 = &p->prods[1];
    const ragel_c_prod *restrict pr2 = &p->prods[2];
    uint16_t s0 = st->prod_states[0];
    uint16_t s1 = st->prod_states[1];
    uint16_t s2 = (active_prod & 4u) ? st->prod_states[2] : 0;
    if ((active_prod & 1u) && s0 >= pr0->num_states) return pos;
    if ((active_prod & 2u) && s1 >= pr1->num_states) return pos;
    if ((active_prod & 4u) && s2 >= pr2->num_states) return pos;
    const int pr1_in_props = p->num_prods >= 2 && pr1->alpha_shift <= 7;

    for (; i < end; ++i) {
        uint8_t b = data[i];
        uint32_t info = props[b];
        if (info & (stop_line | st2[data[i + 1]])) break;
        if (decode && (info & BYTE_SD_FORK) && !ragel_plain_can_ignore_fork(data, i, dec_limit, b)) break;
        uint16_t a = ragel_ac16_at(p, ac_state, (uint8_t)(info >> BYTE_AC_SHIFT));
        if (a & 0x8000u) break;

        uint16_t next_s0 = s0, next_s1 = s1, next_s2 = s2;
        if (active_prod & 1u) {
            uint32_t v0 = pr0->trans[((uint32_t)s0 << pr0->alpha_shift) | pr0->alpha_map[b]];
            if ((v0 & 0x80000000u) || v0 == pr0->dead_state) break;
            next_s0 = (uint16_t)v0;
        }
        if (active_prod & 2u) {
            uint32_t pc1 = pr1_in_props ? ((info >> BYTE_PROD_SHIFT) & 0x7fu) : pr1->alpha_map[b];
            uint32_t v1 = pr1->trans[((uint32_t)s1 << pr1->alpha_shift) | pc1];
            if ((v1 & 0x80000000u) || v1 == pr1->dead_state) break;
            next_s1 = (uint16_t)v1;
        }
        if (active_prod & 4u) {
            uint32_t v2 = pr2->trans[((uint32_t)s2 << pr2->alpha_shift) | pr2->alpha_map[b]];
            if ((v2 & 0x80000000u) || v2 == pr2->dead_state) break;
            next_s2 = (uint16_t)v2;
        }

        // A loop can stay at the same set of positions for many bytes.
        // Retain only its outgoing edges. Each byte still filters that
        // set by its own alphabet and advances the other machines above.
        if (changed) {
            uint64_t cur[4] = {r0, r1, r2, r3};
            if (nw == 1) ragel_runner_follow(gp, 1, cur, follow);
            else if (nw == 2) ragel_runner_follow(gp, 2, cur, follow);
            else ragel_runner_follow(gp, nw, cur, follow);
        }
        const uint64_t *rk = reach_flat + (size_t)b * (size_t)nw;
        uint64_t nr0 = follow[0] & rk[0];
        uint64_t nr1 = nw > 1 ? follow[1] & rk[1] : 0;
        uint64_t nr2 = nw > 2 ? follow[2] & rk[2] : 0;
        uint64_t nr3 = nw > 3 ? follow[3] & rk[3] : 0;
        uint64_t accept = (nr0 & gp->last_any[0]) | (nr1 & gp->last_any[1]) |
                          (nr2 & gp->last_any[2]) | (nr3 & gp->last_any[3]);
        uint64_t alive = nr0 | nr1 | nr2 | nr3;
        // Leave the final byte of a forked runner to the ordered stepper,
        // including its last live state at a decoder handoff.
        if (RAGEL_UNLIKELY(accept || (forked && !alive))) break;
        changed = (r0 ^ nr0) | (r1 ^ nr1) | (r2 ^ nr2) | (r3 ^ nr3);
        r0 = nr0; r1 = nr1; r2 = nr2; r3 = nr3;
        s0 = next_s0; s1 = next_s1; s2 = next_s2; ac_state = a; seen |= info;
        if (!alive) { st->num_runners = 0; ++i; break; }
    }

    if (i > pos) {
        if (active_prod & 1u) st->prod_states[0] = s0;
        if (active_prod & 2u) st->prod_states[1] = s1;
        if (active_prod & 4u) st->prod_states[2] = s2;
        if (st->num_runners != 0) {
            rp->state[0] = r0;
            if (nw > 1) rp->state[1] = r1;
            if (nw > 2) rp->state[2] = r2;
            if (nw > 3) rp->state[3] = r3;
            for (int r = 1; r < st->num_runners; ++r)
                memcpy(rp[r].state, rp->state, (size_t)nw * sizeof(uint64_t));
        }
        if (decode) {
            if (seen & BYTE_SPACE) sd->seen_space = 1;
            if (seen & BYTE_PLUS) sd->seen_plus = 1;
        }
        *ac = (int32_t)ac_state;
    }
    return i;
}

// The plan proves that every suffix is local. Walk the original ranges
// once without running the chain, runner or context dispatch for each.
static RAGEL_NOINLINE void ragel_commit_group(
    const ragel_c_prog *p, const uint8_t *data, unsigned state,
    ragel_c_scan_state *st, ragel_c_track_fixed *tf, int32_t end
) {
    const uint8_t fenced = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
    const uint32_t stop = p->ac_out_end[state];
    for (uint32_t i = p->ac_out_start[state]; i < stop; ++i) {
        const ragel_c_ac_out *out = &p->ac_out_flat[i];
        if (out->kind == RAGEL_AC_TRIM_SUFFIX) continue;
        int32_t from = ragel_ac_start(p, out, data, end);
        if (from < 0) continue;
        for (uint32_t j = out->bind_start; j < out->bind_end; ++j) {
            const ragel_c_pure_bind *pb = &p->pure_binds[j];
            if (pb->restart_dfa) continue;
            if (pb->guard_start < pb->guard_end &&
                !ragel_eval_c_guards(p, st, pb->guard_start, pb->guard_end, data, st->n,
                                     tf->flags, tf->regs, NULL, 0, 0, 0, from, end)) continue;
            ragel_leaf_writes(p, pb, from, st, tf, fenced);
        }
    }
}

static inline void ragel_commit_local(const ragel_c_prog *p, const uint8_t *data, unsigned state,
    unsigned plan, ragel_c_scan_state *st, ragel_c_track_fixed *tf, int32_t end) {
    if (plan & AC_DIRECT_FLAG) {
        if ((unsigned)end >= ((plan & ~AC_DIRECT_FLAG) >> AC_FLAG_BITS)) {
            unsigned w = (plan & AC_FLAG_MASK) >> 6;
            uint64_t bit = UINT64_C(1) << (plan & 63u);
            tf->flags[w] |= bit;
            if (!(st->ctx & RAGEL_CTX_CODE_FENCE_MASK)) tf->unf_flags[w] |= bit;
            st->dirty_flag_words |= 1u << w;
        }
        return;
    }
    if ((plan & AC_GROUP_KIND_MASK) == AC_LOCAL_GROUP) {
        if (plan & AC_GROUP_HAS_LEAF) {
            ragel_commit_group(p, data, state, st, tf, end);
        }
        return;
    }
    // The guard reads the register at the start of this silent span.
    int32_t from = end - (int32_t)((plan >> AC_SLOT_BITS) & AC_LITERAL_LEN_MASK);
    if (from < 0) return;
    if (!(plan & AC_COUNT_UNGUARDED)) {
        const ragel_c_ac_out *out = &p->ac_out_flat[p->ac_out_start[state]];
        const ragel_c_guard *g = &p->guards[p->pure_binds[out->bind_start].guard_start];
        if (!ragel_below_limit(g, tf->regs, from)) return;
    }
    unsigned slot = plan & AC_SLOT_MASK;
    ragel_add_counter(&tf->slots[slot], 1);
    st->dirty_slot_mask[slot >> 6] |= UINT64_C(1) << (slot & 63u);
}

static inline int ragel_check_group_extra(
    const ragel_c_prog *p, const uint8_t *data, ragel_c_scan_state *st,
    ragel_c_track_fixed *tf, unsigned state, unsigned plan, int32_t m_end,
    int in_dfa1, uint64_t *dead_dfa
) {
    if (plan & AC_GROUP_TRIM) {
        if (m_end >= st->scan_limit || ragel_trim_ws_lut[data[m_end]]) return 0;
    }
    if (plan & AC_GROUP_RDFA) {
        const uint32_t stop = p->ac_out_end[state];
        for (uint32_t oi = p->ac_out_start[state]; oi < stop; ++oi) {
            const ragel_c_ac_out *out = &p->ac_out_flat[oi];
            if (out->kind != RAGEL_AC_YIELD) continue;
            int32_t m_from = ragel_ac_start(p, out, data, m_end);
            if (m_from < 0) continue;
            for (uint32_t bi = out->bind_start; bi < out->bind_end; ++bi) {
                const ragel_c_pure_bind *pb = &p->pure_binds[bi];
                if (!pb->restart_dfa) continue;
                if (pb->guard_start < pb->guard_end &&
                    !ragel_eval_c_guards(p, st, pb->guard_start, pb->guard_end, data, st->n,
                                         tf->flags, tf->regs, NULL, 0, 0, 0, m_from, m_end)) {
                    continue;
                }
                unsigned d = pb->restart_dfa - 1u;
                if (in_dfa1 || m_end >= st->scan_limit || d >= RAGEL_MAX_PRODS) return 0;
                const ragel_c_prod *dpr = &p->s_dfas[d];
                if (!dpr->trans || ((p->eof_dfa_mask | p->impure_eof_dfa_mask) & (UINT64_C(1) << d)) != 0u) {
                    return 0;
                }
                uint32_t dv = dpr->trans[dpr->alpha_map[data[m_end]]];
                if ((dv >> 31) != 0u || dv != dpr->dead_state) return 0;
                *dead_dfa |= UINT64_C(1) << d;
            }
        }
    }
    return 1;
}

// Cold disambiguator for 2-byte pair event hits (PAIR_START / PAIR_DECODE / PAIR_LINE).
// Returns 1 iff byte i or i+1 genuinely requires breaking out of the 2-byte loop.
static RAGEL_NOINLINE int ragel_plain_event_real(
    const ragel_c_prog *p, const uint8_t *data, int32_t i,
    const ragel_c_scan_state *st, unsigned ev0, unsigned ev1
) {
    unsigned ev = ev0 | ev1;
    if (ev & PAIR_LINE) return 1;
    if (ev & PAIR_START) {
        if ((ev0 & PAIR_START) && ragel_starter_possible(p, data + i, st->n - i)) return 1;
        if ((ev1 & PAIR_START) && ragel_starter_possible(p, data + i + 1, st->n - i - 1)) return 1;
    }
    if (ev & PAIR_DECODE) {
        if ((ev0 & PAIR_DECODE) && !ragel_plain_can_ignore_fork(data, i, st->dec_limit, data[i])) return 1;
        if ((ev1 & PAIR_DECODE) && !ragel_plain_can_ignore_fork(data, i + 1, st->dec_limit, data[i + 1])) return 1;
    }
    return 0;
}

// The product and event checks have already succeeded. Validate both
// outputs completely before writing any side effect. A one-byte step
// passes mid=0 and cannot use lookahead or assume a runner dies on the next byte.
static RAGEL_NOINLINE int ragel_prefix_effects(const ragel_c_prog *p, const uint8_t *data,
    ragel_c_scan_state *st, ragel_c_track_fixed *tf, int32_t end, uint16_t mid, uint16_t next, int in_dfa1) {
    unsigned last = next & 0x7fffu;
    unsigned tail = 0;
    uint64_t dead_dfa = 0;
    if (next & 0x8000u) {
        tail = p->ac_plan[last];
        if (!(tail & AC_LOCAL_MASK)) return 0;
        if ((tail & AC_GROUP_KIND_MASK) == AC_LOCAL_GROUP && (tail & (AC_GROUP_TRIM | AC_GROUP_RDFA))) {
            if (!ragel_check_group_extra(p, data, st, tf, last, tail, end, in_dfa1, &dead_dfa)) return 0;
        }
    }
    unsigned mstate = 0;
    unsigned mplan = 0;
    int mid_is_range = 0;
    if (mid & 0x8000u) {
        mstate = mid & 0x7fffu;
        mplan = p->ac_plan[mstate];
        if (mplan & AC_LOCAL_MASK) {
            if ((mplan & AC_GROUP_KIND_MASK) == AC_LOCAL_GROUP && (mplan & (AC_GROUP_TRIM | AC_GROUP_RDFA))) {
                if (!ragel_check_group_extra(p, data, st, tf, mstate, mplan, end - 1, in_dfa1, &dead_dfa)) return 0;
            }
        } else {
            if (tail || !(mplan & AC_PREFIX_RANGE)) return 0;
            unsigned lo = (mplan & ~AC_PREFIX_RANGE) >> AC_RANGE_BITS;
            if ((unsigned)data[end - 1] - lo <= (mplan & AC_RANGE_MASK)) return 0;
            mid_is_range = 1;
        }
    }
    if (mid & 0x8000u) {
        if (mid_is_range) {
            // Match a spawn followed by immediate failure. The runner
            // bank was empty on entry and remains inactive.
            const ragel_c_ac_out *out = &p->ac_out_flat[p->ac_out_start[mstate]];
            if ((unsigned)(end - 1) >= out->lit_len) {
                st->runners[0] = (ragel_c_runner){
                    .g_idx = out->g_idx, .nword = 1, .start = end - 1 - out->lit_len,
                    .state = {p->init_words_pool[out->init_words_off]}
                };
            }
        } else {
            ragel_commit_local(p, data, mstate, mplan, st, tf, end - 1);
        }
    }
    if (tail) ragel_commit_local(p, data, last, tail, st, tf, end);
    if (dead_dfa) {
        st->new_dfa_mask |= dead_dfa;
        while (dead_dfa) {
            unsigned d = (unsigned)__builtin_ctzll(dead_dfa);
            dead_dfa &= dead_dfa - 1u;
            st->dfa_states[d] = p->s_dfas[d].dead_state;
        }
    }
    return 1;
}

static inline uint16_t ragel_product_pair(const ragel_c_prod *pr, uint16_t state, unsigned col) {
    if (pr->pair_index) col = pr->pair_index[col];
    return pr->trans2[((size_t)state << pr->trans2_shift) | col];
}

// Specialize for up to three active products (bits 0..2). The caller
// leaves one lookahead byte after end. A pair is committed only if both
// AC steps, all product steps and both event tests permit it.
static inline RAGEL_FORCEINLINE int32_t ragel_step_products(
    const ragel_c_prog *restrict p, const uint8_t *restrict data, int32_t pos, int32_t end,
    int32_t *restrict ac, unsigned active, uint8_t any_sol,
    ragel_c_scan_state *restrict st, ragel_c_sd_state *restrict sd, int decode, ragel_c_track_fixed *tf,
    const uint16_t *restrict pred2
) {
    const uint64_t *restrict keys = p->plain_props;
    const uint16_t *restrict ac16 = p->ac_trans16;
    const unsigned stride = p->ac_ascii_stride;
    const ragel_c_prod *pr0 = &p->prods[0], *pr1 = &p->prods[1], *pr2 = &p->prods[2];
    const uint16_t *restrict t2_0 = (active & 1u) ? pr0->trans2 : NULL;
    const uint16_t *restrict t2_1 = (active & 2u) ? pr1->trans2 : NULL;
    const uint16_t *restrict t2_2 = (active & 4u) ? pr2->trans2 : NULL;
    const uint8_t *restrict pi0 = (active & 1u) ? pr0->pair_index : NULL;
    const uint8_t *restrict pi1 = (active & 2u) ? pr1->pair_index : NULL;
    const uint8_t *restrict am2 = (active & 4u) ? pr2->alpha_map : NULL;
    const unsigned sh2_0 = (active & 1u) ? pr0->trans2_shift : 0;
    const unsigned sh2_1 = (active & 2u) ? pr1->trans2_shift : 0;
    const unsigned sh2_2 = (active & 4u) ? pr2->trans2_shift : 0;
    const unsigned sh0 = pr0->alpha_shift, sh1 = pr1->alpha_shift;
    const unsigned sh2 = (active & 4u) ? pr2->alpha_shift : 0;
    uint32_t state = (uint32_t)*ac;
    uint16_t s0 = st->prod_states[0], s1 = st->prod_states[1];
    uint16_t s2 = (active & 4u) ? st->prod_states[2] : 0;
    uint64_t seen = 0;
    unsigned watch = PAIR_START | (any_sol ? PAIR_LINE : 0) | (decode ? PAIR_DECODE : 0);
    if (st->dec_limit >= RAGEL_SD_QUOTE_LIMIT) watch &= ~(PAIR_DQUOTE | PAIR_SQUOTE);

    intptr_t i = pos;
    const intptr_t iend = end;
    const intptr_t lim = iend - 1;
    while (i < iend) {
        // Speculate from the previous two bytes using L1D-resident pred2[cx*stride+cy],
        // then compare the exact first transition (including its output bit).
        uint32_t predicted = state;
        if (i < lim) {
            uint64_t x = keys[data[i]];
            do {
                uint64_t y = keys[data[i + 1]];
                uint64_t z = keys[data[i + 2]];
                unsigned event = (unsigned)((x & (y >> 16)) | (y & (z >> 16))) & watch;
                unsigned cx = (uint8_t)(x >> PAIR_AC);
                unsigned cy = (uint8_t)(y >> PAIR_AC);
                if (pred2) {
                    if (RAGEL_UNLIKELY(event | (cx >= stride) | (cy >= stride))) {
                        if ((cx >= stride) || (cy >= stride) ||
                            ragel_plain_event_real(p, data, (int32_t)i, st,
                                                   (unsigned)(x & (y >> 16)) & watch,
                                                   (unsigned)(y & (z >> 16)) & watch))
                            break;
                    }
                    uint16_t a = 0, b = 0, c = 0;
                    if (active & 1u) {
                        unsigned col0 = ((unsigned)(uint8_t)(x >> PAIR_P0) << sh0) | (uint8_t)(y >> PAIR_P0);
                        if (pi0) col0 = pi0[col0];
                        a = t2_0[((size_t)s0 << sh2_0) | col0];
                    }
                    if (active & 2u) {
                        unsigned col1 = ((unsigned)(uint8_t)(x >> PAIR_P1) << sh1) | (uint8_t)(y >> PAIR_P1);
                        if (pi1) col1 = pi1[col1];
                        b = t2_1[((size_t)s1 << sh2_1) | col1];
                    }
                    if (active & 4u) {
                        unsigned col2 = ((unsigned)(uint8_t)(x >> PAIR_P2) << sh2) | (uint8_t)(y >> PAIR_P2);
                        c = t2_2[((size_t)s2 << sh2_2) | col2];
                    }
                    uint16_t mid = ac16[(size_t)predicted * stride + cx];
                    uint16_t next = ac16[(size_t)(mid & 0x7fffu) * stride + cy];
                    if (RAGEL_UNLIKELY((a | b | c) & 0x8000u)) break;
                    uint16_t actual = state == predicted ? mid : ac16[(size_t)state * stride + cx];
                    if (RAGEL_UNLIKELY(actual != mid)) {
                        mid = actual;
                        next = ac16[(size_t)(mid & 0x7fffu) * stride + cy];
                    }
                    if (RAGEL_UNLIKELY((mid | next) & 0x8000u)) {
                        if (!ragel_prefix_effects(p, data, st, tf, (int32_t)i + 2, mid, next, 0)) break;
                        next &= 0x7fffu;
                    }
                    state = next;
                    predicted = pred2[cx * stride + cy];
                    s0 = a;
                    s1 = b;
                    s2 = c;
                    seen |= x | y;
                    x = z;
                    i += 2;
                } else {
                    if (RAGEL_UNLIKELY(event)) break;
                    uint16_t a = 0, b = 0, c = 0;
                    if (active & 1u) {
                        unsigned col = ((unsigned)(uint8_t)(x >> PAIR_P0) << sh0) | (uint8_t)(y >> PAIR_P0);
                        a = ragel_product_pair(pr0, s0, col);
                    }
                    if (active & 2u) {
                        unsigned col = ((unsigned)(uint8_t)(x >> PAIR_P1) << sh1) | (uint8_t)(y >> PAIR_P1);
                        b = ragel_product_pair(pr1, s1, col);
                    }
                    if (active & 4u) {
                        unsigned col2 = ((unsigned)am2[data[i]] << sh2) | am2[data[i + 1]];
                        c = t2_2[((size_t)s2 << sh2_2) | col2];
                    }
                    uint16_t mid = ragel_ac16_at(p, predicted, cx);
                    uint16_t next = ragel_ac16_at(p, mid & 0x7fffu, cy);
                    if (RAGEL_UNLIKELY((a | b | c) & 0x8000u)) break;
                    uint16_t actual = state == predicted ? mid : ragel_ac16_at(p, state, cx);
                    if (RAGEL_UNLIKELY(actual != mid)) {
                        mid = actual;
                        next = ragel_ac16_at(p, mid & 0x7fffu, cy);
                    }
                    if (RAGEL_UNLIKELY((mid | next) & 0x8000u)) {
                        if (!ragel_prefix_effects(p, data, st, tf, (int32_t)i + 2, mid, next, 0)) break;
                        next &= 0x7fffu;
                    }
                    unsigned root = (unsigned)(x >> PAIR_ROOT);
                    state = next;
                    predicted = ragel_ac16_at(p, root, cy) & 0x7fffu;
                    s0 = a;
                    s1 = b;
                    s2 = c;
                    seen |= x | y;
                    x = z;
                    i += 2;
                }
            } while (i < lim);
        }
        if (i == iend) break;
        uint8_t byte = data[i];
        uint32_t info = p->byte_props[byte];
        if (any_sol && (info & BYTE_LINE)) break;
        if ((info & p->starter_second[data[i + 1]]) &&
            ragel_starter_possible(p, data + i, st->n - (int32_t)i)) break;
        if (decode && (info & BYTE_SD_FORK) && !ragel_plain_can_ignore_fork(data, (int32_t)i, st->dec_limit, byte)) break;
        uint16_t next = ragel_ac16_at(p, state, (uint8_t)(info >> BYTE_AC_SHIFT));
        uint32_t a = (active & 1u) ? pr0->trans[((uint32_t)s0 << sh0) | pr0->alpha_map[byte]] : 0;
        uint32_t b = (active & 2u) ? pr1->trans[((uint32_t)s1 << sh1) | pr1->alpha_map[byte]] : 0;
        uint32_t c = (active & 4u) ? pr2->trans[((uint32_t)s2 << sh2) | am2[byte]] : 0;
        // Resolve all successors before committing any output. A byte
        // that hands off to the ordered loop must have no side effects.
        const ragel_c_dfa_trans_eff *ea = NULL, *eb = NULL, *ec = NULL;
        if (a >> 31) {
            ea = &pr0->eff_table[a & 0x7fffffffu];
            a = ea->next_state;
        }
        if (b >> 31) {
            eb = &pr1->eff_table[b & 0x7fffffffu];
            b = eb->next_state;
        }
        if (c >> 31) {
            ec = &pr2->eff_table[c & 0x7fffffffu];
            c = ec->next_state;
        }
        if ((next & 0x8000u) && !ragel_prefix_effects(p, data, st, tf, (int32_t)i + 1, 0, next, 0)) break;
        // AC guards see the incoming registers. Product writes then run
        // in bank order, before the next byte can observe them.
        uint8_t fenced = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
        if (ea) ragel_dfa_effects(pr0, ea, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
        if (eb) ragel_dfa_effects(pr1, eb, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
        if (ec) ragel_dfa_effects(pr2, ec, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
        state = next & 0x7fffu;
        s0 = (uint16_t)a;
        s1 = (uint16_t)b;
        s2 = (uint16_t)c;
        seen |= keys[byte];
        i++;
        // A silent product can retire on this byte only after
        // the other products and AC have committed their steps too.
        if (((active & 1u) && a == pr0->dead_state) ||
            ((active & 2u) && b == pr1->dead_state) ||
            ((active & 4u) && c == pr2->dead_state)) break;
    }
    if (decode) {
        if (seen & (UINT64_C(1) << PAIR_SPACE)) sd->seen_space = 1;
        if (seen & (UINT64_C(1) << PAIR_PLUS)) sd->seen_plus = 1;
    }
    if (active & 1u) st->prod_states[0] = s0;
    if (active & 2u) st->prod_states[1] = s1;
    if (active & 4u) st->prod_states[2] = s2;
    *ac = (int32_t)state;
    return (int32_t)i;
}

// Share the unplanned loop across product combinations. An absent
// plan (including a failed allocation) uses the same exact transitions.
static RAGEL_NOINLINE int32_t ragel_fallback_products(
    const ragel_c_prog *restrict p, const uint8_t *restrict data, int32_t pos, int32_t end,
    int32_t *restrict ac, unsigned active, uint8_t any_sol,
    ragel_c_scan_state *restrict st, ragel_c_sd_state *restrict sd, int decode, ragel_c_track_fixed *tf
) {
    return ragel_step_products(p, data, pos, end, ac, active, any_sol, st, sd, decode, tf, NULL);
}

static inline RAGEL_FORCEINLINE int32_t ragel_plain_products(
    const ragel_c_prog *restrict p, const uint8_t *restrict data, int32_t pos, int32_t end,
    int32_t *restrict ac, unsigned active, uint8_t any_sol,
    ragel_c_scan_state *restrict st, ragel_c_sd_state *restrict sd, int decode, ragel_c_track_fixed *tf
) {
    if (p->plain_pred2) {
        return ragel_step_products(p, data, pos, end, ac, active, any_sol, st, sd,
                                   decode, tf, p->plain_pred2);
    }
    return ragel_fallback_products(p, data, pos, end, ac, active, any_sol, st, sd, decode, tf);
}

static RAGEL_NOINLINE int32_t ragel_plain_ac_prefix(
    const ragel_c_prog *restrict p, const uint8_t *restrict data, int32_t pos, int32_t end,
    int32_t *restrict ac, uint8_t any_sol, ragel_c_scan_state *restrict st,
    ragel_c_sd_state *restrict sd, int decode, ragel_c_track_fixed *tf
) {
    // Large machines use the ordinary transition table with checked
    // pair prediction. Small machines already have a complete pair table.
    if (!p->ac_hot2)
        return ragel_plain_products(p, data, pos, end, ac, 0, any_sol, st, sd, decode, tf);
    uint32_t state = (uint32_t)*ac;
    const uint32_t stop = any_sol ? BYTE_LINE : 0;
    uint32_t seen = 0;
    int32_t i = pos;
    const uint32_t mask = stop | (decode ? BYTE_SD_FORK : 0);
    const uint32_t n_cls = p->ac_num_classes;
    for (; end - i >= 2; i += 2) {
        uint8_t b1 = data[i + 1];
        uint32_t x = p->byte_props[data[i]], y = p->byte_props[b1];
        if (((x | y) & mask) | (x & p->starter_second[b1]) | (y & p->starter_second[data[i + 2]])) break;
        uint32_t pair = (uint8_t)(x >> BYTE_AC_SHIFT) * n_cls + (uint8_t)(y >> BYTE_AC_SHIFT);
        uint16_t v = p->ac_hot2[(size_t)state * p->ac_pair_cols + p->ac_class_pair_col[pair]];
        if (v & 0x8000u) break;
        state = v;
        seen |= x | y;
    }
    for (; i < end; ++i) {
        uint8_t b = data[i];
        uint32_t info = p->byte_props[b];
        if (info & (stop | p->starter_second[data[i + 1]])) break;
        if (decode && (info & BYTE_SD_FORK) && !ragel_plain_can_ignore_fork(data, i, st->dec_limit, b)) break;
        uint16_t v = ragel_ac16_at(p, state, (uint8_t)(info >> BYTE_AC_SHIFT));
        if (v & 0x8000u) break;
        state = v;
        seen |= info;
    }
    if (decode) {
        if (seen & BYTE_SPACE) sd->seen_space = 1;
        if (seen & BYTE_PLUS) sd->seen_plus = 1;
    }
    *ac = (int32_t)state;
    return i;
}

// Fast 2-byte prefix specialized for a single trailing product (prods[2])
// using the L1D-resident plain_pred2 AC predictor and PAIR_P2 in plain_props.
static RAGEL_NOINLINE int32_t ragel_plain_prod2(
    const ragel_c_prog *restrict p, const uint8_t *restrict data, int32_t pos, int32_t end,
    int32_t *restrict ac, uint8_t any_sol,
    ragel_c_scan_state *restrict st, ragel_c_sd_state *restrict sd, int decode, ragel_c_track_fixed *tf
) {
    const uint16_t *restrict pred2 = p->plain_pred2;
    if (!pred2) {
        return ragel_fallback_products(p, data, pos, end, ac, 4u, any_sol, st, sd, decode, tf);
    }
    const uint64_t *restrict keys = p->plain_props;
    const uint16_t *restrict ac16 = p->ac_trans16;
    const unsigned stride = p->ac_ascii_stride;
    const ragel_c_prod *pr2 = &p->prods[2];
    const uint16_t *restrict t2 = pr2->trans2;
    const unsigned t2_sh = pr2->trans2_shift;
    const unsigned sh2 = pr2->alpha_shift;
    uint32_t state = (uint32_t)*ac;
    uint16_t s2 = st->prod_states[2];
    uint64_t seen = 0;
    unsigned watch = PAIR_START | (any_sol ? PAIR_LINE : 0) | (decode ? PAIR_DECODE : 0);
    if (st->dec_limit >= RAGEL_SD_QUOTE_LIMIT) watch &= ~(PAIR_DQUOTE | PAIR_SQUOTE);
    intptr_t i = pos;
    const intptr_t iend = end;
    const intptr_t lim = iend - 1;
    while (i < iend) {
        uint32_t predicted = state;
        if (i < lim) {
            uint64_t x = keys[data[i]];
            do {
                uint64_t y = keys[data[i + 1]];
                uint64_t z = keys[data[i + 2]];
                unsigned event = (unsigned)((x & (y >> 16)) | (y & (z >> 16))) & watch;
                unsigned cx = (uint8_t)(x >> PAIR_AC);
                unsigned cy = (uint8_t)(y >> PAIR_AC);
                if (RAGEL_UNLIKELY(event | (cx >= stride) | (cy >= stride))) {
                    if ((cx >= stride) || (cy >= stride) ||
                        ragel_plain_event_real(p, data, (int32_t)i, st,
                                               (unsigned)(x & (y >> 16)) & watch,
                                               (unsigned)(y & (z >> 16)) & watch))
                        break;
                }
                unsigned col2 = ((unsigned)(uint8_t)(x >> PAIR_P2) << sh2) | (uint8_t)(y >> PAIR_P2);
                uint16_t c = t2[((size_t)s2 << t2_sh) | col2];
                uint16_t mid = ac16[(size_t)predicted * stride + cx];
                uint16_t next = ac16[(size_t)(mid & 0x7fffu) * stride + cy];
                if (RAGEL_UNLIKELY(c & 0x8000u)) break;
                uint16_t actual = state == predicted ? mid : ac16[(size_t)state * stride + cx];
                if (RAGEL_UNLIKELY(actual != mid)) {
                    mid = actual;
                    next = ac16[(size_t)(mid & 0x7fffu) * stride + cy];
                }
                if (RAGEL_UNLIKELY((mid | next) & 0x8000u)) {
                    if (!ragel_prefix_effects(p, data, st, tf, (int32_t)i + 2, mid, next, 0)) break;
                    next &= 0x7fffu;
                }
                state = next;
                predicted = pred2[cx * stride + cy];
                s2 = c;
                seen |= x | y;
                x = z;
                i += 2;
            } while (i < lim);
        }
        if (i == iend) break;
        uint8_t byte = data[i];
        uint32_t info = p->byte_props[byte];
        if (any_sol && (info & BYTE_LINE)) break;
        if ((info & p->starter_second[data[i + 1]]) &&
            ragel_starter_possible(p, data + i, st->n - (int32_t)i)) break;
        if (decode && (info & BYTE_SD_FORK) && !ragel_plain_can_ignore_fork(data, (int32_t)i, st->dec_limit, byte)) break;
        uint16_t next = ragel_ac16_at(p, state, (uint8_t)(info >> BYTE_AC_SHIFT));
        uint32_t c = pr2->trans[((uint32_t)s2 << sh2) | pr2->alpha_map[byte]];
        const ragel_c_dfa_trans_eff *ec = NULL;
        if (c >> 31) {
            ec = &pr2->eff_table[c & 0x7fffffffu];
            c = ec->next_state;
        }
        if ((next & 0x8000u) && !ragel_prefix_effects(p, data, st, tf, (int32_t)i + 1, 0, next, 0)) break;
        uint8_t fenced = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
        if (ec) ragel_dfa_effects(pr2, ec, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
        state = next & 0x7fffu;
        s2 = (uint16_t)c;
        seen |= keys[byte];
        i++;
        if (c == pr2->dead_state) break;
    }
    if (decode) {
        if (seen & (UINT64_C(1) << PAIR_SPACE)) sd->seen_space = 1;
        if (seen & (UINT64_C(1) << PAIR_PLUS)) sd->seen_plus = 1;
    }
    st->prod_states[2] = s2;
    *ac = (int32_t)state;
    return (int32_t)i;
}

// Fast 2-byte prefix when a single standalone DFA is live alongside 0..3
// products (e.g. track-entry standalone DFAs). Runs full 2-byte speculative
// plain_pairs + state-major trans2 and retires the standalone DFA in-place
// on dead/park so ragel_plain_prefix continues immediately into the 0-DFA loop.
static RAGEL_NOINLINE int32_t ragel_plain_products_dfa1(
    const ragel_c_prog *restrict p, const uint8_t *restrict data, int32_t pos, int32_t end,
    int32_t *restrict ac, uint64_t *restrict live_prod, const ragel_c_prod *restrict dfa_pr,
    uint16_t *restrict dfa_state_io, uint8_t *restrict dfa_retired, uint8_t any_sol,
    ragel_c_scan_state *restrict st, ragel_c_sd_state *restrict sd, int decode, ragel_c_track_fixed *tf
) {
    const unsigned active = (unsigned)*live_prod;
    const uint16_t *restrict pred2 = p->plain_pred2;
    if (!pred2) return pos;
    const uint64_t *restrict keys = p->plain_props;
    const uint16_t *restrict ac16 = p->ac_trans16;
    const unsigned stride = p->ac_ascii_stride;
    const ragel_c_prod *pr0 = &p->prods[0], *pr1 = &p->prods[1], *pr2 = &p->prods[2];
    const uint16_t *restrict t2_0 = (active & 1u) ? pr0->trans2 : NULL;
    const uint16_t *restrict t2_1 = (active & 2u) ? pr1->trans2 : NULL;
    const uint16_t *restrict t2_2 = (active & 4u) ? pr2->trans2 : NULL;
    const uint8_t *restrict pi0 = (active & 1u) ? pr0->pair_index : NULL;
    const uint8_t *restrict pi1 = (active & 2u) ? pr1->pair_index : NULL;
    const uint8_t *restrict am2 = (active & 4u) ? pr2->alpha_map : NULL;
    const unsigned sh2_0 = (active & 1u) ? pr0->trans2_shift : 0;
    const unsigned sh2_1 = (active & 2u) ? pr1->trans2_shift : 0;
    const unsigned sh2_2 = (active & 4u) ? pr2->trans2_shift : 0;
    const unsigned sh0 = pr0->alpha_shift, sh1 = pr1->alpha_shift;
    const unsigned sh2 = (active & 4u) ? pr2->alpha_shift : 0;

    const uint16_t *restrict t2_d = dfa_pr->trans2;
    const uint8_t *restrict pi_d = dfa_pr->pair_index;
    const uint32_t *restrict dt = dfa_pr->trans;
    const uint8_t *restrict am_d = dfa_pr->alpha_map;
    const unsigned sh_d = dfa_pr->alpha_shift;
    const unsigned sh2_d = dfa_pr->trans2_shift;
    const uint16_t d_dead = dfa_pr->dead_state;

    uint32_t state = (uint32_t)*ac;
    uint16_t s0 = st->prod_states[0], s1 = st->prod_states[1];
    uint16_t s2 = (active & 4u) ? st->prod_states[2] : 0;
    uint16_t ds = *dfa_state_io;
    uint64_t seen = 0;
    unsigned watch = PAIR_START | (any_sol ? PAIR_LINE : 0) | (decode ? PAIR_DECODE : 0);
    if (st->dec_limit >= RAGEL_SD_QUOTE_LIMIT) watch &= ~(PAIR_DQUOTE | PAIR_SQUOTE);
    int32_t i = pos;

    while (i < end) {
        uint32_t predicted = state;
        if (end - i >= 2) {
            uint64_t x = keys[data[i]];
            while (end - i >= 2) {
                uint64_t y = keys[data[i + 1]];
                uint64_t z = keys[data[i + 2]];
                unsigned event = (unsigned)((x & (y >> 16)) | (y & (z >> 16))) & watch;
                unsigned cx = (uint8_t)(x >> PAIR_AC);
                unsigned cy = (uint8_t)(y >> PAIR_AC);
                if (RAGEL_UNLIKELY(event | (cx >= stride) | (cy >= stride))) {
                    if ((cx >= stride) || (cy >= stride) ||
                        ragel_plain_event_real(p, data, i, st,
                                               (unsigned)(x & (y >> 16)) & watch,
                                               (unsigned)(y & (z >> 16)) & watch))
                        break;
                }
                uint16_t a = 0, b = 0, c = 0, d = 0;
                if (t2_d != NULL) {
                    unsigned col_d = ((unsigned)am_d[data[i]] << sh_d) | am_d[data[i + 1]];
                    if (pi_d) col_d = pi_d[col_d];
                    d = t2_d[((size_t)ds << sh2_d) | col_d];
                } else {
                    uint32_t vd0 = dt[((size_t)ds << sh_d) | am_d[data[i]]];
                    if (RAGEL_UNLIKELY((vd0 & 0x80000000u) || vd0 == d_dead)) break;
                    uint32_t vd1 = dt[((size_t)vd0 << sh_d) | am_d[data[i + 1]]];
                    if (RAGEL_UNLIKELY((vd1 & 0x80000000u) || vd1 == d_dead)) break;
                    d = (uint16_t)vd1;
                }
                if (active & 1u) {
                    unsigned col0 = ((unsigned)(uint8_t)(x >> PAIR_P0) << sh0) | (uint8_t)(y >> PAIR_P0);
                    if (pi0) col0 = pi0[col0];
                    a = t2_0[((size_t)s0 << sh2_0) | col0];
                }
                if (active & 2u) {
                    unsigned col1 = ((unsigned)(uint8_t)(x >> PAIR_P1) << sh1) | (uint8_t)(y >> PAIR_P1);
                    if (pi1) col1 = pi1[col1];
                    b = t2_1[((size_t)s1 << sh2_1) | col1];
                }
                if (active & 4u) {
                    unsigned col2 = ((unsigned)(uint8_t)(x >> PAIR_P2) << sh2) | (uint8_t)(y >> PAIR_P2);
                    c = t2_2[((size_t)s2 << sh2_2) | col2];
                }
                uint16_t mid = ac16[(size_t)predicted * stride + cx];
                uint16_t next = ac16[(size_t)(mid & 0x7fffu) * stride + cy];
                if (RAGEL_UNLIKELY((a | b | c | d) & 0x8000u)) break;
                uint16_t actual = state == predicted ? mid : ac16[(size_t)state * stride + cx];
                if (RAGEL_UNLIKELY(actual != mid)) {
                    mid = actual;
                    next = ac16[(size_t)(mid & 0x7fffu) * stride + cy];
                }
                if (RAGEL_UNLIKELY((mid | next) & 0x8000u)) {
                    if (!ragel_prefix_effects(p, data, st, tf, i + 2, mid, next, 1)) break;
                    next &= 0x7fffu;
                }
                state = next;
                predicted = pred2[cx * stride + cy];
                s0 = a;
                s1 = b;
                s2 = c;
                ds = d;
                seen |= x | y;
                x = z;
                i += 2;
            }
        }
        if (i == end) break;
        uint8_t byte = data[i];
        uint32_t info = p->byte_props[byte];
        if (any_sol && (info & BYTE_LINE)) break;
        if ((info & p->starter_second[data[i + 1]]) &&
            ragel_starter_possible(p, data + i, st->n - i)) break;
        if (decode && (info & BYTE_SD_FORK) && !ragel_plain_can_ignore_fork(data, i, st->dec_limit, byte)) break;
        uint16_t next = ragel_ac16_at(p, state, (uint8_t)(info >> BYTE_AC_SHIFT));
        uint32_t a = (active & 1u) ? pr0->trans[((uint32_t)s0 << sh0) | pr0->alpha_map[byte]] : 0;
        uint32_t b = (active & 2u) ? pr1->trans[((uint32_t)s1 << sh1) | pr1->alpha_map[byte]] : 0;
        uint32_t c = (active & 4u) ? pr2->trans[((uint32_t)s2 << sh2) | am2[byte]] : 0;
        uint32_t vd = dt[((uint32_t)ds << sh_d) | am_d[byte]];
        const ragel_c_dfa_trans_eff *ea = NULL, *eb = NULL, *ec = NULL, *ed = NULL;
        if (a >> 31) {
            ea = &pr0->eff_table[a & 0x7fffffffu];
            a = ea->next_state;
        }
        if (b >> 31) {
            eb = &pr1->eff_table[b & 0x7fffffffu];
            b = eb->next_state;
        }
        if (c >> 31) {
            ec = &pr2->eff_table[c & 0x7fffffffu];
            c = ec->next_state;
        }
        if (vd >> 31) {
            ed = &dfa_pr->eff_table[vd & 0x7fffffffu];
            vd = ed->next_state;
        }
        if ((next & 0x8000u) && !ragel_prefix_effects(p, data, st, tf, i + 1, 0, next, 1)) break;
        uint8_t fenced = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
        if (ea) ragel_dfa_effects(pr0, ea, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
        if (eb) ragel_dfa_effects(pr1, eb, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
        if (ec) ragel_dfa_effects(pr2, ec, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
        uint8_t parked = 0;
        if (ed) ragel_dfa_effects(dfa_pr, ed, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, &parked);
        state = next & 0x7fffu;
        s0 = (uint16_t)a;
        s1 = (uint16_t)b;
        s2 = (uint16_t)c;
        ds = (uint16_t)vd;
        seen |= keys[byte];
        i++;
        uint64_t next_prod = active;
        if ((active & 1u) && a == pr0->dead_state) next_prod &= ~UINT64_C(1);
        if ((active & 2u) && b == pr1->dead_state) next_prod &= ~UINT64_C(2);
        if ((active & 4u) && c == pr2->dead_state) next_prod &= ~UINT64_C(4);
        int retired = (ds == d_dead) || (parked != 0u);
        if (retired || next_prod != active) {
            *live_prod = next_prod;
            if (retired) *dfa_retired = 1u;
            break;
        }
    }
    if (decode) {
        if (seen & (UINT64_C(1) << PAIR_SPACE)) sd->seen_space = 1;
        if (seen & (UINT64_C(1) << PAIR_PLUS)) sd->seen_plus = 1;
    }
    if (active & 1u) st->prod_states[0] = s0;
    if (active & 2u) st->prod_states[1] = s1;
    if (active & 4u) st->prod_states[2] = s2;
    *dfa_state_io = ds;
    *ac = (int32_t)state;
    return i;
}

// Advance the AC and active DFAs together. Leave the first event
// unconsumed for the ordered dispatcher.
static RAGEL_NOINLINE int32_t ragel_plain_prefix(
    const ragel_c_prog *restrict p, const uint8_t *restrict data, int32_t pos, int32_t end,
    int32_t *restrict ac, uint64_t *live, uint64_t *live_dfa, uint8_t any_sol,
    ragel_c_scan_state *restrict st, ragel_c_sd_state *restrict sd, int decode, ragel_c_track_fixed *tf
) {
    uint64_t active_prod = *live;
    uint64_t active_dfa = live_dfa ? *live_dfa : 0u;
    uint32_t ac_state = (uint32_t)*ac;
    const uint32_t *restrict props = p->byte_props;
    const uint8_t *restrict st2 = p->starter_second;
    const int32_t dec_limit = st->dec_limit;
    uint32_t seen = 0;

    if (RAGEL_LIKELY(p->ac_trans16 && active_prod <= 7 && (active_dfa & (active_dfa - 1ULL)) == 0u)) {
        const ragel_c_prod *pr = p->prods;
        if ((!(active_prod & 1u) || (pr[0].trans2 && st->prod_states[0] < pr[0].num_states)) &&
            (!(active_prod & 2u) || (pr[1].trans2 && st->prod_states[1] < pr[1].num_states)) &&
            (!(active_prod & 4u) || (pr[2].trans2 && !pr[2].pair_index && st->prod_states[2] < pr[2].num_states))) {
            while (active_dfa != 0u && pos < end) {
                unsigned dfa_id = (unsigned)__builtin_ctzll(active_dfa);
                const ragel_c_prod *dfa_pr = &p->s_dfas[dfa_id];
                uint16_t ds = st->dfa_states[dfa_id];
                if (ds == dfa_pr->dead_state || ds >= dfa_pr->num_states) return pos;
                uint64_t prev_prod = active_prod;
                uint8_t retired = 0u;
                pos = ragel_plain_products_dfa1(
                    p, data, pos, end, ac, &active_prod, dfa_pr, &ds, &retired,
                    any_sol, st, sd, decode, tf
                );
                st->dfa_states[dfa_id] = ds;
                *live = active_prod;
                if (retired) {
                    active_dfa = 0u;
                    if (live_dfa) *live_dfa = 0u;
                    break;
                }
                if (active_prod == prev_prod) return pos;
            }
            if (pos == end) return pos;
            while (active_prod != 0 && pos < end) {
                switch (active_prod) {
                    case 7: pos = ragel_plain_products(p, data, pos, end, ac, 7, any_sol, st, sd, decode, tf); break;
                    case 6: pos = ragel_plain_products(p, data, pos, end, ac, 6, any_sol, st, sd, decode, tf); break;
                    case 5: pos = ragel_plain_products(p, data, pos, end, ac, 5, any_sol, st, sd, decode, tf); break;
                    case 4: pos = ragel_plain_prod2(p, data, pos, end, ac, any_sol, st, sd, decode, tf); break;
                    case 3: pos = ragel_plain_products(p, data, pos, end, ac, 3, any_sol, st, sd, decode, tf); break;
                    case 2: pos = ragel_plain_products(p, data, pos, end, ac, 2, any_sol, st, sd, decode, tf); break;
                    case 1: pos = ragel_plain_products(p, data, pos, end, ac, 1, any_sol, st, sd, decode, tf); break;
                }
                uint64_t next_live = active_prod;
                if ((active_prod & 1u) && st->prod_states[0] == pr[0].dead_state) next_live &= ~UINT64_C(1);
                if ((active_prod & 2u) && st->prod_states[1] == pr[1].dead_state) next_live &= ~UINT64_C(2);
                if ((active_prod & 4u) && st->prod_states[2] == pr[2].dead_state) next_live &= ~UINT64_C(4);
                if (next_live == active_prod) return pos;
                active_prod = next_live;
                *live = next_live;
            }
            if (pos == end) return pos;
            return ragel_plain_ac_prefix(p, data, pos, end, ac, any_sol, st, sd, decode, tf);
        }
    }

    int32_t i = pos;
    // Ordered single-byte fallback for other product and standalone combinations.
    if (p->ac_use32 || !p->ac_trans16) return pos;
    {
        const ragel_c_prod *dfa_pr = NULL;
        unsigned dfa_id = 0;
        uint16_t dfa_s = 0;
        if (active_dfa != 0) {
            dfa_id = (unsigned)__builtin_ctzll(active_dfa);
            dfa_pr = &p->s_dfas[dfa_id];
            dfa_s = st->dfa_states[dfa_id];
            if (dfa_s == dfa_pr->dead_state || dfa_s >= dfa_pr->num_states) return pos;
        }
        const ragel_c_prod *pr0 = &p->prods[0];
        const ragel_c_prod *pr1 = &p->prods[1];
        const ragel_c_prod *pr2 = &p->prods[2];
        uint16_t ps0 = (active_prod & 1u) ? st->prod_states[0] : 0;
        uint16_t ps1 = (active_prod & 2u) ? st->prod_states[1] : 0;
        uint16_t ps2 = (active_prod & 4u) ? st->prod_states[2] : 0;
        const int pr1_in_props = p->num_prods >= 2 && pr1->alpha_shift <= 7;
        uint32_t stop_line = any_sol ? BYTE_LINE : 0;
        for (; i < end; ++i) {
            uint8_t b = data[i];
            uint32_t info = props[b];
            if (info & (stop_line | st2[data[i + 1]])) break;
            if (decode && (info & BYTE_SD_FORK) && !ragel_plain_can_ignore_fork(data, i, dec_limit, b)) break;
            uint16_t a = ragel_ac16_at(p, ac_state, (uint8_t)(info >> BYTE_AC_SHIFT));
            if (a & 0x8000u) break;

            // A break replays this byte in the normal loop. Validate the
            // standalone transition before committing any product state.
            uint16_t next_dfa_s = dfa_s;
            if (dfa_pr != NULL) {
                uint32_t vd = dfa_pr->trans[((uint32_t)dfa_s << dfa_pr->alpha_shift) | dfa_pr->alpha_map[b]];
                if ((vd & 0x80000000u) || vd == dfa_pr->dead_state) break;
                next_dfa_s = (uint16_t)vd;
            }
            if (active_prod != 0) {
                uint32_t v0 = (active_prod & 1u) ? pr0->trans[((uint32_t)ps0 << pr0->alpha_shift) | pr0->alpha_map[b]] : 0;
                uint32_t pc1 = pr1_in_props ? ((info >> BYTE_PROD_SHIFT) & 0x7fu) : pr1->alpha_map[b];
                uint32_t v1 = (active_prod & 2u) ? pr1->trans[((uint32_t)ps1 << pr1->alpha_shift) | pc1] : 0;
                uint32_t v2 = (active_prod & 4u) ? pr2->trans[((uint32_t)ps2 << pr2->alpha_shift) | pr2->alpha_map[b]] : 0;
                if (((v0 | v1 | v2) & 0x80000000u) ||
                    ((active_prod & 1u) && v0 == pr0->dead_state) ||
                    ((active_prod & 2u) && v1 == pr1->dead_state) ||
                    ((active_prod & 4u) && v2 == pr2->dead_state)) break;
                ps0 = (uint16_t)v0;
                ps1 = (uint16_t)v1;
                ps2 = (uint16_t)v2;
            }
            dfa_s = next_dfa_s;
            ac_state = a;
            seen |= info;
        }
        if (active_prod & 1u) st->prod_states[0] = ps0;
        if (active_prod & 2u) st->prod_states[1] = ps1;
        if (active_prod & 4u) st->prod_states[2] = ps2;
        if (dfa_pr != NULL) st->dfa_states[dfa_id] = dfa_s;
    }

    if (i > pos) {
        if (decode) {
            if (seen & BYTE_SPACE) sd->seen_space = 1;
            if (seen & BYTE_PLUS) sd->seen_plus = 1;
        }
        *ac = (int32_t)ac_state;
    }
    return i;
}

// After a fork the raw decoder must also handle continuation bytes.
// A lone delimiter that cannot start its corresponding substitution
// is literal on this pass. Keep the lead hint for later layers, whose
// neighbors can change. Leave all contextual actions in the decoder.
static inline int ragel_fork_literal(const ragel_c_sd_state *sd,
                                     const uint8_t *src, int32_t n) {
    switch (src[0]) {
        case '0': return n < 8 || (src[1] | 32) != 'x';
        case '/': return n < 4 || src[1] != '*';
        case '*': return n < 2 || src[1] != '/';
        case '&': return !ragel_entity_possible(src, n);
        case '$': return n < 5 || src[1] != '{';
        case '<': return n < 3 || src[2] != '>';
        case '"':
        case 0x27: return !sd->s0_strip_empty_quotes || n < 2 || src[1] != src[0];
        default: return 0;
    }
}

// After the first substitution the decoder must consume every ordinary
// byte too. Advance raw automata for every byte, including both
// digits already consumed by an ordinary percent escape. Leave the byte
// that would drain q1 or wake the decoded track to the ordered loop.
static RAGEL_NOINLINE int32_t ragel_fork_prefix(
    const ragel_c_prog *p, const uint8_t *data, int32_t pos, int32_t end,
    int32_t *ac, uint64_t *live, uint8_t any_sol, ragel_c_scan_state *st,
    ragel_c_sd_state *sd, uint8_t *norm_buf, int32_t *norm_from, int32_t *norm_to, ragel_c_track_fixed *tf
) {
    int32_t queued = sd->q1_tail - sd->q1_head;
    int32_t room = sd->q1_drain_at - 1 - queued;
    if (room > sd->stage_cap - 5 - sd->q1_tail) room = sd->stage_cap - 5 - sd->q1_tail;
    int32_t wake = 1024 + RAGEL_DEC_LOOKAHEAD_LAG - 1 - (sd->norm_out - st->dec_track_cursor);
    if (wake < 0) return pos;
    if (room > wake + RAGEL_SD_LOOKAHEAD - queued) room = wake + RAGEL_SD_LOOKAHEAD - queued;
    if (room <= 0) return pos;
    // A decode step emits at most as many bytes as it consumes. Only
    // the compound hex form starting with '0' can emit more than one.
    // Protect the final two positions when such a step could consume
    // beyond this prefix, retaining the original drain and wake points.
    if (room <= RAGEL_SD_DRAIN_BATCH + 1 && end - pos >= room - 1) {
        if (room >= 2 && data[pos + room - 2] == '0') room -= 2;
        else if (room <= end - pos && data[pos + room - 1] == '0') --room;
        if (!room) return pos;
    }
    if (room > RAGEL_SD_DRAIN_BATCH) room = RAGEL_SD_DRAIN_BATCH;
    int32_t last = end - pos > room ? pos + room : end;
    int32_t committed;
    if (st->num_runners) {
        // This track is already forked. Queue its committed bytes below,
        // even when several origins share the same sequence of states.
        committed = ragel_plain_runner_prefix(p, data, pos, last, ac, *live, any_sol, st, sd, 0, 1);
    } else if (*live) {
        committed = ragel_plain_prefix(p, data, pos, last, ac, live, NULL, any_sol, st, sd, 0, tf);
    } else {
        committed = ragel_plain_ac_prefix(p, data, pos, last, ac, any_sol, st, sd, 0, tf);
    }

    if (sd->s0_next_idx >= committed) return committed;
    ragel_sd_buffers q = ragel_sd_views(sd, norm_buf, norm_to);
    uint8_t *restrict q1d = q.q1_data;
    int32_t *restrict q1rf = q.q1_rf;
    int32_t *restrict q1rt = q.q1_rt;
    int32_t i = sd->s0_next_idx, k = sd->q1_tail, base_k = k, tag = sd->s0_tag_age;
    const uint16_t *restrict plan = ragel_emit_lut[sd->s0_convert_query_plus != 0];
    const int32_t dec_limit = st->dec_limit;
    const int32_t raw_total = sd->raw_total;
    uint16_t raw_flags = sd->raw_decode_flags;
    int32_t url_enc_add = 0;
    uint8_t s0_changed = sd->s0_changed;
    uint8_t clear_css_hex = 0;
    unsigned effects = 0;
    uint64_t bm[4][4] = {{0}};
#ifdef RAGEL_RAW_NEON
    const int32x4_t v_0123 = {0, 1, 2, 3};
    const int32x4_t v_1234 = {1, 2, 3, 4};
#endif
    while (i < committed) {
        uint16_t cell = plan[data[i]];
        // A group of one-to-one actions cannot open a tag.
        if (committed - i >= 4 && tag < 0 && !(cell & EMIT_DISPATCH)) {
            uint16_t v1 = plan[data[i + 1]];
            uint16_t v2 = plan[data[i + 2]];
            uint16_t v3 = plan[data[i + 3]];
            unsigned group = cell | v1 | v2 | v3;
            if (!(group & EMIT_DISPATCH)) {
                effects |= group;
                uint8_t c0 = (uint8_t)cell, c1 = (uint8_t)v1, c2 = (uint8_t)v2, c3 = (uint8_t)v3;
                q1d[k] = c0;
                q1d[k + 1] = c1;
                q1d[k + 2] = c2;
                q1d[k + 3] = c3;
                bm[0][c0 >> 6] |= UINT64_C(1) << (c0 & 63);
                bm[1][c1 >> 6] |= UINT64_C(1) << (c1 & 63);
                bm[2][c2 >> 6] |= UINT64_C(1) << (c2 & 63);
                bm[3][c3 >> 6] |= UINT64_C(1) << (c3 & 63);
#ifdef RAGEL_RAW_NEON
                int32x4_t vi = vdupq_n_s32(i);
                vst1q_s32(q1rf + k, vaddq_s32(vi, v_0123));
                vst1q_s32(q1rt + k, vaddq_s32(vi, v_1234));
#else
                for (int j = 0; j < 4; ++j) {
                    q1rf[k + j] = i + j;
                    q1rt[k + j] = i + j + 1;
                }
#endif
                clear_css_hex = 1;
                k += 4;
                i += 4;
                continue;
            }
            // Emit only the proven one-to-one prefix. Carry the first
            // exceptional instruction below. Its continuation bytes
            // must not contribute upper-case or lead information.
            const uint16_t tail[3] = {v1, v2, v3};
            for (int j = 0; j < 3; ++j) {
                effects |= cell;
                uint8_t cj = (uint8_t)cell;
                q1d[k] = cj;
                bm[0][cj >> 6] |= UINT64_C(1) << (cj & 63);
                q1rf[k] = i;
                q1rt[k++] = ++i;
                cell = tail[j];
                if (cell & EMIT_DISPATCH) break;
            }
            clear_css_hex = 1;
        }
        uint8_t lower = (uint8_t)cell;
        int size = 1;
        if (cell & EMIT_DISPATCH) {
            unsigned escaped = (cell & EMIT_PERCENT) && dec_limit - i >= 3 ? ragel_pct_lookup(data + i) : 0;
            if (escaped && RAGEL_UNLIKELY(p->pct_alias_count && dec_limit - i >= 6 && data[i + 3] == '%')) {
                uint8_t c1 = ragel_lower_lut[data[i + 1]];
                if ((p->pct_alias_lead_mask[c1 >> 6] & (UINT64_C(1) << (c1 & 63))) != 0) {
                    escaped = 0;
                }
            }
            if (escaped) {
                uint8_t b1 = data[i + 1], b2 = data[i + 2];
                lower = (uint8_t)escaped;
                if (RAGEL_UNLIKELY(b1 == '2' && b2 == '5')) {
                    raw_flags |= ragel_observe_escape_flags_at(data, i, raw_total);
                } else if (RAGEL_UNLIKELY(
                    (raw_flags & (RAGEL_DEC_FLAG_PCT_HEX | RAGEL_DEC_FLAG_PCT_NON25 | RAGEL_DEC_FLAG_PCT_ALNUM)) !=
                    (RAGEL_DEC_FLAG_PCT_HEX | RAGEL_DEC_FLAG_PCT_NON25 | RAGEL_DEC_FLAG_PCT_ALNUM))) {
                    raw_flags |= RAGEL_DEC_FLAG_PCT_HEX;
                    if (!(raw_flags & RAGEL_DEC_FLAG_PCT_NON25)) {
                        int is_angle = ((i > 0 && data[i - 1] == '<') ||
                                        (i >= 2 && data[i - 2] == '<' && data[i - 1] == '/')) &&
                                       i + 3 < raw_total &&
                                       ragel_alpha_lut[b1] && ragel_alpha_lut[b2] && ragel_alpha_lut[data[i + 3]];
                        if (!is_angle) raw_flags |= RAGEL_DEC_FLAG_PCT_NON25;
                    }
                    if ((unsigned)(lower - 'a') < 26u || (unsigned)(lower - '0') < 10u) {
                        raw_flags |= RAGEL_DEC_FLAG_PCT_ALNUM;
                    }
                }
                size = 3;
                effects |= escaped;
                s0_changed = 1;
                url_enc_add += 3;
            } else if (ragel_fork_literal(sd, data + i, dec_limit - i)) {
                if (data[i] == '%' || data[i] == '\\') {
                    raw_flags |= ragel_observe_escape_flags_at(data, i, raw_total);
                }
                effects |= cell;
            } else if ((cell & EMIT_TRIPLE) && k > 0) {
                // At k == 0 the last byte may be in compacted history.
                int emit = sd_utf8_triple(data + i, dec_limit - i);
                if (emit >= 0) {
                    if (sd_count_triple(q1d[k - 1], data + i, dec_limit - i)) {
                        sd->hex_uni_esc++;
                        sd->confusable_seq_hits++;
                        sd->bidi_mark_hits += sd_bidi_mark(data + i);
                    }
                    s0_changed = 1;
                    sd->s0_non_url = 1;
                    if (!emit) {
                        // No emission, so neither the queue nor the tag advances.
                        clear_css_hex = 1;
                        i += 3;
                        continue;
                    }
                    lower = (uint8_t)emit;
                    size = 3;
                }
                // Even a literal lead may become a substitution in the next queue.
                sd->q1_may_decode |= ragel_sd_lead[lower];
            } else {
                for (int w = 0; w < 4; ++w) {
                    sd->q1_byte_mask[w] |= bm[0][w] | bm[1][w] | bm[2][w] | bm[3][w];
                    bm[0][w] = bm[1][w] = bm[2][w] = bm[3][w] = 0;
                }
                if (clear_css_hex) { sd->s0_in_css_hex = 0; clear_css_hex = 0; }
                sd->raw_decode_flags = raw_flags;
                sd->s0_changed = s0_changed;
                sd->url_enc_bytes += url_enc_add;
                url_enc_add = 0;
                sd->q1_len += k - base_k;
                sd->q1_tail = k;
                sd->s0_next_idx = i;
                sd->s0_tag_age = tag;
                ragel_sd_step_raw_byte(sd, data, i, norm_buf, norm_from, norm_to);
                raw_flags = sd->raw_decode_flags;
                s0_changed = sd->s0_changed;
                k = sd->q1_tail;
                base_k = k;
                i = sd->s0_next_idx;
                tag = sd->s0_tag_age;
                continue;
            }
        } else {
            effects |= cell;
        }
        clear_css_hex = 1;
        q1d[k] = lower;
        bm[0][lower >> 6] |= UINT64_C(1) << (lower & 63);
        q1rf[k] = i;
        i += size;
        q1rt[k++] = i;
        // Match ragel_sd_step_raw_byte. A substitution extends an open
        // tag by one output byte. Its value is literal only at the next
        // decoder stage and cannot open or close this stage's tag.
        if (size == 1 && !(cell & EMIT_SPACE)) tag = sd_update_tag_age(tag, lower);
        else if (tag >= 0) ++tag;
    }
    // These sticky fields are not predicates of any stage-zero step.
    // Publish them together before a drain, track handoff or callback.
    if (clear_css_hex) sd->s0_in_css_hex = 0;
    sd->raw_decode_flags = raw_flags;
    sd->s0_changed = s0_changed;
    sd->url_enc_bytes += url_enc_add;
    sd->url_has_upper |= (effects & EMIT_UPPER) != 0;
    sd->q1_may_decode |= (uint8_t)((effects & EMIT_LEAD) >> 8);
    if (effects & EMIT_SPACE) sd->used_query_plus = sd->s0_changed = 1;
    for (int w = 0; w < 4; ++w) {
        sd->q1_byte_mask[w] |= bm[0][w] | bm[1][w] | bm[2][w] | bm[3][w];
    }
    sd->q1_len += k - base_k;
    sd->s0_next_idx = i;
    sd->q1_tail = k;
    sd->s0_tag_age = tag;
    return committed;
}
#endif

// Constants keep the hot variants branch free without duplicating the
// transition logic or exposing a different C ABI to Go.
enum ragel_stream_mode {
    STREAM_GENERAL, STREAM_FULL, STREAM_PAYLOAD, STREAM_TRACK, STREAM_CONTENT,
    STREAM_LAYOUT, STREAM_STRUCTURAL, STREAM_CLEAN, STREAM_CLEAN_B64, STREAM_TRIAGE
};

static inline RAGEL_FORCEINLINE int32_t ragel_scan_core(
    enum ragel_stream_mode mode,
    const ragel_c_prog *restrict prog,
    const uint8_t *restrict role_lut,
    const uint8_t *restrict data,
    ragel_c_cgo_scratch *restrict cgo,
    ragel_c_scan_state *restrict st,
    ragel_c_track_fixed *restrict tf,
    ragel_c_scratch_fixed *restrict sf,
    int64_t *restrict roles48,
    int32_t *restrict chain_arena,
    uint8_t *restrict norm_buf,
    int32_t *restrict norm_span
) {
    ragel_c_sd_state *restrict sd = (cgo != NULL) ? &cgo->sd : NULL;
    ragel_c_runner *runners = st->runners;

    uint32_t *restrict freq256 = (sf != NULL) ? sf->freq256 : NULL;
    uint8_t *restrict win24_freq256 = (sf != NULL) ? sf->win24_freq256 : NULL;
    int32_t *restrict norm_raw_from = norm_span;
    int32_t *restrict norm_raw_to = (norm_span != NULL && sd != NULL) ? (norm_span + sd->norm_stride) : NULL;

    const int32_t commit_start = st->pos;
    int32_t i = commit_start;
    const int32_t scan_limit = st->scan_limit;
    const int32_t n = st->n;
    const int32_t dec_limit = st->dec_limit;
    const uint8_t general = mode == STREAM_GENERAL || mode == STREAM_STRUCTURAL;
    const uint8_t track_only = mode == STREAM_TRACK || (general && st->track_only);
    const uint8_t full = mode == STREAM_FULL || mode == STREAM_PAYLOAD || mode == STREAM_CONTENT || mode == STREAM_LAYOUT;
    const uint8_t content = mode == STREAM_CONTENT || (general && !track_only && sf->content.enabled);
    const uint8_t clean = mode == STREAM_CLEAN || mode == STREAM_CLEAN_B64;  // roles + sketch, no decoding
    const uint8_t triage = mode == STREAM_TRIAGE; // decoding without a role LUT or syntax window, optional sketch and base64
    const uint8_t collect_morph = full || clean || triage || st->collect_morph;
    const uint8_t has_role_lut = full || clean || (general && st->has_role_lut && role_lut);
    const uint8_t need_qb = st->need_quote_bracket;
    const uint8_t enable_sk = st->enable_sketch12 != 0;
    const uint8_t enable_b64 = (mode == STREAM_FULL || mode == STREAM_CONTENT || mode == STREAM_LAYOUT || mode == STREAM_CLEAN_B64) ||
        ((mode == STREAM_PAYLOAD || general || triage) && st->enable_b64);
    const uint8_t enable_dec = full || triage || (general && st->enable_inline_decode && norm_buf);
    const uint8_t syntax = mode == STREAM_FULL ||
        ((general || mode == STREAM_CONTENT || mode == STREAM_LAYOUT) && st->enable_syntax);

    const uint8_t ac_use32 = general && prog->ac_use32;
    const unsigned ac_stride = prog->ac_stride;
    const uint32_t *restrict props = prog->byte_props;
    const uint32_t *restrict ac_t32 = prog->ac_trans32;
    const uint16_t *restrict ac_plan = prog->ac_plan;
    // Retire only the anchored tries. All input bytes, including the
    // lookahead, still run through the normal ordered dispatcher.
    if (i == 0 && scan_limit >= 3 &&
        (~prog->soi_possible[data[0]] & ((UINT64_C(1) << (data[1] & 31)) |
                                         (UINT64_C(1) << (32 + (data[2] & 31)))))) {
        st->raw_soi_state = st->trim_soi_state = st->sol_strict_state = RAGEL_DEAD_DFA_STATE;
        st->in_lead_trim = 0;
    }
    int trie_live = prog->any_trie_enabled && ragel_trie_live(st);
    const uint8_t any_sol = (prog->sol_track_mask & (uint8_t)(1u << st->track_kind)) != 0;

    int32_t ac_state = st->ac_state;
    uint64_t active_prod = st->active_prod_mask;
    uint64_t active_dfa = st->active_dfa_mask;
    st->restart_dfa_mask = 0;

    // Batch committed sketch bytes locally. The decoder, lexer and rule
    // callbacks may yield at any byte, including a partial block.
    // No predicate or decoder in the native loop reads these statistics.
    // Fold committed bytes before any callback and at the end of input.
    // Amortize histogram reductions and exact quarter-unit merges
    // over longer runs without changing any event boundaries.
    enum { chunk_size = 256 };
    uint8_t sketch_bytes[chunk_size];
    unsigned buffered = 0;
#ifdef RAGEL_BLOCK_STATS
    const int block_stats = mode == STREAM_PAYLOAD || mode == STREAM_FULL || mode == STREAM_CONTENT ||
                            mode == STREAM_LAYOUT || clean || triage;
#else
    const int block_stats = 0;
#endif

    // Three 9-bit slots retain the previous bytes. 256 is distinct
    // from every input byte, including NUL. Resume from a Go callback
    // with at most three bytes of bounded look-behind.
    uint32_t history = 0x04020100u;
    if (!block_stats && !track_only && collect_morph && i > 0) {
        for (int32_t j = i > 3 ? i - 3 : 0; j < i; ++j)
            history = (history << 9) | data[j];
    }
    ragel_runner_step_res rres;
    // Starter events are speculative only until this byte commits.
    ragel_c_starter_evt starter_evts[RAGEL_MAX_STARTER_EVENTS];
    uint8_t starter_evt_cnt = 0;
    uint8_t b64_class = 0;
    if (!track_only && enable_b64) b64_class = ragel_b64_skip_class(st);
#ifdef RAGEL_BLOCK_STATS
    int32_t b64_cursor = commit_start;
    uint8_t b64_fence = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
    const uint8_t b64_deferred = (uint8_t)(block_stats && enable_b64 && !track_only);
#else
    const uint8_t b64_deferred = 0;
#endif

    unsigned token_max = 0, field_max = 0;
    if (mode == STREAM_STRUCTURAL) {
        token_max = (st->lexer_mode ? RAGEL_REDUCE_TOKENS : RAGEL_SYNTAX_BATCH) -
                    (tf->field_lex.mode ? 6u : 2u);
        field_max = (st->lexer_mode ? RAGEL_REDUCE_BYTES : RAGEL_FIELD_BATCH) - 4u;
        cgo->token_count = 0;
        cgo->field_count = 0;
        cgo->syntax_yield = 0;
    }
    for (; i < scan_limit; i++) {
        int soi_starter = i == 0 && prog->soi_starters[data[0]];
        // Yield before any speculative lexical action. Go drains these
        // events in order and resumes with exactly the same lexer state.
        // A single committed input byte may complete one UTF-8 scalar.
        if (mode == STREAM_STRUCTURAL &&
            (cgo->token_count > token_max || cgo->field_count > field_max)) {
            cgo->syntax_yield = 1;
            break;
        }
#ifdef RAGEL_BLOCK_STATS
        // Leave a lookahead byte for starter checks, including on the
        // second byte of a pair. Only committed spans feed block stats.
        if ((block_stats || (mode == STREAM_TRACK && (active_prod || active_dfa || st->num_runners))) &&
            !soi_starter && active_prod <= 7 && (active_dfa & (active_dfa - 1ULL)) == 0 &&
            !trie_live && !st->has_pending_trim &&
            scan_limit - i >= 8) {
            int decode = enable_dec && i < dec_limit;
            int32_t end = scan_limit < n - 1 ? scan_limit : n - 1;
            if (decode && dec_limit < end) end = dec_limit;
            if (decode && sd->forked) {
                if ((st->num_runners <= 1 || runners[0].g_idx == runners[1].g_idx) &&
                    !active_dfa && active_prod <= 7 && end - i >= 2 &&
                    i <= sd->s0_next_idx) {
                    i = ragel_fork_prefix(prog, data, i, end, &ac_state, &active_prod, any_sol,
                                          st, sd, norm_buf, norm_raw_from, norm_raw_to, tf);
                    if (i == scan_limit) break;
                }
            } else if (end - i >= 8) {
                int32_t old_i = i;
                if (RAGEL_UNLIKELY(st->num_runners != 0) && !active_dfa &&
                    (st->num_runners == 1 || runners[0].g_idx == runners[1].g_idx)) {
                    int32_t radv = ragel_plain_runner_prefix(
                        prog, data, i, end, &ac_state, active_prod, any_sol,
                        st, sd, decode, 0
                    );
                    i = radv;
                    if (i == scan_limit) break;
                }
                if (st->num_runners == 0 && end - i >= 8) {
                    if (!active_prod && !active_dfa) {
                        i = ragel_plain_ac_prefix(prog, data, i, end, &ac_state, any_sol, st, sd, decode,
                                                  tf);
                    } else {
                        i = ragel_plain_prefix(prog, data, i, end, &ac_state, &active_prod, &active_dfa, any_sol,
                                               st, sd, decode, tf);
                    }
                    if (i == scan_limit) break;
                }
                if (i > old_i && i == dec_limit && i < scan_limit && i < n - 1) {
                    --i;
                    continue;
                }
            }
        }
#endif
        // The AC-only track can advance even when less than a block remains.
        if (mode == STREAM_TRACK && !soi_starter && !active_prod && !active_dfa && !trie_live &&
            !st->num_runners && !st->has_pending_trim) {
            uint32_t stop = any_sol ? BYTE_LINE : 0;
            int32_t end = scan_limit < n ? scan_limit : n - 1;
#ifdef RAGEL_BLOCK_STATS
            if (end - i >= 8 || (prog->ac_hot2 && end - i >= 4)) {
                i = ragel_plain_ac_prefix(prog, data, i, end, &ac_state, any_sol, st, sd, 0,
                                          tf);
                if (i == scan_limit) break;
            } else
#endif
            {
                for (; i < end; ++i) {
                    uint32_t info = props[data[i]];
                    if (info & (stop | prog->starter_second[data[i + 1]])) break;
                    uint16_t next = ragel_ac16_at(prog, (uint32_t)ac_state, (uint8_t)(info >> BYTE_AC_SHIFT));
                    if (next & 0x8000u) break;
                    ac_state = next;
                }
                if (i == scan_limit) break;
            }
        }
        uint8_t b = data[i];

        uint32_t info = props[b];
        // 1. Speculative 4-trie precheck
        int tries_active = trie_live || (any_sol && (info & BYTE_LINE));
        ragel_trie_step_res tres;
        if (RAGEL_UNLIKELY(tries_active)) {
            if (RAGEL_UNLIKELY(ragel_tries_precheck(prog, st, b, i, &tres))) {
                break;
            }
        }

        // 2. Dormant Glushkov starter precheck.
        int starter_hit;
        if (soi_starter) {
            starter_hit = 1;
        } else if (RAGEL_LIKELY(i + 1 < n)) {
            uint8_t bn = data[i + 1];
            starter_hit = info & prog->starter_second[bn];
        } else {
            starter_hit = (prog->starter_accept1_mask[b >> 6] >> (b & 63)) & 1u;
        }
        // An existing runner produces at most one successor. Reserve an
        // upper bound for all new starters and AC outputs together,
        // before advancing any live state. A yield replays just this
        // uncommitted byte in Go, with the complete runner capacity.
        if (RAGEL_UNLIKELY(starter_hit)) {
            if (ragel_starters_precheck(prog, data, i, n, b, starter_evts, &starter_evt_cnt) ||
                st->num_runners + starter_evt_cnt > RAGEL_INLINE_RUNNERS)
                break;
        }

        // 3. AC DFA transition (pure states — including pure AC-Glushkov — skip yield check completely!)
        int32_t next_ac;
        int ac_has_out;
        if (RAGEL_LIKELY(!ac_use32)) {
            uint16_t nxt = ragel_ac16_at(prog, (uint32_t)ac_state, (uint8_t)(info >> BYTE_AC_SHIFT));
            next_ac = (int32_t)(nxt & 0x7fffU);
            ac_has_out = (nxt >= 0x8000U);
        } else {
            uint32_t nxt = ac_t32[((uint32_t)ac_state * ac_stride) + (uint8_t)(info >> BYTE_AC_SHIFT)];
            next_ac = (int32_t)(nxt & 0x7fffffffU);
            ac_has_out = (nxt >= 0x80000000U);
        }
        if (RAGEL_UNLIKELY(ac_has_out)) {
            uint16_t plan = ac_plan[next_ac];
            if (plan & AC_LOCAL_MASK) plan = 1; // pure, no spawned runners
            else if (plan & AC_PREFIX_RANGE) plan = 3; // pure, one possible spawn
            unsigned pending = st->num_runners + (starter_hit ? starter_evt_cnt : 0);
            if (RAGEL_UNLIKELY(pending + (plan >> 1) > RAGEL_INLINE_RUNNERS)) break;
            if (RAGEL_UNLIKELY(!(plan & 1))) {
                uint8_t scnt = starter_hit ? starter_evt_cnt : 0;
                if (RAGEL_UNLIKELY(ragel_ac_check_yield(prog, st, data, i, n, next_ac, scnt,
                                                        tf->flags, tf->regs, chain_arena))) {
                    break;
                }
            }
        }

        // 4. Advance live runners only after all other yield points.
        uint8_t had_runners = st->num_runners;
        if (RAGEL_UNLIKELY(had_runners != 0) &&
            ragel_advance_runners(prog, data, i, n, b, runners, had_runners, &rres)) {
            break;
        }

        // ==================== COMMIT BYTE i IN C99 (EXACT CAUSAL ORDER) ====================

        if (RAGEL_UNLIKELY(st->has_pending_trim) && !(info & BYTE_TRIM)) {
            ragel_clear_pending_trim(st, tf->pend_exact_flags, tf->pend_exact_unf, tf->pend_suffix_flags, tf->pend_suffix_unf);
        }

        uint64_t enter_dfa = 0;
        if (RAGEL_UNLIKELY(tries_active)) {
            if (tres.trim_only) {
                st->trim_soi_state = tres.trim_soi;
                trie_live = tres.trim_soi != RAGEL_DEAD_DFA_STATE;
            } else {
                uint8_t pre_fence = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
                enter_dfa = ragel_tries_commit(prog, &tres, pre_fence, st, active_dfa,
                                               tf->flags, tf->unf_flags, tf->pend_exact_flags, tf->pend_exact_unf);
                trie_live = ragel_trie_live(st);
            }
        }

        if (RAGEL_UNLIKELY(had_runners != 0)) {
            st->num_runners = rres.next_count;
            for (uint8_t ai = 0; ai < rres.acc_count; ai++) {
                const ragel_c_glushkov *gp = &prog->glushkovs[rres.acc_g_idx[ai]];
                ragel_apply_pure_binds(
                    prog, data, gp->bind_start, gp->bind_end, rres.acc_start[ai], i + 1, st, tf, chain_arena);
            }
        }

        if (RAGEL_UNLIKELY(starter_hit && starter_evt_cnt > 0)) {
            for (uint8_t ei = 0; ei < starter_evt_cnt; ei++) {
                const ragel_c_starter_evt *ev = &starter_evts[ei];
                if (!ev->is_accept) {
                    ragel_spawn_runner(runners, &st->num_runners, ev->g_idx, ev->nword, i, ev->init);
                } else {
                    const ragel_c_glushkov *gp = &prog->glushkovs[ev->g_idx];
                    ragel_apply_pure_binds(
                        prog, data, gp->bind_start, gp->bind_end, i, i + 1, st, tf, chain_arena);
                }
            }
        }

        ac_state = next_ac;
        if (RAGEL_UNLIKELY(ac_has_out)) {
            ragel_ac_commit(prog, data, i, ac_state, st, tf, chain_arena);
        }

        uint8_t post_fence = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
#ifdef RAGEL_BLOCK_STATS
        if (RAGEL_UNLIKELY(b64_deferred && post_fence != b64_fence)) {
            if (b64_cursor < i && b64_cursor < dec_limit) {
                int32_t b64_end = i < dec_limit ? i : dec_limit;
                ragel_b64_range(prog, st, data, b64_cursor, b64_end, dec_limit, n, b64_fence, &b64_class, 0);
            }
            b64_cursor = i;
            b64_fence = post_fence;
        }
#endif

        if (RAGEL_UNLIKELY(active_prod != 0)) {
            active_prod = ragel_prods_step(prog, st, active_prod, b, post_fence,
                                             tf->flags, tf->unf_flags, tf->slots, tf->regs);
        }
        uint64_t step_dfa = active_dfa & ~st->restart_dfa_mask;
        if (RAGEL_UNLIKELY(step_dfa != 0)) {
            step_dfa = ragel_dfas_step(prog, st, step_dfa, b, post_fence,
                                       tf->flags, tf->unf_flags, tf->slots, tf->regs);
        }

        // Newly entered or restarted machines start on the next byte. An already
        // active target that just died must not be restarted here.
        active_dfa = step_dfa | enter_dfa | st->restart_dfa_mask;
        st->restart_dfa_mask = 0;

        if (mode == STREAM_STRUCTURAL && (uint32_t)i < tf->lexer.limit) {
            if (tf->field_lex.mode) {
                syntax_field_push(tf, b, (uint32_t)i, cgo);
                if ((tf->field_lex.profile || st->lexer_mode == 1) && !tf->field_lex.state)
                    cgo->field_bytes[cgo->field_count++] = b;
            }
            if (!tf->field_lex.only || !tf->field_lex.state)
                syntax_push(&tf->lexer, b, (uint32_t)i, 0, cgo);
        }
        if (!block_stats && (mode == STREAM_LAYOUT || mode == STREAM_CONTENT || general) && tf->layout.limit)
            layout_push(&tf->layout, i, b);
        if (track_only) continue;

        if (!block_stats) {
            if (content) content_push(&sf->content, b);

            history = ragel_observe_byte(st, b, i, history, freq256, role_lut, roles48,
                collect_morph, has_role_lut, need_qb, syntax);

            // Window 24-byte entropy
            if (RAGEL_UNLIKELY(i == st->next_win_end)) {
                double h = ragel_win24_entropy(data + (i - 23), win24_freq256);
                ragel_win24_commit(st, content ? &sf->content : NULL, h);
                st->next_win_end = st->win_step <= INT32_MAX - i ? i + st->win_step : -1;
            }

            if (enable_sk) {
                sketch_bytes[buffered++] = b;
                if (RAGEL_UNLIKELY(buffered == chunk_size)) {
                    ragel_commit_raw(st, sd, cgo->events.raw_keys, sketch_bytes, buffered);
                    buffered = 0;
                }
            }
        }

        // A priority prefix can begin inside a body run. Look ahead only within the decode budget.
        if (!b64_deferred && enable_b64 && i < dec_limit &&
            (((info & BYTE_B64) != (uint32_t)b64_class * BYTE_B64) ||
             ((info & BYTE_B64_LEAD0) && dec_limit - i > 2 && data[i + 1] == prog->b64_pfx[1] && data[i + 2] == prog->b64_pfx[2]))) {
            ragel_b64_step(prog, st, b, i, post_fence);
            b64_class = ragel_b64_skip_class(st);
        }

        // Inline 3-layer pipelined streaming decoder + 12-d decoded sketch
        if (enable_dec && i < dec_limit) {
            if (RAGEL_LIKELY(!sd->forked)) {
                if (RAGEL_UNLIKELY(((info >> BYTE_LEAD_SHIFT) & 3u) == RAGEL_SD_FORK)) {
                    // Reject only impossible prefixes of the compound
                    // triggers in sd_has_escape_trigger_at.
                    if ((b == '0' && (dec_limit - i < 8 || (data[i + 1] | 32) != 'x')) ||
                        (b == '/' && (dec_limit - i < 4 || data[i + 1] != '*')) ||
                        ((b == '\'' || b == '"') && (i + 1 == dec_limit || data[i + 1] != b))) continue;
                    ragel_sd_step_raw_byte(sd, data, i, norm_buf, norm_raw_from, norm_raw_to);
                } else if (info & BYTE_SPACE) {
                    sd->seen_space = 1;
                } else if (info & BYTE_PLUS) {
                    sd->seen_plus = 1;
                }
            } else if (i == sd->s0_next_idx) {
                // Batch up to RAGEL_SD_DRAIN_BATCH plain bytes in q1 before draining,
                // except when buffered bytes could cross the decoded-track wakeup window.
                int32_t drain_thr = sd->q1_drain_at;
                if (!(info & (3u << BYTE_LEAD_SHIFT)) && sd->q1_tail < sd->stage_cap - 4 &&
                    sd->q1_tail - sd->q1_head < drain_thr - 1) {
                    ragel_sd_plain_byte(sd, norm_buf, norm_raw_to, b, ragel_lower_lut[b], i);
                    int32_t pend = (sd->q1_tail - sd->q1_head) - RAGEL_SD_LOOKAHEAD;
                    if (RAGEL_LIKELY(pend <= 0 ||
                        sd->norm_out + pend - st->dec_track_cursor < 1024 + RAGEL_DEC_LOOKAHEAD_LAG)) {
                        continue;
                    }
                    ragel_sd_drain_live(sd, norm_buf, norm_raw_from, norm_raw_to);
                } else {
                    ragel_sd_step_raw_byte(sd, data, i, norm_buf, norm_raw_from, norm_raw_to);
                    int32_t pend = (sd->q1_tail - sd->q1_head) - RAGEL_SD_LOOKAHEAD;
                    if (RAGEL_UNLIKELY(pend > 0 &&
                        sd->norm_out + pend - st->dec_track_cursor >= 1024 + RAGEL_DEC_LOOKAHEAD_LAG)) {
                        ragel_sd_drain_live(sd, norm_buf, norm_raw_from, norm_raw_to);
                    }
                }
            }
            if (RAGEL_UNLIKELY(sd->norm_out - st->dec_track_cursor >= 1024 + RAGEL_DEC_LOOKAHEAD_LAG)) {
                i++;
                break;
            }
        }
    }

    if (!track_only && enable_dec && i < n) {
        ragel_sd_drain_live(sd, norm_buf, norm_raw_from, norm_raw_to);
    }

    // A decoder emission is append-only. Consume each emitted byte once,
    // up to this commit, before yielding to the decoded track or Go.
    if (enable_dec && sd->norm_out > st->dec_sketch_cursor) {
        if (enable_sk) ragel_sketch_block(&sd->sketch, norm_buf + st->dec_sketch_cursor,
                                         (unsigned)(sd->norm_out - st->dec_sketch_cursor));
        st->dec_sketch_cursor = sd->norm_out;
    }
#ifdef RAGEL_BLOCK_STATS
    if (block_stats && i > commit_start) {
        if ((mode == STREAM_LAYOUT || mode == STREAM_CONTENT) && tf->layout.limit) {
            for (int32_t lk = commit_start; lk < i && tf->layout.limit; ++lk) {
                layout_push(&tf->layout, lk, data[lk]);
            }
        }
        ragel_c_content *ca = content ? &sf->content : NULL;
        if (ca) {
            for (int32_t ck = commit_start; ck < i; ++ck) {
                content_push(ca, data[ck]);
            }
        }
        // Content statistics consume the very same entropy samples.
        // Share complete windows only up to this commit boundary: the next
        // window may still straddle a callback or an unfinished chunk.
        while (st->next_win_end >= commit_start && st->next_win_end < i) {
            int32_t wi = st->next_win_end;
            if (st->win_step < i - wi) {
                if (st->win_step == 12 && i - wi > 24) {
#ifdef RAGEL_RAW_NEON
                    // Share halves across groups only when more than four
                    // complete windows fit before this commit boundary.
                    if (n <= 512 && i - wi > 48) {
                        int32_t windows = 1 + (i - 1 - wi) / 12;
                        ragel_win24_run(data + (wi - 23), win24_freq256, st, (unsigned)windows, ca);
                        st->next_win_end = wi + 12 * windows;
                        break;
                    }
#endif
                    int four = i - wi > 36;
                    int32_t advance = four ? 48 : 36;
                    ragel_win24_overlap(data + (wi - 23), st, four, ca);
                    st->next_win_end = wi <= INT32_MAX - advance ? wi + advance : -1;
                    continue;
                }
                st->next_win_end = ragel_win24_strided(data, wi, i, st->win_step, win24_freq256, st, ca);
                continue;
            }
            double h = ragel_win24_entropy(data + (wi - 23), win24_freq256);
            ragel_win24_commit(st, ca, h);
            st->next_win_end = st->win_step <= INT32_MAX - wi ? wi + st->win_step : -1;
        }
        // Keep histogram, role and syntax accumulation on one contiguous
        // committed span, including the first vector after a restart.
        int fused_sketch = 0;
#if defined(RAGEL_RAW_NEON) && defined(__aarch64__) && defined(__AARCH64EL__)
        // Every increment is an integer number of quarters. Retain the
        // scalar update order if the accumulator could lose integer precision.
        unsigned sketch_limit = (1u << 24) / 7;
        unsigned bytes = (unsigned)(i - commit_start);
        fused_sketch = enable_sk && has_role_lut && !st->defer_raw_sketch &&
            !(st->prefer_norm_sketch && sd && sd->s0_changed && sd->norm_out > 0) &&
            bytes >= 16 && bytes <= sketch_limit &&
            (unsigned)st->sketch.cnt <= sketch_limit - bytes;
#endif
        ragel_morph_chunk(prog, st, freq256, roles48, has_role_lut ? role_lut : NULL,
                          data + commit_start, commit_start, (unsigned)(i - commit_start), syntax, fused_sketch);
        if (b64_deferred && b64_cursor < i && b64_cursor < dec_limit &&
            !(b64_cursor == 0 && i >= dec_limit && ragel_b64_whole(prog, st, dec_limit, b64_fence))) {
            int32_t b64_end = i < dec_limit ? i : dec_limit;
            ragel_b64_range(prog, st, data, b64_cursor, b64_end, dec_limit, n, b64_fence, &b64_class, i >= dec_limit);
        }
        if (enable_sk && !fused_sketch && st->defer_raw_sketch != 3) {
            ragel_commit_raw(st, sd, cgo->events.raw_keys, data + commit_start, (unsigned)(i - commit_start));
        }
    } else
#endif
    if (buffered) {
        if (enable_sk && st->defer_raw_sketch != 3) ragel_commit_raw(st, sd, cgo->events.raw_keys, sketch_bytes, buffered);
    }
    if (!track_only && enable_dec && i == n) {
        // On an opted-in initial normalized span the receiver gets keys
        // instead of a sketch. Any already-hashed prefix stays eager.
        ragel_sd_finish(sd, st, enable_sk && (!st->defer_norm_sketch || st->dec_sketch_cursor != 0),
                        norm_buf, norm_raw_from, norm_raw_to);
    }
    if (!track_only && st->enable_morpheme && i == n) {
        uint8_t has_dec = enable_dec ? sd->has_decoded : 0;
        ragel_morpheme_scan_dual(
            &prog->morph_prog, &cgo->morph, data, n,
            collect_morph ? st->raw_byte_mask : NULL,
            has_dec ? norm_buf : NULL, has_dec ? sd->norm_out : 0,
            has_dec ? sd->norm_byte_mask : NULL,
            has_dec,
            enable_dec ? (uint32_t)sd->url_enc_bytes : 0,
            enable_dec ? sd->used_query_plus : 0,
            enable_dec ? (uint32_t)sd->html_ent_count : 0,
            enable_dec ? (uint32_t)sd->hex_uni_esc : 0
        );
        st->morpheme_done = 1;
    }

    st->pos = i;
    st->ac_state = ac_state;
    st->active_prod_mask = active_prod;
    st->active_dfa_mask = active_dfa;

    return i;
}

// Keep one copy of the source while giving each mode its own register
// allocation, entry point and instruction-cache footprint. The dispatcher
// can tail-call a kernel without reserving the largest mode's stack frame.
#define SCAN_PARAMS \
    const ragel_c_prog *restrict prog, \
    const uint8_t *restrict role_lut, \
    const uint8_t *restrict data, \
    ragel_c_cgo_scratch *restrict cgo, \
    ragel_c_scan_state *restrict st, \
    ragel_c_track_fixed *restrict tf, \
    ragel_c_scratch_fixed *restrict sf, \
    int64_t *restrict roles48, \
    int32_t *restrict chain_arena, \
    uint8_t *restrict norm_buf, \
    int32_t *restrict norm_span
#define SCAN_ARGS prog, role_lut, data, cgo, st, tf, sf, roles48, chain_arena, norm_buf, norm_span
#define DEFINE_SCAN(mode) \
    static RAGEL_NOINLINE int32_t scan_##mode(SCAN_PARAMS) { \
        return ragel_scan_core(mode, SCAN_ARGS); \
    }
DEFINE_SCAN(STREAM_PAYLOAD)
DEFINE_SCAN(STREAM_FULL)
DEFINE_SCAN(STREAM_TRACK)
DEFINE_SCAN(STREAM_GENERAL)
DEFINE_SCAN(STREAM_LAYOUT)
DEFINE_SCAN(STREAM_CONTENT)
DEFINE_SCAN(STREAM_STRUCTURAL)
DEFINE_SCAN(STREAM_CLEAN)
DEFINE_SCAN(STREAM_CLEAN_B64)
DEFINE_SCAN(STREAM_TRIAGE)
#undef DEFINE_SCAN

static inline void ragel_init_fused_dec_state(const ragel_c_cgo_scratch *cgo, ragel_c_scan_state *dst) {
    memset(dst, 0, offsetof(ragel_c_scan_state, prod_states));
    dst->pos = 0;
    dst->next_win_end = -1;
    dst->track_only = 1;
    dst->track_kind = 1;
    dst->ctx = cgo->dec_ctx;
    dst->prev_cat_from = -1;
    dst->raw_soi_state = cgo->dec_raw_soi;
    dst->trim_soi_state = cgo->dec_trim_soi;
    dst->in_lead_trim = cgo->dec_in_lead_trim;
    dst->sol_strict_state = cgo->dec_sol_strict;
    dst->sol_indent_state = cgo->dec_sol_indent;
    dst->in_line_indent = cgo->dec_in_line_indent;
    dst->skip_sub_mask = cgo->st.skip_sub_mask;
    dst->active_prod_mask = cgo->dec_prod_mask;
    dst->active_dfa_mask = cgo->dec_dfa_mask;
    dst->dfa_entered_mask = cgo->dec_dfa_mask;
    dst->new_dfa_mask = 0;
    dst->restart_dfa_mask = 0;
    dst->eof_done = 0;
    memset(dst->prod_states, 0, sizeof(dst->prod_states));
    if (cgo->dec_dfa_mask != 0) {
        memset(dst->dfa_states, 0, sizeof(dst->dfa_states));
    }
}

static inline int ragel_c_may_have_narrowing(const uint64_t *m) {
    const uint64_t unicode_marker = (UINT64_C(1) << ('u' - 64)) | (UINT64_C(1) << ('U' - 64));
    const uint64_t high_nibble = (UINT64_C(0xf) << ('c' - 64)) | (UINT64_C(0xf) << ('C' - 64));
    const uint64_t cont_digits = (UINT64_C(1) << '8') | (UINT64_C(1) << '9');
    const uint64_t cont_alpha = (UINT64_C(1) << ('a' - 64)) | (UINT64_C(1) << ('b' - 64)) |
                                (UINT64_C(1) << ('A' - 64)) | (UINT64_C(1) << ('B' - 64));
    int has_cont = (m[0] & cont_digits) != 0 || (m[1] & cont_alpha) != 0;
    return (m[3] & ~UINT64_C(0xf)) != 0 ||
           ((m[0] & (UINT64_C(1) << '%')) != 0 && ((m[1] & unicode_marker) != 0 || ((m[1] & high_nibble) != 0 && has_cont))) ||
           (m[0] & ((UINT64_C(1) << '&') | (UINT64_C(1) << '#'))) == ((UINT64_C(1) << '&') | (UINT64_C(1) << '#')) ||
           ((m[1] & (UINT64_C(1) << ('\\' - 64))) != 0 && (m[1] & unicode_marker) != 0);
}

int32_t ragel_scan_raw_fast(
    const ragel_c_prog *restrict prog,
    const uint8_t *restrict role_lut,
    const uint8_t *restrict data,
    ragel_c_cgo_scratch *restrict cgo,
    ragel_c_track_fixed *restrict tf,
    ragel_c_scratch_fixed *restrict sf,
    int64_t *restrict roles48,
    int32_t *restrict chain_arena,
    uint8_t *restrict norm_buf,
    int32_t *restrict norm_span,
    ragel_c_track_fixed *restrict dec_tf,
    int32_t *restrict dec_ca,
    uint32_t *restrict ext_keys,
    uint32_t ext_keys_cap
) {
    ragel_c_scan_state *restrict st = &cgo->st;
    uint8_t ext_arg = (uint8_t)(ext_keys != NULL && ext_keys_cap > 0u);
    if (ext_arg) {
        st->ext_raw_keys = (uintptr_t)ext_keys;
        st->ext_raw_keys_cap = ext_keys_cap;
    }
    st->ext_raw_keys_used = (uint8_t)(st->ext_raw_keys != 0u);
    int32_t end_i;
#define SCAN(mode) scan_##mode(SCAN_ARGS)
    for (;;) {
        // Local reducers and alternative decoders use a Go lexer. The committed range is
        // already in data, so they require neither native lexer nor queue.
        if (tf->lexer.limit && st->lexer_mode != RAGEL_LEXER_LOCAL &&
            tf->field_lex.profile != RAGEL_FIELD_ALTERNATIVES) {
            end_i = SCAN(STREAM_STRUCTURAL);
        } else if (!prog->ac_use32) {
            if (st->track_only) {
                if (tf->layout.limit) end_i = SCAN(STREAM_GENERAL);
                else end_i = SCAN(STREAM_TRACK);
                if (st->track_only == 1u) {
                    if (ext_arg) { st->ext_raw_keys = 0u; st->ext_raw_keys_cap = 0u; }
                    return end_i;
                }
                goto maybe_fuse_dec;
            }
#ifdef RAGEL_RAW_AVX2
            if (prog->vector_stats) {
#endif
            if (st->collect_morph && st->has_role_lut && role_lut && st->enable_inline_decode && norm_buf) {
                if (st->enable_b64) {
                    if (sf->content.enabled) end_i = SCAN(STREAM_CONTENT);
                    else if (tf->layout.limit) end_i = SCAN(STREAM_LAYOUT);
                    else if (st->enable_syntax) end_i = SCAN(STREAM_FULL);
                    else end_i = SCAN(STREAM_PAYLOAD);
                    goto maybe_fuse_dec;
                }
                if (!sf->content.enabled && !tf->layout.limit && !st->enable_syntax) {
                    end_i = SCAN(STREAM_PAYLOAD);
                    goto maybe_fuse_dec;
                }
            }
            if (st->collect_morph && !tf->layout.limit && !sf->content.enabled && !st->enable_syntax) {
                if (!role_lut && st->enable_inline_decode && norm_buf) {
                    end_i = SCAN(STREAM_TRIAGE);
                    goto maybe_fuse_dec;
                }
                if (role_lut && st->enable_sketch12 && !st->enable_inline_decode) {
                    if (!st->enable_b64) end_i = SCAN(STREAM_CLEAN);
                    else end_i = SCAN(STREAM_CLEAN_B64);
                    goto maybe_fuse_dec;
                }
            }
#ifdef RAGEL_RAW_AVX2
            }
#endif
            end_i = SCAN(STREAM_GENERAL);
        } else {
            end_i = SCAN(STREAM_GENERAL);
        }
maybe_fuse_dec:
        if (!st->track_only && cgo->can_fuse_dec && dec_tf != NULL && dec_tf->lexer.limit == 0 &&
            st->enable_inline_decode && norm_buf != NULL) {
            if (end_i < st->scan_limit && cgo->sd.forked &&
                (tf->lexer.limit == 0 || st->lexer_mode == RAGEL_LEXER_LOCAL ||
                 tf->field_lex.profile == RAGEL_FIELD_ALTERNATIVES) &&
                (cgo->dec_fused || st->dec_track_cursor == 0) &&
                cgo->sd.norm_out - st->dec_track_cursor >= 1024 + RAGEL_DEC_LOOKAHEAD_LAG) {
                ragel_c_scan_state *dst = &cgo->dec_st;
                if (!cgo->dec_fused) {
                    ragel_init_fused_dec_state(cgo, dst);
                    cgo->dec_fused = 1;
                }
                int32_t target = cgo->sd.norm_out - RAGEL_DEC_LOOKAHEAD_LAG;
                dst->pos = st->dec_track_cursor;
                dst->scan_limit = target;
                dst->n = cgo->sd.norm_out;
                int32_t dec_end = scan_STREAM_TRACK(prog, NULL, norm_buf, cgo, dst, dec_tf, NULL, NULL, dec_ca, NULL, NULL);
                st->dec_track_cursor = dec_end;
                if (dec_end == target) {
                    continue;
                }
                if (ext_arg) { st->ext_raw_keys = 0u; st->ext_raw_keys_cap = 0u; }
                return end_i;
            }
            if (end_i == st->n && cgo->sd.has_decoded &&
                (cgo->dec_fused || st->dec_track_cursor == 0) &&
                cgo->sd.norm_out > st->dec_track_cursor) {
                ragel_c_scan_state *dst = &cgo->dec_st;
                if (!cgo->dec_fused) {
                    ragel_init_fused_dec_state(cgo, dst);
                    cgo->dec_fused = 1;
                }
                dst->pos = st->dec_track_cursor;
                dst->scan_limit = cgo->sd.norm_out;
                dst->n = cgo->sd.norm_out;
                int32_t dec_end = scan_STREAM_TRACK(prog, NULL, norm_buf, cgo, dst, dec_tf, NULL, NULL, dec_ca, NULL, NULL);
                st->dec_track_cursor = dec_end;
                if (dec_end == cgo->sd.norm_out && prog->eof_all_pure &&
                    (((dst->dfa_entered_mask | dst->new_dfa_mask) & prog->impure_eof_dfa_mask) == 0)) {
                    ragel_apply_track_eof(prog, dst, dec_tf, norm_buf, cgo->sd.norm_out, cgo->sd.norm_byte_mask);
                }
            } else if (end_i == st->n && cgo->dec_fused && !cgo->sd.has_decoded) {
                cgo->dec_fused = 0;
            }
        }
        if (end_i == st->n) {
            if (!st->track_only) {
                if (prog->eof_all_pure &&
                    (((st->dfa_entered_mask | st->new_dfa_mask) & prog->impure_eof_dfa_mask) == 0)) {
                    ragel_apply_track_eof(prog, st, tf, data, st->n, st->collect_morph ? st->raw_byte_mask : NULL);
                }
            } else if (prog->eof_all_pure &&
                       (((st->dfa_entered_mask | st->new_dfa_mask) & prog->impure_eof_dfa_mask) == 0)) {
                const uint64_t *m4 = NULL;
                if (st->track_kind == 1 && cgo->sd.has_decoded) {
                    m4 = cgo->sd.norm_byte_mask;
                } else if (st->track_kind == 0 &&
                           (st->raw_byte_mask[0] | st->raw_byte_mask[1] |
                            st->raw_byte_mask[2] | st->raw_byte_mask[3]) != 0u) {
                    m4 = st->raw_byte_mask;
                }
                ragel_apply_track_eof(prog, st, tf, data, st->n, m4);
            }
        }
        if (end_i == st->n && !st->track_only) {
            if (st->enable_inline_decode && st->dec_limit < st->n &&
                ((st->raw_byte_mask[0] & (UINT64_C(1) << '%')) != 0 ||
                 (st->raw_byte_mask[1] & (UINT64_C(1) << ('\\' - 64))) != 0)) {
                int32_t tail_from = st->dec_limit > 5 ? st->dec_limit - 5 : 0;
                cgo->sd.raw_decode_flags |= ragel_scan_decode_flags_range(data, tail_from, st->n);
            }
            if (!cgo->narrow.done && st->collect_morph) {
                int may_narrow;
                if (st->enable_inline_decode && st->n <= st->dec_limit) {
                    const uint64_t *m = st->raw_byte_mask;
                    may_narrow = (m[3] & ~UINT64_C(0xf)) != 0 ||
                        cgo->sd.norm_high_bytes != 0 ||
                        cgo->sd.hex_uni_esc != 0 ||
                        (cgo->sd.html_ent_count != 0 && (m[0] & (UINT64_C(1) << '#')) != 0) ||
                        cgo->sd.html_numeric_ascii != 0 ||
                        cgo->sd.confusable_seq_hits != 0 ||
                        cgo->sd.bidi_mark_hits != 0 ||
                        cgo->sd.latin_fold_hits != 0 ||
                        cgo->sd.latin_infix_hits != 0 ||
                        (cgo->sd.raw_decode_flags & (RAGEL_DEC_FLAG_PCT_U | RAGEL_DEC_FLAG_ANY_BS_U | RAGEL_DEC_FLAG_PCT25_U)) != 0;
                } else {
                    may_narrow = ragel_c_may_have_narrowing(st->raw_byte_mask);
                }
                if (may_narrow) {
                    ragel_c_collect_narrowing(data, st->n, &cgo->narrow);
                } else {
                    cgo->narrow.done = 1;
                    cgo->narrow.count = 0;
                }
            }
        }
        if (ext_arg) { st->ext_raw_keys = 0u; st->ext_raw_keys_cap = 0u; }
        return end_i;
    }
#undef SCAN
}
#undef SCAN_ARGS
#undef SCAN_PARAMS

int32_t ragel_scan_b64_track_fast(
    const ragel_c_prog * restrict prog,
    const uint8_t * restrict data,
    int32_t n,
    ragel_c_cgo_scratch * restrict cgo,
    ragel_c_scan_state * restrict dst,
    ragel_c_track_fixed * restrict tf,
    int32_t * restrict ca,
    const uint64_t b64_mask[4]
) {
    dst->pos = 0;
    dst->scan_limit = n;
    dst->n = n;
    int32_t end_i = scan_STREAM_TRACK(prog, NULL, data, cgo, dst, tf, NULL, NULL, ca, NULL, NULL);
    if (end_i == n && prog->eof_all_pure &&
        (((dst->dfa_entered_mask | dst->new_dfa_mask) & prog->impure_eof_dfa_mask) == 0)) {
        ragel_apply_track_eof(prog, dst, tf, data, n, b64_mask);
    }
    return end_i;
}

void ragel_reset_dirty_chains_fast(
    const ragel_c_prog * restrict prog,
    ragel_c_scan_state * restrict st,
    ragel_c_track_fixed * restrict tf,
    int32_t * restrict chain_arena
) {
    if (tf != NULL && tf->positions.count != 0u) {
        memset(&tf->positions, 0, sizeof(tf->positions));
        tf->positions.first_from = -1;
        tf->positions.first_to = -1;
        tf->positions.last_from = -1;
        tf->positions.last_to = -1;
    }
    if (chain_arena == NULL || prog == NULL || prog->num_chains == 0u) {
        for (int cw = 0; cw < RAGEL_DIRTY_CHAIN_WORDS; cw++) st->dirty_chain_mask[cw] = 0u;
        return;
    }
    size_t n_hist = (size_t)prog->total_step_slots * RAGEL_STEP_HIST_SLOTS;
    size_t nc = (size_t)prog->num_chains;
    size_t i32_words = ragel_chain_count_offset(prog);
    size_t u16_words = (3 * nc + 1) >> 1;
    int32_t *step_last_to = chain_arena;
    int32_t *step_unfenced_to = chain_arena + n_hist;
    int32_t *step_unf_start = chain_arena + 2 * n_hist;
    int32_t *last_hit_end = chain_arena + 3 * n_hist;
    int32_t *last_unfenced_end = last_hit_end + nc;
    int32_t *unfenced_span_from = last_hit_end + 2 * nc;
    int32_t *unfenced_span_to = last_hit_end + 3 * nc;
    int32_t *first_span_from = last_hit_end + 4 * nc;
    int32_t *first_span_to = last_hit_end + 5 * nc;
    uint16_t *chain_u16 = (uint16_t *)(chain_arena + i32_words);
    uint16_t *chain_hits = chain_u16;
    uint16_t *unfenced_hits = chain_u16 + nc;
    uint16_t *fenced_hits = chain_u16 + 2 * nc;
    uint8_t *chain_u8 = (uint8_t *)(chain_arena + i32_words + u16_words);
    uint8_t *max_step_reached = chain_u8;
    uint8_t *max_unfenced_step = chain_u8 + nc;

    for (int cw = 0; cw < RAGEL_DIRTY_CHAIN_WORDS; cw++) {
        uint64_t cm = st->dirty_chain_mask[cw];
        if (cm == 0u) continue;
        uint32_t wbase = (uint32_t)(cw << 6);
        while (cm != 0u) {
            uint32_t cid = wbase + (uint32_t)__builtin_ctzll(cm);
            cm &= cm - 1u;
            if (cid >= prog->num_chains) break;
            const ragel_c_chain_meta *meta = &prog->chains[cid];
            uint32_t lo = meta->step_base << 2;
            uint32_t hi = (meta->step_base + meta->total_steps) << 2;
            for (uint32_t s = lo; s < hi; s++) {
                step_last_to[s] = -1;
                step_unfenced_to[s] = -1;
                step_unf_start[s] = -1;
            }
            last_hit_end[cid] = -1;
            last_unfenced_end[cid] = -1;
            unfenced_span_from[cid] = -1;
            unfenced_span_to[cid] = -1;
            first_span_from[cid] = -1;
            first_span_to[cid] = -1;
            chain_hits[cid] = 0u;
            unfenced_hits[cid] = 0u;
            fenced_hits[cid] = 0u;
            max_step_reached[cid] = 0u;
            max_unfenced_step[cid] = 0u;
        }
        st->dirty_chain_mask[cw] = 0u;
    }
}

void ragel_scan_raw_arena24_fast(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    int32_t count,
    const uint8_t *d0,  ragel_c_cgo_scratch *cgo0,  ragel_c_track_fixed *tf0,  ragel_c_scratch_fixed *sf0,  int64_t *r0,  int32_t *ca0,  uint8_t *nb0,  int32_t *ns0,  ragel_c_track_fixed *dtf0,  int32_t *dca0,
    const uint8_t *d1,  ragel_c_cgo_scratch *cgo1,  ragel_c_track_fixed *tf1,  ragel_c_scratch_fixed *sf1,  int64_t *r1,  int32_t *ca1,  uint8_t *nb1,  int32_t *ns1,  ragel_c_track_fixed *dtf1,  int32_t *dca1,
    const uint8_t *d2,  ragel_c_cgo_scratch *cgo2,  ragel_c_track_fixed *tf2,  ragel_c_scratch_fixed *sf2,  int64_t *r2,  int32_t *ca2,  uint8_t *nb2,  int32_t *ns2,  ragel_c_track_fixed *dtf2,  int32_t *dca2,
    const uint8_t *d3,  ragel_c_cgo_scratch *cgo3,  ragel_c_track_fixed *tf3,  ragel_c_scratch_fixed *sf3,  int64_t *r3,  int32_t *ca3,  uint8_t *nb3,  int32_t *ns3,  ragel_c_track_fixed *dtf3,  int32_t *dca3,
    const uint8_t *d4,  ragel_c_cgo_scratch *cgo4,  ragel_c_track_fixed *tf4,  ragel_c_scratch_fixed *sf4,  int64_t *r4,  int32_t *ca4,  uint8_t *nb4,  int32_t *ns4,  ragel_c_track_fixed *dtf4,  int32_t *dca4,
    const uint8_t *d5,  ragel_c_cgo_scratch *cgo5,  ragel_c_track_fixed *tf5,  ragel_c_scratch_fixed *sf5,  int64_t *r5,  int32_t *ca5,  uint8_t *nb5,  int32_t *ns5,  ragel_c_track_fixed *dtf5,  int32_t *dca5,
    const uint8_t *d6,  ragel_c_cgo_scratch *cgo6,  ragel_c_track_fixed *tf6,  ragel_c_scratch_fixed *sf6,  int64_t *r6,  int32_t *ca6,  uint8_t *nb6,  int32_t *ns6,  ragel_c_track_fixed *dtf6,  int32_t *dca6,
    const uint8_t *d7,  ragel_c_cgo_scratch *cgo7,  ragel_c_track_fixed *tf7,  ragel_c_scratch_fixed *sf7,  int64_t *r7,  int32_t *ca7,  uint8_t *nb7,  int32_t *ns7,  ragel_c_track_fixed *dtf7,  int32_t *dca7,
    const uint8_t *d8,  ragel_c_cgo_scratch *cgo8,  ragel_c_track_fixed *tf8,  ragel_c_scratch_fixed *sf8,  int64_t *r8,  int32_t *ca8,  uint8_t *nb8,  int32_t *ns8,  ragel_c_track_fixed *dtf8,  int32_t *dca8,
    const uint8_t *d9,  ragel_c_cgo_scratch *cgo9,  ragel_c_track_fixed *tf9,  ragel_c_scratch_fixed *sf9,  int64_t *r9,  int32_t *ca9,  uint8_t *nb9,  int32_t *ns9,  ragel_c_track_fixed *dtf9,  int32_t *dca9,
    const uint8_t *d10, ragel_c_cgo_scratch *cgo10, ragel_c_track_fixed *tf10, ragel_c_scratch_fixed *sf10, int64_t *r10, int32_t *ca10, uint8_t *nb10, int32_t *ns10, ragel_c_track_fixed *dtf10, int32_t *dca10,
    const uint8_t *d11, ragel_c_cgo_scratch *cgo11, ragel_c_track_fixed *tf11, ragel_c_scratch_fixed *sf11, int64_t *r11, int32_t *ca11, uint8_t *nb11, int32_t *ns11, ragel_c_track_fixed *dtf11, int32_t *dca11,
    const uint8_t *d12, ragel_c_cgo_scratch *cgo12, ragel_c_track_fixed *tf12, ragel_c_scratch_fixed *sf12, int64_t *r12, int32_t *ca12, uint8_t *nb12, int32_t *ns12, ragel_c_track_fixed *dtf12, int32_t *dca12,
    const uint8_t *d13, ragel_c_cgo_scratch *cgo13, ragel_c_track_fixed *tf13, ragel_c_scratch_fixed *sf13, int64_t *r13, int32_t *ca13, uint8_t *nb13, int32_t *ns13, ragel_c_track_fixed *dtf13, int32_t *dca13,
    const uint8_t *d14, ragel_c_cgo_scratch *cgo14, ragel_c_track_fixed *tf14, ragel_c_scratch_fixed *sf14, int64_t *r14, int32_t *ca14, uint8_t *nb14, int32_t *ns14, ragel_c_track_fixed *dtf14, int32_t *dca14,
    const uint8_t *d15, ragel_c_cgo_scratch *cgo15, ragel_c_track_fixed *tf15, ragel_c_scratch_fixed *sf15, int64_t *r15, int32_t *ca15, uint8_t *nb15, int32_t *ns15, ragel_c_track_fixed *dtf15, int32_t *dca15,
    const uint8_t *d16, ragel_c_cgo_scratch *cgo16, ragel_c_track_fixed *tf16, ragel_c_scratch_fixed *sf16, int64_t *r16, int32_t *ca16, uint8_t *nb16, int32_t *ns16, ragel_c_track_fixed *dtf16, int32_t *dca16,
    const uint8_t *d17, ragel_c_cgo_scratch *cgo17, ragel_c_track_fixed *tf17, ragel_c_scratch_fixed *sf17, int64_t *r17, int32_t *ca17, uint8_t *nb17, int32_t *ns17, ragel_c_track_fixed *dtf17, int32_t *dca17,
    const uint8_t *d18, ragel_c_cgo_scratch *cgo18, ragel_c_track_fixed *tf18, ragel_c_scratch_fixed *sf18, int64_t *r18, int32_t *ca18, uint8_t *nb18, int32_t *ns18, ragel_c_track_fixed *dtf18, int32_t *dca18,
    const uint8_t *d19, ragel_c_cgo_scratch *cgo19, ragel_c_track_fixed *tf19, ragel_c_scratch_fixed *sf19, int64_t *r19, int32_t *ca19, uint8_t *nb19, int32_t *ns19, ragel_c_track_fixed *dtf19, int32_t *dca19,
    const uint8_t *d20, ragel_c_cgo_scratch *cgo20, ragel_c_track_fixed *tf20, ragel_c_scratch_fixed *sf20, int64_t *r20, int32_t *ca20, uint8_t *nb20, int32_t *ns20, ragel_c_track_fixed *dtf20, int32_t *dca20,
    const uint8_t *d21, ragel_c_cgo_scratch *cgo21, ragel_c_track_fixed *tf21, ragel_c_scratch_fixed *sf21, int64_t *r21, int32_t *ca21, uint8_t *nb21, int32_t *ns21, ragel_c_track_fixed *dtf21, int32_t *dca21,
    const uint8_t *d22, ragel_c_cgo_scratch *cgo22, ragel_c_track_fixed *tf22, ragel_c_scratch_fixed *sf22, int64_t *r22, int32_t *ca22, uint8_t *nb22, int32_t *ns22, ragel_c_track_fixed *dtf22, int32_t *dca22,
    const uint8_t *d23, ragel_c_cgo_scratch *cgo23, ragel_c_track_fixed *tf23, ragel_c_scratch_fixed *sf23, int64_t *r23, int32_t *ca23, uint8_t *nb23, int32_t *ns23, ragel_c_track_fixed *dtf23, int32_t *dca23
) {
    if (count > 0)  (void)ragel_scan_raw_fast(prog, role_lut, d0,  cgo0,  tf0,  sf0,  r0,  ca0,  nb0,  ns0,  dtf0,  dca0,  NULL, 0u);
    if (count > 1)  (void)ragel_scan_raw_fast(prog, role_lut, d1,  cgo1,  tf1,  sf1,  r1,  ca1,  nb1,  ns1,  dtf1,  dca1,  NULL, 0u);
    if (count > 2)  (void)ragel_scan_raw_fast(prog, role_lut, d2,  cgo2,  tf2,  sf2,  r2,  ca2,  nb2,  ns2,  dtf2,  dca2,  NULL, 0u);
    if (count > 3)  (void)ragel_scan_raw_fast(prog, role_lut, d3,  cgo3,  tf3,  sf3,  r3,  ca3,  nb3,  ns3,  dtf3,  dca3,  NULL, 0u);
    if (count > 4)  (void)ragel_scan_raw_fast(prog, role_lut, d4,  cgo4,  tf4,  sf4,  r4,  ca4,  nb4,  ns4,  dtf4,  dca4,  NULL, 0u);
    if (count > 5)  (void)ragel_scan_raw_fast(prog, role_lut, d5,  cgo5,  tf5,  sf5,  r5,  ca5,  nb5,  ns5,  dtf5,  dca5,  NULL, 0u);
    if (count > 6)  (void)ragel_scan_raw_fast(prog, role_lut, d6,  cgo6,  tf6,  sf6,  r6,  ca6,  nb6,  ns6,  dtf6,  dca6,  NULL, 0u);
    if (count > 7)  (void)ragel_scan_raw_fast(prog, role_lut, d7,  cgo7,  tf7,  sf7,  r7,  ca7,  nb7,  ns7,  dtf7,  dca7,  NULL, 0u);
    if (count > 8)  (void)ragel_scan_raw_fast(prog, role_lut, d8,  cgo8,  tf8,  sf8,  r8,  ca8,  nb8,  ns8,  dtf8,  dca8,  NULL, 0u);
    if (count > 9)  (void)ragel_scan_raw_fast(prog, role_lut, d9,  cgo9,  tf9,  sf9,  r9,  ca9,  nb9,  ns9,  dtf9,  dca9,  NULL, 0u);
    if (count > 10) (void)ragel_scan_raw_fast(prog, role_lut, d10, cgo10, tf10, sf10, r10, ca10, nb10, ns10, dtf10, dca10, NULL, 0u);
    if (count > 11) (void)ragel_scan_raw_fast(prog, role_lut, d11, cgo11, tf11, sf11, r11, ca11, nb11, ns11, dtf11, dca11, NULL, 0u);
    if (count > 12) (void)ragel_scan_raw_fast(prog, role_lut, d12, cgo12, tf12, sf12, r12, ca12, nb12, ns12, dtf12, dca12, NULL, 0u);
    if (count > 13) (void)ragel_scan_raw_fast(prog, role_lut, d13, cgo13, tf13, sf13, r13, ca13, nb13, ns13, dtf13, dca13, NULL, 0u);
    if (count > 14) (void)ragel_scan_raw_fast(prog, role_lut, d14, cgo14, tf14, sf14, r14, ca14, nb14, ns14, dtf14, dca14, NULL, 0u);
    if (count > 15) (void)ragel_scan_raw_fast(prog, role_lut, d15, cgo15, tf15, sf15, r15, ca15, nb15, ns15, dtf15, dca15, NULL, 0u);
    if (count > 16) (void)ragel_scan_raw_fast(prog, role_lut, d16, cgo16, tf16, sf16, r16, ca16, nb16, ns16, dtf16, dca16, NULL, 0u);
    if (count > 17) (void)ragel_scan_raw_fast(prog, role_lut, d17, cgo17, tf17, sf17, r17, ca17, nb17, ns17, dtf17, dca17, NULL, 0u);
    if (count > 18) (void)ragel_scan_raw_fast(prog, role_lut, d18, cgo18, tf18, sf18, r18, ca18, nb18, ns18, dtf18, dca18, NULL, 0u);
    if (count > 19) (void)ragel_scan_raw_fast(prog, role_lut, d19, cgo19, tf19, sf19, r19, ca19, nb19, ns19, dtf19, dca19, NULL, 0u);
    if (count > 20) (void)ragel_scan_raw_fast(prog, role_lut, d20, cgo20, tf20, sf20, r20, ca20, nb20, ns20, dtf20, dca20, NULL, 0u);
    if (count > 21) (void)ragel_scan_raw_fast(prog, role_lut, d21, cgo21, tf21, sf21, r21, ca21, nb21, ns21, dtf21, dca21, NULL, 0u);
    if (count > 22) (void)ragel_scan_raw_fast(prog, role_lut, d22, cgo22, tf22, sf22, r22, ca22, nb22, ns22, dtf22, dca22, NULL, 0u);
    if (count > 23) (void)ragel_scan_raw_fast(prog, role_lut, d23, cgo23, tf23, sf23, r23, ca23, nb23, ns23, dtf23, dca23, NULL, 0u);
}

static inline int ragel_has_prefix4_veto(const uint8_t *data, int32_t n, const uint32_t *prefix4_veto) {
    if (prefix4_veto == NULL || n < 4) return 0;
    uint32_t p4 = (uint32_t)(data[0] | 32u) |
                  ((uint32_t)(data[1] | 32u) << 8) |
                  ((uint32_t)(data[2] | 32u) << 16) |
                  ((uint32_t)(data[3] | 32u) << 24);
    for (int k = 0; k < 4; k++) {
        uint32_t v = prefix4_veto[k];
        if (v == 0) break;
        if (p4 == v) return 1;
    }
    return 0;
}

static inline int ragel_is_fast_datetime_c99(const uint8_t *data, int32_t n) {
    if (n >= 19 && n <= 35 && data[4] == '-' && data[7] == '-' &&
        (data[10] == 'T' || data[10] == 't' || data[10] == ' ') &&
        data[13] == ':' && data[16] == ':') {
        static const uint8_t dpos[14] = {0,1,2,3,5,6,8,9,11,12,14,15,17,18};
        for (int k = 0; k < 14; k++) {
            if ((unsigned)(data[dpos[k]] - '0') > 9u) return 0;
        }
        int32_t i = 19;
        if (i < n && data[i] == '.') {
            i++;
            int32_t d0 = i;
            while (i < n && (unsigned)(data[i] - '0') <= 9u) i++;
            if (i == d0 || i - d0 > 9) return 0;
        }
        if (i == n) return 1;
        if (data[i] == 'Z' || data[i] == 'z') return i + 1 == n;
        if (data[i] == '+' || data[i] == '-') {
            i++;
            if (i + 2 <= n && (unsigned)(data[i] - '0') <= 9u && (unsigned)(data[i + 1] - '0') <= 9u) {
                i += 2;
                if (i < n && data[i] == ':') i++;
                return i + 2 == n && (unsigned)(data[i] - '0') <= 9u && (unsigned)(data[i + 1] - '0') <= 9u;
            }
        }
        return 0;
    }
    if (n == 29 && data[3] == ',' && data[4] == ' ' && data[7] == ' ' && data[11] == ' ' &&
        data[16] == ' ' && data[19] == ':' && data[22] == ':' && data[25] == ' ' &&
        data[26] == 'G' && data[27] == 'M' && data[28] == 'T') {
        static const uint8_t apos[6] = {0,1,2,8,9,10};
        for (int k = 0; k < 6; k++) {
            if ((unsigned)((data[apos[k]] | 32u) - 'a') > 25u) return 0;
        }
        static const uint8_t npos[12] = {5,6,12,13,14,15,17,18,20,21,23,24};
        for (int k = 0; k < 12; k++) {
            if ((unsigned)(data[npos[k]] - '0') > 9u) return 0;
        }
        return 1;
    }
    return 0;
}

static inline int ragel_is_fast_quoted_hex_c99(const uint8_t *data, int32_t n) {
    if (n < 4 || n > 96 || data[n - 1] != '"') return 0;
    int32_t start = 1;
    if (data[0] == 'W') {
        if (n < 6 || data[1] != '/' || data[2] != '"') return 0;
        start = 3;
    } else if (data[0] != '"') {
        return 0;
    }
    int32_t end = n - 1;
    if (end - start < 2) return 0;
    for (int32_t i = start; i < end; i++) {
        uint8_t c = data[i];
        if ((unsigned)(c - '0') <= 9u || c == '-' || c == '_') continue;
        if ((unsigned)((c | 32u) - 'a') > 5u) return 0;
    }
    return 1;
}

uint8_t ragel_try_fast_scalar_c99(
    const ragel_c_prog *prog,
    const uint8_t *data,
    int32_t n,
    uint16_t policy,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto
) {
    (void)prog;
    if (policy == 0) return RAGEL_SCALAR_NONE;
    if (n <= 0) {
        return (n == 0 && (policy & RAGEL_FAST_EMPTY) != 0) ? RAGEL_SCALAR_EMPTY : RAGEL_SCALAR_NONE;
    }
    if (data == NULL) return RAGEL_SCALAR_NONE;
    if (n > 64) {
        if ((policy & RAGEL_FAST_HEX_DIGEST) != 0 && n <= 4096 && !ragel_has_prefix4_veto(data, n, prefix4_veto)) {
            int hex_ok = 1;
            int has_digit = 0;
            for (int32_t i = 0; i < n; i++) {
                uint8_t c = data[i];
                if ((unsigned)(c - '0') <= 9u) { has_digit = 1; continue; }
                if ((unsigned)((c | 32u) - 'a') > 5u) { hex_ok = 0; break; }
            }
            if (hex_ok && has_digit) return RAGEL_SCALAR_HEX_DIGEST;
        }
        if ((policy & RAGEL_FAST_QUOTED_HEX) != 0 && ragel_is_fast_quoted_hex_c99(data, n)) {
            return RAGEL_SCALAR_QUOTED_HEX;
        }
        return RAGEL_SCALAR_NONE;
    }

    uint8_t b0 = data[0];
    if (n == 1 && b0 == '/' && (policy & RAGEL_FAST_SLASH) != 0) {
        return RAGEL_SCALAR_CLEAN_SLASH;
    }
    if ((policy & RAGEL_FAST_BOOL_NULL) != 0) {
        if (n == 4) {
            if ((b0 == 't' && data[1] == 'r' && data[2] == 'u' && data[3] == 'e') ||
                (b0 == 'n' && data[1] == 'u' && data[2] == 'l' && data[3] == 'l')) {
                return RAGEL_SCALAR_BOOL_NULL;
            }
        } else if (n == 5 && b0 == 'f' && data[1] == 'a' && data[2] == 'l' && data[3] == 's' && data[4] == 'e') {
            return RAGEL_SCALAR_BOOL_NULL;
        }
    }
    if ((policy & (RAGEL_FAST_UNSIGNED_INT | RAGEL_FAST_SIGNED_INT | RAGEL_FAST_DECIMAL)) != 0 && n <= 24) {
        int32_t i = 0;
        int is_neg = 0;
        if (b0 == '-') {
            if (n >= 2 && (policy & (RAGEL_FAST_SIGNED_INT | RAGEL_FAST_DECIMAL)) != 0) {
                is_neg = 1;
                i = 1;
            } else {
                i = n + 1;
            }
        }
        if (i < n) {
            int32_t d_start = i;
            while (i < n && (unsigned)(data[i] - '0') <= 9u) i++;
            int32_t int_digits = i - d_start;
            if (int_digits >= 1) {
                if (i == n) {
                    if (!is_neg && (policy & RAGEL_FAST_UNSIGNED_INT) != 0) return RAGEL_SCALAR_INTEGER;
                    if (is_neg && (policy & RAGEL_FAST_SIGNED_INT) != 0) return RAGEL_SCALAR_INTEGER;
                } else if (data[i] == '.' && (policy & RAGEL_FAST_DECIMAL) != 0 && n <= 20) {
                    int32_t f_start = i + 1;
                    int32_t j = f_start;
                    while (j < n && (unsigned)(data[j] - '0') <= 9u) j++;
                    int32_t frac_digits = j - f_start;
                    if (j == n && frac_digits >= 1 && frac_digits <= 8) {
                        return RAGEL_SCALAR_DECIMAL;
                    }
                }
            }
        }
    }
    if ((policy & RAGEL_FAST_UUID) != 0 && n == 36) {
        if (data[8] == '-' && data[13] == '-' && data[18] == '-' && data[23] == '-' &&
            !ragel_has_prefix4_veto(data, n, prefix4_veto)) {
            int ok = 1;
            for (int32_t i = 0; i < 36; i++) {
                if (i == 8 || i == 13 || i == 18 || i == 23) continue;
                if (sd_unhex(data[i]) < 0) { ok = 0; break; }
            }
            if (ok) return RAGEL_SCALAR_UUID;
        }
    }
    if ((policy & RAGEL_FAST_HEX_DIGEST) != 0 && n >= 8 && !ragel_has_prefix4_veto(data, n, prefix4_veto)) {
        int hex_ok = 1, has_alpha = 0, has_digit = 0;
        for (int32_t i = 0; i < n; i++) {
            uint8_t c = data[i];
            if ((unsigned)(c - '0') <= 9u) { has_digit = 1; continue; }
            if ((unsigned)((c | 32u) - 'a') <= 5u) { has_alpha = 1; continue; }
            hex_ok = 0;
            break;
        }
        if (hex_ok && has_digit && (has_alpha || n > 24)) return RAGEL_SCALAR_HEX_DIGEST;
    }
    if ((policy & RAGEL_FAST_DATE_TIME) != 0 && ragel_is_fast_datetime_c99(data, n)) {
        return RAGEL_SCALAR_DATE_TIME;
    }
    if ((policy & RAGEL_FAST_QUOTED_HEX) != 0 && ragel_is_fast_quoted_hex_c99(data, n)) {
        return RAGEL_SCALAR_QUOTED_HEX;
    }
    if ((policy & RAGEL_FAST_IDENT) != 0 && n <= 64 && b0 != '.' &&
        !ragel_has_prefix4_veto(data, n, prefix4_veto)) {
        int ident_ok = 1;
#ifdef RAGEL_RAW_NEON
        if (n >= 16) {
            for (int32_t vi = 0; vi + 16 <= n; vi += 16) {
                uint8x16_t v = vld1q_u8(data + vi);
                uint8x16_t is_al = vcleq_u8(vsubq_u8(vorrq_u8(v, vdupq_n_u8(32)), vdupq_n_u8('a')), vdupq_n_u8(25));
                uint8x16_t is_dg = vcleq_u8(vsubq_u8(v, vdupq_n_u8('0')), vdupq_n_u8(9));
                uint8x16_t is_sp = vorrq_u8(vorrq_u8(vceqq_u8(v, vdupq_n_u8('_')), vceqq_u8(v, vdupq_n_u8('-'))), vceqq_u8(v, vdupq_n_u8('.')));
                uint8x16_t okv = vorrq_u8(vorrq_u8(is_al, is_dg), is_sp);
                if (vminvq_u8(okv) == 0) { ident_ok = 0; break; }
            }
        }
#endif
        if (ident_ok) {
            uint64_t fold0 = 0, fold1 = 0;
            int has_under = 0, has_dot = 0, prev_dot = 0;
            for (int32_t i = 0; i < n; i++) {
                uint8_t c = data[i];
                uint8_t lc = (uint8_t)(c | 32u);
                if ((unsigned)(lc - 'a') <= 25u) {
                    fold1 |= UINT64_C(1) << (lc - 64u);
                    prev_dot = 0;
                } else if ((unsigned)(c - '0') <= 9u || c == '-') {
                    fold0 |= UINT64_C(1) << c;
                    prev_dot = 0;
                } else if (c == '_') {
                    fold1 |= UINT64_C(1) << ('_' - 64u);
                    has_under = 1;
                    prev_dot = 0;
                } else if (c == '.') {
                    if (prev_dot || i + 1 == n) { ident_ok = 0; break; }
                    fold0 |= UINT64_C(1) << '.';
                    has_dot = 1;
                    prev_dot = 1;
                } else {
                    ident_ok = 0;
                    break;
                }
            }
            if (ident_ok) {
                int vetoed = 0;
                if (veto_masks != NULL) {
                    for (int v = 0; v < 8; v++) {
                        uint64_t vm0 = veto_masks[2 * v];
                        uint64_t vm1 = veto_masks[2 * v + 1];
                        if ((vm0 | vm1) == 0) break;
                        if ((fold0 & vm0) == vm0 && (fold1 & vm1) == vm1) {
                            vetoed = 1;
                            break;
                        }
                    }
                }
                if (!vetoed) {
                    if (has_dot) return RAGEL_SCALAR_DOTTED_IDENT;
                    if (has_under) return RAGEL_SCALAR_SIMPLE_IDENT;
                    return RAGEL_SCALAR_PLAIN_IDENT;
                }
            }
        }
    }
    return RAGEL_SCALAR_NONE;
}

static inline void ragel_compute_fast_syntax_window_c99(
    const uint8_t *data,
    int32_t n,
    uint8_t cls,
    uint64_t *out_best,
    int32_t *out_end
) {
    if (n <= 0) {
        *out_best = 0;
        *out_end = 0;
        return;
    }
    if (cls == RAGEL_SCALAR_BOOL_NULL || cls == RAGEL_SCALAR_HEX_DIGEST ||
        (cls == RAGEL_SCALAR_INTEGER && data[0] != '-')) {
        *out_best = 0;
        *out_end = (n < 64) ? n : 64;
        return;
    }
    uint64_t prev = 0, cur = 0, best = 0;
    int32_t end = 0;
    for (int32_t i = 0; i < n; i++) {
        cur += ragel_syntax_lut[data[i]];
        if ((i & 31) == 31) {
            if (i >= 63) {
                uint64_t w = prev + cur;
                if (end == 0 || (w >> 56) > (best >> 56)) {
                    best = w;
                    end = i + 1;
                }
            }
            prev = cur;
            cur = 0;
        }
    }
    if (n < 64 || (n & 31) != 0) {
        uint64_t w = prev + cur;
        if (end == 0 || (w >> 56) > (best >> 56)) {
            best = w;
            end = n;
        }
    }
    *out_best = best;
    *out_end = end;
}

static inline void ragel_finish_one_arena_job(
    const ragel_c_prog *prog,
    const uint8_t *data,
    ragel_c_cgo_scratch *cgo,
    ragel_c_track_fixed *tf,
    ragel_c_scratch_fixed *sf,
    uint8_t *norm_buf,
    ragel_c_track_fixed *dec_tf
) {
    ragel_c_scan_state *st = &cgo->st;
    if (!st->track_only && st->pos == st->n && !st->morpheme_done &&
        (st->enable_morpheme || cgo->auto_morpheme) && prog->morph_prog.num_rules > 0) {
        int do_morph = st->enable_morpheme != 0;
        if (!do_morph && st->n >= 8) {
            uint64_t dirty = 0;
            for (int cw = 0; cw < RAGEL_DIRTY_CHAIN_WORDS; cw++) dirty |= st->dirty_chain_mask[cw];
            if (!dirty && cgo->dec_fused) {
                for (int cw = 0; cw < RAGEL_DIRTY_CHAIN_WORDS; cw++) dirty |= cgo->dec_st.dirty_chain_mask[cw];
            }
            do_morph = (dirty != 0);
        }
        if (do_morph) {
            uint8_t has_dec = (uint8_t)(cgo->sd.has_decoded && cgo->sd.norm_out > 0 && norm_buf != NULL);
            ragel_morpheme_scan_dual(
                &prog->morph_prog,
                &cgo->morph,
                data, st->n,
                st->raw_byte_mask,
                has_dec ? norm_buf : NULL,
                has_dec ? cgo->sd.norm_out : 0,
                has_dec ? cgo->sd.norm_byte_mask : NULL,
                has_dec,
                (uint32_t)cgo->sd.url_enc_bytes,
                cgo->sd.used_query_plus,
                (uint32_t)cgo->sd.html_ent_count,
                (uint32_t)cgo->sd.hex_uni_esc
            );
            st->morpheme_done = 1;
        }
    }
    if (!st->track_only && st->pos == st->n && st->eof_done != 0 &&
        st->dec_limit >= st->n && !st->defer_raw_sketch && !st->prefer_norm_sketch &&
        cgo->syntax_yield == 0 && cgo->token_count == 0 && cgo->field_count == 0 &&
        tf != NULL && tf->lexer.limit == 0 && tf->layout.limit == 0 &&
        (sf == NULL || sf->content.enabled == 0) &&
        st->dirty_cat_mask == 0 && st->dirty_bigram_row == 0 &&
        cgo->narrow.done != 0 && cgo->narrow.count == 0 &&
        !st->morpheme_done && st->total_fence_toggles == 0 &&
        (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) == 0 &&
        st->new_dfa_mask == 0 && st->has_pending_trim == 0) {
        uint64_t dcm = 0;
        for (int cw = 0; cw < RAGEL_DIRTY_CHAIN_WORDS; cw++) dcm |= st->dirty_chain_mask[cw];
        if (dcm != 0) return;
        if (!cgo->dec_fused) {
            if (!cgo->sd.forked && !cgo->sd.used_query_plus && !cgo->sd.has_decoded && cgo->sd.norm_out == 0) {
                cgo->arena_clean_eof = 1;
            }
            return;
        }
        const ragel_c_scan_state *dst = &cgo->dec_st;
        if (!st->defer_norm_sketch && cgo->sd.finished && cgo->sd.has_decoded && cgo->sd.norm_out > 0 &&
            dst->pos == cgo->sd.norm_out && dst->eof_done &&
            dec_tf != NULL && dec_tf->lexer.limit == 0 && dec_tf->layout.limit == 0 &&
            dst->dirty_cat_mask == 0 && dst->dirty_bigram_row == 0 &&
            dst->total_fence_toggles == 0 && (dst->ctx & RAGEL_CTX_CODE_FENCE_MASK) == 0 &&
            dst->new_dfa_mask == 0 && dst->has_pending_trim == 0) {
            for (int cw = 0; cw < RAGEL_DIRTY_CHAIN_WORDS; cw++) dcm |= dst->dirty_chain_mask[cw];
            if (dcm == 0) cgo->arena_clean_eof = 2;
        }
    }
}

void ragel_finish_one_arena_job_cgo(
    const ragel_c_prog *prog,
    const uint8_t *d0, ragel_c_cgo_scratch *cgo0, ragel_c_track_fixed *tf0,
    ragel_c_scratch_fixed *sf0, uint8_t *nb0, ragel_c_track_fixed *dtf0
) {
    if (prog == NULL || cgo0 == NULL) return;
    ragel_finish_one_arena_job(prog, d0, cgo0, tf0, sf0, nb0, dtf0);
}

static inline void ragel_scan_one_arena_job(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    const ragel_c_arena_job *job
) {
    ragel_c_cgo_scratch *cgo = job->cgo;
    if (cgo == NULL) return;
    cgo->fast_certified = 0;
    cgo->arena_clean_eof = 0;
    cgo->scalar_class = RAGEL_SCALAR_NONE;
    if (cgo->fast_policy != 0) {
        int32_t fn = cgo->fast_only ? cgo->fast_len : cgo->st.n;
        uint8_t cls = ragel_try_fast_scalar_c99(prog, job->data, fn, cgo->fast_policy, veto_masks, prefix4_veto);
        if (cls != RAGEL_SCALAR_NONE) {
            cgo->fast_certified = 1;
            cgo->scalar_class = cls;
            if (cgo->fast_syntax) {
                ragel_compute_fast_syntax_window_c99(job->data, fn, cls, &cgo->fast_win_best, &cgo->fast_win_end);
            }
            return;
        }
        if (cgo->fast_only) {
            return;
        }
    }
    ragel_c_scan_state *st = &cgo->st;
    ragel_c_track_fixed *tf = job->tf;
    int32_t target_limit = st->scan_limit;
    int32_t chunk_cap = 65536;
    if (tf != NULL && tf->lexer.limit != 0 &&
        st->lexer_mode != RAGEL_LEXER_LOCAL &&
        tf->field_lex.profile != RAGEL_FIELD_ALTERNATIVES) {
        chunk_cap = 2048;
    }
    if (target_limit - st->pos <= chunk_cap) {
        (void)ragel_scan_raw_fast(
            prog, role_lut, job->data, cgo, tf, job->sf,
            job->roles48, job->ca, job->norm_buf, job->norm_span,
            job->dec_tf, job->dec_ca, NULL, 0u
        );
    } else {
        while (st->pos < target_limit) {
            int32_t prev = st->pos;
            int32_t step = prev + chunk_cap;
            if (step > target_limit) step = target_limit;
            st->scan_limit = step;
            (void)ragel_scan_raw_fast(
                prog, role_lut, job->data, cgo, tf, job->sf,
                job->roles48, job->ca, job->norm_buf, job->norm_span,
                job->dec_tf, job->dec_ca, NULL, 0u
            );
            if (st->pos < step || st->pos <= prev || cgo->syntax_yield != 0 ||
                cgo->token_count != 0 || cgo->field_count != 0) {
                if (st->pos < target_limit && (cgo->token_count != 0 || cgo->field_count != 0)) {
                    cgo->syntax_yield = 1;
                }
                break;
            }
        }
        st->scan_limit = target_limit;
    }
    ragel_finish_one_arena_job(prog, job->data, cgo, tf, job->sf, job->norm_buf, job->dec_tf);
}

void ragel_scan_arena_flat(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    ragel_c_arena_job *jobs,
    int32_t count
) {
    if (prog == NULL || jobs == NULL || count <= 0) return;
    if (count > RAGEL_MAX_ARENA_JOBS) count = RAGEL_MAX_ARENA_JOBS;
    for (int32_t k = 0; k < count; k++) {
        ragel_scan_one_arena_job(prog, role_lut, veto_masks, prefix4_veto, &jobs[k]);
    }
}

#define RAGEL_PACK_JOB(k) \
    if (count > (k)) jobs[k] = (ragel_c_arena_job){ d##k, cgo##k, tf##k, sf##k, r##k, ca##k, nb##k, ns##k, dtf##k, dca##k }

#define RAGEL_PACK8(b0,b1,b2,b3,b4,b5,b6,b7) \
    RAGEL_PACK_JOB(b0); RAGEL_PACK_JOB(b1); RAGEL_PACK_JOB(b2); RAGEL_PACK_JOB(b3); \
    RAGEL_PACK_JOB(b4); RAGEL_PACK_JOB(b5); RAGEL_PACK_JOB(b6); RAGEL_PACK_JOB(b7)

void ragel_scan_arena4_cgo(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    int32_t count,
    RAGEL_ARENA_DECL_ITEM(0), RAGEL_ARENA_DECL_ITEM(1),
    RAGEL_ARENA_DECL_ITEM(2), RAGEL_ARENA_DECL_ITEM(3)
) {
    if (count <= 0) return;
    if (count > 4) count = 4;
    ragel_c_arena_job jobs[4];
    RAGEL_PACK_JOB(0); RAGEL_PACK_JOB(1); RAGEL_PACK_JOB(2); RAGEL_PACK_JOB(3);
    ragel_scan_arena_flat(prog, role_lut, veto_masks, prefix4_veto, jobs, count);
}

void ragel_scan_arena8_cgo(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    int32_t count,
    RAGEL_ARENA_DECL8(0,1,2,3,4,5,6,7)
) {
    if (count <= 0) return;
    if (count > 8) count = 8;
    ragel_c_arena_job jobs[8];
    RAGEL_PACK_JOB(0); RAGEL_PACK_JOB(1); RAGEL_PACK_JOB(2); RAGEL_PACK_JOB(3);
    RAGEL_PACK_JOB(4); RAGEL_PACK_JOB(5); RAGEL_PACK_JOB(6); RAGEL_PACK_JOB(7);
    ragel_scan_arena_flat(prog, role_lut, veto_masks, prefix4_veto, jobs, count);
}

void ragel_scan_arena16_cgo(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    int32_t count,
    RAGEL_ARENA_DECL8(0,1,2,3,4,5,6,7),
    RAGEL_ARENA_DECL8(8,9,10,11,12,13,14,15)
) {
    ragel_c_arena_job jobs[16];
    if (count <= 0) return;
    if (count > 16) count = 16;
    RAGEL_PACK8(0,1,2,3,4,5,6,7);
    if (count > 8) { RAGEL_PACK8(8,9,10,11,12,13,14,15); }
    ragel_scan_arena_flat(prog, role_lut, veto_masks, prefix4_veto, jobs, count);
}

void ragel_scan_arena64_cgo(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    int32_t count,
    RAGEL_ARENA_DECL8(0,1,2,3,4,5,6,7),
    RAGEL_ARENA_DECL8(8,9,10,11,12,13,14,15),
    RAGEL_ARENA_DECL8(16,17,18,19,20,21,22,23),
    RAGEL_ARENA_DECL8(24,25,26,27,28,29,30,31),
    RAGEL_ARENA_DECL8(32,33,34,35,36,37,38,39),
    RAGEL_ARENA_DECL8(40,41,42,43,44,45,46,47),
    RAGEL_ARENA_DECL8(48,49,50,51,52,53,54,55),
    RAGEL_ARENA_DECL8(56,57,58,59,60,61,62,63)
) {
    ragel_c_arena_job jobs[RAGEL_MAX_ARENA_JOBS];
    if (count <= 0) return;
    if (count > RAGEL_MAX_ARENA_JOBS) count = RAGEL_MAX_ARENA_JOBS;
    RAGEL_PACK8(0,1,2,3,4,5,6,7);
    if (count > 8)  { RAGEL_PACK8(8,9,10,11,12,13,14,15); }
    if (count > 16) { RAGEL_PACK8(16,17,18,19,20,21,22,23); }
    if (count > 24) { RAGEL_PACK8(24,25,26,27,28,29,30,31); }
    if (count > 32) { RAGEL_PACK8(32,33,34,35,36,37,38,39); }
    if (count > 40) { RAGEL_PACK8(40,41,42,43,44,45,46,47); }
    if (count > 48) { RAGEL_PACK8(48,49,50,51,52,53,54,55); }
    if (count > 56) { RAGEL_PACK8(56,57,58,59,60,61,62,63); }
    ragel_scan_arena_flat(prog, role_lut, veto_masks, prefix4_veto, jobs, count);
}

void ragel_ensure_morpheme_fast(
    const ragel_c_prog *prog,
    ragel_c_morpheme_summary *sum,
    const uint8_t *raw, int32_t raw_n,
    const uint64_t *raw_byte_mask,
    const uint8_t *norm, int32_t norm_n,
    const uint64_t *norm_byte_mask,
    uint8_t has_decoded,
    uint32_t url_enc_bytes,
    uint8_t used_query_plus,
    uint32_t html_ent_count,
    uint32_t hex_uni_esc
) {
    ragel_morpheme_scan_dual(
        &prog->morph_prog, sum, raw, raw_n, raw_byte_mask,
        norm, norm_n, norm_byte_mask, has_decoded,
        url_enc_bytes, used_query_plus, html_ent_count, hex_uni_esc
    );
}

int32_t ragel_raw_prefix(const ragel_c_prog *p, const uint8_t *data, int32_t n, ragel_c_scan_state *st) {
    st->first_non_ws = st->last_non_ws = -1;
    st->blanks_seen = st->nl_seen = st->blanks_committed = st->nl_committed = 0;
    st->ws_run = st->max_ws_run = st->indented_lines = 0;
    st->line_state = 0;
    st->first_byte = st->last_byte = st->cur_quote_byte = 0;
    st->cur_bracket_depth = st->ac_state = 0;
#if defined(RAGEL_RAW_NEON) || defined(RAGEL_RAW_AVX2)
    if (!p->vector_stats) return 0;
    return raw_prefix_blocks(p, data, n, st);
#else
    (void)p;
    (void)data;
    (void)n;
    return 0;
#endif
}

