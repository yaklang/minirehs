#include "stream_fast.h"
#include "raw_block.h"
#include <stdlib.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define RAGEL_FORCEINLINE __attribute__((always_inline))
#define RAGEL_NOINLINE __attribute__((noinline))
#define RAGEL_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define RAGEL_LIKELY(x)   __builtin_expect(!!(x), 1)
#else
#define RAGEL_FORCEINLINE
#define RAGEL_NOINLINE
#define RAGEL_UNLIKELY(x) (x)
#define RAGEL_LIKELY(x)   (x)
#endif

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
static uint8_t ragel_trim_ws_lut[256];
static uint8_t ragel_morph_lut[256];
static uint8_t ragel_b64_body_lut[256];
static uint8_t ragel_hex_lut[256];
static uint8_t ragel_alpha_lut[256];
static uint8_t ragel_word_lut[256];

static uint64_t ragel_syntax_lut[256];

#if defined(RAGEL_RAW_NEON) && !defined(RAGEL_SCALAR_STATS)
#define RAGEL_ASCII_SKETCH 1
static void sketch_init_ascii(void);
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
#ifdef RAGEL_ASCII_SKETCH
    sketch_init_ascii();
#endif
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
        free(p->prods[i].eff_table);
        free(p->prods[i].effects);
    }
    free(p);
}

int ragel_c_prog_set_ac16(ragel_c_prog *p, uint8_t shift, const uint8_t *alpha_map, const uint16_t *trans, uint32_t trans_len) {
    if (!p || !alpha_map || !trans || trans_len == 0) return -1;
#if RAGEL_RAW_WIDTH
    // Pair compilation reads at most two transitions from the root.
    if (shift > 8 || trans_len < (1u << shift)) return -1;
    for (unsigned x = 0; x < 128; ++x) {
        if (alpha_map[x] >= (1u << shift) ||
            (trans[alpha_map[x]] & 0x7fffu) >= (trans_len >> shift)) return -1;
    }
#endif
    uint16_t *cp = (uint16_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint16_t));
    if (!cp) return -1;
    p->ac_use32 = 0;
    p->ac_alpha_shift = shift;
    memcpy(p->ac_alpha_map, alpha_map, 256);
    p->ac_trans16 = cp;
#if RAGEL_RAW_WIDTH
    raw_compile_pairs(p);
    for (uint32_t x = 0; x < 128; ++x) {
        if (cp[alpha_map[x]]) p->raw_starts[x&15] |= 1u << (x >> 4);
        if (ragel_morph_lut[x] >= 3) p->raw_qb[x&15] |= 1u << (x >> 4);
    }
#endif
    return 0;
}

int ragel_c_prog_set_ac32(ragel_c_prog *p, uint8_t shift, const uint8_t *alpha_map, const uint32_t *trans, uint32_t trans_len) {
    if (!p || !alpha_map || !trans || trans_len == 0) return -1;
    uint32_t *cp = (uint32_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint32_t));
    if (!cp) return -1;
    p->ac_use32 = 1;
    p->ac_alpha_shift = shift;
    memcpy(p->ac_alpha_map, alpha_map, 256);
    p->ac_trans32 = cp;
    return 0;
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
        p->ac_plan = (uint8_t *)calloc((size_t)num_states, 1);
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
            for (uint32_t oi = os; oi < oe; oi++) {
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
            p->ac_plan[s] = pure | (spawns << 1);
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
    BYTE_JWT = 1u << 23,
    BYTE_PROD_SHIFT = 24
};

void ragel_c_prog_set_starters(ragel_c_prog *p, const uint64_t *accept1, const uint8_t *first, const uint8_t *second) {
    if (!p) return;
    memcpy(p->starter_accept1_mask, accept1, sizeof(p->starter_accept1_mask));
    for (unsigned b = 0; b < 256; ++b) {
        p->byte_props[b] = first[b] | ((uint32_t)p->ac_alpha_map[b] << BYTE_AC_SHIFT) |
            ((uint32_t)ragel_sd_lead[b] << BYTE_LEAD_SHIFT) |
            (ragel_b64_body_lut[b] ? BYTE_B64 : 0) | (ragel_trim_ws_lut[b] ? BYTE_TRIM : 0) |
            ((b == '\r' || b == '\n') ? BYTE_LINE : 0) | (b == ' ' ? BYTE_SPACE : 0) |
            (b == '+' ? BYTE_PLUS : 0) | (b == 'e' ? BYTE_JWT : 0);
    }
    memcpy(p->starter_second, second, sizeof(p->starter_second));
}

int ragel_c_prog_set_starter_nfas(
    ragel_c_prog *p,
    const uint32_t *starter_start256, const uint32_t *starter_end256,
    const ragel_c_starter *starter_flat, uint32_t starter_flat_len,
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
    ragel_c_prog *p, int which, uint8_t shift, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const uint32_t *out_start, const uint32_t *out_end, uint32_t num_states,
    const ragel_c_trie_out *out_flat, uint32_t out_flat_len
) {
    if (!p || !alpha_map || !trans || trans_len == 0) return -1;
    ragel_c_trie *t = NULL;
    switch (which) {
        case 0: t = &p->raw_soi; break;
        case 1: t = &p->trim_soi; break;
        case 2: t = &p->sol_strict; p->any_sol_trie = 1; break;
        case 3: t = &p->sol_indent; p->any_sol_trie = 1; break;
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
    t->alpha_shift = shift;
    memcpy(t->alpha_map, alpha_map, 256);
    p->any_trie_enabled = 1;
    return 0;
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
    if (p->num_prods == 2) {
        for (unsigned b = 0; b < 256; ++b)
            p->byte_props[b] |= (uint32_t)alpha_map[b] << BYTE_PROD_SHIFT;
    }
    return 0;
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
            uint64_t prev = rp->state[0];
            uint64_t next = (prev << 1) & gp->chain_tgt[0];
            uint64_t exc = prev & gp->exc_mask[0];
            while (exc != 0) {
                int bit = __builtin_ctzll(exc);
                exc &= exc - 1;
                if ((uint32_t)bit < gp->exc_flw_rows) {
                    next |= gp->exc_flw[bit];
                }
            }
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

static RAGEL_NOINLINE int ragel_eval_c_guards(
    const ragel_c_prog *prog,
    uint32_t gstart, uint32_t gend,
    const uint8_t *buf, int32_t n,
    const int32_t *regs128,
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
            case RAGEL_GUARD_OFFSET_BELOW_REG: {
                int32_t lim = g->arg_limit;
                if (g->arg_reg < RAGEL_MAX_REGS && regs128[g->arg_reg] > 0) {
                    lim = regs128[g->arg_reg];
                }
                if (m_from >= lim) return 0;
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

static RAGEL_NOINLINE int ragel_ac_check_yield(
    const ragel_c_prog *prog, const uint8_t *data, int32_t i, int32_t n, int32_t next_ac, const int32_t *regs128
) {
    uint32_t os = prog->ac_out_start[next_ac];
    uint32_t oe = prog->ac_out_end[next_ac];
    uint8_t post_zw = 0;
    int has_post_zw = 0;

    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_ac_out *ent = &prog->ac_out_flat[oi];
        if (ent->kind == RAGEL_AC_PURE_LEAF || ent->kind == RAGEL_AC_TRIM_SUFFIX) {
            continue;
        }
        int32_t m_from = i + 1 - (int32_t)ent->lit_len;
        if (m_from < 0) continue;
        if (ent->case_exact && memcmp(data + m_from, prog->raw_bytes_pool + ent->raw_off, ent->lit_len) != 0) {
            continue;
        }
        if (ent->kind == RAGEL_AC_YIELD) {
            if (ent->bind_start >= ent->bind_end) {
                return 1;
            }
            for (uint32_t bi = ent->bind_start; bi < ent->bind_end; bi++) {
                const ragel_c_pure_bind *pb = &prog->pure_binds[bi];
                if (!pb->has_action) continue;
                if (pb->guard_start < pb->guard_end) {
                    if (!ragel_eval_c_guards(prog, pb->guard_start, pb->guard_end, data, n, regs128, m_from, i + 1)) {
                        continue;
                    }
                }
                return 1;
            }
            continue;
        }
        if (ent->kind == RAGEL_AC_GLUSHKOV) {
            if (ent->g_idx >= prog->glushkovs_len) return 1;
            const ragel_c_glushkov *gp = &prog->glushkovs[ent->g_idx];
            if (gp->pure_ok) continue;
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

static RAGEL_NOINLINE void ragel_apply_pure_binds(
    const ragel_c_prog *prog, const uint8_t *data, int32_t n,
    uint32_t bind_start, uint32_t bind_end,
    int32_t m_from, int32_t m_to,
    ragel_c_scan_state *st,
    uint64_t *flags16, uint64_t *unf_flags16,
    int32_t *slots128, const int32_t *regs128,
    uint16_t *cat_hits16, uint16_t *bigram256,
    int32_t *step_last_to, int32_t *step_unfenced_to, int32_t *step_unf_start,
    uint8_t *max_step_reached, uint8_t *max_unfenced_step,
    int32_t *last_hit_end, int32_t *last_unfenced_end,
    uint16_t *chain_hits, uint16_t *unfenced_hits, uint16_t *fenced_hits,
    int32_t *unfenced_span_from, int32_t *unfenced_span_to, ragel_c_positions *positions
) {
    for (uint32_t bi = bind_start; bi < bind_end; bi++) {
        const ragel_c_pure_bind *pb = &prog->pure_binds[bi];
        if (pb->has_action) continue;
        if (pb->guard_start < pb->guard_end) {
            if (!ragel_eval_c_guards(prog, pb->guard_start, pb->guard_end, data, n, regs128, m_from, m_to)) {
                continue;
            }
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

        // 2. Compiled FlagIDs & SlotIDs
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
                slots128[sd->slot] += sd->delta;
                st->dirty_slot_mask[sd->slot >> 6] |= 1ULL << (sd->slot & 63);
            }
        }

        // 3. 1st-order Category hits & 2nd-order Bigram matrix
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

        // 4. Advance active multi-step chains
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
                        last_unfenced_end[cid] = m_to;
                        unfenced_span_from[cid] = orig_start;
                        unfenced_span_to[cid] = m_to;
                        ragel_record_position(positions, orig_start, m_to);
                        if (unfenced_hits[cid] < 0xffffU) unfenced_hits[cid]++;
                    }
                }
            }
        }

        // 5. Shared entry triggers (step 0)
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
                    last_unfenced_end[cid] = m_to;
                    unfenced_span_from[cid] = m_from;
                    unfenced_span_to[cid] = m_to;
                    ragel_record_position(positions, m_from, m_to);
                    if (unfenced_hits[cid] < 0xffffU) unfenced_hits[cid]++;
                } else if (reach_u0 + 1 == L && m_to == last_unfenced_end[cid] && m_to == unfenced_span_to[cid] && m_from < unfenced_span_from[cid]) {
                    unfenced_span_from[cid] = m_from;
                    ragel_record_position(positions, m_from, m_to);
                }
            }
        }
    }
}

static RAGEL_NOINLINE void ragel_ac_commit(
    const ragel_c_prog *prog, const uint8_t *data, int32_t i, int32_t n, int32_t ac_state,
    ragel_c_scan_state *st,
    ragel_c_runner *runners,
    uint64_t *flags16, uint64_t *unf_flags16,
    int32_t *slots128, const int32_t *regs128,
    uint64_t *pend_suffix_flags, uint64_t *pend_suffix_unf,
    uint16_t *cat_hits16, uint16_t *bigram256,
    int32_t *step_last_to, int32_t *step_unfenced_to, int32_t *step_unf_start,
    uint8_t *max_step_reached, uint8_t *max_unfenced_step,
    int32_t *last_hit_end, int32_t *last_unfenced_end,
    uint16_t *chain_hits, uint16_t *unfenced_hits, uint16_t *fenced_hits,
    int32_t *unfenced_span_from, int32_t *unfenced_span_to, ragel_c_positions *positions
) {
    uint32_t os = prog->ac_out_start[ac_state];
    uint32_t oe = prog->ac_out_end[ac_state];
    uint8_t post_zw = 0;
    int has_post_zw = 0;

    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_ac_out *ent = &prog->ac_out_flat[oi];
        int32_t m_from = i + 1 - (int32_t)ent->lit_len;
        if (m_from < 0) continue;
        if (ent->case_exact && memcmp(data + m_from, prog->raw_bytes_pool + ent->raw_off, ent->lit_len) != 0) {
            continue;
        }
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
                    prog, data, n, gp->bind_start, gp->bind_end, m_from, i + 1, st,
                    flags16, unf_flags16, slots128, regs128,
                    cat_hits16, bigram256,
                    step_last_to, step_unfenced_to, step_unf_start,
                    max_step_reached, max_unfenced_step,
                    last_hit_end, last_unfenced_end,
                    chain_hits, unfenced_hits, fenced_hits,
                    unfenced_span_from, unfenced_span_to, positions
                );
            } else if (ent->can_continue) {
                ragel_spawn_runner(runners, &st->num_runners, ent->g_idx, ent->nword, m_from, iw);
            }
            continue;
        }
        ragel_apply_pure_binds(
            prog, data, n, ent->bind_start, ent->bind_end, m_from, i + 1, st,
            flags16, unf_flags16, slots128, regs128,
            cat_hits16, bigram256,
            step_last_to, step_unfenced_to, step_unf_start,
            max_step_reached, max_unfenced_step,
            last_hit_end, last_unfenced_end,
            chain_hits, unfenced_hits, fenced_hits,
            unfenced_span_from, unfenced_span_to, positions
        );
    }
}

typedef struct {
    uint16_t raw_soi, trim_soi, sol_strict, sol_indent;
    uint8_t  in_lead_trim, in_line_indent;
    int32_t  trim_start, sol_strict_start, sol_indent_start;
    uint16_t raw_soi_hit, trim_soi_hit, sol_strict_hit, sol_indent_hit;
} ragel_trie_step_res;

static inline int ragel_trie_state_pure(const ragel_c_trie *t, uint16_t state) {
    uint32_t os = t->out_start[state];
    uint32_t oe = t->out_end[state];
    for (uint32_t oi = os; oi < oe; oi++) {
        if (!t->out_flat[oi].pure_ok) return 0;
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

    if (prog->raw_soi.enabled && raw_soi != RAGEL_DEAD_DFA_STATE) {
        uint32_t v = prog->raw_soi.trans[((uint32_t)raw_soi << prog->raw_soi.alpha_shift) | prog->raw_soi.alpha_map[b]];
        out->raw_soi = (uint16_t)v;
        if (v & 0x80000000U) {
            if (!ragel_trie_state_pure(&prog->raw_soi, out->raw_soi)) return 1;
            out->raw_soi_hit = out->raw_soi;
        }
    }
    if (prog->trim_soi.enabled) {
        if (in_lead_trim) {
            if (!ragel_trim_ws_lut[b]) {
                out->in_lead_trim = 0;
                out->trim_start = i;
                if (trim_soi != RAGEL_DEAD_DFA_STATE) {
                    uint32_t v = prog->trim_soi.trans[((uint32_t)trim_soi << prog->trim_soi.alpha_shift) | prog->trim_soi.alpha_map[b]];
                    out->trim_soi = (uint16_t)v;
                    if (v & 0x80000000U) {
                        if (!ragel_trie_state_pure(&prog->trim_soi, out->trim_soi)) return 1;
                        out->trim_soi_hit = out->trim_soi;
                    }
                }
            }
        } else if (trim_soi != RAGEL_DEAD_DFA_STATE) {
            uint32_t v = prog->trim_soi.trans[((uint32_t)trim_soi << prog->trim_soi.alpha_shift) | prog->trim_soi.alpha_map[b]];
            out->trim_soi = (uint16_t)v;
            if (v & 0x80000000U) {
                if (!ragel_trie_state_pure(&prog->trim_soi, out->trim_soi)) return 1;
                out->trim_soi_hit = out->trim_soi;
            }
        }
    }
    if (prog->sol_strict.enabled) {
        if (sol_strict != RAGEL_DEAD_DFA_STATE) {
            uint32_t v = prog->sol_strict.trans[((uint32_t)sol_strict << prog->sol_strict.alpha_shift) | prog->sol_strict.alpha_map[b]];
            out->sol_strict = (uint16_t)v;
            if (v & 0x80000000U) {
                if (!ragel_trie_state_pure(&prog->sol_strict, out->sol_strict)) return 1;
                out->sol_strict_hit = out->sol_strict;
            }
        }
        if (b == '\n' || b == '\r') {
            out->sol_strict = 0;
            out->sol_strict_start = i + 1;
        }
    }
    if (prog->sol_indent.enabled) {
        if (b == '\n' || b == '\r') {
            if (sol_indent != RAGEL_DEAD_DFA_STATE && !in_line_indent) {
                uint32_t v = prog->sol_indent.trans[((uint32_t)sol_indent << prog->sol_indent.alpha_shift) | prog->sol_indent.alpha_map[b]];
                out->sol_indent = (uint16_t)v;
                if (v & 0x80000000U) {
                    if (!ragel_trie_state_pure(&prog->sol_indent, out->sol_indent)) return 1;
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
                    if (!ragel_trie_state_pure(&prog->sol_indent, out->sol_indent)) return 1;
                    out->sol_indent_hit = out->sol_indent;
                }
            }
        } else if (sol_indent != RAGEL_DEAD_DFA_STATE) {
            uint32_t v = prog->sol_indent.trans[((uint32_t)sol_indent << prog->sol_indent.alpha_shift) | prog->sol_indent.alpha_map[b]];
            out->sol_indent = (uint16_t)v;
            if (v & 0x80000000U) {
                if (!ragel_trie_state_pure(&prog->sol_indent, out->sol_indent)) return 1;
                out->sol_indent_hit = out->sol_indent;
            }
        }
    }
    return 0;
}

static RAGEL_NOINLINE void ragel_trie_apply_one(
    const ragel_c_trie *t, uint16_t state, int is_exact_soi, uint8_t in_fence,
    ragel_c_scan_state *st,
    uint64_t *flags16, uint64_t *unf_flags16,
    uint64_t *pend_exact_flags, uint64_t *pend_exact_unf
) {
    uint32_t os = t->out_start[state];
    uint32_t oe = t->out_end[state];
    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_trie_out *ent = &t->out_flat[oi];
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
}

static RAGEL_NOINLINE void ragel_tries_commit(
    const ragel_c_prog *prog, const ragel_trie_step_res *tres, uint8_t in_fence,
    ragel_c_scan_state *st,
    uint64_t *flags16, uint64_t *unf_flags16,
    uint64_t *pend_exact_flags, uint64_t *pend_exact_unf
) {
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
        ragel_trie_apply_one(&prog->raw_soi, tres->raw_soi_hit, 0, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    if (tres->trim_soi_hit != RAGEL_DEAD_DFA_STATE) {
        ragel_trie_apply_one(&prog->trim_soi, tres->trim_soi_hit, 1, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    if (tres->sol_strict_hit != RAGEL_DEAD_DFA_STATE) {
        ragel_trie_apply_one(&prog->sol_strict, tres->sol_strict_hit, 0, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    if (tres->sol_indent_hit != RAGEL_DEAD_DFA_STATE) {
        ragel_trie_apply_one(&prog->sol_indent, tres->sol_indent_hit, 0, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
}

/* Only pure transitions reach this loop. Apply each active product once,
 * in index order, after the byte's trie, runner, AC and fence effects. */
static RAGEL_NOINLINE uint64_t ragel_prods_commit(
    const ragel_c_prog *prog, ragel_c_scan_state *st, uint64_t active_prod, uint8_t b,
    uint8_t in_fence, uint64_t *flags16, uint64_t *unf_flags16, int32_t *slots128, int32_t *regs128
) {
    uint64_t pm = active_prod;
    while (pm != 0) {
        int pi = __builtin_ctzll(pm);
        pm &= pm - 1;
        const ragel_c_prod *pr = &prog->prods[pi];
        uint32_t v = pr->trans[((uint32_t)st->prod_states[pi] << pr->alpha_shift) | pr->alpha_map[b]];
        uint16_t ns = (uint16_t)v;
        if (RAGEL_UNLIKELY(v & 0x80000000U)) {
            const ragel_c_dfa_trans_eff *ed = &pr->eff_table[v & 0x7fffffffU];
            ns = ed->next_state;
            for (uint32_t ei = ed->eff_start; ei < ed->eff_end; ei++) {
                const ragel_c_dfa_eff *eff = &pr->effects[ei];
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
                            slots128[eff->id] += eff->val;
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
                            regs128[eff->id] += eff->val;
                            st->dirty_reg_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                        }
                        break;
                    case RAGEL_DFA_EFF_SET_REG_MAX:
                        if (eff->id < RAGEL_MAX_REGS && eff->val > regs128[eff->id]) {
                            regs128[eff->id] = eff->val;
                            st->dirty_reg_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                        }
                        break;
                    default:
                        break;
                }
            }
        }
        st->prod_states[pi] = ns;
        if (ns == pr->dead_state) active_prod &= ~(1ULL << pi);
    }
    return active_prod;
}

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

static RAGEL_NOINLINE double ragel_win24_entropy(const uint8_t *seg, uint8_t *f) {
    uint8_t touched[24];
    int nt = 0;
    for (int j = 0; j < 24; j++) {
        uint8_t b = seg[j];
        /* nt <= j < 24. Keep first-occurrence order without a data-dependent branch. */
        touched[nt] = b;
        nt += f[b]++ == 0;
    }
    double sum = 0.0;
    for (int k = 0; k < nt; k++) {
        uint8_t b = touched[k];
        int c = (int)f[b];
        f[b] = 0;
        sum += ragel_win24_clog2c[c]; /* 1 * log2(1) == 0 */
    }
    /* volatile rounding barrier: forbid FMA contraction (GCC defaults to -ffp-contract=fast on
     * arm64), keeping C99 bit-exact with the Pure-Go float64() barrier on every GOARCH. */
    volatile double scaled = sum * (1.0 / 24.0);
    double h = ragel_win24_log2_24 - scaled;
    return h < 0.0 ? 0.0 : h;
}

/* Outside a run, non-body bytes have no effect. Inside a run, a body
 * byte extends it implicitly through its position. Padding and partial
 * JWT prefixes require a transition for either input class (0 or 1).
 * Recompute this local cache on every return from the Go slow path. */
static inline uint8_t ragel_b64_skip_class(const ragel_c_scan_state *st) {
    if (st->b64_cur_pad | st->b64_jwt_active | st->b64_jwt_pos) return 2;
    return (uint8_t)(st->b64_cur_start >= 0);
}

static RAGEL_NOINLINE void ragel_b64_jwt(ragel_c_scan_state *st, uint8_t b, int32_t i, uint8_t in_fence) {
    if (!st->b64_jwt_matched) {
        if (st->b64_jwt_active) {
            if (ragel_b64_body_lut[b]) {
                st->b64_jwt_end = i + 1;
            } else {
                int32_t l = st->b64_jwt_end - st->b64_jwt_start;
                if (l >= 12 && l <= 320) {
                    st->b64_jwt_matched = 1;
                }
                st->b64_jwt_active = 0;
                st->b64_jwt_pos = 0;
            }
        }
        if (!st->b64_jwt_matched && !st->b64_jwt_active) {
            int32_t jp = st->b64_jwt_pos;
            if (jp == 0) {
                if (b == 'e') st->b64_jwt_pos = 1;
            } else if (jp == 1) {
                if (b == 'y') st->b64_jwt_pos = 2;
                else if (b == 'e') st->b64_jwt_pos = 1;
                else st->b64_jwt_pos = 0;
            } else {
                if (b == 'J') {
                    st->b64_jwt_active = 1;
                    st->b64_jwt_start = i - 2;
                    st->b64_jwt_end = i + 1;
                    st->b64_jwt_in_fence = in_fence;
                    st->b64_jwt_pos = 0;
                } else if (b == 'e') {
                    st->b64_jwt_pos = 1;
                } else {
                    st->b64_jwt_pos = 0;
                }
            }
        }
    }
}

static inline RAGEL_FORCEINLINE void ragel_b64_step(ragel_c_scan_state *st, uint8_t b, int32_t i, uint8_t in_fence) {
    if (b == 'e' || st->b64_jwt_pos || st->b64_jwt_active)
        ragel_b64_jwt(st, b, i, in_fence);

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

static RAGEL_NOINLINE void ragel_morph_bracket_quote(ragel_c_scan_state *st, uint8_t mb, uint8_t b) {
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

#include "morph_block.h"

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

#ifdef RAGEL_ASCII_SKETCH
// One immutable byte per 7-bit triple, shared by all programs. c99InitOnce
// publishes the completed table before a native program becomes available.
// Bits 0..3 hold the exact bucket and bit 4 encodes the sign.
static uint8_t sketch_ascii[1u << 21];

static void sketch_init_ascii(void) {
    for (unsigned a = 0; a < 128; ++a)
        for (unsigned b = 0; b < 128; ++b)
            for (unsigned c = 0; c < 128; ++c) {
                uint64_t h = sketch_hash3((a << 16) | (b << 8) | c);
                sketch_ascii[(a << 14) | (b << 7) | c] = (uint8_t)((h % 12) | ((h & 32) >> 1));
            }
}

static inline uint8_t sketch_ascii_bucket(uint32_t g3) {
    return sketch_ascii[((g3 & 0x7f0000u) >> 2) | ((g3 & 0x7f00u) >> 1) | (g3 & 127u)];
}
#endif

static inline void sketch_byte(ragel_c_sketch *s, uint8_t b) {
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

static inline void sketch_lane(int32_t *q, uint32_t g4, int ascii) {
#ifdef RAGEL_ASCII_SKETCH
    if (ascii) {
        uint8_t h = sketch_ascii_bucket(g4 >> 8);
        q[h & 15] += (h & 16) ? -4 : 4;
    } else
#endif
    {
        uint64_t h = sketch_hash3(g4 >> 8);
        q[h % 12] += (h & 32) ? -4 : 4;
    }
    uint64_t h4 = sketch_hash4(g4);
    q[h4 % 12] += (h4 & 64) ? -3 : 3;
}

// A byte contributes at most 7 quarters. Through 2^24 quarters all
// intermediate sums are exactly representable in float32, even if both
// grams always collide. Count the entire stream across yields. Once a
// block could cross the bound preserve the original order on every byte.
static inline RAGEL_FORCEINLINE void sketch_block_impl(
    ragel_c_sketch *s, const uint8_t *src, unsigned len, int ascii
) {
    const unsigned limit = (1u << 24) / 7;
    if (len >= 32 && len <= limit && (unsigned)s->cnt <= limit - len) {
        while (s->cnt < 3) {
            sketch_byte(s, *src++);
            len--;
        }
        int32_t q[4][12] = {{0}};
        uint64_t g = s->g3;
        s->cnt += (int32_t)(len & ~3u);
        for (; len >= 4; src += 4, len -= 4) {
            g = (g << 32) | (uint64_t)ragel_lower_lut[src[0]] << 24 |
                (uint64_t)ragel_lower_lut[src[1]] << 16 |
                (uint64_t)ragel_lower_lut[src[2]] << 8 | ragel_lower_lut[src[3]];
            sketch_lane(q[0], (uint32_t)(g >> 24), ascii);
            sketch_lane(q[1], (uint32_t)(g >> 16), ascii);
            sketch_lane(q[2], (uint32_t)(g >> 8), ascii);
            sketch_lane(q[3], (uint32_t)g, ascii);
        }
        s->g3 = g & 0xffffff;
        for (int j = 0; j < 12; j++)
            s->acc[j] += (float)(q[0][j] + q[1][j] + q[2][j] + q[3][j]) * 0.25f;
    }
    for (unsigned i = 0; i < len; ++i) sketch_byte(s, src[i]);
}

RAGEL_NOINLINE void ragel_sketch_block(ragel_c_sketch *s, const uint8_t *src, unsigned len) {
    sketch_block_impl(s, src, len, 0);
}

#ifdef RAGEL_ASCII_SKETCH
static RAGEL_NOINLINE void sketch_block_ascii(ragel_c_sketch *s, const uint8_t *src, unsigned len) {
    sketch_block_impl(s, src, len, 1);
}
#endif

static inline void ragel_sketch_raw(
    ragel_c_scan_state *st, const uint8_t *src, unsigned len, int collect_morph
) {
#ifdef RAGEL_ASCII_SKETCH
    // Morphology has already committed this block. ascii_start is one
    // past the last non-ASCII byte, and cnt is the block's start. Require
    // the last three bytes of history as well, including across yields.
    // Decoded and Base64 histories have no such guarantee.
    if (len >= 32 && collect_morph &&
        (st->ascii_start == 0 || st->ascii_start <= st->sketch.cnt - 3)) {
        sketch_block_ascii(&st->sketch, src, len);
        return;
    }
#endif
    ragel_sketch_block(&st->sketch, src, len);
}

static inline void ragel_commit_raw(
    ragel_c_scan_state *st, uint32_t *keys,
    const uint8_t *src, unsigned len, int collect_morph
) {
    if (!st->defer_raw_sketch) {
        ragel_sketch_raw(st, src, len, collect_morph);
        return;
    }
    uint32_t key = (uint32_t)st->sketch.g3;
    unsigned n = (unsigned)st->sketch.cnt;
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
            if (i - l->start <= 4) {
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
    if (l->profile) out->field_bytes[out->field_count++] = b;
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
// A prefix with one product still active is common after the other
// product has reached its absorbing dead state. The compact loop may
// take only effect-free transitions. Leave the first event (including
// a transition into the dead state) entirely to the ordered dispatcher.
static RAGEL_NOINLINE int32_t ragel_plain_prefix(
    const ragel_c_prog *p, const uint8_t *data, int32_t pos, int32_t end,
    int32_t *ac, ragel_c_scan_state *st, ragel_c_sd_state *sd,
    uint8_t *dst, uint8_t *b64_class, int decode
) {
    const ragel_c_prod *pr = &p->prods[1];
    uint16_t state = st->prod_states[1];
    uint32_t ac_state = (uint32_t)*ac;
    uint32_t stop = p->any_sol_trie ? BYTE_LINE : 0;
    if (decode) stop |= RAGEL_SD_FORK << BYTE_LEAD_SHIFT; // also conservatively stop on '+'
    uint8_t body = *b64_class;
    uint32_t seen = 0;
    int32_t i = pos;
    for (; i < end; ++i) {
        uint8_t b = data[i];
        uint32_t info = p->byte_props[b];
        if (info & (stop | p->starter_second[data[i+1]])) break;
        uint16_t a = p->ac_trans16[(ac_state << p->ac_alpha_shift) | (uint8_t)(info >> BYTE_AC_SHIFT)];
        uint32_t v = pr->trans[((uint32_t)state << pr->alpha_shift) | (info >> BYTE_PROD_SHIFT)];
        if ((a & 0x8000u) || (v & 0x80000000u) || v == pr->dead_state) break;
        ac_state = a;
        state = (uint16_t)v;
        dst[i-pos] = b;
        seen |= info;
        if (decode && ((info & BYTE_B64) != (uint32_t)body * BYTE_B64 ||
            ((info & BYTE_JWT) && st->dec_limit - i > 2 && data[i+1] == 'y' && data[i+2] == 'J'))) {
            ragel_b64_step(st, b, i, (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0);
            body = ragel_b64_skip_class(st);
        }
    }
    if (decode && (seen & BYTE_SPACE)) sd->seen_space = 1;
    *b64_class = body;
    st->prod_states[1] = state;
    *ac = (int32_t)ac_state;
    return i;
}
#endif

// Constants keep the hot variants branch free without duplicating the
// transition logic or exposing a different C ABI to Go.
enum ragel_stream_mode {
    STREAM_GENERAL, STREAM_FULL, STREAM_PAYLOAD, STREAM_TRACK, STREAM_CONTENT,
    STREAM_LAYOUT, STREAM_STRUCTURAL, STREAM_CLEAN, STREAM_TRIAGE
};

static inline RAGEL_FORCEINLINE int32_t ragel_scan_core(
    enum ragel_stream_mode mode,
    const ragel_c_prog *restrict prog,
    const uint8_t *restrict role_lut,
    const uint8_t *restrict data,
    ragel_c_cgo_scratch *restrict cgo,
    ragel_c_track_fixed *restrict tf,
    ragel_c_scratch_fixed *restrict sf,
    int64_t *restrict roles48,
    int32_t *restrict chain_i32,
    uint16_t *restrict chain_u16,
    uint8_t *restrict chain_u8,
    uint8_t *restrict norm_buf,
    int32_t *restrict norm_span
) {
    ragel_c_scan_state *restrict st = &cgo->st;
    ragel_c_sd_state *restrict sd = &cgo->sd;
    ragel_c_runner *restrict runners = st->runners;

    uint64_t *restrict flags16 = tf->flags;
    uint64_t *restrict unf_flags16 = tf->unf_flags;
    uint64_t *restrict pend_exact_flags = tf->pend_exact_flags;
    uint64_t *restrict pend_exact_unf = tf->pend_exact_unf;
    uint64_t *restrict pend_suffix_flags = tf->pend_suffix_flags;
    uint64_t *restrict pend_suffix_unf = tf->pend_suffix_unf;
    int32_t *restrict slots128 = tf->slots;
    int32_t *restrict regs128 = tf->regs;
    uint16_t *restrict cat_hits16 = tf->cat_hits;
    uint16_t *restrict bigram256 = &tf->bigram[0][0];

    uint32_t *restrict freq256 = (sf != NULL) ? sf->freq256 : NULL;
    uint8_t *restrict win24_freq256 = (sf != NULL) ? sf->win24_freq256 : NULL;
    int32_t *restrict step_last_to = NULL;
    int32_t *restrict step_unfenced_to = NULL;
    int32_t *restrict step_unf_start = NULL;
    int32_t *restrict last_hit_end = NULL;
    int32_t *restrict last_unfenced_end = NULL;
    int32_t *restrict unfenced_span_from = NULL;
    int32_t *restrict unfenced_span_to = NULL;
    uint16_t *restrict chain_hits = NULL;
    uint16_t *restrict unfenced_hits = NULL;
    uint16_t *restrict fenced_hits = NULL;
    uint8_t *restrict max_step_reached = NULL;
    uint8_t *restrict max_unfenced_step = NULL;

    if (prog->num_chains > 0 && chain_i32 != NULL && chain_u16 != NULL && chain_u8 != NULL) {
        size_t n_hist = (size_t)prog->total_step_slots * RAGEL_STEP_HIST_SLOTS;
        size_t nc = (size_t)prog->num_chains;
        step_last_to = chain_i32;
        step_unfenced_to = chain_i32 + n_hist;
        step_unf_start = chain_i32 + 2 * n_hist;
        last_hit_end = chain_i32 + 3 * n_hist;
        last_unfenced_end = last_hit_end + nc;
        unfenced_span_from = last_hit_end + 2 * nc;
        unfenced_span_to = last_hit_end + 3 * nc;
        chain_hits = chain_u16;
        unfenced_hits = chain_u16 + nc;
        fenced_hits = chain_u16 + 2 * nc;
        max_step_reached = chain_u8;
        max_unfenced_step = chain_u8 + nc;
    }

    int32_t *restrict norm_raw_from = norm_span;
    int32_t *restrict norm_raw_to = (norm_span != NULL) ? (norm_span + sd->norm_stride) : NULL;

    int32_t i = st->pos;
    const int32_t scan_limit = st->scan_limit;
    const int32_t n = st->n;
    const int32_t dec_limit = st->dec_limit;
    const uint8_t general = mode == STREAM_GENERAL || mode == STREAM_STRUCTURAL;
    const uint8_t track_only = mode == STREAM_TRACK || (general && st->track_only);
    const uint8_t full = mode == STREAM_FULL || mode == STREAM_PAYLOAD || mode == STREAM_CONTENT || mode == STREAM_LAYOUT;
    const uint8_t content = mode == STREAM_CONTENT || (general && !track_only && sf->content.enabled);
    const uint8_t clean = mode == STREAM_CLEAN;  // roles + sketch, no decoding
    const uint8_t triage = mode == STREAM_TRIAGE; // decoding, no roles or sketch
    const uint8_t collect_morph = full || clean || triage || st->collect_morph;
    const uint8_t has_role_lut = full || clean || (general && st->has_role_lut && role_lut);
    const uint8_t need_qb = st->need_quote_bracket;
    const uint8_t enable_sk = full || clean || (general && st->enable_sketch12);
    const uint8_t enable_b64 = full || triage || (general && st->enable_b64);
    const uint8_t enable_dec = full || triage || (general && st->enable_inline_decode && norm_buf);
    const uint8_t syntax = mode == STREAM_FULL ||
        ((general || mode == STREAM_CONTENT || mode == STREAM_LAYOUT) && st->enable_syntax);

    const uint8_t ac_use32 = general && prog->ac_use32;
    const uint8_t ac_shift = prog->ac_alpha_shift;
    const uint32_t *restrict props = prog->byte_props;
    const uint16_t *restrict ac_t16 = prog->ac_trans16;
    const uint32_t *restrict ac_t32 = prog->ac_trans32;
    const uint8_t *restrict ac_plan = prog->ac_plan;
    int trie_live = prog->any_trie_enabled && ragel_trie_live(st);
    const uint8_t any_sol = prog->any_sol_trie;

    int32_t ac_state = st->ac_state;
    uint64_t active_prod = st->active_prod_mask;

    // Batch committed sketch bytes locally. The decoder, lexer and rule
    // callbacks may yield at any byte, including a partial block.
    // No predicate or decoder in the native loop reads these statistics.
    // Fold committed bytes before any callback and at the end of input.
    // Amortize histogram reductions and exact quarter-unit merges
    // over longer runs without changing any event boundaries.
    enum { chunk_size = 256 };
    uint8_t committed[3 + chunk_size];
    uint8_t *sketch_bytes = committed + 3;
    unsigned buffered = 0;
#ifdef RAGEL_BLOCK_STATS
    int block_stats = mode == STREAM_PAYLOAD || mode == STREAM_FULL || clean || triage;
#ifdef RAGEL_RAW_AVX2
    block_stats = block_stats && prog->vector_stats;
#endif
    if (block_stats) {
        for (int j = 1; j <= 3; ++j) sketch_bytes[-j] = i >= j ? data[i-j] : 0;
    }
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

    unsigned token_max = 0, field_max = 0;
    if (mode == STREAM_STRUCTURAL) {
        token_max = (st->sync_lexer ? RAGEL_REDUCE_TOKENS : RAGEL_SYNTAX_BATCH) -
                    (tf->field_lex.mode ? 6u : 2u);
        field_max = (st->sync_lexer ? RAGEL_REDUCE_BYTES : RAGEL_FIELD_BATCH) - 4u;
        cgo->token_count = 0;
        cgo->field_count = 0;
        cgo->syntax_yield = 0;
    }
    for (; i < scan_limit; i++) {
        // Yield before any speculative lexical action. Go drains these
        // events in order and resumes with exactly the same lexer state.
        // A single committed input byte may complete one UTF-8 scalar.
        if (mode == STREAM_STRUCTURAL &&
            (cgo->token_count > token_max || cgo->field_count > field_max)) {
            cgo->syntax_yield = 1;
            break;
        }
#ifdef RAGEL_BLOCK_STATS
        // Restrict lookahead to the next real byte. Do not pass the
        // decoder limit, an entropy window, or the commit buffer end.
        if (block_stats && active_prod == 2 && !trie_live && !st->num_runners &&
            !st->has_pending_trim && (!enable_dec || !sd->forked) &&
            scan_limit - i >= 8 && chunk_size - buffered >= 8) {
            int decode = enable_dec && i < dec_limit;
            int32_t end = scan_limit < n ? scan_limit : n - 1;
            if (decode && dec_limit < end) end = dec_limit;
            if (st->next_win_end >= i && st->next_win_end < end) end = st->next_win_end;
            if (end - i > (int32_t)(chunk_size - buffered))
                end = i + (int32_t)(chunk_size - buffered);
            if (end - i >= 8) {
                int32_t advanced = ragel_plain_prefix(prog, data, i, end, &ac_state, st, sd,
                                                       sketch_bytes + buffered, &b64_class, decode);
                buffered += (unsigned)(advanced - i);
                i = advanced;
                if (buffered == chunk_size) {
                    ragel_morph_chunk(prog, st, freq256, roles48, triage ? NULL : role_lut,
                                      sketch_bytes, i - chunk_size, buffered, syntax);
                    memcpy(committed, committed + chunk_size, 3);
                    if (enable_sk) ragel_commit_raw(st, cgo->events.raw_keys, sketch_bytes, buffered, collect_morph && !track_only);
                    buffered = 0;
                    --i;
                    continue;
                }
                if (i == scan_limit) break;
            }
        }
#endif
        // A decoded track with no live products, runners or pending trim
        // only advances AC until the first event. Leave that byte and the
        // last byte (which uses the one-byte starter mask) to normal dispatch.
        if (mode == STREAM_TRACK && !active_prod && !trie_live &&
            !st->num_runners && !st->has_pending_trim) {
            uint32_t stop = any_sol ? BYTE_LINE : 0;
            int32_t end = scan_limit < n ? scan_limit : n - 1;
            for (; i < end; ++i) {
                uint32_t info = props[data[i]];
                if (info & (stop | prog->starter_second[data[i + 1]])) break;
                uint16_t next = ac_t16[((uint32_t)ac_state << ac_shift) | (uint8_t)(info >> BYTE_AC_SHIFT)];
                if (next & 0x8000u) break;
                ac_state = next;
            }
            if (i == scan_limit) break;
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
        if (RAGEL_LIKELY(i + 1 < n)) {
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
            uint16_t nxt = ac_t16[((uint32_t)ac_state << ac_shift) | (uint8_t)(info >> BYTE_AC_SHIFT)];
            next_ac = (int32_t)(nxt & 0x7fffU);
            ac_has_out = (nxt >= 0x8000U);
        } else {
            uint32_t nxt = ac_t32[((uint32_t)ac_state << ac_shift) | (uint8_t)(info >> BYTE_AC_SHIFT)];
            next_ac = (int32_t)(nxt & 0x7fffffffU);
            ac_has_out = (nxt >= 0x80000000U);
        }
        if (RAGEL_UNLIKELY(ac_has_out)) {
            uint8_t plan = ac_plan[next_ac];
            unsigned pending = st->num_runners + (starter_hit ? starter_evt_cnt : 0);
            if (RAGEL_UNLIKELY(pending + (plan >> 1) > RAGEL_INLINE_RUNNERS)) break;
            if (RAGEL_UNLIKELY(!(plan & 1))) {
                if (RAGEL_UNLIKELY(ragel_ac_check_yield(prog, data, i, n, next_ac, regs128))) {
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
            ragel_clear_pending_trim(st, pend_exact_flags, pend_exact_unf, pend_suffix_flags, pend_suffix_unf);
        }

        if (RAGEL_UNLIKELY(tries_active)) {
            uint8_t pre_fence = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
            ragel_tries_commit(prog, &tres, pre_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
            trie_live = ragel_trie_live(st);
        }

        if (RAGEL_UNLIKELY(had_runners != 0)) {
            st->num_runners = rres.next_count;
            for (uint8_t ai = 0; ai < rres.acc_count; ai++) {
                const ragel_c_glushkov *gp = &prog->glushkovs[rres.acc_g_idx[ai]];
                ragel_apply_pure_binds(
                    prog, data, n, gp->bind_start, gp->bind_end, rres.acc_start[ai], i + 1, st,
                    flags16, unf_flags16, slots128, regs128,
                    cat_hits16, bigram256,
                    step_last_to, step_unfenced_to, step_unf_start,
                    max_step_reached, max_unfenced_step,
                    last_hit_end, last_unfenced_end,
                    chain_hits, unfenced_hits, fenced_hits,
                    unfenced_span_from, unfenced_span_to, &tf->positions
                );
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
                        prog, data, n, gp->bind_start, gp->bind_end, i, i + 1, st,
                        flags16, unf_flags16, slots128, regs128,
                        cat_hits16, bigram256,
                        step_last_to, step_unfenced_to, step_unf_start,
                        max_step_reached, max_unfenced_step,
                        last_hit_end, last_unfenced_end,
                        chain_hits, unfenced_hits, fenced_hits,
                        unfenced_span_from, unfenced_span_to, &tf->positions
                    );
                }
            }
        }

        ac_state = next_ac;
        if (RAGEL_UNLIKELY(ac_has_out)) {
            ragel_ac_commit(
                prog, data, i, n, ac_state, st, runners,
                flags16, unf_flags16, slots128, regs128,
                pend_suffix_flags, pend_suffix_unf,
                cat_hits16, bigram256,
                step_last_to, step_unfenced_to, step_unf_start,
                max_step_reached, max_unfenced_step,
                last_hit_end, last_unfenced_end,
                chain_hits, unfenced_hits, fenced_hits,
                unfenced_span_from, unfenced_span_to, &tf->positions
            );
        }

        uint8_t post_fence = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;

        if (RAGEL_UNLIKELY(active_prod != 0)) {
            active_prod = ragel_prods_step(prog, st, active_prod, b, post_fence,
                                             flags16, unf_flags16, slots128, regs128);
        }

        if (mode == STREAM_STRUCTURAL && (uint32_t)i < tf->lexer.limit) {
            if (tf->field_lex.mode) {
                syntax_field_push(tf, b, (uint32_t)i, cgo);
                if (tf->field_lex.profile && !tf->field_lex.state)
                    cgo->field_bytes[cgo->field_count++] = b;
            }
            if (!tf->field_lex.only || !tf->field_lex.state)
                syntax_push(&tf->lexer, b, (uint32_t)i, 0, cgo);
        }
        if ((mode == STREAM_LAYOUT || general) && tf->layout.limit)
            layout_push(&tf->layout, i, b);
        if (track_only) continue;

        if (content) content_push(&sf->content, b);

        if (!block_stats) {
            history = ragel_observe_byte(st, b, i, history, freq256, role_lut, roles48,
                collect_morph, has_role_lut, need_qb, syntax);
        }

        // Window 24-byte entropy
        if (RAGEL_UNLIKELY(i == st->next_win_end)) {
            double h = ragel_win24_entropy(data + (i - 23), win24_freq256);
            if (content) {
                ragel_c_content *a = &sf->content;
                uint32_t q = (uint32_t)(h * 4096 + 0.5);
                if (!a->windows) a->first_window = q;
                a->windows++;
                a->last_window = q;
                a->window_sum += q;
                a->window_squares += (uint64_t)q * q;
            }
            if (h < st->min_win_entropy) st->min_win_entropy = h;
            if (h > st->max_win_entropy) st->max_win_entropy = h;
            st->has_win_entropy = 1;
            // The next window can lie beyond INT32_MAX even for an
            // input that fits the native cursor. No later byte can hit it.
            st->next_win_end = st->win_step <= INT32_MAX - i ? i + st->win_step : -1;
        }

        // Raw sketch and/or independent morphology on committed bytes.
        if (enable_sk || block_stats) {
            sketch_bytes[buffered++] = b;
            if (RAGEL_UNLIKELY(buffered == chunk_size)) {
#ifdef RAGEL_BLOCK_STATS
                if (block_stats) {
                    ragel_morph_chunk(prog, st, freq256, roles48, triage ? NULL : role_lut, sketch_bytes,
                                      i + 1 - chunk_size, buffered, syntax);
                    memcpy(committed, committed + chunk_size, 3);
                }
#endif
                if (enable_sk) ragel_commit_raw(st, cgo->events.raw_keys, sketch_bytes, buffered, collect_morph && !track_only);
                buffered = 0;
            }
        }

        // A JWT can begin inside a body run. Look ahead only within the decode budget.
        if (enable_b64 && i < dec_limit &&
            (((info & BYTE_B64) != (uint32_t)b64_class * BYTE_B64) ||
             ((info & BYTE_JWT) && dec_limit - i > 2 && data[i + 1] == 'y' && data[i + 2] == 'J'))) {
            ragel_b64_step(st, b, i, post_fence);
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
                // A plain byte with queue and lookahead space cannot
                // drain, emit normalized bytes or wake another track.
                if (!(info & (3u << BYTE_LEAD_SHIFT)) && sd->q1_tail < sd->stage_cap - 4 &&
                    sd->q1_tail - sd->q1_head < RAGEL_SD_LOOKAHEAD) {
                    ragel_sd_plain_byte(sd, norm_buf, norm_raw_to, ragel_lower_lut[b], i);
                    continue;
                }
                ragel_sd_step_raw_byte(sd, data, i, norm_buf, norm_raw_from, norm_raw_to);
            }
            if (RAGEL_UNLIKELY(sd->norm_out - st->dec_track_cursor >= 1024 + RAGEL_DEC_LOOKAHEAD_LAG)) {
                i++;
                break;
            }
        }
    }

    // A decoder emission is append-only. Consume each emitted byte once,
    // up to this commit, before yielding to the decoded track or Go.
    if (enable_dec && sd->norm_out > st->dec_sketch_cursor) {
        if (enable_sk) ragel_sketch_block(&sd->sketch, norm_buf + st->dec_sketch_cursor,
                                         (unsigned)(sd->norm_out - st->dec_sketch_cursor));
        st->dec_sketch_cursor = sd->norm_out;
    }
    if (buffered) {
#ifdef RAGEL_BLOCK_STATS
        if (block_stats)
            ragel_morph_chunk(prog, st, freq256, roles48, triage ? NULL : role_lut, sketch_bytes,
                              i - (int32_t)buffered, buffered, syntax);
#endif
        if (enable_sk) ragel_commit_raw(st, cgo->events.raw_keys, sketch_bytes, buffered, collect_morph && !track_only);
    }
    if (!track_only && enable_dec && i == n) {
        ragel_sd_finish(sd, st, enable_sk, norm_buf, norm_raw_from, norm_raw_to);
    }

    st->pos = i;
    st->ac_state = ac_state;
    st->active_prod_mask = active_prod;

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
    ragel_c_track_fixed *restrict tf, \
    ragel_c_scratch_fixed *restrict sf, \
    int64_t *restrict roles48, \
    int32_t *restrict chain_i32, \
    uint16_t *restrict chain_u16, \
    uint8_t *restrict chain_u8, \
    uint8_t *restrict norm_buf, \
    int32_t *restrict norm_span
#define SCAN_ARGS prog, role_lut, data, cgo, tf, sf, roles48, chain_i32, chain_u16, chain_u8, norm_buf, norm_span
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
DEFINE_SCAN(STREAM_TRIAGE)
#undef DEFINE_SCAN

int32_t ragel_scan_raw_fast(SCAN_PARAMS) {
    const ragel_c_scan_state *st = &cgo->st;
#define SCAN(mode) scan_##mode(SCAN_ARGS)
    // Alternative decoders share a Go lexer. The committed range is
    // already in data, so they require neither native lexer nor queue.
    if (tf->lexer.limit && tf->field_lex.profile != RAGEL_FIELD_ALTERNATIVES)
        return SCAN(STREAM_STRUCTURAL);
    if (!prog->ac_use32) {
        if (st->track_only) {
            if (tf->layout.limit) return SCAN(STREAM_GENERAL);
            return SCAN(STREAM_TRACK);
        }
        if (st->collect_morph && st->has_role_lut && role_lut && st->enable_inline_decode && norm_buf &&
            st->enable_sketch12 && st->enable_b64) {
            if (tf->layout.limit) {
                if (sf->content.enabled) return SCAN(STREAM_GENERAL);
                return SCAN(STREAM_LAYOUT);
            }
            if (sf->content.enabled) return SCAN(STREAM_CONTENT);
            if (st->enable_syntax) return SCAN(STREAM_FULL);
            return SCAN(STREAM_PAYLOAD);
        }
        if (st->collect_morph && !tf->layout.limit && !sf->content.enabled && !st->enable_syntax) {
            if (st->has_role_lut && role_lut && st->enable_sketch12 &&
                !st->enable_b64 && !st->enable_inline_decode)
                return SCAN(STREAM_CLEAN);
            if (!st->has_role_lut && !st->enable_sketch12 &&
                st->enable_b64 && st->enable_inline_decode && norm_buf)
                return SCAN(STREAM_TRIAGE);
        }
    }
    return SCAN(STREAM_GENERAL);
#undef SCAN
}
#undef SCAN_ARGS
#undef SCAN_PARAMS

void ragel_scan_raw_batch8_fast(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    int32_t count,
    const uint8_t *d0, ragel_c_cgo_scratch *cgo0, ragel_c_track_fixed *tf0, ragel_c_scratch_fixed *sf0, int64_t *r0, int32_t *ci0, uint16_t *cu0, uint8_t *cb0, uint8_t *nb0, int32_t *ns0,
    const uint8_t *d1, ragel_c_cgo_scratch *cgo1, ragel_c_track_fixed *tf1, ragel_c_scratch_fixed *sf1, int64_t *r1, int32_t *ci1, uint16_t *cu1, uint8_t *cb1, uint8_t *nb1, int32_t *ns1,
    const uint8_t *d2, ragel_c_cgo_scratch *cgo2, ragel_c_track_fixed *tf2, ragel_c_scratch_fixed *sf2, int64_t *r2, int32_t *ci2, uint16_t *cu2, uint8_t *cb2, uint8_t *nb2, int32_t *ns2,
    const uint8_t *d3, ragel_c_cgo_scratch *cgo3, ragel_c_track_fixed *tf3, ragel_c_scratch_fixed *sf3, int64_t *r3, int32_t *ci3, uint16_t *cu3, uint8_t *cb3, uint8_t *nb3, int32_t *ns3,
    const uint8_t *d4, ragel_c_cgo_scratch *cgo4, ragel_c_track_fixed *tf4, ragel_c_scratch_fixed *sf4, int64_t *r4, int32_t *ci4, uint16_t *cu4, uint8_t *cb4, uint8_t *nb4, int32_t *ns4,
    const uint8_t *d5, ragel_c_cgo_scratch *cgo5, ragel_c_track_fixed *tf5, ragel_c_scratch_fixed *sf5, int64_t *r5, int32_t *ci5, uint16_t *cu5, uint8_t *cb5, uint8_t *nb5, int32_t *ns5,
    const uint8_t *d6, ragel_c_cgo_scratch *cgo6, ragel_c_track_fixed *tf6, ragel_c_scratch_fixed *sf6, int64_t *r6, int32_t *ci6, uint16_t *cu6, uint8_t *cb6, uint8_t *nb6, int32_t *ns6,
    const uint8_t *d7, ragel_c_cgo_scratch *cgo7, ragel_c_track_fixed *tf7, ragel_c_scratch_fixed *sf7, int64_t *r7, int32_t *ci7, uint16_t *cu7, uint8_t *cb7, uint8_t *nb7, int32_t *ns7
) {
    if (count > 0) (void)ragel_scan_raw_fast(prog, role_lut, d0, cgo0, tf0, sf0, r0, ci0, cu0, cb0, nb0, ns0);
    if (count > 1) (void)ragel_scan_raw_fast(prog, role_lut, d1, cgo1, tf1, sf1, r1, ci1, cu1, cb1, nb1, ns1);
    if (count > 2) (void)ragel_scan_raw_fast(prog, role_lut, d2, cgo2, tf2, sf2, r2, ci2, cu2, cb2, nb2, ns2);
    if (count > 3) (void)ragel_scan_raw_fast(prog, role_lut, d3, cgo3, tf3, sf3, r3, ci3, cu3, cb3, nb3, ns3);
    if (count > 4) (void)ragel_scan_raw_fast(prog, role_lut, d4, cgo4, tf4, sf4, r4, ci4, cu4, cb4, nb4, ns4);
    if (count > 5) (void)ragel_scan_raw_fast(prog, role_lut, d5, cgo5, tf5, sf5, r5, ci5, cu5, cb5, nb5, ns5);
    if (count > 6) (void)ragel_scan_raw_fast(prog, role_lut, d6, cgo6, tf6, sf6, r6, ci6, cu6, cb6, nb6, ns6);
    if (count > 7) (void)ragel_scan_raw_fast(prog, role_lut, d7, cgo7, tf7, sf7, r7, ci7, cu7, cb7, nb7, ns7);
}


int32_t ragel_raw_prefix(const ragel_c_prog *p, const uint8_t *data, int32_t n, ragel_c_scan_state *st) {
    st->first_non_ws = st->last_non_ws = -1;
    st->blanks_seen = st->nl_seen = st->blanks_committed = st->nl_committed = 0;
    st->first_byte = st->last_byte = st->cur_quote_byte = 0;
    st->cur_bracket_depth = st->ac_state = 0;
#if defined(RAGEL_RAW_NEON) || defined(RAGEL_RAW_AVX2)
    return raw_prefix_blocks(p, data, n, st);
#else
    return 0;
#endif
}
