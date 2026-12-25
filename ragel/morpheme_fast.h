#ifndef MINIREHS_RAGEL_MORPHEME_FAST_H
#define MINIREHS_RAGEL_MORPHEME_FAST_H

#include <stdint.h>
#include <stddef.h>
#include "morpheme_tables.h"

// AtomKind / OperatorCode / BoundaryMask enums matching internal/genmorpheme.
enum {
    RAGEL_MK_NONE = 0,
    RAGEL_MK_DIGIT = 1,
    RAGEL_MK_ALPHA = 2,
    RAGEL_MK_IDENT_JOINER = 3,
    RAGEL_MK_WHITESPACE = 4,
    RAGEL_MK_LINE_BREAK = 5,
    RAGEL_MK_CONTROL = 6,
    RAGEL_MK_QUOTE = 7,
    RAGEL_MK_ESCAPE = 8,
    RAGEL_MK_BRACKET_OPEN = 9,
    RAGEL_MK_BRACKET_CLOSE = 10,
    RAGEL_MK_TAG_OPEN = 11,
    RAGEL_MK_TAG_CLOSE = 12,
    RAGEL_MK_ARITH_OP = 13,
    RAGEL_MK_CMP_OP = 14,
    RAGEL_MK_LOGICAL_OP = 15,
    RAGEL_MK_BITWISE_OP = 16,
    RAGEL_MK_MEMBER_OP = 17,
    RAGEL_MK_COLON = 18,
    RAGEL_MK_COMMA = 19,
    RAGEL_MK_STMT_BOUND = 20,
    RAGEL_MK_SIGIL = 21
};

enum {
    RAGEL_MF_NONE = 0,
    RAGEL_MF_NUMERIC = 1,
    RAGEL_MF_IDENTIFIER = 2,
    RAGEL_MF_OPERATOR = 3,
    RAGEL_MF_DELIMITER = 4,
    RAGEL_MF_QUOTE_STRING = 5,
    RAGEL_MF_TAG_MARKUP = 6,
    RAGEL_MF_TEXT_ENCODING = 7,
    RAGEL_MF_CONTROL_INVALID = 8
};

enum {
    RAGEL_MO_NONE = 0,
    RAGEL_MO_ADD = 1,
    RAGEL_MO_SUB = 2,
    RAGEL_MO_MUL = 3,
    RAGEL_MO_DIV = 4,
    RAGEL_MO_MOD = 5,
    RAGEL_MO_EQ = 6,
    RAGEL_MO_NEQ = 7,
    RAGEL_MO_LT = 8,
    RAGEL_MO_LTE = 9,
    RAGEL_MO_GT = 10,
    RAGEL_MO_GTE = 11,
    RAGEL_MO_IS = 12,
    RAGEL_MO_LIKE = 13,
    RAGEL_MO_IN = 14,
    RAGEL_MO_BETWEEN = 15,
    RAGEL_MO_AND = 16,
    RAGEL_MO_OR = 17,
    RAGEL_MO_XOR = 18,
    RAGEL_MO_NOT = 19,
    RAGEL_MO_ASSIGN = 20,
    RAGEL_MO_COLON_KV = 21,
    RAGEL_MO_DOT = 22,
    RAGEL_MO_NAMESPACE = 23,
    RAGEL_MO_ARROW = 24,
    RAGEL_MO_PIPE = 25,
    RAGEL_MO_SEMI = 26,
    RAGEL_MO_COMMA = 27,
    RAGEL_MO_BIT_AND = 28,
    RAGEL_MO_BIT_SHIFT = 29
};

enum {
    RAGEL_MC_NONE = 0,
    RAGEL_MC_NUMERIC_CMP = 1,
    RAGEL_MC_BINARY_CMP = 2,
    RAGEL_MC_ARITH_EXPR = 3,
    RAGEL_MC_ASSIGN_EXPR = 4,
    RAGEL_MC_FUNC_CALL = 5,
    RAGEL_MC_GROUP_EXPR = 6,
    RAGEL_MC_MEMBER_ACCESS = 7,
    RAGEL_MC_LOGICAL_EXPR = 8,
    RAGEL_MC_PREDICATE_FRAG = 9,
    RAGEL_MC_KV_PAIR = 10,
    RAGEL_MC_ELEMENT_START = 11,
    RAGEL_MC_CLOSED_ELEMENT = 12,
    RAGEL_MC_PIPELINE = 13,
    RAGEL_MC_SUBSHELL_TMPL = 14,
    RAGEL_MC_PATH_SEQ = 15,
    RAGEL_MC_CLAUSE = 16
};

enum {
    RAGEL_MT_UNKNOWN = 0,
    RAGEL_MT_TRUE = 1,
    RAGEL_MT_FALSE = 2,
    RAGEL_MT_NULL = 3,
    RAGEL_MT_OVERFLOW = 4
};

enum {
    RAGEL_MS_COMPLETE            = 1u << 0,
    RAGEL_MS_PARTIAL             = 1u << 1,
    RAGEL_MS_AMBIGUOUS           = 1u << 2,
    RAGEL_MS_OVERFLOW_BYTES      = 1u << 3,
    RAGEL_MS_OVERFLOW_ATOMS      = 1u << 4,
    RAGEL_MS_OVERFLOW_COMPOSITES = 1u << 5,
    RAGEL_MS_OVERFLOW_DEPTH      = 1u << 6,
    RAGEL_MS_INVALID_ENCODING    = 1u << 9,
    RAGEL_MS_TRUNCATED           = 1u << 10
};

enum {
    RAGEL_MX_URL_PERCENT    = 1u << 0,
    RAGEL_MX_FORM_PLUS      = 1u << 1,
    RAGEL_MX_JSON_ESCAPE    = 1u << 2,
    RAGEL_MX_HTML_ENTITY    = 1u << 3,
    RAGEL_MX_UNICODE_COMPAT = 1u << 4,
    RAGEL_MX_CONTROL        = 1u << 5
};

enum {
    RAGEL_MP_DOUBLE_DOT_SLASH  = 1u << 0,
    RAGEL_MP_SEMI_DASH_COMMENT = 1u << 1,
    RAGEL_MP_JWT_EYJ           = 1u << 2,
    RAGEL_MP_PERCENT_25        = 1u << 3,
    RAGEL_MP_PERCENT_00        = 1u << 4,
    RAGEL_MP_DOLLAR_BRACE      = 1u << 5,
    RAGEL_MP_DOUBLE_BRACE      = 1u << 6,
    RAGEL_MP_TAG_OPEN          = 1u << 7,
    RAGEL_MP_PROTO_SLASH       = 1u << 8,
    RAGEL_MP_DUNDER            = 1u << 9,
    RAGEL_MP_COMMENT_OPEN      = 1u << 10,
    RAGEL_MP_ARROW_OR_ASSIGN   = 1u << 11,
    RAGEL_MP_QUOTE_ADJ_OP      = 1u << 12,
    RAGEL_MP_BRACKET_PAIR      = 1u << 13,
    RAGEL_MP_BRACE_PAIR        = 1u << 14,
    RAGEL_MP_PAREN_PAIR        = 1u << 15
};

enum {
    RAGEL_MB_WHITESPACE     = 1u << 0,
    RAGEL_MB_WHITESPACE_RUN = 1u << 1,
    RAGEL_MB_LINE_BREAK     = 1u << 2,
    RAGEL_MB_COMMENT_CAND   = 1u << 3,
    RAGEL_MB_STRING         = 1u << 4,
    RAGEL_MB_QUOTE          = 1u << 5,
    RAGEL_MB_INTRA_WORD     = 1u << 6,
    RAGEL_MB_NUM_IDENT      = 1u << 7,
    RAGEL_MB_OPERATOR       = 1u << 8,
    RAGEL_MB_BRACKET        = 1u << 9,
    RAGEL_MB_TAG            = 1u << 10,
    RAGEL_MB_CONTROL_CHAR   = 1u << 11,
    RAGEL_MB_UNICODE_SEP    = 1u << 12,
    RAGEL_MB_ENC_ESCAPE     = 1u << 13,
    RAGEL_MB_DECODE_DELTA   = 1u << 14,
    RAGEL_MB_TYPE_CHANGE    = 1u << 15,
    RAGEL_MB_PARAMETER      = 1u << 16,
    RAGEL_MB_HTTP_FIELD     = 1u << 17,
    RAGEL_MB_JSON_CONTAINER = 1u << 18,
    RAGEL_MB_DOC_REGION     = 1u << 19,
    RAGEL_MB_EOF            = 1u << 21,
    RAGEL_MB_TRUNCATION     = 1u << 22,
    RAGEL_MB_UNPARSEABLE    = 1u << 23
};

#define RAGEL_MORPH_MAX_STACK 16
#define RAGEL_MORPH_MAX_BYTES (1 << 20)
#define RAGEL_MORPH_MAX_ATOMS 65536u
#define RAGEL_MORPH_MAX_COMPS 32768u
#define RAGEL_MORPH_MAX_RULES 256u
#define RAGEL_MORPH_MAX_CLASSES 64u
#define RAGEL_MORPH_MAX_WORDS 16u
#define RAGEL_MF_EOF 15u

enum {
    RAGEL_MAE_FIRST      = 1u << 0,
    RAGEL_MAE_RAW_ZERO   = 1u << 1,
    RAGEL_MAE_AT_SOL     = 1u << 2,
    RAGEL_MAE_ADJACENT   = 1u << 3,
    RAGEL_MAE_CALLEE     = 1u << 4,
    RAGEL_MAE_PURE_ALPHA = 1u << 5,
    RAGEL_MAE_CLOSED_STR = 1u << 6,
    RAGEL_MAE_HAS_ESCAPE = 1u << 7
};

enum {
    RAGEL_ML_NONE       = 0,
    RAGEL_ML_GAP        = 1,
    RAGEL_ML_REPEAT     = 2,
    RAGEL_ML_GAP_REPEAT = 3
};

enum {
    RAGEL_MLB_NONE           = 0,
    RAGEL_MLB_SAME_SYM_HASH  = 1,
    RAGEL_MLB_DIFF_SYM_HASH  = 2,
    RAGEL_MLB_MAG_EQ         = 3,
    RAGEL_MLB_MAG_NEQ        = 4,
    RAGEL_MLB_PREV_CH_EQ     = 5,
    RAGEL_MLB_PREV_VOCAB_EQ  = 6,
    RAGEL_MLB_PREV_CLASS_BIT = 7
};

// Exact 32-byte open-addressed vocabulary entry matching Go morphVocabEntry.
typedef struct {
    uint64_t sym_hash;
    uint64_t pack8;
    uint64_t class_mask;
    uint16_t vocab_id;
    uint16_t word_len;
    uint32_t pad;
} ragel_c_morph_vocab_entry;

// Exact 64-byte Glushkov reactive step matching Go compiledMorphStep.
typedef struct {
    uint64_t next_mask;
    uint64_t req_class_mask;
    uint64_t forbid_class_mask;
    uint32_t req_bound_any;
    uint32_t forbid_bound;
    uint32_t gap_forbid_bound;
    uint16_t fam_mask;
    uint16_t req_vocab_id;
    uint16_t min_len;
    uint16_t max_len;
    uint16_t gap_forbid_fam;
    uint16_t lb_arg;
    uint8_t  rule_id;
    uint8_t  accept_here;
    uint8_t  req_op;
    uint8_t  req_ch;
    uint8_t  ch_fold_mask;
    uint8_t  req_flags;
    uint8_t  forbid_flags;
    uint8_t  loop_mode;
    uint8_t  gap_forbid_ch;
    uint8_t  lb_offset;
    uint8_t  lb_op;
    uint8_t  tracks_mask;
} ragel_c_morph_step;

// Exact 16-byte CSR starter mask matching Go morphStartMask.
typedef struct {
    uint64_t mask;
    uint32_t word_idx;
    uint32_t pad;
} ragel_c_morph_start_mask;

typedef struct {
    uint32_t num_rules;
    uint32_t num_words;
    uint32_t vocab_mask;
    uint16_t vocab_max_len;
    uint8_t  max_lb_offset;
    uint8_t  pad;
    uint16_t start_first_words;
    uint16_t fam_start_words[16];
    uint32_t vocab_start_len;
    uint32_t start_pool_len;
    ragel_c_morph_vocab_entry *vocab_tab;
    ragel_c_morph_step        *steps;
    uint32_t                  *vocab_start_lo;
    uint32_t                  *vocab_start_hi;
    ragel_c_morph_start_mask  *start_pool;
    uint64_t start_first[RAGEL_MORPH_MAX_WORDS];
    uint64_t start_any[RAGEL_MORPH_MAX_WORDS];
    uint32_t class_start_lo[RAGEL_MORPH_MAX_CLASSES];
    uint32_t class_start_hi[RAGEL_MORPH_MAX_CLASSES];
    uint32_t ch_start_lo[128];
    uint32_t ch_start_hi[128];
    uint64_t fam_start[16][RAGEL_MORPH_MAX_WORDS];
} ragel_c_morph_prog;

typedef struct {
    uint64_t sym_hash;
    uint64_t class_mask;
    uint32_t pre_bound;
    uint16_t vocab_id;
    uint16_t tok_len;
    uint8_t  fam;
    uint8_t  op;
    uint8_t  ch;
    uint8_t  flags;
} ragel_c_morph_atom_evt;

typedef struct {
    ragel_c_morph_atom_evt ring[16];
    uint64_t state[RAGEL_MORPH_MAX_WORDS];
    uint64_t hits[4];
    uint32_t atom_idx;
    uint16_t active_words;
    uint8_t  track_bit;
} ragel_c_morph_runner;

static inline uint16_t ragel_morph_clamp_u16(uint32_t v) {
    return (v > 0xffffu) ? 0xffffu : (uint16_t)v;
}

static inline uint8_t ragel_morph_atom_base_flags(uint32_t tok_start, uint32_t prev_end, uint32_t pend_bound, uint32_t atom_idx) {
    uint8_t f = (tok_start == 0) ? RAGEL_MAE_RAW_ZERO : 0;
    if (atom_idx > 0 && tok_start == prev_end && pend_bound == 0) f |= RAGEL_MAE_ADJACENT;
    return f;
}

static inline uint16_t ragel_morph_lookup_vocab(
    const ragel_c_morph_prog *mp, uint64_t sym_hash, uint64_t pack8, uint32_t wlen, uint64_t *class_out
) {
    *class_out = 0;
    if (mp == NULL || mp->vocab_tab == NULL || mp->vocab_mask == 0 || wlen == 0 || wlen > mp->vocab_max_len) {
        return 0;
    }
    if (sym_hash == 0) sym_hash = 1;
    uint16_t wl = (uint16_t)wlen;
    uint32_t slot = (uint32_t)((sym_hash ^ (sym_hash >> 32)) & mp->vocab_mask);
    for (;;) {
        const ragel_c_morph_vocab_entry *ve = &mp->vocab_tab[slot];
        if (ve->sym_hash == 0) return 0;
        if (ve->sym_hash == sym_hash && ve->word_len == wl && ve->pack8 == pack8) {
            *class_out = ve->class_mask;
            return ve->vocab_id;
        }
        slot = (slot + 1u) & mp->vocab_mask;
    }
}

static inline int ragel_morph_match_step(
    const ragel_c_morph_step *st, const ragel_c_morph_atom_evt *evt,
    const ragel_c_morph_atom_evt *ring, uint32_t atom_idx, uint8_t track_bit
) {
    if (!(st->tracks_mask & track_bit)) return 0;
    if (!(st->fam_mask & (uint16_t)(1u << evt->fam))) return 0;
    if (st->req_vocab_id != 0 && evt->vocab_id != st->req_vocab_id) return 0;
    if (st->req_class_mask != 0 && !(evt->class_mask & st->req_class_mask)) return 0;
    if (st->forbid_class_mask != 0 && (evt->class_mask & st->forbid_class_mask)) return 0;
    if (st->req_op != 0 && evt->op != st->req_op) return 0;
    if (st->req_ch != 0 && (uint8_t)(evt->ch | st->ch_fold_mask) != st->req_ch) return 0;
    if ((evt->flags & st->req_flags) != st->req_flags) return 0;
    if ((evt->flags & st->forbid_flags) != 0) return 0;
    if (st->req_bound_any != 0 && !(evt->pre_bound & st->req_bound_any)) return 0;
    if (st->forbid_bound != 0 && (evt->pre_bound & st->forbid_bound)) return 0;
    if (st->min_len != 0 && evt->tok_len < st->min_len) return 0;
    if (st->max_len != 0 && evt->tok_len > st->max_len) return 0;
    if (st->lb_offset != 0) {
        if (atom_idx < st->lb_offset) return 0;
        const ragel_c_morph_atom_evt *prev = &ring[(atom_idx - st->lb_offset) & 15u];
        switch (st->lb_op) {
            case RAGEL_MLB_SAME_SYM_HASH:
                if (evt->sym_hash == 0 || prev->sym_hash != evt->sym_hash) return 0;
                break;
            case RAGEL_MLB_DIFF_SYM_HASH:
                if (prev->sym_hash == evt->sym_hash) return 0;
                break;
            case RAGEL_MLB_MAG_EQ:
                if (prev->fam != RAGEL_MF_NUMERIC || evt->fam != RAGEL_MF_NUMERIC || prev->sym_hash != evt->sym_hash) return 0;
                break;
            case RAGEL_MLB_MAG_NEQ:
                if (prev->fam != RAGEL_MF_NUMERIC || evt->fam != RAGEL_MF_NUMERIC || prev->sym_hash == evt->sym_hash) return 0;
                break;
            case RAGEL_MLB_PREV_CH_EQ:
                if (prev->ch != (uint8_t)st->lb_arg) return 0;
                break;
            case RAGEL_MLB_PREV_VOCAB_EQ:
                if (prev->vocab_id != st->lb_arg) return 0;
                break;
            case RAGEL_MLB_PREV_CLASS_BIT:
                if (st->lb_arg >= 64u || !(prev->class_mask & (UINT64_C(1) << st->lb_arg))) return 0;
                break;
            default:
                break;
        }
    }
    return 1;
}

static inline void ragel_morph_reactive_push(
    const ragel_c_morph_prog *mp, ragel_c_morph_runner *run, ragel_c_morph_atom_evt evt
) {
    uint32_t idx = run->atom_idx;
    uint32_t fam = evt.fam & 15u;

    // Ultra-fast O(1) idle skip on non-starting tokens (99% of benign text/headers).
    if (run->active_words == 0 &&
        (idx != 0 || mp->start_first_words == 0) &&
        mp->fam_start_words[fam] == 0 &&
        (fam == RAGEL_MF_EOF ||
         ((evt.vocab_id == 0 || evt.vocab_id >= mp->vocab_start_len ||
           mp->vocab_start_lo[evt.vocab_id] == mp->vocab_start_hi[evt.vocab_id]) &&
          evt.class_mask == 0 &&
          (evt.ch >= 128u || mp->ch_start_lo[evt.ch] == mp->ch_start_hi[evt.ch])))) {
        if (fam != RAGEL_MF_EOF) {
            if (mp->max_lb_offset != 0) {
                if (idx == 0) evt.flags |= RAGEL_MAE_FIRST | RAGEL_MAE_AT_SOL;
                else if (evt.pre_bound & RAGEL_MB_LINE_BREAK) evt.flags |= RAGEL_MAE_AT_SOL;
                run->ring[idx & 15u] = evt;
            }
            run->atom_idx = idx + 1u;
        }
        return;
    }

    if (idx == 0 && fam != RAGEL_MF_EOF) {
        evt.flags |= RAGEL_MAE_FIRST | RAGEL_MAE_AT_SOL;
    } else if (evt.pre_bound & RAGEL_MB_LINE_BREAK) {
        evt.flags |= RAGEL_MAE_AT_SOL;
    }

    uint64_t spawn[RAGEL_MORPH_MAX_WORDS];
    uint32_t spawn_words = 0;

    #define RAGEL_MORPH_ADD_SPAWN(W_IDX, MASK_VAL) do { \
        uint32_t _w = (uint32_t)(W_IDX); \
        uint32_t _wb = 1u << _w; \
        if (spawn_words & _wb) { \
            spawn[_w] |= (MASK_VAL); \
        } else { \
            spawn[_w] = (MASK_VAL); \
            spawn_words |= _wb; \
        } \
    } while (0)

    if (idx == 0 && mp->start_first_words != 0) {
        for (uint32_t fw = mp->start_first_words; fw != 0; fw &= fw - 1u) {
            unsigned w = (unsigned)__builtin_ctz(fw);
            RAGEL_MORPH_ADD_SPAWN(w, mp->start_first[w]);
        }
    }
    if (fam != RAGEL_MF_EOF) {
        for (uint32_t fw = mp->fam_start_words[fam]; fw != 0; fw &= fw - 1u) {
            unsigned w = (unsigned)__builtin_ctz(fw);
            RAGEL_MORPH_ADD_SPAWN(w, mp->start_any[w] | mp->fam_start[fam][w]);
        }
        if (evt.vocab_id != 0 && evt.vocab_id < mp->vocab_start_len) {
            for (uint32_t k = mp->vocab_start_lo[evt.vocab_id]; k < mp->vocab_start_hi[evt.vocab_id]; k++) {
                ragel_c_morph_start_mask e = mp->start_pool[k];
                RAGEL_MORPH_ADD_SPAWN(e.word_idx, e.mask);
            }
        }
        uint64_t cm = evt.class_mask;
        while (cm) {
            unsigned cid = (unsigned)__builtin_ctzll(cm);
            cm &= cm - 1;
            for (uint32_t k = mp->class_start_lo[cid]; k < mp->class_start_hi[cid]; k++) {
                ragel_c_morph_start_mask e = mp->start_pool[k];
                RAGEL_MORPH_ADD_SPAWN(e.word_idx, e.mask);
            }
        }
        if (evt.ch < 128u) {
            for (uint32_t k = mp->ch_start_lo[evt.ch]; k < mp->ch_start_hi[evt.ch]; k++) {
                ragel_c_morph_start_mask e = mp->start_pool[k];
                RAGEL_MORPH_ADD_SPAWN(e.word_idx, e.mask);
            }
        }
    } else {
        for (uint32_t fw = mp->fam_start_words[RAGEL_MF_EOF]; fw != 0; fw &= fw - 1u) {
            unsigned w = (unsigned)__builtin_ctz(fw);
            RAGEL_MORPH_ADD_SPAWN(w, mp->fam_start[RAGEL_MF_EOF][w]);
        }
    }
    #undef RAGEL_MORPH_ADD_SPAWN

    uint32_t work_words = (uint32_t)run->active_words | spawn_words;
    if (work_words) {
        uint16_t next_words = 0;
        for (uint32_t wm = work_words; wm != 0; wm &= wm - 1u) {
            unsigned w = (unsigned)__builtin_ctz(wm);
            uint64_t prev_bits = (run->active_words & (1u << w)) ? run->state[w] : 0;
            uint64_t sp_bits = (spawn_words & (1u << w)) ? spawn[w] : 0;
            uint64_t all_bits = prev_bits | sp_bits;
            uint32_t w_base = w << 6;
            uint64_t out_word = 0;
            for (uint64_t bm = all_bits; bm != 0; bm &= bm - 1) {
                unsigned b = (unsigned)__builtin_ctzll(bm);
                uint64_t bit = UINT64_C(1) << b;
                const ragel_c_morph_step *st = &mp->steps[w_base + b];
                if (ragel_morph_match_step(st, &evt, run->ring, idx, run->track_bit)) {
                    if (st->accept_here) {
                        uint8_t rid = st->rule_id;
                        run->hits[rid >> 6] |= UINT64_C(1) << (rid & 63u);
                    }
                    out_word |= st->next_mask;
                }
                if ((prev_bits & bit) && (st->loop_mode == RAGEL_ML_GAP || st->loop_mode == RAGEL_ML_GAP_REPEAT) &&
                    fam != RAGEL_MF_EOF &&
                    (st->tracks_mask & run->track_bit) &&
                    !(evt.pre_bound & st->gap_forbid_bound) &&
                    !(st->gap_forbid_fam & (uint16_t)(1u << fam)) &&
                    (st->gap_forbid_ch == 0 || evt.ch != st->gap_forbid_ch)) {
                    out_word |= bit;
                }
            }
            run->state[w] = out_word;
            if (out_word) {
                next_words |= (uint16_t)(1u << w);
            }
        }
        run->active_words = next_words;
    }

    if (fam != RAGEL_MF_EOF) {
        if (mp->max_lb_offset != 0) {
            run->ring[idx & 15u] = evt;
        }
        run->atom_idx = idx + 1u;
    }
}

// Exact 160-byte pointer-free summary ABI matching Go ragel.MorphemeSummary.
typedef struct {
    uint64_t raw_hits[4];
    uint64_t norm_hits[4];
    uint64_t hits[4];
    uint32_t bound_mask;
    uint32_t comp_mask;
    uint32_t frag_mask;
    uint32_t pair_flags;
    uint32_t total_atoms;
    uint32_t total_bounds;
    uint32_t total_comps;
    uint32_t low_conf_bounds;
    uint32_t island_start;
    uint32_t island_end;
    uint16_t atom_fam_mask;
    uint16_t script_mask;
    uint16_t transform_mask;
    uint16_t status;
    uint16_t island_count;
    uint16_t fence_count;
    uint16_t eq_count;
    uint16_t dot_count;
    uint8_t  truth_mask;
    uint8_t  max_stack_depth;
    uint8_t  max_bracket_depth;
    uint8_t  open_quotes;
    uint8_t  island_comp;
    uint8_t  island_op;
    uint8_t  island_truth;
    uint8_t  island_view;
} ragel_c_morpheme_summary;

enum {
    RAGEL_MN_OPERAND = 0,
    RAGEL_MN_OPERATOR = 1,
    RAGEL_MN_OPEN_DELIM = 2
};

enum {
    RAGEL_MV_UNKNOWN = 0,
    RAGEL_MV_NUMBER = 1,
    RAGEL_MV_IDENT = 2,
    RAGEL_MV_STRING = 3,
    RAGEL_MV_BOOL = 4,
    RAGEL_MV_NULL = 5
};

typedef struct {
    uint64_t mag_key;
    uint64_t sym_hash;
    uint32_t start;
    uint32_t end;
    uint8_t  item_kind;
    uint8_t  val_kind;
    uint8_t  comp_kind;
    uint8_t  op;
    uint8_t  prec;
    uint8_t  truth;
    uint8_t  delim;
    uint8_t  callee;
} ragel_c_morph_node;

// Order-preserving 64-bit magnitude key: positive decimals map above 1<<63
// ordered monotonically by (exponent, top 14 significant base-10 digits);
// zero maps to 1<<63; negative numbers invert via ~posKey.
static inline uint64_t ragel_morph_mag_key(int neg, int32_t sig_digits, uint64_t lead14) {
    if (sig_digits <= 0 || lead14 == 0) {
        return UINT64_C(1) << 63;
    }
    uint64_t exp_biased = (uint64_t)(sig_digits < 16383 ? sig_digits : 16383);
    uint64_t pos = (UINT64_C(1) << 63) | (exp_biased << 48) | (lead14 & UINT64_C(0xffffffffffff));
    return neg ? ~pos : pos;
}

static inline uint16_t ragel_morph_script(uint32_t r) {
    if (r < 0x80) {
        return ((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) ? (1u << 0) : 0;
    }
    if ((r >= 0x00C0 && r <= 0x024F) || (r >= 0x1E00 && r <= 0x1EFF)) return 1u << 1;
    if ((r >= 0x4E00 && r <= 0x9FFF) || (r >= 0x3400 && r <= 0x4DBF) ||
        (r >= 0xF900 && r <= 0xFAFF) || (r >= 0x20000 && r <= 0x2EBE0)) return 1u << 2;
    if ((r >= 0x3040 && r <= 0x30FF) || (r >= 0xAC00 && r <= 0xD7AF) || (r >= 0x1100 && r <= 0x11FF)) return 1u << 3;
    if (r >= 0x0400 && r <= 0x052F) return 1u << 4;
    if (r >= 0x0370 && r <= 0x03FF) return 1u << 5;
    if (r >= 0x0590 && r <= 0x06FF) return 1u << 6;
    if ((r >= 0xFF01 && r <= 0xFF60) || (r >= 0xFFE0 && r <= 0xFFE6) || (r >= 0xFE50 && r <= 0xFE6B)) return 1u << 7;
    if (r >= 0x1D400 && r <= 0x1D7FF) return 1u << 8;
    return 1u << 9;
}

// Returns: 0 = non-folded non-ASCII rune, >0 = folded ASCII byte (1..127), 0xff = zero-width/control elided.
static inline uint8_t ragel_morph_fold_rune(uint32_t r, uint32_t *bound_out, uint16_t *xf_out) {
    if (r >= 0x80 && r <= 0x9F) {
        *bound_out |= RAGEL_MB_CONTROL_CHAR;
        *xf_out |= RAGEL_MX_CONTROL;
        if (r == 0x85) {
            *bound_out |= RAGEL_MB_LINE_BREAK;
            *xf_out |= RAGEL_MX_UNICODE_COMPAT;
            return '\n';
        }
        return 0xff;
    }
    if (r == 0x00AD || (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) ||
        (r >= 0x2060 && r <= 0x2069) || r == 0xFEFF || (r >= 0xE0000 && r <= 0xE007F)) {
        *bound_out |= RAGEL_MB_CONTROL_CHAR;
        *xf_out |= RAGEL_MX_CONTROL | RAGEL_MX_UNICODE_COMPAT;
        return 0xff;
    }
    if (r == 0x00A0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A) ||
        r == 0x202F || r == 0x205F || r == 0x3000) {
        *bound_out |= RAGEL_MB_UNICODE_SEP | RAGEL_MB_WHITESPACE;
        *xf_out |= RAGEL_MX_UNICODE_COMPAT;
        return ' ';
    }
    if (r == 0x2028 || r == 0x2029) {
        *bound_out |= RAGEL_MB_UNICODE_SEP | RAGEL_MB_LINE_BREAK;
        *xf_out |= RAGEL_MX_UNICODE_COMPAT;
        return '\n';
    }
    if (r >= 0xFF01 && r <= 0xFF5E) {
        *xf_out |= RAGEL_MX_UNICODE_COMPAT;
        return (uint8_t)(r - 0xFEE0u);
    }
    if (r >= 0xFE50 && r <= 0xFE6B) {
        uint8_t m = ragel_morph_small_fold[r - 0xFE50u];
        if (m != 0) {
            *xf_out |= RAGEL_MX_UNICODE_COMPAT;
            return m;
        }
    }
    if (r >= 0x1D400 && r <= 0x1D6A3) {
        uint32_t off = (r - 0x1D400u) % 52u;
        *xf_out |= RAGEL_MX_UNICODE_COMPAT;
        return (uint8_t)(off < 26u ? ('A' + off) : ('a' + off - 26u));
    }
    if (r >= 0x1D7CE && r <= 0x1D7FF) {
        *xf_out |= RAGEL_MX_UNICODE_COMPAT;
        return (uint8_t)('0' + ((r - 0x1D7CEu) % 10u));
    }
    if (r >= 0x2460 && r <= 0x2468) { *xf_out |= RAGEL_MX_UNICODE_COMPAT; return (uint8_t)('1' + (r - 0x2460u)); }
    if (r == 0x24EA) { *xf_out |= RAGEL_MX_UNICODE_COMPAT; return '0'; }
    if (r >= 0x24B6 && r <= 0x24CF) { *xf_out |= RAGEL_MX_UNICODE_COMPAT; return (uint8_t)('A' + (r - 0x24B6u)); }
    if (r >= 0x24D0 && r <= 0x24E9) { *xf_out |= RAGEL_MX_UNICODE_COMPAT; return (uint8_t)('a' + (r - 0x24D0u)); }
    if (r == 0x017F) { *xf_out |= RAGEL_MX_UNICODE_COMPAT; return 's'; }
    if (r == 0x212A) { *xf_out |= RAGEL_MX_UNICODE_COMPAT; return 'K'; }
    if (r == 0x210E) { *xf_out |= RAGEL_MX_UNICODE_COMPAT; return 'h'; }
    return 0;
}

static inline uint8_t ragel_morph_eval_cmp(const ragel_c_morph_node *lhs, uint8_t op, const ragel_c_morph_node *rhs) {
    if (lhs->val_kind == RAGEL_MV_NUMBER && rhs->val_kind == RAGEL_MV_NUMBER) {
        if (lhs->mag_key == 0 || rhs->mag_key == 0) return RAGEL_MT_UNKNOWN;
        int cmp = (lhs->mag_key < rhs->mag_key) ? -1 : ((lhs->mag_key > rhs->mag_key) ? 1 : 0);
        int ok = 0;
        switch (op) {
            case RAGEL_MO_EQ:  ok = (cmp == 0); break;
            case RAGEL_MO_NEQ: ok = (cmp != 0); break;
            case RAGEL_MO_LT:  ok = (cmp < 0);  break;
            case RAGEL_MO_LTE: ok = (cmp <= 0); break;
            case RAGEL_MO_GT:  ok = (cmp > 0);  break;
            case RAGEL_MO_GTE: ok = (cmp >= 0); break;
            default: return RAGEL_MT_UNKNOWN;
        }
        return ok ? RAGEL_MT_TRUE : RAGEL_MT_FALSE;
    }
    if (lhs->val_kind == rhs->val_kind && (lhs->val_kind == RAGEL_MV_IDENT || lhs->val_kind == RAGEL_MV_STRING) &&
        lhs->sym_hash != 0 && lhs->sym_hash == rhs->sym_hash) {
        if (op == RAGEL_MO_EQ) return RAGEL_MT_TRUE;
        if (op == RAGEL_MO_NEQ) return RAGEL_MT_FALSE;
    }
    return RAGEL_MT_UNKNOWN;
}

static inline void ragel_morph_record_comp(
    ragel_c_morpheme_summary *sum, uint8_t view, uint8_t comp, uint8_t op,
    uint8_t truth, uint8_t depth, uint32_t start, uint32_t end
) {
    if (sum->total_comps >= RAGEL_MORPH_MAX_COMPS) {
        sum->status |= RAGEL_MS_OVERFLOW_COMPOSITES | RAGEL_MS_PARTIAL;
        return;
    }
    sum->total_comps++;
    sum->comp_mask |= (1u << comp);
    sum->truth_mask |= (uint8_t)(1u << truth);
    sum->frag_mask |= (1u << 1); // FragCompleteExpression
    if (comp == RAGEL_MC_NUMERIC_CMP || comp == RAGEL_MC_BINARY_CMP || comp == RAGEL_MC_LOGICAL_EXPR) {
        sum->comp_mask |= (1u << RAGEL_MC_PREDICATE_FRAG);
    }
    // Salience priority for TopIsland: predicate/logical/call/clause > comparison > member/assign/arith.
    int cur_pri = (sum->island_comp == RAGEL_MC_LOGICAL_EXPR || sum->island_comp == RAGEL_MC_FUNC_CALL || sum->island_comp == RAGEL_MC_CLAUSE) ? 3 :
                  ((sum->island_comp == RAGEL_MC_NUMERIC_CMP || sum->island_comp == RAGEL_MC_BINARY_CMP || sum->island_comp == RAGEL_MC_PIPELINE) ? 2 :
                   (sum->island_comp != 0 ? 1 : 0));
    int new_pri = (comp == RAGEL_MC_LOGICAL_EXPR || comp == RAGEL_MC_FUNC_CALL || comp == RAGEL_MC_CLAUSE) ? 3 :
                  ((comp == RAGEL_MC_NUMERIC_CMP || comp == RAGEL_MC_BINARY_CMP || comp == RAGEL_MC_PIPELINE) ? 2 : 1);
    sum->island_count = (sum->island_count < 0xffffu) ? (uint16_t)(sum->island_count + 1u) : 0xffffu;
    if (new_pri > cur_pri || (new_pri == cur_pri && (end - start) > (sum->island_end - sum->island_start))) {
        sum->island_comp = comp;
        sum->island_op = op;
        sum->island_truth = truth;
        sum->island_view = view;
        sum->island_start = start;
        sum->island_end = end;
    }
    (void)depth;
}

static inline void ragel_morph_reduce_above(
    ragel_c_morpheme_summary *sum, uint8_t view,
    ragel_c_morph_node *stack, uint8_t *depth_ptr, uint8_t min_prec
) {
    uint8_t d = *depth_ptr;
    while (d >= 3) {
        ragel_c_morph_node *rhs = &stack[d - 1];
        ragel_c_morph_node *opn = &stack[d - 2];
        ragel_c_morph_node *lhs = &stack[d - 3];
        if (rhs->item_kind != RAGEL_MN_OPERAND || opn->item_kind != RAGEL_MN_OPERATOR ||
            lhs->item_kind != RAGEL_MN_OPERAND || opn->prec < min_prec) {
            break;
        }
        uint8_t ck = RAGEL_MC_ARITH_EXPR;
        uint8_t truth = RAGEL_MT_UNKNOWN;
        switch (opn->op) {
            case RAGEL_MO_DOT:
            case RAGEL_MO_NAMESPACE:
            case RAGEL_MO_ARROW:
                ck = RAGEL_MC_MEMBER_ACCESS;
                break;
            case RAGEL_MO_EQ: case RAGEL_MO_NEQ: case RAGEL_MO_LT:
            case RAGEL_MO_LTE: case RAGEL_MO_GT: case RAGEL_MO_GTE:
            case RAGEL_MO_IS: case RAGEL_MO_LIKE: case RAGEL_MO_IN: case RAGEL_MO_BETWEEN:
                ck = (lhs->val_kind == RAGEL_MV_NUMBER && rhs->val_kind == RAGEL_MV_NUMBER)
                     ? RAGEL_MC_NUMERIC_CMP : RAGEL_MC_BINARY_CMP;
                truth = ragel_morph_eval_cmp(lhs, opn->op, rhs);
                break;
            case RAGEL_MO_AND:
                ck = RAGEL_MC_LOGICAL_EXPR;
                if (lhs->truth == RAGEL_MT_FALSE || rhs->truth == RAGEL_MT_FALSE) truth = RAGEL_MT_FALSE;
                else if (lhs->truth == RAGEL_MT_TRUE && rhs->truth == RAGEL_MT_TRUE) truth = RAGEL_MT_TRUE;
                break;
            case RAGEL_MO_OR:
                ck = RAGEL_MC_LOGICAL_EXPR;
                if (lhs->truth == RAGEL_MT_TRUE || rhs->truth == RAGEL_MT_TRUE) truth = RAGEL_MT_TRUE;
                else if (lhs->truth == RAGEL_MT_FALSE && rhs->truth == RAGEL_MT_FALSE) truth = RAGEL_MT_FALSE;
                break;
            case RAGEL_MO_XOR:
                ck = RAGEL_MC_LOGICAL_EXPR;
                break;
            case RAGEL_MO_ASSIGN:
                ck = RAGEL_MC_ASSIGN_EXPR;
                break;
            case RAGEL_MO_COLON_KV:
                ck = RAGEL_MC_KV_PAIR;
                break;
            case RAGEL_MO_PIPE:
                ck = RAGEL_MC_PIPELINE;
                break;
            default:
                ck = RAGEL_MC_ARITH_EXPR;
                break;
        }
        lhs->comp_kind = ck;
        lhs->op = opn->op;
        lhs->truth = truth;
        lhs->end = rhs->end;
        lhs->val_kind = (ck == RAGEL_MC_ARITH_EXPR && lhs->val_kind == RAGEL_MV_NUMBER && rhs->val_kind == RAGEL_MV_NUMBER)
                        ? RAGEL_MV_NUMBER : RAGEL_MV_UNKNOWN;
        lhs->mag_key = 0;
        lhs->sym_hash = 0;
        d -= 2;
        ragel_morph_record_comp(sum, view, ck, opn->op, truth, d, lhs->start, lhs->end);
    }
    *depth_ptr = d;
}

static inline void ragel_morph_push_node(
    ragel_c_morpheme_summary *sum,
    ragel_c_morph_node *stack, uint8_t *depth_ptr, ragel_c_morph_node node
) {
    uint8_t d = *depth_ptr;
    if (d >= RAGEL_MORPH_MAX_STACK) {
        sum->status |= RAGEL_MS_OVERFLOW_DEPTH | RAGEL_MS_PARTIAL;
        if (sum->max_stack_depth <= RAGEL_MORPH_MAX_STACK) {
            sum->max_stack_depth = RAGEL_MORPH_MAX_STACK + 1;
        }
        return;
    }
    stack[d++] = node;
    if (d > sum->max_stack_depth) {
        sum->max_stack_depth = d;
    }
    *depth_ptr = d;
}

static inline uint8_t ragel_morph_keyword_op(uint64_t folded_hash, uint32_t len, uint8_t *clause_out) {
    *clause_out = 0;
    if (len < 2 || len > 7) return RAGEL_MO_NONE;
    // folded_hash packs up to 7 lowercase ASCII letters in 5-bit slots (1..26).
    switch (folded_hash) {
        case (15u << 5) | 18u: return RAGEL_MO_OR;                                            // "or"
        case (9u << 5) | 19u: return RAGEL_MO_IS;                                             // "is"
        case (9u << 5) | 14u: return RAGEL_MO_IN;                                             // "in"
        case (1u << 10) | (14u << 5) | 4u: return RAGEL_MO_AND;                               // "and"
        case (24u << 10) | (15u << 5) | 18u: return RAGEL_MO_XOR;                             // "xor"
        case (14u << 10) | (15u << 5) | 20u: return RAGEL_MO_NOT;                             // "not"
        case (12u << 15) | (9u << 10) | (11u << 5) | 5u: return RAGEL_MO_LIKE;                // "like"
        case (2u << 30) | (5u << 25) | (20u << 20) | (23u << 15) | (5u << 10) | (5u << 5) | 14u:
            return RAGEL_MO_BETWEEN;                                                          // "between"
        case (19u << 25) | (5u << 20) | (12u << 15) | (5u << 10) | (3u << 5) | 20u:           // "select"
        case (21u << 20) | (14u << 15) | (9u << 10) | (15u << 5) | 14u:                       // "union"
        case (23u << 20) | (8u << 15) | (5u << 10) | (18u << 5) | 5u:                         // "where"
        case (6u << 15) | (18u << 10) | (15u << 5) | 13u:                                     // "from"
            *clause_out = 1;
            return RAGEL_MO_NONE;
        default:
            return RAGEL_MO_NONE;
    }
}

static inline uint8_t ragel_morph_peek_ascii_or_fold(
    const uint8_t *data, int32_t n, int32_t pos, int32_t *out_w,
    uint16_t *out_sc, uint32_t *out_fb, uint16_t *out_xf
) {
    *out_sc = 0;
    *out_fb = 0;
    *out_xf = 0;
    if (pos >= n) { *out_w = 0; return 0; }
    uint8_t c = data[pos];
    if (c < 0x80) { *out_w = 1; *out_sc = 1u; return c; }
    uint32_t cp = 0;
    int32_t w = 0;
    if ((c & 0xE0u) == 0xC0u && c >= 0xC2u && pos + 1 < n && (data[pos + 1] & 0xC0u) == 0x80u) {
        cp = ((uint32_t)(c & 0x1Fu) << 6) | (uint32_t)(data[pos + 1] & 0x3Fu);
        w = 2;
    } else if ((c & 0xF0u) == 0xE0u && pos + 2 < n && (data[pos + 1] & 0xC0u) == 0x80u && (data[pos + 2] & 0xC0u) == 0x80u) {
        cp = ((uint32_t)(c & 0x0Fu) << 12) | ((uint32_t)(data[pos + 1] & 0x3Fu) << 6) | (uint32_t)(data[pos + 2] & 0x3Fu);
        if (cp >= 0x0800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) w = 3;
    } else if ((c & 0xF8u) == 0xF0u && c <= 0xF4u && pos + 3 < n &&
               (data[pos + 1] & 0xC0u) == 0x80u && (data[pos + 2] & 0xC0u) == 0x80u && (data[pos + 3] & 0xC0u) == 0x80u) {
        cp = ((uint32_t)(c & 0x07u) << 18) | ((uint32_t)(data[pos + 1] & 0x3Fu) << 12) |
             ((uint32_t)(data[pos + 2] & 0x3Fu) << 6) | (uint32_t)(data[pos + 3] & 0x3Fu);
        if (cp >= 0x10000u && cp <= 0x10FFFFu) w = 4;
    }
    if (w == 0) { *out_w = 0; return 0; }
    uint8_t fd = ragel_morph_fold_rune(cp, out_fb, out_xf);
    if (fd == 0 || fd == 0xff) { *out_w = 0; return 0; }
    *out_sc = ragel_morph_script(cp);
    *out_w = w;
    return fd;
}

static inline void ragel_morph_observe_pair_at(
    const uint8_t *data, int32_t n, int32_t idx,
    uint8_t *seen_open_mask, uint32_t *eq_cnt, uint32_t *dot_cnt, uint32_t *pair_flags
) {
    uint8_t b = data[idx];
    if (b >= 128u) return;
    const uint64_t m0 = (UINT64_C(1)<<'=') | (UINT64_C(1)<<'.') | (UINT64_C(1)<<';') |
                        (UINT64_C(1)<<'%') | (UINT64_C(1)<<'$') | (UINT64_C(1)<<'(') |
                        (UINT64_C(1)<<')') | (UINT64_C(1)<<'<') | (UINT64_C(1)<<'/') |
                        (UINT64_C(1)<<':') | (UINT64_C(1)<<'-');
    const uint64_t m1 = (UINT64_C(1)<<('e'-64)) | (UINT64_C(1)<<('{'-64)) | (UINT64_C(1)<<('}'-64)) |
                        (UINT64_C(1)<<('['-64)) | (UINT64_C(1)<<(']'-64)) | (UINT64_C(1)<<('\\'-64)) |
                        (UINT64_C(1)<<('_'-64));
    if (!(((b < 64u ? m0 : m1) >> (b & 63u)) & 1u)) return;
    switch (b) {
        case '=':
            (*eq_cnt)++;
            if (idx + 1 < n && data[idx + 1] == '>') *pair_flags |= RAGEL_MP_ARROW_OR_ASSIGN;
            break;
        case '.':
            (*dot_cnt)++;
            if (idx + 2 < n && data[idx + 1] == '.' && (data[idx + 2] == '/' || data[idx + 2] == '\\')) {
                *pair_flags |= RAGEL_MP_DOUBLE_DOT_SLASH;
            }
            break;
        case ';':
            if (idx + 2 < n && data[idx + 1] == '-' && data[idx + 2] == '-') {
                *pair_flags |= RAGEL_MP_SEMI_DASH_COMMENT;
            } else if (idx + 3 < n && data[idx + 1] == ' ' && data[idx + 2] == '-' && data[idx + 3] == '-') {
                *pair_flags |= RAGEL_MP_SEMI_DASH_COMMENT;
            }
            break;
        case 'e':
            if (idx + 2 < n && data[idx + 1] == 'y' && data[idx + 2] == 'J') {
                *pair_flags |= RAGEL_MP_JWT_EYJ;
            }
            break;
        case '%':
            if (idx + 2 < n) {
                if (data[idx + 1] == '2' && data[idx + 2] == '5') *pair_flags |= RAGEL_MP_PERCENT_25;
                else if (data[idx + 1] == '0' && data[idx + 2] == '0') *pair_flags |= RAGEL_MP_PERCENT_00;
            }
            break;
        case '$':
            if (idx + 1 < n && (data[idx + 1] == '{' || data[idx + 1] == '(')) *pair_flags |= RAGEL_MP_DOLLAR_BRACE;
            break;
        case '{':
            *seen_open_mask |= 4u;
            if (idx + 1 < n && (data[idx + 1] == '{' || data[idx + 1] == '%')) *pair_flags |= RAGEL_MP_DOUBLE_BRACE;
            break;
        case '}':
            if (*seen_open_mask & 4u) *pair_flags |= RAGEL_MP_BRACE_PAIR;
            break;
        case '[':
            *seen_open_mask |= 2u;
            break;
        case ']':
            if (*seen_open_mask & 2u) *pair_flags |= RAGEL_MP_BRACKET_PAIR;
            break;
        case '(':
            *seen_open_mask |= 1u;
            break;
        case ')':
            if (*seen_open_mask & 1u) *pair_flags |= RAGEL_MP_PAREN_PAIR;
            break;
        case '<':
            if (idx + 1 < n) {
                uint8_t nx = data[idx + 1];
                if (((nx | 32u) - 'a' < 26u) || nx == '/' || nx == '!' || nx == '?') *pair_flags |= RAGEL_MP_TAG_OPEN;
                if (nx == '%') *pair_flags |= RAGEL_MP_DOUBLE_BRACE;
                if (nx == '!' && idx + 3 < n && data[idx + 2] == '-' && data[idx + 3] == '-') *pair_flags |= RAGEL_MP_COMMENT_OPEN;
            }
            break;
        case '/':
        case '\\':
            if (idx + 1 < n && data[idx + 1] == b) *pair_flags |= RAGEL_MP_PROTO_SLASH;
            if (b == '/' && idx + 1 < n && data[idx + 1] == '*') *pair_flags |= RAGEL_MP_COMMENT_OPEN;
            break;
        case '_':
            if (idx + 1 < n && data[idx + 1] == '_') *pair_flags |= RAGEL_MP_DUNDER;
            break;
        case ':':
            if (idx + 1 < n && data[idx + 1] == '=') *pair_flags |= RAGEL_MP_ARROW_OR_ASSIGN;
            break;
        case '-':
            if (idx + 1 < n && data[idx + 1] == '>') *pair_flags |= RAGEL_MP_ARROW_OR_ASSIGN;
            break;
        default:
            break;
    }
}

static inline void ragel_morph_finish_reactive_hits(
    ragel_c_morpheme_summary *sum, uint8_t view, const ragel_c_morph_runner *run
) {
    uint64_t *dst = (view == 0) ? sum->raw_hits : sum->norm_hits;
    for (int w = 0; w < 4; w++) {
        dst[w] = run->hits[w];
        sum->hits[w] |= run->hits[w];
    }
}

static inline void ragel_morpheme_scan_track(
    const ragel_c_morph_prog *mp,
    ragel_c_morpheme_summary *sum,
    const uint8_t *data,
    int32_t n,
    uint8_t view,
    const uint64_t *byte_mask
) {
    const int32_t orig_n = n > 0 ? n : 0;
    const int has_rules = (mp != NULL && mp->num_rules > 0);
    // 2ns O(1) Single-Token Fast Path using pre-collected byte_mask:
    // Pure decimal digits [0-9]+ or pure single-token ASCII alpha-num identifier [A-Za-z][A-Za-z0-9]{7,}
    // without 'e'+'y'+'J' JWT signature or any delimiters/operators/quotes/whitespace/high-bytes.
    if (byte_mask != NULL && n > 0 && n <= RAGEL_MORPH_MAX_BYTES) {
        uint64_t m0 = byte_mask[0];
        uint64_t m1 = byte_mask[1];
        uint64_t m23 = byte_mask[2] | byte_mask[3];
        const uint64_t dig0 = UINT64_C(0x3ff) << '0';
        const uint64_t alpha1 = (UINT64_C(0x3ffffff) << ('A' - 64)) | (UINT64_C(0x3ffffff) << ('a' - 64));
        const uint64_t eyJ1 = (UINT64_C(1) << ('e' - 64)) | (UINT64_C(1) << ('y' - 64)) | (UINT64_C(1) << ('J' - 64));
        if (m23 == 0 && (m0 | m1) != 0) {
            if (m1 == 0 && (m0 & ~dig0) == 0) {
                uint8_t b0 = data[0];
                if (!has_rules ||
                    ((mp->start_first_words | mp->fam_start_words[RAGEL_MF_NUMERIC] | mp->fam_start_words[RAGEL_MF_EOF]) == 0 &&
                     mp->ch_start_lo[b0] == mp->ch_start_hi[b0])) {
                    sum->script_mask |= 1u;
                    sum->total_atoms = 1u;
                    sum->total_bounds = 1u;
                    sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_NUMERIC);
                    if (sum->max_stack_depth < 1u) sum->max_stack_depth = 1u;
                    sum->bound_mask |= RAGEL_MB_EOF;
                    sum->status |= RAGEL_MS_COMPLETE;
                    return;
                }
            } else if ((n == 1 || n > 7) && ((data[0] | 32u) - 'a' < 26u) &&
                       (m0 & ~dig0) == 0 && (m1 & ~alpha1) == 0 && (m1 & eyJ1) != eyJ1) {
                uint8_t lo0 = (uint8_t)(data[0] | 32u);
                if (!has_rules ||
                    ((uint32_t)n > (uint32_t)mp->vocab_max_len &&
                     (mp->start_first_words | mp->fam_start_words[RAGEL_MF_IDENTIFIER] | mp->fam_start_words[RAGEL_MF_EOF]) == 0 &&
                     mp->ch_start_lo[lo0] == mp->ch_start_hi[lo0])) {
                    sum->script_mask |= 1u;
                    sum->total_atoms = 1u;
                    sum->total_bounds = 1u;
                    sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_IDENTIFIER);
                    if (sum->max_stack_depth < 1u) sum->max_stack_depth = 1u;
                    sum->bound_mask |= RAGEL_MB_EOF;
                    sum->status |= RAGEL_MS_COMPLETE;
                    return;
                }
            }
        }
    }
    ragel_c_morph_runner run;
    if (has_rules) {
        run.hits[0] = run.hits[1] = run.hits[2] = run.hits[3] = 0;
        run.atom_idx = 0;
        run.active_words = 0;
        run.track_bit = (uint8_t)(1u << view);
    }
    if (n <= 0 || data == NULL) {
        sum->bound_mask |= RAGEL_MB_EOF;
        if (!(sum->status & (RAGEL_MS_OVERFLOW_BYTES | RAGEL_MS_OVERFLOW_ATOMS |
                             RAGEL_MS_OVERFLOW_COMPOSITES | RAGEL_MS_OVERFLOW_DEPTH | RAGEL_MS_TRUNCATED))) {
            sum->status |= RAGEL_MS_COMPLETE;
        }
        if (has_rules) {
            ragel_c_morph_atom_evt eof_evt = {0, 0, RAGEL_MB_EOF, 0, 0, RAGEL_MF_EOF, 0, 0, 0};
            ragel_morph_reactive_push(mp, &run, eof_evt);
            ragel_morph_finish_reactive_hits(sum, view, &run);
        }
        return;
    }
    if (n > RAGEL_MORPH_MAX_BYTES) {
        sum->status |= RAGEL_MS_OVERFLOW_BYTES | RAGEL_MS_PARTIAL;
        n = RAGEL_MORPH_MAX_BYTES;
    }

    ragel_c_morph_node stack[RAGEL_MORPH_MAX_STACK];
    uint8_t depth = 0;
    uint8_t br_depth = 0;
    uint8_t seen_open_mask = 0; // bit0 '(', bit1 '[', bit2 '{'
    uint8_t prev_fam = RAGEL_MF_NONE;
    uint8_t prev_clause = 0;
    uint8_t after_val_op = 0;
    uint32_t prev_end = 0;
    uint32_t prev_wlen = 0;
    uint32_t pend_bound = 0;
    uint32_t eq_cnt = 0;
    uint32_t dot_cnt = 0;
    uint32_t pair_flags = sum->pair_flags;

    const uint64_t pair_m0 = (UINT64_C(1)<<'=') | (UINT64_C(1)<<'.') | (UINT64_C(1)<<';') |
                             (UINT64_C(1)<<'%') | (UINT64_C(1)<<'$') | (UINT64_C(1)<<'(') |
                             (UINT64_C(1)<<')') | (UINT64_C(1)<<'<') | (UINT64_C(1)<<'/') |
                             (UINT64_C(1)<<':') | (UINT64_C(1)<<'-');
    const uint64_t pair_m1 = (UINT64_C(1)<<('e'-64)) | (UINT64_C(1)<<('{'-64)) | (UINT64_C(1)<<('}'-64)) |
                             (UINT64_C(1)<<('['-64)) | (UINT64_C(1)<<(']'-64)) | (UINT64_C(1)<<('\\'-64)) |
                             (UINT64_C(1)<<('_'-64));
    const uint64_t eyJ_m1 = (UINT64_C(1)<<('e'-64)) | (UINT64_C(1)<<('y'-64)) | (UINT64_C(1)<<('J'-64));
    const int has_mask = (byte_mask != NULL && ((byte_mask[0] | byte_mask[1] | byte_mask[2] | byte_mask[3]) != 0));
    const int has_high = !has_mask || ((byte_mask[2] | byte_mask[3]) != 0);
    const int has_pair_lead = !has_mask || (((byte_mask[0] & pair_m0) | (byte_mask[1] & pair_m1)) != 0);
    const int may_have_eyJ = !has_mask || ((byte_mask[1] & eyJ_m1) == eyJ_m1);
    const int may_have_dunder = !has_mask || ((byte_mask[1] & (UINT64_C(1)<<('_'-64))) != 0);

    int32_t i = 0;
    while (i < n) {
        uint8_t b = data[i];

        // 2-gram / 3-gram structural pairs (branch-light, single-pass).
        if (has_pair_lead) {
            ragel_morph_observe_pair_at(data, n, i, &seen_open_mask, &eq_cnt, &dot_cnt, &pair_flags);
        }

        // Non-ASCII UTF-8 decoding & compatibility folding.
        uint32_t tok_start = (uint32_t)i;
        int32_t step_w = 1;
        int is_folded = 0;
        if (has_high && b >= 0x80) {
            uint32_t cp = 0;
            int32_t width = 0;
            if ((b & 0xE0u) == 0xC0u && b >= 0xC2u && i + 1 < n && (data[i + 1] & 0xC0u) == 0x80u) {
                cp = ((uint32_t)(b & 0x1Fu) << 6) | (uint32_t)(data[i + 1] & 0x3Fu);
                width = 2;
            } else if ((b & 0xF0u) == 0xE0u && i + 2 < n &&
                       (data[i + 1] & 0xC0u) == 0x80u && (data[i + 2] & 0xC0u) == 0x80u) {
                cp = ((uint32_t)(b & 0x0Fu) << 12) | ((uint32_t)(data[i + 1] & 0x3Fu) << 6) | (uint32_t)(data[i + 2] & 0x3Fu);
                if (cp >= 0x0800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) width = 3;
            } else if ((b & 0xF8u) == 0xF0u && b <= 0xF4u && i + 3 < n &&
                       (data[i + 1] & 0xC0u) == 0x80u && (data[i + 2] & 0xC0u) == 0x80u && (data[i + 3] & 0xC0u) == 0x80u) {
                cp = ((uint32_t)(b & 0x07u) << 18) | ((uint32_t)(data[i + 1] & 0x3Fu) << 12) |
                     ((uint32_t)(data[i + 2] & 0x3Fu) << 6) | (uint32_t)(data[i + 3] & 0x3Fu);
                if (cp >= 0x10000u && cp <= 0x10FFFFu) width = 4;
            }
            if (width == 0) {
                sum->status |= RAGEL_MS_INVALID_ENCODING;
                sum->bound_mask |= RAGEL_MB_UNPARSEABLE;
                sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_CONTROL_INVALID);
                if (i + 3 >= n) {
                    sum->status |= RAGEL_MS_TRUNCATED;
                    sum->bound_mask |= RAGEL_MB_TRUNCATION;
                }
                i++;
                continue;
            }
            sum->script_mask |= ragel_morph_script(cp);
            uint32_t fold_b = 0;
            uint16_t fold_xf = 0;
            uint8_t folded = ragel_morph_fold_rune(cp, &fold_b, &fold_xf);
            sum->bound_mask |= fold_b;
            sum->transform_mask |= fold_xf;
            if (fold_b & RAGEL_MB_CONTROL_CHAR) {
                sum->low_conf_bounds++;
                pend_bound |= fold_b;
            }
            if (folded == 0xff) {
                i += width;
                continue;
            }
            if (folded == 0) {
                // International / CJK identifier/word run.
                i += width;
                while (i < n && data[i] >= 0x80) {
                    uint8_t lb = data[i];
                    if (lb == 0xEF || lb == 0xFE || lb == 0xF0 || lb == 0xC2 || lb == 0xE2 || lb == 0xE3) break;
                    i++;
                }
                if (sum->total_atoms < RAGEL_MORPH_MAX_ATOMS) {
                    sum->total_atoms++;
                    sum->total_bounds++;
                    sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_IDENTIFIER);
                    if (prev_fam != RAGEL_MF_NONE && prev_fam != RAGEL_MF_IDENTIFIER) sum->bound_mask |= RAGEL_MB_TYPE_CHANGE;
                    uint64_t sh = 0x9e3779b97f4a7c15ULL ^ tok_start;
                    if (has_rules) {
                        ragel_c_morph_atom_evt evt = {
                            sh, 0, pend_bound, 0, ragel_morph_clamp_u16((uint32_t)i - tok_start),
                            RAGEL_MF_IDENTIFIER, 0, data[tok_start],
                            ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx)
                        };
                        ragel_morph_reactive_push(mp, &run, evt);
                    }
                    prev_fam = RAGEL_MF_IDENTIFIER;
                    ragel_c_morph_node opnd = {0, sh, tok_start, (uint32_t)i,
                                               RAGEL_MN_OPERAND, RAGEL_MV_IDENT, 0, 0, 0, RAGEL_MT_UNKNOWN, 0, 0};
                    ragel_morph_push_node(sum, stack, &depth, opnd);
                } else {
                    sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                }
                pend_bound = 0;
                continue;
            }
            b = folded;
            step_w = width;
            is_folded = 1;
        } else {
            sum->script_mask |= 1u;
        }

        int32_t next_i = i + step_w;
        uint8_t kind = ragel_morph_ascii_kind[b];
        switch (kind) {
            case RAGEL_MK_WHITESPACE: {
                int32_t ws_cnt = 1;
                i = next_i;
                while (i < n && (data[i] == ' ' || data[i] == '\t' || data[i] == '\v' || data[i] == '\f')) {
                    i++;
                    ws_cnt++;
                }
                pend_bound |= RAGEL_MB_WHITESPACE;
                if (ws_cnt >= 2) pend_bound |= RAGEL_MB_WHITESPACE_RUN;
                sum->bound_mask |= pend_bound;
                continue;
            }
            case RAGEL_MK_LINE_BREAK: {
                i = next_i;
                if (!is_folded && b == '\r' && i < n && data[i] == '\n') i++;
                pend_bound |= RAGEL_MB_LINE_BREAK;
                sum->bound_mask |= RAGEL_MB_LINE_BREAK;
                continue;
            }
            case RAGEL_MK_CONTROL: {
                i = next_i;
                pend_bound |= RAGEL_MB_CONTROL_CHAR;
                sum->bound_mask |= RAGEL_MB_CONTROL_CHAR;
                sum->low_conf_bounds++;
                sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_CONTROL_INVALID);
                continue;
            }
            case RAGEL_MK_DIGIT: {
                uint64_t lead14 = 0;
                int32_t sig_digits = 0;
                uint8_t d0 = (uint8_t)(b - '0');
                if (d0 != 0) {
                    lead14 = d0;
                    sig_digits = 1;
                }
                i = next_i;
                while (i < n) {
                    while (i < n && (uint32_t)(data[i] - '0') < 10u) {
                        uint8_t d = (uint8_t)(data[i] - '0');
                        if (d != 0 || sig_digits > 0) {
                            if (sig_digits < 14) lead14 = lead14 * 10u + d;
                            sig_digits++;
                        }
                        i++;
                    }
                    if (i >= n || data[i] < 0x80u) break;
                    uint8_t dc = data[i];
                    int32_t dw = 1;
                    if (dc >= 0x80) {
                        uint32_t fcp = 0;
                        int32_t fw = 0;
                        if ((dc & 0xE0u) == 0xC0u && dc >= 0xC2u && i + 1 < n && (data[i+1] & 0xC0u) == 0x80u) {
                            fcp = ((uint32_t)(dc & 0x1Fu) << 6) | (uint32_t)(data[i+1] & 0x3Fu);
                            fw = 2;
                        } else if ((dc & 0xF0u) == 0xE0u && i + 2 < n && (data[i+1] & 0xC0u) == 0x80u && (data[i+2] & 0xC0u) == 0x80u) {
                            fcp = ((uint32_t)(dc & 0x0Fu) << 12) | ((uint32_t)(data[i+1] & 0x3Fu) << 6) | (uint32_t)(data[i+2] & 0x3Fu);
                            if (fcp >= 0x0800u && !(fcp >= 0xD800u && fcp <= 0xDFFFu)) fw = 3;
                        } else if ((dc & 0xF8u) == 0xF0u && dc <= 0xF4u && i + 3 < n &&
                                   (data[i+1] & 0xC0u) == 0x80u && (data[i+2] & 0xC0u) == 0x80u && (data[i+3] & 0xC0u) == 0x80u) {
                            fcp = ((uint32_t)(dc & 0x07u) << 18) | ((uint32_t)(data[i+1] & 0x3Fu) << 12) |
                                  ((uint32_t)(data[i+2] & 0x3Fu) << 6) | (uint32_t)(data[i+3] & 0x3Fu);
                            if (fcp >= 0x10000u && fcp <= 0x10FFFFu) fw = 4;
                        }
                        if (fw == 0) break;
                        uint32_t fb = 0; uint16_t fxf = 0;
                        uint8_t fd = ragel_morph_fold_rune(fcp, &fb, &fxf);
                        if (fd == 0xff) {
                            sum->script_mask |= ragel_morph_script(fcp);
                            sum->bound_mask |= fb; sum->transform_mask |= fxf; sum->low_conf_bounds++;
                            i += fw;
                            continue;
                        }
                        if (fd < '0' || fd > '9') break;
                        sum->script_mask |= ragel_morph_script(fcp);
                        sum->bound_mask |= fb; sum->transform_mask |= fxf;
                        dc = fd; dw = fw;
                    } else if (dc < '0' || dc > '9') {
                        break;
                    }
                    uint8_t d = (uint8_t)(dc - '0');
                    if (d != 0 || sig_digits > 0) {
                        if (sig_digits < 14) lead14 = lead14 * 10u + d;
                        sig_digits++;
                    }
                    i += dw;
                }
                if (i + 1 < n && data[i] == '.' && data[i + 1] >= '0' && data[i + 1] <= '9') {
                    dot_cnt++;
                    i++;
                    while (i < n && data[i] >= '0' && data[i] <= '9') {
                        i++;
                    }
                }
                uint64_t mkey = ragel_morph_mag_key(0, sig_digits, lead14);
                if (i < n && (((data[i] | 32u) - 'a' < 26u) || data[i] == '_')) {
                    sum->bound_mask |= RAGEL_MB_NUM_IDENT | RAGEL_MB_TYPE_CHANGE;
                }
                if (sum->total_atoms >= RAGEL_MORPH_MAX_ATOMS) {
                    sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                    continue;
                }
                sum->total_atoms++;
                sum->total_bounds++;
                sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_NUMERIC);
                if (has_rules) {
                    ragel_c_morph_atom_evt evt = {
                        mkey, 0, pend_bound, 0, ragel_morph_clamp_u16((uint32_t)i - tok_start),
                        RAGEL_MF_NUMERIC, 0, b,
                        ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx)
                    };
                    ragel_morph_reactive_push(mp, &run, evt);
                }
                prev_fam = RAGEL_MF_NUMERIC;
                prev_end = (uint32_t)i;
                prev_wlen = (uint32_t)i - tok_start;
                after_val_op = 0;
                if (prev_clause) {
                    prev_clause = 0;
                    ragel_morph_record_comp(sum, view, RAGEL_MC_CLAUSE, 0, RAGEL_MT_UNKNOWN, depth, tok_start, (uint32_t)i);
                }
                ragel_c_morph_node opnd = {mkey, 0, tok_start, (uint32_t)i,
                                           RAGEL_MN_OPERAND, RAGEL_MV_NUMBER, 0, 0, 0,
                                           (sig_digits > 0 ? RAGEL_MT_TRUE : RAGEL_MT_FALSE), 0, 0};
                ragel_morph_push_node(sum, stack, &depth, opnd);
                pend_bound = 0;
                continue;
            }
            case RAGEL_MK_ALPHA:
            case RAGEL_MK_IDENT_JOINER: {
                uint8_t lo0 = (b >= 'A' && b <= 'Z') ? (uint8_t)(b | 32u) : b;
                uint64_t kw_hash = (lo0 >= 'a' && lo0 <= 'z') ? (uint64_t)(lo0 - 'a' + 1u) : 0;
                uint64_t sym_hash = (UINT64_C(14695981039346656037) ^ lo0) * UINT64_C(1099511628211);
                uint64_t pack8 = (uint64_t)lo0;
                uint32_t wlen = 1;
                int pure_alpha = (lo0 >= 'a' && lo0 <= 'z');
                i = next_i;
                if (!has_high && !may_have_eyJ && !may_have_dunder) {
                    while (i < n) {
                        uint8_t c = data[i];
                        uint8_t lo = (c >= 'A' && c <= 'Z') ? (uint8_t)(c | 32u) : c;
                        if (lo >= 'a' && lo <= 'z') {
                            if (wlen < 7u) kw_hash = (kw_hash << 5) | (uint64_t)(lo - 'a' + 1u);
                        } else if (c >= '0' && c <= '9') {
                            pure_alpha = 0;
                        } else {
                            break;
                        }
                        if (wlen < 8u) pack8 |= (uint64_t)lo << (wlen * 8u);
                        sym_hash = (sym_hash ^ lo) * UINT64_C(1099511628211);
                        wlen++;
                        i++;
                    }
                } else {
                    while (i < n) {
                        while (i < n && data[i] < 0x80u) {
                            uint8_t c = data[i];
                            uint8_t lo = (c >= 'A' && c <= 'Z') ? (uint8_t)(c | 32u) : c;
                            if (lo >= 'a' && lo <= 'z') {
                                if (wlen < 7u) kw_hash = (kw_hash << 5) | (uint64_t)(lo - 'a' + 1u);
                                if (may_have_eyJ && c == 'e' && i + 2 < n && data[i + 1] == 'y' && data[i + 2] == 'J') {
                                    pair_flags |= RAGEL_MP_JWT_EYJ;
                                }
                            } else if ((c >= '0' && c <= '9') || c == '_') {
                                pure_alpha = 0;
                                if (may_have_dunder && c == '_' && i + 1 < n && data[i + 1] == '_') pair_flags |= RAGEL_MP_DUNDER;
                            } else {
                                break;
                            }
                            if (wlen < 8u) pack8 |= (uint64_t)lo << (wlen * 8u);
                            sym_hash = (sym_hash ^ lo) * UINT64_C(1099511628211);
                            wlen++;
                            i++;
                        }
                        if (!has_high || i >= n || data[i] < 0x80u) break;
                    uint8_t c = data[i];
                    uint32_t fcp = 0;
                    int32_t fw = 0;
                    if ((c & 0xE0u) == 0xC0u && c >= 0xC2u && i + 1 < n && (data[i+1] & 0xC0u) == 0x80u) {
                        fcp = ((uint32_t)(c & 0x1Fu) << 6) | (uint32_t)(data[i+1] & 0x3Fu);
                        fw = 2;
                    } else if ((c & 0xF0u) == 0xE0u && i + 2 < n && (data[i+1] & 0xC0u) == 0x80u && (data[i+2] & 0xC0u) == 0x80u) {
                        fcp = ((uint32_t)(c & 0x0Fu) << 12) | ((uint32_t)(data[i+1] & 0x3Fu) << 6) | (uint32_t)(data[i+2] & 0x3Fu);
                        if (fcp >= 0x0800u && !(fcp >= 0xD800u && fcp <= 0xDFFFu)) fw = 3;
                    } else if ((c & 0xF8u) == 0xF0u && c <= 0xF4u && i + 3 < n &&
                               (data[i+1] & 0xC0u) == 0x80u && (data[i+2] & 0xC0u) == 0x80u && (data[i+3] & 0xC0u) == 0x80u) {
                        fcp = ((uint32_t)(c & 0x07u) << 18) | ((uint32_t)(data[i+1] & 0x3Fu) << 12) |
                              ((uint32_t)(data[i+2] & 0x3Fu) << 6) | (uint32_t)(data[i+3] & 0x3Fu);
                        if (fcp >= 0x10000u && fcp <= 0x10FFFFu) fw = 4;
                    }
                    if (fw == 0) break;
                    uint32_t fb = 0; uint16_t fxf = 0;
                    uint8_t fd = ragel_morph_fold_rune(fcp, &fb, &fxf);
                    if (fd == 0xff) {
                        sum->script_mask |= ragel_morph_script(fcp);
                        sum->bound_mask |= fb; sum->transform_mask |= fxf; sum->low_conf_bounds++;
                        i += fw;
                        continue;
                    }
                    if (!(((fd | 32u) - 'a' < 26u) || (fd >= '0' && fd <= '9') || fd == '_')) break;
                    sum->script_mask |= ragel_morph_script(fcp);
                    sum->bound_mask |= fb; sum->transform_mask |= fxf;
                    uint8_t lo = (fd >= 'A' && fd <= 'Z') ? (uint8_t)(fd | 32u) : fd;
                    if (lo >= 'a' && lo <= 'z') {
                        if (wlen < 7u) kw_hash = (kw_hash << 5) | (uint64_t)(lo - 'a' + 1u);
                    } else {
                        pure_alpha = 0;
                    }
                    if (wlen < 8u) pack8 |= (uint64_t)lo << (wlen * 8u);
                    sym_hash = (sym_hash ^ lo) * UINT64_C(1099511628211);
                        wlen++;
                        i += fw;
                    }
                }
                if (sym_hash == 0) sym_hash = 1;
                if (sum->total_atoms >= RAGEL_MORPH_MAX_ATOMS) {
                    sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                    continue;
                }
                sum->total_atoms++;
                sum->total_bounds++;
                sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_IDENTIFIER);

                uint8_t is_clause = 0;
                uint8_t kw_op = pure_alpha ? ragel_morph_keyword_op(kw_hash, wlen, &is_clause) : RAGEL_MO_NONE;
                int is_callee = (i < n && (data[i] == '(' ||
                                 (i + 2 < n && data[i] == 0xEF &&
                                  ((data[i + 1] == 0xBC && data[i + 2] == 0x88) ||
                                   (data[i + 1] == 0xB9 && data[i + 2] == 0x99)))));
                if (has_rules) {
                    uint64_t cmask = 0;
                    uint16_t vid = ragel_morph_lookup_vocab(mp, sym_hash, pack8, wlen, &cmask);
                    uint8_t aflags = ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx);
                    if (pure_alpha) aflags |= RAGEL_MAE_PURE_ALPHA;
                    if (is_callee) aflags |= RAGEL_MAE_CALLEE;
                    ragel_c_morph_atom_evt evt = {
                        sym_hash, cmask, pend_bound, vid, ragel_morph_clamp_u16(wlen),
                        RAGEL_MF_IDENTIFIER, kw_op, lo0, aflags
                    };
                    ragel_morph_reactive_push(mp, &run, evt);
                }
                prev_fam = RAGEL_MF_IDENTIFIER;
                prev_end = (uint32_t)i;
                prev_wlen = wlen;

                if (is_clause) {
                    prev_clause = 1;
                    after_val_op = 0;
                    pend_bound = 0;
                    continue;
                }
                if (kw_op != RAGEL_MO_NONE) {
                    uint8_t prec = ragel_morph_op_prec[kw_op];
                    ragel_morph_reduce_above(sum, view, stack, &depth, prec);
                    if (kw_op != RAGEL_MO_NOT) {
                        ragel_c_morph_node opn = {0, 0, tok_start, (uint32_t)i,
                                                  RAGEL_MN_OPERATOR, 0, 0, kw_op, prec, 0, 0, 0};
                        ragel_morph_push_node(sum, stack, &depth, opn);
                    }
                    after_val_op = (kw_op == RAGEL_MO_LIKE || kw_op == RAGEL_MO_IN) ? 1 : 0;
                    pend_bound = 0;
                    continue;
                }
                after_val_op = 0;
                if (prev_clause) {
                    prev_clause = 0;
                    ragel_morph_record_comp(sum, view, RAGEL_MC_CLAUSE, 0, RAGEL_MT_UNKNOWN, depth, tok_start, (uint32_t)i);
                }
                ragel_c_morph_node opnd = {0, sym_hash, tok_start, (uint32_t)i,
                                           RAGEL_MN_OPERAND, RAGEL_MV_IDENT, 0, 0, 0,
                                           RAGEL_MT_UNKNOWN, 0, (uint8_t)is_callee};
                ragel_morph_push_node(sum, stack, &depth, opnd);
                pend_bound = 0;
                continue;
            }
            case RAGEL_MK_QUOTE: {
                if (!is_folded && b == '`' && i + 2 < n && data[i + 1] == '`' && data[i + 2] == '`') {
                    sum->fence_count++;
                    sum->bound_mask |= RAGEL_MB_DOC_REGION;
                    pend_bound |= RAGEL_MB_DOC_REGION;
                    i += 3;
                    after_val_op = 0;
                    continue;
                }
                if (i > 0 && ragel_morph_ascii_kind[data[i - 1] & 0x7fu] >= RAGEL_MK_BRACKET_OPEN) {
                    pair_flags |= RAGEL_MP_QUOTE_ADJ_OP;
                }
                if (!is_folded && tok_start == prev_end &&
                    (prev_fam == RAGEL_MF_NUMERIC || (prev_fam == RAGEL_MF_IDENTIFIER && prev_wlen >= 2))) {
                    if (next_i < n && ragel_morph_ascii_kind[data[next_i] & 0x7fu] >= RAGEL_MK_BRACKET_OPEN) {
                        pair_flags |= RAGEL_MP_QUOTE_ADJ_OP;
                    }
                    sum->bound_mask |= RAGEL_MB_QUOTE;
                    sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_QUOTE_STRING);
                    if (prev_fam == RAGEL_MF_NUMERIC || b == '"') {
                        sum->open_quotes++;
                        sum->frag_mask |= (1u << 9);
                    }
                    if (sum->total_atoms < RAGEL_MORPH_MAX_ATOMS) {
                        sum->total_atoms++;
                        sum->total_bounds++;
                        if (has_rules) {
                            ragel_c_morph_atom_evt evt = {
                                0, 0, pend_bound, 0, ragel_morph_clamp_u16((uint32_t)next_i - tok_start),
                                RAGEL_MF_QUOTE_STRING, 0, b,
                                ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx)
                            };
                            ragel_morph_reactive_push(mp, &run, evt);
                        }
                    } else {
                        sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                    }
                    i = next_i;
                    prev_fam = RAGEL_MF_QUOTE_STRING;
                    prev_end = (uint32_t)next_i;
                    after_val_op = 0;
                    pend_bound = 0;
                    continue;
                }
                uint8_t q = b;
                int32_t scan_i = next_i;
                int32_t scan_limit = after_val_op ? n : ((next_i + 48 < n) ? (next_i + 48) : n);
                uint64_t shash = UINT64_C(14695981039346656037);
                uint64_t inner_fold_hash = UINT64_C(14695981039346656037);
                uint64_t inner_pack8 = 0;
                uint32_t inner_len = 0;
                int closed = 0;
                uint32_t q_bmask = 0;
                uint16_t q_xf = 0;
                uint16_t q_script = 0;
                while (scan_i < scan_limit) {
                    uint8_t c = data[scan_i++];
                    if (c == '\\' && scan_i < n) {
                        q_bmask |= RAGEL_MB_ENC_ESCAPE;
                        q_xf |= RAGEL_MX_JSON_ESCAPE;
                        uint8_t eb = data[scan_i];
                        shash = (shash ^ eb) * UINT64_C(1099511628211);
                        uint8_t elo = (eb >= 'A' && eb <= 'Z') ? (uint8_t)(eb | 32u) : eb;
                        if (inner_len < 8u) inner_pack8 |= (uint64_t)elo << (inner_len * 8u);
                        inner_fold_hash = (inner_fold_hash ^ elo) * UINT64_C(1099511628211);
                        inner_len++;
                        scan_i++;
                        continue;
                    }
                    if (c == 0xEF && scan_i + 1 < n && data[scan_i] == 0xBC &&
                        ((q == '\'' && data[scan_i + 1] == 0x87) || (q == '"' && data[scan_i + 1] == 0x82))) {
                        q_script |= (1u << 7);
                        q_xf |= RAGEL_MX_UNICODE_COMPAT;
                        scan_i += 2;
                        closed = 1;
                        break;
                    }
                    if (c == q) {
                        if (scan_i < n && data[scan_i] == q) {
                            shash = (shash ^ q) * UINT64_C(1099511628211);
                            if (inner_len < 8u) inner_pack8 |= (uint64_t)q << (inner_len * 8u);
                            inner_fold_hash = (inner_fold_hash ^ q) * UINT64_C(1099511628211);
                            inner_len++;
                            scan_i++;
                            continue;
                        }
                        closed = 1;
                        break;
                    }
                    shash = (shash ^ c) * UINT64_C(1099511628211);
                    uint8_t clo = (c >= 'A' && c <= 'Z') ? (uint8_t)(c | 32u) : c;
                    if (inner_len < 8u) inner_pack8 |= (uint64_t)clo << (inner_len * 8u);
                    inner_fold_hash = (inner_fold_hash ^ clo) * UINT64_C(1099511628211);
                    inner_len++;
                }
                if (!closed && !after_val_op) {
                    if (next_i < n && ragel_morph_ascii_kind[data[next_i] & 0x7fu] >= RAGEL_MK_BRACKET_OPEN) {
                        pair_flags |= RAGEL_MP_QUOTE_ADJ_OP;
                    }
                    sum->bound_mask |= RAGEL_MB_QUOTE;
                    sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_QUOTE_STRING);
                    sum->open_quotes++;
                    sum->frag_mask |= (1u << 9);
                    if (sum->total_atoms < RAGEL_MORPH_MAX_ATOMS) {
                        sum->total_atoms++;
                        sum->total_bounds++;
                        if (has_rules) {
                            ragel_c_morph_atom_evt evt = {
                                0, 0, pend_bound, 0, ragel_morph_clamp_u16((uint32_t)next_i - tok_start),
                                RAGEL_MF_QUOTE_STRING, 0, b,
                                ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx)
                            };
                            ragel_morph_reactive_push(mp, &run, evt);
                        }
                    } else {
                        sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                    }
                    i = next_i;
                    prev_fam = RAGEL_MF_QUOTE_STRING;
                    prev_end = (uint32_t)next_i;
                    after_val_op = 0;
                    pend_bound = 0;
                    continue;
                }
                if (has_pair_lead) {
                    for (int32_t pk = next_i; pk < scan_i; pk++) {
                        ragel_morph_observe_pair_at(data, n, pk, &seen_open_mask, &eq_cnt, &dot_cnt, &pair_flags);
                    }
                }
                sum->bound_mask |= RAGEL_MB_QUOTE | RAGEL_MB_STRING | q_bmask;
                sum->transform_mask |= q_xf;
                sum->script_mask |= q_script;
                sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_QUOTE_STRING);
                i = scan_i;
                if (!closed) {
                    sum->open_quotes++;
                    sum->frag_mask |= (1u << 9);
                } else if (i < n && ragel_morph_ascii_kind[data[i] & 0x7fu] >= RAGEL_MK_BRACKET_OPEN) {
                    pair_flags |= RAGEL_MP_QUOTE_ADJ_OP;
                }
                if (shash == 0) shash = 1;
                if (inner_fold_hash == 0) inner_fold_hash = 1;
                if (sum->total_atoms < RAGEL_MORPH_MAX_ATOMS) {
                    sum->total_atoms++;
                    sum->total_bounds++;
                    if (has_rules) {
                        uint64_t cmask = 0;
                        uint16_t vid = (closed && inner_len > 0)
                                       ? ragel_morph_lookup_vocab(mp, inner_fold_hash, inner_pack8, inner_len, &cmask)
                                       : 0;
                        uint8_t aflags = ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx);
                        if (closed) aflags |= RAGEL_MAE_CLOSED_STR;
                        if (q_xf != 0) aflags |= RAGEL_MAE_HAS_ESCAPE;
                        ragel_c_morph_atom_evt evt = {
                            shash, cmask, pend_bound, vid, ragel_morph_clamp_u16(inner_len),
                            RAGEL_MF_QUOTE_STRING, 0, q, aflags
                        };
                        ragel_morph_reactive_push(mp, &run, evt);
                    }
                    ragel_c_morph_node opnd = {0, shash, tok_start, (uint32_t)i,
                                               RAGEL_MN_OPERAND, RAGEL_MV_STRING, 0, 0, 0, RAGEL_MT_UNKNOWN, 0, 0};
                    ragel_morph_push_node(sum, stack, &depth, opnd);
                } else {
                    sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                }
                prev_fam = RAGEL_MF_QUOTE_STRING;
                prev_end = (uint32_t)i;
                after_val_op = 0;
                pend_bound = 0;
                continue;
            }
            case RAGEL_MK_BRACKET_OPEN: {
                sum->bound_mask |= ragel_morph_ascii_bound[b];
                sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_DELIMITER);
                if (sum->total_atoms < RAGEL_MORPH_MAX_ATOMS) {
                    sum->total_atoms++;
                    sum->total_bounds++;
                    if (has_rules) {
                        ragel_c_morph_atom_evt evt = {
                            0, 0, pend_bound, 0, ragel_morph_clamp_u16((uint32_t)next_i - tok_start),
                            RAGEL_MF_DELIMITER, 0, b,
                            ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx)
                        };
                        ragel_morph_reactive_push(mp, &run, evt);
                    }
                } else {
                    sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                }
                if (br_depth < 255) br_depth++;
                if (br_depth > sum->max_bracket_depth) sum->max_bracket_depth = br_depth;
                uint8_t is_call = (b == '(' && depth > 0 && stack[depth - 1].item_kind == RAGEL_MN_OPERAND && stack[depth - 1].callee);
                ragel_c_morph_node opn = {0, 0, tok_start, (uint32_t)next_i,
                                          RAGEL_MN_OPEN_DELIM, 0, 0, 0, 0, 0, b, is_call};
                ragel_morph_push_node(sum, stack, &depth, opn);
                i = next_i;
                prev_fam = RAGEL_MF_DELIMITER;
                prev_end = (uint32_t)next_i;
                after_val_op = 1;
                pend_bound = 0;
                continue;
            }
            case RAGEL_MK_BRACKET_CLOSE: {
                sum->bound_mask |= ragel_morph_ascii_bound[b];
                sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_DELIMITER);
                if (sum->total_atoms < RAGEL_MORPH_MAX_ATOMS) {
                    sum->total_atoms++;
                    sum->total_bounds++;
                    if (has_rules) {
                        ragel_c_morph_atom_evt evt = {
                            0, 0, pend_bound, 0, ragel_morph_clamp_u16((uint32_t)next_i - tok_start),
                            RAGEL_MF_DELIMITER, 0, b,
                            ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx)
                        };
                        ragel_morph_reactive_push(mp, &run, evt);
                    }
                } else {
                    sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                }
                if (br_depth > 0) br_depth--;
                ragel_morph_reduce_above(sum, view, stack, &depth, 1);
                uint8_t want = (b == ')') ? '(' : ((b == ']') ? '[' : '{');
                int matched_idx = -1;
                for (int k = (int)depth - 1; k >= 0; k--) {
                    if (stack[k].item_kind == RAGEL_MN_OPEN_DELIM) {
                        if (stack[k].delim == want) matched_idx = k;
                        break;
                    }
                }
                if (matched_idx >= 0) {
                    uint8_t is_call = stack[matched_idx].callee;
                    uint32_t g_start = stack[matched_idx].start;
                    uint8_t inner_truth = (matched_idx + 1 < (int)depth && stack[matched_idx + 1].item_kind == RAGEL_MN_OPERAND)
                                          ? stack[matched_idx + 1].truth : RAGEL_MT_UNKNOWN;
                    if (is_call && matched_idx > 0 && stack[matched_idx - 1].item_kind == RAGEL_MN_OPERAND) {
                        g_start = stack[matched_idx - 1].start;
                        depth = (uint8_t)matched_idx;
                        stack[depth - 1].comp_kind = RAGEL_MC_FUNC_CALL;
                        stack[depth - 1].end = (uint32_t)next_i;
                        stack[depth - 1].callee = 0;
                        ragel_morph_record_comp(sum, view, RAGEL_MC_FUNC_CALL, 0, RAGEL_MT_UNKNOWN, depth, g_start, (uint32_t)next_i);
                    } else {
                        depth = (uint8_t)(matched_idx + 1);
                        stack[matched_idx] = (ragel_c_morph_node){
                            0, 0, g_start, (uint32_t)next_i,
                            RAGEL_MN_OPERAND, RAGEL_MV_UNKNOWN, RAGEL_MC_GROUP_EXPR, 0, 0, inner_truth, 0, 0
                        };
                        ragel_morph_record_comp(sum, view, RAGEL_MC_GROUP_EXPR, 0, inner_truth, depth, g_start, (uint32_t)next_i);
                    }
                } else {
                    sum->frag_mask |= (1u << 10);
                }
                i = next_i;
                prev_fam = RAGEL_MF_DELIMITER;
                prev_end = (uint32_t)next_i;
                after_val_op = 0;
                pend_bound = 0;
                continue;
            }
            case RAGEL_MK_STMT_BOUND:
            case RAGEL_MK_COMMA: {
                sum->bound_mask |= ragel_morph_ascii_bound[b];
                sum->atom_fam_mask |= (uint16_t)(1u << RAGEL_MF_DELIMITER);
                if (sum->total_atoms < RAGEL_MORPH_MAX_ATOMS) {
                    sum->total_atoms++;
                    sum->total_bounds++;
                    if (has_rules) {
                        ragel_c_morph_atom_evt evt = {
                            0, 0, pend_bound, 0, ragel_morph_clamp_u16((uint32_t)next_i - tok_start),
                            RAGEL_MF_DELIMITER, ragel_morph_ascii_op[b], b,
                            ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx)
                        };
                        ragel_morph_reactive_push(mp, &run, evt);
                    }
                } else {
                    sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                }
                ragel_morph_reduce_above(sum, view, stack, &depth, 1);
                if (kind == RAGEL_MK_STMT_BOUND) {
                    depth = 0;
                }
                i = next_i;
                prev_fam = RAGEL_MF_DELIMITER;
                prev_end = (uint32_t)next_i;
                after_val_op = (kind == RAGEL_MK_COMMA) ? 1 : 0;
                pend_bound = 0;
                continue;
            }
            default: {
                if (!is_folded) {
                    if (b == '~' && i + 2 < n && data[i + 1] == '~' && data[i + 2] == '~') {
                        sum->fence_count++;
                        sum->bound_mask |= RAGEL_MB_DOC_REGION;
                        pend_bound |= RAGEL_MB_DOC_REGION;
                        i += 3;
                        continue;
                    }
                    if (b == '/' && i + 1 < n && data[i + 1] == '*') {
                        sum->bound_mask |= RAGEL_MB_COMMENT_CAND;
                        pend_bound |= RAGEL_MB_COMMENT_CAND;
                        sum->low_conf_bounds++;
                        i += 2;
                        while (i + 1 < n && !(data[i] == '*' && data[i + 1] == '/')) {
                            ragel_morph_observe_pair_at(data, n, i, &seen_open_mask, &eq_cnt, &dot_cnt, &pair_flags);
                            i++;
                        }
                        if (i + 1 < n) {
                            ragel_morph_observe_pair_at(data, n, i, &seen_open_mask, &eq_cnt, &dot_cnt, &pair_flags);
                            ragel_morph_observe_pair_at(data, n, i + 1, &seen_open_mask, &eq_cnt, &dot_cnt, &pair_flags);
                            i += 2;
                        } else {
                            if (i < n) ragel_morph_observe_pair_at(data, n, i, &seen_open_mask, &eq_cnt, &dot_cnt, &pair_flags);
                            sum->frag_mask |= (1u << 9);
                        }
                        continue;
                    }
                    if (b == '-' && i + 1 < n && data[i + 1] == '-') {
                        sum->bound_mask |= RAGEL_MB_COMMENT_CAND;
                        pend_bound |= RAGEL_MB_COMMENT_CAND;
                        sum->low_conf_bounds++;
                        ragel_morph_observe_pair_at(data, n, i + 1, &seen_open_mask, &eq_cnt, &dot_cnt, &pair_flags);
                        i += 2;
                        while (i < n && data[i] != '\n' && data[i] != '\r') {
                            ragel_morph_observe_pair_at(data, n, i, &seen_open_mask, &eq_cnt, &dot_cnt, &pair_flags);
                            i++;
                        }
                        continue;
                    }
                }
                sum->bound_mask |= ragel_morph_ascii_bound[b];
                uint8_t fam = ragel_morph_kind_family[kind];
                sum->atom_fam_mask |= (uint16_t)(1u << fam);
                int atom_ok = (sum->total_atoms < RAGEL_MORPH_MAX_ATOMS);
                if (atom_ok) {
                    sum->total_atoms++;
                    sum->total_bounds++;
                } else {
                    sum->status |= RAGEL_MS_OVERFLOW_ATOMS | RAGEL_MS_PARTIAL;
                }

                uint8_t op = ragel_morph_ascii_op[b];
                int32_t adv = step_w;
                if (next_i < n) {
                    int32_t nx_w = 0;
                    uint16_t nx_sc = 0, nx_xf = 0;
                    uint32_t nx_fb = 0;
                    uint8_t nx = ragel_morph_peek_ascii_or_fold(data, n, next_i, &nx_w, &nx_sc, &nx_fb, &nx_xf);
                    if (nx_w > 0) {
                        int matched2 = 1;
                        if (b == '=' && nx == '=') {
                            op = RAGEL_MO_EQ;
                            adv = step_w + nx_w;
                            int32_t nx2_w = 0; uint16_t s2 = 0, x2 = 0; uint32_t b2 = 0;
                            uint8_t nx2 = ragel_morph_peek_ascii_or_fold(data, n, i + adv, &nx2_w, &s2, &b2, &x2);
                            if (nx2_w > 0 && nx2 == '=') {
                                adv += nx2_w;
                                sum->script_mask |= s2; sum->bound_mask |= b2; sum->transform_mask |= x2;
                            }
                        } else if (b == '!' && nx == '=') {
                            op = RAGEL_MO_NEQ;
                            adv = step_w + nx_w;
                            int32_t nx2_w = 0; uint16_t s2 = 0, x2 = 0; uint32_t b2 = 0;
                            uint8_t nx2 = ragel_morph_peek_ascii_or_fold(data, n, i + adv, &nx2_w, &s2, &b2, &x2);
                            if (nx2_w > 0 && nx2 == '=') {
                                adv += nx2_w;
                                sum->script_mask |= s2; sum->bound_mask |= b2; sum->transform_mask |= x2;
                            }
                        } else if (b == '<' && nx == '>') { op = RAGEL_MO_NEQ; adv = step_w + nx_w; }
                        else if (b == '<' && nx == '=') { op = RAGEL_MO_LTE; adv = step_w + nx_w; }
                        else if (b == '>' && nx == '=') { op = RAGEL_MO_GTE; adv = step_w + nx_w; }
                        else if (b == '<' && nx == '<') { op = RAGEL_MO_BIT_SHIFT; adv = step_w + nx_w; }
                        else if (b == '>' && nx == '>') { op = RAGEL_MO_BIT_SHIFT; adv = step_w + nx_w; }
                        else if (b == '&' && nx == '&') { op = RAGEL_MO_AND; adv = step_w + nx_w; }
                        else if (b == '|' && nx == '|') { op = RAGEL_MO_OR; adv = step_w + nx_w; }
                        else if (b == ':' && nx == '=') { op = RAGEL_MO_ASSIGN; adv = step_w + nx_w; }
                        else if (b == ':' && nx == ':') { op = RAGEL_MO_NAMESPACE; adv = step_w + nx_w; }
                        else if (b == '-' && nx == '>') { op = RAGEL_MO_ARROW; adv = step_w + nx_w; }
                        else if (b == '=' && nx == '>') { op = RAGEL_MO_ARROW; adv = step_w + nx_w; }
                        else { matched2 = 0; }
                        if (matched2) {
                            sum->script_mask |= nx_sc;
                            sum->bound_mask |= nx_fb;
                            sum->transform_mask |= nx_xf;
                            for (int32_t k = step_w; k < adv; k++) {
                                ragel_morph_observe_pair_at(data, n, i + k, &seen_open_mask, &eq_cnt, &dot_cnt, &pair_flags);
                            }
                        }
                    }
                }
                if (atom_ok && has_rules) {
                    ragel_c_morph_atom_evt evt = {
                        0, 0, pend_bound, 0, ragel_morph_clamp_u16((uint32_t)adv),
                        fam, op, b,
                        ragel_morph_atom_base_flags(tok_start, prev_end, pend_bound, run.atom_idx)
                    };
                    ragel_morph_reactive_push(mp, &run, evt);
                }
                if (b == '<' && adv == step_w && next_i < n && (((data[next_i] | 32u) - 'a' < 26u) || data[next_i] == '/')) {
                    ragel_morph_record_comp(sum, view, RAGEL_MC_ELEMENT_START, 0, RAGEL_MT_UNKNOWN, depth, tok_start, (uint32_t)(next_i + 1));
                } else if (op != RAGEL_MO_NONE) {
                    if (op == RAGEL_MO_EQ && depth == 1 && stack[0].item_kind == RAGEL_MN_OPERAND &&
                        stack[0].val_kind == RAGEL_MV_IDENT && stack[0].comp_kind == 0 && adv == step_w) {
                        sum->comp_mask |= (1u << RAGEL_MC_ASSIGN_EXPR);
                    }
                    uint8_t prec = ragel_morph_op_prec[op];
                    if (prec > 0) {
                        ragel_morph_reduce_above(sum, view, stack, &depth, prec);
                        if (op != RAGEL_MO_NOT) {
                            ragel_c_morph_node opn = {0, 0, tok_start, (uint32_t)(i + adv),
                                                      RAGEL_MN_OPERATOR, 0, 0, op, prec, 0, 0, 0};
                            ragel_morph_push_node(sum, stack, &depth, opn);
                        }
                    }
                }
                i += adv;
                prev_fam = fam;
                prev_end = (uint32_t)i;
                after_val_op = (b == ':' || op == RAGEL_MO_EQ || op == RAGEL_MO_NEQ ||
                                op == RAGEL_MO_ASSIGN || op == RAGEL_MO_COLON_KV || op == RAGEL_MO_ADD) ? 1 : 0;
                pend_bound = 0;
                continue;
            }
        }
    }

    ragel_morph_reduce_above(sum, view, stack, &depth, 1);
    sum->eq_count = (eq_cnt > 0xffffu) ? 0xffffu : (uint16_t)eq_cnt;
    sum->dot_count = (dot_cnt > 0xffffu) ? 0xffffu : (uint16_t)dot_cnt;
    sum->pair_flags = pair_flags;
    sum->bound_mask |= RAGEL_MB_EOF;
    if (!(sum->status & (RAGEL_MS_OVERFLOW_BYTES | RAGEL_MS_OVERFLOW_ATOMS |
                         RAGEL_MS_OVERFLOW_COMPOSITES | RAGEL_MS_OVERFLOW_DEPTH | RAGEL_MS_TRUNCATED))) {
        sum->status |= RAGEL_MS_COMPLETE;
    }
    if (has_rules) {
        ragel_c_morph_atom_evt eof_evt = {
            0, 0, pend_bound | RAGEL_MB_EOF, 0, ragel_morph_clamp_u16((uint32_t)orig_n),
            RAGEL_MF_EOF, 0, 0, 0
        };
        ragel_morph_reactive_push(mp, &run, eof_evt);
        ragel_morph_finish_reactive_hits(sum, view, &run);
    }
}

static inline void ragel_morpheme_scan_dual(
    const ragel_c_morph_prog *mp,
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
    *sum = (ragel_c_morpheme_summary){0};
    ragel_morpheme_scan_track(mp, sum, raw, raw_n, 0, raw_byte_mask);
    if (has_decoded && norm != NULL && norm_n > 0) {
        if (url_enc_bytes > 0) sum->transform_mask |= RAGEL_MX_URL_PERCENT;
        if (used_query_plus) sum->transform_mask |= RAGEL_MX_FORM_PLUS;
        if (html_ent_count > 0) sum->transform_mask |= RAGEL_MX_HTML_ENTITY;
        if (hex_uni_esc > 0) sum->transform_mask |= RAGEL_MX_JSON_ESCAPE;
        uint32_t raw_bounds = sum->bound_mask;
        uint32_t saved_atoms = sum->total_atoms;
        uint32_t saved_bounds = sum->total_bounds;
        uint32_t saved_comps = sum->total_comps;
        uint16_t saved_fences = sum->fence_count;
        uint16_t saved_eq = sum->eq_count;
        uint16_t saved_dot = sum->dot_count;
        uint8_t saved_quotes = sum->open_quotes;

        // Reset per-view counters so decoded track doesn't artificially double-count budget ceilings,
        // while preserving peak stack depth, overflow flags, unioned structural masks, and winning TopIsland.
        sum->total_atoms = 0;
        sum->total_bounds = 0;
        sum->total_comps = 0;
        sum->open_quotes = 0;
        ragel_morpheme_scan_track(mp, sum, norm, norm_n, 1, norm_byte_mask);

        if (saved_atoms > sum->total_atoms) sum->total_atoms = saved_atoms;
        if (saved_bounds > sum->total_bounds) sum->total_bounds = saved_bounds;
        if (saved_comps > sum->total_comps) sum->total_comps = saved_comps;
        if (saved_fences > sum->fence_count) sum->fence_count = saved_fences;
        if (saved_eq > sum->eq_count) sum->eq_count = saved_eq;
        if (saved_dot > sum->dot_count) sum->dot_count = saved_dot;
        if (saved_quotes > sum->open_quotes) sum->open_quotes = saved_quotes;
        if ((sum->bound_mask ^ raw_bounds) & ~RAGEL_MB_EOF) {
            sum->bound_mask |= RAGEL_MB_DECODE_DELTA | RAGEL_MB_ENC_ESCAPE;
        }
    }
}

#endif
