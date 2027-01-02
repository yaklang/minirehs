#ifndef RAGEL_WIDE_FAST_H
#define RAGEL_WIDE_FAST_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Per-byte flag bits in ragel_c_wide_op.flags
#define RAGEL_WOP_IN            (1u << 0)
#define RAGEL_WOP_IDENT         (1u << 1)
#define RAGEL_WOP_FOLLOW        (1u << 2)
#define RAGEL_WOP_FAST_IDENT    (1u << 3)
#define RAGEL_WOP_TRIM          (1u << 4)
#define RAGEL_WOP_COUNTED       (1u << 5)
#define RAGEL_WOP_FAST_IN_QUOTE (1u << 6)
#define RAGEL_WOP_IS_QUOTE      (1u << 7)

// Extra per-byte flags in ragel_c_wide_op.flags2
#define RAGEL_WOP2_LOOKAHEAD_PUNCT (1u << 0)
#define RAGEL_WOP2_IS_PREFIX       (1u << 1)
#define RAGEL_WOP2_FAST_PAREN      (1u << 2)
#define RAGEL_WOP2_NUM_POINT       (1u << 3)
#define RAGEL_WOP2_NUM_DIGIT       (1u << 4)
#define RAGEL_WOP2_NUM_EXP         (1u << 5)
#define RAGEL_WOP2_NUM_HEX         (1u << 6)

// lane_kind values matching Go laneSlow..lanePlainArg
#define RAGEL_WLANE_SLOW   0
#define RAGEL_WLANE_ALPHA  1
#define RAGEL_WLANE_DIGIT  2
#define RAGEL_WLANE_SPACE  3
#define RAGEL_WLANE_PUNCT  4
#define RAGEL_WLANE_ARG    5

#define RAGEL_MORPH_BOUND_WS_RUN      (1u << 1)
#define RAGEL_MORPH_BOUND_NUM_IDENT   (1u << 7)
#define RAGEL_MORPH_BOUND_TYPE_CHANGE (1u << 15)

#define RAGEL_WORD_EXACT    0
#define RAGEL_WORD_PREFIX   1
#define RAGEL_WORD_SUFFIX   2
#define RAGEL_WORD_CONTAINS 3
#define RAGEL_WORD_BOUNDARY 4

#define RAGEL_GRAMMAR_IDENT  4
#define RAGEL_GRAMMAR_NUMBER 7
#define RAGEL_GRAMMAR_QUOTED 14

// Hot 8-byte descriptor for fastIdent inner loop (256 * 8 = 2 KB total!)
typedef struct {
    uint16_t row;
    uint16_t s2;
    uint8_t  alpha;
    uint8_t  code;
    uint8_t  tags;
    uint8_t  forms_alpha;
} ragel_c_fast_op;

// Full per-byte descriptor (32 bytes * 256 = 8 KB)
typedef struct {
    uint64_t or_bits;
    uint32_t morph_bound;
    uint16_t surf_flags;
    uint16_t agg_flags;
    uint8_t  flags;
    uint8_t  flags2;
    int8_t   paren;
    uint8_t  morph_kind;
    uint8_t  lane_kind;
    uint8_t  totals_mask;
    uint8_t  has_expr_op;
    uint8_t  expr_gap;
    uint8_t  island_gap;
    int8_t   total0;
    int8_t   total1;
    uint8_t  totals_more;
    uint8_t  tail_row;
    uint8_t  pad[3];
} ragel_c_wide_op;

typedef struct {
    // Hot tables first (total ~14 KB, fits effortlessly in L1D!)
    ragel_c_fast_op fast_ops[256]; // 2 KB
    uint8_t         fast_ident[256]; // 256 B (1 if RAGEL_WOP_FAST_IDENT)
    ragel_c_wide_op ops[256];      // 8 KB
    uint64_t        win_table[256];// 2 KB
    uint8_t         utf8_class[256];
    uint8_t         utf8_trans[108];

    // Lexicon AC tables
    uint16_t *j_next;
    uint64_t *j_hits;
    uint8_t  *w_out;
    uint16_t *forms_flat;
    uint64_t *forms_self; // flattened [n][2]
    uint64_t  forms_magic;
    uint32_t  forms_self_len;
    uint8_t   j_shift;

    uint8_t  lex_size[64];
    uint64_t lex_classes[64];
    uint64_t lex_modes[5];

    // Two-byte operator tail bitsets (up to 32 distinct first bytes)
    uint64_t tail_bits[32][4];

    uint64_t fast_mask0;
    uint64_t fast_mask1;
    uint64_t t_interior;

    uint16_t non_ascii_flags;
    uint8_t  non_ascii_totals;
    uint8_t  fast_non_ascii;
    uint8_t  fast_non_ascii_raw;
    uint8_t  check_utf8;
    uint8_t  do_syntax;
    uint8_t  esc_char;
    uint8_t  infix_char;
    uint8_t  has_line_open;
    uint8_t  line_open[2];
    uint8_t  line_end;
    uint8_t  except_before_line;
    uint8_t  has_block_open;
    uint8_t  block_open[2];
    uint8_t  block_close[2];
    uint8_t  expr_gaps;
    uint8_t  morph_digit;
    uint8_t  morph_alpha;
    uint8_t  morph_ws;
} ragel_c_wide_plan;

// Mutable state exchanged between Go and C99 across one wide call.
typedef struct {
    uint64_t prev_ident;
    uint64_t v_words;
    uint64_t v_classes;
    uint64_t right;
    uint64_t suffix;
    uint64_t mask0, mask1, mask2, mask3;
    uint64_t win_prev, win_cur, win_best;
    int32_t  win_end;

    uint32_t v_bytes;
    uint32_t v_atoms;
    uint32_t v_boundaries;
    uint32_t v_trimmed;
    uint32_t st_leading;
    uint32_t v_count;
    uint32_t v_distinct;
    uint32_t v_depth;
    uint32_t v_imbalance;
    uint32_t v_quotes;
    uint32_t ident_run_total;

    int32_t  ident_start;
    int32_t  ident_raw;
    int32_t  pos_base;

    // Candidate head (islands)
    int32_t  cand_raw_start, cand_raw_end, cand_start, cand_end;
    uint8_t  cand_word;
    uint8_t  cand_valid;
    uint8_t  cand_gaps;
    uint8_t  cand_dirty;

    // Expr top-level operand + number summary + quote span (valid when expr_top_nonzero == 0)
    int64_t  expr_val_num;
    int64_t  expr_val_den;
    int32_t  expr_val_raw_start, expr_val_raw_end, expr_val_start, expr_val_end;
    uint32_t expr_numbers;
    uint32_t expr_max_width;
    uint8_t  expr_val_kind;
    uint8_t  expr_val_gaps;
    uint8_t  expr_gap;
    uint8_t  expr_val_dirty;

    int32_t  expr_quote_raw_start, expr_quote_raw_end, expr_quote_start, expr_quote_end;
    uint8_t  expr_quote_dirty;

    uint32_t prev;
    uint32_t base;
    uint32_t totals[8];
    uint32_t levels[8];
    uint32_t counts[8];

    uint16_t state;
    uint16_t fs;
    uint16_t surf_flags;
    uint16_t fast_surf_flags;

    uint8_t  at;
    uint8_t  first;
    uint8_t  match;
    uint8_t  follow;
    uint8_t  tags;
    uint8_t  whole;
    uint8_t  last_kind;
    uint8_t  last;
    uint8_t  st_previous;
    uint8_t  utf8;
    uint8_t  quote;
    uint8_t  have_ident;
    uint8_t  maybe_line;
    uint8_t  prior_marker;
    uint8_t  dirty_parens;
    uint8_t  block_tail;

    // Control flags for this call
    uint8_t  line_comment;
    uint8_t  block_comment;
    uint8_t  infix;
    uint8_t  escape;
    uint8_t  st_pending;
    uint8_t  expr_pending;
    uint8_t  num_active;
    uint8_t  expr_unsub;
    uint8_t  expr_top_nonzero;
    uint8_t  active_struct;
    uint8_t  islands;
    uint8_t  project_groups;
    uint8_t  group_depth;
    uint8_t  use_wide_hist;
} ragel_c_wide_state;

ragel_c_wide_plan *ragel_wide_plan_new(void);
void ragel_wide_plan_free(ragel_c_wide_plan *p);

int ragel_wide_plan_set_tables(
    ragel_c_wide_plan *p,
    const uint16_t *j_next, size_t j_next_len,
    const uint64_t *j_hits, size_t j_hits_len,
    const uint8_t *w_out, size_t w_out_len,
    const uint16_t *forms_flat, size_t forms_flat_len,
    const uint64_t *forms_self, size_t forms_self_len,
    uint64_t forms_magic
);

int ragel_wide_delayed_run(
    const ragel_c_wide_plan * restrict p,
    const uint8_t * restrict src,
    int cap,
    intptr_t * restrict hist,
    ragel_c_wide_state * restrict st
);

#ifdef __cplusplus
}
#endif

#endif
