#ifndef RAGEL_SURFACE_FAST_H
#define RAGEL_SURFACE_FAST_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RAGEL_SOP_FAST_LANE (1u << 0)
#define RAGEL_SOP_TRIM      (1u << 2)
#define RAGEL_SOP_COUNTED   (1u << 3)
#define RAGEL_SOP_QUOTE     (1u << 4)
#define RAGEL_SOP_PREFIX    (1u << 5)
#define RAGEL_SOP_ALPHA     (1u << 6)
#define RAGEL_SURFACE_MARKERS 16u

typedef struct {
    uint8_t flags;
    int8_t  paren;
    uint8_t morph_kind;
    uint8_t totals_mask;
    uint32_t bound;
    uint64_t win;
} ragel_c_surface_fast;

typedef struct {
    ragel_c_surface_fast fops[256];
    uint64_t win_lut[256];
    uint32_t delta[32][32];
    uint16_t surf_flags[256];
    uint8_t  utf8_class[256];
    uint8_t  utf8_trans[108];
    uint8_t  lean_lo[16];
    uint8_t  lean_hi[16];
    uint8_t  win_lo[16];
    uint8_t  win_hi[16];
    uint8_t  win_byte[128];
    uint8_t  win_byte_ok;
    uint64_t win_mask[2];
    uint64_t t_interior;
    uint8_t  do_syntax;
    uint8_t  check_utf8;
    uint8_t  esc_char;
    uint8_t  infix_char;
    uint8_t  has_line_open;
    uint8_t  line_open[2];
    uint8_t  line_end;
    uint8_t  except_before_line;
    uint8_t  has_block_open;
    uint8_t  block_open[2];
    uint8_t  block_close[2];
} ragel_c_surface_plan;

typedef struct {
    uint64_t m0, m1, m2, m3;
    uint64_t win_prev, win_cur, win_best;
    uint64_t v_words;
    int32_t  win_end;
    uint32_t v_bytes;
    uint32_t v_atoms;
    uint32_t v_bounds;
    uint32_t v_trimmed;
    uint32_t st_leading;
    uint32_t v_count;
    uint32_t v_distinct;
    uint32_t v_quotes;
    uint32_t v_depth;
    uint32_t v_imbalance;
    uint32_t totals[8];
    uint32_t levels[8];
    uint32_t counts[8];
    uint16_t surf_flags;
    uint8_t  last_kind;
    uint8_t  last;
    uint8_t  st_prev;
    uint8_t  utf8;
    uint8_t  quote;
    uint8_t  seen;
    uint8_t  escape;
    uint8_t  line;
    uint8_t  block;
    uint8_t  pending;
    uint8_t  maybe_line;
    uint8_t  tail;
    uint8_t  infix;
    uint8_t  prior_marker;
    uint8_t  dirty_parens;
} ragel_c_surface_state;

typedef struct {
    uint32_t keep, cur_run;
    uint8_t cur_last, toggle, period, marker_count;
    uint32_t markers[RAGEL_SURFACE_MARKERS];
    uint32_t edge_offset;
} ragel_c_surface_run;

ragel_c_surface_plan *ragel_surface_plan_new(void);
void ragel_surface_plan_free(ragel_c_surface_plan *p);

int ragel_surface_only_run(
    const ragel_c_surface_plan * restrict p,
    const uint8_t * restrict src,
    int cap,
    const uint16_t * restrict row_table,
    uint16_t edge_id,
    ragel_c_surface_state * restrict st,
    ragel_c_surface_run * restrict rc,
    uint8_t * restrict dst,
    const uint8_t * restrict skip,
    intptr_t * restrict run_counts,
    const uint8_t * restrict classes,
    uint64_t * restrict edges,
    int lean
);

#ifdef __cplusplus
}
#endif

#endif
