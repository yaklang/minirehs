#ifndef RAGEL_PARTITION_FAST_H
#define RAGEL_PARTITION_FAST_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    RAGEL_PART_RUN        = 1u << 0,
    RAGEL_PART_INDENT     = 1u << 1,
    RAGEL_PART_PADDING    = 1u << 2,
    RAGEL_PART_SPACE      = 1u << 3,
    RAGEL_PART_PROTECTED  = 1u << 4,
    RAGEL_PART_DEEP       = 1u << 5,
    RAGEL_PART_OPEN_TAIL  = 1u << 6,
    RAGEL_PART_PLAIN_STEP = 1u << 7,
    RAGEL_PART_QUOTE_STEP = 1u << 8,
    RAGEL_PART_NOCUT_STEP = 1u << 9
};

enum {
    RAGEL_PART_KIND_PLAIN     = 0u,
    RAGEL_PART_KIND_RUN       = 1u,
    RAGEL_PART_KIND_BLOCK     = 2u,
    RAGEL_PART_KIND_PARAGRAPH = 3u,
    RAGEL_PART_KIND_STATEMENT = 4u
};

enum {
    RAGEL_PSF_QUOTE  = 1u << 0,
    RAGEL_PSF_PREFIX = 1u << 1
};

typedef struct {
    uint16_t flags[256];
    uint16_t tbl_flags[256];
    uint8_t  surf_flags[256];
    int8_t   paren[256];
    uint8_t  stop_plain_bm[32];
    uint8_t  stop_quote_bm[32];
    uint8_t  stop_nocut_bm[32];
    uint64_t plain_safe_mask[4];
    uint64_t plain_nocut_mask[4];
    uint64_t single_line_safe_mask[4];
    uint64_t single_line_nocut_mask[4];

    uint16_t plain_stop;
    uint8_t  line_end;
    uint8_t  escape;
    uint8_t  infix;
    uint8_t  except_before_line;
    uint8_t  has_line_open;
    uint8_t  line_open[2];
    uint8_t  has_block_open;
    uint8_t  block_open[2];
    uint8_t  has_block_close;
    uint8_t  block_close[2];

    uint8_t  open_lit[32];
    uint8_t  close_lit[32];
    int32_t  open_len;
    int32_t  close_len;
    int32_t  open_close_min;

    uint8_t  statement;
    uint8_t  separator;
    uint8_t  relax_close;
    uint8_t  relax_space;
    uint8_t  cr;
    uint8_t  inline_q;
    uint8_t  pad0[2];

    int32_t  safe_prefix;
    int32_t  max_parts;
    int32_t  paragraph_min;
    int32_t  backtrack;
    int32_t  depth_limit;
    int32_t  max_indent;
    int32_t  min_run;
} ragel_c_part_plan;

typedef struct {
    int32_t start;
    int32_t end;
    uint8_t kind;
    uint8_t enclosed;
    uint8_t pad[2];
} ragel_c_part;

typedef struct {
    int32_t escape_cut;
    int32_t safe;
    int32_t size;
    int32_t skip;
    int32_t depth;
    int32_t deep;
    int32_t excess;
    int32_t nest[8];
    int32_t count;
    int32_t run_start;

    int32_t cuts_target;
    int32_t cuts_start;
    int32_t cuts_len;
    uint8_t cuts_explicit;
    uint8_t cuts_overflow;

    int32_t ckpt_target;
    int32_t ckpt_start;
    int32_t ckpt_len;
    uint8_t ckpt_explicit;
    uint8_t ckpt_overflow;

    uint8_t skipped;
    uint8_t plain;
    uint8_t line_start;
    uint8_t line;
    uint8_t block;
    uint8_t escaped;
    uint8_t enclosed;
    uint8_t quote;
    uint8_t marker;
    uint8_t opening;
    uint8_t closing;
    uint8_t tail;
} ragel_c_part_state;

ragel_c_part_plan *ragel_part_plan_new(void);
void ragel_part_plan_free(ragel_c_part_plan *p);
void ragel_part_plan_finalize(ragel_c_part_plan *p);

/* Advances boundaryState over src[i..len) without per-byte anchor work.
 * Returns final index (== len unless parts_cap was exhausted on explicit cuts). */
int32_t ragel_part_advance_closed(
    const ragel_c_part_plan * restrict p,
    ragel_c_part_state * restrict c,
    const uint8_t * restrict src,
    int32_t i,
    int32_t len,
    ragel_c_part * restrict parts,
    int32_t parts_cap
);

#ifdef __cplusplus
}
#endif

#endif
