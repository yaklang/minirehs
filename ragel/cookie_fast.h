#ifndef MINIREHS_RAGEL_COOKIE_FAST_H
#define MINIREHS_RAGEL_COOKIE_FAST_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RAGEL_COOKIE_HEAD_ROW      ((uint16_t)((1u << 10) - 1u))
#define RAGEL_COOKIE_HEAD_CONTAINS ((uint16_t)(1u << 10))
#define RAGEL_COOKIE_HEAD_INVALID  ((uint16_t)(1u << 11))
#define RAGEL_COOKIE_HEAD_WORD     ((uint16_t)(1u << 12))
#define RAGEL_COOKIE_HEAD_SPACE    ((uint16_t)(1u << 13))
#define RAGEL_COOKIE_HEAD_COLON    ((uint16_t)(1u << 14))
#define RAGEL_COOKIE_HEAD_NUL      ((uint16_t)(1u << 15))

#define RAGEL_COOKIE_HEAD_END      (UINT64_C(1) << 40)
#define RAGEL_COOKIE_HEAD_LINE     (UINT64_C(1) << 41)

#define RAGEL_COOKIE_EV_FIRST       ((uint16_t)(1u << 0))
#define RAGEL_COOKIE_EV_NAME_MATCH  ((uint16_t)(1u << 1))
#define RAGEL_COOKIE_EV_BAD_NAME    ((uint16_t)(1u << 2))
#define RAGEL_COOKIE_EV_QUOTED      ((uint16_t)(1u << 3))
#define RAGEL_COOKIE_EV_UNBALANCED  ((uint16_t)(1u << 4))
#define RAGEL_COOKIE_EV_VAL_KNOWN   ((uint16_t)(1u << 5))
#define RAGEL_COOKIE_EV_FORMS_KNOWN ((uint16_t)(1u << 6))
#define RAGEL_COOKIE_EV_VAL_INDEXED ((uint16_t)(1u << 7))
#define RAGEL_COOKIE_EV_NAME_KNOWN  ((uint16_t)(1u << 8))
#define RAGEL_COOKIE_EV_EXTRA_KNOWN ((uint16_t)(1u << 9))

#define RAGEL_COOKIE_MAX_WINDOWS 64

typedef struct {
    uint64_t fragment;
    uint64_t fragment_facts;
    uint64_t forms;
    uint32_t resume;
    uint16_t name_hit;
    uint16_t name_end;
    uint8_t  exact;
    uint8_t  orphan;
    uint8_t  _pad[6];
} ragel_c_cookie_head_out;

typedef struct {
    uint64_t mask0;
    uint64_t mask1;
    uint16_t next;
    uint16_t _pad[3];
} ragel_c_cookie_block_step;

typedef struct {
    ragel_c_cookie_block_step primary;
    ragel_c_cookie_block_step alt;
} ragel_c_cookie_block_pair;

typedef struct {
    uint16_t  start;
    uint16_t  width;
    uint8_t   shift;
    uint8_t   _pad[3];
    uint16_t *next;   /* states * 256 */
    uint64_t *output; /* states */
} ragel_c_cookie_window;

typedef struct {
    uint64_t form;
    uint8_t  flag;
    uint8_t  _pad[7];
} ragel_c_cookie_obj_row;

typedef struct {
    int32_t  next;
    uint64_t bits;
    uint16_t job;
    uint16_t state;
} ragel_c_cookie_win_head;

typedef struct {
    uint64_t active;
    uint64_t seen;
} ragel_c_cookie_word_head;

typedef struct {
    /* Compact head DFA */
    uint64_t                 head_symbol[256];
    uint16_t                *head_next;
    ragel_c_cookie_head_out *head_out;
    uint64_t                 head_sticky;
    uint8_t                  head_shift;
    uint8_t                  head_names;
    uint8_t                  has_name_side;
    uint8_t                  name_side_shift;
    uint8_t                  name_side_class[256];
    uint16_t                *name_side_next;
    uint64_t                *name_side_out;

    /* Exact value dictionary */
    uint8_t                  has_values;
    uint8_t                  has_objects;
    uint8_t                  has_forms;
    uint8_t                  has_contains;
    uint16_t                 val_dict_class[256];
    int32_t                  val_dict_width;
    uint16_t                *val_dict_next;
    uint16_t                *val_dict_out;

    /* Value form DFA and precomputed block/self-loop tables */
    int32_t                  val_limit;
    int32_t                  val_form_limit;
    uint8_t                  val_class[256];
    uint8_t                  val_shift;
    uint8_t                  val_has_blocks;
    uint8_t                  val_has_pairs;
    uint8_t                  _pad0;
    uint16_t                *val_single;
    uint64_t                *val_self_mask; /* num_states * 2 */
    ragel_c_cookie_block_pair *val_blocks;
    int32_t                  val_pair_stride;
    uint16_t                *val_pair_next;
    uint8_t                 *val_pair_code; /* 128 * 128 */
    uint64_t                *val_forms_out;

    /* Value substring word matcher */
    uint64_t                 c_begin;
    uint64_t                 c_end;
    uint64_t                 c_output;
    uint64_t                 c_first[2];
    uint64_t                 c_second[2];
    uint64_t                 c_byte_step[128];
    uint8_t                  c_has_len1;
    uint8_t                  _pad1[3];

    /* Disjoint field-prefix windows */
    int32_t                  num_windows;
    ragel_c_cookie_window    windows[RAGEL_COOKIE_MAX_WINDOWS];

    /* Encoded object DFA (%7B%22 / %7b%22) */
    uint8_t                  has_obj_plan;
    uint8_t                  obj_shift;
    uint8_t                  _pad2[2];
    int32_t                  obj_min_single;
    int32_t                  obj_limit;
    uint16_t                 obj_initial[2];
    uint16_t                 obj_begin[2];
    uint8_t                  obj_class[256];
    uint16_t                *obj_next;
    uint16_t                *obj_lex;
    ragel_c_cookie_block_step *obj_blocks;
    ragel_c_cookie_block_step *obj_lex_blocks;
    ragel_c_cookie_obj_row  *obj_rows;
    ragel_c_cookie_obj_row  *obj_outputs;
    ragel_c_cookie_win_head  obj_win_head[2];
    ragel_c_cookie_word_head obj_word_head[2];
} ragel_c_cookie_grammar;

typedef struct {
    int32_t pos;
    int32_t wire_start;
    int32_t wire_end;
    uint8_t wire_active;
    uint8_t wire_done;
    uint8_t wire_nul;
    uint8_t _pad;
} ragel_c_cookie_cursor;

typedef struct {
    int32_t  start;
    int32_t  equal;
    int32_t  end;
    int32_t  next_pos;
    int32_t  wire_start;
    int32_t  wire_end;
    uint32_t name_shape;
    uint32_t name_hash;
    uint16_t value_id;
    uint16_t flags;
    uint16_t name_classes;
    uint8_t  wire_done;
    uint8_t  wire_nul;
    uint8_t  assign_depth;
    uint8_t  _pad_ev[7];
    uint64_t name_forms;
    uint64_t val_mask0;
    uint64_t val_mask1;
    uint64_t val_forms;
    uint64_t extra_forms;
} ragel_c_cookie_ev;

ragel_c_cookie_grammar *ragel_cookie_grammar_new(void);
void ragel_cookie_grammar_free(ragel_c_cookie_grammar *g);

int ragel_cookie_grammar_set_head(
    ragel_c_cookie_grammar *g,
    const uint64_t *symbol256,
    uint8_t shift,
    uint8_t names,
    uint64_t sticky,
    const uint16_t *next,
    int32_t next_len,
    const ragel_c_cookie_head_out *out,
    int32_t out_len
);

int ragel_cookie_grammar_set_name_side(
    ragel_c_cookie_grammar *g,
    const uint8_t *class256,
    uint8_t shift,
    const uint16_t *next,
    int32_t next_len,
    const uint64_t *out,
    int32_t out_len
);

int ragel_cookie_grammar_set_values(
    ragel_c_cookie_grammar *g,
    const uint16_t *class256,
    int32_t width,
    const uint16_t *next,
    int32_t next_len,
    const uint16_t *out,
    int32_t out_len
);

int ragel_cookie_grammar_set_forms(
    ragel_c_cookie_grammar *g,
    int32_t limit,
    int32_t form_limit,
    uint8_t has_objects,
    const uint8_t *class256,
    uint8_t shift,
    const uint16_t *single,
    int32_t single_len,
    const uint64_t *forms_out,
    int32_t forms_out_len,
    const ragel_c_cookie_block_pair *blocks,
    int32_t blocks_len,
    int32_t pair_stride,
    const uint16_t *pair_next,
    int32_t pair_next_len,
    const uint8_t *pair_code16384
);

void ragel_cookie_grammar_set_contains(
    ragel_c_cookie_grammar *g,
    uint64_t begin,
    uint64_t end,
    uint64_t output,
    uint64_t first0,
    uint64_t first1,
    uint64_t second0,
    uint64_t second1,
    uint8_t has_len1,
    const uint64_t *byte_step128
);

int ragel_cookie_grammar_add_window(
    ragel_c_cookie_grammar *g,
    uint16_t start,
    uint16_t width,
    uint8_t shift,
    const uint16_t *next,
    int32_t next_len,
    const uint64_t *output,
    int32_t output_len
);

int ragel_cookie_grammar_set_object(
    ragel_c_cookie_grammar *g,
    int32_t min_single,
    int32_t obj_limit,
    const uint8_t *class256,
    uint8_t shift,
    const uint16_t *initial2,
    const uint16_t *begin2,
    const uint16_t *next,
    int32_t next_len,
    const uint16_t *lex,
    int32_t lex_len,
    const ragel_c_cookie_block_step *blocks,
    int32_t blocks_len,
    const ragel_c_cookie_block_step *lex_blocks,
    int32_t lex_blocks_len,
    const ragel_c_cookie_obj_row *rows,
    int32_t rows_len,
    const ragel_c_cookie_obj_row *outputs,
    int32_t outputs_len,
    const ragel_c_cookie_win_head *win_head2,
    const ragel_c_cookie_word_head *word_head2
);

int32_t ragel_cookie_drain(
    const ragel_c_cookie_grammar *g,
    const uint8_t *raw,
    int32_t raw_len,
    ragel_c_cookie_cursor *cur,
    ragel_c_cookie_ev *out,
    int32_t max_out
);

#ifdef __cplusplus
}
#endif

#endif
