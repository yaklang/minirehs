#ifndef MINIREHS_RAGEL_FORM_FAST_H
#define MINIREHS_RAGEL_FORM_FAST_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RAGEL_FORM_ACT_PLUS     (UINT64_C(1) << 32)
#define RAGEL_FORM_ACT_END      (UINT64_C(1) << 33)
#define RAGEL_FORM_ACT_WORD     (UINT64_C(1) << 34)
#define RAGEL_FORM_ACT_PADDING  (UINT64_C(1) << 35)
#define RAGEL_FORM_KEY_EQUAL    (UINT64_C(1) << 36)
#define RAGEL_FORM_KEY_QUESTION (UINT64_C(1) << 37)
#define RAGEL_FORM_KEY_INDEX    (UINT64_C(1) << 38)

#define RAGEL_FORM_KEY_BOUNDARY (RAGEL_FORM_ACT_END | RAGEL_FORM_KEY_EQUAL)
#define RAGEL_FORM_KEY_EVENTS   (RAGEL_FORM_ACT_PLUS | RAGEL_FORM_KEY_QUESTION | RAGEL_FORM_KEY_INDEX)
#define RAGEL_FORM_ACT_MASK     (RAGEL_FORM_ACT_PLUS | RAGEL_FORM_ACT_END | RAGEL_FORM_ACT_WORD | RAGEL_FORM_ACT_PADDING)

#define RAGEL_FORM_KEY_FOLD_SHIFT 40
#define RAGEL_FORM_KEY_ROW_SHIFT  48

#define RAGEL_FORM_EV_NAME_EXACT    ((uint16_t)(1u << 0))
#define RAGEL_FORM_EV_NAME_CONTAINS ((uint16_t)(1u << 1))
#define RAGEL_FORM_EV_PLUS          ((uint16_t)(1u << 2))
#define RAGEL_FORM_EV_OBSERVED      ((uint16_t)(1u << 3))
#define RAGEL_FORM_EV_ROOTED        ((uint16_t)(1u << 4))
#define RAGEL_FORM_EV_RAW_B64       ((uint16_t)(1u << 5))
#define RAGEL_FORM_EV_KEY_PLUS      ((uint16_t)(1u << 6))
#define RAGEL_FORM_EV_VAL_PLUS      ((uint16_t)(1u << 7))
#define RAGEL_FORM_EV_PADDING_ONLY  ((uint16_t)(1u << 8))
#define RAGEL_FORM_EV_INTRODUCED    ((uint16_t)(1u << 9))
#define RAGEL_FORM_EV_IDX_INVALID    ((uint16_t)(1u << 10))
#define RAGEL_FORM_EV_IDX_OPEN       ((uint16_t)(1u << 11))
#define RAGEL_FORM_EV_IDX_CLOSED     ((uint16_t)(1u << 12))
#define RAGEL_FORM_EV_IDX_AFTER_JOIN ((uint16_t)(1u << 13))

#define RAGEL_FORM_BATCH_EVS  32
#define RAGEL_FORM_BATCH_IDXS  8

typedef struct {
    uint64_t emitted;
    uint64_t pending;
    uint16_t next;
    uint16_t _pad[3];
} ragel_c_form_triple;

typedef struct {
    uint64_t val_table[256];
    uint32_t val_flags32[256];
    uint8_t  val_stop_lo[16];
    uint8_t  val_stop_hi[16];
    uint8_t  val_stop_has_high;

    uint8_t  root;
    uint8_t  literal_plus;
    uint8_t  padded;
    uint8_t  has_objects;
    uint8_t  max_depth;
    uint8_t  max_part;
    uint8_t  has_assignment;

    uint8_t  has_keymap;
    uint8_t  has_fragments;
    uint8_t  has_triples;
    uint8_t  frag_row_shift;
    uint8_t  frag_out_shift;
    uint8_t  _pad0[3];

    /* NamePlan bit-parallel NFA */
    uint64_t name_pos[256];
    uint32_t name_shape[256];
    uint8_t  name_alpha[256];
    uint64_t name_starts;
    uint64_t name_anchored;
    uint64_t name_hit;
    uint64_t name_exact;

    /* Optional AssignmentPlan */
    uint8_t              key_map[256];
    uint64_t             key_ids;
    uint8_t              key_size[64];
    uint64_t             key_classes[64];
    int32_t              key_accept_len;
    int32_t              key_row_width;
    uint64_t            *key_accept;

    uint64_t             frag_followed;
    uint8_t              frag_alpha[256];
    uint16_t            *frag_trans;
    uint64_t            *frag_out_lo;

    uint8_t              triple_index[256];
    ragel_c_form_triple *triple_results;
} ragel_c_form_plan;

typedef struct {
    uint32_t slot;
    uint8_t  width;
    uint8_t  member;
    uint8_t  _pad[2];
} ragel_c_form_part;

typedef struct {
    ragel_c_form_part parts[16];
    uint8_t           depth;
    uint8_t           _pad[3];
} ragel_c_form_idx_parts;

typedef struct {
    int32_t  start;
    int32_t  equal;
    int32_t  end;
    int32_t  next_pos;
    int32_t  first_plus;
    int32_t  second_plus;
    uint32_t name_shape;
    uint32_t name_first_shape;
    uint64_t name_first;
    uint32_t key_hash;
    uint32_t mapped_hash;
    uint64_t key_class;
    uint64_t key_tokens;
    uint64_t value_tokens;
    uint64_t edge_end_tokens;
    int32_t  edge_leading;
    int32_t  edge_trailing;
    uint16_t value_flags;
    uint16_t key_tags;
    uint16_t value_tags;
    uint16_t edge_tags;
    uint16_t flags;
    uint16_t idx_bytes;
    uint8_t  idx_joins;
    int8_t   idx_slot;
    uint8_t  _pad[2];
} ragel_c_form_ev;

typedef struct {
    ragel_c_form_ev        evs[RAGEL_FORM_BATCH_EVS];
    ragel_c_form_idx_parts idxs[RAGEL_FORM_BATCH_IDXS];
} ragel_c_form_batch_buf;

ragel_c_form_plan *ragel_form_plan_new(void);
void ragel_form_plan_free(ragel_c_form_plan *p);

int ragel_form_plan_init(
    ragel_c_form_plan *p,
    const uint64_t *val_table256,
    uint8_t root,
    uint8_t literal_plus,
    uint8_t padded,
    uint8_t has_objects,
    uint8_t max_depth,
    uint8_t max_part,
    const uint64_t *name_pos256,
    const uint32_t *name_shape256,
    const uint8_t *name_alpha256,
    uint64_t name_starts,
    uint64_t name_anchored,
    uint64_t name_hit,
    uint64_t name_exact
);

int ragel_form_plan_set_assignment(
    ragel_c_form_plan *p,
    const uint8_t *key_map256,
    uint64_t key_ids,
    const uint8_t *key_size64,
    const uint64_t *key_classes64,
    const uint64_t *key_accept,
    int32_t key_accept_len,
    int32_t key_row_width,
    uint64_t frag_followed,
    const uint8_t *frag_alpha256,
    uint8_t frag_row_shift,
    uint8_t frag_out_shift,
    const uint16_t *frag_trans,
    int32_t frag_trans_len,
    const uint64_t *frag_out_lo,
    int32_t frag_out_len,
    const uint8_t *triple_index256,
    const ragel_c_form_triple *triple_results,
    int32_t triple_results_len
);

int32_t ragel_form_drain(
    const ragel_c_form_plan *p,
    const uint8_t *raw,
    int32_t raw_len,
    int32_t start_pos,
    uint8_t track_index,
    ragel_c_form_ev *ev_out,
    int32_t max_evs,
    ragel_c_form_idx_parts *idx_out,
    int32_t max_idxs
);

#ifdef __cplusplus
}
#endif

#endif
