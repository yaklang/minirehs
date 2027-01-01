#ifndef RAGEL_LANG_FAST_H
#define RAGEL_LANG_FAST_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RAGEL_LBF_INLINE_START   (1u << 0)
#define RAGEL_LBF_PREFIX_CONT    (1u << 1)
#define RAGEL_LBF_REC_BEFORE     (1u << 2)
#define RAGEL_LBF_REC_AFTER      (1u << 3)
#define RAGEL_LBF_COUNTED_BND    (1u << 4)
#define RAGEL_LBF_SPAN_BEFORE    (1u << 5)
#define RAGEL_LBF_SCOPE_BEGIN    (1u << 6)
#define RAGEL_LBF_SCOPE_END      (1u << 7)

#define RAGEL_RUN_INLINE         (1u << 0)
#define RAGEL_RUN_BEFORE         (1u << 1)
#define RAGEL_RUN_AFTER          (1u << 2)
#define RAGEL_RUN_OPEN           (1u << 3)
#define RAGEL_RUN_CLOSE          (1u << 4)
#define RAGEL_RUN_HEX            (1u << 5)
#define RAGEL_RUN_HI             (1u << 6)

typedef struct {
    uint8_t  word;
    uint8_t  form;
    uint8_t  look;
    uint8_t  flags;
    uint16_t changed;
    uint16_t lit_off; /* 0xffffu if none; else base index in run_literals */
} ragel_c_run_sym;

typedef struct {
    // Per-view fork masks (16 * 256 * 2 = 8 KB)
    uint16_t forks[16][256];
    ragel_c_run_sym run_col[256];
    uint16_t *run_literals;
    uint32_t  run_literals_len;
    uint64_t  run_lead_mask;
    uint64_t  run_start;
    int32_t   run_octets;
    uint16_t  run_inline;
    uint8_t   has_run;
    uint8_t   bflags[256];
    uint8_t  interior_cls[256];
    int8_t   hex_val[256];
    uint8_t  terms_alpha[256];
    uint8_t  forms_alpha[128];
    uint8_t  prefix_alpha[128];
    uint8_t  anchor_alpha[256];
    uint64_t heads0[256];
    uint64_t heads1[256];
    uint64_t clear_order[256];

    // Flattened DFA tables
    uint16_t *terms_fast_trans;
    uint16_t *terms_trans;
    uint64_t *terms_out;
    uint8_t   terms_row_shift;
    uint8_t   terms_out_shift;

    uint16_t *forms_next;
    uint64_t *forms_out;
    uint32_t  forms_stride;

    uint16_t *prefix_next;
    uint64_t *prefix_out;
    uint32_t  prefix_stride;

    uint16_t *anchor_next;
    uint64_t *anchor_out;
    uint32_t  anchor_stride;

    uint64_t triggers;
    uint64_t counted_trigger;
    uint64_t span_after;
    uint16_t after_lanes[64];
    int32_t  after_limit[16];
    uint64_t after_first_mask[16][2];
    uint8_t  has_after_meta;
    uint64_t order_watch;
    uint64_t order_openers;
    uint64_t order_ends;
    uint64_t order_always_first;
    uint64_t rec_mask;
    uint64_t rec_direct;
    uint64_t radix_lead_mask;
    uint64_t radix_lead;

    int32_t  clip_at;
    int32_t  octet_search;
    int8_t   octet_want0;
    int8_t   octet_want1;

    // Per-view feature bitmasks (bit i = enabled on view i)
    uint16_t octets_views;
    uint16_t records_views;
    uint16_t inline_views;
    uint16_t span_views;

    uint8_t  has_terms;
    uint8_t  has_forms;
    uint8_t  has_prefix;
    uint8_t  has_prefix_capture;
    uint8_t  has_anchor;
    uint8_t  has_rec_boundary;
    uint8_t  has_rec_interior;
    uint8_t  has_radix;
    uint8_t  has_counted;
    uint8_t  has_scope;
    uint8_t  has_span_whole;
} ragel_c_lang_plan;

typedef struct {
    uint64_t mask0, mask1, mask2, mask3;
    uint64_t terms0, terms1, repeated;
    uint64_t scoped0, scoped1;
    uint64_t prefix_val;
    uint64_t head;
    uint64_t forms_val;
    int32_t  bytes;

    uint64_t remain;
    uint64_t prior;
    uint64_t counted_prec;
    uint64_t span_reject;
    uint64_t radix_hist;

    uint64_t int_allowed;
    uint64_t int_ends;
    uint64_t int_unique;
    uint64_t int_req0, int_req1, int_req2;

    int32_t  rec_first_before;
    int32_t  rec_last_after;
    int32_t  rune_start;
    int32_t  rune_end;

    uint16_t word;
    uint16_t prefix_st;
    uint16_t anchor_st;
    uint32_t form_st;

    uint8_t  in_scope;
    uint8_t  oct_prev;
    uint8_t  radix_phase;
} ragel_c_lang_state;

ragel_c_lang_plan *ragel_lang_plan_new(void);
void ragel_lang_plan_free(ragel_c_lang_plan *p);

int ragel_lang_plan_set_tables(
    ragel_c_lang_plan *p,
    const uint16_t *terms_fast_trans, size_t terms_fast_len,
    const uint16_t *terms_trans, size_t terms_trans_len,
    const uint64_t *terms_out, size_t terms_out_pairs,
    const uint16_t *forms_next, size_t forms_next_len,
    const uint64_t *forms_out, size_t forms_out_len,
    const uint16_t *prefix_next, size_t prefix_next_len,
    const uint64_t *prefix_out, size_t prefix_out_len,
    const uint16_t *anchor_next, size_t anchor_next_len,
    const uint64_t *anchor_out, size_t anchor_out_len
);

int ragel_lang_view_run(
    const ragel_c_lang_plan * restrict p,
    int view_idx,
    uint16_t active_mask,
    const uint8_t * restrict src,
    int n,
    ragel_c_lang_state * restrict st,
    uint8_t * restrict rec_prefix
);

typedef struct {
    uint64_t mask0, mask1, mask2, mask3;
    uint64_t forms;
    uint64_t terms0, terms1, repeated;
    uint64_t scoped0, scoped1;
    uint64_t hist;
    uint64_t lead;
    uint64_t ia, ie, iu;
    uint64_t e0, e1, e2;
    uint64_t ct, sv;
    int32_t  fb, la;
    int32_t  rune_start, rune_end;
    uint16_t word;
    uint16_t form;
    uint16_t prefix;
    uint16_t identity;
    uint16_t ev_word;
    uint16_t ev_form;
    uint16_t ev_prefix;
    uint8_t  ev_ready;
    uint8_t  scope;
    uint8_t  in_scope;
    uint8_t  scope_synced;
    uint8_t  prev;
} ragel_c_passive_state;

int ragel_lang_plan_set_run(
    ragel_c_lang_plan *p,
    const ragel_c_run_sym *col256,
    const uint16_t *literals, size_t literals_len,
    uint64_t lead_mask, uint64_t start,
    int32_t octets, uint16_t inline_views
);

int ragel_lang_passive_root(
    const ragel_c_lang_plan * restrict p,
    const uint8_t * restrict src,
    int n,
    uint16_t shared,
    uint16_t forks,
    int32_t k,
    int32_t earliest,
    ragel_c_passive_state * restrict st,
    uint8_t * restrict rec_prefix
);

typedef struct {
    uint64_t prefix_val;
    uint64_t remain;
    uint64_t int_allowed;
    uint64_t int_ends;
    uint64_t int_unique;
    uint64_t int_req0, int_req1, int_req2;
    int32_t  bytes;
    int32_t  rec_first_before;
    int32_t  rec_last_after;
    uint16_t prefix_st;
} ragel_c_prefix_state;

int ragel_lang_prefix_records(
    const ragel_c_lang_plan * restrict p,
    const uint8_t * restrict src,
    int n,
    ragel_c_prefix_state * restrict st,
    uint8_t * restrict rec_prefix
);

#ifdef __cplusplus
}
#endif

#endif
