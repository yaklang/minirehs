#ifndef RAGEL_PACKET_KERNEL_H
#define RAGEL_PACKET_KERNEL_H

#include <stdint.h>
#include <stddef.h>
#include "surface_fast.h"
#include "stream_fast.h"
#include "partition_fast.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PK_STATIC_ASSERT(cond, name) typedef char pk_static_assert_##name[(cond) ? 1 : -1]

#define PK_MAX_ROLES       64u
#define PK_MAX_PARTS       64u
#define PK_MAX_NESTING     64u
#define PK_MAX_DROP_WORDS  4u
#define PK_MAX_LEX         16u
#define PK_MAX_SURF        16u
#define PK_MAX_EXACT       32u
#define PK_MAX_FORMS       16u
#define PK_MAX_WORD        4u
#define PK_MAX_ROLLUP      8u
#define PK_MAX_EXPR        4u
#define PK_MAX_LIST_SLOTS  64u
#define PK_MAX_LIST_BYTES  4096u

/* Edge dispatch fast kinds matching Go machineEdge.fastKind. */
enum {
    PK_EDGE_SLOW   = 0u,
    PK_EDGE_NOP    = 1u,
    PK_EDGE_COMMIT = 2u,
    PK_EDGE_TAKE   = 3u,
    PK_EDGE_DELIM  = 4u
};

/* Transducer instruction opcodes matching Go opKind (1..21). */
enum {
    PK_OP_TAKE       = 1u,
    PK_OP_PAD        = 2u,
    PK_OP_EMIT       = 3u,
    PK_OP_LINK       = 4u,
    PK_OP_PROBE      = 5u,
    PK_OP_FLUSH      = 6u,
    PK_OP_MARK       = 7u,
    PK_OP_FORGET     = 8u,
    PK_OP_JUMP       = 9u,
    PK_OP_REPORT     = 10u,
    PK_OP_DIGIT      = 11u,
    PK_OP_BOUND      = 12u,
    PK_OP_SEGMENT    = 13u,
    PK_OP_STOP       = 14u,
    PK_OP_ENTER      = 15u,
    PK_OP_LEAVE      = 16u,
    PK_OP_SAVE_TOKEN = 17u,
    PK_OP_SEAL_TOKEN = 18u,
    PK_OP_DELIMITED  = 19u,
    PK_OP_ENVELOPE    = 20u,
    PK_OP_RECOVER     = 21u,
    PK_OP_DISCARD_PAD = 22u
};

/* Grammar status bits matching Go GrammarStatus. */
enum {
    PK_ST_PARTIAL   = 1u << 0,
    PK_ST_PENDING   = 1u << 1,
    PK_ST_INVALID   = 1u << 2,
    PK_ST_RECOVERED = 1u << 3,
    PK_ST_OVERFLOW  = 1u << 4,
    PK_ST_TRUNCATED = 1u << 5,
    PK_ST_AMBIGUOUS = 1u << 6
};

/* View kinds matching Go GrammarView. */
enum {
    PK_VIEW_RAW     = 0u,
    PK_VIEW_PERCENT = 1u,
    PK_VIEW_FORM    = 2u,
    PK_VIEW_JSON    = 3u
};

/* Field closure outcomes returned in pk_field_rec.outcome. */
enum {
    PK_OUT_WIRE         = 0u, /* plain / non-action role */
    PK_OUT_EMPTY        = 1u, /* empty field (raw_len == 0) */
    PK_OUT_CONSTANT     = 2u, /* exact dictionary match */
    PK_OUT_DROPPED      = 3u, /* dropped property role screened clean in track-only mode */
    PK_OUT_SCALAR_READY = 4u, /* <=64B terminal scalar complete in out_scalars */
    PK_OUT_ACTION_NEED  = 5u, /* raw field ready for action consumer (zero copy) */
    PK_OUT_GO_FIELD     = 6u, /* single-field fallback to stream (derived/sel/expr) */
    PK_OUT_ACTION_ZERO  = 7u, /* in-place native scan proved zero-effects in out_zero_acts */
    PK_OUT_ACTION_LIVE  = 8u, /* in-place native scan completed in live lane (yielded) */
    PK_OUT_ACTION_SAMPLED = 9u, /* >sample_limit plain/effective action field ready for native window sampling */
    PK_OUT_ACTION_DEC_ZERO = 10u, /* in-place native scan proved zero-effects on raw + fused decoded tracks */
    PK_OUT_ACTION_B64_ZERO = 11u, /* in-place native scan proved zero-effects on raw + base64 preview tracks */
    PK_OUT_ACTION_COMPACT_HIT = 12u,     /* completed chain-free raw hit in out_compact_hits */
    PK_OUT_ACTION_DEC_COMPACT_HIT = 13u  /* completed chain-free raw + fused decoded hit in out_compact_hits + out_dec_zero */
};

/* Auxiliary field flags in pk_field_rec.aux_flags. */
enum {
    PK_AF_SKIP_SURF     = 1u << 0,
    PK_AF_DEFER_WIN     = 1u << 1,
    PK_AF_DEFER_UTF8    = 1u << 2,
    PK_AF_DEFER_IMB     = 1u << 3
};

/* Field record misc flags in pk_field_rec.rec_flags. */
enum {
    PK_F_BARE          = 1u << 0,
    PK_F_HAS_ITEM      = 1u << 1,
    PK_F_HAS_SCOPED    = 1u << 2,
    PK_F_HAS_SURFACE   = 1u << 3,
    PK_F_HAS_SCALAR    = 1u << 4,
    PK_F_ALIAS         = 1u << 5,
    PK_F_ITEM_DUP      = 1u << 6,
    PK_F_ITEM_DUP_UNK  = 1u << 7,
    PK_F_ITEM_BAD_NAME = 1u << 8,
    PK_F_ITEM_FIRST    = 1u << 9,
    PK_F_ITEM_VAL_IDX  = 1u << 10,
    PK_F_ITEM_QUOTED   = 1u << 11,
    PK_F_ITEM_UNBAL    = 1u << 12,
    PK_F_ITEM_MATCH    = 1u << 13,
    PK_F_PROP_VALID    = 1u << 14,
    PK_F_DERIVED_FORK  = 1u << 15
};

/* Compiled per-role capability flags in pk_role_spec.flags. */
enum {
    PK_RF_PLAIN              = 1u << 0,
    PK_RF_DERIVED            = 1u << 1,
    PK_RF_ACTION             = 1u << 2,
    PK_RF_EFFECTIVE          = 1u << 3,
    PK_RF_EFFECTIVE_ONLY     = 1u << 4,
    PK_RF_LIST_KEY           = 1u << 5,
    PK_RF_LIST_VAL           = 1u << 6,
    PK_RF_PROP_KEY           = 1u << 7,
    PK_RF_SCOPE_KEY          = 1u << 8,
    PK_RF_HAS_EXACT          = 1u << 9,
    PK_RF_HAS_TERMINAL       = 1u << 10,
    PK_RF_RETIRE_DEAD        = 1u << 11,
    PK_RF_EXPR_OVERFLOW_ONLY = 1u << 12,
    PK_RF_ISOLATED           = 1u << 13,
    PK_RF_WANT_SKETCH        = 1u << 14,
    PK_RF_WANT_WIN24         = 1u << 15,
    PK_RF_HAS_SELECTION      = 1u << 16,
    PK_RF_FRAMING_LEX        = 1u << 17,
    PK_RF_HAS_GUARD          = 1u << 18,
    PK_RF_HAS_RULES_TRIG     = 1u << 19,
    PK_RF_HAS_ISLANDS        = 1u << 20,
    PK_RF_NEED_LEX_ALWAYS    = 1u << 21,
    PK_RF_SCALAR_FIRST       = 1u << 22,
    PK_RF_PROP_LEX_FUSED     = 1u << 23,
    PK_RF_NEED_LEX_CLASS     = 1u << 24
};

/* List table bits matching Go listTrim..listQuote. */
enum {
    PK_LIST_TRIM   = 1u << 0,
    PK_LIST_NAME   = 1u << 1,
    PK_LIST_SPLIT  = 1u << 2,
    PK_LIST_ASSIGN = 1u << 3,
    PK_LIST_PREFIX = 1u << 4,
    PK_LIST_QUOTE  = 1u << 5
};

/* Property key symbol bits matching Go propKeyDelim..propKeyTrim. */
enum {
    PK_PROP_DELIM = 1u << 8,
    PK_PROP_BAD   = 1u << 9,
    PK_PROP_TRIM  = 1u << 10
};

typedef struct {
    uint64_t require_mask;
    uint64_t exclude_mask;
    uint64_t class_mask;
    uint64_t arg;
    uint16_t to_state;
    uint16_t zero_state;
    uint8_t  kind;
    uint8_t  pad[3];
} pk_instr;

typedef struct {
    uint64_t fast_mark;
    uint64_t fast_forget;
    uint64_t need_last_flags;
    uint32_t op_start;
    uint16_t op_len;
    uint16_t next_state;
    uint16_t fast_next;
    uint16_t take_role;
    uint16_t delim_role;
    uint16_t fast_role;
    uint8_t  fast_kind;
    uint8_t  fast_report;
    uint8_t  fast_link;
    uint8_t  lexical;
    uint8_t  touch_tail;
    uint8_t  need_last;
    uint8_t  pad[2];
} pk_edge;

typedef struct {
    uint32_t flags;
    uint32_t action_max;
    uint32_t sel_min;
    uint32_t sel_keep;
    uint32_t sel_sample_limit;
    uint16_t part;
    uint16_t bound_role;
    uint16_t next_role;
    uint16_t inherit_role;
    uint16_t scoped_by;
    uint16_t rollup_limit;
    int16_t  lex_idx;
    int16_t  surf_idx;
    int16_t  exact_idx;
    int16_t  forms_idx;
    int16_t  guard_idx;
    int16_t  word_idx;
    int16_t  rollup_idx;
    uint8_t  derived_view;
    uint8_t  expr_limit;
    uint8_t  expr_open;
    uint8_t  expr_max_prec;
    uint8_t  expr_ascii_only;
    uint8_t  has_surf_mark;
    int8_t   expr_idx;
    uint8_t  pad[11];
} pk_role_spec;

typedef struct {
    uint64_t expr_before_mask[4];
    uint64_t expr_trigger_mask[4];
    uint64_t surf_mark_trigger[4];
    uint8_t  expr_lo[16];
    uint8_t  expr_hi[16];
} pk_role_cold;

typedef struct {
    uint8_t  op_before[256];
    uint8_t  op_after[256];
    uint8_t  op_after_mem[256];
    uint8_t  op_has_tail[256];
    uint8_t  numeric[256];
    uint8_t  two_op[32][5];
    uint8_t  stop_lo[16];
    uint8_t  stop_hi[16];
    uint8_t  fast_cls[256];
    uint8_t  fast_nz_bm[32];
    uint64_t fast_id_ok[2];
    uint8_t  two_op_len;
    uint8_t  close_ch;
    uint8_t  arg_ch;
    uint8_t  gaps;
    uint16_t call_gap_max;
    uint8_t  pad[2];
} pk_expr_plan;

typedef struct {
    uint8_t   use_joint;
    uint8_t   joint_shift;
    uint8_t   ac0_row_shift;
    uint8_t   ac0_out_shift;
    uint8_t   ac1_row_shift;
    uint8_t   ac1_out_shift;
    uint8_t   has_ac0;
    uint8_t   has_ac1;

    uint8_t   joint_alpha[256];
    uint16_t *joint_next;
    uint64_t *joint_hits;
    uint32_t  joint_next_len;
    uint32_t  joint_hits_len;

    uint8_t   ac0_alpha[256];
    uint16_t *ac0_trans;
    uint64_t *ac0_out;
    uint32_t  ac0_trans_len;
    uint32_t  ac0_out_len;

    uint8_t   ac1_alpha[256];
    uint16_t *ac1_trans;
    uint64_t *ac1_out;
    uint32_t  ac1_trans_len;
    uint32_t  ac1_out_len;

    uint64_t  ids;
    uint64_t  modes[5];
    uint64_t  classes[64];
    uint8_t   size[64];
} pk_lexicon;

typedef struct {
    uint16_t  cls[256];
    uint64_t  lengths;
    uint32_t  width;
    uint32_t  max_len;
    uint16_t *next;
    uint16_t *out;
    uint32_t  next_len;
    uint32_t  out_len;
} pk_exact_dict;

typedef struct {
    uint64_t cls;
    uint64_t lex_cls;
    uint16_t id;
    uint16_t role;
    uint16_t val_mask;
    int16_t  exact_idx;
} pk_prop_field;

typedef struct {
    uint8_t        enabled;
    uint8_t        delim;
    uint16_t       key_width;
    uint32_t       key_flat_len;
    uint32_t       key_out_len;
    uint32_t       num_fields;
    uint16_t       key_sym[256];
    uint8_t        trim[256];
    uint8_t        fold[256];
    uint32_t      *key_flat;
    uint16_t      *key_out;
    pk_prop_field *fields;
} pk_prop_plan;

typedef struct {
    uint8_t  enabled;
    uint8_t  trim_record_padding;
    int16_t  values_exact_idx;
    uint32_t max_names;
    uint8_t  table[256];
    uint64_t name_pos[256];
    uint32_t name_shape[256];
    uint8_t  name_invalid[256];
    uint64_t name_starts;
    uint64_t name_anchored;
    uint64_t name_hit;
    uint64_t name_exact;
} pk_list_plan;

#define PK_MAX_DELIM_CAPTURE 128u
#define PK_MAX_DELIM_PENDING (PK_MAX_DELIM_CAPTURE + 48u)

typedef struct {
    uint8_t  enabled;
    uint8_t  line_end;
    uint8_t  before_end;
    uint8_t  emit_empty;
    uint8_t  tag;
    uint8_t  prefix_len;
    uint8_t  final_len;
    uint8_t  limit;
    uint16_t more_state;
    uint16_t done_state;
    uint8_t  prefix[32];
    uint8_t  final_sfx[32];
    uint8_t  pad[256];
} pk_delim_plan;

typedef struct {
    uint8_t   alpha[256];
    uint64_t  magic;
    uint16_t  start_off;
    uint16_t  stride;
    uint32_t  max_len_limit;
    uint16_t *flat;
    uint64_t *output;
    uint32_t  flat_len;
    uint32_t  output_len;
} pk_forms_plan;

typedef struct {
    uint32_t s2;
    uint16_t s1;
    uint8_t  code;
    uint8_t  tags;
} pk_word_sym;

typedef struct {
    pk_word_sym sym[256];
    uint64_t    followed_by[4];
    uint8_t    *out;
    uint32_t    out_len;
    uint32_t    stride;
} pk_word_plan;

typedef struct {
    uint64_t counts;
    uint8_t  cls;
    uint8_t  tags;
    uint8_t  flags; /* bit 0: split_a, bit 1: split_b, bit 2: alt */
    uint8_t  folded;
    uint32_t pad;
} pk_rollup_sym;

typedef struct {
    uint64_t counts;
    uint64_t channels;
} pk_rollup_edge;

typedef struct {
    pk_rollup_sym  syms[256];
    pk_rollup_edge edges[16][16];
    uint64_t sym_counts[256];
    uint64_t valid_mask[4];
    uint8_t  sym_class[256];
    uint8_t  sym_tags[256];
    uint8_t  sym_split_a[256];
    uint8_t  sym_split_b[256];
    uint8_t  sym_folded[256];
    uint8_t  sym_group[256];
    uint8_t  sym_alt[256];
    uint64_t edge_counts[16][16];
    uint64_t edge_channels[16][16];
    uint64_t windows[64];
    uint8_t  counts[65];
    double   inv_window;
    uint16_t limit;
    uint8_t  window;
    uint8_t  sketch;
    uint8_t  partitioned;
    uint8_t  wide_entropy;
    uint8_t  retire_to_hist;
    uint8_t  folded_is_ascii_lower;
    uint8_t  invalid_bm[32];
} pk_rollup_plan;

typedef struct {
    uint64_t words;
    uint64_t classes;
    uint64_t win_best;
    uint32_t totals[8];
    uint32_t boundaries;
    int32_t  atoms;
    int32_t  count;
    int32_t  distinct;
    int32_t  trimmed;
    int32_t  depth;
    int32_t  quotes;
    int32_t  imbalance;
    int32_t  win_end;
    uint16_t surf_flags;
    uint8_t  win_known;
    uint8_t  utf8_checked;
    uint8_t  valid_utf8;
    uint8_t  unclosed;
    uint8_t  marked;
    uint8_t  committed;
} pk_surface_out;

typedef struct {
    uint64_t forms;
    uint64_t counts;
    uint64_t channels;
    double   entropy;
    double   spread;
    int16_t  sketch[12];
    uint8_t  split_head[2];
    uint8_t  split_total[2];
    uint8_t  group_head[6];
    uint8_t  group_total[6];
    int32_t  width;
    uint8_t  run_hits;
    uint8_t  followed_hits;
    uint8_t  word_tags;
    uint8_t  word_hits;
    uint8_t  word_whole;
    uint8_t  adjacent;
    uint8_t  lag3;
    uint8_t  lag2_only;
    uint8_t  tags;
    uint8_t  partitioned;
    uint8_t  complete;
    uint8_t  entropy_known;
    uint8_t  sketch_deferred;
    uint8_t  admit_kind; /* 0=unknown, 1=Hex, 2=Identifier, 3=Number */
    uint16_t sketch_key_len;
    uint32_t sketch_key_off;
} pk_scalar_out;
typedef char pk_scalar_out_size_check[(sizeof(pk_scalar_out) == 104) ? 1 : -1];

typedef struct {
    /* Cache line 0 (bytes 0..63): hot fields read on every record in feedPacketKernel. */
    uint64_t prop_class;
    uint32_t raw_start;
    uint32_t raw_end;
    uint32_t ordinal;
    uint32_t parent_ord;
    int32_t  surf_idx;
    int32_t  scalar_idx;
    int32_t  dec_off;
    int32_t  dec_len;
    uint16_t role;
    uint16_t bound_role;
    uint16_t part;
    uint16_t prop_id;
    uint16_t prop_role;
    uint16_t prop_val_mask;
    uint16_t exact_tok;
    uint16_t rec_flags;
    uint8_t  scope_depth;
    uint8_t  scope_tag;
    uint8_t  view;
    uint8_t  raw_status;
    uint8_t  field_status;
    uint8_t  outcome;
    uint8_t  aux_flags;
    uint8_t  pad[1];
    /* Cache line 1 (bytes 64..127): cold fields (byte mask, scoped key, list item). */
    uint64_t mask[4];
    int32_t  key_start;
    int32_t  key_end;
    int32_t  scope_id;
    int32_t  scope_parent;
    int32_t  item_start;
    int32_t  item_equal;
    int32_t  item_end;
    uint32_t item_name_shape;
} pk_field_rec;

typedef struct {
    int32_t  next_idx;
    int32_t  live_idx;
    int32_t  live_end_i;
    int32_t  num_zero_acts;
    uint64_t live_pre_prod;
    uint64_t live_pre_dfa;
    uint8_t  has_live;
    uint8_t  live_no_dec;
    uint8_t  live_no_b64;
    uint8_t  live_is_long;
    uint8_t  live_sketch_deferred;
    uint8_t  has_more_actions;
    uint16_t live_sketch_len;
    uint32_t live_sketch_off;
    int32_t  num_dec_zero_acts;
    int32_t  num_compact_hits;
} pk_exec_result;

typedef struct {
    uint64_t kill_all_mask[4];
    uint64_t entry_mask[4];
    uint64_t effect_mask[4];
    uint16_t idx;
    uint8_t  killable;
    uint8_t  no_eff_prunable;
    uint8_t  pad[4];
} pk_kill_prod;

typedef struct {
    uint64_t mask[4];
    uint64_t req[3][4];
    uint64_t step_mask[4];
    uint64_t decoded_mask[4];
    uint16_t magic_prefix2[16];
    uint16_t allow_nul_prefix2[8];
    int32_t  min_len;
    int32_t  max_len;
    uint8_t  enabled;
    uint8_t  tracks;
    uint8_t  len_mod_mask;
    uint8_t  step_stride;
    uint8_t  decoded_kind;
    uint8_t  magic_prefix2_count;
    uint8_t  allow_nul_prefix2_count;
    uint8_t  pad;
} pk_sub_eof_subset;

#define PK_MAX_SUB_EOF_CLAUSES 128u

typedef struct {
    int32_t  min_len;
    int32_t  max_len;
    uint8_t  num_req_any;
    uint8_t  has_first;
    uint8_t  has_last;
    uint8_t  req_no_lead_ws;
    uint8_t  req_lead_ws;
    uint8_t  num_pos;
    uint8_t  tracks;
    uint8_t  allow_all_ws;
    uint64_t req_all[2];
    uint64_t first_mask[4];
    uint64_t last_mask[2];
    uint64_t req_any[3][4];
    uint8_t  pos_off[4];
    uint8_t  pos_byte[4];
} pk_sub_eof_clause;

typedef struct {
    uint64_t          flag_mask[RAGEL_FLAG_WORDS];
    uint64_t          or_flag_mask[RAGEL_FLAG_WORDS];
    uint64_t          byte_mask[4];
    uint64_t          reject_byte_mask[4];
    uint64_t          reject_byte_mask2[4];
    pk_sub_eof_subset subsets[2];
    uint32_t          flag_words_mask;
    uint32_t          or_flag_words_mask;
    int32_t           min_len;
    int32_t           max_len;
    int32_t           allow_wrap_min_len;
    int32_t           or_min_ws_run;
    int32_t           or_min_len;
    uint16_t          reg_id;
    uint16_t          or_min_nest;
    uint16_t          clause_start;
    uint16_t          clause_count;
    uint8_t           skip_tracks;
    uint8_t           or_accessed;
    uint8_t           or_active_chain;
    uint8_t           has_flags;
    uint8_t           has_or_flags;
    uint8_t           has_reg;
    uint8_t           has_byte_mask;
    uint8_t           has_reject_byte_mask;
    uint8_t           has_reject_byte_mask2;
    uint8_t           reject_first_byte;
    uint8_t           allow_on_dec_esc;
    uint8_t           allow_on_dec_comment;
    uint8_t           allow_wrap_byte;
    uint8_t           has_or_subset;
    uint8_t           pad[2];
} pk_sub_eof_guard;

#define PK_MAX_SUB_BP_TABLES 16u

typedef struct {
    uint64_t byte_enables[256];
    uint64_t first_ok[256];
    uint64_t last_ok[128];
    uint64_t trig_union[4];
    uint64_t track_mask[3];
    uint64_t always_cand;
    uint64_t no_last_mask;
    uint64_t all_ws_mask;
    uint64_t no_fnw_ok;
    uint64_t lead_ws_0_ok;
    uint64_t lead_ws_gt0_ok;
} pk_sub_bp_table;

typedef struct {
    uint64_t byte_mask[4];      /* g->byte_mask OR clause trigger union when has_clause_union */
    uint32_t flag_words_mask;
    int32_t  min_len;
    int32_t  max_len;
    int32_t  clause_min_len;
    int32_t  clause_max_len;
    uint16_t reg_id;
    uint16_t or_min_nest;
    uint16_t clause_start;
    uint16_t clause_count;
    uint8_t  flags;             /* bit0=has_flags, bit1=has_reg, bit2=has_byte_mask, bit3=has_or_subset,
                                   bit4=or_active_chain, bit5=has_reject_bm, bit6=allow_dec_esc_or_cmt, bit7=has_clause_union */
    uint8_t  reject_first_byte;
    uint8_t  allow_wrap_byte;
    uint8_t  clause_or_flags;   /* bit0=has_or_flags, bit1=or_min_ws_run, bit2=or_min_len, bit3=clause_all_ws */
    uint32_t or_flag_words_mask;
    uint8_t  bp_idx;            /* 0..PK_MAX_SUB_BP_TABLES-1 when bit-parallel table is active, else 0xff */
    uint8_t  pad[3];
} pk_sub_guard_hot;

#define PK_COMPACT_MAX_SLOTS   16u
#define PK_COMPACT_MAX_REGS    16u
#define PK_COMPACT_MAX_BIGRAMS 16u
#define PK_COMPACT_MAX_CHAINS  4u

typedef struct {
    int32_t  last_hit_end;
    int32_t  last_unfenced_end;
    int32_t  unfenced_span_from;
    int32_t  unfenced_span_to;
    int32_t  first_span_from;
    int32_t  first_span_to;
    uint16_t cid;
    uint16_t chain_hits;
    uint16_t unfenced_hits;
    uint16_t fenced_hits;
    uint8_t  max_step_reached;
    uint8_t  max_unfenced_step;
    uint8_t  pad[2];
} pk_compact_chain;

typedef struct {
    int32_t  zero_idx;
    int32_t  dec_zero_idx;
    uint16_t raw_dirty_cat_mask;
    uint16_t raw_dirty_bigram_row;
    uint16_t raw_cat_hits[16];
    uint16_t raw_chain_off;
    uint16_t dec_chain_off;
    uint8_t  raw_num_slots;
    uint8_t  raw_num_regs;
    uint8_t  raw_num_bigrams;
    uint8_t  raw_num_chains;
    uint8_t  raw_slot_ids[PK_COMPACT_MAX_SLOTS];
    int32_t  raw_slot_vals[PK_COMPACT_MAX_SLOTS];
    uint8_t  raw_reg_ids[PK_COMPACT_MAX_REGS];
    int32_t  raw_reg_vals[PK_COMPACT_MAX_REGS];
    uint8_t  raw_bigram_key[PK_COMPACT_MAX_BIGRAMS];
    uint16_t raw_bigram_val[PK_COMPACT_MAX_BIGRAMS];
    uint16_t dec_dirty_cat_mask;
    uint16_t dec_dirty_bigram_row;
    uint16_t dec_cat_hits[16];
    uint8_t  dec_num_slots;
    uint8_t  dec_num_regs;
    uint8_t  dec_num_bigrams;
    uint8_t  dec_num_chains;
    uint8_t  dec_slot_ids[PK_COMPACT_MAX_SLOTS];
    int32_t  dec_slot_vals[PK_COMPACT_MAX_SLOTS];
    uint8_t  dec_reg_ids[PK_COMPACT_MAX_REGS];
    int32_t  dec_reg_vals[PK_COMPACT_MAX_REGS];
    uint8_t  dec_bigram_key[PK_COMPACT_MAX_BIGRAMS];
    uint16_t dec_bigram_val[PK_COMPACT_MAX_BIGRAMS];
    uint64_t q1_byte_mask[4];
    int32_t  q1_len;
    int32_t  q1_nul_count;
} pk_action_compact_hit;

#define PK_HIST_LOG_LIMIT 2048u

typedef struct {
    uint8_t              enabled;
    uint8_t              collect_morph;
    uint8_t              enable_inline_decode;
    uint8_t              enable_b64;
    uint8_t              enable_sketch12;
    uint8_t              enable_win_entropy;
    uint8_t              histogram_entropy;
    uint8_t              eof_all_pure;
    uint8_t              has_role_lut;
    uint8_t              has_runs;
    uint8_t              has_zero_allow;
    uint8_t              has_drop_reject;
    uint8_t              has_prefix_prog;
    uint8_t              has_split_prog;
    uint8_t              has_region_eof;
    uint8_t              num_prods;
    uint8_t              num_chains;
    uint8_t              b64_pfx[3];
    uint8_t              b64_pfx_len;
    uint8_t              num_zero_regs;
    uint8_t              num_region_eof_regs;
    uint8_t              in_lead_trim_init;
    uint8_t              in_line_indent_init;
    uint8_t              zero_ignore_cats;
    uint8_t              has_zero_capture_reg;
    uint8_t              num_zero_capture_slots;
    uint16_t             zero_capture_reg;
    uint16_t             zero_capture_slots[4];
    uint64_t             zero_allow_slot_mask[2];
    uint64_t             zero_b64_observe_mask[4];

    uint16_t             raw_soi_init;
    uint16_t             trim_soi_init;
    uint16_t             sol_strict_init;
    uint16_t             sol_indent_init;

    const ragel_c_prog  *cprog;
    const ragel_c_part_plan *part_plan;
    int32_t              part_target;
    int32_t              part_wide_after;
    int32_t              part_wide_target;
    uint8_t              part_retain_primary;
    uint8_t              defer_raw_sketch;
    uint16_t             part_matches_surf_mask;
    uint8_t              role_lut[256];
    uint8_t              runs_skip[256];
    int32_t              runs_threshold;

    int32_t              max_bytes;
    int32_t              parts_short;
    int32_t              decode_cap;
    int32_t              through_limit;
    int32_t              min_c99_bytes;
    int32_t              norm_stride;
    int32_t              stage_cap;

    uint64_t             short_skip_subs;
    uint64_t             long_skip_subs;
    uint64_t             part_skip_subs[64];
    uint64_t             short_auto_subs;
    uint64_t             long_auto_subs;
    uint64_t             sub_no_eof_mask;
    uint64_t             sub_eof_only_mask;
    uint64_t             sub_eof_guard_mask;
    uint64_t             sub_eof_flag_only_mask;
    uint64_t             active_prod_init;
    uint64_t             active_dfa_init;
    uint64_t             prefix_prune_prod_mask;
    uint64_t             prefix_prune_dfa_mask;
    uint32_t             sub_eof_flag_words_union;
    uint32_t             fact_word;

    uint16_t             prod_dead_state[RAGEL_MAX_PRODS];
    uint16_t             zero_check_regs[16];
    uint16_t             region_eof_regs[4];

    pk_kill_prod         kill_prods[RAGEL_MAX_PRODS];
    uint32_t             num_kill_prods;

    pk_sub_guard_hot     sub_guards_hot[64];
    uint64_t             sub_skip_track_mask[3];
    pk_sub_eof_guard     sub_guards[64];
    pk_sub_eof_clause    sub_clauses[PK_MAX_SUB_EOF_CLAUSES];
    pk_sub_bp_table      bp_tables[PK_MAX_SUB_BP_TABLES];
    uint16_t             num_sub_clauses;
    uint8_t              num_bp_tables;
    int8_t               sub_guard_idx[64];

    uint64_t             zero_allow_flags[RAGEL_FLAG_WORDS];
    uint64_t             drop_reject_flags[RAGEL_FLAG_WORDS];

    uint64_t             hist_symbols[2];
    double               log2_tab[PK_HIST_LOG_LIMIT];
    double               log_prod_tab[PK_HIST_LOG_LIMIT];
} pk_action_plan;

typedef struct {
    uint64_t raw_byte_mask[4];
    uint64_t flags[RAGEL_FLAG_WORDS];
    uint64_t pending_eof_subs;
    uint64_t b64_pending_eof_subs;
    uint32_t b64_arena_off;
    uint16_t b64_len;
    uint8_t  b64_pfx_ok;
    uint8_t  b64_mask_hit;
    uint16_t head_roles[6];
    uint16_t tail_roles[6];
    uint16_t trans[36];
    float    raw_sketch12[12];
    double   entropy;
    double   min_win_entropy;
    double   max_win_entropy;
    uint16_t freq_dot;
    uint16_t freq_dash;
    uint16_t freq_gt;
    uint16_t freq_under;
    uint16_t freq_pct;
    uint16_t freq_semi;
    uint16_t freq_comma;
    uint16_t freq_lbrace;
    uint16_t capture_slots[4];
    uint8_t  has_allow_slots;
    uint8_t  pad_as[3];
    int32_t  dec_zero_idx;
    uint32_t dirty_flag_words;
    uint32_t raw_decode_flags;
    int32_t  bytes_total;
    int32_t  first_non_ws;
    int32_t  last_non_ws;
    int32_t  trim_len;
    int32_t  lead_ws;
    int32_t  trail_ws;
    int32_t  trim_spaces;
    int32_t  trim_newlines;
    int32_t  max_ws_run;
    int32_t  indented_lines;
    int32_t  digits, uppers, lowers, hex_chars;
    int32_t  vowels, weird_spaces, ctrls, high_bytes;
    int32_t  alphas, spaces, b64_chars, symbols, distinct_syms;
    int32_t  slashes, backslashes, q_single, q_double, q_tick;
    int32_t  repeat_adj, periodic_adj, token_switches, case_flips, alpha_adj;
    int32_t  raw_max_nest, raw_bracket_imb, longest_ascii;
    int32_t  region_eof_reg_vals[4];
    int32_t  capture_reg_val;
    int32_t  dirty_reg_vals[8];
    uint8_t  dirty_reg_ids[8];
    uint8_t  num_dirty_regs;
    uint8_t  dirty_regs_overflow;
    uint8_t  pad_dr[2];
    uint32_t sketch_key_off;
    uint16_t sketch_key_len;
    uint8_t  sketch_deferred;
    uint8_t  pad_sk;
    uint8_t  first_byte, last_byte, lead_ident64, valid_utf8;
    uint8_t  has_entropy, has_win_entropy, run_hit, track_only;
} pk_action_zero_out;

typedef struct {
    uint64_t norm_byte_mask[4];
    uint64_t dec_flags[RAGEL_FLAG_WORDS];
    uint64_t dec_pending_eof_subs;
    uint64_t norm_prefix_sum;
    float    norm_sketch12[12];
    uint32_t dec_dirty_flag_words;
    uint32_t norm_decode_flags;
    int32_t  norm_len;
    int32_t  url_enc_bytes;
    int32_t  html_ent_count;
    int32_t  hex_uni_esc;
    int32_t  json_ascii_escapes;
    int32_t  html_numeric_ascii;
    int32_t  confusable_seq_hits;
    int32_t  bidi_mark_hits;
    int32_t  latin_fold_hits;
    int32_t  latin_infix_hits;
    int32_t  comment_hits;
    int32_t  null_bytes;
    int32_t  nested_layers;
    int32_t  norm_digits;
    int32_t  norm_alphas;
    int32_t  norm_vowels;
    int32_t  norm_blanks;
    int32_t  norm_spaces;
    int32_t  norm_newlines;
    int32_t  norm_slashes;
    int32_t  norm_high_bytes;
    int32_t  norm_letter_bytes;
    int32_t  norm_overlong_leads;
    int32_t  norm_symbols;
    int32_t  nt_first_non_ws;
    int32_t  nt_last_non_ws;
    int32_t  nt_trim_len;
    int32_t  nt_lead_ws;
    int32_t  nt_trail_ws;
    int32_t  nt_trim_spaces;
    int32_t  nt_trim_newlines;
    int32_t  nt_max_ws_run;
    int32_t  nt_indented_lines;
    int32_t  dec_region_eof_reg_vals[4];
    int32_t  dec_capture_reg_val;
    int32_t  dec_dirty_reg_vals[8];
    uint8_t  dec_dirty_reg_ids[8];
    uint16_t raw_cat_mask;
    uint16_t dec_cat_mask;
    uint16_t dec_capture_slots[4];
    uint8_t  dec_num_dirty_regs;
    uint8_t  dec_dirty_regs_overflow;
    uint8_t  nt_first_byte;
    uint8_t  nt_last_byte;
    uint8_t  nt_lead_ident64;
    uint8_t  norm_valid_utf8;
    uint8_t  query_plus_decoded;
    uint8_t  single_layer_url;
    uint8_t  url_decoded_upper;
    uint8_t  has_norm_buf;
    uint8_t  dec_has_allow_slots;
    uint8_t  pad_dz[1];
    uint32_t norm_arena_off;
} pk_action_dec_zero_out;

typedef struct {
    int32_t  consumed;
    int32_t  num_fields;
    int32_t  num_surfs;
    int32_t  num_scalars;
    int32_t  dropped;
    int32_t  recoveries;
    int32_t  fallback_reason;
    int32_t  wire_bytes;
    uint64_t raw_bytes;
    uint64_t flags;
    uint8_t  status;
    uint8_t  done;
    uint8_t  fallback;
    uint8_t  ledger_overflow;
    uint8_t  pad[4];
} pk_run_result;

PK_STATIC_ASSERT(sizeof(pk_instr) == 40, pk_instr_size_check);
PK_STATIC_ASSERT(sizeof(pk_edge) == 48, pk_edge_size_check);
PK_STATIC_ASSERT(sizeof(pk_role_spec) == 64, pk_role_spec_size_check);
PK_STATIC_ASSERT(sizeof(pk_field_rec) == 128, pk_field_rec_size_check);
PK_STATIC_ASSERT(sizeof(pk_run_result) == 56, pk_run_result_size_check);

typedef struct {
    uint64_t integer_mask;
    uint64_t digest_mask;
    uint64_t letters_af_mask;
    uint64_t uuid_mask;
    uint64_t dash_mask;
    uint64_t carrier_mask;
    uint64_t text_word_mask;
    uint8_t  alpha_mask[24];
    uint8_t  alpha_mask_len;
    uint8_t  has_letter_tag;
    uint8_t  decimal_limit;
    uint8_t  ident_limit;
    uint8_t  carrier_min_len;
    uint8_t  enabled;
    uint8_t  pad[2];
} pk_scalar_admit;

typedef struct {
    uint8_t  enabled;
    uint8_t  windows;
    uint8_t  utf8;
    uint8_t  toggle;
    uint8_t  run;
    uint8_t  sep_len;
    uint8_t  join_len;
    uint8_t  suspend_len;
    uint8_t  resume_len;
    uint8_t  pad[3];
    uint8_t  seps[4];
    uint8_t  join[32];
    uint8_t  suspend[32];
    uint8_t  resume[32];
    int32_t  width;
    int32_t  radius;
    int32_t  first;
    int32_t  limit;
    int32_t  max_source;
} pk_sample_plan;

typedef struct {
    int32_t from;
    int32_t to;
    int32_t source;
} pk_sample_band;

typedef struct {
    uint8_t  stop_bm[32]; /* 256-bit stop bitmap for dominant self-loop TAKE edge */
    uint16_t edge_id;     /* matching self-loop TAKE edge ID, or 0 if disabled */
    uint16_t pad;
} pk_span_accel;

typedef struct {
    /* Byte equivalence-class compressed transition table (L1D resident). */
    uint8_t       eq_class[256];
    uint16_t     *trans;          /* [num_states * num_classes] edge IDs */
    uint16_t     *eof_edge;       /* [num_states] EOF edge IDs */
    uint8_t      *row_universal;  /* [num_states] 1 if all 256 bytes share one edge */
    pk_span_accel *span_accel;    /* [num_states] NEON framing span stop bitmaps */

    pk_edge      *edges;
    pk_instr     *instrs;
    uint32_t      num_edges;
    uint32_t      num_instrs;

    pk_role_spec  roles[PK_MAX_ROLES];
    pk_role_cold  role_cold[PK_MAX_ROLES];
    uint32_t      num_roles;

    pk_lexicon           lexicons[PK_MAX_LEX];
    uint32_t             num_lexicons;
    ragel_c_surface_plan *surfaces[PK_MAX_SURF];
    uint64_t             surf_markers[PK_MAX_SURF];
    int32_t              surf_minimum[PK_MAX_SURF];
    uint8_t              surf_slow_lo[PK_MAX_SURF][16];
    uint8_t              surf_slow_hi[PK_MAX_SURF][16];
    uint8_t              surf_lean_lo[PK_MAX_SURF][16];
    uint8_t              surf_lean_hi[PK_MAX_SURF][16];
    uint8_t              surf_win_lo[PK_MAX_SURF][16];
    uint8_t              surf_win_hi[PK_MAX_SURF][16];
    uint64_t             surf_win_mask[PK_MAX_SURF][2];
    uint64_t             surf_qb_mask[PK_MAX_SURF][2];
    uint64_t             surf_qc_mask[PK_MAX_SURF][2];
    uint8_t              surf_paren_lo[PK_MAX_SURF][16];
    uint8_t              surf_paren_hi[PK_MAX_SURF][16];
    uint8_t              surf_qbe_lo[PK_MAX_SURF][16];
    uint8_t              surf_qbe_hi[PK_MAX_SURF][16];
    uint8_t              surf_quote_bytes[PK_MAX_SURF][4];
    uint8_t              surf_quote_cnt[PK_MAX_SURF];
    uint8_t              surf_paren_matches_morph[PK_MAX_SURF];
    uint64_t             surf_win_lut[PK_MAX_SURF][256];
    uint32_t             num_surfaces;
    pk_exact_dict        exacts[PK_MAX_EXACT];
    uint32_t             num_exacts;
    pk_forms_plan        forms[PK_MAX_FORMS];
    uint32_t             num_forms;
    pk_word_plan         words[PK_MAX_WORD];
    uint32_t             num_words;
    pk_rollup_plan       rollups[PK_MAX_ROLLUP];
    uint32_t             num_rollups;
    pk_expr_plan         exprs[PK_MAX_EXPR];
    uint32_t             num_exprs;
    pk_prop_plan         prop;
    pk_list_plan         list;
    pk_delim_plan        delim;

    double        log2_tab[65];
    double        weight_tab[65];
    uint8_t       sel_skip[256];

    uint64_t      drop_prop_roles[PK_MAX_DROP_WORDS];
    pk_action_plan act;
    pk_scalar_admit scalar_admit;
    pk_sample_plan sample;

    uint16_t      num_states;
    uint16_t      num_classes;
    uint16_t      start_state;
    uint8_t       short_status;
    uint8_t       max_depth;
    uint32_t      max_fields;
    uint32_t      derived_budget;
} pk_plan;

typedef struct {
    pk_field_rec   *out_fields;
    uint32_t        out_cap;
    uint32_t        out_len;

    pk_surface_out *out_surfs;
    uint32_t        surf_cap;
    uint32_t        surf_len;

    pk_scalar_out  *out_scalars;
    uint32_t        scalar_cap;
    uint32_t        scalar_len;

    pk_action_zero_out *out_zero_acts;
    uint32_t        zero_cap;
    uint32_t        zero_len;

    pk_action_dec_zero_out *out_dec_zero;
    uint32_t        dec_zero_cap;
    uint32_t        dec_zero_len;

    pk_action_compact_hit *out_compact_hits;
    uint32_t        compact_cap;
    uint32_t        compact_len;

    pk_compact_chain *out_compact_chains;
    uint32_t        compact_chain_cap;
    uint32_t        compact_chain_len;

    uint8_t        *dec_zero_buf;
    uint32_t        dec_zero_buf_cap;
    uint32_t        dec_zero_buf_len;

    int32_t        *action_idxs;
    uint32_t        action_cap;
    uint32_t        action_len;
    uint32_t        action_pos;

    uint8_t        *dec_arena;
    uint32_t        dec_cap;
    uint32_t        dec_len;

    uint32_t       *sketch_keys;
    uint32_t        sketch_keys_cap;
    uint32_t        sketch_keys_len;
    uint8_t         last_fast_sink;

    /* Reusable per-packet list name deduplication arena. */
    uint8_t         list_space[PK_MAX_LIST_BYTES];
    uint32_t        list_hashes[PK_MAX_LIST_SLOTS];
    uint16_t        list_offs[PK_MAX_LIST_SLOTS];
    uint16_t        list_lens[PK_MAX_LIST_SLOTS];
    uint64_t        list_used_mask;
    uint32_t        list_space_used;

    /* Reusable rollup & surface histogram scratch. */
    uint32_t        surf_hist[256];
    uint16_t        roll_idx[256];
    uint64_t        roll_pos[32];
    uint8_t         roll_gen;

    /* Reusable dynamic delimiter capture & lookahead buffers. */
    uint8_t         delim_token[PK_MAX_DELIM_CAPTURE];
    uint8_t         delim_pending[PK_MAX_DELIM_PENDING];
    int32_t         delim_pos[PK_MAX_DELIM_PENDING];
} pk_worker;

pk_plan *ragel_pk_plan_new(void);
void ragel_pk_plan_free(pk_plan *p);

int ragel_pk_plan_init(
    pk_plan *p,
    uint16_t num_states,
    uint16_t num_classes,
    uint16_t start_state,
    uint8_t short_status,
    uint8_t max_depth,
    uint32_t max_fields,
    uint32_t derived_budget,
    const uint8_t *eq_class256,
    const uint16_t *trans,
    const uint16_t *eof_edge,
    const uint8_t *row_universal,
    const pk_edge *edges,
    uint32_t num_edges,
    const pk_instr *instrs,
    uint32_t num_instrs,
    const pk_role_spec *roles,
    const pk_role_cold *role_cold,
    uint32_t num_roles,
    const uint64_t *drop_prop_roles4,
    const double *log2_65,
    const double *weight_65,
    const uint8_t *sel_skip256
);

int ragel_pk_plan_add_lexicon(
    pk_plan *p,
    uint8_t use_joint,
    uint8_t joint_shift,
    const uint8_t *joint_alpha,
    const uint16_t *joint_next, uint32_t joint_next_len,
    const uint64_t *joint_hits, uint32_t joint_hits_len,
    uint8_t has_ac0, uint8_t ac0_row_shift, uint8_t ac0_out_shift,
    const uint8_t *ac0_alpha, const uint16_t *ac0_trans, uint32_t ac0_trans_len,
    const uint64_t *ac0_out, uint32_t ac0_out_len,
    uint8_t has_ac1, uint8_t ac1_row_shift, uint8_t ac1_out_shift,
    const uint8_t *ac1_alpha, const uint16_t *ac1_trans, uint32_t ac1_trans_len,
    const uint64_t *ac1_out, uint32_t ac1_out_len,
    uint64_t ids,
    const uint64_t *modes5,
    const uint64_t *classes64,
    const uint8_t *size64
);

int ragel_pk_plan_add_surface(pk_plan *p, const ragel_c_surface_plan *sp, uint64_t markers, int32_t minimum);

int ragel_pk_plan_add_exact(
    pk_plan *p,
    const uint16_t *cls256,
    uint64_t lengths,
    uint32_t width,
    uint32_t max_len,
    const uint16_t *next, uint32_t next_len,
    const uint16_t *out, uint32_t out_len
);

int ragel_pk_plan_set_prop(
    pk_plan *p,
    uint8_t delim,
    uint16_t key_width,
    const uint16_t *key_sym256,
    const uint8_t *trim256,
    const uint8_t *fold256,
    const uint32_t *key_flat, uint32_t key_flat_len,
    const uint16_t *key_out, uint32_t key_out_len,
    const pk_prop_field *fields, uint32_t num_fields
);

int ragel_pk_plan_set_list(
    pk_plan *p,
    uint8_t trim_record_padding,
    int16_t values_exact_idx,
    uint32_t max_names,
    const uint8_t *table256,
    const uint64_t *name_pos256,
    const uint32_t *name_shape256,
    const uint8_t *name_invalid256,
    uint64_t name_starts,
    uint64_t name_anchored,
    uint64_t name_hit,
    uint64_t name_exact
);

int ragel_pk_plan_add_forms(
    pk_plan *p,
    const uint8_t *alpha256,
    uint64_t magic,
    uint16_t start_off,
    uint16_t stride,
    uint32_t max_len_limit,
    const uint16_t *flat, uint32_t flat_len,
    const uint64_t *output, uint32_t output_len
);

int ragel_pk_plan_add_word(
    pk_plan *p,
    const uint32_t *fast_s2,
    const uint16_t *fast_s1,
    const uint8_t *fast_code,
    const uint8_t *fast_tags,
    const uint64_t *followed_by4,
    const uint8_t *out, uint32_t out_len,
    uint32_t stride
);

int ragel_pk_plan_add_rollup(
    pk_plan *p,
    const pk_rollup_plan *rp
);

int ragel_pk_plan_add_expr(
    pk_plan *p,
    const pk_expr_plan *ep
);

int ragel_pk_plan_set_action(
    pk_plan *p,
    const pk_action_plan *ap
);

void ragel_pk_plan_set_scalar_admit(
    pk_plan *p,
    const pk_scalar_admit *sa
);

void ragel_pk_plan_set_delim(
    pk_plan *p,
    const pk_delim_plan *dp
);

void ragel_pk_plan_set_sample(
    pk_plan *p,
    const pk_sample_plan *sp
);

int32_t ragel_pk_sample_windows(
    const pk_plan * restrict p,
    const uint8_t * restrict src,
    int32_t n,
    const uint64_t * restrict mask4,
    uint8_t * restrict dst,
    int32_t dst_cap,
    pk_sample_band * restrict out_bands,
    int32_t * restrict out_band_count
);

pk_worker *ragel_pk_worker_new(uint32_t initial_fields);
void ragel_pk_worker_free(pk_worker *w);

uint16_t ragel_pk_lookup_edge(const pk_plan *p, uint16_t state, uint8_t b);

/* Whole-packet single-pass native framing and field classification kernel. */
void ragel_pk_run_packet(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    const uint8_t * restrict src,
    int32_t len,
    uint8_t fast_sink,
    pk_run_result * restrict res
);

/* Lazily fills full pk_surface_out for a PK_AF_SKIP_SURF field on rare fallback. */
void ragel_pk_fill_surface(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    int32_t field_idx,
    const uint8_t * restrict src
);

/* Batch in-place native action execution over committed packet fields [start_idx..end_idx).
 * Stops early (has_live = 1) when a field requires full non-zero lane delivery in Go. */
void ragel_pk_exec_actions(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    const uint8_t * restrict src,
    int32_t len,
    int32_t start_idx,
    int32_t end_idx,
    ragel_c_cgo_scratch * restrict cgo,
    ragel_c_track_fixed * restrict tf,
    ragel_c_scratch_fixed * restrict sf,
    int64_t * restrict roles48,
    int32_t * restrict chain_arena,
    uint8_t * restrict norm_buf,
    int32_t * restrict norm_span,
    int32_t norm_stride,
    int32_t stage_cap,
    int32_t stage_bytes,
    int32_t stage_words,
    ragel_c_track_fixed * restrict dec_tf,
    int32_t * restrict dec_ca,
    pk_exec_result * restrict eres
);

/* Fused packet framing + initial action batch in a single CGo roundtrip. */
void ragel_pk_run_packet_ex(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    const uint8_t * restrict src,
    int32_t len,
    uint8_t fast_sink,
    ragel_c_cgo_scratch * restrict cgo,
    ragel_c_track_fixed * restrict tf,
    ragel_c_scratch_fixed * restrict sf,
    int64_t * restrict roles48,
    int32_t * restrict chain_arena,
    uint8_t * restrict norm_buf,
    int32_t * restrict norm_span,
    int32_t norm_stride,
    int32_t stage_cap,
    int32_t stage_bytes,
    int32_t stage_words,
    ragel_c_track_fixed * restrict dec_tf,
    int32_t * restrict dec_ca,
    pk_run_result * restrict res,
    pk_exec_result * restrict eres
);

#ifdef __cplusplus
}
#endif

#endif
