#ifndef MINIREHS_RAGEL_STREAM_FAST_H
#define MINIREHS_RAGEL_STREAM_FAST_H

#include <stdint.h>
#include <stddef.h>
#include "morpheme_fast.h"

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

#if defined(__aarch64__) && defined(__ARM_NEON) && !defined(__AARCH64EB__)
#define RAGEL_RAW_WIDTH 16
#elif defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) && defined(RAGEL_ENABLE_AVX2_RAW)
#define RAGEL_RAW_WIDTH 32
#else
#define RAGEL_RAW_WIDTH 0
#endif

#if RAGEL_RAW_WIDTH && !defined(RAGEL_SCALAR_STATS)
#define RAGEL_BLOCK_STATS 1
#endif

#define RAGEL_DEAD_DFA_STATE 0xFFFFU
#define RAGEL_MAX_PRODS 64
#define RAGEL_MAX_FLAGS 1024
#define RAGEL_FLAG_WORDS 16
#define RAGEL_PENDING_WORDS 2
#define RAGEL_MAX_SLOTS 128
#define RAGEL_MAX_REGS 128
#define RAGEL_MAX_CATEGORIES 16
#define RAGEL_CTX_CODE_FENCE_MASK 0x0003U
#define RAGEL_STEP_HIST_SLOTS 4
#define RAGEL_DIRTY_CHAIN_WORDS 4
#define RAGEL_MAX_RUNNERS 128
// The C fast path may yield before committing any byte. Go owns the
// complete runner set, up to RAGEL_MAX_RUNNERS. The AC plan needs a
// seven-bit upper bound with a distinct overflow value.
#define RAGEL_INLINE_RUNNERS 16
#if RAGEL_INLINE_RUNNERS > 126 || RAGEL_INLINE_RUNNERS > RAGEL_MAX_RUNNERS
#error Invalid inline runner capacity
#endif
#define RAGEL_DEC_STAGE_CAP 2048
#define RAGEL_DEC_LOOKAHEAD_LAG 384

/* A lead can start a fork, continue a previously forked decode or
 * represent a form space only at the first stage. */
enum { RAGEL_SD_FORK = 1, RAGEL_SD_CONTINUE, RAGEL_SD_PLUS };
enum { RAGEL_SD_QUOTE_LIMIT = 512 };
extern const uint8_t ragel_sd_lead[256];

enum {
    RAGEL_ZW_BEGIN_LINE  = 1 << 0,
    RAGEL_ZW_END_LINE    = 1 << 1,
    RAGEL_ZW_BEGIN_TEXT  = 1 << 2,
    RAGEL_ZW_END_TEXT    = 1 << 3,
    RAGEL_ZW_WORD_BOUND  = 1 << 4,
    RAGEL_ZW_NO_WORD_BND = 1 << 5
};

enum {
    RAGEL_AC_YIELD = 0,
    RAGEL_AC_GLUSHKOV = 1,
    RAGEL_AC_TRIM_SUFFIX = 2,
    RAGEL_AC_PURE_LEAF = 3
};

enum {
    RAGEL_GATE_NONE = 0,
    RAGEL_GATE_TOGGLE = 1,
    RAGEL_GATE_ENTER = 2,
    RAGEL_GATE_EXIT = 3
};

enum {
    RAGEL_GUARD_NONE = 0,
    RAGEL_GUARD_LINE_START = 1,
    RAGEL_GUARD_NEWLINE_START = 2,
    RAGEL_GUARD_EXACT_LINE_START = 3,
    RAGEL_GUARD_PREV_NOT = 4,
    RAGEL_GUARD_NOT_ENTITY_SEMI = 5,
    RAGEL_GUARD_PREV_IN_SET = 6,
    RAGEL_GUARD_NEXT_IN_SET = 7,
    RAGEL_GUARD_PREV_BOUNDARY = 8,
    RAGEL_GUARD_NEXT_BOUNDARY = 9,
    RAGEL_GUARD_NEXT_NOT = 10,
    RAGEL_GUARD_OFFSET_BELOW_REG = 11,
    RAGEL_GUARD_MIN_REMAINING = 12,
    RAGEL_GUARD_TRACK = 13,
    RAGEL_GUARD_NOT_IN_FENCE = 14,
    RAGEL_GUARD_FLAG_CLEAR = 15,
    RAGEL_GUARD_CHAIN_UNFENCED_HIT = 16,
    RAGEL_GUARD_PREV_TRIM_IN_SET = 17,
    RAGEL_GUARD_TAG_ATTRIBUTE = 18,
    RAGEL_GUARD_FLAG_SET = 19,
    RAGEL_GUARD_AT_END = 20,
    RAGEL_GUARD_MAX_END = 21,
    RAGEL_GUARD_AT_END_OR_OFFSET = 22
};

enum {
    RAGEL_DFA_EFF_NONE = 0,
    RAGEL_DFA_EFF_SET_FLAG = 1,
    RAGEL_DFA_EFF_CLEAR_FLAG = 2,
    RAGEL_DFA_EFF_ADD_SLOT = 3,
    RAGEL_DFA_EFF_SET_SLOT_MAX = 4,
    RAGEL_DFA_EFF_SET_REG = 5,
    RAGEL_DFA_EFF_ADD_REG = 6,
    RAGEL_DFA_EFF_SET_REG_MAX = 7,
    RAGEL_DFA_EFF_PARK = 9
};

typedef struct {
    uint16_t slot;
    int32_t  delta;
} ragel_c_slot_delta;

typedef struct {
    uint8_t  kind;
    uint8_t  arg_byte;
    uint16_t arg_reg;
    int32_t  arg_limit;
    uint32_t mask_idx;
} ragel_c_guard;

typedef struct {
    uint16_t chain_id;
    uint8_t  step_idx;
    int32_t  max_gap;
} ragel_c_advance_edge;

typedef struct {
    uint32_t step_base;
    uint32_t opt_mask;
    uint8_t  total_steps;
} ragel_c_chain_meta;

typedef struct {
    uint32_t guard_start;
    uint32_t guard_end;
    uint32_t flag_start;
    uint32_t flag_end;
    uint32_t slot_start;
    uint32_t slot_end;
    uint32_t adv_start;
    uint32_t adv_end;
    uint32_t ent_start;
    uint32_t ent_end;
    uint16_t g_flag;
    uint8_t  g_op;
    uint8_t  primary_cat;
    uint8_t  has_action;
    uint8_t  mutates_fence;
    uint8_t  can_complete_chain;
    uint8_t  capture_end;   // one-based destination, zero if not a capture
    uint8_t  restart_dfa;   // one-based pure DFA id, zero if not a restart
    uint8_t  capture_count; // one-based count register for multi-slot capture, zero for single-slot
    uint8_t  capture_cap;   // max captured slots (1..16) when capture_count != 0
} ragel_c_pure_bind;

typedef struct {
    uint8_t  kind;
    uint8_t  case_exact;
    uint8_t  suffix_bit;
    uint8_t  has_pre_class;
    uint8_t  instant_accept;
    uint8_t  has_cond_accept;
    uint8_t  can_continue;
    uint8_t  lead_zw;
    uint8_t  nword;
    uint8_t  mutates_fence;
    uint8_t  can_complete_chain;
    uint16_t g_idx;
    uint16_t lit_len;
    uint32_t raw_off;
    uint32_t bind_start;
    uint32_t bind_end;
    uint32_t pre_mask_idx;
    uint32_t init_words_off;
} ragel_c_ac_out;

typedef struct {
    uint8_t  pure_ok;
    uint8_t  enter_dfa; // one-based, zero for a non-DFA action
    uint8_t  exact_trim;
    uint8_t  exact_bit;
    uint8_t  has_flag;
    uint8_t  track_mask;
    uint8_t  after_break;
    uint8_t  skip_sub; // one-based SubMachineID; skip entry if bit set in skip_sub_mask
    uint16_t flag;
    int32_t  max_len; // 0 = unlimited; skip entry if st->n > max_len
} ragel_c_trie_out;

typedef struct {
    uint8_t  enabled;
    uint8_t  track_mask;
    uint8_t  soi_track_mask;
    uint8_t  alpha_shift;
    uint8_t  alpha_map[256];
    uint32_t *trans;
    uint32_t trans_len;
    uint32_t *out_start;
    uint32_t *out_end;
    uint32_t num_states;
    ragel_c_trie_out *out_flat;
    uint32_t out_flat_len;
} ragel_c_trie;

typedef struct {
    uint8_t  op;
    uint16_t id;
    int32_t  val;
} ragel_c_dfa_eff;

typedef struct {
    uint16_t next_state;
    uint8_t  pure_ok;
    uint32_t eff_start;
    uint32_t eff_end;
} ragel_c_dfa_trans_eff;

typedef struct {
    uint8_t  alpha_shift;
    uint16_t dead_state;
    uint8_t  alpha_map[256];
    uint32_t num_states;
    uint32_t trans_len;
    uint32_t eff_table_len;
    uint32_t effects_len;
    uint32_t *trans;
    uint16_t *trans2;
    uint8_t  *pair_index; // Optional remap at the end of trans2.
    ragel_c_dfa_trans_eff *eff_table;
    ragel_c_dfa_eff *effects;
    uint32_t *eof_start;
    uint32_t *eof_end;
    uint32_t eof_len;
} ragel_c_prod;

typedef struct {
    uint8_t  req_mask;
    uint64_t bits[8];
} ragel_c_zw_edge;

// Exact ABI match to Go glushkovRunner (72 bytes)
typedef struct {
    uint16_t g_idx;
    uint8_t  nword;
    uint8_t  pad;
    int32_t  start;
    uint64_t state[8];
} ragel_c_runner;

typedef struct {
    uint8_t  nword;
    uint8_t  has_zw;
    uint8_t  pure_ok;
    uint32_t bind_start;
    uint32_t bind_end;
    uint32_t rune_prefix; // One-based offset in raw_bytes_pool, or zero.
    uint64_t first[8];
    uint64_t chain_tgt[8];
    uint64_t exc_mask[8];
    uint64_t last_any[8];
    uint64_t cond_follow_mask[8];
    uint64_t *reach_flat;           // 256 * nword
    uint64_t *exc_flw;              // exc_flw_rows * nword
    uint32_t exc_flw_rows;
    ragel_c_zw_edge *cond_first;
    uint32_t cond_first_len;
    uint32_t *cond_follow_start;    // npos
    uint32_t *cond_follow_end;      // npos
    uint32_t cond_follow_npos;
    ragel_c_zw_edge *cond_follow_flat;
    uint32_t cond_follow_flat_len;
    ragel_c_zw_edge *cond_accept;
    uint32_t cond_accept_len;
} ragel_c_glushkov;

typedef struct {
    uint16_t g_idx;         // index into prog->glushkovs
    uint8_t  can_accept1;
    uint8_t  probe;
    uint8_t  probe_limit;
    uint8_t  has_zw;
    uint64_t init_bits[8];
    uint64_t next_valid[4];
} ragel_c_starter;

#define RAGEL_MAX_PCT_ALIASES 16

typedef struct {
    uint8_t p1[2];
    uint8_t p2[2];
    uint8_t out;
    uint8_t p1_hex;
} ragel_c_pct_alias;

typedef struct {
    uint8_t  ac_use32;
    uint16_t ac_stride;
    uint16_t ac_ascii_stride;
    uint16_t ac_hi_stride;
    uint8_t  has_on_any_byte;
    uint8_t  num_prods;
    uint8_t  any_trie_enabled;
    uint8_t  any_sol_trie;
    uint8_t  sol_track_mask;
    uint8_t  ac_alpha_map[256];
    uint8_t  raw_starts[16], raw_qb[16], raw_dense, vector_stats, raw_nonascii_starts;
    uint8_t  raw_first_lo[16], raw_first_hi[16], raw_next_lo[16], raw_next_hi[16];
    uint16_t *ac_trans16;
    uint16_t *ac_trans_hi16;
    uint32_t *ac_trans32;
    uint32_t *ac_out_start;
    uint32_t *ac_out_end;
    uint16_t *ac_plan; // Direct flag, bounded count, first-byte range, or purity and runner bound.
    uint32_t ac_num_states;
    uint32_t ac16_cells;
    ragel_c_ac_out *ac_out_flat;
    uint32_t ac_out_flat_len;

    ragel_c_pure_bind *pure_binds;
    uint32_t pure_binds_len;
    ragel_c_guard *guards;
    uint32_t guards_len;
    uint16_t *flag_pool;
    uint32_t flag_pool_len;
    ragel_c_slot_delta *slot_pool;
    uint32_t slot_pool_len;
    uint64_t *mask_pool;
    uint32_t mask_pool_len;
    uint8_t  *raw_bytes_pool;
    uint32_t raw_bytes_pool_len;
    uint64_t *init_words_pool;
    uint32_t init_words_pool_len;

    ragel_c_chain_meta *chains;
    uint32_t num_chains;
    uint32_t total_step_slots;
    uint16_t *entry_pool;
    uint32_t entry_pool_len;
    ragel_c_advance_edge *adv_pool;
    uint32_t adv_pool_len;

    uint64_t starter_accept1_mask[4];
    uint32_t byte_props[256];
    uint8_t starter_second[256];
    uint8_t starter_union[256];
    uint8_t starter_base, starter_depth;
    uint8_t soi_starters[256];
    uint32_t starter_start[256];
    uint32_t starter_end[256];
    ragel_c_starter *starter_flat;
    uint8_t *starter_probe;
    uint32_t starter_flat_len;
    ragel_c_glushkov *glushkovs;
    uint32_t glushkovs_len;

    ragel_c_trie raw_soi;
    ragel_c_trie trim_soi;
    ragel_c_trie sol_strict;
    ragel_c_trie sol_indent;
    ragel_c_prod prods[RAGEL_MAX_PRODS];
    uint64_t     pure_dfa_mask;
    ragel_c_prod s_dfas[RAGEL_MAX_PRODS];
    uint64_t     eof_prod_mask;
    uint64_t     eof_dfa_mask;
    uint64_t     impure_eof_dfa_mask;
    uint16_t     exact_flag_map[RAGEL_PENDING_WORDS * 64];
    uint16_t     suffix_flag_map[RAGEL_PENDING_WORDS * 64];
    uint8_t      exact_flag_len;
    uint8_t      suffix_flag_len;
    uint8_t      eof_all_pure;

    // Byte-pair event masks, compressed alphabets and decoder observations.
    uint64_t plain_props[256];
    uint64_t *plain_pairs;
    uint8_t  ac_num_classes;
    uint16_t ac_pair_cols;
    uint16_t *ac_class_pair_col;      // [ac_num_classes * ac_num_classes] (~16KB L1d) -> 2-step column ID
    uint16_t *ac_hot2;                // [ac_num_states * ac_pair_cols] for small machines
    uint8_t  raw_b64_nibble[16];
    uint64_t soi_possible[256]; // SOI + SOLStrict follow sets for offsets 1 and 2
    ragel_c_morph_prog morph_prog;
    uint64_t prefix_delta[256];
    uint16_t prefix_limit[256];
    uint32_t split_prefix_len_mask;
    uint8_t  split_prefix_count;
    uint8_t  split_prefixes[32][16];
    uint8_t  b64_pfx[3];
    uint8_t  b64_pfx_len;
    uint8_t  b64_pfx0;
    uint64_t b64_pfx_mask[4];
    uint8_t  pct_alias_count;
    uint64_t pct_alias_lead_mask[4];
    ragel_c_pct_alias pct_aliases[RAGEL_MAX_PCT_ALIASES];
} ragel_c_prog;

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
);
void ragel_c_prog_finalize(ragel_c_prog *p);

// Shared by the exact decoder and its conservative two-letter prefix plan.
#define RAGEL_SD_NAMED_ENTITIES(X) \
    X("&lt;", '<') X("&gt;", '>') X("&amp;", '&') \
    X("&quot;", '"') X("&apos;", '\'') X("&tab;", '\t') \
    X("&newline;", '\n') X("&comma;", ',') X("&colon;", ':') \
    X("&sol;", '/') X("&lpar;", '(') X("&rpar;", ')')

int ragel_sd_has_amp_entity(const uint8_t *src, int32_t i, int32_t n);

typedef struct {
    int32_t cnt;
    uint8_t b0, b1;
    uint64_t g3;
    float acc[12];
} ragel_c_sketch;

void ragel_sketch_block(ragel_c_sketch *s, const uint8_t *src, unsigned len);

enum { SD_TRAIL = 10 };
typedef struct {
    uint8_t saved, data[SD_TRAIL];
} ragel_sd_history;

enum {
    RAGEL_DEC_FLAG_PCT_HEX          = 1u << 0,
    RAGEL_DEC_FLAG_PCT_NON25        = 1u << 1,
    RAGEL_DEC_FLAG_PCT_U            = 1u << 2,
    RAGEL_DEC_FLAG_PCT_ALNUM        = 1u << 3,
    RAGEL_DEC_FLAG_DOUBLE_PCT_DELIM = 1u << 4,
    RAGEL_DEC_FLAG_UNSAFE_UNI_ESC   = 1u << 5,
    RAGEL_DEC_FLAG_PUBLIC_MASK      = 0x3fu,
    RAGEL_DEC_FLAG_ANY_BS_U         = 1u << 6,
    RAGEL_DEC_FLAG_PCT25_U          = 1u << 7
};

// 3-Layer Pipelined Inline Multi-Layer Transducer State (lazily initialized on fork)
typedef struct {
    // Hot 64-byte header (only fields zeroed on reset when no escape triggers!)
    uint8_t  forked;
    uint8_t  seen_space;
    uint8_t  seen_plus;
    uint8_t  s0_changed;
    uint8_t  finished;
    uint8_t  has_decoded;
    uint8_t  norm_valid_utf8;
    uint8_t  used_query_plus;
    uint8_t  url_has_upper;
    uint8_t  s0_non_url;
    uint8_t  single_layer_url;
    uint16_t raw_decode_flags;
    uint16_t norm_decode_flags;
    int32_t  s0_next_idx;
    int32_t  raw_total;
    int32_t  dec_limit;
    int32_t  norm_cap;
    int32_t  norm_out;

    // Decode telemetry counters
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
    int32_t  norm_stride;   /* words per endpoint table supplied by Go */

    // Decoded 12-d sketch accumulator
    ragel_c_sketch sketch;

    uint8_t  json_string;
    // Stage-0 / Stage-1 / Stage-2 lazy pipeline state (only initialized when forked transitions 0 -> 1)
    uint8_t  s0_in_css_hex;
    int32_t  s0_tag_age;
    uint8_t  s0_query_plus_checked;
    uint8_t  s0_convert_query_plus;
    uint8_t  s0_short_flags_checked;
    uint8_t  s0_strip_delim_split;
    uint8_t  s0_strip_doubled_bs;
    uint8_t  s0_strip_empty_quotes;
    uint8_t  s0_strip_esc_braces;

    uint8_t  s1_css_hex_run;
    int32_t  s1_tag_age;
    uint8_t  s2_css_hex_run;
    int32_t  s2_tag_age;
    uint8_t  s1_flags_checked;
    uint8_t  s1_strip_delim_split;
    uint8_t  s1_strip_doubled_bs;
    uint8_t  s1_strip_empty_quotes;
    uint8_t  s1_strip_esc_braces;
    uint8_t  s2_flags_checked;
    uint8_t  s2_strip_delim_split;
    uint8_t  s2_strip_doubled_bs;
    uint8_t  s2_strip_empty_quotes;
    uint8_t  s2_strip_esc_braces;

    uint8_t  q1_may_decode;
    uint8_t  q2_changed;
    uint8_t  q3_changed;
    uint8_t  dec_utf8_state;
    uint16_t q1_drain_at;

    // Norm stats & trim accumulator
    uint64_t norm_byte_mask[4];
    int32_t  norm_digits;
    int32_t  norm_alphas;
    int32_t  norm_vowels;
    int32_t  norm_blanks;
    int32_t  norm_spaces;
    int32_t  norm_newlines;
    int32_t  norm_slashes;
    int32_t  norm_high_bytes;
    uint32_t dec_rune;
    int32_t  norm_letter_bytes;
    int32_t  norm_overlong_leads;
    int32_t  norm_symbols;

    int32_t  nt_first_non_ws;
    int32_t  nt_last_non_ws;
    uint8_t  nt_first_byte;
    uint8_t  nt_last_byte;
    int32_t  nt_blanks_seen;
    int32_t  nt_blanks_committed;
    int32_t  nt_nl_seen;
    int32_t  nt_nl_committed;
    int32_t  nt_ws_run;
    int32_t  nt_max_ws_run;
    int32_t  nt_indented_lines;
    uint8_t  nt_line_state;
    uint64_t q1_byte_mask[4];
    int32_t  q1_len;
    int32_t  q1_nul_count;

    // Ring buffers q1 and q2
    int32_t  q1_head;
    int32_t  q1_tail;
    int32_t  q2_head;
    int32_t  q2_tail;
    int32_t stage_cap;
    int32_t stage_bytes;  // byte offset from norm_buf to q1 data
    int32_t stage_words;  // int32 offset from norm_raw_to to q1 endpoints
    // Address of native, immutable program memory. No Go pointers are
    // allowed in this state, which is embedded in a Go scratch arena.
    uintptr_t prefix_program;
    uintptr_t split_program;
    uint64_t prefix_sum;
    int32_t prefix_stop;
    uint32_t content_enabled;
    uint32_t norm_freq[256];
    ragel_sd_history q1_history, q2_history;
} ragel_c_sd_state;

// Pointers last one native call only. The two output arrays have
// disjoint tails reserved for stage 1 and 2. Go owns both allocations.
typedef struct {
    uint8_t *q1_data, *q2_data;
    int32_t *q1_rf, *q1_rt, *q2_rf, *q2_rt;
} ragel_sd_buffers;

static inline ragel_sd_buffers ragel_sd_views(const ragel_c_sd_state *sd,
                                              uint8_t *bytes, int32_t *to) {
    int32_t n = sd->stage_cap;
    uint8_t *b = bytes + sd->stage_bytes;
    int32_t *p = to + sd->stage_words;
    return (ragel_sd_buffers){b, b+n, p, p+n, p+2*n, p+3*n};
}

enum { RAGEL_SD_MAX_EMIT = 3, RAGEL_SD_LOOKAHEAD = 1080, RAGEL_SD_DRAIN_BATCH = 256 };

static inline int sd_unhex(uint8_t b) {
    // Store one plus the nibble. Invalid bytes map to zero.
    static const uint8_t digit[256] = {
        ['0']=1, ['1']=2, ['2']=3, ['3']=4, ['4']=5,
        ['5']=6, ['6']=7, ['7']=8, ['8']=9, ['9']=10,
        ['a']=11, ['b']=12, ['c']=13, ['d']=14, ['e']=15, ['f']=16,
        ['A']=11, ['B']=12, ['C']=13, ['D']=14, ['E']=15, ['F']=16
    };
    return (int)digit[b] - 1;
}

// One ordinary encoded byte. The contextual decoder handles controls,
// malformed triplets and leads that can consume a following triplet.
// The resulting byte is still submitted to every later decoder stage.
static inline uint8_t ragel_sd_percent_byte(const uint8_t *src, int32_t n) {
    if (n < 3) return 0;
    int hi = sd_unhex(src[1]), lo = sd_unhex(src[2]);
    if (hi < 2 || lo < 0) return 0;
    uint8_t b = (uint8_t)((hi << 4) | lo);
    if ((b & 0xfeu) == 0xc0 || b == 0xe0 || b == 0xf0) return 0;
    return b;
}

// Fixed three-byte actions for E2, E5 and EF. Negative means
// keep the lead byte, zero removes the mark, positive emits one byte.
// Do not consume continuation bytes on a miss. Overlong UTF-8 follows
// the separate variable-output path.
static inline int sd_utf8_triple(const uint8_t *src, int32_t n) {
    if (n < 3) return -1;
    uint8_t b = src[1], c = src[2];
    switch (src[0]) {
        case 0xe2:
            if (b == 0x80 && ((unsigned)(c - 0x8b) < 5 || (unsigned)(c - 0xaa) < 5)) return 0;
            break;
        case 0xe5:
            if (b == 0x98 && (c == 0x8a || c == 0x8d)) return c == 0x8a ? '\n' : '\r';
            break;
        case 0xef:
            if ((b == 0xbf && c == 0xbd) || (b == 0xbb && c == 0xbf)) return 0;
            if (b == 0xbc) {
                switch (c) {
                    case 0x8e: return '.';
                    case 0x8f: return '/';
                    case 0x9c: return '<';
                    case 0x9e: return '>';
                }
            }
            break;
    }
    return -1;
}

// Look left in this stage's output, right in its remaining input.
// The two line-break substitutions are counted unconditionally.
static inline int sd_count_triple(uint8_t left, const uint8_t *src, int32_t n) {
    return src[0] == 0xe5 || (left > ' ' && left < 0x80) ||
           (n > 3 && src[3] > ' ' && src[3] < 0x80);
}

static inline int sd_bidi_mark(const uint8_t *src) {
    return src[0] == 0xe2 && (src[2] == 0x8e || src[2] == 0x8f);
}

static inline int32_t sd_update_tag_age(int32_t cur_age, uint8_t out_b) {
    if (out_b == '<') return 0;
    if (out_b == '>' || out_b == ' ' || out_b == '\n') return -1;
    return (cur_age >= 0) ? (cur_age + 1) : -1;
}

// The caller has ruled out decoder leads and reserved queue capacity.
// Keep the raw interval even when this byte needs only case folding.
static inline void ragel_sd_plain_byte(ragel_c_sd_state *sd, uint8_t *bytes,
                                      int32_t *to, uint8_t raw_b, uint8_t lower, int32_t i) {
    ragel_sd_buffers q = ragel_sd_views(sd, bytes, to);
    int32_t pos = sd->q1_tail++;
    q.q1_data[pos] = lower;
    q.q1_rf[pos] = i;
    q.q1_rt[pos] = i + 1;
    sd->q1_byte_mask[lower >> 6] |= UINT64_C(1) << (lower & 63);
    sd->q1_len++;
    sd->url_has_upper |= (uint8_t)((unsigned)(raw_b - 'A') < 26u);
    sd->s0_next_idx = i + 1;
    sd->s0_in_css_hex = 0;
    sd->s0_tag_age = sd_update_tag_age(sd->s0_tag_age, lower);
}

typedef struct {
    int32_t pos;
    int32_t scan_limit;
    int32_t n;
    int32_t half;
    int32_t dec_limit;
    int32_t win_step;
    int32_t next_win_end;
    int32_t dec_sketch_cursor;
    int32_t dec_track_cursor;

    uint8_t  track_only;
    uint8_t  track_kind;
    uint8_t  lexer_mode;
    uint8_t  collect_morph;
    uint8_t  has_role_lut;
    uint8_t  need_quote_bracket;
    uint8_t  enable_sketch12;
    uint8_t  defer_raw_sketch; /* 0 eager, 1 rolling keys, 2 packed keys */
    uint8_t  defer_norm_sketch;
    uint8_t  enable_b64;
    uint8_t  enable_inline_decode;
    uint8_t  enable_morpheme;
    uint8_t  morpheme_done;
    uint8_t  eof_done;
    uint8_t  num_runners;
    uint16_t ctx;
    uint16_t total_fence_toggles;

    // 1st-order Category & 2nd-order Bigram state
    uint8_t  has_prev_cat;
    uint8_t  prev_cat;
    uint8_t  prefer_norm_sketch;
    int32_t  prev_cat_from;
    uint16_t dirty_cat_mask;
    uint16_t dirty_bigram_row;

    // Trim accumulator
    int32_t first_non_ws;
    int32_t last_non_ws;
    uint8_t first_byte;
    uint8_t last_byte;
    int32_t blanks_seen;
    int32_t blanks_committed;
    int32_t nl_seen;
    int32_t nl_committed;
    int32_t ws_run;
    int32_t max_ws_run;
    int32_t indented_lines;
    uint8_t line_state;

    // Morphology & syntax counters
    int32_t prev_role;
    uint8_t prev_case;
    uint8_t utf8_state;
    uint8_t cur_quote_byte;
    int32_t cur_bracket_depth;
    int32_t round_depth;
    int32_t sq_depth;
    int32_t curly_depth;
    int32_t bracket_imb;
    int32_t raw_max_nest;
    int32_t repeat_adj;
    int32_t periodic_adj;
    int32_t ascii_start;
    int32_t longest_ascii;
    int32_t token_switches;
    int32_t case_flips;
    int32_t alpha_adj;

    uint64_t syntax_prev, syntax_cur, syntax_best;
    int32_t syntax_end;
    uint8_t enable_syntax;
    uint8_t has_win_entropy;
    double  min_win_entropy;
    double  max_win_entropy;

    // 12-d raw sketch
    ragel_c_sketch sketch;

    // Base64 / priority-prefix tracker
    int32_t b64_pfx_pos;
    int32_t b64_pfx_start;
    int32_t b64_pfx_end;
    uint8_t b64_pfx_matched;
    uint8_t b64_pfx_active;
    uint8_t b64_pfx_in_fence;
    int32_t b64_cur_start;
    int32_t b64_cur_pad;
    uint8_t b64_cur_in_fence;
    int32_t b64_best_from;
    int32_t b64_best_to;
    uint8_t b64_best_in_fence;

    // Dirty masks & pending trim flag
    uint8_t  has_pending_trim;
    uint32_t dirty_flag_words;
    uint64_t dirty_slot_mask[2];
    uint64_t dirty_reg_mask[2];
    uint64_t dirty_chain_mask[RAGEL_DIRTY_CHAIN_WORDS];
    uint64_t raw_byte_mask[4];

    // Automaton states
    int32_t  ac_state;
    uint16_t raw_soi_state;
    uint16_t trim_soi_state;
    uint8_t  in_lead_trim;
    int32_t  trim_start_idx;
    uint16_t sol_strict_state;
    int32_t  sol_strict_start;
    uint16_t sol_indent_state;
    int32_t  sol_indent_start;
    uint8_t  in_line_indent;
    uint64_t skip_sub_mask;
    uint64_t active_prod_mask;
    uint16_t prod_states[RAGEL_MAX_PRODS];
    uint64_t active_dfa_mask;
    uint64_t dfa_entered_mask;
    uint64_t new_dfa_mask;
    uint64_t restart_dfa_mask;
    uint16_t dfa_states[RAGEL_MAX_PRODS];
    // Only one track per lane executes in native code at a time.
    ragel_c_runner runners[RAGEL_INLINE_RUNNERS];
} ragel_c_scan_state;

typedef struct {
    uint64_t sum, distance, squares;
    int32_t first_from, first_to, last_from, last_to, free_at;
    uint32_t count, chosen, state;
} ragel_c_positions;

typedef struct {
    uint64_t key;
    uint32_t start, limit;
    uint16_t hint, unit;
    uint32_t tabs;
} ragel_c_syntax_lexer;

#define RAGEL_FIELD_ALTERNATIVES 2
#define RAGEL_LEXER_LOCAL 2
typedef struct {
    ragel_c_syntax_lexer lexer;
    uint32_t pos, from;
    uint16_t value, high;
    uint8_t mode, state, bits, pad;
    uint32_t units;
    uint8_t only, profile;
} ragel_c_field_lexer;

typedef struct {
    uint64_t key;
    uint32_t from, to;
    uint16_t hint, unit;
} ragel_c_syntax_token;

// Keep the original cross-track yield schedule whenever a callback
// can observe the interleaving. Only internal lexer work uses wider queues.
#define RAGEL_REDUCE_TOKENS 32
#define RAGEL_REDUCE_BYTES 128
#define RAGEL_SYNTAX_BATCH 128
#define RAGEL_FIELD_BATCH 512

// Per-track byte offsets and cumulative digit counts.
typedef struct {
    uint8_t offsets[16], digits_before[16];
    uint8_t digits, count, limit;
    uint8_t extra_offsets[48], extra_digits[48], pad[5];
} ragel_c_layout;

// Exact ABI match to Go trackFixed (ptrdata == 0, 8-byte aligned, zero internal padding)
typedef struct {
    uint64_t       flags[RAGEL_FLAG_WORDS];
    uint64_t       unf_flags[RAGEL_FLAG_WORDS];
    uint64_t       pend_exact_flags[RAGEL_PENDING_WORDS];
    uint64_t       pend_exact_unf[RAGEL_PENDING_WORDS];
    uint64_t       pend_suffix_flags[RAGEL_PENDING_WORDS];
    uint64_t       pend_suffix_unf[RAGEL_PENDING_WORDS];
    int32_t        slots[RAGEL_MAX_SLOTS];
    int32_t        regs[RAGEL_MAX_REGS];
    uint16_t       cat_hits[RAGEL_MAX_CATEGORIES];
    uint16_t       bigram[RAGEL_MAX_CATEGORIES][RAGEL_MAX_CATEGORIES];
    ragel_c_positions positions;
    ragel_c_syntax_lexer lexer;
    ragel_c_field_lexer field_lex;
    ragel_c_layout layout;
} ragel_c_track_fixed;

// Same layout as contentAccum in content.go. This state survives a
// hand-off between the native loop and a Go action on any byte.
typedef struct {
    uint64_t word_squares, window_squares;
    uint32_t word_lengths[8];
    uint32_t words, max_word;
    uint32_t non_ascii, latin_extended, han, max_han;
    uint32_t sentence_marks, wide_punctuation;
    uint32_t alpha_digit, camel, underscore, call_starts;
    uint32_t operator_pairs, comment_pairs, indented, quoted;
    uint32_t windows, window_sum, first_window, last_window;
    uint32_t word, han_run, scalar, enabled;
    uint8_t rem, prev, quote, escaped, pad[4];
} ragel_c_content;

// Exact ABI match to Go scratchFixed (ptrdata == 0, zero internal padding)
typedef struct {
    uint32_t freq256[256];
    uint8_t  win24_freq256[256];
    ragel_c_content content;
} ragel_c_scratch_fixed;

#define RAGEL_MAX_STEP_ACCEPTS 16
#define RAGEL_MAX_STARTER_EVENTS 16

typedef struct {
    uint8_t  is_accept;
    uint8_t  nword;
    uint16_t g_idx;
    uint64_t init[8];
} ragel_c_starter_evt;

// A deferred raw sketch is available only with the syntax lexer off.
// Each batch copies the committed keys back to the accepting Go lane
// before this storage can be used for a different track.
#define RAGEL_RAW_SKETCH_KEYS 766
typedef union {
    ragel_c_syntax_token tokens[RAGEL_SYNTAX_BATCH];
    uint32_t raw_keys[RAGEL_RAW_SKETCH_KEYS];
} ragel_c_events;

#define RAGEL_NARROW_WIN_CAP 1024

typedef struct {
    int32_t  count;
    int32_t  nul_count;
    int32_t  crlf_count;
    int32_t  op_count;
    int32_t  first_off;
    int32_t  last_off;
    int32_t  win_len;
    uint8_t  done;
    uint64_t win_mask[4];
    uint8_t  win_buf[RAGEL_NARROW_WIN_CAP];
    uint8_t  hi_buf[RAGEL_NARROW_WIN_CAP];
} ragel_c_narrow_state;

// Per-Scratch CGO state (ptrdata == 0)
typedef struct {
    ragel_c_scan_state       st;
    ragel_c_scan_state       dec_st;
    ragel_c_sd_state         sd;
    ragel_c_morpheme_summary morph;
    ragel_c_narrow_state     narrow;
    int64_t                  roles48[48];
    ragel_c_events      events;
    uint64_t dec_prod_mask;
    uint64_t dec_dfa_mask;
    uint32_t token_count;
    uint16_t field_count;
    uint16_t dec_ctx;
    uint16_t dec_raw_soi;
    uint16_t dec_trim_soi;
    uint16_t dec_sol_strict;
    uint16_t dec_sol_indent;
    uint8_t  dec_in_lead_trim;
    uint8_t  dec_in_line_indent;
    uint8_t  can_fuse_dec;
    uint8_t  dec_fused;
    uint8_t  syntax_yield;
    uint8_t  fast_only;
    uint8_t  fast_certified;
    uint8_t  scalar_class;
    uint8_t  auto_morpheme;
    uint8_t  fast_syntax;
    uint8_t  arena_clean_eof;
    uint16_t fast_policy;
    int32_t  fast_len;
    int32_t  fast_win_end;
    uint64_t fast_win_best;
    uint8_t field_bytes[RAGEL_FIELD_BATCH];
} ragel_c_cgo_scratch;

enum {
    RAGEL_SCALAR_NONE         = 0,
    RAGEL_SCALAR_EMPTY        = 1,
    RAGEL_SCALAR_BOOL_NULL    = 2,
    RAGEL_SCALAR_INTEGER      = 3,
    RAGEL_SCALAR_DECIMAL      = 4,
    RAGEL_SCALAR_UUID         = 5,
    RAGEL_SCALAR_CLEAN_SLASH  = 6,
    RAGEL_SCALAR_PLAIN_IDENT  = 7,
    RAGEL_SCALAR_SIMPLE_IDENT = 8,
    RAGEL_SCALAR_DOTTED_IDENT = 9,
    RAGEL_SCALAR_HEX_DIGEST   = 10,
    RAGEL_SCALAR_DATE_TIME    = 11,
    RAGEL_SCALAR_QUOTED_HEX   = 12
};

enum {
    RAGEL_FAST_EMPTY        = 1u << 0,
    RAGEL_FAST_BOOL_NULL    = 1u << 1,
    RAGEL_FAST_UNSIGNED_INT = 1u << 2,
    RAGEL_FAST_SIGNED_INT   = 1u << 3,
    RAGEL_FAST_DECIMAL      = 1u << 4,
    RAGEL_FAST_UUID         = 1u << 5,
    RAGEL_FAST_SLASH        = 1u << 6,
    RAGEL_FAST_IDENT        = 1u << 7,
    RAGEL_FAST_HEX_DIGEST   = 1u << 8,
    RAGEL_FAST_DATE_TIME    = 1u << 9,
    RAGEL_FAST_QUOTED_HEX   = 1u << 10
};

int ragel_c_init_tables(const uint64_t *syntax_table);
void ragel_sd_init_classes(void);
void ragel_sd_add_letter_range(uint32_t lo, uint32_t hi, uint32_t stride);
void ragel_c_collect_narrowing(const uint8_t *raw, int32_t n, ragel_c_narrow_state *nw);
void ragel_c_set_win24_lut(double log2_24, const double *clog2c25);
int32_t ragel_raw_prefix(const ragel_c_prog*, const uint8_t*, int32_t, ragel_c_scan_state*);
ragel_c_prog *ragel_c_prog_alloc(void);
void ragel_c_prog_free(ragel_c_prog *p);

int ragel_c_prog_set_ac16(ragel_c_prog *p, uint16_t stride, const uint8_t *alpha_map, const uint16_t *trans, uint32_t trans_len);
static inline uint16_t ragel_ac16_at(const ragel_c_prog *p, uint32_t state, unsigned sym) {
    if (__builtin_expect(sym < p->ac_ascii_stride, 1)) {
        return p->ac_trans16[(size_t)state * p->ac_ascii_stride + sym];
    }
    return p->ac_trans_hi16[(size_t)state * p->ac_hi_stride + (sym - p->ac_ascii_stride)];
}
int ragel_c_prog_set_ac32(ragel_c_prog *p, uint16_t stride, const uint8_t *alpha_map, const uint32_t *trans, uint32_t trans_len);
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
);
int ragel_c_prog_set_chains(
    ragel_c_prog *p,
    const ragel_c_chain_meta *chains, uint32_t num_chains, uint32_t total_step_slots,
    const uint16_t *entries, uint32_t entries_len,
    const ragel_c_advance_edge *advs, uint32_t advs_len
);
void ragel_c_prog_set_starters(ragel_c_prog *p, const uint64_t *accept1, const uint8_t *first, const uint8_t *second);
int ragel_c_prog_set_starter_nfas(
    ragel_c_prog *p,
    const uint32_t *starter_start256, const uint32_t *starter_end256,
    const ragel_c_starter *starter_flat, uint32_t starter_flat_len,
    const uint8_t *probe, uint32_t probe_rows,
    uint32_t num_glushkovs
);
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
);
int ragel_c_prog_set_trie(
    ragel_c_prog *p, int which, uint8_t track_mask, uint8_t soi_track_mask,
    uint8_t shift, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const uint32_t *out_start, const uint32_t *out_end, uint32_t num_states,
    const ragel_c_trie_out *out_flat, uint32_t out_flat_len
);
int ragel_c_prog_add_prod(
    ragel_c_prog *p, uint8_t shift, uint16_t dead_state, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const ragel_c_dfa_trans_eff *eff_table, uint32_t eff_table_len,
    const ragel_c_dfa_eff *effects, uint32_t effects_len
);
int ragel_c_prog_set_standalone_dfa(
    ragel_c_prog *p, uint32_t dfa_id, uint8_t shift, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const ragel_c_dfa_trans_eff *eff_table, uint32_t eff_table_len,
    const ragel_c_dfa_eff *effects, uint32_t effects_len
);
int ragel_c_prog_set_dfa_eof(
    ragel_c_prog *p, int is_prod, uint32_t idx,
    const uint32_t *eof_start, const uint32_t *eof_end, uint32_t eof_len
);
void ragel_c_prog_set_eof_tables(
    ragel_c_prog *p, uint8_t all_pure, uint64_t impure_dfa_mask,
    const uint16_t *exact_map, uint32_t exact_len,
    const uint16_t *suffix_map, uint32_t suffix_len
);

void ragel_sd_drain_live(
    ragel_c_sd_state *sd,
    uint8_t *norm_buf,
    int32_t *norm_raw_from,
    int32_t *norm_raw_to
);
void ragel_sd_step_raw_byte(
    ragel_c_sd_state *sd,
    const uint8_t *raw,
    int32_t i,
    uint8_t *norm_buf,
    int32_t *norm_raw_from,
    int32_t *norm_raw_to
);
void ragel_sd_step_one_and_sketch(
    ragel_c_sd_state *sd,
    ragel_c_scan_state *st,
    const uint8_t *raw,
    int32_t i,
    uint8_t enable_sk,
    uint8_t *norm_buf,
    int32_t *norm_raw_from,
    int32_t *norm_raw_to
);
void ragel_sd_finish(
    ragel_c_sd_state *sd,
    ragel_c_scan_state *st,
    uint8_t enable_sk,
    uint8_t *norm_buf,
    int32_t *norm_raw_from,
    int32_t *norm_raw_to
);

int32_t ragel_scan_raw_fast(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint8_t *data,
    ragel_c_cgo_scratch *cgo,
    ragel_c_track_fixed *tf,
    ragel_c_scratch_fixed *sf,
    int64_t *roles48,
    int32_t *chain_arena,
    uint8_t *norm_buf,
    int32_t *norm_span,
    ragel_c_track_fixed *dec_tf,
    int32_t *dec_ca
);

void ragel_scan_raw_batch8_fast(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    int32_t count,
    const uint8_t *d0, ragel_c_cgo_scratch *cgo0, ragel_c_track_fixed *tf0, ragel_c_scratch_fixed *sf0, int64_t *r0, int32_t *ca0, uint8_t *nb0, int32_t *ns0, ragel_c_track_fixed *dtf0, int32_t *dca0,
    const uint8_t *d1, ragel_c_cgo_scratch *cgo1, ragel_c_track_fixed *tf1, ragel_c_scratch_fixed *sf1, int64_t *r1, int32_t *ca1, uint8_t *nb1, int32_t *ns1, ragel_c_track_fixed *dtf1, int32_t *dca1,
    const uint8_t *d2, ragel_c_cgo_scratch *cgo2, ragel_c_track_fixed *tf2, ragel_c_scratch_fixed *sf2, int64_t *r2, int32_t *ca2, uint8_t *nb2, int32_t *ns2, ragel_c_track_fixed *dtf2, int32_t *dca2,
    const uint8_t *d3, ragel_c_cgo_scratch *cgo3, ragel_c_track_fixed *tf3, ragel_c_scratch_fixed *sf3, int64_t *r3, int32_t *ca3, uint8_t *nb3, int32_t *ns3, ragel_c_track_fixed *dtf3, int32_t *dca3,
    const uint8_t *d4, ragel_c_cgo_scratch *cgo4, ragel_c_track_fixed *tf4, ragel_c_scratch_fixed *sf4, int64_t *r4, int32_t *ca4, uint8_t *nb4, int32_t *ns4, ragel_c_track_fixed *dtf4, int32_t *dca4,
    const uint8_t *d5, ragel_c_cgo_scratch *cgo5, ragel_c_track_fixed *tf5, ragel_c_scratch_fixed *sf5, int64_t *r5, int32_t *ca5, uint8_t *nb5, int32_t *ns5, ragel_c_track_fixed *dtf5, int32_t *dca5,
    const uint8_t *d6, ragel_c_cgo_scratch *cgo6, ragel_c_track_fixed *tf6, ragel_c_scratch_fixed *sf6, int64_t *r6, int32_t *ca6, uint8_t *nb6, int32_t *ns6, ragel_c_track_fixed *dtf6, int32_t *dca6,
    const uint8_t *d7, ragel_c_cgo_scratch *cgo7, ragel_c_track_fixed *tf7, ragel_c_scratch_fixed *sf7, int64_t *r7, int32_t *ca7, uint8_t *nb7, int32_t *ns7, ragel_c_track_fixed *dtf7, int32_t *dca7
);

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
);

#define RAGEL_MAX_ARENA_JOBS 64

typedef struct {
    const uint8_t         *data;
    ragel_c_cgo_scratch   *cgo;
    ragel_c_track_fixed   *tf;
    ragel_c_scratch_fixed *sf;
    int64_t               *roles48;
    int32_t               *ca;
    uint8_t               *norm_buf;
    int32_t               *norm_span;
    ragel_c_track_fixed   *dec_tf;
    int32_t               *dec_ca;
} ragel_c_arena_job;

uint16_t ragel_observe_escape_flags_at(const uint8_t *buf, int32_t i, int32_t n);
uint16_t ragel_scan_decode_flags_range(const uint8_t *buf, int32_t start, int32_t n);

uint8_t ragel_try_fast_scalar_c99(
    const ragel_c_prog *prog,
    const uint8_t *data,
    int32_t n,
    uint16_t policy,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto
);

void ragel_scan_arena_flat(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    ragel_c_arena_job *jobs,
    int32_t count
);

#define RAGEL_ARENA_DECL_ITEM(k) \
    const uint8_t *d##k, ragel_c_cgo_scratch *cgo##k, ragel_c_track_fixed *tf##k, \
    ragel_c_scratch_fixed *sf##k, int64_t *r##k, int32_t *ca##k, uint8_t *nb##k, \
    int32_t *ns##k, ragel_c_track_fixed *dtf##k, int32_t *dca##k

#define RAGEL_ARENA_DECL8(b0,b1,b2,b3,b4,b5,b6,b7) \
    RAGEL_ARENA_DECL_ITEM(b0), RAGEL_ARENA_DECL_ITEM(b1), \
    RAGEL_ARENA_DECL_ITEM(b2), RAGEL_ARENA_DECL_ITEM(b3), \
    RAGEL_ARENA_DECL_ITEM(b4), RAGEL_ARENA_DECL_ITEM(b5), \
    RAGEL_ARENA_DECL_ITEM(b6), RAGEL_ARENA_DECL_ITEM(b7)

void ragel_finish_one_arena_job_cgo(
    const ragel_c_prog *prog,
    const uint8_t *d0, ragel_c_cgo_scratch *cgo0, ragel_c_track_fixed *tf0,
    ragel_c_scratch_fixed *sf0, uint8_t *nb0, ragel_c_track_fixed *dtf0
);

void ragel_scan_arena4_cgo(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    int32_t count,
    RAGEL_ARENA_DECL_ITEM(0), RAGEL_ARENA_DECL_ITEM(1),
    RAGEL_ARENA_DECL_ITEM(2), RAGEL_ARENA_DECL_ITEM(3)
);

void ragel_scan_arena8_cgo(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    int32_t count,
    RAGEL_ARENA_DECL8(0,1,2,3,4,5,6,7)
);

void ragel_scan_arena16_cgo(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    int32_t count,
    RAGEL_ARENA_DECL8(0,1,2,3,4,5,6,7),
    RAGEL_ARENA_DECL8(8,9,10,11,12,13,14,15)
);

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
);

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
);

void ragel_ensure_spectrum_fast(
    const uint8_t *raw, int32_t raw_n,
    uint8_t want_win,
    ragel_c_scan_state *st,
    uint8_t *win24_freq256,
    uint8_t want_raw_sketch,
    ragel_c_sketch *out_raw_sk,
    const uint8_t *norm, int32_t norm_n, ragel_c_sketch *out_norm_sk,
    const uint8_t *b64, int32_t b64_n, ragel_c_sketch *out_b64_sk
);

#endif
