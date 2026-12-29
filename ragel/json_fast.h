#ifndef MINIREHS_RAGEL_JSON_FAST_H
#define MINIREHS_RAGEL_JSON_FAST_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RAGEL_JSON_REC_SINGLE     ((uint8_t)0)
#define RAGEL_JSON_REC_LINES      ((uint8_t)1)
#define RAGEL_JSON_REC_TEXT_LINES ((uint8_t)2)
#define RAGEL_JSON_REC_CONTAINERS ((uint8_t)3)
#define RAGEL_JSON_REC_QUOTED     ((uint8_t)4)

#define RAGEL_JSON_KIND_OPEN   ((uint8_t)1)
#define RAGEL_JSON_KIND_CLOSE  ((uint8_t)2)
#define RAGEL_JSON_KIND_KEY    ((uint8_t)3)
#define RAGEL_JSON_KIND_STRING ((uint8_t)4)
#define RAGEL_JSON_KIND_SCALAR ((uint8_t)5)
#define RAGEL_JSON_KIND_COLON  ((uint8_t)6)
#define RAGEL_JSON_KIND_COMMA  ((uint8_t)7)

#define RAGEL_JSON_SCALAR_NUM   ((uint8_t)1)
#define RAGEL_JSON_SCALAR_TRUE  ((uint8_t)2)
#define RAGEL_JSON_SCALAR_FALSE ((uint8_t)3)
#define RAGEL_JSON_SCALAR_NULL  ((uint8_t)4)

#define RAGEL_JSON_STATUS_OVERFLOW ((uint8_t)(1u << 4))

#define RAGEL_JSON_DELIM_ACTIVE   ((uint8_t)(1u << 0))
#define RAGEL_JSON_DELIM_AWAIT    ((uint8_t)(1u << 1))
#define RAGEL_JSON_DELIM_NUMERIC  ((uint8_t)(1u << 2))
#define RAGEL_JSON_DELIM_DIGIT    ((uint8_t)(1u << 3))
#define RAGEL_JSON_DELIM_SPACE    ((uint8_t)(1u << 4))
#define RAGEL_JSON_DELIM_PADDING  ((uint8_t)(1u << 5))

#define RAGEL_JSON_EV_RECORD_BREAK  ((uint16_t)(1u << 0))
#define RAGEL_JSON_EV_AFTER_EXPECT  ((uint16_t)(1u << 1))
#define RAGEL_JSON_EV_AFTER_NEWLINE ((uint16_t)(1u << 2))
#define RAGEL_JSON_EV_NAME_EXACT    ((uint16_t)(1u << 3))
#define RAGEL_JSON_EV_NAME_CONTAINS ((uint16_t)(1u << 4))
#define RAGEL_JSON_EV_SPEC_OVERFLOW ((uint16_t)(1u << 5))
#define RAGEL_JSON_EV_SCALAR_REAL   ((uint16_t)(1u << 6))
#define RAGEL_JSON_EV_SCALAR_NEG    ((uint16_t)(1u << 7))
#define RAGEL_JSON_EV_SCALAR_INV    ((uint16_t)(1u << 8))
#define RAGEL_JSON_EV_SCALAR_EXPOV  ((uint16_t)(1u << 9))

#define RAGEL_JSON_MAX_DEPTH      128
#define RAGEL_JSON_BATCH_EVS      128
#define RAGEL_JSON_INLINE_EVS      64
#define RAGEL_JSON_STACK_FRAMES    16

typedef struct {
    int32_t  max_depth;
    int32_t  max_events;
    int32_t  max_derived;
    int32_t  max_key_bytes;
    int32_t  max_str_bytes;
    int16_t  scalar_frac;
    int16_t  scalar_exp;
    uint64_t folded_key_seed;

    uint8_t  records;
    uint8_t  loose;
    uint8_t  boundaries_only;
    uint8_t  paths;
    uint8_t  check_delimiters;
    uint8_t  key_has_names;
    uint8_t  key_has_spelling;
    uint8_t  key_spelling_changed_only;
    uint8_t  key_has_words;
    uint8_t  str_has_names;
    uint8_t  str_ascii_tags;
    uint8_t  str_has_spelling;
    uint8_t  str_has_words;
    uint8_t  _pad0[3];

    uint32_t key_raw[256];
    uint64_t key_name_pos[256];
    uint32_t key_name_shape[256];
    uint64_t key_name_starts;
    uint64_t key_name_anchored;
    uint64_t key_name_hit;
    uint64_t key_name_exact;

    uint32_t str_raw[256];
    uint8_t  str_tag_lo[16];
    uint8_t  str_tag_hi[16];
} ragel_c_json_plan;

typedef struct {
    int32_t  at;
    int32_t  arr_name_start;
    int32_t  arr_name_end;
    uint8_t  open;
    uint8_t  _pad[3];
    uint64_t path;
} ragel_c_json_frame;

typedef struct {
    int32_t  start;
    int32_t  end;
    int32_t  next_pos;
    uint32_t name_shape;
    uint32_t first_shape;
    uint16_t flags;
    uint16_t tags;
    uint8_t  kind;
    uint8_t  first;
    uint8_t  status;
    uint8_t  str_status;
    uint8_t  after_state;
    uint8_t  after_delim;
    uint8_t  scalar_kind;
    uint8_t  spell_tags;
    uint64_t aux0; /* Key: Name.first | Scalar: Coefficient | Open: new frame path */
    uint64_t aux1; /* Key: member_hash | Scalar: ((uint64_t)(uint16_t)exp<<32) | (uint16_t)power */
    uint64_t aux2; /* Key: folded_hash */
} ragel_c_json_ev;

typedef struct {
    int32_t            pos;
    int32_t            depth;
    int32_t            max_depth;
    int32_t            events;
    int32_t            fields;
    int32_t            derived_bytes;
    int32_t            member_start;
    int32_t            member_end;
    int32_t            delim_num_end;
    uint32_t           _pad0;
    uint64_t           root;
    uint64_t           member_hash;
    uint8_t            state;
    uint8_t            expect;
    uint8_t            newline;
    uint8_t            split;
    uint8_t            probe_containers;
    uint8_t            syntax_error;
    uint8_t            broken;
    uint8_t            delim_flags;
    uint8_t            reached_eof;
    uint8_t            bailed;
    uint8_t            _pad1[6];
} ragel_c_json_state;

typedef struct {
    ragel_c_json_state st;
    ragel_c_json_frame frames[RAGEL_JSON_MAX_DEPTH];
    ragel_c_json_ev    evs[RAGEL_JSON_BATCH_EVS];
} ragel_c_json_batch_buf;

ragel_c_json_plan *ragel_json_plan_new(void);
void ragel_json_plan_free(ragel_c_json_plan *p);

int ragel_json_plan_init(
    ragel_c_json_plan *p,
    int32_t max_depth,
    int32_t max_events,
    int32_t max_derived,
    int32_t max_key_bytes,
    int32_t max_str_bytes,
    int16_t scalar_frac,
    int16_t scalar_exp,
    uint64_t folded_key_seed,
    uint8_t records,
    uint8_t loose,
    uint8_t boundaries_only,
    uint8_t paths,
    uint8_t check_delimiters,
    uint8_t key_has_names,
    uint8_t key_has_spelling,
    uint8_t key_spelling_changed_only,
    uint8_t key_has_words,
    uint8_t str_has_names,
    uint8_t str_ascii_tags,
    uint8_t str_has_spelling,
    uint8_t str_has_words,
    const uint32_t *key_raw256,
    const uint64_t *key_name_pos256,
    const uint32_t *key_name_shape256,
    uint64_t key_name_starts,
    uint64_t key_name_anchored,
    uint64_t key_name_hit,
    uint64_t key_name_exact,
    const uint32_t *str_raw256
);

int32_t ragel_json_drain(
    const ragel_c_json_plan *p,
    const uint8_t *data,
    int32_t data_len,
    ragel_c_json_state *st,
    ragel_c_json_frame *frames,
    int32_t max_frames,
    ragel_c_json_ev *out,
    int32_t max_out
);

#ifdef __cplusplus
}
#endif

#endif
