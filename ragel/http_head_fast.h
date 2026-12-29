#ifndef MINIREHS_RAGEL_HTTP_HEAD_FAST_H
#define MINIREHS_RAGEL_HTTP_HEAD_FAST_H

#include <stdint.h>
#include "cookie_fast.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RAGEL_HTTP_KIND_PLAIN      ((uint8_t)0)
#define RAGEL_HTTP_KIND_LENGTH     ((uint8_t)1)
#define RAGEL_HTTP_KIND_TRANSFER   ((uint8_t)2)
#define RAGEL_HTTP_KIND_MEDIA      ((uint8_t)3)
#define RAGEL_HTTP_KIND_LITERALS   ((uint8_t)4)
#define RAGEL_HTTP_KIND_SET_COOKIE ((uint8_t)5)

#define RAGEL_HTTP_STATUS_PARTIAL   ((uint8_t)(1u << 0))
#define RAGEL_HTTP_STATUS_PENDING   ((uint8_t)(1u << 1))
#define RAGEL_HTTP_STATUS_INVALID   ((uint8_t)(1u << 2))
#define RAGEL_HTTP_STATUS_RECOVERED ((uint8_t)(1u << 3))
#define RAGEL_HTTP_STATUS_OVERFLOW  ((uint8_t)(1u << 4))

#define RAGEL_HTTP_MARK_NUL ((uint32_t)(1u << 16))
#define RAGEL_HTTP_MARK_LF  ((uint32_t)(1u << 17))

#define RAGEL_HTTP_EV_EMPTY          ((uint32_t)(1u << 0))
#define RAGEL_HTTP_EV_FALLBACK       ((uint32_t)(1u << 1))
#define RAGEL_HTTP_EV_TERMINATED     ((uint32_t)(1u << 2))
#define RAGEL_HTTP_EV_VALID          ((uint32_t)(1u << 3))
#define RAGEL_HTTP_EV_HAS_NUL        ((uint32_t)(1u << 4))
#define RAGEL_HTTP_EV_EXACT_KNOWN    ((uint32_t)(1u << 5))
#define RAGEL_HTTP_EV_INLINE_COOKIE  ((uint32_t)(1u << 6))
#define RAGEL_HTTP_EV_INV_LENGTH     ((uint32_t)(1u << 7))
#define RAGEL_HTTP_EV_TOO_LARGE      ((uint32_t)(1u << 8))
#define RAGEL_HTTP_EV_LEADING_ZERO   ((uint32_t)(1u << 9))
#define RAGEL_HTTP_EV_HAS_CHUNKED    ((uint32_t)(1u << 10))
#define RAGEL_HTTP_EV_CHUNKED        ((uint32_t)(1u << 11))
#define RAGEL_HTTP_EV_IDENTITY       ((uint32_t)(1u << 12))
#define RAGEL_HTTP_EV_CTRL_BYTE      ((uint32_t)(1u << 13))
#define RAGEL_HTTP_EV_DOUBLE_SPACE   ((uint32_t)(1u << 14))
#define RAGEL_HTTP_EV_TRAILING_SPACE ((uint32_t)(1u << 15))
#define RAGEL_HTTP_EV_FAST_PLAIN     ((uint32_t)(1u << 24))

#define RAGEL_HTTP_FLAG_WANT_HASH               ((uint8_t)(1u << 0))
#define RAGEL_HTTP_FLAG_STOP_COOKIE_ON_FALLBACK ((uint8_t)(1u << 1))
#define RAGEL_HTTP_FLAG_STREAM_COOKIES          ((uint8_t)(1u << 2))
#define RAGEL_HTTP_FLAG_HAS_COL_MASK            ((uint8_t)(1u << 3))

#define RAGEL_HTTP_MAX_EXACTS  64
#define RAGEL_HTTP_MAX_TERMS   32
#define RAGEL_HTTP_BATCH_HDRS  64
#define RAGEL_HTTP_BATCH_CKS  128

typedef struct {
    uint64_t word[4];
    uint64_t fold[4];
    uint16_t value_mask;
    uint16_t next;
    uint8_t  key_len;
    uint8_t  action_kind;
    uint8_t  exact_idx;
    uint8_t  terms_idx;
    uint8_t  is_cookie;
    uint8_t  _pad[7];
} ragel_c_http_field;

typedef struct {
    uint16_t  cls[256];
    int32_t   width;
    int32_t   _pad;
    uint16_t *next;
    uint16_t *out;
} ragel_c_http_exact;

typedef struct {
    uint8_t   alpha[256];
    uint8_t   row_shift;
    uint8_t   out_shift;
    uint8_t   _pad[6];
    uint16_t *trans;
    uint64_t *out_lo;
    uint64_t *out_hi;
} ragel_c_http_terms;

typedef struct {
    uint8_t             key_at[32];
    uint16_t            key_first[32][32];
    int32_t             num_fields;
    uint8_t             token_delim;
    uint8_t             val_has_high;
    uint8_t             _pad0[2];
    ragel_c_http_field *fields;

    uint8_t             token_fold[256];
    uint64_t            token_seed;

    uint32_t            val_table[256];
    uint8_t             val_lo_lut[16];
    uint8_t             val_hi_lut[16];

    int32_t             num_exacts;
    int32_t             num_terms;
    ragel_c_http_exact  exacts[RAGEL_HTTP_MAX_EXACTS];
    ragel_c_http_terms  terms[RAGEL_HTTP_MAX_TERMS];
} ragel_c_http_plan;

/* Compact 48-byte runtime header event. Static per-ID metadata (role, class,
   value_mask, action_kind, known hash) is read directly in Go from HeaderPlan. */
typedef struct {
    int32_t  line_start;
    int32_t  line_end;
    int32_t  next_pos;
    int32_t  val_start;
    int32_t  val_end;
    uint32_t flags;        /* bits 0..15: RAGEL_HTTP_EV_*; bits 16..23: ctrl_status */
    uint16_t id;
    int16_t  delimiter;    /* relative to line_start, -1 if none */
    uint16_t value_tags;
    uint16_t exact_id;
    uint16_t cookie_first;
    uint16_t cookie_count;
    uint64_t aux0;         /* unknown hash (id==0) | HTTPLength length | terms lo */
    uint64_t aux1;         /* terms hi */
} ragel_c_http_ev;

/* Single pointer-free exchange buffer to eliminate cgoCheckPointer overhead. */
typedef struct {
    uint64_t          col_mask[4];
    int32_t           consumed;
    int32_t           num_headers;
    int32_t           num_cookies;
    uint8_t           reached_empty;
    uint8_t           _pad[3];
    ragel_c_http_ev   hdrs[RAGEL_HTTP_BATCH_HDRS];
    ragel_c_cookie_ev cookies[RAGEL_HTTP_BATCH_CKS];
} ragel_c_http_batch_buf;

ragel_c_http_plan *ragel_http_plan_new(void);
void ragel_http_plan_free(ragel_c_http_plan *p);

int ragel_http_plan_init(
    ragel_c_http_plan *p,
    const uint8_t *key_at32,
    const uint16_t *key_first1024,
    const ragel_c_http_field *fields,
    int32_t num_fields,
    const uint8_t *token_fold256,
    uint64_t token_seed,
    uint8_t token_delim,
    const uint32_t *val_table256
);

int ragel_http_plan_add_exact(
    ragel_c_http_plan *p,
    uint16_t field_id,
    const uint16_t *cls256,
    int32_t width,
    const uint16_t *next,
    int32_t next_len,
    const uint16_t *out,
    int32_t out_len
);

int ragel_http_plan_add_terms(
    ragel_c_http_plan *p,
    uint16_t field_id,
    const uint8_t *alpha256,
    uint8_t row_shift,
    uint8_t out_shift,
    const uint16_t *trans,
    int32_t trans_len,
    const uint64_t *out_lo,
    const uint64_t *out_hi,
    int32_t out_len
);

void ragel_http_frame_headers(
    const ragel_c_http_plan *p,
    const ragel_c_cookie_grammar *cg,
    const uint8_t *data,
    int32_t data_len,
    int64_t length_limit,
    uint8_t frame_flags,
    int32_t max_unknown_name,
    int32_t max_cookies,
    ragel_c_http_batch_buf *buf
);

#ifdef __cplusplus
}
#endif

#endif
