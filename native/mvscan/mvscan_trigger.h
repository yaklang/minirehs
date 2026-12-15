/* Private, pointer-free host/runtime records. All indices address immutable
 * database slices or scratch-local storage for this invocation only. */
#ifndef MVSCAN_TRIGGER_H
#define MVSCAN_TRIGGER_H
#include <stdint.h>
enum { TR_BATCH, TR_WINDOW, TR_ANCHOR, TR_BI, TR_GO, TR_ASSERT_ANCHOR };
enum { TR_HIT, TR_VERIFY, TR_DEFER, TR_REVERSE, TR_ASSERT, TR_ERROR, TR_ANCHOR_ERROR };
typedef struct {
    int32_t route, width, head, tail, gateHead, chain, clamp, wide;
} tr_rule;
typedef struct {
    int32_t start, slot;
} tr_literal;
typedef struct {
    int32_t idx, head, tail;
} tr_edge;
typedef struct {
    int32_t start, split, count, minGap, maxGap, head, tail, prefix;
} tr_chain;
typedef struct {
    uint32_t gen;
    int32_t lo, hi, revLo, revHi, done, chainLo, chainHi;
} tr_state;
typedef struct {
    uint32_t gen;
    int32_t first, last;
} tr_history;
typedef struct {
    int32_t idx, kind, lo, hi;
} tr_event;
#endif
