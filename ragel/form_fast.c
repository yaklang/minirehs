#include "form_fast.h"
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) && !defined(RAGEL_SCALAR_STATS)
#include <arm_neon.h>
#define RAGEL_FORM_NEON 1
#elif defined(__AVX2__) && defined(RAGEL_ENABLE_AVX2_RAW) && !defined(RAGEL_SCALAR_STATS)
#include <immintrin.h>
#define RAGEL_FORM_AVX2 1
#endif

#define RAGEL_FORM_LIKELY(x)   __builtin_expect(!!(x), 1)
#define RAGEL_FORM_UNLIKELY(x) __builtin_expect(!!(x), 0)

static void *form_dup(const void *src, size_t nbytes) {
    if (!src || nbytes == 0) return NULL;
    void *dst = malloc(nbytes);
    if (!dst) return NULL;
    memcpy(dst, src, nbytes);
    return dst;
}

static inline int form_is_alpha(uint8_t c) {
    uint8_t lo = (uint8_t)(c | 32u);
    return lo >= 'a' && lo <= 'z';
}

ragel_c_form_plan *ragel_form_plan_new(void) {
    return (ragel_c_form_plan *)calloc(1, sizeof(ragel_c_form_plan));
}

void ragel_form_plan_free(ragel_c_form_plan *p) {
    if (!p) return;
    free(p->key_accept);
    free(p->frag_trans);
    free(p->frag_out_lo);
    free(p->triple_results);
    free(p);
}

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
) {
    if (!p || !val_table256 || !name_pos256 || !name_shape256 || !name_alpha256) return -1;
    memcpy(p->val_table, val_table256, 256u * sizeof(uint64_t));
    for (int i = 0; i < 256; i++) {
        p->val_flags32[i] = (uint32_t)val_table256[i];
    }
    memset(p->val_stop_lo, 0, sizeof(p->val_stop_lo));
    memset(p->val_stop_hi, 0, sizeof(p->val_stop_hi));
    p->val_stop_has_high = 0;
    for (int h = 0; h < 8; h++) {
        p->val_stop_hi[h] = (uint8_t)(1u << h);
    }
    const uint64_t val_nonzero_mask = UINT64_C(0xffffffff) | RAGEL_FORM_ACT_MASK;
    for (int c = 0; c < 128; c++) {
        if ((val_table256[c] & val_nonzero_mask) != 0) {
            p->val_stop_lo[c & 15] |= (uint8_t)(1u << (c >> 4));
        }
    }
    for (int c = 128; c < 256; c++) {
        if ((val_table256[c] & val_nonzero_mask) != 0) {
            p->val_stop_has_high = 1u;
            break;
        }
    }

    p->root = root;
    p->literal_plus = literal_plus ? 1u : 0u;
    p->padded = padded ? 1u : 0u;
    p->has_objects = has_objects ? 1u : 0u;
    p->max_depth = max_depth;
    p->max_part = max_part;

    memcpy(p->name_pos, name_pos256, 256u * sizeof(uint64_t));
    memcpy(p->name_shape, name_shape256, 256u * sizeof(uint32_t));
    memcpy(p->name_alpha, name_alpha256, 256u * sizeof(uint8_t));
    p->name_starts = name_starts;
    p->name_anchored = name_anchored;
    p->name_hit = name_hit;
    p->name_exact = name_exact;
    return 0;
}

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
) {
    if (!p || !key_size64 || !key_classes64) return -1;
    uint64_t *ka = NULL;
    if (key_accept && key_accept_len > 0) {
        ka = (uint64_t *)form_dup(key_accept, (size_t)key_accept_len * sizeof(uint64_t));
        if (!ka) return -1;
    }
    uint16_t *ft = NULL;
    uint64_t *fo = NULL;
    if (frag_alpha256 && frag_trans && frag_trans_len > 0 && frag_out_lo && frag_out_len > 0) {
        ft = (uint16_t *)form_dup(frag_trans, (size_t)frag_trans_len * sizeof(uint16_t));
        fo = (uint64_t *)form_dup(frag_out_lo, (size_t)frag_out_len * sizeof(uint64_t));
        if (!ft || !fo) {
            free(ka); free(ft); free(fo);
            return -1;
        }
    }
    ragel_c_form_triple *tr = NULL;
    if (triple_index256 && triple_results && triple_results_len > 0) {
        tr = (ragel_c_form_triple *)form_dup(triple_results, (size_t)triple_results_len * sizeof(ragel_c_form_triple));
        if (!tr) {
            free(ka); free(ft); free(fo);
            return -1;
        }
    }

    p->has_assignment = 1u;
    if (key_map256) {
        memcpy(p->key_map, key_map256, 256);
        p->has_keymap = 1u;
    }
    p->key_ids = key_ids;
    memcpy(p->key_size, key_size64, 64);
    memcpy(p->key_classes, key_classes64, 64u * sizeof(uint64_t));
    p->key_accept = ka;
    p->key_accept_len = key_accept_len;
    p->key_row_width = key_row_width;

    p->frag_followed = frag_followed;
    if (ft && fo) {
        memcpy(p->frag_alpha, frag_alpha256, 256);
        p->frag_row_shift = (uint8_t)(frag_row_shift & 15u);
        p->frag_out_shift = (uint8_t)(frag_out_shift & 15u);
        p->frag_trans = ft;
        p->frag_out_lo = fo;
        p->has_fragments = 1u;
    }
    if (tr) {
        memcpy(p->triple_index, triple_index256, 256);
        p->triple_results = tr;
        p->has_triples = 1u;
    }
    return 0;
}

typedef struct {
    uint64_t key_tokens;
    uint64_t val_tokens;
    uint64_t key_class;
    uint64_t key_cand;
    uint64_t deferred;
    uint32_t key_hash;
    uint32_t mapped_hash;
    uint16_t key_tags;
    uint16_t val_tags;
    uint16_t ac;
} form_assign_st;

static inline uint64_t form_frag_step(const ragel_c_form_plan *p, form_assign_st *a, uint8_t c) {
    uint64_t out = a->deferred;
    uint32_t row = (uint32_t)a->ac;
    if (p->frag_row_shift != 0) row <<= p->frag_row_shift;
    uint16_t nxt = p->frag_trans[row | p->frag_alpha[c]];
    a->ac = nxt;
    uint64_t hits = p->frag_out_lo[nxt >> p->frag_out_shift];
    a->deferred = hits & p->frag_followed;
    return out | (hits & ~p->frag_followed);
}

static inline void form_finish_key(const ragel_c_form_plan *p, form_assign_st *a, int32_t width, int more) {
    if (more) {
        a->key_tokens |= a->deferred;
    }
    a->ac = 0;
    a->deferred = 0;
    if (width <= 0) return;
    uint64_t v = a->key_cand;
    while (v != 0) {
        int k = __builtin_ctzll(v);
        if ((int32_t)p->key_size[k] == width) {
            a->key_class |= p->key_classes[k];
        }
        v &= v - 1u;
    }
}

static inline int form_object_head_nonzero(const uint8_t *b, int32_t n) {
    if (n < 6 || b[0] != '%') return 0;
    if (b[1] == '7') {
        return ((b[2] | 32u) == 'b' && b[3] == '%' && b[4] == '2' && b[5] == '2');
    }
    if (b[1] == '2' && n >= 10) {
        return (b[2] == '5' && b[3] == '7' && (b[4] | 32u) == 'b' &&
                b[5] == '%' && b[6] == '2' && b[7] == '5' && b[8] == '2' && b[9] == '2');
    }
    return 0;
}

typedef struct {
    ragel_c_form_part parts[16];
    uint16_t          bytes;
    uint8_t           depth;
    uint8_t           joins;
    uint8_t           invalid;
    uint8_t           open;
    uint8_t           closed;
    uint8_t           after_join;
} form_idx_st;

static inline void form_idx_observe(form_idx_st *s, uint8_t c, const ragel_c_form_plan *p, uint32_t shape) {
    if (s->invalid) return;
    if (c == '-') {
        if (shape == 0 || s->after_join || s->open || s->joins == 255u) {
            s->invalid = 1u;
            return;
        }
        s->joins++;
        s->after_join = 1u;
    } else if (s->after_join) {
        if (!form_is_alpha(c) && c != '_') {
            s->invalid = 1u;
            return;
        }
        s->after_join = 0u;
    }
    if (!s->open && c != '[') return;
    s->bytes++;
    if (!s->open || s->closed) {
        if (c != '[' || s->depth == p->max_depth) {
            s->invalid = 1u;
            return;
        }
        s->open = 1u;
        s->closed = 0u;
        s->parts[s->depth].slot = 0;
        s->parts[s->depth].width = 0;
        s->parts[s->depth].member = 0;
        s->depth++;
        return;
    }
    ragel_c_form_part *part = &s->parts[s->depth - 1];
    if (c == ']') {
        s->closed = 1u;
    } else if (c == '[' || part->width == p->max_part) {
        s->invalid = 1u;
    } else if (part->member && !form_is_alpha(c) && c != '_' && (uint8_t)(c - '0') > 9u) {
        s->invalid = 1u;
    } else if (part->member || (part->width == 0 && (form_is_alpha(c) || c == '_'))) {
        part->member = 1u;
        part->width++;
    } else if (c < '0' || c > '9' || (part->width != 0 && part->slot == 0) ||
               part->slot > (UINT32_C(0x7fffffff) - (uint32_t)(c - '0')) / 10u) {
        s->invalid = 1u;
    } else {
        part->slot = part->slot * 10u + (uint32_t)(c - '0');
        part->width++;
    }
}

typedef struct {
    int32_t        leading;
    int32_t        trailing;
    uint16_t       tags;
    uint64_t       end_tokens;
    int32_t        lo;
    int32_t        hi;
    form_assign_st saved;
} form_edge_st;

static inline void form_note_padding(form_edge_st *e, const form_assign_st *cur, int32_t at, uint16_t val_tags) {
    if (at != e->hi || e->hi == 0) {
        e->lo = at;
        e->saved = *cur;
        e->saved.val_tags = val_tags;
    }
    e->hi = at + 1;
}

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
) {
    if (!p || !raw || start_pos >= raw_len || !ev_out || max_evs <= 0) return 0;

    const uint64_t *val_tab = p->val_table;
    const uint64_t *name_pos = p->name_pos;
    const uint32_t *name_shape = p->name_shape;
    const uint8_t *name_alpha = p->name_alpha;
    const uint64_t name_starts_mask = p->name_starts;
    const uint64_t name_anchored = p->name_anchored;
    const uint64_t name_hit = p->name_hit;
    const uint64_t name_exact = p->name_exact;
    const uint8_t has_assign = p->has_assignment;
    const uint8_t has_keymap = p->has_keymap;
    const uint8_t padded = p->padded;
    const uint8_t lit_plus = p->literal_plus;
    const uint8_t has_objects = p->has_objects;
    const uint8_t root = p->root;
    const int do_track = (track_index != 0 && p->max_depth != 0);

#ifdef RAGEL_FORM_NEON
    const uint8x16_t v_stop_lo = vld1q_u8(p->val_stop_lo);
    const uint8x16_t v_stop_hi = vld1q_u8(p->val_stop_hi);
    const uint8x16_t v_0f = vdupq_n_u8(0x0fu);
    const uint8x16_t v_80 = vdupq_n_u8(0x80u);
    const uint8_t stop_has_high = p->val_stop_has_high;
#elif defined(RAGEL_FORM_AVX2)
    const __m128i lo128 = _mm_loadu_si128((const __m128i *)(const void *)p->val_stop_lo);
    const __m128i hi128 = _mm_loadu_si128((const __m128i *)(const void *)p->val_stop_hi);
    const __m256i v_stop_lo = _mm256_broadcastsi128_si256(lo128);
    const __m256i v_stop_hi = _mm256_broadcastsi128_si256(hi128);
    const __m256i v_0f = _mm256_set1_epi8(0x0f);
    const __m256i v_zero = _mm256_setzero_si256();
    const uint8_t stop_has_high = p->val_stop_has_high;
#endif

    int32_t pos = start_pos;
    int32_t emitted = 0;
    int32_t idx_used = 0;

    while (pos < raw_len && emitted < max_evs) {
        const int32_t pair_start = pos;
        int32_t i = pos;
        int32_t first_plus = -1;
        int32_t second_plus = 0;
        uint16_t ev_flags = 0;

        form_edge_st edge;
        edge.leading = 0;
        edge.trailing = 0;
        edge.tags = 0;
        edge.end_tokens = 0;
        edge.lo = 0;
        edge.hi = 0;

        form_assign_st asgn;
        asgn.key_tokens = 0;
        asgn.val_tokens = 0;
        asgn.key_class = 0;
        asgn.key_cand = p->key_ids;
        asgn.deferred = 0;
        asgn.key_hash = 2166136261u;
        asgn.mapped_hash = has_keymap ? 2166136261u : 0u;
        asgn.key_tags = 0;
        asgn.val_tags = 0;
        asgn.ac = 0;

        form_idx_st idx;
        idx.bytes = 0;
        idx.depth = 0;
        idx.joins = 0;
        idx.invalid = do_track ? 0u : 1u;
        idx.open = 0;
        idx.closed = 0;
        idx.after_join = 0;
        int indexed = 0;

        /* ==================== Key Phase ==================== */
        uint64_t starts = name_starts_mask | name_anchored;
        uint64_t state = 0;
        uint64_t name_first = 0;
        uint32_t shape = 0;
        uint32_t first_shape = 0;
        uint8_t classes = 0;

        if (has_assign) {
            uint32_t kh = asgn.key_hash;
            uint32_t mh = asgn.mapped_hash;
            uint16_t kt = 0;
            uint64_t kc = asgn.key_cand;
            const uint64_t *kacc = p->key_accept;
            const int32_t kw = p->key_row_width;
            const uint8_t *kmap = p->key_map;
            const uint64_t key_special = RAGEL_FORM_ACT_PADDING | RAGEL_FORM_ACT_WORD | RAGEL_FORM_KEY_EVENTS;

            while (i < raw_len) {
                uint8_t ch = raw[i];
                uint64_t op = val_tab[ch];
                if (op & RAGEL_FORM_KEY_BOUNDARY) break;

                if (RAGEL_FORM_LIKELY((op & key_special) == 0 && asgn.ac == 0 && asgn.deferred == 0 && !indexed)) {
                    kh = (kh ^ (uint32_t)(uint8_t)(op >> RAGEL_FORM_KEY_FOLD_SHIFT)) * 16777619u;
                    if (has_keymap) {
                        mh = (mh ^ (uint32_t)kmap[ch]) * 16777619u;
                    }
                    kt |= (uint16_t)(op >> 16);
                    if (kc != 0) {
                        int32_t rel = i - pair_start - edge.leading;
                        if (rel < kw) {
                            kc &= kacc[(size_t)(op >> RAGEL_FORM_KEY_ROW_SHIFT) + (size_t)rel];
                        } else {
                            kc = 0;
                        }
                    }
                    classes |= name_alpha[ch];
                    shape += name_shape[ch];
                    state = (((state << 1) & ~name_anchored) | starts) & name_pos[ch];
                    starts = name_starts_mask;
                    uint64_t hit = state & name_hit;
                    if (RAGEL_FORM_UNLIKELY(hit != 0 && name_first == 0)) {
                        name_first = hit;
                        first_shape = shape;
                    }
                    i++;
                    continue;
                }

                if ((op & RAGEL_FORM_ACT_PADDING) != 0) {
                    if (i == edge.leading) {
                        edge.leading++;
                        edge.tags |= (uint16_t)(op >> 16);
                        goto name_step_assign;
                    }
                    asgn.key_hash = kh;
                    asgn.mapped_hash = mh;
                    asgn.key_tags = kt;
                    asgn.key_cand = kc;
                    form_note_padding(&edge, &asgn, i, 0);
                }
                kh = (kh ^ (uint32_t)(uint8_t)(op >> RAGEL_FORM_KEY_FOLD_SHIFT)) * 16777619u;
                if (has_keymap) {
                    mh = (mh ^ (uint32_t)kmap[ch]) * 16777619u;
                }
                kt |= (uint16_t)(op >> 16);
                if (kc != 0) {
                    int32_t rel = i - pair_start - edge.leading;
                    if (rel < kw) {
                        kc &= kacc[(size_t)(op >> RAGEL_FORM_KEY_ROW_SHIFT) + (size_t)rel];
                    } else {
                        kc = 0;
                    }
                }
                if (asgn.ac != 0 || asgn.deferred != 0 || (op & RAGEL_FORM_ACT_WORD) != 0) {
                    asgn.key_tokens |= form_frag_step(p, &asgn, ch);
                }

            name_step_assign:;
                classes |= name_alpha[ch];
                uint8_t sym_ch = ch;
                if ((op & RAGEL_FORM_KEY_EVENTS) != 0 || indexed) {
                    if ((op & RAGEL_FORM_KEY_QUESTION) && i == pair_start) {
                        ev_flags |= RAGEL_FORM_EV_INTRODUCED;
                    }
                    if (op & RAGEL_FORM_ACT_PLUS) {
                        ev_flags |= RAGEL_FORM_EV_KEY_PLUS;
                        if (first_plus < 0) first_plus = i;
                        else if (second_plus == 0) second_plus = i;
                        if (!lit_plus) sym_ch = ' ';
                    }
                    if (do_track && (indexed || (op & RAGEL_FORM_KEY_INDEX))) {
                        form_idx_observe(&idx, sym_ch, p, shape);
                        indexed = (idx.open || idx.after_join) && !idx.invalid;
                    }
                }
                shape += name_shape[sym_ch];
                state = (((state << 1) & ~name_anchored) | starts) & name_pos[sym_ch];
                starts = name_starts_mask;
                uint64_t hit = state & name_hit;
                if (RAGEL_FORM_UNLIKELY(hit != 0 && name_first == 0)) {
                    name_first = hit;
                    first_shape = shape;
                }
                i++;
            }
            asgn.key_hash = kh;
            asgn.mapped_hash = mh;
            asgn.key_tags = kt;
            asgn.key_cand = kc;
            form_finish_key(p, &asgn, i - pair_start - edge.leading, i < raw_len);
        } else {
            while (i < raw_len) {
                uint8_t ch = raw[i];
                uint64_t op = val_tab[ch];
                if (op & RAGEL_FORM_KEY_BOUNDARY) break;

                classes |= name_alpha[ch];
                uint8_t sym_ch = ch;
                if (RAGEL_FORM_UNLIKELY((op & RAGEL_FORM_KEY_EVENTS) != 0 || indexed)) {
                    if ((op & RAGEL_FORM_KEY_QUESTION) && i == pair_start) {
                        ev_flags |= RAGEL_FORM_EV_INTRODUCED;
                    }
                    if (op & RAGEL_FORM_ACT_PLUS) {
                        ev_flags |= RAGEL_FORM_EV_KEY_PLUS;
                        if (first_plus < 0) first_plus = i;
                        else if (second_plus == 0) second_plus = i;
                        if (!lit_plus) sym_ch = ' ';
                    }
                    if (do_track && (indexed || (op & RAGEL_FORM_KEY_INDEX))) {
                        form_idx_observe(&idx, sym_ch, p, shape);
                        indexed = (idx.open || idx.after_join) && !idx.invalid;
                    }
                }
                shape += name_shape[sym_ch];
                state = (((state << 1) & ~name_anchored) | starts) & name_pos[sym_ch];
                starts = name_starts_mask;
                uint64_t hit = state & name_hit;
                if (RAGEL_FORM_UNLIKELY(hit != 0 && name_first == 0)) {
                    name_first = hit;
                    first_shape = shape;
                }
                i++;
            }
        }

        if (classes == 7u) ev_flags |= RAGEL_FORM_EV_RAW_B64;
        if (state & name_exact) ev_flags |= RAGEL_FORM_EV_NAME_EXACT;
        if (name_first != 0) {
            ev_flags |= RAGEL_FORM_EV_NAME_CONTAINS;
        } else {
            first_shape = shape;
        }
        if (do_track && ((idx.open && !idx.closed) || idx.after_join || (i - pair_start > 255))) {
            idx.invalid = 1u;
        }
        if (idx.invalid) ev_flags |= RAGEL_FORM_EV_IDX_INVALID;
        if (idx.open) ev_flags |= RAGEL_FORM_EV_IDX_OPEN;
        if (idx.closed) ev_flags |= RAGEL_FORM_EV_IDX_CLOSED;
        if (idx.after_join) ev_flags |= RAGEL_FORM_EV_IDX_AFTER_JOIN;

        int8_t idx_slot = -1;
        if (do_track && idx.depth > 0) {
            if (!idx_out || idx_used >= max_idxs) {
                /* Caller's index-parts buffer full -> stop before this pair */
                return emitted;
            }
            idx_slot = (int8_t)idx_used++;
            memcpy(idx_out[idx_slot].parts, idx.parts, (size_t)idx.depth * sizeof(ragel_c_form_part));
            idx_out[idx_slot].depth = idx.depth;
        }

        /* ==================== Value Phase ==================== */
        int32_t eq_pos = -1;
        uint32_t flags = 0;

        if (i < raw_len && raw[i] == '=') {
            eq_pos = i;
            ev_flags |= RAGEL_FORM_EV_OBSERVED;
            i++;
            const int32_t first = i;

            if (i < raw_len && raw[i] != '&') {
                uint8_t ch0 = raw[i];
                if (RAGEL_FORM_UNLIKELY(ch0 == '%' && has_objects && form_object_head_nonzero(raw + i, raw_len - i))) {
                    /* Rare encoded object (%7B%22 or %257B%2522) -> clean Go fallback */
                    if (idx_slot >= 0) idx_used--;
                    return emitted;
                }

                /* Process first byte (handles Root without repeating branch in hot loop) */
                uint64_t op0 = val_tab[ch0];
                if (has_assign && (op0 & RAGEL_FORM_ACT_PADDING)) {
                    form_note_padding(&edge, &asgn, i, 0);
                }
                if (has_assign && (op0 & RAGEL_FORM_ACT_WORD)) {
                    asgn.val_tokens |= form_frag_step(p, &asgn, ch0);
                }
                if (ch0 == '+') {
                    ev_flags |= RAGEL_FORM_EV_VAL_PLUS;
                    if (first_plus < 0) first_plus = i;
                    else if (second_plus == 0) second_plus = i;
                }
                if (ch0 == root && root != 0) {
                    ev_flags |= RAGEL_FORM_EV_ROOTED;
                    flags |= (uint32_t)op0 & 0xffff0000u;
                } else {
                    flags |= (uint32_t)op0;
                }
                i++;

                int live = (asgn.ac != 0 || asgn.deferred != 0);
                while (i < raw_len) {
                    if (!live) {
#ifdef RAGEL_FORM_NEON
                        while (raw_len - i >= 16) {
                            uint8x16_t v = vld1q_u8(raw + i);
                            uint8x16_t lo = vqtbl1q_u8(v_stop_lo, vandq_u8(v, v_0f));
                            uint8x16_t hi = vqtbl1q_u8(v_stop_hi, vshrq_n_u8(v, 4));
                            uint8x16_t hit = vtstq_u8(lo, hi);
                            if (stop_has_high) {
                                hit = vorrq_u8(hit, vcgeq_u8(v, v_80));
                            }
                            uint8x8_t nib = vshrn_n_u16(vreinterpretq_u16_u8(hit), 4);
                            uint64_t m = vget_lane_u64(vreinterpret_u64_u8(nib), 0);
                            if (m == 0) {
                                i += 16;
                                continue;
                            }
                            i += (int32_t)(__builtin_ctzll(m) >> 2);
                            break;
                        }
#elif defined(RAGEL_FORM_AVX2)
                        while (raw_len - i >= 32) {
                            __m256i v = _mm256_loadu_si256((const __m256i *)(const void *)(raw + i));
                            __m256i lo = _mm256_shuffle_epi8(v_stop_lo, _mm256_and_si256(v, v_0f));
                            __m256i hi_nib = _mm256_and_si256(_mm256_srli_epi16(v, 4), v_0f);
                            __m256i hi = _mm256_shuffle_epi8(v_stop_hi, hi_nib);
                            __m256i eq0 = _mm256_cmpeq_epi8(_mm256_and_si256(lo, hi), v_zero);
                            uint32_t m = ~(uint32_t)_mm256_movemask_epi8(eq0);
                            if (stop_has_high) {
                                m |= (uint32_t)_mm256_movemask_epi8(v);
                            }
                            if (m == 0) {
                                i += 32;
                                continue;
                            }
                            i += __builtin_ctz(m);
                            break;
                        }
#endif
                        if (i >= raw_len) break;
                    }

                    uint64_t op = val_tab[raw[i]];
                    if (live || (op & RAGEL_FORM_ACT_MASK) != 0) {
                        if (op & RAGEL_FORM_ACT_END) break;
                        if (!live && (op & RAGEL_FORM_ACT_WORD) != 0 && p->has_triples && raw_len - i >= 3) {
                            uint8_t b = raw[i + 1], d = raw[i + 2];
                            uint64_t grp = op | val_tab[b] | val_tab[d];
                            if ((grp & (RAGEL_FORM_ACT_MASK & ~RAGEL_FORM_ACT_WORD)) == 0) {
                                uint32_t tidx = ((uint32_t)p->frag_alpha[b] << 4) | p->frag_alpha[d];
                                const ragel_c_form_triple *st = &p->triple_results[p->triple_index[tidx]];
                                asgn.val_tokens |= st->emitted;
                                asgn.ac = st->next;
                                asgn.deferred = st->pending;
                                live = (st->next != 0 || st->pending != 0);
                                flags |= (uint32_t)grp;
                                i += 3;
                                continue;
                            }
                        }
                        if (op & RAGEL_FORM_ACT_PADDING) {
                            form_note_padding(&edge, &asgn, i, (uint16_t)(flags >> 16));
                        }
                        if (live || (op & RAGEL_FORM_ACT_WORD) != 0) {
                            asgn.val_tokens |= form_frag_step(p, &asgn, raw[i]);
                            live = (asgn.ac != 0 || asgn.deferred != 0);
                        }
                        if (op & RAGEL_FORM_ACT_PLUS) {
                            ev_flags |= RAGEL_FORM_EV_VAL_PLUS;
                            if (first_plus < 0) first_plus = i;
                            else if (second_plus == 0) second_plus = i;
                        }
                    }
                    flags |= (uint32_t)op;
                    i++;
                }
            }

            asgn.val_tags = (uint16_t)(flags >> 16);
            if (has_assign && i < raw_len) {
                asgn.val_tokens |= asgn.deferred;
            }
            int32_t vlen = i - first;
            if (vlen == 0 || (vlen == 1 && raw[first] == '=')) {
                ev_flags |= RAGEL_FORM_EV_PADDING_ONLY;
            }
        }

        if (first_plus >= 0) ev_flags |= RAGEL_FORM_EV_PLUS;
        const int32_t pair_end = i;

        if (padded && i == raw_len && edge.hi != 0 && edge.hi == pair_end) {
            edge.trailing = edge.hi - edge.lo;
            edge.tags |= asgn.key_tags | asgn.val_tags;
            edge.end_tokens = asgn.key_tokens | asgn.val_tokens;
            asgn = edge.saved;
            if (eq_pos < 0) {
                form_finish_key(p, &asgn, edge.lo - pair_start - edge.leading, 0);
            }
        }

        int32_t next_pos = (i < raw_len) ? (i + 1) : i;

        ragel_c_form_ev *ev = &ev_out[emitted++];
        ev->start = pair_start;
        ev->equal = eq_pos;
        ev->end = pair_end;
        ev->next_pos = next_pos;
        ev->first_plus = first_plus;
        ev->second_plus = second_plus;
        ev->name_shape = shape;
        ev->name_first_shape = first_shape;
        ev->name_first = name_first;
        ev->key_hash = has_assign ? asgn.key_hash : 0u;
        ev->mapped_hash = has_assign ? asgn.mapped_hash : 0u;
        ev->key_class = has_assign ? asgn.key_class : 0u;
        ev->key_tokens = has_assign ? asgn.key_tokens : 0u;
        ev->value_tokens = has_assign ? asgn.val_tokens : 0u;
        ev->edge_end_tokens = padded ? edge.end_tokens : 0u;
        ev->edge_leading = padded ? edge.leading : 0;
        ev->edge_trailing = padded ? edge.trailing : 0;
        ev->value_flags = (uint16_t)flags;
        ev->key_tags = has_assign ? asgn.key_tags : 0u;
        ev->value_tags = has_assign ? asgn.val_tags : 0u;
        ev->edge_tags = padded ? edge.tags : 0u;
        ev->flags = ev_flags;
        ev->idx_bytes = idx.bytes;
        ev->idx_joins = idx.joins;
        ev->idx_slot = idx_slot;

        pos = next_pos;
    }

    return emitted;
}
