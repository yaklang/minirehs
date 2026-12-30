#include "wide_fast.h"
#include <stdlib.h>
#include <string.h>

#define RAGEL_EXPR_MAX ((int64_t)0x7fffffffffffffffLL)

ragel_c_wide_plan *ragel_wide_plan_new(void) {
    return (ragel_c_wide_plan *)calloc(1, sizeof(ragel_c_wide_plan));
}

void ragel_wide_plan_free(ragel_c_wide_plan *p) {
    if (!p) return;
    free(p->j_next);
    free(p->j_hits);
    free(p->w_out);
    free(p->forms_flat);
    free(p->forms_self);
    free(p);
}

int ragel_wide_plan_set_tables(
    ragel_c_wide_plan *p,
    const uint16_t *j_next, size_t j_next_len,
    const uint64_t *j_hits, size_t j_hits_len,
    const uint8_t *w_out, size_t w_out_len,
    const uint16_t *forms_flat, size_t forms_flat_len,
    const uint64_t *forms_self, size_t forms_self_len,
    uint64_t forms_magic
) {
    if (!p) return -1;
    if (j_next && j_next_len > 0) {
        p->j_next = (uint16_t *)malloc(j_next_len * sizeof(uint16_t));
        if (!p->j_next) return -1;
        memcpy(p->j_next, j_next, j_next_len * sizeof(uint16_t));
    }
    if (j_hits && j_hits_len > 0) {
        p->j_hits = (uint64_t *)malloc(j_hits_len * sizeof(uint64_t));
        if (!p->j_hits) return -1;
        memcpy(p->j_hits, j_hits, j_hits_len * sizeof(uint64_t));
    }
    if (w_out && w_out_len > 0) {
        p->w_out = (uint8_t *)malloc(w_out_len * sizeof(uint8_t));
        if (!p->w_out) return -1;
        memcpy(p->w_out, w_out, w_out_len * sizeof(uint8_t));
    }
    if (forms_flat && forms_flat_len > 0) {
        p->forms_flat = (uint16_t *)malloc(forms_flat_len * sizeof(uint16_t));
        if (!p->forms_flat) return -1;
        memcpy(p->forms_flat, forms_flat, forms_flat_len * sizeof(uint16_t));
    }
    if (forms_self && forms_self_len > 0) {
        p->forms_self = (uint64_t *)malloc(forms_self_len * 2 * sizeof(uint64_t));
        if (!p->forms_self) return -1;
        memcpy(p->forms_self, forms_self, forms_self_len * 2 * sizeof(uint64_t));
        p->forms_self_len = (uint32_t)forms_self_len;
    }
    p->forms_magic = forms_magic;
    return 0;
}

static inline int c_is_alpha_ascii(uint8_t b) {
    uint8_t lo = b | 32u;
    return lo >= 'a' && lo <= 'z';
}

static inline void c_shape_step(
    const ragel_c_wide_plan *p,
    const ragel_c_wide_op *op,
    uint8_t b,
    uint8_t *last_kind_io,
    uint32_t *atoms_io,
    uint32_t *bounds_io
) {
    uint8_t lk = *last_kind_io;
    if (b < 128) {
        uint8_t k = op->morph_kind;
        *bounds_io |= op->morph_bound;
        if (lk == 0 || k != lk || (!(op->flags & RAGEL_WOP_IDENT) && k != p->morph_ws)) {
            (*atoms_io)++;
        }
        if (lk != 0 && k != lk) {
            *bounds_io |= RAGEL_MORPH_BOUND_TYPE_CHANGE;
        }
        if (k == p->morph_ws && lk == k) {
            *bounds_io |= RAGEL_MORPH_BOUND_WS_RUN;
        }
        if (k == p->morph_alpha && lk == p->morph_digit) {
            *bounds_io |= RAGEL_MORPH_BOUND_NUM_IDENT;
        }
        *last_kind_io = k;
    } else {
        if (lk != 255) {
            (*atoms_io)++;
            if (lk != 0) *bounds_io |= RAGEL_MORPH_BOUND_TYPE_CHANGE;
        }
        *last_kind_io = 255;
    }
}

static inline void win_consider(ragel_c_wide_state *st, uint32_t end) {
    uint64_t w = st->win_prev + st->win_cur;
    if (st->win_end == 0 || (w >> 56) > (st->win_best >> 56)) {
        st->win_best = w;
        st->win_end = (int32_t)end;
    }
}

static inline void win_advance_zeros(ragel_c_wide_state *st, uint32_t start_bytes, uint32_t end_bytes) {
    for (uint32_t k = start_bytes | 31u; k < end_bytes; k += 32u) {
        if (k >= 63u) {
            win_consider(st, k + 1u);
        }
        st->win_prev = st->win_cur;
        st->win_cur = 0;
    }
}

static inline uint8_t forms_is_self_loop(const ragel_c_wide_plan *p, uint16_t fs) {
    if (!p->forms_self || p->forms_self_len == 0) return 0;
    uint32_t id = (uint32_t)(((uint64_t)fs * p->forms_magic) >> 32);
    if (id >= p->forms_self_len) return 0;
    uint64_t s0 = p->forms_self[id * 2];
    uint64_t s1 = p->forms_self[id * 2 + 1];
    return ((p->fast_mask0 & ~s0) | (p->fast_mask1 & ~s1)) == 0;
}

__attribute__((noinline))
static void c_accept(
    const ragel_c_wide_plan *p,
    ragel_c_wide_state *st,
    uint64_t mask,
    uint32_t cur_bytes
) {
    if (!st->islands) {
        mask &= ~st->v_words;
    }
    st->v_words |= mask;
    uint64_t m = mask;
    while (m) {
        int k = __builtin_ctzll(m);
        st->v_classes |= p->lex_classes[k];
        if (st->islands && st->have_ident && st->cand_valid &&
            (int32_t)(cur_bytes - (uint32_t)p->lex_size[k]) == st->ident_start &&
            (p->lex_modes[RAGEL_WORD_BOUNDARY] & (1ULL << k)) != 0) {
            st->cand_word = (uint8_t)(k + 1);
            st->cand_dirty = 1;
        }
        m &= m - 1;
    }
}

static inline uint64_t c_match_outputs(
    const ragel_c_wide_plan *p,
    ragel_c_wide_state *st,
    uint64_t *prev_ident_io,
    uint32_t i,
    uint8_t ident,
    uint64_t seen,
    uint64_t hits
) {
    hits &= ~seen;
    uint64_t suf = hits & p->lex_modes[RAGEL_WORD_SUFFIX];
    uint64_t direct = hits & p->lex_modes[RAGEL_WORD_CONTAINS];
    uint64_t q = hits & ~(suf | direct);
    uint64_t pi = *prev_ident_io;
    while (q) {
        int k = __builtin_ctzll(q);
        uint64_t bit = 1ULL << k;
        uint32_t width = (uint32_t)p->lex_size[k];
        if (p->lex_modes[RAGEL_WORD_BOUNDARY] & bit) {
            if ((pi & (1ULL << (width - 1))) == 0) {
                st->right |= bit;
            }
        } else if (i + 1u == width) {
            if (p->lex_modes[RAGEL_WORD_EXACT] & bit) {
                suf |= bit;
            } else {
                direct |= bit;
            }
        }
        q &= q - 1;
    }
    st->suffix = suf;
    *prev_ident_io = (pi << 1) | (ident ? 1ULL : 0ULL);
    return direct;
}

__attribute__((noinline))
static void c_long_raw_match(
    const ragel_c_wide_plan *p,
    ragel_c_wide_state *st,
    uint16_t state,
    uint32_t k_off,
    uint32_t run_start_bytes,
    uint64_t start_hist,
    uint64_t *prior_out,
    int *last_output_out
) {
    *prior_out = st->v_words;
    *last_output_out = (int)k_off;
    uint64_t pi = (k_off >= 64u) ? ~0ULL : ~(~start_hist << k_off);
    st->right = 0;
    uint64_t seen = st->islands ? 0ULL : st->v_words;
    uint64_t hits = p->j_hits[state >> (p->j_shift & 15u)];
    uint64_t direct = c_match_outputs(p, st, &pi, run_start_bytes + k_off, 1, seen, hits);
    if (direct != 0) {
        c_accept(p, st, direct, run_start_bytes + k_off + 1u);
    }
}

__attribute__((noinline))
static void c_step_ac_hit(
    const ragel_c_wide_plan *p,
    ragel_c_wide_state *st,
    uint16_t ns,
    uint8_t ident,
    uint64_t *prev_ident_io,
    uint32_t *v_bytes_io
) {
    uint32_t vb = *v_bytes_io;
    uint64_t seen = st->islands ? 0ULL : st->v_words;
    uint64_t direct = c_match_outputs(p, st, prev_ident_io, vb, ident, seen, p->j_hits[ns >> (p->j_shift & 15u)]);
    vb++;
    *v_bytes_io = vb;
    if (direct != 0) {
        c_accept(p, st, direct, vb);
    }
}

static inline void c_step_ac_single(
    const ragel_c_wide_plan *p,
    ragel_c_wide_state *st,
    uint8_t alpha,
    uint8_t ident,
    uint16_t *state_io,
    uint64_t *prev_ident_io,
    uint32_t *v_bytes_io
) {
    uint16_t q = p->j_next[(uint32_t)(*state_io) + (uint32_t)alpha];
    uint16_t ns = q & 32767u;
    *state_io = ns;
    if (__builtin_expect(q >= 32768u, 0)) {
        c_step_ac_hit(p, st, ns, ident, prev_ident_io, v_bytes_io);
    } else {
        st->suffix = 0;
        *prev_ident_io = (*prev_ident_io << 1) | (ident ? 1ULL : 0ULL);
        *v_bytes_io += 1u;
    }
}

static inline void c_end_identifier(ragel_c_wide_state *st, uint32_t cur_bytes, int32_t raw_end) {
    st->have_ident = 0;
    if (!st->cand_valid) return;
    st->cand_raw_start = st->ident_raw;
    st->cand_raw_end = raw_end;
    st->cand_start = st->ident_start;
    st->cand_end = (int32_t)cur_bytes;
    st->cand_dirty = 1;
    if (!st->expr_unsub) {
        st->expr_val_kind = RAGEL_GRAMMAR_IDENT;
        st->expr_val_num = 0;
        st->expr_val_den = 0;
        st->expr_val_raw_start = st->ident_raw;
        st->expr_val_raw_end = raw_end;
        st->expr_val_start = st->ident_start;
        st->expr_val_end = (int32_t)cur_bytes;
        st->expr_val_gaps = 0;
        st->expr_gap = 0;
        st->expr_val_dirty = 1;
    }
}

static inline int c_no_two_byte_token(const ragel_c_wide_plan *p, uint8_t b, uint8_t next_b, uint8_t prev_last) {
    if (p->has_line_open && b == p->line_open[0] && next_b == p->line_open[1] &&
        (p->except_before_line == 0 || prev_last != p->except_before_line)) {
        return 0;
    }
    if (p->has_block_open && b == p->block_open[0] && next_b == p->block_open[1]) {
        return 0;
    }
    const ragel_c_wide_op *op = &p->ops[b];
    if ((op->flags2 & RAGEL_WOP2_NUM_POINT) && (p->ops[next_b].flags2 & RAGEL_WOP2_NUM_DIGIT)) {
        return 0;
    }
    if (op->tail_row != 0) {
        uint64_t word = p->tail_bits[op->tail_row - 1][next_b >> 6];
        if ((word & (1ULL << (next_b & 63))) != 0) {
            return 0;
        }
    }
    return 1;
}

// Ultra-tight, zero-spill fastIdent runner for longRawDelayed.
__attribute__((noinline))
static int c_delayed_fast_ident_loop(
    const ragel_c_wide_plan * restrict p,
    const uint8_t * restrict src,
    int n,
    int cap,
    intptr_t * restrict hist,
    ragel_c_wide_state * restrict st,
    uint16_t * restrict state_io,
    uint16_t * restrict fs_io,
    uint32_t * restrict prev_io,
    uint32_t * restrict base_io,
    uint8_t  * restrict match_io,
    uint8_t  * restrict tags_io,
    uint8_t  * restrict kind_io,
    uint32_t * restrict atoms_io,
    uint32_t * restrict bd_io,
    int run_start,
    uint32_t start_bytes,
    uint64_t start_hist,
    uint64_t * restrict prior_io,
    int * restrict last_output_io,
    uint32_t atom0
) {
    const ragel_c_fast_op * restrict fops = p->fast_ops;
    const uint8_t * restrict is_fi = p->fast_ident;
    const uint16_t * restrict j_next = p->j_next;
    const uint8_t * restrict w_out = p->w_out;
    const uint16_t * restrict forms_flat = p->forms_flat;

    uint16_t state = *state_io;
    uint16_t step_fs = *fs_io;
    uint8_t keep_fs = 0;
    if (step_fs != 0 && forms_is_self_loop(p, step_fs)) {
        keep_fs = 1;
        step_fs = 0;
    }
    uint32_t prev = *prev_io;
    uint32_t base = *base_io;
    uint8_t match = *match_io;
    uint8_t run_tags = *tags_io;
    uint32_t atoms = *atoms_io;
    uint32_t prev_hi = (uint32_t)(*kind_io - 1);
    uint32_t num_ident = 0;

    uint8_t b = src[n];
    if (step_fs == 0) {
        for (;;) {
            ragel_c_fast_op fo = fops[b];
            hist[b]++;
            match |= w_out[base + fo.code];
            run_tags |= fo.tags;
            base = prev + fo.row;
            prev = fo.s2;
            uint32_t hi = (uint32_t)(b >> 6);
            atoms += hi ^ prev_hi;
            num_ident |= (~prev_hi) & hi;
            prev_hi = hi;
            uint16_t q = j_next[(uint32_t)state + (uint32_t)fo.alpha];
            state = q & 32767u;
            if (__builtin_expect(q >= 32768u, 0)) {
                c_long_raw_match(p, st, state, (uint32_t)(n - run_start), start_bytes, start_hist, prior_io, last_output_io);
            }
            n++;
            if (n == cap) break;
            b = src[n];
            if (!is_fi[b]) break;
        }
    } else {
        for (;;) {
            ragel_c_fast_op fo = fops[b];
            hist[b]++;
            match |= w_out[base + fo.code];
            run_tags |= fo.tags;
            base = prev + fo.row;
            prev = fo.s2;
            step_fs = forms_flat[(uint32_t)step_fs + (uint32_t)fo.forms_alpha];
            uint32_t hi = (uint32_t)(b >> 6);
            atoms += hi ^ prev_hi;
            num_ident |= (~prev_hi) & hi;
            prev_hi = hi;
            uint16_t q = j_next[(uint32_t)state + (uint32_t)fo.alpha];
            state = q & 32767u;
            if (__builtin_expect(q >= 32768u, 0)) {
                c_long_raw_match(p, st, state, (uint32_t)(n - run_start), start_bytes, start_hist, prior_io, last_output_io);
            }
            n++;
            if (n == cap) break;
            b = src[n];
            if (!is_fi[b]) break;
        }
        if (!keep_fs) *fs_io = step_fs;
    }

    *state_io = state;
    *prev_io = prev;
    *base_io = base;
    *match_io = match;
    *tags_io = run_tags;
    *kind_io = (uint8_t)(1 + prev_hi);
    *atoms_io = atoms;
    if (atoms > atom0) *bd_io |= RAGEL_MORPH_BOUND_TYPE_CHANGE;
    if (num_ident != 0) *bd_io |= RAGEL_MORPH_BOUND_NUM_IDENT;
    return n;
}

int ragel_wide_delayed_run(
    const ragel_c_wide_plan * restrict p,
    const uint8_t * restrict src,
    int cap,
    intptr_t * restrict hist,
    ragel_c_wide_state * restrict st
) {
    const ragel_c_wide_op * restrict ops = p->ops;
    const ragel_c_fast_op * restrict fops = p->fast_ops;
    const uint16_t * restrict j_next = p->j_next;
    const uint8_t * restrict w_out = p->w_out;
    const uint16_t * restrict forms_flat = p->forms_flat;
    const uint64_t * restrict win_table = p->win_table;
    const uint8_t do_syntax = p->do_syntax;
    const uint8_t check_utf8 = p->check_utf8;
    const uint8_t esc_char = p->esc_char;

    uint16_t state = st->state;
    uint16_t fs = st->fs;
    uint32_t prev = st->prev;
    uint32_t base = st->base;
    uint8_t  at = st->at;
    uint8_t  first = st->first;
    uint8_t  match = st->match;
    uint8_t  follow = st->follow;
    uint8_t  tags = st->tags;
    uint8_t  whole = st->whole;
    uint8_t  last_kind = st->last_kind;
    uint8_t  last = st->last;
    uint8_t  st_prev = st->st_previous;
    uint8_t  utf8 = st->utf8;
    uint32_t v_bytes = st->v_bytes;
    uint32_t v_atoms = st->v_atoms;
    uint32_t v_bounds = st->v_boundaries;
    uint32_t v_trimmed = st->v_trimmed;
    uint32_t st_leading = st->st_leading;
    uint64_t prev_ident = st->prev_ident;

    int n = 0;

    while (n < cap) {
        if (st->expr_top_nonzero || st->expr_pending || st->num_active || st->st_pending || st->infix) {
            break;
        }
        uint8_t b = src[n];

        // 0. Contiguous non-ASCII (>=128) run
        if (b >= 128 && p->fast_non_ascii && !st->escape) {
            int can_fast = (state == 0 || j_next[(uint32_t)state + (uint32_t)fops[b].alpha] == 0);
            if (can_fast && fs != 0) {
                if (!forms_flat || forms_flat[(uint32_t)fs + (uint32_t)fops[b].forms_alpha] != 0) {
                    can_fast = 0;
                }
            }
            if (can_fast) {
                state = 0;
                fs = 0;
                st->right = 0;
                if (at != 0) {
                    first = 0; at = 0; prev = 0; base = 0;
                }
                whole = 0;
                if (last_kind != 255) {
                    v_atoms++;
                    if (v_bytes > 0) v_bounds |= RAGEL_MORPH_BOUND_TYPE_CHANGE;
                    last_kind = 255;
                }
                if (st->quote == 0 && !st->line_comment && !st->block_comment) {
                    st->maybe_line = 0;
                    if (!st->have_ident && st->active_struct) {
                        if (st->islands) {
                            st->cand_raw_start = st->cand_raw_end = st->cand_start = st->cand_end = 0;
                            st->cand_word = 0;
                            st->cand_gaps = 0;
                            st->cand_valid = 1;
                            st->cand_dirty = 1;
                        }
                        st->ident_start = (int32_t)v_bytes;
                        st->ident_raw = st->pos_base + n;
                        st->have_ident = 1;
                    }
                }
                int run_start = n;
                uint32_t start_bytes = v_bytes;
                uint8_t prev_before = last;
                if (!check_utf8 || utf8 == 12) {
                    do {
                        hist[b]++;
                        n++;
                        if (n == cap) break;
                        b = src[n];
                    } while (b >= 128);
                } else {
                    const uint8_t *uc = p->utf8_class;
                    const uint8_t *ut = p->utf8_trans;
                    do {
                        hist[b]++;
                        if (utf8 != 12) {
                            utf8 = ut[utf8 + uc[b]];
                        }
                        n++;
                        if (n == cap) break;
                        b = src[n];
                    } while (b >= 128);
                }
                uint32_t run_len = (uint32_t)(n - run_start);
                v_bytes = start_bytes + run_len;
                v_trimmed = v_bytes - st_leading;
                if (do_syntax) {
                    win_advance_zeros(st, start_bytes, v_bytes);
                }
                if ((st->v_words & p->t_interior) != 0) st->prior_marker = 1;
                if (st->block_comment) st->block_tail = 0;
                st->suffix = 0;
                prev_ident = (run_len >= 64) ? ~0ULL : ~(~prev_ident << run_len);
                st_prev = (run_len == 1) ? prev_before : src[n - 2];
                last = src[n - 1];
                continue;
            }
        }

        const ragel_c_wide_op *op = &ops[b];

        // 1a. Plain decimal integer run (0-9+ terminated before cap by non-point/non-exp/non-hex)
        if (st->quote == 0 && !st->have_ident && !st->expr_unsub && !st->line_comment && !st->block_comment &&
            (utf8 == 0 || utf8 == 12) && !st->escape && (fs == 0 || forms_flat != NULL) &&
            (op->flags & RAGEL_WOP_FAST_IDENT) && b >= '0' && b <= '9') {
            int m = n + 1;
            while (m < cap && src[m] >= '0' && src[m] <= '9') m++;
            if (m < cap) {
                uint8_t term = src[m];
                uint8_t tf2 = ops[term].flags2;
                int simple_int = ((tf2 & (RAGEL_WOP2_NUM_POINT | RAGEL_WOP2_NUM_EXP)) == 0);
                if (simple_int && (m - n == 1) && b == '0' && (tf2 & RAGEL_WOP2_NUM_HEX)) {
                    simple_int = 0;
                }
                if (simple_int) {
                    st->right = 0;
                    st->maybe_line = 0;
                    int run_start = n;
                    uint32_t start_bytes = v_bytes;
                    uint64_t start_hist = prev_ident;
                    uint64_t prior = st->v_words;
                    int last_output = -1;
                    uint8_t prev_before = last;
                    uint8_t kind = last_kind;
                    uint32_t atoms = 0;
                    uint32_t bd = 0;
                    uint8_t run_tags = 0;
                    int64_t val = 0;
                    int wide = 0;

                    for (; n < m; n++) {
                        uint8_t db = src[n];
                        ragel_c_fast_op fo = fops[db];
                        hist[db]++;
                        uint8_t hit = w_out[base + fo.code];
                        match |= hit;
                        run_tags |= fo.tags;
                        if (at < 3) {
                            at++;
                            if (at == 3) first = hit;
                        }
                        base = prev + fo.row;
                        prev = fo.s2;
                        if (fs != 0) {
                            fs = forms_flat[(uint32_t)fs + (uint32_t)fo.forms_alpha];
                        }
                        c_shape_step(p, &ops[db], db, &kind, &atoms, &bd);
                        uint16_t q = j_next[(uint32_t)state + (uint32_t)fo.alpha];
                        state = q & 32767u;
                        if (__builtin_expect(q >= 32768u, 0)) {
                            c_long_raw_match(p, st, state, (uint32_t)(n - run_start), start_bytes, start_hist, &prior, &last_output);
                        }
                        if (!wide) {
                            int64_t dig = (int64_t)(db - '0');
                            if (val > (RAGEL_EXPR_MAX - dig) / 10) {
                                wide = 1;
                            } else {
                                val = val * 10 + dig;
                            }
                        }
                    }
                    uint32_t run_len = (uint32_t)(m - run_start);
                    tags |= run_tags;
                    prev_ident = (run_len >= 64) ? ~0ULL : ~(~start_hist << run_len);
                    if (last_output != (int)run_len - 1) {
                        prior = st->v_words;
                        st->right = 0;
                        st->suffix = 0;
                    }
                    if ((prior & p->t_interior) != 0) st->prior_marker = 1;
                    last_kind = kind;
                    st_prev = (run_len == 1) ? prev_before : src[m - 2];
                    last = src[m - 1];
                    v_bytes = start_bytes + run_len;
                    v_atoms += atoms;
                    v_bounds |= bd;
                    v_trimmed = v_bytes - st_leading;
                    if (do_syntax) {
                        win_advance_zeros(st, start_bytes, v_bytes);
                    }
                    // Commit completed integer into expr summary & operand (expr_top == 0)
                    st->cand_valid = 0;
                    st->cand_dirty = 1;
                    st->expr_numbers++;
                    if (run_len > st->expr_max_width) st->expr_max_width = run_len;
                    st->expr_val_kind = RAGEL_GRAMMAR_NUMBER;
                    st->expr_val_num = wide ? 0 : val;
                    st->expr_val_den = wide ? 0 : 1;
                    st->expr_val_raw_start = st->pos_base + run_start;
                    st->expr_val_raw_end = st->pos_base + m;
                    st->expr_val_start = (int32_t)start_bytes;
                    st->expr_val_end = (int32_t)v_bytes;
                    st->expr_val_gaps = 0;
                    st->expr_gap = 0;
                    st->expr_val_dirty = 1;
                    continue;
                }
            }
            break;
        }

        // 1. Contiguous [A-Za-z0-9] fastIdent run
        if ((op->flags & RAGEL_WOP_FAST_IDENT) && !st->line_comment && !st->block_comment &&
            (utf8 == 0 || utf8 == 12) && !st->escape &&
            (st->quote != 0 || st->have_ident || b < '0' || b > '9' || st->expr_unsub) &&
            (fs == 0 || forms_flat != NULL)) {
            st->right = 0;
            if (st->quote == 0) {
                if (!st->have_ident && st->active_struct) {
                    if (st->islands) {
                        st->cand_raw_start = st->cand_raw_end = st->cand_start = st->cand_end = 0;
                        st->cand_word = 0;
                        st->cand_gaps = 0;
                        st->cand_valid = (b < '0' || b > '9') ? 1 : 0;
                        st->cand_dirty = 1;
                    }
                    st->ident_start = (int32_t)v_bytes;
                    st->ident_raw = st->pos_base + n;
                    st->have_ident = 1;
                }
                st->maybe_line = 0;
            }
            int run_start = n;
            uint32_t start_bytes = v_bytes;
            uint64_t start_hist = prev_ident;
            uint64_t prior = st->v_words;
            int last_output = -1;
            uint8_t prev_before = last;
            uint8_t kind = last_kind;
            uint32_t atoms = 0, atom0 = 0;
            uint32_t bd = 0;
            uint8_t run_tags = 0;

            int peeled = 0;
            for (; !peeled || at < 3; ) {
                peeled = 1;
                ragel_c_fast_op fo = fops[b];
                hist[b]++;
                uint8_t hit = w_out[base + fo.code];
                match |= hit;
                run_tags |= fo.tags;
                if (at < 3) {
                    at++;
                    if (at == 3) first = hit;
                }
                base = prev + fo.row;
                prev = fo.s2;
                if (fs != 0) {
                    fs = forms_flat[(uint32_t)fs + (uint32_t)fo.forms_alpha];
                }
                c_shape_step(p, op, b, &kind, &atoms, &bd);
                atom0 = atoms;
                uint16_t q = j_next[(uint32_t)state + (uint32_t)fo.alpha];
                state = q & 32767u;
                if (__builtin_expect(q >= 32768u, 0)) {
                    c_long_raw_match(p, st, state, (uint32_t)(n - run_start), start_bytes, start_hist, &prior, &last_output);
                }
                n++;
                if (n == cap) break;
                b = src[n];
                op = &ops[b];
                if (!p->fast_ident[b]) break;
            }

            if (n < cap && p->fast_ident[b]) {
                n = c_delayed_fast_ident_loop(
                    p, src, n, cap, hist, st,
                    &state, &fs, &prev, &base, &match, &run_tags,
                    &kind, &atoms, &bd,
                    run_start, start_bytes, start_hist, &prior, &last_output, atom0
                );
            }

            uint32_t run_len = (uint32_t)(n - run_start);
            tags |= run_tags;
            prev_ident = (run_len >= 64) ? ~0ULL : ~(~start_hist << run_len);
            if (last_output != (int)run_len - 1) {
                prior = st->v_words;
                st->right = 0;
                st->suffix = 0;
            }
            if ((prior & p->t_interior) != 0) st->prior_marker = 1;
            last_kind = kind;
            st_prev = (run_len == 1) ? prev_before : src[n - 2];
            last = src[n - 1];
            v_bytes = start_bytes + run_len;
            v_atoms += atoms;
            v_bounds |= bd;
            v_trimmed = v_bytes - st_leading;
            if (do_syntax) {
                win_advance_zeros(st, start_bytes, v_bytes);
            }
            continue;
        }

        // 2. Quoted-string loop (interior chars, escapes, AC matches, AND quote close)
        uint8_t qchar = st->quote;
        if (qchar != 0 && !st->line_comment && !st->block_comment &&
            (utf8 == 0 || utf8 == 12) && b < 128 && (fs == 0 || forms_flat != NULL)) {
            int run_start = n;
            uint32_t cur_bytes = v_bytes;
            uint8_t prev_before = last;
            uint8_t kind = last_kind;
            uint32_t atoms = 0, bd = 0;
            uint8_t closed = 0;
            for (;;) {
                ragel_c_fast_op fo = fops[b];
                hist[b]++;
                if (fo.code != 0) {
                    uint8_t hit = w_out[base + fo.code];
                    match |= hit;
                    tags |= fo.tags;
                    if (at < 3) {
                        at++;
                        if (at == 3) first = hit;
                    }
                    base = prev + fo.row;
                    prev = fo.s2;
                } else {
                    if (op->flags & RAGEL_WOP_FOLLOW) follow |= first;
                    whole = 0;
                    first = 0; at = 0; prev = 0; base = 0;
                }
                if (fs != 0) {
                    fs = forms_flat[(uint32_t)fs + (uint32_t)fo.forms_alpha];
                }
                if (__builtin_expect(st->right != 0, 0)) {
                    if (!(op->flags & RAGEL_WOP_IDENT)) {
                        c_accept(p, st, st->right, cur_bytes);
                    }
                    st->right = 0;
                }
                c_shape_step(p, op, b, &kind, &atoms, &bd);
                if (do_syntax) {
                    st->win_cur += win_table[b];
                    if ((cur_bytes & 31u) == 31u) {
                        if (cur_bytes >= 63u) win_consider(st, cur_bytes + 1u);
                        st->win_prev = st->win_cur;
                        st->win_cur = 0;
                    }
                }
                if (!(op->flags & RAGEL_WOP_TRIM)) {
                    v_trimmed = cur_bytes + 1u - st_leading;
                } else if (v_trimmed == 0) {
                    st_leading++;
                }
                int8_t pc = op->paren;
                if (pc != 0) {
                    if (pc > 0) {
                        st->dirty_parens = 1;
                        uint32_t lv = ++st->levels[pc - 1];
                        if (lv > st->v_depth) st->v_depth = lv;
                    } else if (st->levels[-pc - 1] != 0) {
                        st->levels[-pc - 1]--;
                    }
                }
                if ((st->v_words & p->t_interior) != 0) st->prior_marker = 1;

                if (st->escape) {
                    st->escape = 0;
                } else if (esc_char != 0 && b == esc_char) {
                    st->escape = 1;
                } else if (b == qchar) {
                    st->quote = 0;
                    closed = 1;
                    if (!st->expr_unsub && st->expr_quote_end != 0) {
                        st->expr_val_kind = RAGEL_GRAMMAR_QUOTED;
                        st->expr_val_num = 0;
                        st->expr_val_den = 0;
                        st->expr_val_raw_start = st->expr_quote_raw_start;
                        st->expr_val_raw_end = st->pos_base + n + 1;
                        st->expr_val_start = st->expr_quote_start;
                        st->expr_val_end = (int32_t)(cur_bytes + 1u);
                        st->expr_val_gaps = 0;
                        st->expr_gap = 0;
                        st->expr_val_dirty = 1;
                        st->expr_quote_raw_start = st->expr_quote_raw_end = st->expr_quote_start = st->expr_quote_end = 0;
                        st->expr_quote_dirty = 1;
                    }
                }

                c_step_ac_single(p, st, fo.alpha, (op->flags & RAGEL_WOP_IDENT) ? 1 : 0, &state, &prev_ident, &cur_bytes);
                n++;
                if (closed || n == cap) break;
                b = src[n];
                if (b >= 128) break;
                op = &ops[b];
                if (!st->escape && p->fast_ident[b] && n + 1 < cap && p->fast_ident[src[n + 1]]) {
                    break;
                }
            }
            uint32_t run_len = (uint32_t)(n - run_start);
            v_bytes = cur_bytes;
            v_atoms += atoms;
            v_bounds |= bd;
            last_kind = kind;
            st_prev = (run_len == 1) ? prev_before : src[n - 2];
            last = src[n - 1];
            continue;
        }

        // 3. Unquoted ASCII single-byte fast paths
        if (st->quote == 0 && !st->line_comment && !st->block_comment &&
            (utf8 == 0 || utf8 == 12) && !st->escape && (fs == 0 || forms_flat != NULL) && b < 128) {
            uint8_t fk = op->lane_kind;
            if (fk == RAGEL_WLANE_ARG) {
                fk = RAGEL_WLANE_PUNCT;
            }
            if (fk == RAGEL_WLANE_SLOW && (op->flags2 & RAGEL_WOP2_LOOKAHEAD_PUNCT) &&
                n + 1 < cap && c_no_two_byte_token(p, b, src[n + 1], last)) {
                fk = RAGEL_WLANE_PUNCT;
            }
            int mode = 0;
            if (fk == RAGEL_WLANE_ALPHA) {
                mode = 1;
            } else if (fk == RAGEL_WLANE_SPACE) {
                mode = 2;
            } else if (fk == RAGEL_WLANE_PUNCT && !op->has_expr_op) {
                mode = 3;
            } else if ((op->flags & RAGEL_WOP_IS_QUOTE) &&
                       (!p->has_line_open || b != p->line_open[0]) &&
                       (!p->has_block_open || b != p->block_open[0])) {
                mode = 4;
            } else if ((op->flags2 & RAGEL_WOP2_FAST_PAREN) &&
                       st->islands && !st->project_groups && !st->group_depth) {
                mode = 5;
            }
            if (mode == 0) break;

            ragel_c_fast_op fo = fops[b];
            hist[b]++;
            if (fo.code != 0) {
                uint8_t hit = w_out[base + fo.code];
                match |= hit;
                tags |= fo.tags;
                if (at < 3) {
                    at++;
                    if (at == 3) first = hit;
                }
                base = prev + fo.row;
                prev = fo.s2;
            } else {
                if (op->flags & RAGEL_WOP_FOLLOW) follow |= first;
                whole = 0;
                first = 0; at = 0; prev = 0; base = 0;
            }
            if (fs != 0) {
                fs = forms_flat[(uint32_t)fs + (uint32_t)fo.forms_alpha];
            }
            if (__builtin_expect(st->right != 0, 0)) {
                if (!(op->flags & RAGEL_WOP_IDENT)) {
                    c_accept(p, st, st->right, v_bytes);
                }
                st->right = 0;
            }
            c_shape_step(p, op, b, &last_kind, &v_atoms, &v_bounds);

            uint8_t prev_b = st_prev;
            st_prev = last;
            if (do_syntax) {
                st->win_cur += win_table[b];
                if ((v_bytes & 31u) == 31u) {
                    if (v_bytes >= 63u) win_consider(st, v_bytes + 1u);
                    st->win_prev = st->win_cur;
                    st->win_cur = 0;
                }
            }
            if (!(op->flags & RAGEL_WOP_TRIM)) {
                v_trimmed = v_bytes + 1u - st_leading;
            } else if (v_trimmed == 0) {
                st_leading++;
            }
            int8_t pc = op->paren;
            if (pc != 0) {
                if (pc > 0) {
                    st->dirty_parens = 1;
                    uint32_t lv = ++st->levels[pc - 1];
                    if (lv > st->v_depth) st->v_depth = lv;
                } else if (st->levels[-pc - 1] != 0) {
                    st->levels[-pc - 1]--;
                }
            }
            if ((st->v_words & p->t_interior) != 0) st->prior_marker = 1;
            st->maybe_line = 0;

            if (mode == 1) {
                if (!st->have_ident && st->active_struct) {
                    if (st->islands) {
                        st->cand_raw_start = st->cand_raw_end = st->cand_start = st->cand_end = 0;
                        st->cand_word = 0;
                        st->cand_gaps = 0;
                        st->cand_valid = 1;
                        st->cand_dirty = 1;
                    }
                    st->ident_start = (int32_t)v_bytes;
                    st->ident_raw = st->pos_base + n;
                    st->have_ident = 1;
                }
            } else if (mode == 2) {
                if (st->active_struct) {
                    if (st->have_ident && (!st->expr_unsub || st->islands)) {
                        c_end_identifier(st, v_bytes, st->pos_base + n);
                    }
                    st->have_ident = 0;
                    if (!st->expr_unsub) {
                        if ((op->expr_gap & p->expr_gaps) == 0) {
                            st->expr_val_kind = 0;
                            st->expr_gap = 0;
                            st->expr_val_dirty = 1;
                        } else {
                            st->expr_gap |= op->expr_gap;
                        }
                    }
                    if (st->islands && st->cand_valid) {
                        if (op->island_gap != 0) {
                            st->cand_gaps |= op->island_gap;
                            st->cand_dirty = 1;
                        } else {
                            st->cand_valid = 0;
                            st->cand_dirty = 1;
                        }
                    }
                }
            } else if (mode == 3) {
                if (st->active_struct) {
                    if (st->have_ident && (!st->expr_unsub || st->islands)) {
                        c_end_identifier(st, v_bytes, st->pos_base + n);
                    }
                    st->have_ident = 0;
                    st->cand_valid = 0;
                    st->cand_dirty = 1;
                    if (!st->expr_unsub) {
                        st->expr_val_kind = 0;
                        st->expr_gap = 0;
                        st->expr_val_dirty = 1;
                    }
                }
            } else if (mode == 4) {
                st->quote = b;
                if (b == p->infix_char && c_is_alpha_ascii(last) &&
                    (!(ops[last].flags2 & RAGEL_WOP2_IS_PREFIX) || c_is_alpha_ascii(prev_b))) {
                    st->infix = 1;
                }
                if (st->active_struct) {
                    if (st->have_ident) {
                        c_end_identifier(st, v_bytes, st->pos_base + n);
                    }
                    if (!st->expr_unsub) {
                        st->expr_quote_raw_start = st->pos_base + n;
                        st->expr_quote_raw_end = st->pos_base + n + 1;
                        st->expr_quote_start = (int32_t)v_bytes;
                        st->expr_quote_end = (int32_t)(v_bytes + 1u);
                        st->expr_quote_dirty = 1;
                    }
                    st->cand_valid = 0;
                    st->cand_dirty = 1;
                    st->have_ident = 0;
                }
            } else {
                if (pc > 0) {
                    st->dirty_parens = 1;
                    st->counts[pc - 1]++;
                    st->v_imbalance++;
                } else if (pc < 0) {
                    if (st->counts[-pc - 1] > 0) {
                        st->counts[-pc - 1]--;
                        st->v_imbalance--;
                    } else {
                        st->v_imbalance++;
                    }
                }
                if (st->active_struct) {
                    if (st->have_ident) {
                        c_end_identifier(st, v_bytes, st->pos_base + n);
                    }
                    if (!st->expr_unsub) {
                        st->expr_val_kind = 0;
                        st->expr_gap = 0;
                        st->expr_val_dirty = 1;
                    }
                    st->cand_valid = 0;
                    st->cand_dirty = 1;
                    st->have_ident = 0;
                }
            }

            c_step_ac_single(p, st, fo.alpha, (op->flags & RAGEL_WOP_IDENT) ? 1 : 0, &state, &prev_ident, &v_bytes);
            last = b;
            n++;
            continue;
        }

        // 4. Line/block comment fast loop
        if ((st->line_comment || st->block_comment) && (utf8 == 0 || utf8 == 12) && b < 128 && (fs == 0 || forms_flat != NULL)) {
            int run_start = n;
            uint32_t cur_bytes = v_bytes;
            uint8_t prev_before = last;
            uint8_t kind = last_kind;
            uint32_t atoms = 0, bd = 0;
            for (;;) {
                ragel_c_fast_op fo = fops[b];
                hist[b]++;
                if (fo.code != 0) {
                    uint8_t hit = w_out[base + fo.code];
                    match |= hit;
                    tags |= fo.tags;
                    if (at < 3) {
                        at++;
                        if (at == 3) first = hit;
                    }
                    base = prev + fo.row;
                    prev = fo.s2;
                } else {
                    if (op->flags & RAGEL_WOP_FOLLOW) follow |= first;
                    whole = 0;
                    first = 0; at = 0; prev = 0; base = 0;
                }
                if (fs != 0) {
                    fs = forms_flat[(uint32_t)fs + (uint32_t)fo.forms_alpha];
                }
                if (__builtin_expect(st->right != 0, 0)) {
                    if (!(op->flags & RAGEL_WOP_IDENT)) {
                        c_accept(p, st, st->right, cur_bytes);
                    }
                    st->right = 0;
                }
                c_shape_step(p, op, b, &kind, &atoms, &bd);
                if (do_syntax) {
                    st->win_cur += win_table[b];
                    if ((cur_bytes & 31u) == 31u) {
                        if (cur_bytes >= 63u) win_consider(st, cur_bytes + 1u);
                        st->win_prev = st->win_cur;
                        st->win_cur = 0;
                    }
                }
                if (!(op->flags & RAGEL_WOP_TRIM)) {
                    v_trimmed = cur_bytes + 1u - st_leading;
                } else if (v_trimmed == 0) {
                    st_leading++;
                }
                int8_t pc = op->paren;
                if (pc != 0) {
                    if (pc > 0) {
                        st->dirty_parens = 1;
                        uint32_t lv = ++st->levels[pc - 1];
                        if (lv > st->v_depth) st->v_depth = lv;
                    } else if (st->levels[-pc - 1] != 0) {
                        st->levels[-pc - 1]--;
                    }
                }
                if ((st->v_words & p->t_interior) != 0) st->prior_marker = 1;

                if (st->line_comment) {
                    if (b == p->line_end) st->line_comment = 0;
                } else {
                    if (st->block_tail && b == p->block_close[1]) {
                        st->block_comment = 0;
                        st->block_tail = 0;
                    } else {
                        st->block_tail = (b == p->block_close[0]) ? 1 : 0;
                    }
                }
                if (!st->expr_unsub) {
                    if ((8u & p->expr_gaps) == 0) {
                        st->expr_val_kind = 0;
                        st->expr_gap = 0;
                        st->expr_val_dirty = 1;
                    } else {
                        st->expr_gap |= 8u;
                    }
                }

                c_step_ac_single(p, st, fo.alpha, (op->flags & RAGEL_WOP_IDENT) ? 1 : 0, &state, &prev_ident, &cur_bytes);
                n++;
                if ((!st->line_comment && !st->block_comment) || n == cap) break;
                b = src[n];
                if (b >= 128) break;
                op = &ops[b];
            }
            uint32_t run_len = (uint32_t)(n - run_start);
            v_bytes = cur_bytes;
            v_atoms += atoms;
            v_bounds |= bd;
            last_kind = kind;
            st_prev = (run_len == 1) ? prev_before : src[n - 2];
            last = src[n - 1];
            continue;
        }

        break;
    }

    st->state = state;
    st->fs = fs;
    st->prev = prev;
    st->base = base;
    st->at = at;
    st->first = first;
    st->match = match;
    st->follow = follow;
    st->tags = tags;
    st->whole = whole;
    st->last_kind = last_kind;
    st->last = last;
    st->st_previous = st_prev;
    st->utf8 = utf8;
    st->v_bytes = v_bytes;
    st->v_atoms = v_atoms;
    st->v_boundaries = v_bounds;
    st->v_trimmed = v_trimmed;
    st->st_leading = st_leading;
    st->prev_ident = prev_ident;
    return n;
}
