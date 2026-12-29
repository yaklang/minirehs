#include "cookie_fast.h"
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) && !defined(RAGEL_SCALAR_STATS)
#include <arm_neon.h>
#define RAGEL_COOKIE_NEON 1
#endif

#define RAGEL_COOKIE_LIKELY(x)   __builtin_expect(!!(x), 1)
#define RAGEL_COOKIE_UNLIKELY(x) __builtin_expect(!!(x), 0)

#define RAGEL_COOKIE_NO_WINDOW 0x7fffffff

static void *cookie_dup(const void *src, size_t nbytes) {
    if (!src || nbytes == 0) return NULL;
    void *p = malloc(nbytes);
    if (!p) return NULL;
    memcpy(p, src, nbytes);
    return p;
}

ragel_c_cookie_grammar *ragel_cookie_grammar_new(void) {
    return (ragel_c_cookie_grammar *)calloc(1, sizeof(ragel_c_cookie_grammar));
}

void ragel_cookie_grammar_free(ragel_c_cookie_grammar *g) {
    if (!g) return;
    free(g->head_next);
    free(g->head_out);
    free(g->name_side_next);
    free(g->name_side_out);
    free(g->val_dict_next);
    free(g->val_dict_out);
    free(g->val_single);
    free(g->val_self_mask);
    free(g->val_blocks);
    free(g->val_pair_next);
    free(g->val_pair_code);
    free(g->val_forms_out);
    for (int32_t i = 0; i < g->num_windows; i++) {
        free(g->windows[i].next);
        free(g->windows[i].output);
    }
    free(g->obj_next);
    free(g->obj_lex);
    free(g->obj_blocks);
    free(g->obj_lex_blocks);
    free(g->obj_rows);
    free(g->obj_outputs);
    free(g);
}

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
) {
    if (!g || !symbol256 || !next || next_len <= 0 || !out || out_len <= 0) return -1;
    uint16_t *hn = (uint16_t *)cookie_dup(next, (size_t)next_len * sizeof(uint16_t));
    ragel_c_cookie_head_out *ho = (ragel_c_cookie_head_out *)cookie_dup(out, (size_t)out_len * sizeof(ragel_c_cookie_head_out));
    if (!hn || !ho) {
        free(hn);
        free(ho);
        return -1;
    }
    memcpy(g->head_symbol, symbol256, sizeof(g->head_symbol));
    g->head_shift = (uint8_t)(shift & 15u);
    g->head_names = names ? 1u : 0u;
    g->head_sticky = sticky;
    g->head_next = hn;
    g->head_out = ho;
    return 0;
}

int ragel_cookie_grammar_set_name_side(
    ragel_c_cookie_grammar *g,
    const uint8_t *class256,
    uint8_t shift,
    const uint16_t *next,
    int32_t next_len,
    const uint64_t *out,
    int32_t out_len
) {
    if (!g || !class256 || !next || next_len <= 0 || !out || out_len <= 0) return -1;
    uint16_t *nn = (uint16_t *)cookie_dup(next, (size_t)next_len * sizeof(uint16_t));
    uint64_t *no = (uint64_t *)cookie_dup(out, (size_t)out_len * sizeof(uint64_t));
    if (!nn || !no) {
        free(nn);
        free(no);
        return -1;
    }
    memcpy(g->name_side_class, class256, sizeof(g->name_side_class));
    g->name_side_shift = (uint8_t)(shift & 15u);
    g->name_side_next = nn;
    g->name_side_out = no;
    g->has_name_side = 1u;
    return 0;
}

int ragel_cookie_grammar_set_values(
    ragel_c_cookie_grammar *g,
    const uint16_t *class256,
    int32_t width,
    const uint16_t *next,
    int32_t next_len,
    const uint16_t *out,
    int32_t out_len
) {
    if (!g || !class256 || width <= 0 || !next || next_len <= 0 || !out || out_len <= 0) return -1;
    uint16_t *vn = (uint16_t *)cookie_dup(next, (size_t)next_len * sizeof(uint16_t));
    uint16_t *vo = (uint16_t *)cookie_dup(out, (size_t)out_len * sizeof(uint16_t));
    if (!vn || !vo) {
        free(vn);
        free(vo);
        return -1;
    }
    memcpy(g->val_dict_class, class256, sizeof(g->val_dict_class));
    g->val_dict_width = width;
    g->val_dict_next = vn;
    g->val_dict_out = vo;
    g->has_values = 1u;
    return 0;
}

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
) {
    if (!g || !class256 || !single || single_len <= 0 || !forms_out || forms_out_len <= 0) return -1;
    uint16_t *vs = (uint16_t *)cookie_dup(single, (size_t)single_len * sizeof(uint16_t));
    uint64_t *vo = (uint64_t *)cookie_dup(forms_out, (size_t)forms_out_len * sizeof(uint64_t));
    uint32_t sh = (uint32_t)(shift & 7u);
    int32_t n_states = single_len >> sh;
    uint64_t *self_mask = (uint64_t *)calloc((size_t)n_states * 2u, sizeof(uint64_t));
    if (!vs || !vo || !self_mask) {
        free(vs); free(vo); free(self_mask);
        return -1;
    }
    /* Precompute exact single-byte self-loop ASCII mask for every DFA state. */
    for (int32_t s = 1; s < n_states; s++) {
        uint64_t m0 = 0, m1 = 0;
        const uint16_t *row = vs + ((size_t)s << sh);
        for (uint32_t c = '!'; c < 127u; c++) {
            if (c == ';') continue;
            if (row[class256[c]] == (uint16_t)s) {
                if (c < 64u) m0 |= UINT64_C(1) << c;
                else m1 |= UINT64_C(1) << (c - 64u);
            }
        }
        self_mask[(size_t)s * 2u] = m0;
        self_mask[(size_t)s * 2u + 1u] = m1;
    }

    ragel_c_cookie_block_pair *vb = NULL;
    if (blocks && blocks_len > 0) {
        vb = (ragel_c_cookie_block_pair *)cookie_dup(blocks, (size_t)blocks_len * sizeof(ragel_c_cookie_block_pair));
        if (!vb) {
            free(vs); free(vo); free(self_mask);
            return -1;
        }
    }
    uint16_t *pn = NULL;
    uint8_t *pc = NULL;
    if (pair_next && pair_next_len > 0 && pair_code16384 && pair_stride > 0) {
        pn = (uint16_t *)cookie_dup(pair_next, (size_t)pair_next_len * sizeof(uint16_t));
        pc = (uint8_t *)cookie_dup(pair_code16384, 128u * 128u);
        if (!pn || !pc) {
            free(vs); free(vo); free(self_mask); free(vb); free(pn); free(pc);
            return -1;
        }
    }
    g->val_limit = limit;
    g->val_form_limit = form_limit;
    g->has_objects = has_objects ? 1u : 0u;
    memcpy(g->val_class, class256, sizeof(g->val_class));
    g->val_shift = (uint8_t)sh;
    g->val_single = vs;
    g->val_self_mask = self_mask;
    g->val_forms_out = vo;
    g->val_blocks = vb;
    g->val_has_blocks = vb != NULL ? 1u : 0u;
    g->val_pair_stride = pair_stride;
    g->val_pair_next = pn;
    g->val_pair_code = pc;
    g->val_has_pairs = (pn != NULL && pc != NULL) ? 1u : 0u;
    g->has_forms = 1u;
    return 0;
}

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
) {
    if (!g || !byte_step128) return;
    g->c_begin = begin;
    g->c_end = end;
    g->c_output = output;
    g->c_first[0] = first0;
    g->c_first[1] = first1;
    g->c_second[0] = second0;
    g->c_second[1] = second1;
    g->c_has_len1 = has_len1 ? 1u : 0u;
    memcpy(g->c_byte_step, byte_step128, sizeof(g->c_byte_step));
    g->has_contains = 1u;
}

int ragel_cookie_grammar_add_window(
    ragel_c_cookie_grammar *g,
    uint16_t start,
    uint16_t width,
    uint8_t shift,
    const uint16_t *next,
    int32_t next_len,
    const uint64_t *output,
    int32_t output_len
) {
    if (!g || g->num_windows >= RAGEL_COOKIE_MAX_WINDOWS || !next || next_len <= 0 || !output || output_len <= 0) {
        return -1;
    }
    uint16_t *wn = (uint16_t *)cookie_dup(next, (size_t)next_len * sizeof(uint16_t));
    uint64_t *wo = (uint64_t *)cookie_dup(output, (size_t)output_len * sizeof(uint64_t));
    if (!wn || !wo) {
        free(wn); free(wo);
        return -1;
    }
    ragel_c_cookie_window *w = &g->windows[g->num_windows++];
    w->start = start;
    w->width = width;
    w->shift = shift;
    w->next = wn;
    w->output = wo;
    return 0;
}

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
) {
    if (!g || !class256 || !initial2 || !begin2 || !next || next_len <= 0 ||
        !lex || lex_len <= 0 || !blocks || blocks_len <= 0 || !lex_blocks || lex_blocks_len <= 0 ||
        !rows || rows_len <= 0 || !outputs || outputs_len <= 0) {
        return -1;
    }
    uint16_t *on = (uint16_t *)cookie_dup(next, (size_t)next_len * sizeof(uint16_t));
    uint16_t *ol = (uint16_t *)cookie_dup(lex, (size_t)lex_len * sizeof(uint16_t));
    ragel_c_cookie_block_step *ob = (ragel_c_cookie_block_step *)cookie_dup(blocks, (size_t)blocks_len * sizeof(ragel_c_cookie_block_step));
    ragel_c_cookie_block_step *olb = (ragel_c_cookie_block_step *)cookie_dup(lex_blocks, (size_t)lex_blocks_len * sizeof(ragel_c_cookie_block_step));
    ragel_c_cookie_obj_row *orw = (ragel_c_cookie_obj_row *)cookie_dup(rows, (size_t)rows_len * sizeof(ragel_c_cookie_obj_row));
    ragel_c_cookie_obj_row *oout = (ragel_c_cookie_obj_row *)cookie_dup(outputs, (size_t)outputs_len * sizeof(ragel_c_cookie_obj_row));
    if (!on || !ol || !ob || !olb || !orw || !oout) {
        free(on); free(ol); free(ob); free(olb); free(orw); free(oout);
        return -1;
    }
    g->obj_min_single = min_single;
    g->obj_limit = obj_limit;
    memcpy(g->obj_class, class256, 256);
    g->obj_shift = (uint8_t)(shift & 15u);
    g->obj_initial[0] = initial2[0];
    g->obj_initial[1] = initial2[1];
    g->obj_begin[0] = begin2[0];
    g->obj_begin[1] = begin2[1];
    g->obj_next = on;
    g->obj_lex = ol;
    g->obj_blocks = ob;
    g->obj_lex_blocks = olb;
    g->obj_rows = orw;
    g->obj_outputs = oout;
    if (win_head2) {
        g->obj_win_head[0] = win_head2[0];
        g->obj_win_head[1] = win_head2[1];
    }
    if (word_head2) {
        g->obj_word_head[0] = word_head2[0];
        g->obj_word_head[1] = word_head2[1];
    }
    g->has_obj_plan = 1u;
    return 0;
}

static const uint64_t cookie_bit_lo[128] = {
    UINT64_C(1)<<0,UINT64_C(1)<<1,UINT64_C(1)<<2,UINT64_C(1)<<3,UINT64_C(1)<<4,UINT64_C(1)<<5,UINT64_C(1)<<6,UINT64_C(1)<<7,
    UINT64_C(1)<<8,UINT64_C(1)<<9,UINT64_C(1)<<10,UINT64_C(1)<<11,UINT64_C(1)<<12,UINT64_C(1)<<13,UINT64_C(1)<<14,UINT64_C(1)<<15,
    UINT64_C(1)<<16,UINT64_C(1)<<17,UINT64_C(1)<<18,UINT64_C(1)<<19,UINT64_C(1)<<20,UINT64_C(1)<<21,UINT64_C(1)<<22,UINT64_C(1)<<23,
    UINT64_C(1)<<24,UINT64_C(1)<<25,UINT64_C(1)<<26,UINT64_C(1)<<27,UINT64_C(1)<<28,UINT64_C(1)<<29,UINT64_C(1)<<30,UINT64_C(1)<<31,
    UINT64_C(1)<<32,UINT64_C(1)<<33,UINT64_C(1)<<34,UINT64_C(1)<<35,UINT64_C(1)<<36,UINT64_C(1)<<37,UINT64_C(1)<<38,UINT64_C(1)<<39,
    UINT64_C(1)<<40,UINT64_C(1)<<41,UINT64_C(1)<<42,UINT64_C(1)<<43,UINT64_C(1)<<44,UINT64_C(1)<<45,UINT64_C(1)<<46,UINT64_C(1)<<47,
    UINT64_C(1)<<48,UINT64_C(1)<<49,UINT64_C(1)<<50,UINT64_C(1)<<51,UINT64_C(1)<<52,UINT64_C(1)<<53,UINT64_C(1)<<54,UINT64_C(1)<<55,
    UINT64_C(1)<<56,UINT64_C(1)<<57,UINT64_C(1)<<58,UINT64_C(1)<<59,UINT64_C(1)<<60,UINT64_C(1)<<61,UINT64_C(1)<<62,UINT64_C(1)<<63,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
};

static const uint64_t cookie_bit_hi[128] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    UINT64_C(1)<<0,UINT64_C(1)<<1,UINT64_C(1)<<2,UINT64_C(1)<<3,UINT64_C(1)<<4,UINT64_C(1)<<5,UINT64_C(1)<<6,UINT64_C(1)<<7,
    UINT64_C(1)<<8,UINT64_C(1)<<9,UINT64_C(1)<<10,UINT64_C(1)<<11,UINT64_C(1)<<12,UINT64_C(1)<<13,UINT64_C(1)<<14,UINT64_C(1)<<15,
    UINT64_C(1)<<16,UINT64_C(1)<<17,UINT64_C(1)<<18,UINT64_C(1)<<19,UINT64_C(1)<<20,UINT64_C(1)<<21,UINT64_C(1)<<22,UINT64_C(1)<<23,
    UINT64_C(1)<<24,UINT64_C(1)<<25,UINT64_C(1)<<26,UINT64_C(1)<<27,UINT64_C(1)<<28,UINT64_C(1)<<29,UINT64_C(1)<<30,UINT64_C(1)<<31,
    UINT64_C(1)<<32,UINT64_C(1)<<33,UINT64_C(1)<<34,UINT64_C(1)<<35,UINT64_C(1)<<36,UINT64_C(1)<<37,UINT64_C(1)<<38,UINT64_C(1)<<39,
    UINT64_C(1)<<40,UINT64_C(1)<<41,UINT64_C(1)<<42,UINT64_C(1)<<43,UINT64_C(1)<<44,UINT64_C(1)<<45,UINT64_C(1)<<46,UINT64_C(1)<<47,
    UINT64_C(1)<<48,UINT64_C(1)<<49,UINT64_C(1)<<50,UINT64_C(1)<<51,UINT64_C(1)<<52,UINT64_C(1)<<53,UINT64_C(1)<<54,UINT64_C(1)<<55,
    UINT64_C(1)<<56,UINT64_C(1)<<57,UINT64_C(1)<<58,UINT64_C(1)<<59,UINT64_C(1)<<60,UINT64_C(1)<<61,UINT64_C(1)<<62,UINT64_C(1)<<63
};

static inline void cookie_mask8(const uint8_t *p, uint64_t *out_lo, uint64_t *out_hi) {
    uint8_t c0 = p[0], c1 = p[1], c2 = p[2], c3 = p[3];
    uint8_t c4 = p[4], c5 = p[5], c6 = p[6], c7 = p[7];
    *out_lo = (cookie_bit_lo[c0] | cookie_bit_lo[c1]) | (cookie_bit_lo[c2] | cookie_bit_lo[c3]) |
              (cookie_bit_lo[c4] | cookie_bit_lo[c5]) | (cookie_bit_lo[c6] | cookie_bit_lo[c7]);
    *out_hi = (cookie_bit_hi[c0] | cookie_bit_hi[c1]) | (cookie_bit_hi[c2] | cookie_bit_hi[c3]) |
              (cookie_bit_hi[c4] | cookie_bit_hi[c5]) | (cookie_bit_hi[c6] | cookie_bit_hi[c7]);
}

static inline int cookie_is_space(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline void cookie_or_ascii(uint8_t c, uint64_t *lo, uint64_t *hi) {
    uint64_t bit = UINT64_C(1) << (c & 63u);
    uint64_t sel = -(uint64_t)((c >> 6) & 1u);
    *hi |= bit & sel;
    *lo |= bit & ~sel;
}

static inline uint64_t cookie_first_zero_mask(uint64_t x) {
    return (x - UINT64_C(0x0101010101010101)) & ~x & UINT64_C(0x8080808080808080);
}

static inline uint64_t cookie_breaks64(uint64_t word) {
    const uint64_t ones = UINT64_C(0x0101010101010101);
    return (word | (word - (uint64_t)'!' * ones) | (word + ones) |
            cookie_first_zero_mask(word ^ ((uint64_t)';' * ones))) & UINT64_C(0x8080808080808080);
}

static inline uint64_t cookie_load64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

typedef struct {
    int32_t  next;
    uint64_t bits;
    uint16_t job;
    uint16_t state;
} cookie_win_cur;

static inline cookie_win_cur cookie_win_start(const ragel_c_cookie_grammar *g) {
    cookie_win_cur wc;
    wc.bits = 0;
    wc.job = 0;
    if (g->num_windows == 0) {
        wc.next = RAGEL_COOKIE_NO_WINDOW;
        wc.state = 0;
    } else {
        wc.next = (int32_t)g->windows[0].start;
        wc.state = 1;
    }
    return wc;
}

static inline void cookie_win_consume(const ragel_c_cookie_grammar *g, cookie_win_cur *wc, uint8_t c) {
    const ragel_c_cookie_window *t = &g->windows[wc->job];
    uint16_t st = t->next[((size_t)wc->state << 8) | c];
    wc->next++;
    if (st != 0) {
        wc->bits |= t->output[st] << t->shift;
        if (wc->next < (int32_t)t->start + (int32_t)t->width) {
            wc->state = st;
            return;
        }
    }
    wc->job++;
    if ((int32_t)wc->job >= g->num_windows) {
        wc->next = RAGEL_COOKIE_NO_WINDOW;
        return;
    }
    wc->next = (int32_t)g->windows[wc->job].start;
    wc->state = 1;
}

static inline void cookie_win_advance_span(
    const ragel_c_cookie_grammar *g, cookie_win_cur *wc,
    const uint8_t *b, int32_t start, int32_t count
) {
    int32_t lim = start + count;
    while (wc->next < lim) {
        cookie_win_consume(g, wc, b[wc->next]);
    }
}

static inline void cookie_word_step(const ragel_c_cookie_grammar *g, uint64_t *active, uint64_t *seen, uint8_t c) {
    uint64_t a = ((*active << 1) | g->c_begin) & g->c_byte_step[c & 127u];
    *active = a;
    *seen |= a;
}

static inline void cookie_word_span(
    const ragel_c_cookie_grammar *g, uint64_t *active, uint64_t *seen,
    const uint8_t *p, int32_t count, uint64_t lo, uint64_t hi
) {
    if (*seen & g->c_end) return;
    uint64_t a = *active;
    if (a == 0) {
        if (((g->c_first[0] & lo) | (g->c_first[1] & hi)) == 0) return;
        if (!g->c_has_len1 && ((g->c_second[0] & lo) | (g->c_second[1] & hi)) == 0) {
            *active = g->c_begin & g->c_byte_step[p[count - 1] & 127u];
            return;
        }
    }
    uint64_t begin = g->c_begin;
    const uint64_t *step = g->c_byte_step;
    uint64_t s = *seen;
    for (int32_t k = 0; k < count; k++) {
        a = ((a << 1) | begin) & step[p[k] & 127u];
        s |= a;
    }
    *active = a;
    *seen = s;
}

static inline uint16_t cookie_step_one(const ragel_c_cookie_grammar *g, uint16_t state, uint8_t c) {
    return g->val_single[((size_t)state << g->val_shift) | g->val_class[c & 127u]];
}

static inline uint16_t cookie_step_block8(const ragel_c_cookie_grammar *g, uint16_t state, const uint8_t *p, uint64_t lo, uint64_t hi) {
    const ragel_c_cookie_block_pair *bp = &g->val_blocks[state];
    if (((lo & ~bp->primary.mask0) | (hi & ~bp->primary.mask1)) == 0) {
        return bp->primary.next;
    }
    if ((bp->alt.mask0 | bp->alt.mask1) != 0 &&
        ((lo & ~bp->alt.mask0) | (hi & ~bp->alt.mask1)) == 0) {
        return bp->alt.next;
    }
    if (g->val_has_pairs) {
        const uint8_t *code = g->val_pair_code;
        const uint16_t *pnext = g->val_pair_next;
        int32_t stride = g->val_pair_stride;
        for (int k = 0; k < 8 && state != 0; k += 2) {
            uint8_t cd = code[((uint32_t)(p[k] & 127u) << 7) | (p[k + 1] & 127u)];
            state = pnext[(size_t)state * (size_t)stride + cd];
        }
        return state;
    }
    for (int k = 0; k < 8 && state != 0; k++) {
        state = cookie_step_one(g, state, p[k]);
    }
    return state;
}

static inline int32_t cookie_stop_scan(const uint8_t *b, int32_t n, uint8_t wire_active, uint8_t *wire_nul) {
    int32_t i = 0;
    if (!wire_active) {
        const uint8_t *hit = (const uint8_t *)memchr(b, ';', (size_t)n);
        return hit ? (int32_t)(hit - b) : n;
    }
#ifdef RAGEL_COOKIE_NEON
    const uint8x16_t v_semi = vdupq_n_u8(';');
    const uint8x16_t v_nl   = vdupq_n_u8('\n');
    const uint8x16_t v_zero = vdupq_n_u8(0);
    for (; i <= n - 16; i += 16) {
        uint8x16_t v = vld1q_u8(b + i);
        uint8x16_t m = vorrq_u8(vorrq_u8(vceqq_u8(v, v_semi), vceqq_u8(v, v_nl)), vceqq_u8(v, v_zero));
        if (RAGEL_COOKIE_UNLIKELY(vmaxvq_u8(m) != 0)) break;
    }
#else
    for (; i <= n - 8; i += 8) {
        uint64_t x = cookie_load64(b + i);
        if (cookie_first_zero_mask(x ^ UINT64_C(0x3b3b3b3b3b3b3b3b)) |
            cookie_first_zero_mask(x ^ UINT64_C(0x0a0a0a0a0a0a0a0a)) |
            cookie_first_zero_mask(x)) {
            break;
        }
    }
#endif
    for (; i < n; i++) {
        uint8_t c = b[i];
        if (c == ';' || c == '\n') break;
        if (c == 0) *wire_nul = 1u;
    }
    return i;
}

static inline void cookie_commit_value_facts(
    const ragel_c_cookie_grammar *g, int32_t n, uint16_t state,
    uint64_t lo, uint64_t hi, uint64_t w_seen, uint64_t win_bits,
    ragel_c_cookie_ev *ev
) {
    ev->flags |= RAGEL_COOKIE_EV_VAL_KNOWN;
    ev->val_mask0 = lo;
    ev->val_mask1 = hi;
    if (state == 0 || g->val_form_limit == 0 || n <= g->val_form_limit) {
        ev->flags |= RAGEL_COOKIE_EV_FORMS_KNOWN;
        uint64_t f = g->val_forms_out[state] | win_bits;
        if (g->has_contains && (w_seen & g->c_end) != 0) {
            f |= g->c_output;
        }
        ev->val_forms = f;
    }
}

/* Returns >= 0 for value byte length, or -2 when caller must fall back to Go. */
static int32_t cookie_project_value_from(
    const ragel_c_cookie_grammar *g,
    const uint8_t *b, int32_t blen,
    int32_t end, uint16_t state, uint64_t lo, uint64_t hi,
    uint64_t w_active, uint64_t w_seen, cookie_win_cur marks,
    uint8_t wire_active, ragel_c_cookie_ev *ev,
    int32_t *out_wire_skip, uint8_t *wire_nul
) {
    int32_t stop = blen;
    if (g->val_limit > 0 && g->val_limit < stop) stop = g->val_limit;
    int32_t form_end = stop;
    if (g->val_form_limit > 0 && g->val_form_limit < form_end) form_end = g->val_form_limit;
    int32_t mask_end = stop;

    if (g->val_has_blocks) {
#ifdef RAGEL_COOKIE_NEON
        const uint8x16_t v_bang  = vdupq_n_u8('!');
        const uint8x16_t v_tilde = vdupq_n_u8('~');
        const uint8x16_t v_semi  = vdupq_n_u8(';');
        while (form_end - end >= 16) {
            const uint8_t *p = b + end;
            uint8x16_t v = vld1q_u8(p);
            uint8x16_t bad = vorrq_u8(vorrq_u8(vcltq_u8(v, v_bang), vcgtq_u8(v, v_tilde)), vceqq_u8(v, v_semi));
            if (RAGEL_COOKIE_UNLIKELY(vmaxvq_u8(bad) != 0)) {
                break;
            }
            if (RAGEL_COOKIE_UNLIKELY(marks.next < end + 16)) {
                cookie_win_advance_span(g, &marks, b, end, 16);
            }
            uint64_t a0, z0, a1, z1;
            cookie_mask8(p, &a0, &z0);
            cookie_mask8(p + 8, &a1, &z1);
            uint64_t aa = a0 | a1, zz = z0 | z1;
            if (g->has_contains) {
                cookie_word_span(g, &w_active, &w_seen, p, 16, aa, zz);
            }
            if (state != 0) {
                uint64_t sm0 = g->val_self_mask[(size_t)state * 2u];
                uint64_t sm1 = g->val_self_mask[(size_t)state * 2u + 1u];
                if (((aa & ~sm0) | (zz & ~sm1)) != 0) {
                    state = cookie_step_block8(g, state, p, a0, z0);
                    if (state != 0) {
                        state = cookie_step_block8(g, state, p + 8, a1, z1);
                    }
                }
            }
            lo |= aa;
            hi |= zz;
            end += 16;
        }
#endif
        while (form_end - end >= 8) {
            const uint8_t *p = b + end;
            uint64_t word = cookie_load64(p);
            uint64_t bad = cookie_breaks64(word);
            if (RAGEL_COOKIE_UNLIKELY(bad != 0)) {
                int32_t count = (int32_t)(__builtin_ctzll(bad) >> 3);
                if (count > 0) {
                    if (RAGEL_COOKIE_UNLIKELY(marks.next < end + count)) {
                        cookie_win_advance_span(g, &marks, b, end, count);
                    }
                    uint64_t a = 0, z = 0;
                    for (int32_t k = 0; k < count; k++) {
                        uint8_t ch = p[k];
                        cookie_or_ascii(ch, &a, &z);
                    }
                    if (g->has_contains) {
                        cookie_word_span(g, &w_active, &w_seen, p, count, a, z);
                    }
                    if (state != 0) {
                        uint64_t sm0 = g->val_self_mask[(size_t)state * 2u];
                        uint64_t sm1 = g->val_self_mask[(size_t)state * 2u + 1u];
                        if (((a & ~sm0) | (z & ~sm1)) != 0) {
                            int32_t k = 0;
                            if (g->val_has_pairs) {
                                const uint8_t *code = g->val_pair_code;
                                const uint16_t *pnext = g->val_pair_next;
                                int32_t stride = g->val_pair_stride;
                                for (; k + 2 <= count && state != 0; k += 2) {
                                    uint8_t cd = code[((uint32_t)(p[k] & 127u) << 7) | (p[k + 1] & 127u)];
                                    state = pnext[(size_t)state * (size_t)stride + cd];
                                }
                            }
                            for (; k < count && state != 0; k++) {
                                state = cookie_step_one(g, state, p[k]);
                            }
                        }
                    }
                    lo |= a;
                    hi |= z;
                    end += count;
                }
                if (b[end] == ';') {
                    goto known;
                }
                goto scalar;
            }
            if (RAGEL_COOKIE_UNLIKELY(marks.next < end + 8)) {
                cookie_win_advance_span(g, &marks, b, end, 8);
            }
            uint64_t a, z;
            cookie_mask8(p, &a, &z);
            if (g->has_contains) {
                cookie_word_span(g, &w_active, &w_seen, p, 8, a, z);
            }
            if (state != 0) {
                uint64_t sm0 = g->val_self_mask[(size_t)state * 2u];
                uint64_t sm1 = g->val_self_mask[(size_t)state * 2u + 1u];
                if (((a & ~sm0) | (z & ~sm1)) != 0) {
                    state = cookie_step_block8(g, state, p, a, z);
                }
            }
            lo |= a;
            hi |= z;
            end += 8;
        }
    }

    if (g->val_has_pairs) {
        const uint8_t *code = g->val_pair_code;
        const uint16_t *pnext = g->val_pair_next;
        int32_t stride = g->val_pair_stride;
        while (form_end - end >= 2) {
            uint8_t x = b[end], y = b[end + 1];
            if ((x | y) & 0x80u) break;
            uint8_t cd = code[((uint32_t)x << 7) | y];
            if (cd == 0) break;
            if (state != 0) {
                state = pnext[(size_t)state * (size_t)stride + cd];
            }
            if (RAGEL_COOKIE_UNLIKELY(marks.next < end + 2)) {
                cookie_win_advance_span(g, &marks, b, end, 2);
            }
            if (g->has_contains && (w_seen & g->c_end) == 0) {
                cookie_word_step(g, &w_active, &w_seen, x);
                cookie_word_step(g, &w_active, &w_seen, y);
            }
            cookie_or_ascii(x, &lo, &hi);
            cookie_or_ascii(y, &lo, &hi);
            end += 2;
        }
    }

scalar:
    while (end < stop) {
        if (!g->has_contains && g->num_windows == 0 && mask_end - end >= 8 && (end >= form_end || state == 0)) {
            while (stop - end >= 8) {
                uint64_t word = cookie_load64(b + end);
                uint64_t bad = cookie_breaks64(word);
                if (bad != 0) {
                    int32_t cnt = (int32_t)(__builtin_ctzll(bad) >> 3);
                    for (int32_t k = 0; k < cnt; k++) cookie_or_ascii(b[end + k], &lo, &hi);
                    end += cnt;
                    break;
                }
                for (int k = 0; k < 8; k++) cookie_or_ascii(b[end + k], &lo, &hi);
                end += 8;
            }
            mask_end = 0;
            if (end == stop) break;
        }
        uint8_t c = b[end];
        if (c == ';') goto known;
        if (c >= 128u) {
            return end + 1 + cookie_stop_scan(b + end + 1, blen - end - 1, wire_active, wire_nul);
        }
        if (wire_active && c <= ' ') {
            if (c == '\r' && (end + 1 == blen || b[end + 1] == '\n')) {
                *out_wire_skip = 1;
                goto known;
            }
            if (c == '\n') goto known;
            if (cookie_is_space(c)) return -2; /* rare wire.spaced fallback */
            if (c == 0) *wire_nul = 1u;
        }
        if (RAGEL_COOKIE_UNLIKELY(end == marks.next)) {
            cookie_win_consume(g, &marks, c);
        }
        if (g->has_contains && (w_seen & g->c_end) == 0) {
            cookie_word_step(g, &w_active, &w_seen, c);
        }
        if (state != 0 && end < form_end) {
            state = cookie_step_one(g, state, c);
        }
        cookie_or_ascii(c, &lo, &hi);
        end++;
    }

    if (end < blen) {
        uint8_t c = b[end];
        if (wire_active && c <= ' ') {
            if (c == '\r' && (end + 1 == blen || b[end + 1] == '\n')) {
                *out_wire_skip = 1;
                goto known;
            }
            if (c == '\n') goto known;
            if (cookie_is_space(c)) return -2;
            if (c == 0) *wire_nul = 1u;
        }
        if (c != ';') {
            return end + 1 + cookie_stop_scan(b + end + 1, blen - end - 1, wire_active, wire_nul);
        }
    }

known:
    cookie_commit_value_facts(g, end, state, lo, hi, w_seen, marks.bits, ev);
    return end;
}

static int32_t cookie_dict_value(
    const ragel_c_cookie_grammar *g,
    const uint8_t *b, int32_t blen,
    uint8_t wire_active, ragel_c_cookie_ev *ev,
    int32_t *out_wire_skip, uint8_t *wire_nul
) {
    uint16_t literal = 1, state = 1;
    uint64_t lo = 0, hi = 0;
    uint64_t w_active = 0, w_seen = 0;
    cookie_win_cur marks = cookie_win_start(g);
    int32_t end = 0, trim = 0;
    int forms = 1, ordinary = 1;
    const uint16_t *dclass = g->val_dict_class;
    const uint16_t *dnext = g->val_dict_next;
    const uint16_t *dout = g->val_dict_out;
    int32_t dwidth = g->val_dict_width;

    for (; end < blen; end++) {
        uint8_t c = b[end];
        if (c == ';' || (wire_active && c == '\n')) break;
        if (literal != 0) {
            literal = dnext[(size_t)literal * (size_t)dwidth + dclass[c]];
        }
        if (cookie_is_space(c)) {
            /* Common CRLF terminator right at end of exact value! */
            if (wire_active && c == '\r' && trim == end && (end + 1 == blen || b[end + 1] == '\n')) {
                *out_wire_skip = 1;
                break;
            }
            return -2; /* rare spaced dictionary value -> Go fallback */
        }
        trim = end + 1;
        ev->value_id = dout[literal];
        if (c == 0) {
            ordinary = 0;
            if (wire_active) *wire_nul = 1u;
        }
        if (!forms || c >= 128u || (g->val_limit != 0 && end >= g->val_limit)) {
            forms = 0;
            continue;
        }
        if (g->val_form_limit == 0 || end < g->val_form_limit) {
            if (state != 0) state = cookie_step_one(g, state, c);
        } else {
            ordinary = 0;
        }
        cookie_or_ascii(c, &lo, &hi);
        if (RAGEL_COOKIE_UNLIKELY(end == marks.next)) {
            cookie_win_consume(g, &marks, c);
        }
        if (g->has_contains && (w_seen & g->c_end) == 0) {
            cookie_word_step(g, &w_active, &w_seen, c);
        }
        if (ordinary && literal == 0 && ev->value_id == 0) {
            return cookie_project_value_from(
                g, b, blen, end + 1, state, lo, hi, w_active, w_seen, marks,
                wire_active, ev, out_wire_skip, wire_nul
            );
        }
    }
    if (forms) {
        cookie_commit_value_facts(g, end, state, lo, hi, w_seen, marks.bits, ev);
    }
    return end;
}

static inline int cookie_object_head_len(const uint8_t *b, int32_t blen) {
    if (blen < 6 || b[0] != '%') return 0;
    if (b[1] == '7') {
        if ((b[2] | 32u) == 'b' && b[3] == '%' && b[4] == '2' && b[5] == '2') return 6;
        return 0;
    }
    if (b[1] == '2' && blen >= 10 &&
        b[2] == '5' && b[3] == '7' && (b[4] | 32u) == 'b' &&
        b[5] == '%' && b[6] == '2' && b[7] == '5' && b[8] == '2' && b[9] == '2') {
        return 10;
    }
    return 0;
}

static inline uint16_t cookie_obj_advance8(
    const uint16_t *table, const uint8_t *cls, uint8_t shift, uint16_t state, const uint8_t *p
) {
    state = table[((size_t)state << shift) | cls[p[0]]];
    state = table[((size_t)state << shift) | cls[p[1]]];
    state = table[((size_t)state << shift) | cls[p[2]]];
    state = table[((size_t)state << shift) | cls[p[3]]];
    state = table[((size_t)state << shift) | cls[p[4]]];
    state = table[((size_t)state << shift) | cls[p[5]]];
    state = table[((size_t)state << shift) | cls[p[6]]];
    state = table[((size_t)state << shift) | cls[p[7]]];
    return state;
}

static int32_t cookie_object_read(
    const ragel_c_cookie_grammar *g,
    const uint8_t *b, int32_t blen,
    uint8_t wire_active, ragel_c_cookie_ev *ev,
    int32_t *out_wire_skip, uint8_t *wire_nul
) {
    int k = (b[2] >> 5) & 1;
    uint16_t state = g->obj_initial[k];
    uint16_t extra = g->obj_begin[k];
    cookie_win_cur marks;
    if (g->num_windows == 0) {
        marks.next = RAGEL_COOKIE_NO_WINDOW;
        marks.bits = 0;
        marks.job = 0;
        marks.state = 0;
    } else {
        marks.next = g->obj_win_head[k].next;
        marks.bits = g->obj_win_head[k].bits;
        marks.job = g->obj_win_head[k].job;
        marks.state = g->obj_win_head[k].state;
    }
    uint64_t w_active = g->has_contains ? g->obj_word_head[k].active : 0;
    uint64_t w_seen = g->has_contains ? g->obj_word_head[k].seen : 0;
    uint64_t lo = (UINT64_C(1) << '%') | (UINT64_C(1) << '7') | (UINT64_C(1) << '2');
    uint64_t hi = UINT64_C(1) << (b[2] & 63u);
    int32_t i = 6;
    uint8_t high = 0;
    int32_t space = -1;
    uint16_t prev = 0, aux = 0;
    uint64_t left = 0, right = 0, flags = 0;
    int32_t stop = blen;
    if (g->val_limit > 0 && g->val_limit < stop) stop = g->val_limit;
    const uint8_t shift = g->obj_shift;
    const uint8_t *cls = g->obj_class;
    const uint16_t *onext = g->obj_next;
    const uint16_t *olex = g->obj_lex;
    const ragel_c_cookie_block_step *ob = g->obj_blocks;
    const ragel_c_cookie_block_step *olb = g->obj_lex_blocks;

    while (i < blen) {
#ifdef RAGEL_COOKIE_NEON
        if (stop - i >= 16) {
            const uint8x16_t v_bang  = vdupq_n_u8('!');
            const uint8x16_t v_tilde = vdupq_n_u8('~');
            const uint8x16_t v_semi  = vdupq_n_u8(';');
            while (stop - i >= 16) {
                const uint8_t *p = b + i;
                uint8x16_t v = vld1q_u8(p);
                uint8x16_t bad = vorrq_u8(vorrq_u8(vcltq_u8(v, v_bang), vcgtq_u8(v, v_tilde)), vceqq_u8(v, v_semi));
                if (RAGEL_COOKIE_UNLIKELY(vmaxvq_u8(bad) != 0)) break;
                if (RAGEL_COOKIE_UNLIKELY(marks.next < i + 16)) {
                    cookie_win_advance_span(g, &marks, b, i, 16);
                }
                uint64_t a0, z0, a1, z1;
                cookie_mask8(p, &a0, &z0);
                cookie_mask8(p + 8, &a1, &z1);
                uint64_t aa = a0 | a1, zz = z0 | z1;
                if (g->has_contains) {
                    cookie_word_span(g, &w_active, &w_seen, p, 16, aa, zz);
                }
                const ragel_c_cookie_block_step *st0 = &ob[state];
                if (((a0 & ~st0->mask0) | (z0 & ~st0->mask1)) == 0) state = st0->next;
                else state = cookie_obj_advance8(onext, cls, shift, state, p);
                const ragel_c_cookie_block_step *st1 = &ob[state];
                if (((a1 & ~st1->mask0) | (z1 & ~st1->mask1)) == 0) state = st1->next;
                else state = cookie_obj_advance8(onext, cls, shift, state, p + 8);

                const ragel_c_cookie_block_step *lx0 = &olb[extra];
                if (((a0 & ~lx0->mask0) | (z0 & ~lx0->mask1)) == 0) extra = lx0->next;
                else extra = cookie_obj_advance8(olex, cls, shift, extra, p);
                const ragel_c_cookie_block_step *lx1 = &olb[extra];
                if (((a1 & ~lx1->mask0) | (z1 & ~lx1->mask1)) == 0) extra = lx1->next;
                else extra = cookie_obj_advance8(olex, cls, shift, extra, p + 8);

                lo |= aa;
                hi |= zz;
                i += 16;
                space = -1;
            }
            if (i >= blen) break;
        }
#endif
        if (stop - i >= 8) {
            const uint8_t *p = b + i;
            uint64_t word = cookie_load64(p);
            uint64_t bad = cookie_breaks64(word);
            if (bad == 0) {
                uint64_t a, z;
                cookie_mask8(p, &a, &z);
                if (RAGEL_COOKIE_UNLIKELY(marks.next < i + 8)) {
                    cookie_win_advance_span(g, &marks, b, i, 8);
                }
                if (g->has_contains) {
                    cookie_word_span(g, &w_active, &w_seen, p, 8, a, z);
                }
                const ragel_c_cookie_block_step *st0 = &ob[state];
                if (((a & ~st0->mask0) | (z & ~st0->mask1)) == 0) state = st0->next;
                else state = cookie_obj_advance8(onext, cls, shift, state, p);
                const ragel_c_cookie_block_step *lx0 = &olb[extra];
                if (((a & ~lx0->mask0) | (z & ~lx0->mask1)) == 0) extra = lx0->next;
                else extra = cookie_obj_advance8(olex, cls, shift, extra, p);
                lo |= a;
                hi |= z;
                i += 8;
                space = -1;
                continue;
            }
            int32_t cnt = (int32_t)(__builtin_ctzll(bad) >> 3);
            if (cnt > 0) {
                space = -1;
                if (RAGEL_COOKIE_UNLIKELY(marks.next < i + cnt)) {
                    cookie_win_advance_span(g, &marks, b, i, cnt);
                }
                for (int32_t j = 0; j < cnt; j++) {
                    uint8_t c = p[j] & 127u;
                    if (g->has_contains && (w_seen & g->c_end) == 0) {
                        cookie_word_step(g, &w_active, &w_seen, c);
                    }
                    uint8_t col = cls[c];
                    state = onext[((size_t)state << shift) | col];
                    extra = olex[((size_t)extra << shift) | col];
                    lo |= cookie_bit_lo[c];
                    hi |= cookie_bit_hi[c];
                }
                i += cnt;
            }
            if (b[i] == ';') break;
        }
        uint8_t c = b[i];
        if (c == ';' || (wire_active && c == '\n')) break;
        if (wire_active && cookie_is_space(c)) {
            if (space < 0) {
                space = i; prev = state; aux = extra; left = lo; right = hi; flags = marks.bits;
            }
            if (g->val_limit > 0 && i >= g->val_limit) {
                i++;
                continue;
            }
        } else {
            space = -1;
            if (wire_active && c == 0) *wire_nul = 1u;
            if (g->val_limit > 0 && i >= g->val_limit) {
                return i + 1 + cookie_stop_scan(b + i + 1, blen - i - 1, wire_active, wire_nul);
            }
        }
        if (RAGEL_COOKIE_UNLIKELY(i == marks.next)) {
            cookie_win_consume(g, &marks, c);
        }
        if (g->has_contains && (w_seen & g->c_end) == 0) {
            cookie_word_step(g, &w_active, &w_seen, c);
        }
        uint8_t col = cls[c];
        state = onext[((size_t)state << shift) | col];
        extra = olex[((size_t)extra << shift) | col];
        high |= c;
        uint8_t c7 = c & 127u;
        lo |= cookie_bit_lo[c7];
        hi |= cookie_bit_hi[c7];
        i++;
    }
    if (space >= 0 && (i == blen || b[i] == '\n')) {
        *out_wire_skip = i - space;
        i = space; state = prev; extra = aux; lo = left; hi = right; marks.bits = flags;
    }
    const ragel_c_cookie_obj_row *row = &g->obj_rows[state];
    if (row->flag && i >= g->obj_min_single && i <= g->obj_limit) {
        ev->assign_depth = 1u;
    }
    if (high < 128u && (g->val_limit == 0 || i <= g->val_limit) && !cookie_is_space(b[i - 1])) {
        ev->flags |= RAGEL_COOKIE_EV_VAL_KNOWN | RAGEL_COOKIE_EV_FORMS_KNOWN;
        uint64_t f = row->form | marks.bits;
        if (g->has_contains && (w_seen & g->c_end) != 0) f |= g->c_output;
        ev->val_forms = f;
        ev->val_mask0 = lo;
        ev->val_mask1 = hi;
        const ragel_c_cookie_obj_row *oout = &g->obj_outputs[extra];
        if (oout->flag) {
            ev->flags |= RAGEL_COOKIE_EV_EXTRA_KNOWN;
            ev->extra_forms = oout->form;
        }
    }
    return i;
}

int32_t ragel_cookie_drain(
    const ragel_c_cookie_grammar *g,
    const uint8_t *raw,
    int32_t raw_len,
    ragel_c_cookie_cursor *cur,
    ragel_c_cookie_ev *out,
    int32_t max_out
) {
    if (!g || !g->head_next || !raw || !cur || !out || max_out <= 0) return 0;
    const uint64_t *sym_tab = g->head_symbol;
    const uint16_t *next_tab = g->head_next;
    const ragel_c_cookie_head_out *head_out = g->head_out;
    const uint8_t head_shift = g->head_shift;
    const uint8_t has_side = g->has_name_side;
    const uint8_t side_shift = g->name_side_shift;
    const uint8_t *side_class = g->name_side_class;
    const uint16_t *side_next = g->name_side_next;
    const uint64_t *side_out = g->name_side_out;
    const uint64_t stop_mask = RAGEL_COOKIE_HEAD_END | (cur->wire_active ? RAGEL_COOKIE_HEAD_LINE : 0u);

    int32_t emitted = 0;
    while (emitted < max_out && !cur->wire_done && cur->pos < raw_len) {
        ragel_c_cookie_cursor save_cur = *cur;
        int32_t i = cur->pos;
        uint8_t first = (i == 0) ? 1u : 0u;
        if (i < raw_len && raw[i] == ' ') i++;

        if (cur->wire_active) {
            while (i < raw_len) {
                uint8_t ch = raw[i];
                if (ch == ' ' || ch == '\t' || ch == '\r') {
                    i++;
                    continue;
                }
                if (ch == '\n') {
                    cur->pos = i;
                    cur->wire_done = 1u;
                    return emitted;
                }
                if (cur->wire_start < 0) cur->wire_start = i;
                if (ch != ';') break;
                i++;
                first = 0u;
                cur->wire_end = i;
            }
            if (i == raw_len) {
                cur->pos = raw_len;
                cur->wire_done = 1u;
                return emitted;
            }
        } else {
            while (i < raw_len && raw[i] <= ';') {
                uint8_t ch = raw[i];
                if (ch == ';') first = 0u;
                else if (!cookie_is_space(ch)) break;
                i++;
            }
            if (i == raw_len) {
                cur->pos = raw_len;
                return emitted;
            }
        }

        int32_t a = i;
        uint16_t state = 0, seen = 0, form = has_side ? 1u : 0u, trimmed = 0;
        uint32_t shape = 0, hash = 2166136261u;
        uint16_t classes = 0;
        for (; i < raw_len; i++) {
            uint8_t ch = raw[i];
            uint64_t sym = sym_tab[ch];
            if (sym & stop_mask) break;
            uint16_t prev = state;
            state = next_tab[((uint32_t)(prev & RAGEL_COOKIE_HEAD_ROW) << head_shift) | (uint8_t)(sym >> 32)];
            if (form != 0) {
                form = side_next[((uint32_t)form << side_shift) | side_class[ch]];
            }
            seen |= state;
            shape += (uint32_t)sym;
            hash = (hash ^ (uint32_t)ch) * 16777619u;
            if (RAGEL_COOKIE_UNLIKELY(state & (RAGEL_COOKIE_HEAD_WORD | RAGEL_COOKIE_HEAD_SPACE | RAGEL_COOKIE_HEAD_COLON))) {
                if ((state & RAGEL_COOKIE_HEAD_SPACE) && !(prev & RAGEL_COOKIE_HEAD_SPACE)) {
                    trimmed = prev;
                }
                if (state & RAGEL_COOKIE_HEAD_WORD) {
                    const ragel_c_cookie_head_out *row = &head_out[state & RAGEL_COOKIE_HEAD_ROW];
                    classes |= row->name_hit;
                    if (RAGEL_COOKIE_UNLIKELY(row->resume != 0)) {
                        *cur = save_cur;
                        return emitted;
                    }
                }
                (void)trimmed;
            }
        }

        /* Bare fragment (missing '=') -> rare, hand off cleanly to Go. */
        if (i == raw_len || raw[i] != '=') {
            *cur = save_cur;
            return emitted;
        }

        uint8_t wire_nul = (cur->wire_active && (seen & RAGEL_COOKIE_HEAD_NUL) != 0) ? 1u : 0u;
        const ragel_c_cookie_head_out *last = &head_out[state & RAGEL_COOKIE_HEAD_ROW];
        uint8_t name_match = ((seen & RAGEL_COOKIE_HEAD_CONTAINS) != 0 || last->exact != 0) ? 1u : 0u;
        uint8_t bad_name = ((seen & RAGEL_COOKIE_HEAD_INVALID) != 0 || i == a) ? 1u : 0u;

        ragel_c_cookie_ev *ev = &out[emitted];
        ev->start = a;
        ev->equal = i;
        ev->end = 0;
        ev->next_pos = 0;
        ev->wire_start = 0;
        ev->wire_end = 0;
        ev->name_shape = shape;
        ev->name_hash = hash;
        ev->value_id = 0;
        ev->name_classes = (uint16_t)(classes | last->name_end);
        ev->wire_done = 0;
        ev->wire_nul = 0;
        ev->assign_depth = 0;
        ev->name_forms = has_side ? side_out[form] : last->forms;
        ev->val_mask0 = 0;
        ev->val_mask1 = 0;
        ev->val_forms = 0;
        ev->extra_forms = 0;
        ev->flags = (first ? RAGEL_COOKIE_EV_FIRST : 0u) |
                    (name_match ? RAGEL_COOKIE_EV_NAME_MATCH : 0u) |
                    (bad_name ? RAGEL_COOKIE_EV_BAD_NAME : 0u) |
                    (g->head_names ? RAGEL_COOKIE_EV_NAME_KNOWN : 0u);

        int32_t vstart = i + 1;
        const uint8_t *b = raw + vstart;
        int32_t blen = raw_len - vstart;
        int32_t vend = -1;
        int32_t wire_skip = 0;

        if (!name_match && i > a) {
            if (g->has_values) {
                ev->flags |= RAGEL_COOKIE_EV_VAL_INDEXED;
                if (blen > 0 && g->val_dict_next[g->val_dict_width + g->val_dict_class[b[0]]] != 0) {
                    vend = cookie_dict_value(g, b, blen, cur->wire_active, ev, &wire_skip, &wire_nul);
                }
            }
            if (vend == -1 && g->has_objects && blen > 0 && b[0] == '%') {
                int oh = cookie_object_head_len(b, blen);
                if (oh == 6 && g->has_obj_plan) {
                    vend = cookie_object_read(g, b, blen, cur->wire_active, ev, &wire_skip, &wire_nul);
                } else if (oh != 0) {
                    *cur = save_cur;
                    return emitted;
                }
            }
            if (vend == -1) {
                if (g->has_forms) {
                    vend = cookie_project_value_from(
                        g, b, blen, 0, 1, 0, 0, 0, 0, cookie_win_start(g),
                        cur->wire_active, ev, &wire_skip, &wire_nul
                    );
                } else {
                    vend = cookie_stop_scan(b, blen, cur->wire_active, &wire_nul);
                }
            }
        } else {
            if (g->has_objects && blen > 0 && b[0] == '%' && cookie_object_head_len(b, blen) != 0) {
                *cur = save_cur;
                return emitted;
            }
            vend = cookie_stop_scan(b, blen, cur->wire_active, &wire_nul);
        }

        if (RAGEL_COOKIE_UNLIKELY(vend < 0)) {
            *cur = save_cur;
            return emitted;
        }

        int32_t stop_i = vstart + vend;
        int32_t end_i = stop_i;
        if (vstart < end_i) {
            const uint64_t edges = (UINT64_C(1) << ' ') | (UINT64_C(1) << '\t') |
                                   (UINT64_C(1) << '\n') | (UINT64_C(1) << '\r') | (UINT64_C(1) << '"');
            if (!(ev->flags & RAGEL_COOKIE_EV_VAL_KNOWN) || (ev->val_mask0 & edges) != 0) {
                while (end_i > vstart && cookie_is_space(raw[end_i - 1])) {
                    ev->flags &= (uint16_t)~(RAGEL_COOKIE_EV_VAL_KNOWN | RAGEL_COOKIE_EV_FORMS_KNOWN);
                    ev->val_mask0 = 0;
                    ev->val_mask1 = 0;
                    ev->val_forms = 0;
                    end_i--;
                }
                if (vstart < end_i) {
                    int left = (raw[vstart] == '"');
                    int right = (raw[end_i - 1] == '"');
                    if (left && right && end_i - vstart >= 2) {
                        ev->flags |= RAGEL_COOKIE_EV_QUOTED;
                    } else if (left || right) {
                        ev->flags |= RAGEL_COOKIE_EV_UNBALANCED;
                    }
                }
            }
        }

        cur->wire_nul |= wire_nul;
        if (cur->wire_active) {
            stop_i += wire_skip;
            if (stop_i >= raw_len || raw[stop_i] == '\n') {
                cur->wire_end = end_i;
                cur->wire_done = 1u;
                cur->pos = stop_i;
            } else {
                cur->wire_end = stop_i + 1;
                cur->pos = stop_i + 1;
            }
        } else {
            cur->pos = (stop_i < raw_len) ? (stop_i + 1) : stop_i;
        }

        ev->end = end_i;
        ev->next_pos = cur->pos;
        ev->wire_start = cur->wire_start;
        ev->wire_end = cur->wire_end;
        ev->wire_done = cur->wire_done;
        ev->wire_nul = cur->wire_nul;
        emitted++;
    }
    return emitted;
}
