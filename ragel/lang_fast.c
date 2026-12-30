#include "lang_fast.h"
#include <stdlib.h>
#include <string.h>

ragel_c_lang_plan *ragel_lang_plan_new(void) {
    return (ragel_c_lang_plan *)calloc(1, sizeof(ragel_c_lang_plan));
}

void ragel_lang_plan_free(ragel_c_lang_plan *p) {
    if (!p) return;
    free(p->terms_fast_trans);
    free(p->terms_trans);
    free(p->terms_out);
    free(p->forms_next);
    free(p->forms_out);
    free(p->prefix_next);
    free(p->prefix_out);
    free(p->anchor_next);
    free(p->anchor_out);
    free(p);
}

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
) {
    if (!p) return -1;
    if (terms_fast_trans && terms_fast_len > 0) {
        p->terms_fast_trans = (uint16_t *)malloc(terms_fast_len * sizeof(uint16_t));
        if (!p->terms_fast_trans) return -1;
        memcpy(p->terms_fast_trans, terms_fast_trans, terms_fast_len * sizeof(uint16_t));
    }
    if (terms_trans && terms_trans_len > 0) {
        p->terms_trans = (uint16_t *)malloc(terms_trans_len * sizeof(uint16_t));
        if (!p->terms_trans) return -1;
        memcpy(p->terms_trans, terms_trans, terms_trans_len * sizeof(uint16_t));
    }
    if (terms_out && terms_out_pairs > 0) {
        p->terms_out = (uint64_t *)malloc(terms_out_pairs * 2 * sizeof(uint64_t));
        if (!p->terms_out) return -1;
        memcpy(p->terms_out, terms_out, terms_out_pairs * 2 * sizeof(uint64_t));
    }
    if (forms_next && forms_next_len > 0) {
        p->forms_next = (uint16_t *)malloc(forms_next_len * sizeof(uint16_t));
        if (!p->forms_next) return -1;
        memcpy(p->forms_next, forms_next, forms_next_len * sizeof(uint16_t));
    }
    if (forms_out && forms_out_len > 0) {
        p->forms_out = (uint64_t *)malloc(forms_out_len * sizeof(uint64_t));
        if (!p->forms_out) return -1;
        memcpy(p->forms_out, forms_out, forms_out_len * sizeof(uint64_t));
    }
    if (prefix_next && prefix_next_len > 0) {
        p->prefix_next = (uint16_t *)malloc(prefix_next_len * sizeof(uint16_t));
        if (!p->prefix_next) return -1;
        memcpy(p->prefix_next, prefix_next, prefix_next_len * sizeof(uint16_t));
    }
    if (prefix_out && prefix_out_len > 0) {
        p->prefix_out = (uint64_t *)malloc(prefix_out_len * sizeof(uint64_t));
        if (!p->prefix_out) return -1;
        memcpy(p->prefix_out, prefix_out, prefix_out_len * sizeof(uint64_t));
    }
    if (anchor_next && anchor_next_len > 0) {
        p->anchor_next = (uint16_t *)malloc(anchor_next_len * sizeof(uint16_t));
        if (!p->anchor_next) return -1;
        memcpy(p->anchor_next, anchor_next, anchor_next_len * sizeof(uint16_t));
    }
    if (anchor_out && anchor_out_len > 0) {
        p->anchor_out = (uint64_t *)malloc(anchor_out_len * sizeof(uint64_t));
        if (!p->anchor_out) return -1;
        memcpy(p->anchor_out, anchor_out, anchor_out_len * sizeof(uint64_t));
    }
    return 0;
}

int ragel_lang_view_run(
    const ragel_c_lang_plan * restrict p,
    int view_idx,
    uint16_t active_mask,
    const uint8_t * restrict src,
    int n,
    ragel_c_lang_state * restrict st,
    uint8_t * restrict rec_prefix
) {
    const uint16_t vbit = (uint16_t)(1u << (unsigned)view_idx);
    const uint16_t * restrict forks_v = p->forks[view_idx];
    const uint16_t unactive = (uint16_t)(~active_mask);
    const uint8_t  has_octets = (p->octets_views & vbit) != 0;
    const uint8_t  has_records = (p->records_views & vbit) != 0;
    const uint8_t  has_inline = (p->inline_views & vbit) != 0;
    const uint8_t  has_span_values = (p->span_views & vbit) != 0;
    const int32_t  clip_at = (view_idx == 0) ? p->clip_at : 0;

    const uint8_t  * restrict bflags = p->bflags;
    const uint8_t  * restrict int_cls = p->interior_cls;
    const int8_t   * restrict hex_val = p->hex_val;
    const uint8_t  * restrict t_alpha = p->terms_alpha;
    const uint16_t * restrict t_fast = p->terms_fast_trans;
    const uint16_t * restrict t_trans = p->terms_trans;
    const uint64_t * restrict t_out = p->terms_out;
    const uint8_t  t_rshift = p->terms_row_shift & 15u;
    const uint8_t  t_oshift = p->terms_out_shift & 15u;

    const uint8_t  * restrict f_alpha = p->forms_alpha;
    const uint16_t * restrict f_next = p->forms_next;
    const uint64_t * restrict f_out = p->forms_out;
    const uint32_t f_stride = p->forms_stride;

    const uint8_t  * restrict p_alpha = p->prefix_alpha;
    const uint16_t * restrict p_next = p->prefix_next;
    const uint64_t * restrict p_out = p->prefix_out;
    const uint32_t p_stride = p->prefix_stride;

    const uint8_t  * restrict a_alpha = p->anchor_alpha;
    const uint16_t * restrict a_next = p->anchor_next;
    const uint64_t * restrict a_out = p->anchor_out;
    const uint32_t a_stride = p->anchor_stride;

    uint64_t mask0 = st->mask0, mask1 = st->mask1, mask2 = st->mask2, mask3 = st->mask3;
    uint64_t terms0 = st->terms0, terms1 = st->terms1, repeated = st->repeated;
    uint64_t scoped0 = st->scoped0, scoped1 = st->scoped1;
    uint64_t prefix_val = st->prefix_val;
    uint64_t head = st->head;
    uint64_t forms_val = st->forms_val;
    int32_t  bytes = st->bytes;

    uint64_t remain = st->remain;
    uint64_t prior = st->prior;
    uint64_t counted_prec = st->counted_prec;
    uint64_t span_reject = st->span_reject;
    uint64_t radix_hist = st->radix_hist;

    uint64_t ia = st->int_allowed, ie = st->int_ends, iu = st->int_unique;
    uint64_t ir0 = st->int_req0, ir1 = st->int_req1, ir2 = st->int_req2;
    int32_t  rec_fb = st->rec_first_before, rec_la = st->rec_last_after;

    uint16_t word = st->word;
    uint16_t pfx_st = st->prefix_st;
    uint16_t anc_st = st->anchor_st;
    uint32_t form_st = st->form_st;
    uint8_t  in_scope = st->in_scope;
    uint8_t  oct_prev = st->oct_prev;
    const uint8_t radix_seek = (p->has_radix && st->radix_phase == 0) ? 1 : 0;

    int i = 0;
    for (; i < n; i++) {
        uint8_t b = src[i];
        uint8_t bf = bflags[b];

        if (__builtin_expect((forks_v[b] & unactive) != 0, 0)) break;
        if (__builtin_expect(clip_at > 0 && bytes + 1 == clip_at, 0)) break;
        if (__builtin_expect(has_inline && (b >= 128 || (bf & RAGEL_LBF_INLINE_START)), 0)) break;

        int8_t hv = -1;
        if (has_octets && bytes < p->octet_search) {
            hv = hex_val[b];
            if (__builtin_expect(!oct_prev && hv == p->octet_want0, 0)) break;
        }
        uint64_t next_rhist = (radix_hist << 8) | (uint64_t)b;
        if (radix_seek && __builtin_expect((next_rhist & p->radix_lead_mask) == p->radix_lead, 0)) break;

        if (__builtin_expect(has_records && p->rec_direct != 0 && bytes == 1, 0)) break;

        uint16_t next_pfx = pfx_st;
        uint64_t pfx_hits = 0;
        int do_pfx = p->has_prefix && (prefix_val == 0 || has_records);
        if (do_pfx) {
            uint16_t cur_p = (bytes == 0) ? 1u : pfx_st;
            if (b < 128) {
                next_pfx = p_next[(uint32_t)cur_p * p_stride + (uint32_t)p_alpha[b]];
            } else {
                next_pfx = 1u;
            }
            pfx_hits = p_out[next_pfx];
            if (__builtin_expect(pfx_hits != 0, 0)) {
                if (p->has_prefix_capture) break;
                if (has_records && (pfx_hits & p->rec_mask) != 0) break;
            }
        }

        uint16_t next_word = word;
        uint64_t ta = 0, tc = 0;
        if (p->has_terms) {
            if (t_fast) {
                uint16_t q = t_fast[(uint32_t)word | (uint32_t)t_alpha[b]];
                next_word = q & 32767u;
                if (__builtin_expect(q >= 32768u, 0)) {
                    uint32_t oid = (uint32_t)(next_word >> t_oshift);
                    ta = t_out[oid * 2];
                    tc = t_out[oid * 2 + 1];
                }
            } else {
                uint32_t row = (uint32_t)word;
                if (t_rshift) row <<= t_rshift;
                next_word = t_trans[row | (uint32_t)t_alpha[b]];
                uint32_t oid = (uint32_t)(next_word >> t_oshift);
                ta = t_out[oid * 2];
                tc = t_out[oid * 2 + 1];
            }
            if (__builtin_expect(ta != 0, 0)) {
                if (p->has_counted && (ta & p->counted_trigger) != 0) break;
                if ((ta & p->triggers) != 0) break;
                if ((has_span_values || p->has_span_whole) && (ta & p->span_after) != 0) break;
            }
        }

        uint32_t next_form = form_st;
        uint16_t next_anc = anc_st;
        uint64_t fout = 0;
        if (p->has_forms) {
            if (b < 128) {
                next_form = (uint32_t)f_next[form_st * f_stride + (uint32_t)f_alpha[b]];
            } else {
                next_form = 0;
            }
            fout = f_out[next_form];
        }
        if (p->has_anchor && (bytes == 0 || anc_st != 0)) {
            uint16_t cur_a = (bytes == 0) ? 1u : anc_st;
            next_anc = a_next[(uint32_t)cur_a * a_stride + (uint32_t)a_alpha[b]];
            fout |= a_out[next_anc];
        }
        if (__builtin_expect((fout & p->order_watch) != 0, 0)) break;

        if (has_octets && bytes < p->octet_search) {
            oct_prev = (hv >= 0) ? 1 : 0;
        }
        if (do_pfx) {
            if (remain != 0) {
                if (bf & RAGEL_LBF_PREFIX_CONT) remain >>= 1;
                else remain = 0;
            }
            pfx_st = next_pfx;
            if (has_records) {
                if (p->has_rec_boundary) {
                    if (rec_fb == 0 && (bf & RAGEL_LBF_REC_BEFORE)) rec_fb = bytes + 1;
                    if (bf & RAGEL_LBF_REC_AFTER) rec_la = bytes + 1;
                }
                if (p->has_rec_interior) {
                    uint64_t x = (uint64_t)int_cls[b];
                    ia  = (ia  << 1) | (x & 1u);
                    ie  = (ie  << 1) | ((x >> 1) & 1u);
                    iu  = (iu  << 1) | ((x >> 2) & 1u);
                    ir0 = (ir0 << 1) | ((x >> 3) & 1u);
                    ir1 = (ir1 << 1) | ((x >> 4) & 1u);
                    ir2 = (ir2 << 1) | ((x >> 5) & 1u);
                }
            }
            remain |= pfx_hits;
            prefix_val |= (remain & 1ULL);
        }
        if (radix_seek) {
            radix_hist = next_rhist;
        }
        if (__builtin_expect(bytes < 2, 0)) {
            head |= (bytes == 0) ? p->heads0[b] : p->heads1[b];
        }
        bytes++;
        uint64_t bit = 1ULL << (b & 63);
        if (b < 64) mask0 |= bit;
        else if (b < 128) mask1 |= bit;
        else if (b < 192) mask2 |= bit;
        else mask3 |= bit;

        if (p->has_terms) {
            word = next_word;
            if (__builtin_expect((ta | tc) != 0, 0)) {
                repeated |= terms0 & ta;
                terms0 |= ta;
                terms1 |= tc;
            }
            if (p->has_counted) {
                counted_prec = (counted_prec << 1) | ((bf & RAGEL_LBF_COUNTED_BND) ? 1ULL : 0ULL);
            }
            if (p->has_scope) {
                if (in_scope) {
                    if (bf & RAGEL_LBF_SCOPE_END) {
                        in_scope = 0;
                    } else if (__builtin_expect((ta | tc) != 0, 0)) {
                        scoped0 |= ta;
                        scoped1 |= tc;
                    }
                }
                if (bf & RAGEL_LBF_SCOPE_BEGIN) {
                    in_scope = 1;
                }
            }
            if (has_span_values) {
                span_reject = (span_reject << 1) | ((bf & RAGEL_LBF_SPAN_BEFORE) ? 1ULL : 0ULL);
            }
        }

        if (p->has_forms || p->has_anchor) {
            form_st = next_form;
            anc_st = next_anc;
            if (__builtin_expect(prior != 0, 0)) {
                prior &= ~p->clear_order[b];
            }
            forms_val |= fout;
        }
    }

    if (has_records && rec_prefix && i > 0) {
        int start = (i > 32) ? (i - 32) : 0;
        int32_t base_at = st->bytes;
        for (int j = start; j < i; j++) {
            rec_prefix[(base_at + j) & 31] = src[j];
        }
    }

    st->mask0 = mask0; st->mask1 = mask1; st->mask2 = mask2; st->mask3 = mask3;
    st->terms0 = terms0; st->terms1 = terms1; st->repeated = repeated;
    st->scoped0 = scoped0; st->scoped1 = scoped1;
    st->prefix_val = prefix_val;
    st->head = head;
    st->forms_val = forms_val;
    st->bytes = bytes;
    st->remain = remain;
    st->prior = prior;
    st->counted_prec = counted_prec;
    st->span_reject = span_reject;
    st->radix_hist = radix_hist;
    st->int_allowed = ia; st->int_ends = ie; st->int_unique = iu;
    st->int_req0 = ir0; st->int_req1 = ir1; st->int_req2 = ir2;
    st->rec_first_before = rec_fb;
    st->rec_last_after = rec_la;
    st->word = word;
    st->prefix_st = pfx_st;
    st->anchor_st = anc_st;
    st->form_st = form_st;
    st->in_scope = in_scope;
    st->oct_prev = oct_prev;
    return i;
}
