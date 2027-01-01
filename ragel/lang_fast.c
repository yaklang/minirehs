#include "lang_fast.h"
#include <stdlib.h>
#include <string.h>

ragel_c_lang_plan *ragel_lang_plan_new(void) {
    return (ragel_c_lang_plan *)calloc(1, sizeof(ragel_c_lang_plan));
}

void ragel_lang_plan_free(ragel_c_lang_plan *p) {
    if (!p) return;
    free(p->run_literals);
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
    const int32_t  clip_at = (view_idx == 0 && unactive != 0) ? p->clip_at : 0;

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
    int32_t  rune_start = 0, rune_end = 0;

    int i = 0;
    for (; i < n; i++) {
        uint8_t b = src[i];
        uint8_t bf = bflags[b];

        if (unactive != 0 && __builtin_expect((forks_v[b] & unactive) != 0, 0)) break;
        if (__builtin_expect(clip_at > 0 && bytes + 1 == clip_at, 0)) break;
        if (has_inline) {
            if (__builtin_expect(b < 128u, 1)) {
                if (__builtin_expect((bf & RAGEL_LBF_INLINE_START) != 0, 0)) break;
            } else if (i >= rune_end) {
                int w = 1;
                if (b >= 0xc2u && b <= 0xf4u) {
                    int rem = n - i;
                    if (b < 0xe0u) {
                        if (rem < 2) break;
                        if (src[i + 1] >= 0x80u && src[i + 1] <= 0xbfu) w = 2;
                    } else if (b < 0xf0u) {
                        uint8_t lo = (b == 0xe0u) ? 0xa0u : 0x80u;
                        uint8_t hi = (b == 0xedu) ? 0x9fu : 0xbfu;
                        if (rem < 2) break;
                        if (src[i + 1] >= lo && src[i + 1] <= hi) {
                            if (rem < 3) break;
                            if (src[i + 2] >= 0x80u && src[i + 2] <= 0xbfu) w = 3;
                        }
                    } else {
                        uint8_t lo = (b == 0xf0u) ? 0x90u : 0x80u;
                        uint8_t hi = (b == 0xf4u) ? 0x8fu : 0xbfu;
                        if (rem < 2) break;
                        if (src[i + 1] >= lo && src[i + 1] <= hi) {
                            if (rem < 3) break;
                            if (src[i + 2] >= 0x80u && src[i + 2] <= 0xbfu) {
                                if (rem < 4) break;
                                if (src[i + 3] >= 0x80u && src[i + 3] <= 0xbfu) w = 4;
                            }
                        }
                    }
                }
                if (w == 1 && (bf & RAGEL_LBF_INLINE_START) != 0) break;
                rune_start = i;
                rune_end = i + w;
            }
        }

        int8_t hv = -1;
        if (has_octets && bytes < p->octet_search) {
            hv = hex_val[b];
            if (__builtin_expect(!oct_prev && hv == p->octet_want0 && (i + 1 == n || hex_val[src[i + 1]] == p->octet_want1), 0)) break;
        }
        uint64_t next_rhist = (radix_hist << 8) | (uint64_t)b;
        if (radix_seek && __builtin_expect((next_rhist & p->radix_lead_mask) == p->radix_lead, 0)) break;

        if (__builtin_expect(has_records && p->rec_direct != 0 && bytes == 1, 0)) {
            uint64_t h2 = head | p->heads1[b];
            if (((uint32_t)(h2 & (h2 >> 32)) & (uint32_t)p->rec_direct) != 0u) break;
        }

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
                uint16_t q = t_fast[((uint32_t)word << t_rshift) | (uint32_t)t_alpha[b]];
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
        if (__builtin_expect((fout & p->order_openers) != 0 || ((prior != 0 || (forms_val & p->order_always_first) != 0) && (fout & p->order_ends) != 0), 0)) break;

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
    st->rune_start = rune_start;
    st->rune_end = rune_end;
    st->word = word;
    st->prefix_st = pfx_st;
    st->anchor_st = anc_st;
    st->form_st = form_st;
    st->in_scope = in_scope;
    st->oct_prev = oct_prev;
    return i;
}

int ragel_lang_plan_set_run(
    ragel_c_lang_plan *p,
    const ragel_c_run_sym *col256,
    const uint16_t *literals, size_t literals_len,
    uint64_t lead_mask, uint64_t start,
    int32_t octets, uint16_t inline_views
) {
    if (!p || !col256) return -1;
    free(p->run_literals);
    p->run_literals = NULL;
    p->run_literals_len = 0;
    memcpy(p->run_col, col256, 256u * sizeof(ragel_c_run_sym));
    if (literals && literals_len > 0) {
        p->run_literals = (uint16_t *)malloc(literals_len * sizeof(uint16_t));
        if (!p->run_literals) return -1;
        memcpy(p->run_literals, literals, literals_len * sizeof(uint16_t));
        p->run_literals_len = (uint32_t)literals_len;
    }
    p->run_lead_mask = lead_mask;
    p->run_start = start;
    p->run_octets = octets;
    p->run_inline = inline_views;
    p->has_run = 1u;
    return 0;
}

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
) {
    const ragel_c_run_sym * restrict col = p->run_col;
    const uint16_t * restrict run_lit = p->run_literals;
    const uint16_t * restrict words = p->terms_fast_trans;
    const uint64_t * restrict t_out = p->terms_out;
    const uint8_t  wshift = p->terms_row_shift & 15u;
    const uint8_t  t_oshift = p->terms_out_shift & 15u;
    const uint16_t * restrict f_next = p->forms_next;
    const uint64_t * restrict f_out = p->forms_out;
    const uint32_t fs = p->forms_stride;
    const uint8_t  * restrict p_alpha = p->prefix_alpha;
    const uint16_t * restrict p_next = p->prefix_next;
    const uint64_t * restrict p_out = p->prefix_out;
    const uint32_t ps = p->prefix_stride;

    const uint64_t lead_mask = p->run_lead_mask;
    const uint64_t lead = st->lead;
    const uint64_t start_mask = p->run_start;
    const int32_t  octets = p->run_octets;
    const uint16_t run_inline = p->run_inline;
    const uint16_t active_watch = (uint16_t)(shared | forks);
    const uint64_t non_after_stop =
        (p->has_counted ? p->counted_trigger : 0u) |
        ((p->has_span_whole || p->span_views != 0u) ? p->span_after : 0u);
    const uint64_t stop_terms = p->triggers | non_after_stop;
    const uint8_t  has_scope = p->has_scope;
    uint8_t        scope_synced = st->scope_synced;
    uint8_t        cur_scope = st->in_scope;

    uint16_t word = st->word;
    uint16_t form = st->form;
    uint16_t prefix = st->prefix;
    uint64_t forms = 0u;
    uint64_t terms0 = 0u, terms1 = 0u, repeated = 0u;
    uint64_t scoped0 = 0u, scoped1 = 0u;
    uint64_t hist = st->hist;
    uint64_t ia = st->ia, ie = st->ie, iu = st->iu;
    uint64_t e0 = st->e0, e1 = st->e1, e2 = st->e2;
    uint64_t ct = st->ct, sv = st->sv;
    uint64_t m0 = 0u, m1 = 0u, m2 = 0u, m3 = 0u;
    uint16_t identity = 0u;
    int32_t  fb = 0, la = 0;
    uint8_t  scope = 0u;
    uint8_t  prev = st->prev;
    int32_t  rune_start = 0, rune_end = 0;

    st->ev_ready = 0u;
    int i = 0;
    for (; i < n; i++) {
        uint8_t b = src[i];
        ragel_c_run_sym c = col[b];
        uint8_t fl = c.flags;
        if (__builtin_expect((fl & RAGEL_RUN_HI) != 0u && !prev && earliest + i < octets && (i + 1 == n || p->hex_val[src[i + 1]] == p->octet_want1), 0)) {
            break;
        }
        uint16_t active = (uint16_t)(c.changed & active_watch);
        if (__builtin_expect(active != 0u, 0)) {
            if (c.lit_off == 0xffffu || i + 1 == n || (active & (uint16_t)~run_lit[(uint32_t)c.lit_off + (uint32_t)src[i + 1]]) != 0u) {
                break;
            }
            identity |= (uint16_t)(active & forks);
        }
        uint64_t h = (hist << 8) | (uint64_t)b;
        uint16_t u = 0u, v = 1u;
        if (__builtin_expect(b < 128u, 1)) {
            if (__builtin_expect((fl & RAGEL_RUN_INLINE) != 0u, 0)) {
                break;
            }
            u = f_next[(uint32_t)form * fs + (uint32_t)c.form];
            v = p_next[(uint32_t)prefix * ps + (uint32_t)p_alpha[b]];
        } else if (run_inline != 0u && i >= rune_end) {
            int w = 1;
            if (b >= 0xc2u && b <= 0xf4u) {
                int rem = n - i;
                if (b < 0xe0u) {
                    if (rem < 2) break;
                    if (src[i + 1] >= 0x80u && src[i + 1] <= 0xbfu) w = 2;
                } else if (b < 0xf0u) {
                    uint8_t lo = (b == 0xe0u) ? 0xa0u : 0x80u;
                    uint8_t hi = (b == 0xedu) ? 0x9fu : 0xbfu;
                    if (rem < 2) break;
                    if (src[i + 1] >= lo && src[i + 1] <= hi) {
                        if (rem < 3) break;
                        if (src[i + 2] >= 0x80u && src[i + 2] <= 0xbfu) w = 3;
                    }
                } else {
                    uint8_t lo = (b == 0xf0u) ? 0x90u : 0x80u;
                    uint8_t hi = (b == 0xf4u) ? 0x8fu : 0xbfu;
                    if (rem < 2) break;
                    if (src[i + 1] >= lo && src[i + 1] <= hi) {
                        if (rem < 3) break;
                        if (src[i + 2] >= 0x80u && src[i + 2] <= 0xbfu) {
                            if (rem < 4) break;
                            if (src[i + 3] >= 0x80u && src[i + 3] <= 0xbfu) w = 4;
                        }
                    }
                }
            }
            if (w == 1 && (fl & RAGEL_RUN_INLINE) != 0u) {
                break;
            }
            rune_start = i;
            rune_end = i + w;
        }
        uint16_t t = words[((uint32_t)word << wshift) | (uint32_t)c.word];
        uint64_t out = f_out[u];
        if (__builtin_expect((h & lead_mask) == lead || (out & start_mask) != 0u || p_out[v] != 0u, 0)) {
            st->ev_word = (uint16_t)(t & 0x7fffu);
            st->ev_form = u;
            st->ev_prefix = v;
            st->ev_ready = 1u;
            break;
        }
        if (__builtin_expect((t & 0x8000u) != 0u, 0)) {
            uint16_t tw = (uint16_t)(t & 0x7fffu);
            uint32_t oid = (uint32_t)(tw >> t_oshift);
            uint64_t ta = t_out[oid * 2];
            uint64_t tc = t_out[oid * 2 + 1];
            if (__builtin_expect((ta & stop_terms) != 0u || (has_scope && !scope_synced), 0)) {
                int must_stop = ((ta & non_after_stop) != 0u) || (has_scope && !scope_synced) || (p->has_after_meta == 0u);
                if (!must_stop) {
                    uint64_t tm = ta & p->triggers;
                    uint16_t lanes = 0u;
                    while (tm) {
                        lanes |= p->after_lanes[__builtin_ctzll(tm)];
                        tm &= tm - 1u;
                    }
                    int32_t min_pos = earliest + i + 1;
                    int has_next = (i + 1 < n) && (src[i + 1] < 128u) &&
                                   ((col[src[i + 1]].changed & active_watch) == 0u);
                    uint8_t nb = has_next ? src[i + 1] : 0u;
                    while (lanes) {
                        int j = __builtin_ctz(lanes);
                        lanes &= (uint16_t)(lanes - 1u);
                        if (p->after_limit[j] > 0 && min_pos > p->after_limit[j]) {
                            continue;
                        }
                        if (has_next && ((p->after_first_mask[j][nb >> 6] >> (nb & 63u)) & 1u) == 0u) {
                            continue;
                        }
                        must_stop = 1;
                        break;
                    }
                }
                if (must_stop) {
                    st->ev_word = tw;
                    st->ev_form = u;
                    st->ev_prefix = v;
                    st->ev_ready = 1u;
                    break;
                }
            }
            repeated |= (terms0 & ta);
            terms0 |= ta;
            terms1 |= tc;
            if (has_scope && cur_scope && (fl & RAGEL_RUN_CLOSE) == 0u) {
                scoped0 |= ta;
                scoped1 |= tc;
            }
            t = tw;
        }
        word = t;
        form = u;
        prefix = v;
        hist = h;
        forms |= out;
        uint64_t bit = UINT64_C(1) << (b & 63u);
        if (b < 128u) {
            if (b < 64u) m0 |= bit; else m1 |= bit;
        } else {
            if (b < 192u) m2 |= bit; else m3 |= bit;
        }
        prev = (uint8_t)((fl & RAGEL_RUN_HEX) != 0u);
        if (__builtin_expect((fl & (RAGEL_RUN_OPEN | RAGEL_RUN_CLOSE | RAGEL_RUN_BEFORE | RAGEL_RUN_AFTER)) != 0u, 0)) {
            if ((fl & RAGEL_RUN_BEFORE) != 0u && fb == 0) fb = i + 1;
            if ((fl & RAGEL_RUN_AFTER) != 0u) la = i + 1;
            if ((fl & (RAGEL_RUN_OPEN | RAGEL_RUN_CLOSE)) != 0u) {
                if (fl & RAGEL_RUN_CLOSE) cur_scope = 0u;
                if (fl & RAGEL_RUN_OPEN) cur_scope = 1u;
                scope = cur_scope ? RAGEL_RUN_OPEN : RAGEL_RUN_CLOSE;
                scope_synced = 1u;
            }
        }
        uint64_t x = (uint64_t)c.look;
        ia = (ia << 1) | (x & 1u);
        ie = (ie << 1) | ((x >> 1) & 1u);
        iu = (iu << 1) | ((x >> 2) & 1u);
        e0 = (e0 << 1) | ((x >> 3) & 1u);
        e1 = (e1 << 1) | ((x >> 4) & 1u);
        e2 = (e2 << 1) | ((x >> 5) & 1u);
        ct = (ct << 1) | ((x >> 6) & 1u);
        sv = (sv << 1) | (x >> 7);
    }

    if (i > 0 && rec_prefix) {
        int start = (i > 32) ? (i - 32) : 0;
        for (int j = start; j < i; j++) {
            rec_prefix[(k + j) & 31] = src[j];
        }
    }

    st->word = word;
    st->form = form;
    st->prefix = prefix;
    st->identity = identity;
    if (i == 0) {
        return 0;
    }
    st->mask0 = m0; st->mask1 = m1; st->mask2 = m2; st->mask3 = m3;
    st->forms = forms;
    st->terms0 = terms0; st->terms1 = terms1; st->repeated = repeated;
    st->scoped0 = scoped0; st->scoped1 = scoped1;
    st->hist = hist;
    st->ia = ia; st->ie = ie; st->iu = iu;
    st->e0 = e0; st->e1 = e1; st->e2 = e2;
    st->ct = ct; st->sv = sv;
    st->fb = fb; st->la = la;
    st->scope = scope;
    st->prev = prev;
    st->rune_start = rune_start;
    st->rune_end = rune_end;
    return i;
}

int ragel_lang_prefix_records(
    const ragel_c_lang_plan * restrict p,
    const uint8_t * restrict src,
    int n,
    ragel_c_prefix_state * restrict st,
    uint8_t * restrict rec_prefix
) {
    const uint8_t  * restrict bflags = p->bflags;
    const uint8_t  * restrict int_cls = p->interior_cls;
    const uint8_t  * restrict p_alpha = p->prefix_alpha;
    const uint16_t * restrict p_next = p->prefix_next;
    const uint64_t * restrict p_out = p->prefix_out;
    const uint32_t p_stride = p->prefix_stride;
    const uint64_t rec_mask = p->rec_mask;
    const uint8_t  has_rec_boundary = p->has_rec_boundary;
    const uint8_t  has_rec_interior = p->has_rec_interior;

    uint64_t prefix_val = st->prefix_val;
    uint64_t remain = st->remain;
    uint64_t ia = st->int_allowed, ie = st->int_ends, iu = st->int_unique;
    uint64_t ir0 = st->int_req0, ir1 = st->int_req1, ir2 = st->int_req2;
    int32_t  bytes = st->bytes;
    int32_t  rec_fb = st->rec_first_before, rec_la = st->rec_last_after;
    uint16_t pfx_st = st->prefix_st;

    int i = 0;
    for (; i < n; i++) {
        uint8_t b = src[i];
        uint16_t cur_p = (bytes == 0) ? 1u : pfx_st;
        uint16_t next_pfx = (b < 128u) ? p_next[(uint32_t)cur_p * p_stride + (uint32_t)p_alpha[b]] : 1u;
        uint64_t pfx_hits = p_out[next_pfx];
        if (__builtin_expect((pfx_hits & rec_mask) != 0u, 0)) {
            break;
        }
        uint8_t bf = bflags[b];
        if (remain != 0u) {
            if (bf & RAGEL_LBF_PREFIX_CONT) remain >>= 1;
            else remain = 0u;
        }
        pfx_st = next_pfx;
        if (has_rec_boundary) {
            if (rec_fb == 0 && (bf & RAGEL_LBF_REC_BEFORE)) rec_fb = bytes + 1;
            if (bf & RAGEL_LBF_REC_AFTER) rec_la = bytes + 1;
        }
        if (has_rec_interior) {
            uint64_t x = (uint64_t)int_cls[b];
            ia  = (ia  << 1) | (x & 1u);
            ie  = (ie  << 1) | ((x >> 1) & 1u);
            iu  = (iu  << 1) | ((x >> 2) & 1u);
            ir0 = (ir0 << 1) | ((x >> 3) & 1u);
            ir1 = (ir1 << 1) | ((x >> 4) & 1u);
            ir2 = (ir2 << 1) | ((x >> 5) & 1u);
        }
        remain |= pfx_hits;
        prefix_val |= (remain & 1ULL);
        bytes++;
    }

    if (rec_prefix && i > 0) {
        int start = (i > 32) ? (i - 32) : 0;
        int32_t base_at = st->bytes;
        for (int j = start; j < i; j++) {
            rec_prefix[(base_at + j) & 31] = src[j];
        }
    }

    st->prefix_val = prefix_val;
    st->remain = remain;
    st->int_allowed = ia; st->int_ends = ie; st->int_unique = iu;
    st->int_req0 = ir0; st->int_req1 = ir1; st->int_req2 = ir2;
    st->bytes = bytes;
    st->rec_first_before = rec_fb;
    st->rec_last_after = rec_la;
    st->prefix_st = pfx_st;
    return i;
}
