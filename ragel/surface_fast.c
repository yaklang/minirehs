#include "surface_fast.h"
#include <stdlib.h>
#include <string.h>

#if defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#define RAGEL_SURF_NEON 1

static const uint64_t surf_ascii_mask128[128][2] __attribute__((aligned(16))) = {
    { UINT64_C(1) << 0, 0 },  { UINT64_C(1) << 1, 0 },  { UINT64_C(1) << 2, 0 },  { UINT64_C(1) << 3, 0 },
    { UINT64_C(1) << 4, 0 },  { UINT64_C(1) << 5, 0 },  { UINT64_C(1) << 6, 0 },  { UINT64_C(1) << 7, 0 },
    { UINT64_C(1) << 8, 0 },  { UINT64_C(1) << 9, 0 },  { UINT64_C(1) << 10, 0 }, { UINT64_C(1) << 11, 0 },
    { UINT64_C(1) << 12, 0 }, { UINT64_C(1) << 13, 0 }, { UINT64_C(1) << 14, 0 }, { UINT64_C(1) << 15, 0 },
    { UINT64_C(1) << 16, 0 }, { UINT64_C(1) << 17, 0 }, { UINT64_C(1) << 18, 0 }, { UINT64_C(1) << 19, 0 },
    { UINT64_C(1) << 20, 0 }, { UINT64_C(1) << 21, 0 }, { UINT64_C(1) << 22, 0 }, { UINT64_C(1) << 23, 0 },
    { UINT64_C(1) << 24, 0 }, { UINT64_C(1) << 25, 0 }, { UINT64_C(1) << 26, 0 }, { UINT64_C(1) << 27, 0 },
    { UINT64_C(1) << 28, 0 }, { UINT64_C(1) << 29, 0 }, { UINT64_C(1) << 30, 0 }, { UINT64_C(1) << 31, 0 },
    { UINT64_C(1) << 32, 0 }, { UINT64_C(1) << 33, 0 }, { UINT64_C(1) << 34, 0 }, { UINT64_C(1) << 35, 0 },
    { UINT64_C(1) << 36, 0 }, { UINT64_C(1) << 37, 0 }, { UINT64_C(1) << 38, 0 }, { UINT64_C(1) << 39, 0 },
    { UINT64_C(1) << 40, 0 }, { UINT64_C(1) << 41, 0 }, { UINT64_C(1) << 42, 0 }, { UINT64_C(1) << 43, 0 },
    { UINT64_C(1) << 44, 0 }, { UINT64_C(1) << 45, 0 }, { UINT64_C(1) << 46, 0 }, { UINT64_C(1) << 47, 0 },
    { UINT64_C(1) << 48, 0 }, { UINT64_C(1) << 49, 0 }, { UINT64_C(1) << 50, 0 }, { UINT64_C(1) << 51, 0 },
    { UINT64_C(1) << 52, 0 }, { UINT64_C(1) << 53, 0 }, { UINT64_C(1) << 54, 0 }, { UINT64_C(1) << 55, 0 },
    { UINT64_C(1) << 56, 0 }, { UINT64_C(1) << 57, 0 }, { UINT64_C(1) << 58, 0 }, { UINT64_C(1) << 59, 0 },
    { UINT64_C(1) << 60, 0 }, { UINT64_C(1) << 61, 0 }, { UINT64_C(1) << 62, 0 }, { UINT64_C(1) << 63, 0 },
    { 0, UINT64_C(1) << 0 },  { 0, UINT64_C(1) << 1 },  { 0, UINT64_C(1) << 2 },  { 0, UINT64_C(1) << 3 },
    { 0, UINT64_C(1) << 4 },  { 0, UINT64_C(1) << 5 },  { 0, UINT64_C(1) << 6 },  { 0, UINT64_C(1) << 7 },
    { 0, UINT64_C(1) << 8 },  { 0, UINT64_C(1) << 9 },  { 0, UINT64_C(1) << 10 }, { 0, UINT64_C(1) << 11 },
    { 0, UINT64_C(1) << 12 }, { 0, UINT64_C(1) << 13 }, { 0, UINT64_C(1) << 14 }, { 0, UINT64_C(1) << 15 },
    { 0, UINT64_C(1) << 16 }, { 0, UINT64_C(1) << 17 }, { 0, UINT64_C(1) << 18 }, { 0, UINT64_C(1) << 19 },
    { 0, UINT64_C(1) << 20 }, { 0, UINT64_C(1) << 21 }, { 0, UINT64_C(1) << 22 }, { 0, UINT64_C(1) << 23 },
    { 0, UINT64_C(1) << 24 }, { 0, UINT64_C(1) << 25 }, { 0, UINT64_C(1) << 26 }, { 0, UINT64_C(1) << 27 },
    { 0, UINT64_C(1) << 28 }, { 0, UINT64_C(1) << 29 }, { 0, UINT64_C(1) << 30 }, { 0, UINT64_C(1) << 31 },
    { 0, UINT64_C(1) << 32 }, { 0, UINT64_C(1) << 33 }, { 0, UINT64_C(1) << 34 }, { 0, UINT64_C(1) << 35 },
    { 0, UINT64_C(1) << 36 }, { 0, UINT64_C(1) << 37 }, { 0, UINT64_C(1) << 38 }, { 0, UINT64_C(1) << 39 },
    { 0, UINT64_C(1) << 40 }, { 0, UINT64_C(1) << 41 }, { 0, UINT64_C(1) << 42 }, { 0, UINT64_C(1) << 43 },
    { 0, UINT64_C(1) << 44 }, { 0, UINT64_C(1) << 45 }, { 0, UINT64_C(1) << 46 }, { 0, UINT64_C(1) << 47 },
    { 0, UINT64_C(1) << 48 }, { 0, UINT64_C(1) << 49 }, { 0, UINT64_C(1) << 50 }, { 0, UINT64_C(1) << 51 },
    { 0, UINT64_C(1) << 52 }, { 0, UINT64_C(1) << 53 }, { 0, UINT64_C(1) << 54 }, { 0, UINT64_C(1) << 55 },
    { 0, UINT64_C(1) << 56 }, { 0, UINT64_C(1) << 57 }, { 0, UINT64_C(1) << 58 }, { 0, UINT64_C(1) << 59 },
    { 0, UINT64_C(1) << 60 }, { 0, UINT64_C(1) << 61 }, { 0, UINT64_C(1) << 62 }, { 0, UINT64_C(1) << 63 }
};

#if defined(__aarch64__) && defined(__AARCH64EL__)
static inline uint64_t surf_win16_from_cats(uint8x16_t cats) {
    uint8x16_t c0 = vtstq_u8(cats, vdupq_n_u8(0x01u));
    uint8x16_t c1 = vtstq_u8(cats, vdupq_n_u8(0x02u));
    uint8x16_t c2 = vtstq_u8(cats, vdupq_n_u8(0x04u));
    uint8x16_t c3 = vtstq_u8(cats, vdupq_n_u8(0x08u));
    uint8x16_t c4 = vtstq_u8(cats, vdupq_n_u8(0x10u));
    uint8x16_t c5 = vtstq_u8(cats, vdupq_n_u8(0x20u));
    uint8x16_t c6 = vtstq_u8(cats, vdupq_n_u8(0x40u));
    uint8x16_t c7 = vcltq_s8(vreinterpretq_s8_u8(cats), vdupq_n_s8(0));
    uint8x16_t p01 = vpaddq_u8(c0, c1);
    uint8x16_t p23 = vpaddq_u8(c2, c3);
    uint8x16_t p45 = vpaddq_u8(c4, c5);
    uint8x16_t p67 = vpaddq_u8(c6, c7);
    uint8x16_t q03 = vpaddq_u8(p01, p23);
    uint8x16_t q47 = vpaddq_u8(p45, p67);
    uint8x16_t r07 = vpaddq_u8(q03, q47);
    uint8x16_t s07 = vpaddq_u8(r07, r07);
    int8x8_t cnt8 = vneg_s8(vreinterpret_s8_u8(vget_low_u8(s07)));
    return vget_lane_u64(vreinterpret_u64_s8(cnt8), 0);
}
#endif
#endif

ragel_c_surface_plan *ragel_surface_plan_new(void) {
    return (ragel_c_surface_plan *)calloc(1, sizeof(ragel_c_surface_plan));
}

void ragel_surface_plan_free(ragel_c_surface_plan *p) { free(p); }

static inline void surf_win_consider(uint64_t win_prev, uint64_t win_cur, uint64_t *win_best,
                                     int32_t *win_end, uint32_t end) {
    uint64_t w = win_prev + win_cur;
    if (*win_end == 0 || (w >> 56) > (*win_best >> 56)) {
        *win_best = w;
        *win_end = (int32_t)end;
    }
}

static inline uint8_t surf_step_utf8(const ragel_c_surface_plan *p, uint8_t state, uint8_t b) {
    return p->utf8_trans[(uint32_t)state + (uint32_t)p->utf8_class[b]];
}

// Only transitions touching a pending lexical state need the full
// delimiter machine. The next ordinary symbol uses the same cursor.
static inline int surface_pending(const ragel_c_surface_state *st) {
    return st->pending | st->line | st->block | st->infix | st->escape |
           (st->utf8 != 0u && st->utf8 != 12u);
}

static __attribute__((always_inline)) inline int surface_transition(const ragel_c_surface_plan *p, ragel_c_surface_state *st, uint8_t prev,
                              uint8_t last, uint8_t b, ragel_c_surface_fast fop) {
    if (p->check_utf8 && st->utf8 != 12u && (b >= 128u || st->utf8 != 0u)) {
        st->utf8 = surf_step_utf8(p, st->utf8, b);
    }
    int8_t q = fop.paren;
    if (q > 0) {
        st->dirty_parens = 1;
        uint32_t lv = ++st->levels[q - 1];
        if (lv > st->v_depth) st->v_depth = lv;
    } else if (q < 0 && st->levels[-q - 1] != 0u) {
        st->levels[-q - 1]--;
    }
    if ((st->v_words & p->t_interior) != 0u) {
        st->prior_marker = 1;
    }

    if (st->line) {
        if (b == p->line_end) st->line = 0;
    } else if (st->block) {
        if (st->tail && b == p->block_close[1]) {
            st->block = 0;
            st->tail = 0;
        } else {
            st->tail = (uint8_t)(b == p->block_close[0]);
        }
    } else {
        if (st->infix) {
            st->infix = 0;
            if (fop.flags & RAGEL_SOP_ALPHA) st->quote = 0;
        }
        if (st->quote != 0u) {
            if (st->escape) {
                st->escape = 0;
            } else if (p->esc_char != 0u && b == p->esc_char) {
                st->escape = 1;
            } else if (b == st->quote) {
                st->quote = 0;
            }
        } else {
            int entered_comment = 0;
            if (st->pending) {
                st->pending = 0;
                if (st->maybe_line && b == p->line_open[1]) {
                    st->line = 1;
                    entered_comment = 1;
                } else if (p->has_block_open && last == p->block_open[0] && b == p->block_open[1]) {
                    st->block = 1;
                    entered_comment = 1;
                }
            }
            if (!entered_comment) {
                st->maybe_line =
                    (uint8_t)(p->has_line_open && b == p->line_open[0] &&
                              (p->except_before_line == 0u || last != p->except_before_line));
                st->pending = (uint8_t)(st->maybe_line || (p->has_block_open && b == p->block_open[0]));
                if (fop.flags & RAGEL_SOP_QUOTE) {
                    st->quote = b;
                    st->infix =
                        (uint8_t)(b == p->infix_char && (p->fops[last].flags & RAGEL_SOP_ALPHA) != 0u &&
                                  ((p->fops[last].flags & RAGEL_SOP_PREFIX) == 0u ||
                                   (p->fops[prev].flags & RAGEL_SOP_ALPHA) != 0u));
                } else if (q > 0) {
                    st->dirty_parens = 1;
                    st->counts[q - 1]++;
                    st->v_imbalance++;
                } else if (q < 0) {
                    if (st->counts[-q - 1] > 0u) {
                        st->counts[-q - 1]--;
                        st->v_imbalance--;
                    } else {
                        st->v_imbalance++;
                    }
                }
            }
        }
    }
    return surface_pending(st);
}

int ragel_surface_only_run(const ragel_c_surface_plan *restrict p, const uint8_t *restrict src, int cap,
                           const uint16_t *restrict row_table, uint16_t edge_id,
                           ragel_c_surface_state *restrict st, ragel_c_surface_run *restrict rc,
                           uint8_t *restrict dst, const uint8_t *restrict skip,
                           intptr_t *restrict run_counts, const uint8_t *restrict classes,
                           uint64_t *restrict edges, int lean) {
    if (cap <= 0) return 0;

    const ragel_c_surface_fast *restrict fops = p->fops;
    const uint16_t *restrict surf_flags_tab = p->surf_flags;
    const uint8_t check_utf8 = p->check_utf8;
    const uint8_t syntax = p->do_syntax;
    const int skip_hist = (lean != 0 && run_counts == NULL);
    uint32_t hist[256];
    if (!skip_hist) {
        memset(hist, 0, sizeof(hist));
    }
    uint64_t lm0 = st->m0, lm1 = st->m1, lm2 = st->m2, lm3 = st->m3;
#ifdef RAGEL_SURF_NEON
    const uint64_t *restrict win_lut = p->win_lut;
    uint32_t h1[256], h2[256], h3[256];
    const int use_hist4 = (!skip_hist && lean && syntax && row_table == NULL && cap >= 256);
    if (use_hist4) {
        memset(h1, 0, sizeof(h1));
        memset(h2, 0, sizeof(h2));
        memset(h3, 0, sizeof(h3));
    }
    uint64x2_t lm_vec = vdupq_n_u64(0u);
    const uint8x16_t win_lo = vld1q_u8(p->win_lo);
    const uint8x16_t win_hi = vld1q_u8(p->win_hi);
#if defined(__aarch64__) && defined(__AARCH64EL__)
    const int use_neon_win = (p->win_byte_ok != 0u);
    const uint8x16x4_t wt0 = { { vld1q_u8(p->win_byte), vld1q_u8(p->win_byte + 16),
                                 vld1q_u8(p->win_byte + 32), vld1q_u8(p->win_byte + 48) } };
    const uint8x16x4_t wt1 = { { vld1q_u8(p->win_byte + 64), vld1q_u8(p->win_byte + 80),
                                 vld1q_u8(p->win_byte + 96), vld1q_u8(p->win_byte + 112) } };
    const uint8x16_t v64 = vdupq_n_u8(64u);
#endif
#endif

#ifdef RAGEL_SURF_NEON
    uint8_t sep_bytes[4] = {0, 0, 0, 0};
    int n_seps = 0;
    if (edges != NULL && classes != NULL) {
        for (int b = 0; b < 256; b++) {
            if (classes[b] != 0) {
                if (n_seps < 4) sep_bytes[n_seps] = (uint8_t)b;
                n_seps++;
            }
        }
    }
    const uint8x16_t lean_lo = vld1q_u8(p->lean_lo);
    const uint8x16_t lean_hi = vld1q_u8(p->lean_hi);
    const uint8x16_t mask0f = vdupq_n_u8(0x0fu);
    const uint8x16_t v128 = vdupq_n_u8(128u);
    const uint8x16_t vzero = vdupq_n_u8(0u);
    const uint8x16_t vesc = vdupq_n_u8(p->esc_char);
    const uint8x16_t vsep0 = vdupq_n_u8(sep_bytes[0]);
    const uint8x16_t vsep1 = vdupq_n_u8(sep_bytes[1]);
    const uint8x16_t vsep2 = vdupq_n_u8(sep_bytes[2]);
    const uint8x16_t vsep3 = vdupq_n_u8(sep_bytes[3]);
    const uint8x16_t vtoggle = vdupq_n_u8(rc ? rc->toggle : 0u);
#endif

    uint64_t win_prev = st->win_prev;
    uint64_t win_cur = st->win_cur;
    uint64_t win_best = st->win_best;
    int32_t win_end = st->win_end;
    int pending = surface_pending(st);
    uint32_t i = st->v_bytes;
    uint32_t atoms = st->v_atoms;
    uint32_t bounds = st->v_bounds;
    uint8_t last_kind = st->last_kind;
    uint8_t last = st->last;
    uint8_t st_prev = st->st_prev;
    uint32_t run = rc ? rc->cur_run : 0;
    uint8_t run_last = rc ? rc->cur_last : 0;
    const uint32_t keep = rc ? rc->keep : 0;
    const uint32_t period = rc ? rc->period : 0;
    const uint8_t toggle = rc ? rc->toggle : 0;
    const uint32_t offset = rc ? rc->edge_offset : 0;
    uint32_t leading = st->st_leading;
    uint32_t trimmed = st->v_trimmed;

    int n = 0;
    while (n < cap) {
#ifdef RAGEL_SURF_NEON
        if (lean && syntax && row_table == NULL && cap - n >= 16 && !(i & 15u) &&
            (rc == NULL || (run + 16u <= keep && (period == 0u || (period >= 2u && rc->marker_count + 8u <= RAGEL_SURFACE_MARKERS))))) {
            const uint8_t *sp = src + n;
            uint8x16_t vv = vld1q_u8(sp);
            if (dst) vst1q_u8(dst + n, vv);

            if (rc) {
                if (period && vmaxvq_u8(vceqq_u8(vv, vtoggle)) != 0u) {
                    for (int j = 0; j < 16; ++j) {
                        uint8_t bj = sp[j];
                        run = (bj == run_last) ? (run + 1u) : 1u;
                        run_last = bj;
                        if (run == period && run_last == toggle) {
                            rc->markers[rc->marker_count++] = (uint32_t)n + (uint32_t)j + 1u;
                        }
                    }
                } else {
                    uint8_t endb = sp[15];
                    uint8x16_t eq_end = vceqq_u8(vv, vdupq_n_u8(endb));
                    if (vminvq_u8(eq_end) != 0u) {
                        run = (run_last == endb ? run : 0u) + 16u;
                    } else {
                        uint64_t dm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vmvnq_u8(eq_end)), 4)), 0);
                        run = (uint32_t)(__builtin_clzll(dm) >> 2);
                    }
                    run_last = endb;
                }
                if (edges != NULL) {
                    uint32_t at = offset + (uint32_t)n;
                    if ((at & 63u) == 0u) {
                        memset(&edges[(at >> 6) * 4u], 0, 4u * sizeof(uint64_t));
                    } else if (((at + 15u) >> 6) != (at >> 6)) {
                        memset(&edges[((at + 15u) >> 6) * 4u], 0, 4u * sizeof(uint64_t));
                    }
                    if (n_seps > 0) {
                        if (n_seps <= 4) {
                            uint8x16_t sh = vceqq_u8(vv, vsep0);
                            if (n_seps > 1) sh = vorrq_u8(sh, vceqq_u8(vv, vsep1));
                            if (n_seps > 2) sh = vorrq_u8(sh, vceqq_u8(vv, vsep2));
                            if (n_seps > 3) sh = vorrq_u8(sh, vceqq_u8(vv, vsep3));
                            uint64_t sm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(sh), 4)), 0);
                            while (sm != 0u) {
                                int sj = (int)(__builtin_ctzll(sm) >> 2);
                                uint8_t c = classes[sp[sj]];
                                uint32_t pos = at + (uint32_t)sj;
                                edges[(pos >> 6) * 4u + (c - 1u)] |= UINT64_C(1) << (pos & 63u);
                                sm &= ~(UINT64_C(0xf) << (sj * 4));
                            }
                        } else {
                            for (int j = 0; j < 16; j++) {
                                uint8_t c = classes[sp[j]];
                                if (c) {
                                    uint32_t pos = at + (uint32_t)j;
                                    edges[(pos >> 6) * 4u + (c - 1u)] |= UINT64_C(1) << (pos & 63u);
                                }
                            }
                        }
                    }
                }
            }

            const uint8x16_t v_lo = vandq_u8(vv, mask0f);
            const uint8x16_t v_hi = vshrq_n_u8(vv, 4);
            const uint8x16_t v_high = vcgeq_u8(vv, v128);
            if (skip_hist) {
                if (vmaxvq_u8(v_high) == 0u) {
                    uint64x2_t a0 = vorrq_u64(vld1q_u64(surf_ascii_mask128[sp[0]]),  vld1q_u64(surf_ascii_mask128[sp[1]]));
                    uint64x2_t a1 = vorrq_u64(vld1q_u64(surf_ascii_mask128[sp[2]]),  vld1q_u64(surf_ascii_mask128[sp[3]]));
                    uint64x2_t a2 = vorrq_u64(vld1q_u64(surf_ascii_mask128[sp[4]]),  vld1q_u64(surf_ascii_mask128[sp[5]]));
                    uint64x2_t a3 = vorrq_u64(vld1q_u64(surf_ascii_mask128[sp[6]]),  vld1q_u64(surf_ascii_mask128[sp[7]]));
                    uint64x2_t a4 = vorrq_u64(vld1q_u64(surf_ascii_mask128[sp[8]]),  vld1q_u64(surf_ascii_mask128[sp[9]]));
                    uint64x2_t a5 = vorrq_u64(vld1q_u64(surf_ascii_mask128[sp[10]]), vld1q_u64(surf_ascii_mask128[sp[11]]));
                    uint64x2_t a6 = vorrq_u64(vld1q_u64(surf_ascii_mask128[sp[12]]), vld1q_u64(surf_ascii_mask128[sp[13]]));
                    uint64x2_t a7 = vorrq_u64(vld1q_u64(surf_ascii_mask128[sp[14]]), vld1q_u64(surf_ascii_mask128[sp[15]]));
                    lm_vec = vorrq_u64(lm_vec, vorrq_u64(vorrq_u64(vorrq_u64(a0, a1), vorrq_u64(a2, a3)),
                                                         vorrq_u64(vorrq_u64(a4, a5), vorrq_u64(a6, a7))));
                } else {
                    for (int j = 0; j < 16; j++) {
                        uint8_t bj = sp[j];
                        uint64_t bit = UINT64_C(1) << (bj & 63u);
                        if (bj < 128u) {
                            if (bj < 64u) lm0 |= bit; else lm1 |= bit;
                        } else {
                            if (bj < 192u) lm2 |= bit; else lm3 |= bit;
                        }
                    }
                }
            } else if (use_hist4) {
                hist[sp[0]]++;  h1[sp[1]]++;  h2[sp[2]]++;  h3[sp[3]]++;
                hist[sp[4]]++;  h1[sp[5]]++;  h2[sp[6]]++;  h3[sp[7]]++;
                hist[sp[8]]++;  h1[sp[9]]++;  h2[sp[10]]++; h3[sp[11]]++;
                hist[sp[12]]++; h1[sp[13]]++; h2[sp[14]]++; h3[sp[15]]++;
            } else {
                for (int j = 0; j < 16; j += 2) {
                    hist[sp[j]]++;
                    hist[sp[j + 1]]++;
                }
            }
            {
#if defined(__aarch64__) && defined(__AARCH64EL__)
                if (use_neon_win) {
                    uint8x16_t cats = vorrq_u8(vqtbl4q_u8(wt0, vv), vqtbl4q_u8(wt1, vsubq_u8(vv, v64)));
                    if (vmaxvq_u8(cats) != 0u) {
                        win_cur += surf_win16_from_cats(cats);
                    }
                } else
#endif
                {
                    uint8x16_t wh = vandq_u8(vqtbl1q_u8(win_lo, v_lo), vqtbl1q_u8(win_hi, v_hi));
                    if (vmaxvq_u8(wh) != 0u) {
                        win_cur += ((win_lut[sp[0]] + win_lut[sp[1]]) + (win_lut[sp[2]] + win_lut[sp[3]])) +
                                   ((win_lut[sp[4]] + win_lut[sp[5]]) + (win_lut[sp[6]] + win_lut[sp[7]])) +
                                   ((win_lut[sp[8]] + win_lut[sp[9]]) + (win_lut[sp[10]] + win_lut[sp[11]])) +
                                   ((win_lut[sp[12]] + win_lut[sp[13]]) + (win_lut[sp[14]] + win_lut[sp[15]]));
                    }
                }
            }

            int j = 0;
            uint64_t bm_out = 0u;
            int have_bm_out = 0;
            uint64_t bm_q = 0u;
            uint8_t bm_q_char = 0u;
            if (!pending) {
                if (st->quote == 0u) {
                    uint8x16_t bad = vorrq_u8(
                        vandq_u8(vqtbl1q_u8(lean_lo, v_lo), vqtbl1q_u8(lean_hi, v_hi)),
                        v_high
                    );
                    bm_out = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(bad, vzero)), 4)), 0);
                    have_bm_out = 1;
                    st->maybe_line = 0;
                    j = (bm_out == 0u) ? 16 : (int)(__builtin_ctzll(bm_out) >> 2);
                } else {
                    bm_q_char = st->quote;
                    uint8x16_t bad = vceqq_u8(vv, vdupq_n_u8(bm_q_char));
                    if (p->esc_char != 0u) bad = vorrq_u8(bad, vceqq_u8(vv, vesc));
                    bad = vorrq_u8(bad, v_high);
                    bm_q = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(bad), 4)), 0);
                    j = (bm_q == 0u) ? 16 : (int)(__builtin_ctzll(bm_q) >> 2);
                }
            }
            if (j < 16) {
                /* Keep lexical state in registers across all transitions in this 16B chunk. */
                uint8_t l_utf8 = st->utf8;
                uint8_t l_quote = st->quote;
                uint8_t l_escape = st->escape;
                uint8_t l_line = st->line;
                uint8_t l_block = st->block;
                uint8_t l_pending = st->pending;
                uint8_t l_maybe_line = st->maybe_line;
                uint8_t l_tail = st->tail;
                uint8_t l_infix = st->infix;
                uint8_t l_dirty_parens = st->dirty_parens;
                uint32_t l_imbalance = st->v_imbalance;
                uint32_t * restrict l_counts = st->counts;
                const uint8_t esc_ch = p->esc_char;
                const uint8_t infix_ch = p->infix_char;
                const uint8_t has_lo = p->has_line_open;
                const uint8_t lo0 = p->line_open[0], lo1 = p->line_open[1], le = p->line_end, exc = p->except_before_line;
                const uint8_t has_bo = p->has_block_open;
                const uint8_t bo0 = p->block_open[0], bo1 = p->block_open[1];
                const uint8_t bc0 = p->block_close[0], bc1 = p->block_close[1];
                while (j < 16) {
                    if (!pending) {
                        if (l_quote == 0u) {
                            if (!have_bm_out) {
                                uint8x16_t bad = vorrq_u8(
                                    vandq_u8(vqtbl1q_u8(lean_lo, v_lo), vqtbl1q_u8(lean_hi, v_hi)),
                                    v_high
                                );
                                bm_out = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(bad, vzero)), 4)), 0);
                                have_bm_out = 1;
                            }
                            uint64_t rem = bm_out & (~UINT64_C(0) << (j * 4));
                            if (rem == 0u) {
                                l_maybe_line = 0;
                                break;
                            }
                            int next_j = (int)(__builtin_ctzll(rem) >> 2);
                            if (next_j > j) l_maybe_line = 0;
                            j = next_j;
                        } else {
                            if (bm_q_char != l_quote) {
                                bm_q_char = l_quote;
                                uint8x16_t bad = vceqq_u8(vv, vdupq_n_u8(bm_q_char));
                                if (esc_ch != 0u) bad = vorrq_u8(bad, vceqq_u8(vv, vesc));
                                bad = vorrq_u8(bad, v_high);
                                bm_q = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(bad), 4)), 0);
                            }
                            uint64_t rem = bm_q & (~UINT64_C(0) << (j * 4));
                            if (rem == 0u) break;
                            j = (int)(__builtin_ctzll(rem) >> 2);
                        }
                    }
                    uint8_t cj = sp[j];
                    const uint8_t prev = j < 2 ? (j ? last : st_prev) : sp[j - 2];
                    const uint8_t before = j == 0 ? last : sp[j - 1];
                    ragel_c_surface_fast fop = fops[cj];
                    if (check_utf8 && l_utf8 != 12u && (cj >= 128u || l_utf8 != 0u)) {
                        l_utf8 = surf_step_utf8(p, l_utf8, cj);
                    }
                    int8_t q = fop.paren;
                    if (l_line) {
                        if (cj == le) l_line = 0;
                    } else if (l_block) {
                        if (l_tail && cj == bc1) {
                            l_block = 0;
                            l_tail = 0;
                        } else {
                            l_tail = (uint8_t)(cj == bc0);
                        }
                    } else {
                        if (l_infix) {
                            l_infix = 0;
                            if (fop.flags & RAGEL_SOP_ALPHA) l_quote = 0;
                        }
                        if (l_quote != 0u) {
                            if (l_escape) {
                                l_escape = 0;
                            } else if (esc_ch != 0u && cj == esc_ch) {
                                l_escape = 1;
                            } else if (cj == l_quote) {
                                l_quote = 0;
                            }
                        } else {
                            int entered_comment = 0;
                            if (l_pending) {
                                l_pending = 0;
                                if (l_maybe_line && cj == lo1) {
                                    l_line = 1;
                                    entered_comment = 1;
                                } else if (has_bo && before == bo0 && cj == bo1) {
                                    l_block = 1;
                                    entered_comment = 1;
                                }
                            }
                            if (!entered_comment) {
                                l_maybe_line = (uint8_t)(has_lo && cj == lo0 && (exc == 0u || before != exc));
                                l_pending = (uint8_t)(l_maybe_line || (has_bo && cj == bo0));
                                if (fop.flags & RAGEL_SOP_QUOTE) {
                                    l_quote = cj;
                                    l_infix = (uint8_t)(cj == infix_ch && (fops[before].flags & RAGEL_SOP_ALPHA) != 0u &&
                                                        ((fops[before].flags & RAGEL_SOP_PREFIX) == 0u ||
                                                         (fops[prev].flags & RAGEL_SOP_ALPHA) != 0u));
                                } else if (q > 0) {
                                    l_dirty_parens = 1;
                                    l_counts[q - 1]++;
                                    l_imbalance++;
                                } else if (q < 0) {
                                    if (l_counts[-q - 1] > 0u) {
                                        l_counts[-q - 1]--;
                                        l_imbalance--;
                                    } else {
                                        l_imbalance++;
                                    }
                                }
                            }
                        }
                    }
                    pending = l_pending | l_line | l_block | l_infix | l_escape | (l_utf8 != 0u && l_utf8 != 12u);
                    j++;
                }
                st->utf8 = l_utf8;
                st->quote = l_quote;
                st->escape = l_escape;
                st->line = l_line;
                st->block = l_block;
                st->pending = l_pending;
                st->maybe_line = l_maybe_line;
                st->tail = l_tail;
                st->infix = l_infix;
                st->dirty_parens = l_dirty_parens;
                st->v_imbalance = l_imbalance;
            }
            st_prev = sp[14];
            last = sp[15];
            i += 16u;
            n += 16;
            if (!(i & 31u)) {
                if (i >= 64u) surf_win_consider(win_prev, win_cur, &win_best, &win_end, i);
                win_prev = win_cur;
                win_cur = 0;
            }
            continue;
        }
#endif
        // One eight-byte load feeds every observer. A universal self edge
        // and eight units of remaining run budget prove all bytes commit.
        // No symbol in the group can cross the 32-byte window frontier.
        // Eight consecutive bytes complete at most four distinct toggle runs.
        if (syntax && row_table == NULL && cap - n >= 8 && !(i & 7u) &&
            (rc == NULL || (run + 8u <= keep && rc->marker_count + 4u <= RAGEL_SURFACE_MARKERS))) {
            uint64_t word;
            memcpy(&word, src + n, 8);
            if (dst) memcpy(dst + n, &word, 8);
            const uint8_t *v = (const uint8_t *)&word;

            if (rc) {
                // Separate the very sparse toggle events from the run length.
                uint64_t eq = word ^ (0x0101010101010101ULL * toggle);
                if (period && ((eq - 0x0101010101010101ULL) & ~eq & 0x8080808080808080ULL)) {
                    for (int j = 0; j < 8; ++j) {
                        run = v[j] == run_last ? run + 1 : 1;
                        run_last = v[j];
                        if (run == period && run_last == toggle)
                            rc->markers[rc->marker_count++] = (uint32_t)n + j + 1;
                    }
                } else {
                    uint8_t end = v[7];
                    uint64_t diff = word ^ (0x0101010101010101ULL * end);
                    if (!diff) run = (run_last == end ? run : 0u) + 8u;
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
                    else
                        run = (uint32_t)__builtin_ctzll(diff) / 8u;
#else
                    else
                        run = (uint32_t)__builtin_clzll(diff) / 8u;
#endif
                    run_last = end;
                }
                if (edges != NULL) {
                    for (int j = 0; j < 8; j++) {
                        uint32_t at = offset + (uint32_t)n + (uint32_t)j;
                        uint64_t *e = &edges[(at >> 6) * 4u];
                        if ((at & 63u) == 0) memset(e, 0, 4 * sizeof(*e));
                        uint8_t c = classes[v[j]];
                        if (c) e[c - 1] |= (uint64_t)1 << (at & 63);
                    }
                }
            }
            uint32_t slow = 0, kept = 0;
            for (int j = 0; j < 8; j++) {
                uint8_t b = v[j];
                if (skip_hist) {
                    uint64_t bit = UINT64_C(1) << (b & 63u);
                    if (b < 128u) { if (b < 64u) lm0 |= bit; else lm1 |= bit; }
                    else { if (b < 192u) lm2 |= bit; else lm3 |= bit; }
                } else {
                    hist[b]++;
                }
                ragel_c_surface_fast fop = fops[b];
                uint8_t k = fop.morph_kind;
                uint32_t delta = p->delta[k & 31u][last_kind & 31u];
                atoms += delta >> 31;
                bounds |= fop.bound | (delta & 0x7fffffffu);
                last_kind = k;
                slow |= (uint32_t)!(fop.flags & RAGEL_SOP_FAST_LANE) << j;
                kept |= (uint32_t)!(fop.flags & RAGEL_SOP_TRIM) << j;
                win_cur += fop.win;
            }
            if (kept) {
                if (!trimmed) leading += (uint32_t)__builtin_ctz(kept);
                trimmed = i + 32u - (uint32_t)__builtin_clz(kept) - leading;
            } else if (!trimmed)
                leading += 8u;
            if (check_utf8 && st->utf8 != 12u && (word & 0x8080808080808080ULL)) {
                for (int j = 0; j < 8; j++) slow |= (uint32_t)(v[j] >> 7) << j;
            }
            // Only stateful transitions need the exact previous two
            // symbols. While a transition is pending, advance by one.
            if (pending || slow) {
                unsigned j = 0;
                while (j < 8) {
                    if (!pending) {
                        if (!slow) break;
                        j = (unsigned)__builtin_ctz(slow);
                    }
                    uint8_t cj = v[j];
                    ragel_c_surface_fast fj = fops[cj];
                    if (st->quote != 0u && !st->escape && !st->infix && !st->line && !st->block &&
                        cj < 128u && cj != st->quote && cj != p->esc_char && fj.paren == 0 &&
                        (st->utf8 == 0u || st->utf8 == 12u)) {
                        if ((st->v_words & p->t_interior) != 0u) st->prior_marker = 1;
                        slow &= ~(1u << j);
                        j++;
                        continue;
                    }
                    const uint8_t prev = j < 2 ? (j ? last : st_prev) : v[j - 2];
                    const uint8_t before = j == 0 ? last : v[j - 1];
                    pending = surface_transition(p, st, prev, before, cj, fj);
                    slow &= ~(1u << j);
                    j++;
                }
                if (j < 8 && !st->quote) st->maybe_line = 0;
            } else if (!st->quote)
                st->maybe_line = 0;
            st_prev = v[6];
            last = v[7];
            i += 8;
            n += 8;
            if (!(i & 31u)) {
                if (i >= 64u) surf_win_consider(win_prev, win_cur, &win_best, &win_end, i);
                win_prev = win_cur;
                win_cur = 0;
            }
            continue;
        }
        uint8_t b = src[n];
        if (row_table != NULL && row_table[b] != edge_id) break;
        if (rc != NULL) {
            uint32_t next = (b == run_last) ? run + 1u : 1u;
            // Commit neither observer on a byte that can open a gap.
            if (next > keep && !skip[b]) break;
            if (next == period && b == toggle) {
                if (rc->marker_count == RAGEL_SURFACE_MARKERS) break;
                rc->markers[rc->marker_count++] = (uint32_t)n + 1u;
            }
            run = next;
            run_last = b;
            if (edges != NULL) {
                uint32_t at = offset + (uint32_t)n;
                uint64_t *e = &edges[(at >> 6) * 4u];
                if ((at & 63u) == 0) memset(e, 0, 4 * sizeof(*e));
                uint8_t c = classes[b];
                if (c != 0) e[c - 1] |= (uint64_t)1 << (at & 63u);
            }
        }
        if (dst != NULL) dst[n] = b;
        if (skip_hist) {
            uint64_t bit = UINT64_C(1) << (b & 63u);
            if (b < 128u) { if (b < 64u) lm0 |= bit; else lm1 |= bit; }
            else { if (b < 192u) lm2 |= bit; else lm3 |= bit; }
        } else {
            hist[b]++;
        }
        ragel_c_surface_fast fop = fops[b];
        uint8_t k = fop.morph_kind;
        uint32_t delta = p->delta[k & 31u][last_kind & 31u];
        atoms += delta >> 31;
        bounds |= fop.bound | (delta & 0x7fffffffu);
        last_kind = k;
        if (!(fop.flags & RAGEL_SOP_TRIM))
            trimmed = i + 1u - leading;
        else if (!trimmed)
            leading++;
        if (syntax) {
            win_cur += fop.win;
            if ((i & 31u) == 31u) {
                if (i >= 63u) surf_win_consider(win_prev, win_cur, &win_best, &win_end, i + 1u);
                win_prev = win_cur;
                win_cur = 0;
            }
        }
        uint8_t prev = st_prev;
        st_prev = last;
        if (pending || !(fop.flags & RAGEL_SOP_FAST_LANE) ||
            (b >= 128 && check_utf8 && st->utf8 != 12u)) {
            pending = surface_transition(p, st, prev, last, b, fop);
        } else if (!st->quote) {
            st->maybe_line = 0;
        }
        last = b;
        n++;
        i++;
    }
    if (n == 0) return 0;
    if (skip_hist) {
#ifdef RAGEL_SURF_NEON
        lm0 |= vgetq_lane_u64(lm_vec, 0);
        lm1 |= vgetq_lane_u64(lm_vec, 1);
#endif
        if (rc != NULL) {
            rc->cur_run = run;
            rc->cur_last = run_last;
        }
        st->m0 = lm0;
        st->m1 = lm1;
        st->m2 = lm2;
        st->m3 = lm3;
        st->win_prev = win_prev;
        st->win_cur = win_cur;
        st->win_best = win_best;
        st->win_end = win_end;
        st->v_bytes = i;
        st->v_atoms = atoms;
        st->v_bounds = bounds;
        st->v_trimmed = trimmed;
        st->st_leading = leading;
        st->last_kind = last_kind;
        st->last = last;
        st->st_prev = st_prev;
        return n;
    }
#ifdef RAGEL_SURF_NEON
    if (use_hist4) {
        for (int k = 0; k < 256; k++) {
            hist[k] += h1[k] + h2[k] + h3[k];
        }
    }
#endif

    // Aggregate commutative histogram properties once at end of span.
    uint64_t m[4] = {st->m0, st->m1, st->m2, st->m3};
    uint8_t last_seen = (uint8_t)(((m[last >> 6] & (1ULL << (last & 63u))) != 0u) || hist[last] > 1u);

    uint16_t sflags = st->surf_flags;
    uint32_t v_count = st->v_count;
    uint32_t v_distinct = st->v_distinct;
    uint32_t v_quotes = st->v_quotes;
    uint32_t *restrict totals = st->totals;

    for (int g = 0; g < 256; g += 4) {
        if ((hist[g] | hist[g + 1] | hist[g + 2] | hist[g + 3]) == 0u) continue;
        for (int k = g; k < g + 4; k++) {
            uint32_t c = hist[k];
            if (c == 0u) continue;
            uint64_t bit = 1ULL << (k & 63);
            int w = k >> 6;
            int was_seen = (m[w] & bit) != 0u;
            m[w] |= bit;
            if (!lean) {
                sflags |= surf_flags_tab[k];
                uint8_t fl = fops[k].flags;
                if (fl & RAGEL_SOP_COUNTED) {
                    v_count += c;
                    if (!was_seen) v_distinct++;
                }
                if (fl & RAGEL_SOP_QUOTE) {
                    v_quotes += c;
                }
                uint8_t tm = fops[k].totals_mask;
                while (tm != 0u) {
                    int idx = __builtin_ctz((unsigned)tm);
                    totals[idx] += c;
                    tm &= (uint8_t)(tm - 1u);
                }
            }
            if (run_counts != NULL) {
                run_counts[k] += (intptr_t)c;
            }
        }
    }

    if (rc != NULL) {
        rc->cur_run = run;
        rc->cur_last = run_last;
    }

    st->m0 = m[0];
    st->m1 = m[1];
    st->m2 = m[2];
    st->m3 = m[3];
    st->win_prev = win_prev;
    st->win_cur = win_cur;
    st->win_best = win_best;
    st->win_end = win_end;
    st->v_bytes = i;
    st->v_atoms = atoms;
    st->v_bounds = bounds;
    st->v_trimmed = trimmed;
    st->st_leading = leading;
    st->v_count = v_count;
    st->v_distinct = v_distinct;
    st->v_quotes = v_quotes;
    st->surf_flags = sflags;
    st->last_kind = last_kind;
    st->last = last;
    st->st_prev = st_prev;
    st->seen = last_seen;
    return n;
}
