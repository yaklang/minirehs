#include "surface_fast.h"
#include <stdlib.h>
#include <string.h>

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

static int surface_transition(const ragel_c_surface_plan *p, ragel_c_surface_state *st, uint8_t prev,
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
                           uint64_t *restrict edges) {
    if (cap <= 0) return 0;

    const ragel_c_surface_fast *restrict fops = p->fops;
    const uint16_t *restrict surf_flags_tab = p->surf_flags;
    const uint8_t check_utf8 = p->check_utf8;
    const uint8_t syntax = p->do_syntax;
    uint32_t hist[256];
    memset(hist, 0, sizeof(hist));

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
                hist[b]++;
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
                    const uint8_t prev = j < 2 ? (j ? last : st_prev) : v[j - 2];
                    const uint8_t before = j == 0 ? last : v[j - 1];
                    pending = surface_transition(p, st, prev, before, v[j], fops[v[j]]);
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
        hist[b]++;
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
