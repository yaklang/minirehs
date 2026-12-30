#include "surface_fast.h"
#include <stdlib.h>
#include <string.h>

ragel_c_surface_plan *ragel_surface_plan_new(void) {
    return (ragel_c_surface_plan *)calloc(1, sizeof(ragel_c_surface_plan));
}

void ragel_surface_plan_free(ragel_c_surface_plan *p) {
    free(p);
}

static inline void surf_win_consider(
    uint64_t win_prev,
    uint64_t win_cur,
    uint64_t *win_best,
    int32_t *win_end,
    uint32_t end
) {
    uint64_t w = win_prev + win_cur;
    if (*win_end == 0 || (w >> 56) > (*win_best >> 56)) {
        *win_best = w;
        *win_end = (int32_t)end;
    }
}

static inline uint8_t surf_step_utf8(const ragel_c_surface_plan *p, uint8_t state, uint8_t b) {
    return p->utf8_trans[(uint32_t)state + (uint32_t)p->utf8_class[b]];
}

static int c_find_run_limit(
    const uint8_t * restrict src,
    int cap,
    const uint8_t * restrict skip,
    uint32_t keep,
    uint32_t cur_run,
    uint8_t cur_last
) {
    int lead = 0;
    if (cur_run > 0u) {
        while (lead < cap && src[lead] == cur_last) {
            lead++;
        }
        if (!skip[cur_last] && cur_run + (uint32_t)lead > keep) {
            if (cur_run >= keep) return 0;
            return (int)(keep - cur_run);
        }
    }
    int t = (int)keep + 1;
    for (int pos = lead + t - 1; pos < cap;) {
        uint8_t b = src[pos];
        if (b != src[pos - 1]) {
            if (pos + 1 >= cap || src[pos + 1] != b) {
                pos += t;
                continue;
            }
        }
        int r = pos + 1;
        while (r < cap && src[r] == b) r++;
        if (!skip[b]) {
            int l = pos - 1;
            while (l >= lead && src[l] == b) l--;
            if (r - (l + 1) >= t) {
                return (l + 1) + (int)keep;
            }
        }
        pos = r + t - 1;
    }
    return cap;
}

int ragel_surface_only_run(
    const ragel_c_surface_plan * restrict p,
    const uint8_t * restrict src,
    int cap,
    const uint16_t * restrict row_table,
    uint16_t edge_id,
    ragel_c_surface_state * restrict st,
    ragel_c_surface_run * restrict rc
) {
    if (cap <= 0) return 0;

    if (rc != NULL) {
        cap = c_find_run_limit(src, cap, rc->skip, rc->keep, rc->cur_run, rc->cur_last);
        if (cap <= 0) return 0;
    }

    const ragel_c_surface_fast * restrict fops = p->fops;
    const uint32_t * restrict morph_bound = p->morph_bound;
    const uint64_t * restrict win_tab = p->win_tab;
    const uint16_t * restrict surf_flags_tab = p->surf_flags;
    const uint8_t syntax = p->do_syntax;
    const uint8_t check_utf8 = p->check_utf8;
    const uint8_t esc_char = p->esc_char;
    const uint8_t infix_char = p->infix_char;
    const uint8_t has_line_open = p->has_line_open;
    const uint8_t line_open0 = p->line_open[0];
    const uint8_t line_open1 = p->line_open[1];
    const uint8_t line_end = p->line_end;
    const uint8_t except_before_line = p->except_before_line;
    const uint8_t has_block_open = p->has_block_open;
    const uint8_t block_open0 = p->block_open[0];
    const uint8_t block_open1 = p->block_open[1];
    const uint8_t block_close0 = p->block_close[0];
    const uint8_t block_close1 = p->block_close[1];
    const uint64_t t_interior = p->t_interior;
    const uint8_t m_digit = p->morph_digit;
    const uint8_t m_alpha = p->morph_alpha;
    const uint8_t m_ws = p->morph_ws;

    uint32_t hist[256];
    memset(hist, 0, sizeof(hist));

    uint64_t win_prev = st->win_prev;
    uint64_t win_cur = st->win_cur;
    uint64_t win_best = st->win_best;
    int32_t  win_end = st->win_end;
    const uint64_t v_words = st->v_words;
    const uint32_t start_bytes = st->v_bytes;
    uint32_t i = start_bytes;
    uint32_t atoms = st->v_atoms;
    uint32_t bounds = st->v_bounds;
    uint32_t depth = st->v_depth;
    uint32_t imbalance = st->v_imbalance;
    uint32_t * restrict levels = st->levels;
    uint32_t * restrict counts = st->counts;
    uint8_t  last_kind = st->last_kind;
    uint8_t  last = st->last;
    uint8_t  st_prev = st->st_prev;
    uint8_t  utf8 = st->utf8;
    uint8_t  quote = st->quote;
    uint8_t  escape = st->escape;
    uint8_t  line = st->line;
    uint8_t  block = st->block;
    uint8_t  pending = st->pending;
    uint8_t  maybe_line = st->maybe_line;
    uint8_t  tail = st->tail;
    uint8_t  infix = st->infix;
    uint8_t  prior_marker = st->prior_marker;
    uint8_t  dirty_parens = st->dirty_parens;

    int n = 0;
    while (n < cap) {
        if (!pending && !line && !block && !infix && (utf8 == 0u || utf8 == 12u) && !escape) {
            int fast_start = n;
            if (row_table == NULL) {
                while (n < cap) {
                    int blk_end = cap;
                    if (syntax) {
                        int to_bnd = 32 - (int)(i & 31u);
                        if (n + to_bnd < blk_end) blk_end = n + to_bnd;
                    }
                    int start_n = n;
                    if (syntax) {
                        while (n < blk_end) {
                            uint8_t b = src[n];
                            ragel_c_surface_fast fop = fops[b];
                            if (!(fop.flags & RAGEL_SOP_FAST_LANE)) {
                                break;
                            }
                            hist[b]++;
                            win_cur += win_tab[b];
                            bounds |= morph_bound[b];
                            uint8_t k = fop.morph_kind;
                            if (last_kind != k) {
                                atoms++;
                                if (last_kind != 0u) bounds |= RAGEL_SMORPH_TYPE_CHANGE;
                                if (k == m_alpha && last_kind == m_digit) bounds |= RAGEL_SMORPH_NUM_IDENT;
                                last_kind = k;
                            } else if (!(fop.flags & RAGEL_SOP_IDENT_OR_WS)) {
                                atoms++;
                            } else if (k == m_ws) {
                                bounds |= RAGEL_SMORPH_WS_RUN;
                            }
                            n++;
                        }
                    } else {
                        while (n < blk_end) {
                            uint8_t b = src[n];
                            ragel_c_surface_fast fop = fops[b];
                            if (!(fop.flags & RAGEL_SOP_FAST_LANE)) {
                                break;
                            }
                            hist[b]++;
                            bounds |= morph_bound[b];
                            uint8_t k = fop.morph_kind;
                            if (last_kind != k) {
                                atoms++;
                                if (last_kind != 0u) bounds |= RAGEL_SMORPH_TYPE_CHANGE;
                                if (k == m_alpha && last_kind == m_digit) bounds |= RAGEL_SMORPH_NUM_IDENT;
                                last_kind = k;
                            } else if (!(fop.flags & RAGEL_SOP_IDENT_OR_WS)) {
                                atoms++;
                            } else if (k == m_ws) {
                                bounds |= RAGEL_SMORPH_WS_RUN;
                            }
                            n++;
                        }
                    }
                    i += (uint32_t)(n - start_n);
                    if (n < blk_end) {
                        break;
                    }
                    if (syntax && (i & 31u) == 0u) {
                        if (i >= 64u) {
                            surf_win_consider(win_prev, win_cur, &win_best, &win_end, i);
                        }
                        win_prev = win_cur;
                        win_cur = 0;
                    }
                }
            } else {
                while (n < cap) {
                    int blk_end = cap;
                    if (syntax) {
                        int to_bnd = 32 - (int)(i & 31u);
                        if (n + to_bnd < blk_end) blk_end = n + to_bnd;
                    }
                    int start_n = n;
                    int stopped_row = 0;
                    while (n < blk_end) {
                        uint8_t b = src[n];
                        if (row_table[b] != edge_id) {
                            stopped_row = 1;
                            break;
                        }
                        ragel_c_surface_fast fop = fops[b];
                        if (!(fop.flags & RAGEL_SOP_FAST_LANE)) {
                            break;
                        }
                        hist[b]++;
                        if (syntax) win_cur += win_tab[b];
                        bounds |= morph_bound[b];
                        uint8_t k = fop.morph_kind;
                        if (last_kind != k) {
                            atoms++;
                            if (last_kind != 0u) bounds |= RAGEL_SMORPH_TYPE_CHANGE;
                            if (k == m_alpha && last_kind == m_digit) bounds |= RAGEL_SMORPH_NUM_IDENT;
                            last_kind = k;
                        } else if (!(fop.flags & RAGEL_SOP_IDENT_OR_WS)) {
                            atoms++;
                        } else if (k == m_ws) {
                            bounds |= RAGEL_SMORPH_WS_RUN;
                        }
                        n++;
                    }
                    i += (uint32_t)(n - start_n);
                    if (stopped_row) {
                        if (n > fast_start) {
                            st_prev = (n - fast_start >= 2) ? src[n - 2] : last;
                            last = src[n - 1];
                            if (quote == 0u) maybe_line = 0;
                        }
                        goto finalize;
                    }
                    if (n < blk_end) {
                        break;
                    }
                    if (syntax && (i & 31u) == 0u) {
                        if (i >= 64u) {
                            surf_win_consider(win_prev, win_cur, &win_best, &win_end, i);
                        }
                        win_prev = win_cur;
                        win_cur = 0;
                    }
                }
            }
            if (n > fast_start) {
                st_prev = (n - fast_start >= 2) ? src[n - 2] : last;
                last = src[n - 1];
                if (quote == 0u) maybe_line = 0;
            }
            if (n >= cap) {
                break;
            }
        }

        uint8_t b = src[n];
        if (row_table != NULL && row_table[b] != edge_id) {
            break;
        }
        hist[b]++;
        ragel_c_surface_fast fop = fops[b];
        if (b < 128u) {
            uint8_t k = fop.morph_kind;
            bounds |= morph_bound[b];
            if (last_kind == 0u || k != last_kind || (!(fop.flags & RAGEL_SOP_IDENT) && k != m_ws)) {
                atoms++;
            }
            if (last_kind != 0u && k != last_kind) {
                bounds |= RAGEL_SMORPH_TYPE_CHANGE;
            }
            if (k == m_ws && last_kind == k) {
                bounds |= RAGEL_SMORPH_WS_RUN;
            }
            if (k == m_alpha && last_kind == m_digit) {
                bounds |= RAGEL_SMORPH_NUM_IDENT;
            }
            last_kind = k;
        } else {
            if (last_kind != 255u) {
                atoms++;
                if (last_kind != 0u) bounds |= RAGEL_SMORPH_TYPE_CHANGE;
            }
            last_kind = 255u;
        }

        uint8_t prev = st_prev;
        st_prev = last;
        if (syntax) {
            win_cur += win_tab[b];
            if ((i & 31u) == 31u) {
                if (i >= 63u) {
                    surf_win_consider(win_prev, win_cur, &win_best, &win_end, i + 1u);
                }
                win_prev = win_cur;
                win_cur = 0;
            }
        }
        if (check_utf8 && utf8 != 12u && (b >= 128u || utf8 != 0u)) {
            utf8 = surf_step_utf8(p, utf8, b);
        }
        int8_t q = fop.paren;
        if (q > 0) {
            dirty_parens = 1;
            uint32_t lv = ++levels[q - 1];
            if (lv > depth) depth = lv;
        } else if (q < 0 && levels[-q - 1] != 0u) {
            levels[-q - 1]--;
        }
        if ((v_words & t_interior) != 0u) {
            prior_marker = 1;
        }

        if (line) {
            if (b == line_end) line = 0;
        } else if (block) {
            if (tail && b == block_close1) {
                block = 0;
                tail = 0;
            } else {
                tail = (uint8_t)(b == block_close0);
            }
        } else {
            if (infix) {
                infix = 0;
                if (fop.flags & RAGEL_SOP_ALPHA) quote = 0;
            }
            if (quote != 0u) {
                if (escape) {
                    escape = 0;
                } else if (esc_char != 0u && b == esc_char) {
                    escape = 1;
                } else if (b == quote) {
                    quote = 0;
                }
            } else {
                int entered_comment = 0;
                if (pending) {
                    pending = 0;
                    if (maybe_line && b == line_open1) {
                        line = 1;
                        entered_comment = 1;
                    } else if (has_block_open && last == block_open0 && b == block_open1) {
                        block = 1;
                        entered_comment = 1;
                    }
                }
                if (!entered_comment) {
                    maybe_line = (uint8_t)(has_line_open && b == line_open0 &&
                        (except_before_line == 0u || last != except_before_line));
                    pending = (uint8_t)(maybe_line || (has_block_open && b == block_open0));
                    if (fop.flags & RAGEL_SOP_QUOTE) {
                        quote = b;
                        infix = (uint8_t)(b == infix_char &&
                            (fops[last].flags & RAGEL_SOP_ALPHA) != 0u &&
                            ((fops[last].flags & RAGEL_SOP_PREFIX) == 0u ||
                             (fops[prev].flags & RAGEL_SOP_ALPHA) != 0u));
                    } else if (q > 0) {
                        dirty_parens = 1;
                        counts[q - 1]++;
                        imbalance++;
                    } else if (q < 0) {
                        if (counts[-q - 1] > 0u) {
                            counts[-q - 1]--;
                            imbalance--;
                        } else {
                            imbalance++;
                        }
                    }
                }
            }
        }
        i++;
        last = b;
        n++;
    }

finalize:
    if (n == 0) return 0;

    // Aggregate commutative histogram properties once at end of span.
    uint64_t m[4] = { st->m0, st->m1, st->m2, st->m3 };
    uint8_t last_b = src[n - 1];
    uint8_t last_seen = (uint8_t)(((m[last_b >> 6] & (1ULL << (last_b & 63u))) != 0u) || hist[last_b] > 1u);

    uint16_t sflags = st->surf_flags;
    uint32_t v_count = st->v_count;
    uint32_t v_distinct = st->v_distinct;
    uint32_t v_quotes = st->v_quotes;
    uint32_t * restrict totals = st->totals;
    intptr_t * restrict run_counts = rc ? rc->counts : NULL;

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

    // Update trimmed / leading in O(leading + trailing) without per-byte branches.
    uint32_t trimmed = st->v_trimmed;
    uint32_t leading = st->st_leading;
    if (trimmed == 0u) {
        int j = 0;
        while (j < n && (fops[src[j]].flags & RAGEL_SOP_TRIM)) j++;
        leading += (uint32_t)j;
        if (j < n) {
            int e = n - 1;
            while (e > j && (fops[src[e]].flags & RAGEL_SOP_TRIM)) e--;
            trimmed = start_bytes + (uint32_t)e + 1u - leading;
        }
    } else {
        int e = n - 1;
        while (e >= 0 && (fops[src[e]].flags & RAGEL_SOP_TRIM)) e--;
        if (e >= 0) {
            trimmed = start_bytes + (uint32_t)e + 1u - leading;
        }
    }

    if (rc != NULL) {
        uint8_t lb = src[n - 1];
        int tr = 1;
        while (tr < n && src[n - 1 - tr] == lb) tr++;
        if (tr == n && rc->cur_run > 0u && rc->cur_last == lb) {
            rc->cur_run += (uint32_t)n;
        } else {
            rc->cur_run = (uint32_t)tr;
            rc->cur_last = lb;
        }
    }

    st->m0 = m[0]; st->m1 = m[1]; st->m2 = m[2]; st->m3 = m[3];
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
    st->v_depth = depth;
    st->v_imbalance = imbalance;
    st->surf_flags = sflags;
    st->last_kind = last_kind;
    st->last = last;
    st->st_prev = st_prev;
    st->utf8 = utf8;
    st->quote = quote;
    st->seen = last_seen;
    st->escape = escape;
    st->line = line;
    st->block = block;
    st->pending = pending;
    st->maybe_line = maybe_line;
    st->tail = tail;
    st->infix = infix;
    st->prior_marker = prior_marker;
    st->dirty_parens = dirty_parens;
    return n;
}
