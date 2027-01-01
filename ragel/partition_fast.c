#include "partition_fast.h"
#include <stdlib.h>
#include <string.h>
#if defined(__aarch64__) && defined(__ARM_NEON) && !defined(__AARCH64EB__)
#include <arm_neon.h>
#define RAGEL_PART_NEON 1
#endif

ragel_c_part_plan *ragel_part_plan_new(void) {
    return (ragel_c_part_plan *)calloc(1, sizeof(ragel_c_part_plan));
}

void ragel_part_plan_free(ragel_c_part_plan *p) {
    free(p);
}

void ragel_part_plan_finalize(ragel_c_part_plan *p) {
    if (!p) return;
    memset(p->stop_plain_bm, 0, sizeof(p->stop_plain_bm));
    memset(p->stop_quote_bm, 0, sizeof(p->stop_quote_bm));
    memset(p->stop_nocut_bm, 0, sizeof(p->stop_nocut_bm));
    memset(p->plain_safe_mask, 0, sizeof(p->plain_safe_mask));
    memset(p->plain_nocut_mask, 0, sizeof(p->plain_nocut_mask));
    memset(p->single_line_safe_mask, 0, sizeof(p->single_line_safe_mask));
    memset(p->single_line_nocut_mask, 0, sizeof(p->single_line_nocut_mask));
    uint8_t open0_lo = (p->open_len > 0) ? (uint8_t)(p->open_lit[0] | 32u) : 0u;
    int open0_alpha = (p->open_len > 0 && open0_lo >= 'a' && open0_lo <= 'z');
    for (uint32_t b = 0u; b < 256u; b++) {
        uint16_t fl = p->flags[b] & (uint16_t)~RAGEL_PART_NOCUT_STEP;
        p->flags[b] = fl;
        if ((fl & RAGEL_PART_PLAIN_STEP) == 0u) {
            p->stop_plain_bm[b >> 3] |= (uint8_t)(1u << (b & 7u));
        }
        if ((fl & RAGEL_PART_QUOTE_STEP) == 0u) {
            p->stop_quote_bm[b >> 3] |= (uint8_t)(1u << (b & 7u));
        }
        int is_open0 = (p->open_len > 0) &&
            (open0_alpha ? ((uint8_t)(b | 32u) == open0_lo) : (b == p->open_lit[0]));
        int single_line_safe = (b != p->line_end) &&
            ((fl & RAGEL_PART_RUN) == 0u) &&
            !is_open0;
        if (single_line_safe) {
            p->single_line_safe_mask[b >> 6] |= UINT64_C(1) << (b & 63u);
            if (b != p->statement && b != p->separator &&
                b != p->relax_close && b != p->relax_space) {
                p->single_line_nocut_mask[b >> 6] |= UINT64_C(1) << (b & 63u);
            }
        }
        int plain_safe = (p->plain_stop != 0u) &&
            ((fl & RAGEL_PART_PLAIN_STEP) != 0u) &&
            ((p->tbl_flags[b] & p->plain_stop) == 0u) &&
            ((fl & RAGEL_PART_RUN) == 0u) &&
            (p->open_len == 0 || (uint8_t)(b | 32u) != open0_lo) &&
            (b != p->line_end) &&
            ((p->surf_flags[b] & RAGEL_PSF_QUOTE) == 0u) &&
            (p->paren[b] == 0) &&
            (!p->has_line_open || b != p->line_open[0]) &&
            (!p->has_block_open || b != p->block_open[0]);
        int is_nocut = 0;
        if (plain_safe) {
            p->plain_safe_mask[b >> 6] |= UINT64_C(1) << (b & 63u);
            if (b != p->statement && b != p->separator &&
                b != p->relax_close && b != p->relax_space) {
                p->plain_nocut_mask[b >> 6] |= UINT64_C(1) << (b & 63u);
                if ((fl & RAGEL_PART_SPACE) == 0u) {
                    is_nocut = 1;
                    p->flags[b] = (uint16_t)(fl | RAGEL_PART_NOCUT_STEP);
                }
            }
        }
        if (!is_nocut) {
            p->stop_nocut_bm[b >> 3] |= (uint8_t)(1u << (b & 7u));
        }
    }
    int32_t o1 = p->open_len + 1;
    p->open_close_min = (o1 > p->close_len) ? o1 : p->close_len;
}

static inline int part_alpha(uint8_t x) {
    uint8_t lo = (uint8_t)(x | 32u);
    return lo >= 'a' && lo <= 'z';
}

static inline int part_fold(const uint8_t *src, int32_t rem, const uint8_t *lit, int32_t n) {
    if (rem < n) return 0;
    for (int32_t i = 0; i < n; i++) {
        uint8_t x = src[i], y = lit[i];
        if (x != y) {
            uint8_t xl = (uint8_t)(x | 32u);
            if (xl != (uint8_t)(y | 32u) || xl < 'a' || xl > 'z') return 0;
        }
    }
    return 1;
}

static inline void part_emit(
    const ragel_c_part_plan * restrict p,
    ragel_c_part_state * restrict c,
    ragel_c_part * restrict parts,
    int32_t parts_cap,
    int32_t end,
    uint8_t kind,
    uint8_t enclosed
) {
    if (end <= c->cuts_start) return;
    if (c->cuts_explicit || c->cuts_len < p->max_parts) {
        if (c->cuts_len < parts_cap) {
            parts[c->cuts_len].start = c->cuts_start;
            parts[c->cuts_len].end = end;
            parts[c->cuts_len].kind = kind;
            parts[c->cuts_len].enclosed = enclosed;
            c->cuts_len++;
        } else {
            c->cuts_overflow = 1u;
        }
    } else {
        c->cuts_overflow = 1u;
    }
    c->cuts_start = end;
}

static inline void part_close_run(
    const ragel_c_part_plan * restrict p,
    ragel_c_part_state * restrict c,
    ragel_c_part * restrict parts,
    int32_t parts_cap,
    int32_t end
) {
    c->cuts_target = c->ckpt_target;
    c->cuts_start = c->ckpt_start;
    c->cuts_len = c->ckpt_len;
    c->cuts_explicit = c->ckpt_explicit;
    c->cuts_overflow = c->ckpt_overflow;
    part_emit(p, c, parts, parts_cap, end, RAGEL_PART_KIND_RUN, 1u);
    c->marker = 0u;
    c->quote = 0u;
    c->escaped = 0u;
    c->closing = 0u;
    c->line_start = 1u;
}

static inline int part_run(
    const ragel_c_part_plan * restrict p,
    ragel_c_part_state * restrict c,
    int32_t i,
    const uint8_t * restrict src,
    int32_t len,
    ragel_c_part * restrict parts,
    int32_t parts_cap
) {
    uint8_t b = src[i];
    if (!c->opening && !c->closing) {
        if (!c->line_start || c->enclosed ||
            (c->quote != 0u && c->quote != p->inline_q) ||
            (p->flags[b] & (RAGEL_PART_RUN | RAGEL_PART_INDENT)) == 0u) {
            return 0;
        }
        int32_t j = i;
        while (j < len && j - i < p->max_indent && (p->flags[src[j]] & RAGEL_PART_INDENT) != 0u) {
            j++;
        }
        if (len - j < p->min_run || (p->flags[src[j]] & RAGEL_PART_RUN) == 0u) {
            return 0;
        }
        uint8_t mj = src[j];
        for (int32_t k = 1; k < p->min_run; k++) {
            if (src[j + k] != mj) return 0;
        }
        if (c->marker == 0u) {
            part_emit(p, c, parts, parts_cap, i, RAGEL_PART_KIND_PARAGRAPH, 0u);
            c->skipped = 1u;
            c->opening = 1u;
            c->marker = mj;
            c->quote = 0u;
            c->escaped = 0u;
        } else if (c->marker == mj) {
            c->closing = 1u;
            c->ckpt_target = c->cuts_target;
            c->ckpt_start = c->cuts_start;
            c->ckpt_len = c->cuts_len;
            c->ckpt_explicit = c->cuts_explicit;
            c->ckpt_overflow = c->cuts_overflow;
        } else {
            return 0;
        }
        c->run_start = j;
        c->count = 0;
        c->tail = 0u;
    }
    if (i < c->run_start) return (int)c->opening;
    if (!c->tail && b == c->marker) {
        c->count++;
        return (int)c->opening;
    }
    c->tail = 1u;
    if (b == p->line_end) {
        if (c->opening) {
            c->opening = 0u;
            c->line_start = 1u;
            c->size = c->count;
            return 1;
        }
        if (c->count >= c->size) {
            part_close_run(p, c, parts, parts_cap, i + 1);
            return 1;
        }
        c->closing = 0u;
    } else if (c->closing && (p->flags[b] & RAGEL_PART_PADDING) == 0u) {
        c->closing = 0u;
    }
    return (int)c->opening;
}

static inline void part_step(
    const ragel_c_part_plan * restrict p,
    ragel_c_part_state * restrict c,
    int32_t i,
    const uint8_t * restrict src,
    int32_t len,
    ragel_c_part * restrict parts,
    int32_t parts_cap
) {
    uint8_t b = src[i];
    int lf = (b == p->line_end);
    if (c->line) {
        if (lf) {
            c->line = 0u;
            c->line_start = 1u;
            if (!c->enclosed && i + 1 - c->cuts_start >= c->cuts_target) {
                part_emit(p, c, parts, parts_cap, i + 1, RAGEL_PART_KIND_STATEMENT, 0u);
            }
        }
        return;
    }
    if (c->block) {
        if (p->has_block_close && b == p->block_close[0] && i + 1 < len && src[i + 1] == p->block_close[1]) {
            c->block = 0u;
            c->skip = i + 2;
        } else if (lf) {
            c->line_start = 1u;
        }
        return;
    }
    if (i < c->cuts_start) return;

    int plain = (int)c->plain;
    c->plain = 0u;
    if (!plain && part_run(p, c, i, src, len, parts, parts_cap)) {
        c->escape_cut = 0;
        return;
    }
    if (c->escape_cut != 0) {
        part_emit(p, c, parts, parts_cap, c->escape_cut, RAGEL_PART_KIND_STATEMENT, 0u);
        c->escape_cut = 0;
    }
    if (!plain && c->marker == 0u && c->quote == 0u && p->open_len > 0 && len - i >= p->open_close_min) {
        if (!c->enclosed && part_fold(src + i, len - i, p->open_lit, p->open_len) &&
            (p->flags[src[i + p->open_len]] & RAGEL_PART_OPEN_TAIL) != 0u) {
            part_emit(p, c, parts, parts_cap, i, RAGEL_PART_KIND_PARAGRAPH, 0u);
            c->enclosed = 1u;
        } else if (c->enclosed && part_fold(src + i, len - i, p->close_lit, p->close_len)) {
            c->skipped = 1u;
            c->skip = i + p->close_len;
            part_emit(p, c, parts, parts_cap, c->skip, RAGEL_PART_KIND_BLOCK, 1u);
            c->enclosed = 0u;
            return;
        }
    }
    if (p->plain_stop != 0u && c->quote == 0u && i - c->cuts_start < c->cuts_target &&
        (p->tbl_flags[b] & p->plain_stop) == 0u &&
        (plain || !c->line_start ||
         ((p->flags[b] & RAGEL_PART_RUN) == 0u && (p->open_len == 0 || b != p->open_lit[0]))) &&
        !c->closing) {
        c->plain = 1u;
        return;
    }
    int quoted = (c->quote != 0u);
    if (quoted) {
        if (lf) c->line_start = 1u;
        if (c->escaped) {
            c->escaped = 0u;
            if (i + 1 - c->cuts_start >= 2 * c->cuts_target && i + 1 < len) {
                uint8_t k = (c->marker != 0u) ? RAGEL_PART_KIND_RUN : RAGEL_PART_KIND_STATEMENT;
                int32_t end = i + 1;
                if ((p->safe_prefix == 0 || end - c->cuts_start > p->backtrack + p->safe_prefix) &&
                    end - c->safe <= p->backtrack && c->safe > c->cuts_start) {
                    end = c->safe;
                }
                if (c->marker == 0u && !c->enclosed && c->line_start && c->quote == p->inline_q) {
                    c->escape_cut = end;
                } else {
                    part_emit(p, c, parts, parts_cap, end, k, (uint8_t)(c->marker != 0u || c->enclosed));
                }
            }
            return;
        }
        if (b == p->escape) {
            c->escaped = 1u;
            return;
        }
        c->plain = (uint8_t)(!lf && (p->surf_flags[b] & RAGEL_PSF_QUOTE) == 0u);
        if (b == c->quote || (lf && (c->marker == 0u || c->quote != p->inline_q))) {
            c->quote = 0u;
        }
    } else {
        if (lf) {
            c->line_start = 1u;
        } else if ((p->flags[b] & RAGEL_PART_SPACE) == 0u) {
            c->line_start = 0u;
        }
        if (c->marker == 0u && i + 1 < len) {
            if (p->has_line_open && b == p->line_open[0] && src[i + 1] == p->line_open[1] &&
                (i == 0 || src[i - 1] != p->except_before_line)) {
                c->line = 1u;
                c->skip = i + 2;
                return;
            }
            if (p->has_block_open && b == p->block_open[0] && src[i + 1] == p->block_open[1]) {
                c->block = 1u;
                c->skip = i + 2;
                return;
            }
        }
        if ((p->surf_flags[b] & RAGEL_PSF_QUOTE) != 0u && (b != p->inline_q || c->marker == 0u)) {
            int infix = (b == p->infix && i > 0 && i + 1 < len &&
                         part_alpha(src[i - 1]) && part_alpha(src[i + 1]) &&
                         ((p->surf_flags[src[i - 1]] & RAGEL_PSF_PREFIX) == 0u ||
                          (i > 1 && part_alpha(src[i - 2]))));
            if (!infix) c->quote = b;
        } else {
            int8_t m = p->paren[b];
            if (m > 0) {
                c->nest[m - 1]++;
                c->depth++;
                if ((p->flags[b] & RAGEL_PART_DEEP) != 0u) c->deep++;
            } else if (m < 0) {
                if (c->nest[-m - 1] > 0) {
                    c->nest[-m - 1]--;
                    c->depth--;
                    if ((p->flags[b] & RAGEL_PART_DEEP) != 0u) c->deep--;
                } else {
                    c->excess++;
                }
            }
        }
    }

    int32_t paragraph = 0;
    uint8_t fenced = (uint8_t)(c->marker != 0u || c->enclosed);
    if (lf && !fenced && (!quoted || c->depth == 0) && i + 1 < len) {
        if (src[i + 1] == p->line_end) {
            paragraph = i + 2;
        } else if (i + 2 < len && src[i + 1] == p->cr && src[i + 2] == p->line_end) {
            paragraph = i + 3;
        }
    }
    int32_t n = i + 1 - c->cuts_start;
    int32_t half_t = c->cuts_target / 2;
    int32_t para_lim = (half_t < p->paragraph_min) ? half_t : p->paragraph_min;
    if (paragraph != 0 && n >= para_lim) {
        part_emit(p, c, parts, parts_cap, paragraph, RAGEL_PART_KIND_PARAGRAPH, 0u);
        return;
    }
    if (n < c->cuts_target) return;

    uint8_t k = (c->marker != 0u) ? RAGEL_PART_KIND_RUN : RAGEL_PART_KIND_STATEMENT;
    if (!quoted) {
        if (b == p->statement && (c->depth <= p->depth_limit || n >= c->cuts_target + c->cuts_target / 4)) {
            /* keep k */
        } else if (lf) {
            if (c->marker == 0u && c->deep == 0) k = RAGEL_PART_KIND_PARAGRAPH;
        } else if ((b == p->separator || b == p->statement) && i > c->cuts_start && p->paren[src[i - 1]] < 0) {
            k = RAGEL_PART_KIND_STATEMENT;
        } else if (n >= c->cuts_target + c->cuts_target * 2 / 5 &&
                   (b == p->separator || b == p->relax_close || (b == p->relax_space && c->depth == 0))) {
            k = RAGEL_PART_KIND_STATEMENT;
        } else if (n < 2 * c->cuts_target) {
            return;
        }
    } else if (n < 2 * c->cuts_target) {
        return;
    }

    int32_t end = i + 1;
    if (n >= 2 * c->cuts_target && end < len &&
        (p->safe_prefix == 0 || end - c->cuts_start > p->backtrack + p->safe_prefix) &&
        end - c->safe <= p->backtrack && c->safe > c->cuts_start) {
        end = c->safe;
        if (!quoted && end < i + 1) c->plain = 1u;
    }
    part_emit(p, c, parts, parts_cap, end, k, fenced);
}

int32_t ragel_part_advance_closed(
    const ragel_c_part_plan * restrict p,
    ragel_c_part_state * restrict c,
    const uint8_t * restrict src,
    int32_t i,
    int32_t len,
    ragel_c_part * restrict parts,
    int32_t parts_cap
) {
    const uint16_t * restrict flags = p->flags;
#ifdef RAGEL_PART_NEON
    static const uint8_t bit_lut_arr[16] = {1,2,4,8,16,32,64,128, 0,0,0,0,0,0,0,0};
    const uint8x16_t bit_lut = vld1q_u8(bit_lut_arr);
    const uint8x16_t mask7 = vdupq_n_u8(7u);
    const uint8x16_t vlf = vdupq_n_u8(p->line_end);
    const uint8x16_t vesc = vdupq_n_u8(p->escape);
    uint8x16x2_t bm_plain, bm_nocut;
    bm_plain.val[0] = vld1q_u8(p->stop_plain_bm);
    bm_plain.val[1] = vld1q_u8(p->stop_plain_bm + 16);
    bm_nocut.val[0] = vld1q_u8(p->stop_nocut_bm);
    bm_nocut.val[1] = vld1q_u8(p->stop_nocut_bm + 16);
#endif

    while (i < len) {
        if ((c->cuts_explicit || parts_cap < p->max_parts) && c->cuts_len + 2 > parts_cap) {
            return i;
        }
        if (c->quote != 0u && (!c->line_start || c->quote != p->inline_q) &&
            !c->line && !c->block && !c->closing && !c->escaped &&
            c->escape_cut == 0 && i >= c->skip && i >= c->cuts_start) {
            int32_t stop = c->cuts_start + 2 * c->cuts_target - 1;
            int32_t end = (len < stop) ? len : stop;
            if (i < end) {
                int32_t i0 = i;
                const uint8_t qch = c->quote;
                const uint8_t escch = p->escape;
                const uint8_t lfch = p->line_end;
#ifdef RAGEL_PART_NEON
                const uint8x16_t vq = vdupq_n_u8(qch);
                while (i + 16 <= end) {
                    uint8x16_t v = vld1q_u8(src + i);
                    uint8x16_t hit = vorrq_u8(vceqq_u8(v, vq), vceqq_u8(v, vlf));
                    if (escch != 0u) hit = vorrq_u8(hit, vceqq_u8(v, vesc));
                    if (vmaxvq_u8(hit) != 0u) {
                        uint64_t hm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)), 0);
                        i += (int32_t)(__builtin_ctzll(hm) >> 2);
                        goto quote_skip_done;
                    }
                    i += 16;
                }
#endif
                while (i < end) {
                    uint8_t b = src[i];
                    if (b == qch || b == lfch || (escch != 0u && b == escch)) break;
                    i++;
                }
#ifdef RAGEL_PART_NEON
            quote_skip_done:
#endif
                if (i > i0) {
                    for (int32_t k = i - 1; k >= i0; k--) {
                        if ((flags[src[k]] & RAGEL_PART_PROTECTED) == 0u) {
                            c->safe = k + 1;
                            break;
                        }
                    }
                    c->plain = (uint8_t)((p->surf_flags[src[i - 1]] & RAGEL_PSF_QUOTE) == 0u);
                    if (i == len) break;
                }
            }
        } else if (c->plain && c->quote == 0u && !c->line && !c->block && !c->closing && !c->escaped &&
            c->escape_cut == 0 && i >= c->skip && i >= c->cuts_start) {
            int32_t stop = c->cuts_start + c->cuts_target;
            int32_t end = (len < stop) ? len : stop;
            if (i < end) {
                int32_t i0 = i;
#ifdef RAGEL_PART_NEON
                while (i + 16 <= end) {
                    uint8x16_t v = vld1q_u8(src + i);
                    uint8x16_t row = vqtbl2q_u8(bm_plain, vshrq_n_u8(v, 3));
                    uint8x16_t bit = vqtbl1q_u8(bit_lut, vandq_u8(v, mask7));
                    uint8x16_t hit = vtstq_u8(row, bit);
                    uint64_t hm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)), 0);
                    if (hm != 0u) {
                        i += (int32_t)(__builtin_ctzll(hm) >> 2);
                        goto plain_tail_done;
                    }
                    i += 16;
                }
#endif
                while (i < end && (flags[src[i]] & RAGEL_PART_PLAIN_STEP) != 0u) {
                    i++;
                }
#ifdef RAGEL_PART_NEON
            plain_tail_done:
#endif
                for (int32_t k = i - 1; k >= i0; k--) {
                    if ((flags[src[k]] & RAGEL_PART_PROTECTED) == 0u) {
                        c->safe = k + 1;
                        break;
                    }
                }
                if (i == len) break;
            }
        } else if (c->quote == 0u && !c->line_start && !c->line && !c->block && !c->closing &&
                   !c->escaped && !c->enclosed && c->marker == 0u && c->escape_cut == 0 &&
                   i >= c->skip && i >= c->cuts_start + c->cuts_target) {
            int32_t stop = c->cuts_start + 2 * c->cuts_target - 1;
            int32_t end = (len < stop) ? len : stop;
            if (i < end) {
                int32_t i0 = i;
#ifdef RAGEL_PART_NEON
                while (i + 16 <= end) {
                    uint8x16_t v = vld1q_u8(src + i);
                    uint8x16_t row = vqtbl2q_u8(bm_nocut, vshrq_n_u8(v, 3));
                    uint8x16_t bit = vqtbl1q_u8(bit_lut, vandq_u8(v, mask7));
                    uint8x16_t hit = vtstq_u8(row, bit);
                    uint64_t hm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)), 0);
                    if (hm != 0u) {
                        i += (int32_t)(__builtin_ctzll(hm) >> 2);
                        goto nocut_tail_done;
                    }
                    i += 16;
                }
#endif
                while (i < end && (flags[src[i]] & RAGEL_PART_NOCUT_STEP) != 0u) {
                    i++;
                }
#ifdef RAGEL_PART_NEON
            nocut_tail_done:
#endif
                if (i > i0) {
                    for (int32_t k = i - 1; k >= i0; k--) {
                        if ((flags[src[k]] & RAGEL_PART_PROTECTED) == 0u) {
                            c->safe = k + 1;
                            break;
                        }
                    }
                    c->plain = 0u;
                    if (i == len) break;
                }
            }
        }
#ifdef RAGEL_PART_NEON
        else if (c->line && i >= c->skip && i + 16 <= len) {
            int32_t i0 = i;
            while (i + 16 <= len) {
                uint8x16_t v = vld1q_u8(src + i);
                uint8x16_t hit = vceqq_u8(v, vlf);
                if (vmaxvq_u8(hit) != 0u) {
                    uint64_t hm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)), 0);
                    i += (int32_t)(__builtin_ctzll(hm) >> 2);
                    break;
                }
                i += 16;
            }
            if (i > i0) {
                for (int32_t k = i - 1; k >= i0; k--) {
                    if ((flags[src[k]] & RAGEL_PART_PROTECTED) == 0u) {
                        c->safe = k + 1;
                        break;
                    }
                }
                if (i == len) break;
            }
        }
#endif
        if ((flags[src[i]] & RAGEL_PART_PROTECTED) == 0u) {
            c->safe = i + 1;
        }
        if (i >= c->skip) {
            part_step(p, c, i, src, len, parts, parts_cap);
        }
        i++;
    }
    return i;
}
