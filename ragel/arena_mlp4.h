#ifndef MINIREHS_RAGEL_ARENA_MLP4_H
#define MINIREHS_RAGEL_ARENA_MLP4_H

#ifdef RAGEL_BLOCK_STATS

// Interleaved 8-way / 4-way / 2-way memory-level parallelism (MLP) prefix
// pre-pass for ragel_scan_arena_flat. Overlaps independent L2 AC and product
// DFA loads across arena jobs in lockstep, cascades prod[0] retirements
// (3 -> 2 and 1 -> 0), bounds working set to L1D-friendly micro-batches, and
// completes clean EOF jobs in one contiguous span.

typedef struct {
    int32_t  orig_pos;
    int32_t  end;
    unsigned watch;
    unsigned events;
    uint16_t saved_policy;
    uint8_t  done;
    uint8_t  track_only;
    uint8_t  has_role_lut;
    uint8_t  enable_dec;
    uint8_t  enable_b64;
    uint8_t  syntax;
    uint8_t  any_sol;
    uint8_t  decode;
    uint8_t  promoted;
} ragel_mlp4_meta;

typedef struct {
    const uint8_t *data;
    int32_t  i;
    int32_t  end;
    uint32_t state;
    uint16_t s0;
    uint16_t s1;
    uint64_t seen;
    unsigned watch;
    unsigned events;
    int      job_idx;
} ragel_mlp4_lane;

static inline void ragel_mlp4_flush_win24(
    ragel_c_scan_state *st, const uint8_t *data, uint8_t *win24_freq256,
    int32_t commit_start, int32_t adv
) {
    while (st->next_win_end >= commit_start && st->next_win_end < adv) {
        int32_t wi = st->next_win_end;
        if (st->win_step < adv - wi) {
            if (st->win_step == 12 && adv - wi > 24) {
#ifdef RAGEL_RAW_NEON
                if (st->n <= 512 && adv - wi > 48) {
                    int32_t windows = 1 + (adv - 1 - wi) / 12;
                    ragel_win24_run(data + (wi - 23), st, (unsigned)windows, NULL);
                    st->next_win_end = wi + 12 * windows;
                    break;
                }
#endif
                int four = adv - wi > 36;
                int32_t advance = four ? 48 : 36;
                ragel_win24_overlap(data + (wi - 23), st, four, NULL);
                st->next_win_end = wi <= INT32_MAX - advance ? wi + advance : -1;
                continue;
            }
            int32_t next = wi + st->win_step;
            ragel_win24_pair(data + (wi - 23), data + (next - 23), win24_freq256, st, NULL);
            st->next_win_end = st->win_step <= INT32_MAX - next ? next + st->win_step : -1;
            continue;
        }
        double h = ragel_win24_entropy(data + (wi - 23), win24_freq256);
        ragel_win24_commit(st, NULL, h);
        st->next_win_end = st->win_step <= INT32_MAX - wi ? wi + st->win_step : -1;
    }
}

static inline int ragel_mlp4_classify_job(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const ragel_c_arena_job *job,
    ragel_mlp4_meta *m
) {
    ragel_c_cgo_scratch *cgo = job->cgo;
    if (cgo == NULL || job->data == NULL || job->tf == NULL) return 0;
    ragel_c_scan_state *st = &cgo->st;
    ragel_c_track_fixed *tf = job->tf;
    ragel_c_scratch_fixed *sf = job->sf;
    ragel_c_sd_state *sd = &cgo->sd;

    if (tf->lexer.limit && st->lexer_mode != RAGEL_LEXER_LOCAL &&
        tf->field_lex.profile != RAGEL_FIELD_ALTERNATIVES) {
        return 0;
    }
    if (st->scan_limit > st->n || st->scan_limit - st->pos > 65536) return 0;
    if (st->num_runners != 0 || st->active_dfa_mask != 0 || st->has_pending_trim) return 0;
    if (st->active_prod_mask > 3u) return 0;
    if ((st->active_prod_mask & 1u) &&
        (!prog->prods[0].trans2 || st->prod_states[0] >= prog->prods[0].num_states)) {
        return 0;
    }
    if ((st->active_prod_mask & 2u) &&
        (!prog->prods[1].trans2 || st->prod_states[1] >= prog->prods[1].num_states)) {
        return 0;
    }
    if (st->active_prod_mask == 0 && prog->ac_hot2 != NULL) return 0;

    uint8_t track_only = st->track_only != 0;
    uint8_t has_role_lut = 0, enable_dec = 0, enable_b64 = 0, syntax = 0;
    int decode = 0;

    if (track_only) {
        if (tf->layout.limit != 0) return 0;
    } else {
        if (st->pos != 0) return 0;
        if (sf == NULL || sf->content.enabled != 0 || tf->layout.limit != 0) return 0;
#ifdef RAGEL_RAW_AVX2
        if (!prog->vector_stats) return 0;
#endif
        if (st->collect_morph && st->has_role_lut && role_lut != NULL && job->roles48 != NULL &&
            st->enable_inline_decode && job->norm_buf != NULL && st->enable_b64) {
            has_role_lut = 1;
            enable_dec = 1;
            enable_b64 = 1;
            syntax = st->enable_syntax != 0;
        } else if (st->collect_morph && !st->enable_syntax) {
            if (role_lut == NULL && st->enable_inline_decode && job->norm_buf != NULL) {
                has_role_lut = 0;
                enable_dec = 1;
                enable_b64 = st->enable_b64 != 0;
                syntax = 0;
            } else if (role_lut != NULL && job->roles48 != NULL && st->enable_sketch12 &&
                       !st->enable_b64 && !st->enable_inline_decode) {
                has_role_lut = 1;
                enable_dec = 0;
                enable_b64 = 0;
                syntax = 0;
            } else {
                return 0;
            }
        } else {
            return 0;
        }
        decode = enable_dec && (st->pos < st->dec_limit);
        if (decode && sd->forked) return 0;
    }

    int32_t end = st->scan_limit < st->n - 1 ? st->scan_limit : st->n - 1;
    if (decode && st->dec_limit < end) end = st->dec_limit;
    if (end - st->pos < 8) return 0;

    const uint8_t *data = job->data;
    if (st->pos == 0) {
        if (prog->soi_starters[data[0]]) return 0;
        if (st->scan_limit >= 3 &&
            (~prog->soi_possible[data[0]] & ((UINT64_C(1) << (data[1] & 31)) |
                                             (UINT64_C(1) << (32 + (data[2] & 31)))))) {
            st->raw_soi_state = st->trim_soi_state = st->sol_strict_state = RAGEL_DEAD_DFA_STATE;
            st->in_lead_trim = 0;
        }
    }
    if (prog->any_trie_enabled && ragel_trie_live(st)) return 0;

    uint8_t any_sol = (prog->sol_track_mask & (uint8_t)(1u << st->track_kind)) != 0;
    unsigned watch = PAIR_START | (any_sol ? PAIR_LINE : 0) | (decode ? PAIR_DECODE : 0);
    if (st->dec_limit >= RAGEL_SD_QUOTE_LIMIT) watch &= ~(PAIR_DQUOTE | PAIR_SQUOTE);

    m->orig_pos = st->pos;
    m->end = end;
    m->watch = watch;
    m->events = ragel_adj_events(watch);
    m->track_only = track_only;
    m->has_role_lut = has_role_lut;
    m->enable_dec = enable_dec;
    m->enable_b64 = enable_b64;
    m->syntax = syntax;
    m->any_sol = any_sol;
    m->decode = (uint8_t)decode;
    m->promoted = 0;
    return 1;
}

static inline int ragel_mlp4_step_one(
    const ragel_c_prog *restrict p, const ragel_c_arena_job *job,
    unsigned active, uint8_t any_sol, int decode,
    ragel_mlp4_lane *L
) {
    const uint8_t *data = L->data;
    ragel_c_scan_state *st = &job->cgo->st;
    ragel_c_track_fixed *tf = job->tf;
    int32_t i = L->i;
    uint8_t byte = data[i];
    uint32_t info = p->byte_props[byte];
    if (any_sol && (info & BYTE_LINE)) return 0;
    if ((info & p->starter_second[data[i + 1]]) &&
        ragel_starter_possible(p, data + i, st->n - i)) return 0;
    if (decode && (info & BYTE_SD_FORK) &&
        !ragel_plain_can_ignore_fork(data, i, st->dec_limit, byte)) return 0;
    uint16_t next = ragel_ac16_at(p, L->state, (uint8_t)(info >> BYTE_AC_SHIFT));
    const ragel_c_prod *pr0 = &p->prods[0], *pr1 = &p->prods[1];
    uint32_t a = (active & 1u) ? pr0->trans[((uint32_t)L->s0 << pr0->alpha_shift) | pr0->alpha_map[byte]] : 0;
    uint32_t b = (active & 2u) ? pr1->trans[((uint32_t)L->s1 << pr1->alpha_shift) | pr1->alpha_map[byte]] : 0;
    const ragel_c_dfa_trans_eff *ea = NULL, *eb = NULL;
    if (a >> 31) {
        ea = &pr0->eff_table[a & 0x7fffffffu];
        a = ea->next_state;
    }
    if (b >> 31) {
        eb = &pr1->eff_table[b & 0x7fffffffu];
        b = eb->next_state;
    }
    if ((active & 2u) && b == pr1->dead_state) return 0;
    if ((next & 0x8000u) && !ragel_prefix_effects(p, data, st, tf, i + 1, 0, next)) return 0;
    uint8_t fenced = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
    if (ea) ragel_dfa_effects(pr0, ea, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
    if (eb) ragel_dfa_effects(pr1, eb, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, NULL);
    L->state = next & 0x7fffu;
    if (active & 1u) L->s0 = (uint16_t)a;
    if (active & 2u) L->s1 = (uint16_t)b;
    L->seen |= p->plain_props[byte];
    L->i = i + 1;
    if ((active & 1u) && a == pr0->dead_state) return 2;
    return 1;
}

static inline void ragel_mlp4_load_lane(
    ragel_mlp4_lane *L, const ragel_c_arena_job *jobs, const ragel_mlp4_meta *meta, int jidx
) {
    const ragel_c_scan_state *st = &jobs[jidx].cgo->st;
    L->data = jobs[jidx].data;
    L->i = st->pos;
    L->end = meta[jidx].end;
    L->state = (uint32_t)st->ac_state;
    L->s0 = st->prod_states[0];
    L->s1 = st->prod_states[1];
    L->seen = 0;
    L->watch = meta[jidx].watch;
    L->events = meta[jidx].events;
    L->job_idx = jidx;
}

static inline void ragel_mlp4_store_lane(
    const ragel_c_prog *p, const ragel_mlp4_lane *L,
    ragel_c_arena_job *jobs, ragel_mlp4_meta *meta,
    unsigned active, uint8_t *next_q, int *next_nq
) {
    int jidx = L->job_idx;
    ragel_c_cgo_scratch *cgo = jobs[jidx].cgo;
    ragel_c_scan_state *st = &cgo->st;
    if (meta[jidx].decode) {
        if (L->seen & (UINT64_C(1) << PAIR_SPACE)) cgo->sd.seen_space = 1;
        if (L->seen & (UINT64_C(1) << PAIR_PLUS)) cgo->sd.seen_plus = 1;
    }
    if (active & 1u) st->prod_states[0] = L->s0;
    if (active & 2u) st->prod_states[1] = L->s1;
    st->ac_state = (int32_t)L->state;
    st->pos = L->i;
    if ((active & 1u) && L->s0 == p->prods[0].dead_state) {
        st->active_prod_mask &= ~UINT64_C(1);
        if (next_q != NULL && L->end - L->i >= 8 &&
            ((active & ~1u) != 0 || p->ac_hot2 == NULL)) {
            meta[jidx].promoted = 1;
            next_q[(*next_nq)++] = (uint8_t)jidx;
        }
    }
}

static inline int ragel_mlp4_resolve_lane(
    const ragel_c_prog *restrict p, ragel_c_arena_job *jobs, const ragel_mlp4_meta *meta,
    unsigned active, ragel_mlp4_lane *L,
    unsigned ev, uint16_t a, uint16_t b, uint16_t mid, uint16_t nxt, uint64_t item
) {
    int jidx = L->job_idx;
    if (!ev && !((a | b) & 0x8000u)) {
        if (!((mid | nxt) & 0x8000u) ||
            ragel_prefix_effects(p, L->data, &jobs[jidx].cgo->st, jobs[jidx].tf, L->i + 2, mid, nxt)) {
            L->state = nxt & 0x7fffu;
            if (active & 1u) L->s0 = a;
            if (active & 2u) L->s1 = b;
            L->seen |= item;
            L->i += 2;
            return 1;
        }
    }
    int r = ragel_mlp4_step_one(p, &jobs[jidx], active, meta[jidx].any_sol, meta[jidx].decode, L);
    return r == 1;
}

// 4-way pure-register lockstep wave (plus 2-way drain). Keeping N=4 avoids
// excessive stop_any stalls and stack spills while overlapping independent
// L2 AC and product DFA chains across four arena jobs.
static inline RAGEL_FORCEINLINE void ragel_mlp_wave4(
    const ragel_c_prog *restrict p,
    ragel_c_arena_job *jobs,
    ragel_mlp4_meta *meta,
    const uint8_t *q,
    int nq,
    int *pqpos,
    ragel_mlp4_lane *L,
    int *plive,
    uint8_t *next_q,
    int *next_nq,
    unsigned active,
    int use_pairs
) {
    const uint64_t *restrict pairs = p->plain_pairs;
    const uint64_t *restrict keys = p->plain_props;
    const uint16_t *restrict ac16 = p->ac_trans16;
    const unsigned stride = p->ac_ascii_stride;
    const ragel_c_prod *pr0 = &p->prods[0];
    const ragel_c_prod *pr1 = &p->prods[1];
    const uint16_t *restrict t2_0 = (active & 1u) ? pr0->trans2 : NULL;
    const uint16_t *restrict t2_1 = (active & 2u) ? pr1->trans2 : NULL;
    const size_t ns0 = (active & 1u) ? pr0->num_states : 0;
    const size_t ns1 = (active & 2u) ? pr1->num_states : 0;
    const unsigned sh0 = (active & 1u) ? pr0->alpha_shift : 0;
    const unsigned sh1 = (active & 2u) ? pr1->alpha_shift : 0;

    int live = *plive;
    int qpos = *pqpos;

    while (live == 4) {
        const uint8_t *p0 = L[0].data + L[0].i;
        const uint8_t *p1 = L[1].data + L[1].i;
        const uint8_t *p2 = L[2].data + L[2].i;
        const uint8_t *p3 = L[3].data + L[3].i;

        int32_t r0 = L[0].end - L[0].i;
        int32_t r1 = L[1].end - L[1].i;
        int32_t r2 = L[2].end - L[2].i;
        int32_t r3 = L[3].end - L[3].i;
        int32_t minr = r0 < r1 ? r0 : r1;
        if (r2 < minr) minr = r2;
        if (r3 < minr) minr = r3;
        int32_t steps = minr >> 1;

        uint32_t st0 = L[0].state, st1 = L[1].state, st2 = L[2].state, st3 = L[3].state;
        uint16_t p0_0 = L[0].s0, p0_1 = L[1].s0, p0_2 = L[2].s0, p0_3 = L[3].s0;
        uint16_t p1_0 = L[0].s1, p1_1 = L[1].s1, p1_2 = L[2].s1, p1_3 = L[3].s1;
        uint64_t seen0 = L[0].seen, seen1 = L[1].seen, seen2 = L[2].seen, seen3 = L[3].seen;
        const unsigned w_sup = use_pairs ? 0u : (L[0].watch | L[1].watch | L[2].watch | L[3].watch);
        const unsigned e_sup = use_pairs ? (L[0].events | L[1].events | L[2].events | L[3].events) : 0u;

        unsigned ev0 = 0, ev1 = 0, ev2 = 0, ev3 = 0;
        uint16_t a0 = 0, a1 = 0, a2 = 0, a3 = 0;
        uint16_t b0 = 0, b1 = 0, b2 = 0, b3 = 0;
        uint16_t mid0 = 0, mid1 = 0, mid2 = 0, mid3 = 0;
        uint16_t nxt0 = 0, nxt1 = 0, nxt2 = 0, nxt3 = 0;
        uint64_t item0 = 0, item1 = 0, item2 = 0, item3 = 0;
        int stopped = 0;

        for (; steps > 0; --steps) {
            unsigned cx0, cy0, cx1, cy1, cx2, cy2, cx3, cy3;
            if (use_pairs) {
                item0 = pairs[ragel_adj_key(p0)];
                item1 = pairs[ragel_adj_key(p1)];
                item2 = pairs[ragel_adj_key(p2)];
                item3 = pairs[ragel_adj_key(p3)];

                ev0 = (unsigned)(item0 | pairs[ragel_adj_key(p0 + 1)]) & e_sup;
                ev1 = (unsigned)(item1 | pairs[ragel_adj_key(p1 + 1)]) & e_sup;
                ev2 = (unsigned)(item2 | pairs[ragel_adj_key(p2 + 1)]) & e_sup;
                ev3 = (unsigned)(item3 | pairs[ragel_adj_key(p3 + 1)]) & e_sup;

                cx0 = (uint8_t)(item0 >> ADJ_X); cy0 = (uint8_t)(item0 >> ADJ_Y);
                cx1 = (uint8_t)(item1 >> ADJ_X); cy1 = (uint8_t)(item1 >> ADJ_Y);
                cx2 = (uint8_t)(item2 >> ADJ_X); cy2 = (uint8_t)(item2 >> ADJ_Y);
                cx3 = (uint8_t)(item3 >> ADJ_X); cy3 = (uint8_t)(item3 >> ADJ_Y);

                if (active & 1u) {
                    a0 = t2_0[((item0 >> ADJ_P0) & ADJ_COLUMN_MASK) * ns0 + p0_0];
                    a1 = t2_0[((item1 >> ADJ_P0) & ADJ_COLUMN_MASK) * ns0 + p0_1];
                    a2 = t2_0[((item2 >> ADJ_P0) & ADJ_COLUMN_MASK) * ns0 + p0_2];
                    a3 = t2_0[((item3 >> ADJ_P0) & ADJ_COLUMN_MASK) * ns0 + p0_3];
                }
                if (active & 2u) {
                    b0 = t2_1[((item0 >> ADJ_P1) & ADJ_COLUMN_MASK) * ns1 + p1_0];
                    b1 = t2_1[((item1 >> ADJ_P1) & ADJ_COLUMN_MASK) * ns1 + p1_1];
                    b2 = t2_1[((item2 >> ADJ_P1) & ADJ_COLUMN_MASK) * ns1 + p1_2];
                    b3 = t2_1[((item3 >> ADJ_P1) & ADJ_COLUMN_MASK) * ns1 + p1_3];
                }

                mid0 = ac16[(size_t)st0 * stride + cx0];
                mid1 = ac16[(size_t)st1 * stride + cx1];
                mid2 = ac16[(size_t)st2 * stride + cx2];
                mid3 = ac16[(size_t)st3 * stride + cx3];

                nxt0 = ac16[(size_t)(mid0 & 0x7fffu) * stride + cy0];
                nxt1 = ac16[(size_t)(mid1 & 0x7fffu) * stride + cy1];
                nxt2 = ac16[(size_t)(mid2 & 0x7fffu) * stride + cy2];
                nxt3 = ac16[(size_t)(mid3 & 0x7fffu) * stride + cy3];
            } else {
                uint64_t x0 = keys[p0[0]], y0 = keys[p0[1]], z0 = keys[p0[2]];
                uint64_t x1 = keys[p1[0]], y1 = keys[p1[1]], z1 = keys[p1[2]];
                uint64_t x2 = keys[p2[0]], y2 = keys[p2[1]], z2 = keys[p2[2]];
                uint64_t x3 = keys[p3[0]], y3 = keys[p3[1]], z3 = keys[p3[2]];

                ev0 = (unsigned)((x0 & (y0 >> 16)) | (y0 & (z0 >> 16))) & w_sup;
                ev1 = (unsigned)((x1 & (y1 >> 16)) | (y1 & (z1 >> 16))) & w_sup;
                ev2 = (unsigned)((x2 & (y2 >> 16)) | (y2 & (z2 >> 16))) & w_sup;
                ev3 = (unsigned)((x3 & (y3 >> 16)) | (y3 & (z3 >> 16))) & w_sup;

                cx0 = (uint8_t)(x0 >> PAIR_AC); cy0 = (uint8_t)(y0 >> PAIR_AC);
                cx1 = (uint8_t)(x1 >> PAIR_AC); cy1 = (uint8_t)(y1 >> PAIR_AC);
                cx2 = (uint8_t)(x2 >> PAIR_AC); cy2 = (uint8_t)(y2 >> PAIR_AC);
                cx3 = (uint8_t)(x3 >> PAIR_AC); cy3 = (uint8_t)(y3 >> PAIR_AC);

                if (active & 1u) {
                    a0 = ragel_product_pair(pr0, p0_0, ((unsigned)(uint8_t)(x0 >> PAIR_P0) << sh0) | (uint8_t)(y0 >> PAIR_P0));
                    a1 = ragel_product_pair(pr0, p0_1, ((unsigned)(uint8_t)(x1 >> PAIR_P0) << sh0) | (uint8_t)(y1 >> PAIR_P0));
                    a2 = ragel_product_pair(pr0, p0_2, ((unsigned)(uint8_t)(x2 >> PAIR_P0) << sh0) | (uint8_t)(y2 >> PAIR_P0));
                    a3 = ragel_product_pair(pr0, p0_3, ((unsigned)(uint8_t)(x3 >> PAIR_P0) << sh0) | (uint8_t)(y3 >> PAIR_P0));
                }
                if (active & 2u) {
                    b0 = ragel_product_pair(pr1, p1_0, ((unsigned)(uint8_t)(x0 >> PAIR_P1) << sh1) | (uint8_t)(y0 >> PAIR_P1));
                    b1 = ragel_product_pair(pr1, p1_1, ((unsigned)(uint8_t)(x1 >> PAIR_P1) << sh1) | (uint8_t)(y1 >> PAIR_P1));
                    b2 = ragel_product_pair(pr1, p1_2, ((unsigned)(uint8_t)(x2 >> PAIR_P1) << sh1) | (uint8_t)(y2 >> PAIR_P1));
                    b3 = ragel_product_pair(pr1, p1_3, ((unsigned)(uint8_t)(x3 >> PAIR_P1) << sh1) | (uint8_t)(y3 >> PAIR_P1));
                }

                item0 = (x0 | y0) & ragel_adj_seen;
                item1 = (x1 | y1) & ragel_adj_seen;
                item2 = (x2 | y2) & ragel_adj_seen;
                item3 = (x3 | y3) & ragel_adj_seen;

                mid0 = ragel_ac16_at(p, st0, cx0);
                mid1 = ragel_ac16_at(p, st1, cx1);
                mid2 = ragel_ac16_at(p, st2, cx2);
                mid3 = ragel_ac16_at(p, st3, cx3);

                nxt0 = ragel_ac16_at(p, mid0 & 0x7fffu, cy0);
                nxt1 = ragel_ac16_at(p, mid1 & 0x7fffu, cy1);
                nxt2 = ragel_ac16_at(p, mid2 & 0x7fffu, cy2);
                nxt3 = ragel_ac16_at(p, mid3 & 0x7fffu, cy3);
            }

            unsigned stop_any = (ev0 | ev1 | ev2 | ev3) |
                                ((a0 | a1 | a2 | a3 | b0 | b1 | b2 | b3 |
                                  mid0 | mid1 | mid2 | mid3 | nxt0 | nxt1 | nxt2 | nxt3) & 0x8000u);
            if (RAGEL_UNLIKELY(stop_any)) {
                stopped = 1;
                break;
            }

            st0 = nxt0; st1 = nxt1; st2 = nxt2; st3 = nxt3;
            if (active & 1u) { p0_0 = a0; p0_1 = a1; p0_2 = a2; p0_3 = a3; }
            if (active & 2u) { p1_0 = b0; p1_1 = b1; p1_2 = b2; p1_3 = b3; }
            seen0 |= item0; seen1 |= item1; seen2 |= item2; seen3 |= item3;
            p0 += 2; p1 += 2; p2 += 2; p3 += 2;
        }

        L[0].i = (int32_t)(p0 - L[0].data); L[0].state = st0; L[0].s0 = p0_0; L[0].s1 = p1_0; L[0].seen = seen0;
        L[1].i = (int32_t)(p1 - L[1].data); L[1].state = st1; L[1].s0 = p0_1; L[1].s1 = p1_1; L[1].seen = seen1;
        L[2].i = (int32_t)(p2 - L[2].data); L[2].state = st2; L[2].s0 = p0_2; L[2].s1 = p1_2; L[2].seen = seen2;
        L[3].i = (int32_t)(p3 - L[3].data); L[3].state = st3; L[3].s0 = p0_3; L[3].s1 = p1_3; L[3].seen = seen3;

        int keep[4] = {1, 1, 1, 1};
        if (stopped) {
            unsigned evs[4] = {ev0, ev1, ev2, ev3};
            uint16_t as[4] = {a0, a1, a2, a3};
            uint16_t bs[4] = {b0, b1, b2, b3};
            uint16_t mids[4] = {mid0, mid1, mid2, mid3};
            uint16_t nxts[4] = {nxt0, nxt1, nxt2, nxt3};
            uint64_t items[4] = {item0, item1, item2, item3};
            for (int k = 0; k < 4; ++k) {
                unsigned exact_ev = evs[k];
                if (exact_ev) {
                    if (use_pairs && L[k].events != e_sup) {
                        const uint8_t *pk = L[k].data + L[k].i;
                        exact_ev = (unsigned)(items[k] | pairs[ragel_adj_key(pk + 1)]) & L[k].events;
                    } else if (!use_pairs && L[k].watch != w_sup) {
                        const uint8_t *pk = L[k].data + L[k].i;
                        uint64_t x = keys[pk[0]], y = keys[pk[1]], z = keys[pk[2]];
                        exact_ev = (unsigned)((x & (y >> 16)) | (y & (z >> 16))) & L[k].watch;
                    }
                }
                keep[k] = ragel_mlp4_resolve_lane(p, jobs, meta, active, &L[k],
                                                  exact_ev, as[k], bs[k], mids[k], nxts[k], items[k]);
            }
        }

        for (int k = 0; k < 4; ++k) {
            if (keep[k] && L[k].end - L[k].i == 1) {
                (void)ragel_mlp4_step_one(p, &jobs[L[k].job_idx], active,
                                          meta[L[k].job_idx].any_sol, meta[L[k].job_idx].decode, &L[k]);
                keep[k] = 0;
            } else if (keep[k] && L[k].i >= L[k].end) {
                keep[k] = 0;
            }
        }

        int write_idx = 0;
        for (int k = 0; k < 4; ++k) {
            if (!keep[k]) {
                ragel_mlp4_store_lane(p, &L[k], jobs, meta, active, next_q, next_nq);
                if (qpos < nq) {
                    ragel_mlp4_load_lane(&L[write_idx++], jobs, meta, q[qpos++]);
                }
            } else {
                if (write_idx != k) L[write_idx] = L[k];
                write_idx++;
            }
        }
        live = write_idx;
    }

    // 2-way drain for 2..3 remaining lanes.
    while (live >= 2) {
        const uint8_t *p0 = L[0].data + L[0].i;
        const uint8_t *p1 = L[1].data + L[1].i;
        int32_t r0 = L[0].end - L[0].i;
        int32_t r1 = L[1].end - L[1].i;
        int32_t steps = (r0 < r1 ? r0 : r1) >> 1;

        uint32_t st0 = L[0].state, st1 = L[1].state;
        uint16_t p0_0 = L[0].s0, p0_1 = L[1].s0;
        uint16_t p1_0 = L[0].s1, p1_1 = L[1].s1;
        uint64_t seen0 = L[0].seen, seen1 = L[1].seen;
        const unsigned w_sup = use_pairs ? 0u : (L[0].watch | L[1].watch);
        const unsigned e_sup = use_pairs ? (L[0].events | L[1].events) : 0u;

        unsigned ev0 = 0, ev1 = 0;
        uint16_t a0 = 0, a1 = 0, b0 = 0, b1 = 0;
        uint16_t mid0 = 0, mid1 = 0, nxt0 = 0, nxt1 = 0;
        uint64_t item0 = 0, item1 = 0;
        int stopped = 0;

        for (; steps > 0; --steps) {
            unsigned cx0, cy0, cx1, cy1;
            if (use_pairs) {
                item0 = pairs[ragel_adj_key(p0)];
                item1 = pairs[ragel_adj_key(p1)];
                ev0 = (unsigned)(item0 | pairs[ragel_adj_key(p0 + 1)]) & e_sup;
                ev1 = (unsigned)(item1 | pairs[ragel_adj_key(p1 + 1)]) & e_sup;
                cx0 = (uint8_t)(item0 >> ADJ_X); cy0 = (uint8_t)(item0 >> ADJ_Y);
                cx1 = (uint8_t)(item1 >> ADJ_X); cy1 = (uint8_t)(item1 >> ADJ_Y);
                if (active & 1u) {
                    a0 = t2_0[((item0 >> ADJ_P0) & ADJ_COLUMN_MASK) * ns0 + p0_0];
                    a1 = t2_0[((item1 >> ADJ_P0) & ADJ_COLUMN_MASK) * ns0 + p0_1];
                }
                if (active & 2u) {
                    b0 = t2_1[((item0 >> ADJ_P1) & ADJ_COLUMN_MASK) * ns1 + p1_0];
                    b1 = t2_1[((item1 >> ADJ_P1) & ADJ_COLUMN_MASK) * ns1 + p1_1];
                }
                mid0 = ac16[(size_t)st0 * stride + cx0];
                mid1 = ac16[(size_t)st1 * stride + cx1];
                nxt0 = ac16[(size_t)(mid0 & 0x7fffu) * stride + cy0];
                nxt1 = ac16[(size_t)(mid1 & 0x7fffu) * stride + cy1];
            } else {
                uint64_t x0 = keys[p0[0]], y0 = keys[p0[1]], z0 = keys[p0[2]];
                uint64_t x1 = keys[p1[0]], y1 = keys[p1[1]], z1 = keys[p1[2]];
                ev0 = (unsigned)((x0 & (y0 >> 16)) | (y0 & (z0 >> 16))) & w_sup;
                ev1 = (unsigned)((x1 & (y1 >> 16)) | (y1 & (z1 >> 16))) & w_sup;
                cx0 = (uint8_t)(x0 >> PAIR_AC); cy0 = (uint8_t)(y0 >> PAIR_AC);
                cx1 = (uint8_t)(x1 >> PAIR_AC); cy1 = (uint8_t)(y1 >> PAIR_AC);
                if (active & 1u) {
                    a0 = ragel_product_pair(pr0, p0_0, ((unsigned)(uint8_t)(x0 >> PAIR_P0) << sh0) | (uint8_t)(y0 >> PAIR_P0));
                    a1 = ragel_product_pair(pr0, p0_1, ((unsigned)(uint8_t)(x1 >> PAIR_P0) << sh0) | (uint8_t)(y1 >> PAIR_P0));
                }
                if (active & 2u) {
                    b0 = ragel_product_pair(pr1, p1_0, ((unsigned)(uint8_t)(x0 >> PAIR_P1) << sh1) | (uint8_t)(y0 >> PAIR_P1));
                    b1 = ragel_product_pair(pr1, p1_1, ((unsigned)(uint8_t)(x1 >> PAIR_P1) << sh1) | (uint8_t)(y1 >> PAIR_P1));
                }
                item0 = (x0 | y0) & ragel_adj_seen;
                item1 = (x1 | y1) & ragel_adj_seen;
                mid0 = ragel_ac16_at(p, st0, cx0);
                mid1 = ragel_ac16_at(p, st1, cx1);
                nxt0 = ragel_ac16_at(p, mid0 & 0x7fffu, cy0);
                nxt1 = ragel_ac16_at(p, mid1 & 0x7fffu, cy1);
            }
            unsigned stop_any = (ev0 | ev1) |
                                ((a0 | a1 | b0 | b1 | mid0 | mid1 | nxt0 | nxt1) & 0x8000u);
            if (RAGEL_UNLIKELY(stop_any)) {
                stopped = 1;
                break;
            }
            st0 = nxt0; st1 = nxt1;
            if (active & 1u) { p0_0 = a0; p0_1 = a1; }
            if (active & 2u) { p1_0 = b0; p1_1 = b1; }
            seen0 |= item0; seen1 |= item1;
            p0 += 2; p1 += 2;
        }

        L[0].i = (int32_t)(p0 - L[0].data); L[0].state = st0; L[0].s0 = p0_0; L[0].s1 = p1_0; L[0].seen = seen0;
        L[1].i = (int32_t)(p1 - L[1].data); L[1].state = st1; L[1].s0 = p0_1; L[1].s1 = p1_1; L[1].seen = seen1;

        int keep[2] = {1, 1};
        if (stopped) {
            unsigned evs[2] = {ev0, ev1};
            uint16_t as[2] = {a0, a1};
            uint16_t bs[2] = {b0, b1};
            uint16_t mids[2] = {mid0, mid1};
            uint16_t nxts[2] = {nxt0, nxt1};
            uint64_t items[2] = {item0, item1};
            for (int k = 0; k < 2; ++k) {
                unsigned exact_ev = evs[k];
                if (exact_ev) {
                    if (use_pairs && L[k].events != e_sup) {
                        const uint8_t *pk = L[k].data + L[k].i;
                        exact_ev = (unsigned)(items[k] | pairs[ragel_adj_key(pk + 1)]) & L[k].events;
                    } else if (!use_pairs && L[k].watch != w_sup) {
                        const uint8_t *pk = L[k].data + L[k].i;
                        uint64_t x = keys[pk[0]], y = keys[pk[1]], z = keys[pk[2]];
                        exact_ev = (unsigned)((x & (y >> 16)) | (y & (z >> 16))) & L[k].watch;
                    }
                }
                keep[k] = ragel_mlp4_resolve_lane(p, jobs, meta, active, &L[k],
                                                  exact_ev, as[k], bs[k], mids[k], nxts[k], items[k]);
            }
        }
        for (int k = 0; k < 2; ++k) {
            if (keep[k] && L[k].end - L[k].i == 1) {
                (void)ragel_mlp4_step_one(p, &jobs[L[k].job_idx], active,
                                          meta[L[k].job_idx].any_sol, meta[L[k].job_idx].decode, &L[k]);
                keep[k] = 0;
            } else if (keep[k] && L[k].i >= L[k].end) {
                keep[k] = 0;
            }
        }
        int write_idx = 0;
        for (int k = 0; k < 2; ++k) {
            if (!keep[k]) {
                ragel_mlp4_store_lane(p, &L[k], jobs, meta, active, next_q, next_nq);
            } else {
                if (write_idx != k) L[write_idx] = L[k];
                write_idx++;
            }
        }
        for (int k = 2; k < live; ++k) {
            L[write_idx++] = L[k];
        }
        live = write_idx;
    }

    *plive = live;
    *pqpos = qpos;
}

static inline RAGEL_FORCEINLINE void ragel_mlp4_run_queue_core(
    const ragel_c_prog *restrict p,
    ragel_c_arena_job *jobs,
    ragel_mlp4_meta *meta,
    const uint8_t *q,
    int nq,
    uint8_t *next_q,
    int *next_nq,
    unsigned active,
    int use_pairs
) {
    if (nq <= 0) return;
    if (nq == 1) {
        int jidx = q[0];
        if (!meta[jidx].promoted) return;
        ragel_c_cgo_scratch *cgo = jobs[jidx].cgo;
        ragel_c_scan_state *st = &cgo->st;
        int32_t ac = st->ac_state;
        int32_t adv;
        if (active == 0) {
            adv = ragel_plain_ac_prefix(p, jobs[jidx].data, st->pos, meta[jidx].end, &ac,
                                        meta[jidx].any_sol, st, &cgo->sd, meta[jidx].decode, jobs[jidx].tf);
        } else {
            adv = ragel_plain_products(p, jobs[jidx].data, st->pos, meta[jidx].end, &ac, active,
                                       meta[jidx].any_sol, st, &cgo->sd, meta[jidx].decode, jobs[jidx].tf);
        }
        st->ac_state = ac;
        st->pos = adv;
        if ((active & 1u) && st->prod_states[0] == p->prods[0].dead_state) {
            st->active_prod_mask &= ~UINT64_C(1);
            if (next_q != NULL && meta[jidx].end - adv >= 8 &&
                ((active & ~1u) != 0 || p->ac_hot2 == NULL)) {
                meta[jidx].promoted = 1;
                next_q[(*next_nq)++] = (uint8_t)jidx;
            }
        }
        return;
    }

    ragel_mlp4_lane L[4];
    int live = 0;
    int qpos = 0;
    while (live < 4 && qpos < nq) {
        ragel_mlp4_load_lane(&L[live++], jobs, meta, q[qpos++]);
    }

    ragel_mlp_wave4(p, jobs, meta, q, nq, &qpos, L, &live, next_q, next_nq, active, use_pairs);

    if (live == 1) {
        int jidx = L[0].job_idx;
        ragel_c_cgo_scratch *cgo = jobs[jidx].cgo;
        ragel_c_scan_state *st = &cgo->st;
        if (meta[jidx].decode) {
            if (L[0].seen & (UINT64_C(1) << PAIR_SPACE)) cgo->sd.seen_space = 1;
            if (L[0].seen & (UINT64_C(1) << PAIR_PLUS)) cgo->sd.seen_plus = 1;
        }
        if (active & 1u) st->prod_states[0] = L[0].s0;
        if (active & 2u) st->prod_states[1] = L[0].s1;
        int32_t ac = (int32_t)L[0].state;
        int32_t adv = L[0].i;
        if (adv < L[0].end) {
            if (active == 0) {
                adv = ragel_plain_ac_prefix(p, L[0].data, adv, L[0].end, &ac,
                                            meta[jidx].any_sol, st, &cgo->sd, meta[jidx].decode, jobs[jidx].tf);
            } else {
                adv = ragel_plain_products(p, L[0].data, adv, L[0].end, &ac, active,
                                           meta[jidx].any_sol, st, &cgo->sd, meta[jidx].decode, jobs[jidx].tf);
            }
        }
        st->ac_state = ac;
        st->pos = adv;
        if ((active & 1u) && st->prod_states[0] == p->prods[0].dead_state) {
            st->active_prod_mask &= ~UINT64_C(1);
            if (next_q != NULL && L[0].end - adv >= 8 &&
                ((active & ~1u) != 0 || p->ac_hot2 == NULL)) {
                meta[jidx].promoted = 1;
                next_q[(*next_nq)++] = (uint8_t)jidx;
            }
        }
    }
}

#define DEFINE_MLP4_QUEUE(ACT) \
    static RAGEL_NOINLINE void ragel_mlp4_queue_pairs_##ACT( \
        const ragel_c_prog *restrict p, ragel_c_arena_job *jobs, ragel_mlp4_meta *meta, \
        const uint8_t *q, int nq, uint8_t *next_q, int *next_nq \
    ) { \
        ragel_mlp4_run_queue_core(p, jobs, meta, q, nq, next_q, next_nq, ACT, 1); \
    } \
    static RAGEL_NOINLINE void ragel_mlp4_queue_plain_##ACT( \
        const ragel_c_prog *restrict p, ragel_c_arena_job *jobs, ragel_mlp4_meta *meta, \
        const uint8_t *q, int nq, uint8_t *next_q, int *next_nq \
    ) { \
        ragel_mlp4_run_queue_core(p, jobs, meta, q, nq, next_q, next_nq, ACT, 0); \
    }

DEFINE_MLP4_QUEUE(3)
DEFINE_MLP4_QUEUE(2)
DEFINE_MLP4_QUEUE(1)
DEFINE_MLP4_QUEUE(0)
#undef DEFINE_MLP4_QUEUE

// Attempt to commit the final byte n-1 directly when clean, so the full
// [0, n) span completes in a single contiguous stats + EOF pass.
static inline int ragel_mlp4_try_final_byte(
    const ragel_c_prog *prog,
    const ragel_c_arena_job *job,
    const ragel_mlp4_meta *m
) {
    ragel_c_cgo_scratch *cgo = job->cgo;
    ragel_c_scan_state *st = &cgo->st;
    ragel_c_track_fixed *tf = job->tf;
    const int32_t n = st->n;
    const int32_t idx = n - 1;
    if (st->pos != idx || st->scan_limit != n) return 0;
    if (!m->track_only) {
        if (st->enable_morpheme || cgo->auto_morpheme) return 0;
        if (m->enable_dec && st->dec_limit < n) return 0;
    }

    uint8_t b = job->data[idx];
    uint32_t info = prog->byte_props[b];
    if (m->any_sol && (info & BYTE_LINE)) return 0;
    if ((prog->starter_accept1_mask[b >> 6] >> (b & 63)) & 1u) return 0;
    if (!m->track_only && m->enable_dec &&
        (((info >> BYTE_LEAD_SHIFT) & 3u) == RAGEL_SD_FORK)) {
        return 0;
    }

    uint16_t next = ragel_ac16_at(prog, (uint32_t)st->ac_state, (uint8_t)(info >> BYTE_AC_SHIFT));
    unsigned plan = 0;
    if (next & 0x8000u) {
        plan = prog->ac_plan[next & 0x7fffu];
        if (!(plan & AC_LOCAL_MASK)) return 0;
    }

    // Commit in exact causal order: AC local -> AC state -> products -> decode obs.
    if (next & 0x8000u) {
        ragel_commit_local(prog, job->data, next & 0x7fffu, plan, st, tf, n);
    }
    st->ac_state = (int32_t)(next & 0x7fffu);

    uint64_t active = st->active_prod_mask;
    uint8_t fenced = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
    if (active & 1u) {
        const ragel_c_prod *pr0 = &prog->prods[0];
        uint32_t a = pr0->trans[((uint32_t)st->prod_states[0] << pr0->alpha_shift) | pr0->alpha_map[b]];
        uint8_t parked = 0;
        if (a >> 31) {
            const ragel_c_dfa_trans_eff *ea = &pr0->eff_table[a & 0x7fffffffu];
            a = ea->next_state;
            ragel_dfa_effects(pr0, ea, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, &parked);
        }
        st->prod_states[0] = (uint16_t)a;
        if (a == pr0->dead_state || parked) active &= ~UINT64_C(1);
    }
    if (active & 2u) {
        const ragel_c_prod *pr1 = &prog->prods[1];
        uint32_t bv = pr1->trans[((uint32_t)st->prod_states[1] << pr1->alpha_shift) | pr1->alpha_map[b]];
        uint8_t parked = 0;
        if (bv >> 31) {
            const ragel_c_dfa_trans_eff *eb = &pr1->eff_table[bv & 0x7fffffffu];
            bv = eb->next_state;
            ragel_dfa_effects(pr1, eb, st, fenced, tf->flags, tf->unf_flags, tf->slots, tf->regs, &parked);
        }
        st->prod_states[1] = (uint16_t)bv;
        if (bv == pr1->dead_state || parked) active &= ~UINT64_C(2);
    }
    st->active_prod_mask = active;

    if (!m->track_only && m->enable_dec) {
        if (info & BYTE_SPACE) cgo->sd.seen_space = 1;
        else if (info & BYTE_PLUS) cgo->sd.seen_plus = 1;
    }

    st->pos = n;
    return 1;
}

static inline void ragel_mlp4_flush_chunk(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    ragel_c_arena_job *jobs,
    ragel_mlp4_meta *meta,
    int32_t from,
    int32_t to,
    uint8_t *q3, int nq3,
    uint8_t *q2, int nq2,
    uint8_t *q1, int nq1,
    uint8_t *q0, int nq0
) {
    // Phase 2: cascading 8-way / 4-way / 2-way interleaved AC + product prefix passes.
    if (prog->plain_pairs != NULL) {
        if (nq3 >= 2) ragel_mlp4_queue_pairs_3(prog, jobs, meta, q3, nq3, q2, &nq2);
        if (nq2 >= 1) ragel_mlp4_queue_pairs_2(prog, jobs, meta, q2, nq2, NULL, NULL);
        if (nq1 >= 2) ragel_mlp4_queue_pairs_1(prog, jobs, meta, q1, nq1, q0, &nq0);
        if (nq0 >= 1) ragel_mlp4_queue_pairs_0(prog, jobs, meta, q0, nq0, NULL, NULL);
    } else {
        if (nq3 >= 2) ragel_mlp4_queue_plain_3(prog, jobs, meta, q3, nq3, q2, &nq2);
        if (nq2 >= 1) ragel_mlp4_queue_plain_2(prog, jobs, meta, q2, nq2, NULL, NULL);
        if (nq1 >= 2) ragel_mlp4_queue_plain_1(prog, jobs, meta, q1, nq1, q0, &nq0);
        if (nq0 >= 1) ragel_mlp4_queue_plain_0(prog, jobs, meta, q0, nq0, NULL, NULL);
    }

    // Phase 3: flush stats while chunk buffers remain hot in L1D.
    for (int32_t k = from; k < to; ++k) {
        ragel_mlp4_meta *m = &meta[k];
        if (m->done) continue;
        ragel_c_arena_job *job = &jobs[k];
        ragel_c_cgo_scratch *cgo = job->cgo;
        ragel_c_scan_state *st = &cgo->st;

        if (st->pos > m->orig_pos) {
            int clean_eof = ragel_mlp4_try_final_byte(prog, job, m);
            if (m->track_only) {
                if (clean_eof) {
                    st->restart_dfa_mask = 0;
                    if (prog->eof_all_pure &&
                        (((st->dfa_entered_mask | st->new_dfa_mask) & prog->impure_eof_dfa_mask) == 0)) {
                        const uint64_t *m4 = (st->track_kind == 1 && cgo->sd.has_decoded) ? cgo->sd.norm_byte_mask : NULL;
                        ragel_apply_track_eof(prog, st, job->tf, job->data, st->n, m4);
                    }
                    continue;
                }
            } else {
                const int32_t adv = st->pos;
                ragel_mlp4_flush_win24(st, job->data, job->sf->win24_freq256, 0, adv);
                ragel_morph_chunk(prog, st, job->sf->freq256, job->roles48,
                                  m->has_role_lut ? role_lut : NULL, job->data, 0, (unsigned)adv, m->syntax);
                if (m->enable_b64 && st->dec_limit > 0) {
                    uint8_t b64_fence = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
                    if (!(adv >= st->dec_limit && ragel_b64_whole(prog, st, st->dec_limit, b64_fence))) {
                        uint8_t b64_class = ragel_b64_skip_class(st);
                        int32_t b64_end = adv < st->dec_limit ? adv : st->dec_limit;
                        ragel_b64_range(prog, st, job->data, 0, b64_end, st->dec_limit, st->n, b64_fence, &b64_class);
                    }
                }
                if (st->enable_sketch12) {
                    ragel_commit_raw(st, m->enable_dec ? &cgo->sd : NULL,
                                     cgo->events.raw_keys, job->data, (unsigned)adv);
                }
                if (clean_eof) {
                    ragel_c_sd_state *sd = &cgo->sd;
                    st->restart_dfa_mask = 0;
                    if (m->enable_dec && !sd->finished) {
                        sd->finished = 1;
                        sd->has_decoded = 0;
                        sd->single_layer_url = 0;
                        sd->url_has_upper = 0;
                        sd->norm_out = 0;
                        sd->nested_layers = 0;
                        sd->norm_valid_utf8 = 1;
                        sd->norm_decode_flags = 0;
                    }
                    if (cgo->dec_fused && !sd->has_decoded) cgo->dec_fused = 0;
                    if (prog->eof_all_pure &&
                        (((st->dfa_entered_mask | st->new_dfa_mask) & prog->impure_eof_dfa_mask) == 0)) {
                        ragel_apply_track_eof(prog, st, job->tf, job->data, st->n, st->raw_byte_mask);
                    }
                    if (!cgo->narrow.done) {
                        int may_narrow;
                        if (m->enable_dec && st->n <= st->dec_limit) {
                            may_narrow = (st->raw_byte_mask[3] & ~UINT64_C(0xf)) != 0;
                        } else {
                            may_narrow = ragel_c_may_have_narrowing(st->raw_byte_mask);
                        }
                        if (may_narrow) {
                            ragel_c_collect_narrowing(job->data, st->n, &cgo->narrow);
                        } else {
                            cgo->narrow.done = 1;
                            cgo->narrow.count = 0;
                        }
                    }
                    ragel_c_track_fixed *tf = job->tf;
                    if (st->eof_done != 0 &&
                        st->dec_limit >= st->n && !st->defer_raw_sketch && !st->prefer_norm_sketch &&
                        cgo->syntax_yield == 0 && cgo->token_count == 0 && cgo->field_count == 0 &&
                        tf->lexer.limit == 0 && tf->layout.limit == 0 &&
                        (job->sf == NULL || job->sf->content.enabled == 0) &&
                        st->dirty_cat_mask == 0 && st->dirty_bigram_row == 0 &&
                        cgo->narrow.done != 0 && cgo->narrow.count == 0 &&
                        !st->morpheme_done && st->total_fence_toggles == 0 &&
                        (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) == 0 &&
                        st->new_dfa_mask == 0 && st->has_pending_trim == 0) {
                        uint64_t dcm = 0;
                        for (int cw = 0; cw < RAGEL_DIRTY_CHAIN_WORDS; cw++) dcm |= st->dirty_chain_mask[cw];
                        if (dcm == 0 && !cgo->dec_fused && !sd->forked &&
                            !sd->used_query_plus && !sd->has_decoded && sd->norm_out == 0) {
                            cgo->arena_clean_eof = 1;
                        }
                    }
                    continue;
                }
            }
        }

        // Hand off remaining bytes (or un-eligible jobs) without re-running fast_scalar.
        cgo->fast_policy = 0;
        ragel_scan_one_arena_job(prog, role_lut, veto_masks, prefix4_veto, job);
        if (m->saved_policy != 0) cgo->fast_policy = m->saved_policy;
    }
}

static RAGEL_NOINLINE void ragel_scan_arena_mlp4(
    const ragel_c_prog *prog,
    const uint8_t *role_lut,
    const uint64_t *veto_masks,
    const uint32_t *prefix4_veto,
    ragel_c_arena_job *jobs,
    int32_t count
) {
    ragel_mlp4_meta meta[RAGEL_MAX_ARENA_JOBS];
    uint8_t q3[RAGEL_MAX_ARENA_JOBS], q2[RAGEL_MAX_ARENA_JOBS];
    uint8_t q1[RAGEL_MAX_ARENA_JOBS], q0[RAGEL_MAX_ARENA_JOBS];
    int nq3 = 0, nq2 = 0, nq1 = 0, nq0 = 0;
    int32_t chunk_start = 0;
    int chunk_elig = 0;

    // Micro-batch up to 16 eligible jobs per wave so Phase 2 -> Phase 3
    // preserves L1D cache locality on 32..64 job arenas while feeding 8-way MLP.
    for (int32_t k = 0; k < count; ++k) {
        ragel_mlp4_meta *m = &meta[k];
        m->done = 0;
        m->saved_policy = 0;
        m->orig_pos = 0;
        ragel_c_cgo_scratch *cgo = jobs[k].cgo;
        if (cgo == NULL) {
            m->done = 1;
            continue;
        }
        cgo->fast_certified = 0;
        cgo->arena_clean_eof = 0;
        cgo->scalar_class = RAGEL_SCALAR_NONE;
        if (cgo->fast_policy != 0) {
            int32_t fn = cgo->fast_only ? cgo->fast_len : cgo->st.n;
            uint8_t cls = ragel_try_fast_scalar_c99(prog, jobs[k].data, fn, cgo->fast_policy, veto_masks, prefix4_veto);
            if (cls != RAGEL_SCALAR_NONE) {
                cgo->fast_certified = 1;
                cgo->scalar_class = cls;
                if (cgo->fast_syntax) {
                    ragel_compute_fast_syntax_window_c99(jobs[k].data, fn, cls, &cgo->fast_win_best, &cgo->fast_win_end);
                }
                m->done = 1;
                continue;
            }
            if (cgo->fast_only) {
                m->done = 1;
                continue;
            }
            m->saved_policy = cgo->fast_policy;
        }
        m->orig_pos = cgo->st.pos;
        if (ragel_mlp4_classify_job(prog, role_lut, &jobs[k], m)) {
            switch (cgo->st.active_prod_mask) {
                case 3: q3[nq3++] = (uint8_t)k; break;
                case 2: q2[nq2++] = (uint8_t)k; break;
                case 1: q1[nq1++] = (uint8_t)k; break;
                default: q0[nq0++] = (uint8_t)k; break;
            }
            chunk_elig++;
            if (chunk_elig >= 8 && count - (k + 1) >= 4) {
                ragel_mlp4_flush_chunk(prog, role_lut, veto_masks, prefix4_veto,
                                       jobs, meta, chunk_start, k + 1,
                                       q3, nq3, q2, nq2, q1, nq1, q0, nq0);
                chunk_start = k + 1;
                chunk_elig = 0;
                nq3 = nq2 = nq1 = nq0 = 0;
            }
        }
    }

    if (chunk_start < count) {
        ragel_mlp4_flush_chunk(prog, role_lut, veto_masks, prefix4_veto,
                               jobs, meta, chunk_start, count,
                               q3, nq3, q2, nq2, q1, nq1, q0, nq0);
    }
}

#endif /* RAGEL_BLOCK_STATS */
#endif /* MINIREHS_RAGEL_ARENA_MLP4_H */
