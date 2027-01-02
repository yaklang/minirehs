#include "packet_kernel.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>
#if defined(__aarch64__) && defined(__ARM_NEON) && !defined(__AARCH64EB__)
#include <arm_neon.h>
#define PK_HAS_NEON 1
#endif

/* ASCII identifier LUT matching grammarIdent(b) in Go. */
static const uint8_t pk_ident_lut[256] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0, 1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0,
    0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,
    0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0
};
static inline int pk_is_ident(uint8_t b) {
    return (int)pk_ident_lut[b];
}

static inline uint64_t pk_sketch_hash3(uint64_t g) {
    uint64_t h = (g ^ UINT64_C(0x517cc1b727220a95)) * UINT64_C(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h *= UINT64_C(0x94d049bb133111eb);
    return h ^ (h >> 31);
}

static inline uint64_t pk_sketch_hash4(uint64_t g) {
    uint64_t h = (g ^ UINT64_C(0x9e3779b97f4a7c15)) * UINT64_C(0x94d049bb133111eb);
    return h ^ (h >> 29);
}

/* Plan allocation & builders. */

pk_plan *ragel_pk_plan_new(void) {
    return (pk_plan *)calloc(1, sizeof(pk_plan));
}

void ragel_pk_plan_free(pk_plan *p) {
    if (!p) return;
    free(p->trans);
    free(p->eof_edge);
    free(p->row_universal);
    free(p->span_accel);
    free(p->edges);
    free(p->instrs);
    for (uint32_t i = 0; i < p->num_lexicons; i++) {
        free(p->lexicons[i].joint_next);
        free(p->lexicons[i].joint_hits);
        free(p->lexicons[i].ac0_trans);
        free(p->lexicons[i].ac0_out);
        free(p->lexicons[i].ac1_trans);
        free(p->lexicons[i].ac1_out);
    }
    for (uint32_t i = 0; i < p->num_surfaces; i++) {
        free(p->surfaces[i]);
    }
    for (uint32_t i = 0; i < p->num_exacts; i++) {
        free(p->exacts[i].next);
        free(p->exacts[i].out);
    }
    for (uint32_t i = 0; i < p->num_forms; i++) {
        free(p->forms[i].flat);
        free(p->forms[i].output);
    }
    for (uint32_t i = 0; i < p->num_words; i++) {
        free(p->words[i].out);
    }
    free(p->prop.key_flat);
    free(p->prop.key_out);
    free(p->prop.fields);
    free(p);
}

int ragel_pk_plan_init(
    pk_plan *p,
    uint16_t num_states,
    uint16_t num_classes,
    uint16_t start_state,
    uint8_t short_status,
    uint8_t max_depth,
    uint32_t max_fields,
    uint32_t derived_budget,
    const uint8_t *eq_class256,
    const uint16_t *trans,
    const uint16_t *eof_edge,
    const uint8_t *row_universal,
    const pk_edge *edges,
    uint32_t num_edges,
    const pk_instr *instrs,
    uint32_t num_instrs,
    const pk_role_spec *roles,
    const pk_role_cold *role_cold,
    uint32_t num_roles,
    const uint64_t *drop_prop_roles4,
    const double *log2_65,
    const double *weight_65,
    const uint8_t *sel_skip256
) {
    if (!p || num_states == 0 || num_classes == 0 || num_classes > 256u ||
        !eq_class256 || !trans || !eof_edge || !row_universal ||
        !edges || num_edges == 0 || num_roles > PK_MAX_ROLES) {
        return -1;
    }

    size_t trans_count = (size_t)num_states * (size_t)num_classes;
    p->trans = (uint16_t *)malloc(trans_count * sizeof(uint16_t));
    p->eof_edge = (uint16_t *)malloc((size_t)num_states * sizeof(uint16_t));
    p->row_universal = (uint8_t *)malloc((size_t)num_states * sizeof(uint8_t));
    p->span_accel = (pk_span_accel *)calloc((size_t)num_states, sizeof(pk_span_accel));
    p->edges = (pk_edge *)malloc((size_t)num_edges * sizeof(pk_edge));
    if (num_instrs > 0 && instrs != NULL) {
        p->instrs = (pk_instr *)malloc((size_t)num_instrs * sizeof(pk_instr));
        if (!p->instrs) return -1;
        memcpy(p->instrs, instrs, (size_t)num_instrs * sizeof(pk_instr));
    }
    if (!p->trans || !p->eof_edge || !p->row_universal || !p->span_accel || !p->edges) {
        return -1;
    }

    memcpy(p->eq_class, eq_class256, 256u);
    memcpy(p->trans, trans, trans_count * sizeof(uint16_t));
    memcpy(p->eof_edge, eof_edge, (size_t)num_states * sizeof(uint16_t));
    memcpy(p->row_universal, row_universal, (size_t)num_states * sizeof(uint8_t));
    memcpy(p->edges, edges, (size_t)num_edges * sizeof(pk_edge));
    if (num_roles > 0 && roles != NULL) {
        memcpy(p->roles, roles, (size_t)num_roles * sizeof(pk_role_spec));
    }
    if (num_roles > 0 && role_cold != NULL) {
        memcpy(p->role_cold, role_cold, (size_t)num_roles * sizeof(pk_role_cold));
    }
    if (drop_prop_roles4 != NULL) {
        memcpy(p->drop_prop_roles, drop_prop_roles4, PK_MAX_DROP_WORDS * sizeof(uint64_t));
    }
    if (log2_65 != NULL) {
        memcpy(p->log2_tab, log2_65, 65u * sizeof(double));
    }
    if (weight_65 != NULL) {
        memcpy(p->weight_tab, weight_65, 65u * sizeof(double));
    }
    if (sel_skip256 != NULL) {
        memcpy(p->sel_skip, sel_skip256, 256u);
    }

    p->num_states = num_states;
    p->num_classes = num_classes;
    p->start_state = start_state;
    p->short_status = short_status;
    p->max_depth = max_depth;
    p->max_fields = max_fields;
    p->derived_budget = derived_budget;
    p->num_edges = num_edges;
    p->num_instrs = num_instrs;
    p->num_roles = num_roles;

    /* Compile-time derivation of per-state NEON span stop bitmaps (purely from trans/edges). */
    for (uint32_t s = 0u; s < (uint32_t)num_states; s++) {
        if (p->row_universal[s]) continue;
        uint16_t cand_eid[8];
        uint16_t cand_cnt[8];
        uint32_t ncand = 0u;
        uint32_t row_off = s * (uint32_t)num_classes;
        for (uint32_t b = 0u; b < 256u; b++) {
            uint16_t eid = p->trans[row_off + (uint32_t)p->eq_class[b]];
            if (eid >= num_edges) continue;
            const pk_edge *e = &p->edges[eid];
            if (e->fast_kind != PK_EDGE_TAKE || e->next_state != s) continue;
            uint32_t ci = 0u;
            for (; ci < ncand; ci++) {
                if (cand_eid[ci] == eid) {
                    cand_cnt[ci]++;
                    break;
                }
            }
            if (ci == ncand && ncand < 8u) {
                cand_eid[ncand] = eid;
                cand_cnt[ncand] = 1u;
                ncand++;
            }
        }
        uint16_t best_eid = 0u, best_cnt = 0u;
        for (uint32_t ci = 0u; ci < ncand; ci++) {
            if (cand_cnt[ci] > best_cnt) {
                best_cnt = cand_cnt[ci];
                best_eid = cand_eid[ci];
            }
        }
        if (best_cnt >= 32u) {
            pk_span_accel *sa = &p->span_accel[s];
            sa->edge_id = best_eid;
            for (uint32_t b = 0u; b < 256u; b++) {
                if (p->trans[row_off + (uint32_t)p->eq_class[b]] != best_eid) {
                    sa->stop_bm[b >> 3] |= (uint8_t)(1u << (b & 7u));
                }
            }
        }
    }

    /* Compile-time proof of PK_RF_SCALAR_FIRST for roles whose rollup alphabet is strictly
     * ASCII, non-quote, non-paren, non-trim, disjoint from surface markers and overflow expr triggers.
     * Comment starters like '-' cannot cause unclosed/imbalance/invalid-UTF8/status changes and do
     * not alter unconditional SyntaxWindow totals, so they are safe for scalar-first fusion. */
    for (uint32_t r = 0u; r < num_roles; r++) {
        pk_role_spec *rs = &p->roles[r];
        pk_role_cold *rc = &p->role_cold[r];
        memset(rc->expr_lo, 0, sizeof(rc->expr_lo));
        memset(rc->expr_hi, 0, sizeof(rc->expr_hi));
        rs->expr_ascii_only = ((rc->expr_trigger_mask[2] | rc->expr_trigger_mask[3]) == 0u) ? 1u : 0u;
        rs->has_surf_mark = ((rc->surf_mark_trigger[0] | rc->surf_mark_trigger[1] |
                              rc->surf_mark_trigger[2] | rc->surf_mark_trigger[3]) != 0u) ? 1u : 0u;
        if (rs->flags & PK_RF_EXPR_OVERFLOW_ONLY) {
            for (uint32_t b = 0u; b < 128u; b++) {
                if ((rc->expr_trigger_mask[b >> 6] & (UINT64_C(1) << (b & 63u))) != 0u) {
                    uint8_t bit = (uint8_t)(1u << (b >> 4));
                    rc->expr_lo[b & 0xfu] |= bit;
                    rc->expr_hi[b >> 4] |= bit;
                }
            }
            if (rs->expr_idx >= 0 && rs->surf_idx >= 0) {
                pk_expr_plan *ep = &p->exprs[rs->expr_idx];
                const ragel_c_surface_plan *sp_e = p->surfaces[rs->surf_idx];
                memset(ep->stop_lo, 0, 16u);
                memset(ep->stop_hi, 0, 16u);
                memset(ep->fast_cls, 0, 256u);
                memset(ep->fast_nz_bm, 0, 32u);
                ep->fast_id_ok[0] = 0u;
                ep->fast_id_ok[1] = 0u;
                uint8_t op_involved[256];
                memset(op_involved, 0, sizeof(op_involved));
                for (uint32_t ti = 0u; ti < (uint32_t)ep->two_op_len && ti < 32u; ti++) {
                    op_involved[ep->two_op[ti][0]] = 1u;
                    op_involved[ep->two_op[ti][1]] = 1u;
                }
                int id_clean = 1;
                for (uint32_t b = 0u; b < 128u; b++) {
                    int is_id = ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') ||
                                 (b >= 'a' && b <= 'z') || b == '_');
                    if (!is_id) continue;
                    int is_quote = ((sp_e->fops[b].flags & RAGEL_SOP_QUOTE) != 0u);
                    int is_cmt0 = (sp_e->has_line_open && b == sp_e->line_open[0]) ||
                                  (sp_e->has_block_open && b == sp_e->block_open[0]);
                    if (is_quote || is_cmt0 || ep->op_before[b] != 0u || ep->op_after[b] != 0u ||
                        ep->op_has_tail[b] != 0u || op_involved[b] != 0u ||
                        b == rs->expr_open || b == ep->close_ch || (ep->arg_ch != 0u && b == ep->arg_ch)) {
                        id_clean = 0;
                        break;
                    }
                }
                int prefix_only_non_sign = 0;
                for (uint32_t b = 0u; b < 128u; b++) {
                    int is_quote = ((sp_e->fops[b].flags & RAGEL_SOP_QUOTE) != 0u);
                    int is_cmt0 = (sp_e->has_line_open && b == sp_e->line_open[0]) ||
                                  (sp_e->has_block_open && b == sp_e->block_open[0]);
                    int stop = (ep->op_before[b] != 0u) || (ep->op_after[b] != 0u) ||
                               (ep->op_has_tail[b] != 0u) || (b == rs->expr_open) ||
                               (ep->numeric[b] == 4u) || is_quote || is_cmt0;
                    if (stop) {
                        uint8_t bit = (uint8_t)(1u << (b >> 4));
                        ep->stop_lo[b & 0xfu] |= bit;
                        ep->stop_hi[b >> 4] |= bit;
                    }
                    int is_trig = ((rc->expr_trigger_mask[b >> 6] & (UINT64_C(1) << (b & 63u))) != 0u);
                    if (is_quote) {
                        ep->fast_cls[b] = 3u;
                    } else if (is_trig) {
                        /* Prefix-only trigger: only grows stack past expr_max_prec when val_kind == 0.
                         * After an identifier/numeric byte (fast_id_ok), exact_parse always enters
                         * infix left-associative mode or exponent-sign mode without prefix push. */
                        int is_pfx_only = id_clean && (ep->op_before[b] != 0u) &&
                                          ((ep->op_after[b] & 1u) == 0u) && (b != rs->expr_open);
                        if (is_pfx_only) {
                            for (uint32_t ti = 0u; ti < (uint32_t)ep->two_op_len && ti < 32u; ti++) {
                                if (ep->two_op[ti][0] == b && (ep->two_op[ti][3] & 1u) != 0u) {
                                    uint8_t b2 = ep->two_op[ti][1];
                                    if (b2 == b || ((ep->op_after[b2] & 1u) == 0u && b2 != rs->expr_open)) {
                                        is_pfx_only = 0;
                                        break;
                                    }
                                }
                            }
                        }
                        if (is_pfx_only) {
                            ep->fast_cls[b] = 4u;
                            if (b != '+' && b != '-') prefix_only_non_sign = 1;
                        } else if (rs->expr_open != 0u && b == rs->expr_open) {
                            ep->fast_cls[b] = 5u;
                        } else {
                            ep->fast_cls[b] = 1u;
                        }
                    } else {
                        int is_id = ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') ||
                                     (b >= 'a' && b <= 'z') || b == '_');
                        int is_gap = (b == ' ' || b == '\t' || b == '\n' || b == '\r' ||
                                      ((ep->gaps & 4u) != 0u && (b < 32u || b == 127u)));
                        int is_op = (ep->op_before[b] != 0u) || (ep->op_after[b] != 0u) ||
                                    (ep->op_has_tail[b] != 0u) || (op_involved[b] != 0u) ||
                                    (ep->numeric[b] != 0u) || (b == rs->expr_open) ||
                                    (b == ep->close_ch) || (ep->arg_ch != 0u && b == ep->arg_ch) ||
                                    is_cmt0;
                        if (!is_id && !is_gap && !is_op) {
                            ep->fast_cls[b] = 2u;
                        }
                    }
                    if (ep->fast_cls[b] != 0u) {
                        ep->fast_nz_bm[b >> 3] |= (uint8_t)(1u << (b & 7u));
                    }
                }
                if (id_clean) {
                    for (uint32_t b = 0u; b < 128u; b++) {
                        int is_id = ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') ||
                                     (b >= 'a' && b <= 'z') || b == '_');
                        if (!is_id) continue;
                        if (ep->numeric[b] == 8u) continue;
                        if (prefix_only_non_sign && ep->numeric[b] == 2u) continue;
                        ep->fast_id_ok[b >> 6] |= UINT64_C(1) << (b & 63u);
                    }
                }
            }
        }
        if (rs->flags & PK_RF_NEED_LEX_CLASS) continue;
        if (rs->rollup_idx < 0 || rs->forms_idx < 0 || rs->word_idx < 0 || rs->surf_idx < 0) continue;
        if (rs->rollup_limit == 0u || rs->rollup_limit > 64u) continue;
        const pk_rollup_plan *rp = &p->rollups[rs->rollup_idx];
        const ragel_c_surface_plan *sp = p->surfaces[rs->surf_idx];
        if (!sp) continue;
        int ok = 1;
        for (uint32_t b = 0u; b < 256u; b++) {
            if (rp->sym_class[b] == 0u) continue;
            if (b >= 128u ||
                (sp->fops[b].flags & (RAGEL_SOP_QUOTE | RAGEL_SOP_TRIM)) != 0u ||
                sp->fops[b].paren != 0 ||
                (rc->surf_mark_trigger[b >> 6] & (UINT64_C(1) << (b & 63u))) != 0u) {
                ok = 0;
                break;
            }
        }
        if (ok) {
            rs->flags |= PK_RF_SCALAR_FIRST;
        }
    }
    return 0;
}

int ragel_pk_plan_add_lexicon(
    pk_plan *p,
    uint8_t use_joint,
    uint8_t joint_shift,
    const uint8_t *joint_alpha,
    const uint16_t *joint_next, uint32_t joint_next_len,
    const uint64_t *joint_hits, uint32_t joint_hits_len,
    uint8_t has_ac0, uint8_t ac0_row_shift, uint8_t ac0_out_shift,
    const uint8_t *ac0_alpha, const uint16_t *ac0_trans, uint32_t ac0_trans_len,
    const uint64_t *ac0_out, uint32_t ac0_out_len,
    uint8_t has_ac1, uint8_t ac1_row_shift, uint8_t ac1_out_shift,
    const uint8_t *ac1_alpha, const uint16_t *ac1_trans, uint32_t ac1_trans_len,
    const uint64_t *ac1_out, uint32_t ac1_out_len,
    uint64_t ids,
    const uint64_t *modes5,
    const uint64_t *classes64,
    const uint8_t *size64
) {
    if (!p || p->num_lexicons >= PK_MAX_LEX) return -1;
    uint32_t idx = p->num_lexicons;
    pk_lexicon *lx = &p->lexicons[idx];
    memset(lx, 0, sizeof(*lx));
    lx->use_joint = use_joint;
    lx->joint_shift = joint_shift;
    lx->ids = ids;
    if (modes5) memcpy(lx->modes, modes5, 5u * sizeof(uint64_t));
    if (classes64) memcpy(lx->classes, classes64, 64u * sizeof(uint64_t));
    if (size64) memcpy(lx->size, size64, 64u);

    if (use_joint) {
        if (!joint_alpha || !joint_next || !joint_hits || joint_next_len == 0 || joint_hits_len == 0) return -1;
        memcpy(lx->joint_alpha, joint_alpha, 256u);
        lx->joint_next = (uint16_t *)malloc((size_t)joint_next_len * sizeof(uint16_t));
        lx->joint_hits = (uint64_t *)malloc((size_t)joint_hits_len * sizeof(uint64_t));
        if (!lx->joint_next || !lx->joint_hits) return -1;
        memcpy(lx->joint_next, joint_next, (size_t)joint_next_len * sizeof(uint16_t));
        memcpy(lx->joint_hits, joint_hits, (size_t)joint_hits_len * sizeof(uint64_t));
        lx->joint_next_len = joint_next_len;
        lx->joint_hits_len = joint_hits_len;
    } else {
        lx->has_ac0 = has_ac0;
        lx->ac0_row_shift = ac0_row_shift;
        lx->ac0_out_shift = ac0_out_shift;
        if (has_ac0) {
            if (!ac0_alpha || !ac0_trans || !ac0_out) return -1;
            memcpy(lx->ac0_alpha, ac0_alpha, 256u);
            lx->ac0_trans = (uint16_t *)malloc((size_t)ac0_trans_len * sizeof(uint16_t));
            lx->ac0_out = (uint64_t *)malloc((size_t)ac0_out_len * sizeof(uint64_t));
            if (!lx->ac0_trans || !lx->ac0_out) return -1;
            memcpy(lx->ac0_trans, ac0_trans, (size_t)ac0_trans_len * sizeof(uint16_t));
            memcpy(lx->ac0_out, ac0_out, (size_t)ac0_out_len * sizeof(uint64_t));
            lx->ac0_trans_len = ac0_trans_len;
            lx->ac0_out_len = ac0_out_len;
        }
        lx->has_ac1 = has_ac1;
        lx->ac1_row_shift = ac1_row_shift;
        lx->ac1_out_shift = ac1_out_shift;
        if (has_ac1) {
            if (!ac1_alpha || !ac1_trans || !ac1_out) return -1;
            memcpy(lx->ac1_alpha, ac1_alpha, 256u);
            lx->ac1_trans = (uint16_t *)malloc((size_t)ac1_trans_len * sizeof(uint16_t));
            lx->ac1_out = (uint64_t *)malloc((size_t)ac1_out_len * sizeof(uint64_t));
            if (!lx->ac1_trans || !lx->ac1_out) return -1;
            memcpy(lx->ac1_trans, ac1_trans, (size_t)ac1_trans_len * sizeof(uint16_t));
            memcpy(lx->ac1_out, ac1_out, (size_t)ac1_out_len * sizeof(uint64_t));
            lx->ac1_trans_len = ac1_trans_len;
            lx->ac1_out_len = ac1_out_len;
        }
    }
    p->num_lexicons = idx + 1u;
    return (int)idx;
}

int ragel_pk_plan_add_surface(pk_plan *p, const ragel_c_surface_plan *sp, uint64_t markers, int32_t minimum) {
    if (!p || !sp || p->num_surfaces >= PK_MAX_SURF) return -1;
    ragel_c_surface_plan *cp = (ragel_c_surface_plan *)malloc(sizeof(ragel_c_surface_plan));
    if (!cp) return -1;
    memcpy(cp, sp, sizeof(ragel_c_surface_plan));
    uint32_t idx = p->num_surfaces;
    p->surfaces[idx] = cp;
    p->surf_markers[idx] = markers;
    p->surf_minimum[idx] = minimum;
    /* Build 16-byte nibble LUTs:
     * - surf_slow: NOT (FAST_LANE && !TRIM && <128) (for full surface tracking trimmed/leading).
     * - surf_lean: NOT (FAST_LANE && <128) (lean surface ignores TRIM/spaces!).
     * - surf_win_mask: ASCII bytes with fops[b].win != 0. */
    memset(p->surf_slow_lo[idx], 0, 16u);
    memset(p->surf_slow_hi[idx], 0, 16u);
    memset(p->surf_lean_lo[idx], 0, 16u);
    memset(p->surf_lean_hi[idx], 0, 16u);
    memset(p->surf_win_lo[idx], 0, 16u);
    memset(p->surf_win_hi[idx], 0, 16u);
    memset(p->surf_paren_lo[idx], 0, 16u);
    memset(p->surf_paren_hi[idx], 0, 16u);
    memset(p->surf_qbe_lo[idx], 0, 16u);
    memset(p->surf_qbe_hi[idx], 0, 16u);
    memset(p->surf_quote_bytes[idx], 0, 4u);
    p->surf_quote_cnt[idx] = 0u;
    p->surf_win_mask[idx][0] = 0u;
    p->surf_win_mask[idx][1] = 0u;
    p->surf_qb_mask[idx][0] = 0u;
    p->surf_qb_mask[idx][1] = 0u;
    p->surf_qc_mask[idx][0] = 0u;
    p->surf_qc_mask[idx][1] = 0u;
    uint32_t qcnt = 0u;
    for (uint32_t b = 0; b < 256u; b++) {
        p->surf_win_lut[idx][b] = sp->fops[b].win;
        if ((sp->fops[b].flags & RAGEL_SOP_QUOTE) != 0u) {
            if (qcnt < 4u) p->surf_quote_bytes[idx][qcnt] = (uint8_t)b;
            qcnt++;
        }
    }
    p->surf_quote_cnt[idx] = (qcnt > 255u) ? 255u : (uint8_t)qcnt;
    if (qcnt > 0u && qcnt < 4u) {
        for (uint32_t k = qcnt; k < 4u; k++) {
            p->surf_quote_bytes[idx][k] = p->surf_quote_bytes[idx][0];
        }
    }
    for (uint32_t b = 0; b < 128u; b++) {
        uint8_t fl = sp->fops[b].flags;
        uint8_t hi_bit = (uint8_t)(1u << (b >> 4));
        if ((fl & (RAGEL_SOP_FAST_LANE | RAGEL_SOP_TRIM)) != RAGEL_SOP_FAST_LANE) {
            p->surf_slow_lo[idx][b & 15u] |= hi_bit;
            p->surf_slow_hi[idx][b >> 4] = hi_bit;
        }
        if ((fl & RAGEL_SOP_FAST_LANE) == 0u) {
            p->surf_lean_lo[idx][b & 15u] |= hi_bit;
            p->surf_lean_hi[idx][b >> 4] = hi_bit;
        }
        if ((fl & RAGEL_SOP_QUOTE) != 0u || sp->fops[b].paren != 0) {
            p->surf_qb_mask[idx][b >> 6] |= UINT64_C(1) << (b & 63u);
        }
        if ((fl & RAGEL_SOP_QUOTE) != 0u) {
            p->surf_qc_mask[idx][b >> 6] |= UINT64_C(1) << (b & 63u);
        }
        if (sp->fops[b].paren != 0) {
            p->surf_paren_lo[idx][b & 15u] |= hi_bit;
            p->surf_paren_hi[idx][b >> 4] = hi_bit;
        }
        if ((fl & RAGEL_SOP_QUOTE) != 0u || sp->fops[b].paren != 0 ||
            (sp->esc_char != 0u && b == sp->esc_char)) {
            p->surf_qbe_lo[idx][b & 15u] |= hi_bit;
            p->surf_qbe_hi[idx][b >> 4] = hi_bit;
        }
        if (sp->fops[b].win != 0u) {
            p->surf_win_mask[idx][b >> 6] |= UINT64_C(1) << (b & 63u);
            p->surf_win_lo[idx][b & 15u] |= hi_bit;
            p->surf_win_hi[idx][b >> 4] = hi_bit;
        }
    }
    {
        int8_t p_round = sp->fops['('].paren;
        int8_t p_sq = sp->fops['['].paren;
        int8_t p_curly = sp->fops['{'].paren;
        int ok = (p_round > 0 && sp->fops[')'].paren == -p_round &&
                  p_sq > 0 && sp->fops[']'].paren == -p_sq &&
                  p_curly > 0 && sp->fops['}'].paren == -p_curly &&
                  p_round != p_sq && p_round != p_curly && p_sq != p_curly);
        if (ok) {
            for (uint32_t b = 0u; b < 256u; b++) {
                if (b == '(' || b == ')' || b == '[' || b == ']' || b == '{' || b == '}') continue;
                if (sp->fops[b].paren != 0) {
                    ok = 0;
                    break;
                }
            }
        }
        p->surf_paren_matches_morph[idx] = (uint8_t)ok;
    }
    for (uint32_t hi = 8u; hi < 16u; hi++) {
        p->surf_slow_hi[idx][hi] = 0xffu;
    }
    p->num_surfaces = idx + 1u;
    return (int)idx;
}

int ragel_pk_plan_add_exact(
    pk_plan *p,
    const uint16_t *cls256,
    uint64_t lengths,
    uint32_t width,
    uint32_t max_len,
    const uint16_t *next, uint32_t next_len,
    const uint16_t *out, uint32_t out_len
) {
    if (!p || p->num_exacts >= PK_MAX_EXACT || !cls256 || !next || !out || next_len == 0 || out_len == 0) return -1;
    uint32_t idx = p->num_exacts;
    pk_exact_dict *ex = &p->exacts[idx];
    memset(ex, 0, sizeof(*ex));
    memcpy(ex->cls, cls256, 256u * sizeof(uint16_t));
    ex->lengths = lengths;
    ex->width = width;
    ex->max_len = max_len;
    ex->next = (uint16_t *)malloc((size_t)next_len * sizeof(uint16_t));
    ex->out = (uint16_t *)malloc((size_t)out_len * sizeof(uint16_t));
    if (!ex->next || !ex->out) return -1;
    memcpy(ex->next, next, (size_t)next_len * sizeof(uint16_t));
    memcpy(ex->out, out, (size_t)out_len * sizeof(uint16_t));
    ex->next_len = next_len;
    ex->out_len = out_len;
    p->num_exacts = idx + 1u;
    return (int)idx;
}

int ragel_pk_plan_set_prop(
    pk_plan *p,
    uint8_t delim,
    uint16_t key_width,
    const uint16_t *key_sym256,
    const uint8_t *trim256,
    const uint8_t *fold256,
    const uint32_t *key_flat, uint32_t key_flat_len,
    const uint16_t *key_out, uint32_t key_out_len,
    const pk_prop_field *fields, uint32_t num_fields
) {
    if (!p || !key_sym256 || !trim256 || !fold256 || !key_flat || !key_out || !fields) return -1;
    pk_prop_plan *pp = &p->prop;
    free(pp->key_flat); free(pp->key_out); free(pp->fields);
    memset(pp, 0, sizeof(*pp));
    pp->delim = delim;
    pp->key_width = key_width;
    memcpy(pp->key_sym, key_sym256, 256u * sizeof(uint16_t));
    memcpy(pp->trim, trim256, 256u);
    memcpy(pp->fold, fold256, 256u);
    pp->key_flat = (uint32_t *)malloc((size_t)key_flat_len * sizeof(uint32_t));
    pp->key_out = (uint16_t *)malloc((size_t)key_out_len * sizeof(uint16_t));
    pp->fields = (pk_prop_field *)malloc((size_t)num_fields * sizeof(pk_prop_field));
    if (!pp->key_flat || !pp->key_out || !pp->fields) return -1;
    memcpy(pp->key_flat, key_flat, (size_t)key_flat_len * sizeof(uint32_t));
    memcpy(pp->key_out, key_out, (size_t)key_out_len * sizeof(uint16_t));
    memcpy(pp->fields, fields, (size_t)num_fields * sizeof(pk_prop_field));
    pp->key_flat_len = key_flat_len;
    pp->key_out_len = key_out_len;
    pp->num_fields = num_fields;
    pp->enabled = 1u;
    return 0;
}

int ragel_pk_plan_set_list(
    pk_plan *p,
    uint8_t trim_record_padding,
    int16_t values_exact_idx,
    uint32_t max_names,
    const uint8_t *table256,
    const uint64_t *name_pos256,
    const uint32_t *name_shape256,
    const uint8_t *name_invalid256,
    uint64_t name_starts,
    uint64_t name_anchored,
    uint64_t name_hit,
    uint64_t name_exact
) {
    if (!p || !table256 || !name_pos256 || !name_shape256 || !name_invalid256) return -1;
    pk_list_plan *lp = &p->list;
    memset(lp, 0, sizeof(*lp));
    lp->enabled = 1u;
    lp->trim_record_padding = trim_record_padding;
    lp->values_exact_idx = values_exact_idx;
    lp->max_names = (max_names > PK_MAX_LIST_BYTES) ? PK_MAX_LIST_BYTES : max_names;
    memcpy(lp->table, table256, 256u);
    memcpy(lp->name_pos, name_pos256, 256u * sizeof(uint64_t));
    memcpy(lp->name_shape, name_shape256, 256u * sizeof(uint32_t));
    memcpy(lp->name_invalid, name_invalid256, 256u);
    lp->name_starts = name_starts;
    lp->name_anchored = name_anchored;
    lp->name_hit = name_hit;
    lp->name_exact = name_exact;
    return 0;
}

int ragel_pk_plan_add_forms(
    pk_plan *p,
    const uint8_t *alpha256,
    uint64_t magic,
    uint16_t start_off,
    uint16_t stride,
    uint32_t max_len_limit,
    const uint16_t *flat, uint32_t flat_len,
    const uint64_t *output, uint32_t output_len
) {
    if (!p || p->num_forms >= PK_MAX_FORMS || !alpha256 || !flat || !output || flat_len == 0 || output_len == 0) return -1;
    uint32_t idx = p->num_forms;
    pk_forms_plan *fp = &p->forms[idx];
    memset(fp, 0, sizeof(*fp));
    memcpy(fp->alpha, alpha256, 256u);
    fp->magic = magic;
    fp->start_off = start_off;
    fp->stride = stride;
    fp->max_len_limit = max_len_limit;
    fp->flat = (uint16_t *)malloc((size_t)flat_len * sizeof(uint16_t));
    fp->output = (uint64_t *)malloc((size_t)output_len * sizeof(uint64_t));
    if (!fp->flat || !fp->output) return -1;
    memcpy(fp->flat, flat, (size_t)flat_len * sizeof(uint16_t));
    memcpy(fp->output, output, (size_t)output_len * sizeof(uint64_t));
    fp->flat_len = flat_len;
    fp->output_len = output_len;
    p->num_forms = idx + 1u;
    return (int)idx;
}

int ragel_pk_plan_add_word(
    pk_plan *p,
    const uint32_t *fast_s2,
    const uint16_t *fast_s1,
    const uint8_t *fast_code,
    const uint8_t *fast_tags,
    const uint64_t *followed_by4,
    const uint8_t *out, uint32_t out_len,
    uint32_t stride
) {
    if (!p || p->num_words >= PK_MAX_WORD || !fast_s2 || !fast_s1 || !fast_code || !fast_tags || !out || out_len == 0) return -1;
    uint32_t idx = p->num_words;
    pk_word_plan *wp = &p->words[idx];
    memset(wp, 0, sizeof(*wp));
    for (uint32_t i = 0u; i < 256u; i++) {
        wp->sym[i].s2 = fast_s2[i];
        wp->sym[i].s1 = fast_s1[i];
        wp->sym[i].code = fast_code[i];
        wp->sym[i].tags = fast_tags[i];
    }
    if (followed_by4) memcpy(wp->followed_by, followed_by4, 4u * sizeof(uint64_t));
    wp->out = (uint8_t *)malloc((size_t)out_len);
    if (!wp->out) return -1;
    memcpy(wp->out, out, (size_t)out_len);
    wp->out_len = out_len;
    wp->stride = stride;
    p->num_words = idx + 1u;
    return (int)idx;
}

int ragel_pk_plan_add_rollup(pk_plan *p, const pk_rollup_plan *rp) {
    if (!p || !rp || p->num_rollups >= PK_MAX_ROLLUP) return -1;
    uint32_t idx = p->num_rollups;
    pk_rollup_plan *dst = &p->rollups[idx];
    memcpy(dst, rp, sizeof(pk_rollup_plan));
    uint8_t ascii_lo = 1u;
    memset(dst->invalid_bm, 0, sizeof(dst->invalid_bm));
    for (uint32_t b = 0u; b < 256u; b++) {
        dst->syms[b].counts = dst->sym_counts[b];
        dst->syms[b].cls = dst->sym_class[b];
        dst->syms[b].tags = dst->sym_tags[b];
        dst->syms[b].flags = (uint8_t)((dst->sym_split_a[b] ? 1u : 0u) |
                                       (dst->sym_split_b[b] ? 2u : 0u) |
                                       (dst->sym_alt[b] ? 4u : 0u));
        dst->syms[b].folded = dst->sym_folded[b];
        dst->syms[b].pad = 0u;
        if (dst->sym_class[b] != 0u) {
            uint8_t expected = (b >= 'A' && b <= 'Z') ? (uint8_t)(b | 32u) : (uint8_t)b;
            if (dst->sym_folded[b] != expected) ascii_lo = 0u;
        } else {
            dst->invalid_bm[b >> 3] |= (uint8_t)(1u << (b & 7u));
        }
    }
    dst->folded_is_ascii_lower = ascii_lo;
    for (uint32_t a = 0u; a < 16u; a++) {
        for (uint32_t c = 0u; c < 16u; c++) {
            dst->edges[a][c].counts = dst->edge_counts[a][c];
            dst->edges[a][c].channels = dst->edge_channels[a][c];
        }
    }
    p->num_rollups = idx + 1u;
    return (int)idx;
}

int ragel_pk_plan_add_expr(pk_plan *p, const pk_expr_plan *ep) {
    if (!p || !ep || p->num_exprs >= PK_MAX_EXPR) return -1;
    uint32_t idx = p->num_exprs;
    memcpy(&p->exprs[idx], ep, sizeof(pk_expr_plan));
    p->num_exprs = idx + 1u;
    return (int)idx;
}

int ragel_pk_plan_set_action(pk_plan *p, const pk_action_plan *ap) {
    if (!p || !ap) return -1;
    p->act = *ap;
    /* Compile-time proof that partition quote/paren/comment state matches surface si
     * on inputs free of line_end, run markers, and block-open prefix. */
    p->act.part_matches_surf_mask = 0u;
    if (p->act.enabled && p->act.part_plan != NULL) {
        const ragel_c_part_plan *pp = p->act.part_plan;
        for (uint32_t si = 0u; si < p->num_surfaces && si < PK_MAX_SURF; si++) {
            const ragel_c_surface_plan *sp = p->surfaces[si];
            if (!sp) continue;
            int eq = (pp->line_end == sp->line_end) &&
                     (pp->escape == sp->esc_char) &&
                     (pp->infix == sp->infix_char) &&
                     (pp->except_before_line == sp->except_before_line) &&
                     (pp->has_line_open == sp->has_line_open) &&
                     (pp->has_block_open == sp->has_block_open) &&
                     (!pp->has_block_open || pp->has_block_close != 0u);
            if (eq && pp->has_line_open) {
                eq = (pp->line_open[0] == sp->line_open[0]) &&
                     (pp->line_open[1] == sp->line_open[1]) &&
                     (pp->paren[pp->line_open[0]] == 0) &&
                     ((pp->surf_flags[pp->line_open[0]] & RAGEL_PSF_QUOTE) == 0u);
            }
            if (eq && pp->has_block_open) {
                uint8_t c1_lo = (uint8_t)(pp->block_close[1] | 32u);
                eq = (pp->block_open[0] == sp->block_open[0]) &&
                     (pp->block_open[1] == sp->block_open[1]) &&
                     (pp->block_close[0] == sp->block_close[0]) &&
                     (pp->block_close[1] == sp->block_close[1]) &&
                     (pp->paren[pp->block_open[0]] == 0) &&
                     ((pp->surf_flags[pp->block_open[0]] & RAGEL_PSF_QUOTE) == 0u) &&
                     !(c1_lo >= 'a' && c1_lo <= 'z');
            }
            for (uint32_t b = 0u; eq && b < 256u; b++) {
                uint8_t blo = (uint8_t)(b | 32u);
                int is_alpha = (blo >= 'a' && blo <= 'z');
                int sp_q = ((sp->fops[b].flags & RAGEL_SOP_QUOTE) != 0u);
                int sp_p = ((sp->fops[b].flags & RAGEL_SOP_PREFIX) != 0u);
                int sp_a = ((sp->fops[b].flags & RAGEL_SOP_ALPHA) != 0u);
                int pp_q = ((pp->surf_flags[b] & RAGEL_PSF_QUOTE) != 0u);
                int pp_p = ((pp->surf_flags[b] & RAGEL_PSF_PREFIX) != 0u);
                if (pp->paren[b] != sp->fops[b].paren || pp_q != sp_q || pp_p != sp_p || is_alpha != sp_a) {
                    eq = 0;
                    break;
                }
                if (is_alpha && (pp->paren[b] != 0 || pp_q || b == pp->escape ||
                                 (pp->has_line_open && b == pp->line_open[0]) ||
                                 (pp->has_block_open && b == pp->block_open[0]))) {
                    eq = 0;
                    break;
                }
                if (pp->plain_stop != 0u && (pp->tbl_flags[b] & pp->plain_stop) == 0u &&
                    (pp->paren[b] != 0 || pp_q ||
                     (pp->has_line_open && b == pp->line_open[0]) ||
                     (pp->has_block_open && b == pp->block_open[0]))) {
                    eq = 0;
                    break;
                }
            }
            if (eq) {
                p->act.part_matches_surf_mask |= (uint16_t)(1u << si);
            }
        }
    }
    p->act.sub_skip_track_mask[0] = 0u;
    p->act.sub_skip_track_mask[1] = 0u;
    p->act.sub_skip_track_mask[2] = 0u;
    p->act.num_bp_tables = 0u;
    memset(p->act.sub_guards_hot, 0, sizeof(p->act.sub_guards_hot));
    for (int id = 0; id < 64; id++) {
        int8_t gi = p->act.sub_guard_idx[id];
        if (gi < 0 || gi >= 64) continue;
        const pk_sub_eof_guard *g = &p->act.sub_guards[gi];
        if (g->skip_tracks & 1u) p->act.sub_skip_track_mask[0] |= UINT64_C(1) << id;
        if (g->skip_tracks & 2u) p->act.sub_skip_track_mask[1] |= UINT64_C(1) << id;
        if (g->skip_tracks & 4u) p->act.sub_skip_track_mask[2] |= UINT64_C(1) << id;
    }
    for (int gi = 0; gi < 64; gi++) {
        const pk_sub_eof_guard *g = &p->act.sub_guards[gi];
        pk_sub_guard_hot *h = &p->act.sub_guards_hot[gi];
        h->bp_idx = 0xffu;
        h->flag_words_mask = g->flag_words_mask;
        h->or_flag_words_mask = g->or_flag_words_mask;
        h->min_len = g->min_len;
        h->max_len = g->max_len;
        h->reg_id = g->reg_id;
        h->or_min_nest = g->or_min_nest;
        h->clause_start = g->clause_start;
        h->clause_count = g->clause_count;
        h->reject_first_byte = g->reject_first_byte;
        h->allow_wrap_byte = g->allow_wrap_byte;
        uint8_t fl = 0u;
        if (g->has_flags) fl |= 0x01u;
        if (g->has_reg) fl |= 0x02u;
        if (g->has_byte_mask) {
            fl |= 0x04u;
            h->byte_mask[0] = g->byte_mask[0];
            h->byte_mask[1] = g->byte_mask[1];
            h->byte_mask[2] = g->byte_mask[2];
            h->byte_mask[3] = g->byte_mask[3];
        }
        if (g->has_or_subset) fl |= 0x08u;
        if (g->or_active_chain) fl |= 0x10u;
        if (g->has_reject_byte_mask) fl |= 0x20u;
        if (g->allow_on_dec_esc || g->allow_on_dec_comment) fl |= 0x40u;
        uint8_t cof = 0u;
        if (g->has_or_flags) cof |= 0x01u;
        if (g->or_min_ws_run > 0) cof |= 0x02u;
        if (g->or_min_len > 0) cof |= 0x04u;
        if (g->clause_count > 0u) {
            int32_t cmin = 0x7fffffff;
            int32_t cmax = 0;
            int any_unbounded = 0;
            int any_all_ws = 0;
            int all_have_trig = 1;
            uint64_t u0 = 0u, u1 = 0u, u2 = 0u, u3 = 0u;
            uint16_t cend = (uint16_t)(g->clause_start + g->clause_count);
            for (uint16_t ci = g->clause_start; ci < cend; ci++) {
                const pk_sub_eof_clause *cl = &p->act.sub_clauses[ci];
                if (cl->allow_all_ws) {
                    any_all_ws = 1;
                    all_have_trig = 0;
                    cmin = 0;
                    any_unbounded = 1;
                    continue;
                }
                if (cl->min_len < cmin) cmin = cl->min_len;
                if (cl->max_len == 0) {
                    any_unbounded = 1;
                } else if (cl->max_len > cmax) {
                    cmax = cl->max_len;
                }
                if (cl->req_all[1] != 0u) {
                    int b = 63 - __builtin_clzll(cl->req_all[1]);
                    u1 |= UINT64_C(1) << b;
                } else if (cl->req_all[0] != 0u) {
                    int b = 63 - __builtin_clzll(cl->req_all[0]);
                    u0 |= UINT64_C(1) << b;
                } else if (cl->num_req_any > 0u) {
                    u0 |= cl->req_any[0][0];
                    u1 |= cl->req_any[0][1];
                    u2 |= cl->req_any[0][2];
                    u3 |= cl->req_any[0][3];
                } else if (cl->has_first) {
                    u0 |= cl->first_mask[0];
                    u1 |= cl->first_mask[1];
                    u2 |= cl->first_mask[2];
                    u3 |= cl->first_mask[3];
                } else if (cl->has_last) {
                    u0 |= cl->last_mask[0];
                    u1 |= cl->last_mask[1];
                } else {
                    all_have_trig = 0;
                }
            }
            h->clause_min_len = (cmin == 0x7fffffff) ? 0 : cmin;
            h->clause_max_len = any_unbounded ? 0 : cmax;
            if (any_all_ws) cof |= 0x08u;
            if (!g->has_byte_mask && all_have_trig) {
                fl |= 0x80u;
                h->byte_mask[0] = u0;
                h->byte_mask[1] = u1;
                h->byte_mask[2] = u2;
                h->byte_mask[3] = u3;
            }
            if (g->clause_count >= 2u && g->clause_count <= 64u && p->act.num_bp_tables < PK_MAX_SUB_BP_TABLES) {
                uint8_t bpi = p->act.num_bp_tables++;
                pk_sub_bp_table *bp = &p->act.bp_tables[bpi];
                memset(bp, 0, sizeof(*bp));
                const uint64_t alnum0 = UINT64_C(0x3ff) << '0';
                const uint64_t alnum1 = (UINT64_C(0x3ffffff) << ('A' - 64)) | (UINT64_C(0x3ffffff) << ('a' - 64));
                for (uint16_t ci = 0u; ci < g->clause_count; ci++) {
                    const pk_sub_eof_clause *cl = &p->act.sub_clauses[g->clause_start + ci];
                    uint64_t cbit = UINT64_C(1) << ci;
                    for (uint8_t tk = 0u; tk < 3u; tk++) {
                        if (cl->tracks == 0u || (cl->tracks & (uint8_t)(1u << tk)) != 0u) {
                            bp->track_mask[tk] |= cbit;
                        }
                    }
                    if (cl->allow_all_ws) {
                        bp->all_ws_mask |= cbit;
                        continue;
                    }
                    if (!cl->req_no_lead_ws && !cl->has_first && !cl->has_last && cl->num_pos == 0u) {
                        bp->no_fnw_ok |= cbit;
                    }
                    if (!cl->req_lead_ws) {
                        bp->lead_ws_0_ok |= cbit;
                    }
                    if (!cl->req_no_lead_ws) {
                        bp->lead_ws_gt0_ok |= cbit;
                    }
                    if (!cl->has_first) {
                        for (int b = 0; b < 256; b++) bp->first_ok[b] |= cbit;
                    } else {
                        for (int w = 0; w < 4; w++) {
                            uint64_t fm = cl->first_mask[w];
                            while (fm != 0u) {
                                int b = (w << 6) + __builtin_ctzll(fm);
                                fm &= fm - 1u;
                                bp->first_ok[b] |= cbit;
                            }
                        }
                    }
                    if (!cl->has_last) {
                        bp->no_last_mask |= cbit;
                        for (int b = 0; b < 128; b++) bp->last_ok[b] |= cbit;
                    } else {
                        for (int w = 0; w < 2; w++) {
                            uint64_t lm = cl->last_mask[w];
                            while (lm != 0u) {
                                int b = (w << 6) + __builtin_ctzll(lm);
                                lm &= lm - 1u;
                                bp->last_ok[b] |= cbit;
                            }
                        }
                    }
                    uint64_t r0 = cl->req_all[0], r1 = cl->req_all[1];
                    if ((r0 | r1) != 0u) {
                        uint64_t na1 = r1 & ~alnum1;
                        uint64_t na0 = r0 & ~alnum0;
                        int b_star;
                        if (na1 != 0u) b_star = 64 + (63 - __builtin_clzll(na1));
                        else if (na0 != 0u) b_star = 63 - __builtin_clzll(na0);
                        else if (r1 != 0u) b_star = 64 + (63 - __builtin_clzll(r1));
                        else b_star = 63 - __builtin_clzll(r0);
                        bp->byte_enables[b_star] |= cbit;
                        bp->trig_union[b_star >> 6] |= UINT64_C(1) << (b_star & 63);
                    } else if (cl->num_req_any > 0u) {
                        int best_k = 0;
                        int best_pop = 257;
                        for (uint8_t k = 0u; k < cl->num_req_any; k++) {
                            const uint64_t *rm = cl->req_any[k];
                            int pop = __builtin_popcountll(rm[0]) + __builtin_popcountll(rm[1]) +
                                      __builtin_popcountll(rm[2]) + __builtin_popcountll(rm[3]);
                            if (pop < best_pop) {
                                best_pop = pop;
                                best_k = (int)k;
                            }
                        }
                        const uint64_t *rm = cl->req_any[best_k];
                        for (int w = 0; w < 4; w++) {
                            uint64_t mw = rm[w];
                            bp->trig_union[w] |= mw;
                            while (mw != 0u) {
                                int b = (w << 6) + __builtin_ctzll(mw);
                                mw &= mw - 1u;
                                bp->byte_enables[b] |= cbit;
                            }
                        }
                    } else {
                        bp->always_cand |= cbit;
                    }
                }
                h->bp_idx = bpi;
            }
        }
        h->flags = fl;
        h->clause_or_flags = cof;
    }
    return 0;
}

/* Worker arena allocation. */

pk_worker *ragel_pk_worker_new(uint32_t initial_fields) {
    pk_worker *w = (pk_worker *)calloc(1, sizeof(pk_worker));
    if (!w) return NULL;
    if (initial_fields < 256u) initial_fields = 256u;
    w->out_fields = (pk_field_rec *)malloc((size_t)initial_fields * sizeof(pk_field_rec));
    w->out_surfs = (pk_surface_out *)malloc((size_t)initial_fields * sizeof(pk_surface_out));
    w->out_scalars = (pk_scalar_out *)malloc((size_t)initial_fields * sizeof(pk_scalar_out));
    w->out_zero_acts = (pk_action_zero_out *)malloc((size_t)initial_fields * sizeof(pk_action_zero_out));
    w->out_dec_zero = (pk_action_dec_zero_out *)malloc(64u * sizeof(pk_action_dec_zero_out));
    w->out_compact_hits = (pk_action_compact_hit *)malloc(64u * sizeof(pk_action_compact_hit));
    w->out_compact_chains = (pk_compact_chain *)malloc(64u * sizeof(pk_compact_chain));
    w->dec_zero_buf = (uint8_t *)malloc(16384u);
    w->action_idxs = (int32_t *)malloc((size_t)initial_fields * sizeof(int32_t));
    w->dec_arena = (uint8_t *)malloc(65536u);
    w->sketch_keys = (uint32_t *)malloc(4096u * sizeof(uint32_t));
    if (!w->out_fields || !w->out_surfs || !w->out_scalars || !w->out_zero_acts || !w->out_dec_zero || !w->out_compact_hits || !w->out_compact_chains || !w->dec_zero_buf || !w->action_idxs || !w->dec_arena || !w->sketch_keys) {
        free(w->out_fields);
        free(w->out_surfs);
        free(w->out_scalars);
        free(w->out_zero_acts);
        free(w->out_dec_zero);
        free(w->out_compact_hits);
        free(w->out_compact_chains);
        free(w->dec_zero_buf);
        free(w->action_idxs);
        free(w->dec_arena);
        free(w->sketch_keys);
        free(w);
        return NULL;
    }
    w->out_cap = initial_fields;
    w->surf_cap = initial_fields;
    w->scalar_cap = initial_fields;
    w->zero_cap = initial_fields;
    w->dec_zero_cap = 64u;
    w->compact_cap = 64u;
    w->compact_chain_cap = 64u;
    w->dec_zero_buf_cap = 16384u;
    w->action_cap = initial_fields;
    w->dec_cap = 65536u;
    w->sketch_keys_cap = 4096u;
    return w;
}

void ragel_pk_plan_set_scalar_admit(pk_plan *p, const pk_scalar_admit *sa) {
    if (!p || !sa) return;
    p->scalar_admit = *sa;
}

void ragel_pk_plan_set_delim(pk_plan *p, const pk_delim_plan *dp) {
    if (!p || !dp) return;
    p->delim = *dp;
}

void ragel_pk_plan_set_sample(pk_plan *p, const pk_sample_plan *sp) {
    if (!p || !sp) return;
    p->sample = *sp;
}

static int32_t pk_sample_cut(const pk_sample_plan * restrict sp, const uint8_t * restrict src, int32_t n, int32_t at, int forward) {
    const int32_t first = sp->first;
    const int32_t slen = n - first;
    const uint8_t *suf = src + first;
    int32_t i = at - first;
    int32_t lo = i - sp->radius;
    if (lo < 0) lo = 0;
    int32_t hi = i + sp->radius;
    if (hi > slen) hi = slen;
    for (uint8_t k = 0u; k < sp->sep_len; k++) {
        uint8_t sep = sp->seps[k];
        int32_t j = -1;
        if (forward) {
            for (int32_t pos = i; pos < hi; pos++) {
                if (suf[pos] == sep) { j = pos; break; }
            }
            if (j < 0) {
                for (int32_t pos = i - 1; pos >= lo; pos--) {
                    if (suf[pos] == sep) { j = pos; break; }
                }
            }
        } else {
            int32_t lim = (i + 1 <= slen) ? (i + 1) : slen;
            for (int32_t pos = lim - 1; pos >= lo; pos--) {
                if (suf[pos] == sep) { j = pos; break; }
            }
            if (j < 0) {
                for (int32_t pos = i + 1; pos < hi; pos++) {
                    if (suf[pos] == sep) { j = pos; break; }
                }
            }
        }
        if (j >= 0) {
            i = j + 1;
            break;
        }
    }
    if (sp->utf8) {
        while (i > 0 && i < slen && (suf[i] & 0xc0u) == 0x80u) {
            if (forward) i++;
            else i--;
        }
    }
    return i + first;
}

static int pk_sample_toggle_parity(
    const uint8_t * restrict src,
    int32_t first,
    uint8_t toggle,
    int32_t run,
    const uint64_t * restrict mask4,
    int32_t lo,
    int32_t hi
) {
    if (run <= 0 || hi - lo < run) return 0;
    if (mask4 != NULL && (mask4[toggle >> 6] & (UINT64_C(1) << (toggle & 63u))) == 0u) return 0;
    uint32_t parity = 0u;
    int32_t pos = lo;
    /* Match actionSample.toggle: if lo > 0 && src[lo-1] == toggle, lo is mid-run;
     * when lo > first, a spanning run of >= run starting at lo counts once. */
    if (lo > 0 && src[lo - 1] == toggle) {
        if (lo > first) {
            int32_t k = 0;
            while (k < run && src[lo + k] == toggle) k++;
            if (k == run) parity ^= 1u;
        }
        while (pos < hi && src[pos] == toggle) pos++;
    }
    const int32_t limit = hi - run;
#ifdef PK_HAS_NEON
    const uint8x16_t vtog = vdupq_n_u8(toggle);
#endif
    while (pos <= limit) {
#ifdef PK_HAS_NEON
        if (pos + 16 <= hi) {
            uint8x16_t v = vld1q_u8(src + pos);
            uint8x16_t eq = vceqq_u8(v, vtog);
            if (vmaxvq_u8(eq) == 0u) {
                pos += 16;
                continue;
            }
            uint64_t m = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)), 0);
            pos += (int32_t)(__builtin_ctzll(m) >> 2);
            if (pos > limit) break;
        }
#endif
        if (src[pos] != toggle) {
            pos++;
            continue;
        }
        int32_t r = 1;
        while (pos + r < hi && src[pos + r] == toggle) r++;
        if (r >= run) parity ^= 1u;
        pos += r;
    }
    return (int)parity;
}

int32_t ragel_pk_sample_windows(
    const pk_plan * restrict p,
    const uint8_t * restrict src,
    int32_t n,
    const uint64_t * restrict mask4,
    uint8_t * restrict dst,
    int32_t dst_cap,
    pk_sample_band * restrict out_bands,
    int32_t * restrict out_band_count
) {
    if (!p || !p->sample.enabled || !src || !dst || n <= p->sample.limit || n > p->sample.max_source) {
        if (out_band_count) *out_band_count = 0;
        return -1;
    }
    const pk_sample_plan *sp = &p->sample;
    int32_t prev = 0;
    int open = 0;
    int32_t out_len = 0;
    int32_t bcnt = 0;
    for (int32_t j = 0; j < (int32_t)sp->windows; j++) {
        int32_t from = (int32_t)(((int64_t)j * (int64_t)(n - sp->width)) / (int64_t)(sp->windows - 1));
        int32_t to = from + sp->width;
        if (j > 0) {
            int32_t cf = pk_sample_cut(sp, src, n, from, 0);
            from = (prev > cf) ? prev : cf;
        }
        if (j < (int32_t)sp->windows - 1) {
            to = pk_sample_cut(sp, src, n, to, 1);
        }
        if (to <= from) continue;
        if (pk_sample_toggle_parity(src, sp->first, sp->toggle, (int32_t)sp->run, mask4, prev, from)) {
            open = !open;
        }
        if (prev > 0 && sp->join_len > 0u) {
            if (out_len + (int32_t)sp->join_len > dst_cap) return -1;
            memcpy(dst + out_len, sp->join, sp->join_len);
            out_len += (int32_t)sp->join_len;
        }
        if (open && sp->resume_len > 0u) {
            if (out_len + (int32_t)sp->resume_len > dst_cap) return -1;
            memcpy(dst + out_len, sp->resume, sp->resume_len);
            out_len += (int32_t)sp->resume_len;
        }
        int32_t bstart = (j == 0) ? 0 : out_len;
        int32_t blen = to - from;
        if (out_len + blen > dst_cap) return -1;
        if (out_bands != NULL && bcnt < 16) {
            out_bands[bcnt].from = bstart;
            out_bands[bcnt].to = bstart + blen;
            out_bands[bcnt].source = from;
        }
        bcnt++;
        memcpy(dst + out_len, src + from, (size_t)blen);
        out_len += blen;
        if (pk_sample_toggle_parity(src, sp->first, sp->toggle, (int32_t)sp->run, mask4, from, to)) {
            open = !open;
        }
        if (open && sp->suspend_len > 0u) {
            if (out_len + (int32_t)sp->suspend_len > dst_cap) return -1;
            memcpy(dst + out_len, sp->suspend, sp->suspend_len);
            out_len += (int32_t)sp->suspend_len;
        }
        prev = to;
    }
    if (out_band_count) *out_band_count = bcnt;
    return out_len;
}

static inline int pk_scalar_admitted(
    const pk_plan * restrict p,
    const pk_scalar_out * restrict sc,
    const pk_surface_out * restrict so,
    uint32_t n
) {
    if (!p->scalar_admit.enabled) return 1;
    const pk_scalar_admit *sa = &p->scalar_admit;
    if (n == 0u || !sc->complete || (uint32_t)sc->width != n) return 0;
    uint64_t f = sc->forms;
    if (n <= sa->decimal_limit && (f & sa->integer_mask) != 0u) return 3;
    if (n == 36u && (f & sa->uuid_mask) != 0u) return 1;
    if ((n == 32u || n == 40u || n == 64u) && (f & sa->digest_mask) != 0u && (f & sa->letters_af_mask) == 0u) return 1;
    if (n <= sa->ident_limit &&
        (f & sa->dash_mask) == 0u &&
        (n < sa->carrier_min_len || (f & sa->carrier_mask) == 0u) &&
        sc->word_whole != 0u &&
        (sc->word_tags & sa->has_letter_tag) != 0u) {
        uint8_t hits = sc->word_hits;
        if (hits != 0u && (f & sa->text_word_mask) != 0u &&
            (so == NULL || (so->words == 0u && so->classes == 0u))) {
            if (n < sa->alpha_mask_len) {
                hits &= sa->alpha_mask[n];
            }
        }
        if (hits == 0u) return 2;
    }
    return 0;
}

void ragel_pk_worker_free(pk_worker *w) {
    if (!w) return;
    free(w->out_fields);
    free(w->out_surfs);
    free(w->out_scalars);
    free(w->out_zero_acts);
    free(w->out_dec_zero);
    free(w->out_compact_hits);
    free(w->out_compact_chains);
    free(w->dec_zero_buf);
    free(w->action_idxs);
    free(w->dec_arena);
    free(w->sketch_keys);
    free(w);
}

static int pk_ensure_action_cap(pk_worker *w) {
    if (w->action_len < w->action_cap) return 1;
    uint32_t ncap = w->action_cap * 2u;
    if (ncap > 16384u) ncap = 16384u;
    if (ncap <= w->action_cap) return 0;
    int32_t *na = (int32_t *)realloc(w->action_idxs, (size_t)ncap * sizeof(int32_t));
    if (!na) return 0;
    w->action_idxs = na;
    w->action_cap = ncap;
    return 1;
}

static int pk_ensure_zero_cap(pk_worker *w) {
    if (w->zero_len < w->zero_cap) return 1;
    uint32_t ncap = w->zero_cap * 2u;
    if (ncap > 16384u) ncap = 16384u;
    if (ncap <= w->zero_cap) return 0;
    pk_action_zero_out *nz = (pk_action_zero_out *)realloc(w->out_zero_acts, (size_t)ncap * sizeof(pk_action_zero_out));
    if (!nz) return 0;
    w->out_zero_acts = nz;
    w->zero_cap = ncap;
    return 1;
}

static int pk_ensure_dec_zero_cap(pk_worker *w) {
    if (w->dec_zero_len < w->dec_zero_cap) return 1;
    uint32_t ncap = w->dec_zero_cap * 2u;
    if (ncap > 16384u) ncap = 16384u;
    if (ncap <= w->dec_zero_cap) return 0;
    pk_action_dec_zero_out *nd = (pk_action_dec_zero_out *)realloc(w->out_dec_zero, (size_t)ncap * sizeof(pk_action_dec_zero_out));
    if (!nd) return 0;
    w->out_dec_zero = nd;
    w->dec_zero_cap = ncap;
    return 1;
}

static int pk_ensure_compact_cap(pk_worker *w) {
    if (w->compact_len < w->compact_cap) return 1;
    uint32_t ncap = w->compact_cap * 2u;
    if (ncap > 16384u) ncap = 16384u;
    if (ncap <= w->compact_cap) return 0;
    pk_action_compact_hit *nc = (pk_action_compact_hit *)realloc(w->out_compact_hits, (size_t)ncap * sizeof(pk_action_compact_hit));
    if (!nc) return 0;
    w->out_compact_hits = nc;
    w->compact_cap = ncap;
    return 1;
}

static int pk_ensure_compact_chain_cap(pk_worker *w, uint32_t need) {
    uint32_t want = w->compact_chain_len + need;
    if (want > 65535u) return 0;
    if (want <= w->compact_chain_cap) return 1;
    uint32_t ncap = w->compact_chain_cap;
    while (ncap < want) {
        if (ncap >= 65535u) return 0;
        ncap *= 2u;
        if (ncap > 65535u) ncap = 65535u;
    }
    pk_compact_chain *nc = (pk_compact_chain *)realloc(w->out_compact_chains, (size_t)ncap * sizeof(pk_compact_chain));
    if (!nc) return 0;
    w->out_compact_chains = nc;
    w->compact_chain_cap = ncap;
    return 1;
}

static int pk_ensure_dec_zero_buf_cap(pk_worker *w, uint32_t need) {
    if (w->dec_zero_buf_len + need <= w->dec_zero_buf_cap) return 1;
    uint32_t ncap = w->dec_zero_buf_cap;
    while (ncap < w->dec_zero_buf_len + need) {
        if (ncap >= (1u << 21)) return 0;
        ncap *= 2u;
    }
    uint8_t *nb = (uint8_t *)realloc(w->dec_zero_buf, (size_t)ncap);
    if (!nb) return 0;
    w->dec_zero_buf = nb;
    w->dec_zero_buf_cap = ncap;
    return 1;
}

static int pk_ensure_dec_cap(pk_worker *w, uint32_t need) {
    if (w->dec_len + need <= w->dec_cap) return 1;
    uint32_t ncap = w->dec_cap;
    while (ncap < w->dec_len + need) {
        if (ncap >= (1u << 22)) return 0;
        ncap *= 2u;
    }
    uint8_t *nd = (uint8_t *)realloc(w->dec_arena, ncap);
    if (!nd) return 0;
    w->dec_arena = nd;
    w->dec_cap = ncap;
    return 1;
}

static int pk_ensure_sketch_keys_cap(pk_worker *w, uint32_t need) {
    if (w->sketch_keys_len + need <= w->sketch_keys_cap) return 1;
    uint32_t ncap = w->sketch_keys_cap;
    while (ncap < w->sketch_keys_len + need) {
        if (ncap >= (1u << 20)) return 0;
        ncap *= 2u;
    }
    uint32_t *nk = (uint32_t *)realloc(w->sketch_keys, (size_t)ncap * sizeof(uint32_t));
    if (!nk) return 0;
    w->sketch_keys = nk;
    w->sketch_keys_cap = ncap;
    return 1;
}

static int pk_ensure_field_cap(pk_worker *w) {
    if (w->out_len < w->out_cap) return 1;
    uint32_t ncap = w->out_cap * 2u;
    if (ncap > 16384u) ncap = 16384u;
    if (ncap <= w->out_cap) return 0;
    pk_field_rec *nf = (pk_field_rec *)realloc(w->out_fields, (size_t)ncap * sizeof(pk_field_rec));
    if (!nf) return 0;
    w->out_fields = nf;
    w->out_cap = ncap;
    return 1;
}

static int pk_ensure_surf_cap(pk_worker *w) {
    if (w->surf_len < w->surf_cap) return 1;
    uint32_t ncap = w->surf_cap * 2u;
    if (ncap > 16384u) ncap = 16384u;
    if (ncap <= w->surf_cap) return 0;
    pk_surface_out *ns = (pk_surface_out *)realloc(w->out_surfs, (size_t)ncap * sizeof(pk_surface_out));
    if (!ns) return 0;
    w->out_surfs = ns;
    w->surf_cap = ncap;
    return 1;
}

static int pk_ensure_scalar_cap(pk_worker *w) {
    if (w->scalar_len < w->scalar_cap) return 1;
    uint32_t ncap = w->scalar_cap * 2u;
    if (ncap > 16384u) ncap = 16384u;
    if (ncap <= w->scalar_cap) return 0;
    pk_scalar_out *ns = (pk_scalar_out *)realloc(w->out_scalars, (size_t)ncap * sizeof(pk_scalar_out));
    if (!ns) return 0;
    w->out_scalars = ns;
    w->scalar_cap = ncap;
    return 1;
}

uint16_t ragel_pk_lookup_edge(const pk_plan *p, uint16_t state, uint8_t b) {
    if (!p || state >= p->num_states) return 0;
    return p->trans[(size_t)state * (size_t)p->num_classes + (size_t)p->eq_class[b]];
}

/* Sub-evaluators over contiguous field spans. */

static inline uint64_t pk_lex_classify(const pk_lexicon *lx, uint64_t words) {
    uint64_t cls = 0;
    while (words) {
        int k = __builtin_ctzll(words);
        cls |= lx->classes[k];
        words &= words - 1u;
    }
    return cls;
}

/* Evaluates grammarLexicon on buf[0..n) and returns words & classes.
 * Also optionally ORs mask[4] when update_mask != 0. */
static void pk_eval_lex(
    const pk_lexicon * restrict lx,
    const uint8_t * restrict buf,
    uint32_t n,
    uint64_t * restrict out_words,
    uint64_t * restrict out_classes,
    uint64_t * restrict mask4,
    int update_mask,
    uint64_t surf_markers,
    uint64_t t_interior,
    int32_t surf_minimum,
    uint8_t * restrict out_marked
) {
    /* Fast-path 1: pure exact-match joint DFA without mask/interior/boundary tracking. */
    if (lx->use_joint && !update_mask && t_interior == 0u && out_marked == NULL &&
        lx->modes[4] == 0u && lx->ids == lx->modes[0]) {
        const uint8_t * restrict ja = lx->joint_alpha;
        const uint16_t * restrict jn = lx->joint_next;
        uint16_t st0 = 0u, q = 0u;
        for (uint32_t i = 0u; i < n; i++) {
            q = jn[(uint32_t)st0 + (uint32_t)ja[buf[i]]];
            st0 = q & 32767u;
        }
        uint64_t words = 0u;
        if (q >= 32768u) {
            uint64_t rem = lx->joint_hits[(uint32_t)st0 >> (lx->joint_shift & 15u)];
            while (rem) {
                int k = __builtin_ctzll(rem);
                if (n == (uint32_t)lx->size[k]) {
                    words |= UINT64_C(1) << k;
                }
                rem &= rem - 1u;
            }
        }
        *out_words = words;
        *out_classes = words ? pk_lex_classify(lx, words) : 0u;
        return;
    }

    uint64_t words = 0;
    uint64_t right = 0;
    uint64_t suffix = 0;
    uint64_t prev_ident = 0;
    uint16_t st0 = 0, st1 = 0;
    uint8_t prior_marker = 0;
    const uint64_t mode_exact = lx->modes[0];
    const uint64_t mode_suffix = lx->modes[2];
    const uint64_t mode_contains = lx->modes[3];
    const uint64_t mode_boundary = lx->modes[4];

    /* Fast-path 2: joint DFA without boundary mode (skips pk_is_ident and non-hit work). */
    if (lx->use_joint && mode_boundary == 0u) {
        const uint8_t * restrict ja = lx->joint_alpha;
        const uint16_t * restrict jn = lx->joint_next;
        const uint64_t * restrict jh = lx->joint_hits;
        const uint8_t jsh = lx->joint_shift & 15u;
        for (uint32_t i = 0u; i < n; i++) {
            uint8_t b = buf[i];
            if (update_mask) {
                mask4[b >> 6] |= UINT64_C(1) << (b & 63u);
            }
            if (t_interior != 0u && (words & t_interior) != 0u) {
                prior_marker = 1;
            }
            uint16_t q = jn[(uint32_t)st0 + (uint32_t)ja[b]];
            st0 = q & 32767u;
            if (q < 32768u) {
                suffix = 0u;
                continue;
            }
            uint64_t hits = jh[(uint32_t)st0 >> jsh] & ~words;
            if (hits == 0u) {
                suffix = 0u;
                continue;
            }
            suffix = hits & mode_suffix;
            uint64_t direct = hits & mode_contains;
            uint64_t rem = hits & ~(suffix | direct);
            while (rem) {
                int k = __builtin_ctzll(rem);
                uint64_t bit = UINT64_C(1) << k;
                if (i + 1u == (uint32_t)lx->size[k]) {
                    if (mode_exact & bit) {
                        suffix |= bit;
                    } else {
                        direct |= bit;
                    }
                }
                rem &= rem - 1u;
            }
            words |= direct;
        }
        words |= suffix;
        *out_words = words;
        *out_classes = words ? pk_lex_classify(lx, words) : 0u;
        if (out_marked != NULL) {
            *out_marked = (uint8_t)(((words & surf_markers) != 0u || (prior_marker && (int32_t)n >= surf_minimum)) ? 1u : 0u);
        }
        return;
    }

    for (uint32_t i = 0; i < n; i++) {
        uint8_t b = buf[i];
        if (update_mask) {
            mask4[b >> 6] |= UINT64_C(1) << (b & 63u);
        }
        int ident = pk_is_ident(b);
        if (right != 0u) {
            if (!ident) {
                words |= right;
            }
            right = 0;
        }
        if (t_interior != 0u && (words & t_interior) != 0u) {
            prior_marker = 1;
        }
        uint64_t hits = 0;
        if (lx->use_joint) {
            uint16_t q = lx->joint_next[(uint32_t)st0 + (uint32_t)lx->joint_alpha[b]];
            st0 = q & 32767u;
            if (q >= 32768u) {
                hits = lx->joint_hits[(uint32_t)st0 >> (lx->joint_shift & 15u)];
            }
        } else {
            if (lx->has_ac0) {
                uint32_t row = st0;
                if (lx->ac0_row_shift) row <<= (lx->ac0_row_shift & 15u);
                st0 = lx->ac0_trans[row | (uint32_t)lx->ac0_alpha[b]];
                hits |= lx->ac0_out[(uint32_t)st0 >> (lx->ac0_out_shift & 15u)];
            }
            if (lx->has_ac1) {
                uint32_t row = st1;
                if (lx->ac1_row_shift) row <<= (lx->ac1_row_shift & 15u);
                st1 = lx->ac1_trans[row | (uint32_t)lx->ac1_alpha[b]];
                hits |= lx->ac1_out[(uint32_t)st1 >> (lx->ac1_out_shift & 15u)];
            }
        }
        hits &= ~words;
        if (hits == 0u) {
            suffix = 0u;
            prev_ident = (prev_ident << 1) | (uint64_t)ident;
            continue;
        }
        suffix = hits & mode_suffix;
        uint64_t direct = hits & mode_contains;
        uint64_t rem = hits & ~(suffix | direct);
        while (rem) {
            int k = __builtin_ctzll(rem);
            uint64_t bit = UINT64_C(1) << k;
            uint32_t width = lx->size[k];
            if (mode_boundary & bit) {
                if ((prev_ident & (UINT64_C(1) << (width - 1u))) == 0u) {
                    right |= bit;
                }
            } else if (i + 1u == width) {
                if (mode_exact & bit) {
                    suffix |= bit;
                } else {
                    direct |= bit;
                }
            }
            rem &= rem - 1u;
        }
        prev_ident = (prev_ident << 1) | (uint64_t)ident;
        words |= direct;
    }
    words |= (right | suffix);
    *out_words = words;
    *out_classes = words ? pk_lex_classify(lx, words) : 0u;
    if (out_marked != NULL) {
        *out_marked = (uint8_t)(((words & surf_markers) != 0u || (prior_marker && (int32_t)n >= surf_minimum)) ? 1u : 0u);
    }
}

static inline uint16_t pk_eval_exact(const pk_exact_dict * restrict ex, const uint8_t * restrict buf, uint32_t n) {
    if (n == 0u || n > ex->max_len || (ex->lengths & (UINT64_C(1) << (n & 63u))) == 0u) {
        return 0;
    }
    uint16_t q = 1u;
    const uint32_t w = ex->width;
    for (uint32_t i = 0; i < n; i++) {
        q = ex->next[(uint32_t)q * w + (uint32_t)ex->cls[buf[i]]];
        if (q == 0u) return 0;
    }
    return ex->out[q];
}

static inline void pk_eval_prop_key(
    const pk_prop_plan * restrict pp,
    const uint8_t * restrict buf,
    uint32_t n,
    int linked,
    uint8_t link_byte,
    pk_prop_field * restrict out_field,
    int * restrict out_valid,
    int * restrict out_exact_span
) {
    const uint16_t * restrict key_sym = pp->key_sym;
    const uint32_t * restrict key_flat = pp->key_flat;
    uint16_t node = 1u;
    uint16_t off = pp->key_width;
    uint16_t stop_node = 0u;
    int bad = 0;
    int had_trim = 0;
    int name_start = 0;
    uint32_t i = 0u;
    for (; i < n; i++) {
        uint8_t b = buf[i];
        uint16_t ks = key_sym[b];
        if (ks < 256u) {
            if (off != 0u) {
                uint32_t u = key_flat[(uint32_t)off + (uint32_t)ks];
                off = (uint16_t)u;
                node = (uint16_t)(u >> 16);
            }
            stop_node = node;
        } else {
            if (ks & PK_PROP_BAD) bad = 1;
            int trim = (ks & PK_PROP_TRIM) != 0u;
            if (trim) had_trim = 1;
            if (trim && name_start == (int)i) {
                name_start++;
                continue;
            }
            if (off != 0u) {
                uint32_t u = key_flat[(uint32_t)off + (uint32_t)(ks & 0xffu)];
                off = (uint16_t)u;
                node = (uint16_t)(u >> 16);
            }
            if (!trim) {
                stop_node = node;
            }
        }
    }
    if (linked && link_byte == pp->delim) {
        *out_valid = ((int)n > name_start && !bad);
        *out_exact_span = (!had_trim && !bad);
        uint16_t stop = (stop_node != 0u) ? pp->key_out[stop_node] : 0u;
        *out_field = pp->fields[stop];
    } else {
        *out_valid = 0;
        *out_exact_span = 0;
        memset(out_field, 0, sizeof(*out_field));
        out_field->exact_idx = -1;
    }
}

#ifdef PK_HAS_NEON
/* 128-entry 16-byte-aligned ASCII bitmask LUT (2 KB, L1D-resident) for
 * stall-free NEON OR-tree accumulation without GPR<->NEON transfers. */
static const uint64_t pk_ascii_mask128[128][2] __attribute__((aligned(16))) = {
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
static inline uint64_t pk_win16_from_cats(uint8x16_t cats) {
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

static inline uint64_t pk_win32_from_cats(uint8x16_t cats0, uint8x16_t cats1) {
    uint8x16_t c0 = vaddq_u8(vtstq_u8(cats0, vdupq_n_u8(0x01u)), vtstq_u8(cats1, vdupq_n_u8(0x01u)));
    uint8x16_t c1 = vaddq_u8(vtstq_u8(cats0, vdupq_n_u8(0x02u)), vtstq_u8(cats1, vdupq_n_u8(0x02u)));
    uint8x16_t p01 = vpaddq_u8(c0, c1);
    uint8x16_t c2 = vaddq_u8(vtstq_u8(cats0, vdupq_n_u8(0x04u)), vtstq_u8(cats1, vdupq_n_u8(0x04u)));
    uint8x16_t c3 = vaddq_u8(vtstq_u8(cats0, vdupq_n_u8(0x08u)), vtstq_u8(cats1, vdupq_n_u8(0x08u)));
    uint8x16_t q03 = vpaddq_u8(p01, vpaddq_u8(c2, c3));
    uint8x16_t c4 = vaddq_u8(vtstq_u8(cats0, vdupq_n_u8(0x10u)), vtstq_u8(cats1, vdupq_n_u8(0x10u)));
    uint8x16_t c5 = vaddq_u8(vtstq_u8(cats0, vdupq_n_u8(0x20u)), vtstq_u8(cats1, vdupq_n_u8(0x20u)));
    uint8x16_t p45 = vpaddq_u8(c4, c5);
    uint8x16_t c6 = vaddq_u8(vtstq_u8(cats0, vdupq_n_u8(0x40u)), vtstq_u8(cats1, vdupq_n_u8(0x40u)));
    uint8x16_t c7 = vaddq_u8(vcltq_s8(vreinterpretq_s8_u8(cats0), vdupq_n_s8(0)),
                             vcltq_s8(vreinterpretq_s8_u8(cats1), vdupq_n_s8(0)));
    uint8x16_t q47 = vpaddq_u8(p45, vpaddq_u8(c6, c7));
    uint8x16_t r07 = vpaddq_u8(q03, q47);
    uint8x16_t s07 = vpaddq_u8(r07, r07);
    int8x8_t cnt8 = vneg_s8(vreinterpret_s8_u8(vget_low_u8(s07)));
    return vget_lane_u64(vreinterpret_u64_s8(cnt8), 0);
}

static inline uint8x16_t pk_win16_cats(uint8x16_t v, uint8x16x4_t wt0, uint8x16x4_t wt1) {
    return vorrq_u8(vqtbl4q_u8(wt0, v), vqtbl4q_u8(wt1, vsubq_u8(v, vdupq_n_u8(64u))));
}

static inline uint64x2_t pk_ascii_mask16(const uint8_t * restrict sp_b) {
    uint64x2_t a0 = vorrq_u64(vld1q_u64(pk_ascii_mask128[sp_b[0]]),  vld1q_u64(pk_ascii_mask128[sp_b[1]]));
    uint64x2_t a1 = vorrq_u64(vld1q_u64(pk_ascii_mask128[sp_b[2]]),  vld1q_u64(pk_ascii_mask128[sp_b[3]]));
    uint64x2_t a2 = vorrq_u64(vld1q_u64(pk_ascii_mask128[sp_b[4]]),  vld1q_u64(pk_ascii_mask128[sp_b[5]]));
    uint64x2_t a3 = vorrq_u64(vld1q_u64(pk_ascii_mask128[sp_b[6]]),  vld1q_u64(pk_ascii_mask128[sp_b[7]]));
    uint64x2_t a4 = vorrq_u64(vld1q_u64(pk_ascii_mask128[sp_b[8]]),  vld1q_u64(pk_ascii_mask128[sp_b[9]]));
    uint64x2_t a5 = vorrq_u64(vld1q_u64(pk_ascii_mask128[sp_b[10]]), vld1q_u64(pk_ascii_mask128[sp_b[11]]));
    uint64x2_t a6 = vorrq_u64(vld1q_u64(pk_ascii_mask128[sp_b[12]]), vld1q_u64(pk_ascii_mask128[sp_b[13]]));
    uint64x2_t a7 = vorrq_u64(vld1q_u64(pk_ascii_mask128[sp_b[14]]), vld1q_u64(pk_ascii_mask128[sp_b[15]]));
    return vorrq_u64(vorrq_u64(vorrq_u64(a0, a1), vorrq_u64(a2, a3)),
                     vorrq_u64(vorrq_u64(a4, a5), vorrq_u64(a6, a7)));
}
#endif
#endif

/* Exact surface + mask + atoms/boundaries evaluation matching surface_fast.c and grammar_surface.go. */
static inline void pk_surf_win_consider(uint64_t win_prev, uint64_t win_cur, uint64_t *win_best, int32_t *win_end, uint32_t end) {
    uint64_t w = win_prev + win_cur;
    if (*win_end == 0 || (w >> 56) > (*win_best >> 56)) {
        *win_best = w;
        *win_end = (int32_t)end;
    }
}

/* Dedicated NEON-accelerated RFC 3629 UTF-8 validator matching sp->utf8_class / sp->utf8_trans.
 * Uses Keiser-Lemire 16-byte SIMD lookup validation on NEON and Hoehrmann DFA fallback. */
static RAGEL_NOINLINE uint8_t pk_validate_utf8_fast(
    const ragel_c_surface_plan * restrict sp,
    const uint8_t * restrict buf,
    uint32_t n
) {
#ifdef PK_HAS_NEON
    if (n >= 16u) {
        static const uint8_t b1hi_tbl[16] = {
            0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
            0x80, 0x80, 0x80, 0x80, 0x21, 0x01, 0x15, 0x49
        };
        static const uint8_t b1lo_tbl[16] = {
            0xe7, 0xa3, 0x83, 0x83, 0x8b, 0xcb, 0xcb, 0xcb,
            0xcb, 0xcb, 0xcb, 0xcb, 0xcb, 0xdb, 0xcb, 0xcb
        };
        static const uint8_t b2hi_tbl[16] = {
            0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            0xe6, 0xae, 0xba, 0xba, 0x01, 0x01, 0x01, 0x01
        };
        static const uint8_t max_val_tbl[16] = {
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xef, 0xdf, 0xbf
        };
        const uint8x16_t t_b1hi = vld1q_u8(b1hi_tbl);
        const uint8x16_t t_b1lo = vld1q_u8(b1lo_tbl);
        const uint8x16_t t_b2hi = vld1q_u8(b2hi_tbl);
        const uint8x16_t v_max  = vld1q_u8(max_val_tbl);
        const uint8x16_t v128   = vdupq_n_u8(128u);
        const uint8x16_t v0f    = vdupq_n_u8(0x0fu);
        const uint8x16_t vzero  = vdupq_n_u8(0u);
        const uint8x16_t vdf    = vdupq_n_u8(0xdfu);
        const uint8x16_t vef    = vdupq_n_u8(0xefu);
        const uint8x16_t v80    = vdupq_n_u8(0x80u);

        uint8x16_t prev_input = vzero;
        uint8x16_t prev_incomp = vzero;
        uint8x16_t err = vzero;
        uint32_t i = 0u;
        for (; i + 16u <= n; i += 16u) {
            uint8x16_t v = vld1q_u8(buf + i);
            if (vmaxvq_u8(vcgeq_u8(v, v128)) == 0u) {
                err = vorrq_u8(err, prev_incomp);
                prev_input = v;
                prev_incomp = vzero;
            } else {
                uint8x16_t prev1 = vextq_u8(prev_input, v, 15);
                uint8x16_t b1hi = vqtbl1q_u8(t_b1hi, vshrq_n_u8(prev1, 4));
                uint8x16_t b1lo = vqtbl1q_u8(t_b1lo, vandq_u8(prev1, v0f));
                uint8x16_t b2hi = vqtbl1q_u8(t_b2hi, vshrq_n_u8(v, 4));
                uint8x16_t sc = vandq_u8(vandq_u8(b1hi, b1lo), b2hi);
                uint8x16_t prev2 = vextq_u8(prev_input, v, 14);
                uint8x16_t prev3 = vextq_u8(prev_input, v, 13);
                uint8x16_t is_3b = vqsubq_u8(prev2, vdf);
                uint8x16_t is_4b = vqsubq_u8(prev3, vef);
                uint8x16_t must23 = vcgtq_u8(vorrq_u8(is_3b, is_4b), vzero);
                sc = veorq_u8(sc, vandq_u8(must23, v80));
                err = vorrq_u8(err, sc);
                prev_incomp = vqsubq_u8(v, v_max);
                prev_input = v;
            }
            if (((i & 63u) == 48u) && vmaxvq_u8(err) != 0u) return 0u;
        }
        uint32_t rem = n - i;
        if (rem > 0u) {
            uint8_t tail16[16] = {0};
            memcpy(tail16, buf + i, rem);
            uint8x16_t v = vld1q_u8(tail16);
            uint8x16_t prev1 = vextq_u8(prev_input, v, 15);
            uint8x16_t b1hi = vqtbl1q_u8(t_b1hi, vshrq_n_u8(prev1, 4));
            uint8x16_t b1lo = vqtbl1q_u8(t_b1lo, vandq_u8(prev1, v0f));
            uint8x16_t b2hi = vqtbl1q_u8(t_b2hi, vshrq_n_u8(v, 4));
            uint8x16_t sc = vandq_u8(vandq_u8(b1hi, b1lo), b2hi);
            uint8x16_t prev2 = vextq_u8(prev_input, v, 14);
            uint8x16_t prev3 = vextq_u8(prev_input, v, 13);
            uint8x16_t is_3b = vqsubq_u8(prev2, vdf);
            uint8x16_t is_4b = vqsubq_u8(prev3, vef);
            uint8x16_t must23 = vcgtq_u8(vorrq_u8(is_3b, is_4b), vzero);
            sc = veorq_u8(sc, vandq_u8(must23, v80));
            err = vorrq_u8(err, sc);
        } else {
            err = vorrq_u8(err, prev_incomp);
        }
        return (uint8_t)(vmaxvq_u8(err) == 0u);
    }
#endif
    const uint8_t * restrict ucls = sp->utf8_class;
    const uint8_t * restrict utrans = sp->utf8_trans;
    uint8_t utf8 = 0u;
    for (uint32_t i = 0u; i < n; i++) {
        uint8_t b = buf[i];
        if (utf8 == 0u && b < 128u) continue;
        utf8 = utrans[(uint32_t)utf8 + (uint32_t)ucls[b]];
        if (utf8 == 12u) return 0u;
    }
    return (uint8_t)(utf8 == 0u);
}

/* Ultra-fast mask-first lean surface evaluator for PK_RF_EFFECTIVE_ONLY action fields.
 * Pass 1 computes exact byte presence mask[4] with stall-free NEON 128-bit OR-tree.
 * Quote/bracket/UTF-8 state machine runs ONLY when mask intersects surf_qb_mask or >= 128
 * (comments and escapes alone can never create unclosed quotes or bracket imbalance),
 * with a paren-only fast path when no quote or comment starter is present. */
static inline int pk_has_2byte_seq(const uint8_t * restrict buf, uint32_t n, uint8_t c0, uint8_t c1) {
    if (n < 2u) return 0;
    uint32_t i = 0u;
#ifdef PK_HAS_NEON
    const uint8x16_t v0 = vdupq_n_u8(c0);
    const uint8x16_t v1 = vdupq_n_u8(c1);
    for (; i + 17u <= n; i += 16u) {
        uint8x16_t a = vld1q_u8(buf + i);
        uint8x16_t b = vld1q_u8(buf + i + 1u);
        if (vmaxvq_u8(vandq_u8(vceqq_u8(a, v0), vceqq_u8(b, v1))) != 0u) return 1;
    }
#endif
    for (; i + 1u < n; i++) {
        if (buf[i] == c0 && buf[i + 1u] == c1) return 1;
    }
    return 0;
}

static inline int pk_has_line_open(const uint8_t * restrict buf, uint32_t n, uint8_t c0, uint8_t c1, uint8_t except_before) {
    if (n < 2u) return 0;
    if (except_before == 0u) return pk_has_2byte_seq(buf, n, c0, c1);
    uint32_t i = 0u;
#ifdef PK_HAS_NEON
    const uint8x16_t v0 = vdupq_n_u8(c0);
    const uint8x16_t v1 = vdupq_n_u8(c1);
    for (; i + 17u <= n; i += 16u) {
        uint8x16_t a = vld1q_u8(buf + i);
        uint8x16_t b = vld1q_u8(buf + i + 1u);
        uint8x16_t hit = vandq_u8(vceqq_u8(a, v0), vceqq_u8(b, v1));
        if (vmaxvq_u8(hit) != 0u) {
            uint64_t hm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)), 0);
            while (hm != 0u) {
                uint32_t k = (uint32_t)(__builtin_ctzll(hm) >> 2);
                uint32_t pos = i + k;
                if (pos == 0u || buf[pos - 1u] != except_before) return 1;
                hm &= ~(UINT64_C(0xf) << (k * 4u));
            }
        }
    }
#endif
    for (; i + 1u < n; i++) {
        if (buf[i] == c0 && buf[i + 1u] == c1 && (i == 0u || buf[i - 1u] != except_before)) return 1;
    }
    return 0;
}

static inline void pk_compute_mask4(
    const uint8_t * restrict buf,
    uint32_t n,
    uint64_t * restrict mask4
) {
    uint64_t m0 = 0u, m1 = 0u, m2 = 0u, m3 = 0u;
    uint32_t i = 0u;
#ifdef PK_HAS_NEON
    uint64x2_t m_vec = vdupq_n_u64(0u);
    uint64x2_t m_hi_vec = vdupq_n_u64(0u);
    for (; i + 16u <= n; i += 16u) {
        const uint8_t *sp_b = buf + i;
        uint8x16_t v = vld1q_u8(sp_b);
        if (vmaxvq_u8(v) < 128u) {
            m_vec = vorrq_u64(m_vec, pk_ascii_mask16(sp_b));
        } else {
            uint64x2_t lo_acc = m_vec;
            uint64x2_t hi_acc = m_hi_vec;
            for (uint32_t j = 0u; j < 16u; j++) {
                uint8_t b = sp_b[j];
                uint64x2_t mv = vld1q_u64(pk_ascii_mask128[b & 127u]);
                uint64x2_t hm = vdupq_n_u64((uint64_t)(-(int64_t)(b >> 7)));
                lo_acc = vorrq_u64(lo_acc, vbicq_u64(mv, hm));
                hi_acc = vorrq_u64(hi_acc, vandq_u64(mv, hm));
            }
            m_vec = lo_acc;
            m_hi_vec = hi_acc;
        }
    }
    if (n >= 16u && i < n) {
        const uint8_t *sp_b = buf + (n - 16u);
        uint8x16_t v = vld1q_u8(sp_b);
        if (vmaxvq_u8(v) < 128u) {
            m_vec = vorrq_u64(m_vec, pk_ascii_mask16(sp_b));
            i = n;
        }
    }
    for (; i < n; i++) {
        uint8_t b = buf[i];
        if (RAGEL_LIKELY(b < 128u)) {
            m_vec = vorrq_u64(m_vec, vld1q_u64(pk_ascii_mask128[b]));
        } else {
            uint64_t bit = UINT64_C(1) << (b & 63u);
            if (b < 192u) m2 |= bit; else m3 |= bit;
        }
    }
    m0 = vgetq_lane_u64(m_vec, 0);
    m1 = vgetq_lane_u64(m_vec, 1);
    m2 |= vgetq_lane_u64(m_hi_vec, 0);
    m3 |= vgetq_lane_u64(m_hi_vec, 1);
#else
    for (; i < n; i++) {
        uint8_t b = buf[i];
        uint64_t bit = UINT64_C(1) << (b & 63u);
        if (b < 128u) {
            if (b < 64u) m0 |= bit; else m1 |= bit;
        } else {
            if (b < 192u) m2 |= bit; else m3 |= bit;
        }
    }
#endif
    mask4[0] = m0;
    mask4[1] = m1;
    mask4[2] = m2;
    mask4[3] = m3;
}

static uint32_t pk_count_expr_triggers(
    const pk_role_spec * restrict expr_rs,
    const pk_role_cold * restrict expr_rc,
    const uint8_t * restrict buf,
    uint32_t n,
    const uint64_t * restrict mask4
) {
    if (((mask4[0] & expr_rc->expr_trigger_mask[0]) | (mask4[1] & expr_rc->expr_trigger_mask[1]) |
         (mask4[2] & expr_rc->expr_trigger_mask[2]) | (mask4[3] & expr_rc->expr_trigger_mask[3])) == 0u) {
        return 0u;
    }
    const uint32_t expr_budget = (expr_rs->expr_limit > expr_rs->expr_max_prec)
        ? (uint32_t)(expr_rs->expr_limit - expr_rs->expr_max_prec) : 1u;
    if (expr_rs->expr_open != 0u &&
        ((mask4[expr_rs->expr_open >> 6] >> (expr_rs->expr_open & 63u)) & 1u) != 0u) {
        return expr_budget;
    }
    uint32_t expr_cnt = 0u;
    uint32_t j = 0u;
#ifdef PK_HAS_NEON
    if (expr_rs->expr_ascii_only && n >= 16u) {
        const uint8x16_t elo = vld1q_u8(expr_rc->expr_lo);
        const uint8x16_t ehi = vld1q_u8(expr_rc->expr_hi);
        const uint8x16_t emask0f = vdupq_n_u8(0x0fu);
        const uint8x16_t ezero = vdupq_n_u8(0u);
        while (j + 16u <= n && expr_cnt < expr_budget) {
            uint32_t lim = n;
            if (lim > j + 3840u) lim = j + 3840u;
            uint8x16_t acc = ezero;
            for (; j + 16u <= lim; j += 16u) {
                uint8x16_t v = vld1q_u8(buf + j);
                uint8x16_t eh = vandq_u8(
                    vqtbl1q_u8(elo, vandq_u8(v, emask0f)),
                    vqtbl1q_u8(ehi, vshrq_n_u8(v, 4))
                );
                acc = vsubq_u8(acc, vcgtq_u8(eh, ezero));
            }
            expr_cnt += (uint32_t)vaddlvq_u8(acc);
        }
    }
#endif
    if (expr_cnt < expr_budget) {
        for (; j < n; j++) {
            uint8_t b = buf[j];
            expr_cnt += (uint32_t)((expr_rc->expr_trigger_mask[b >> 6] >> (b & 63u)) & 1u);
            if (expr_cnt >= expr_budget) break;
        }
    }
    return expr_cnt;
}

static RAGEL_NOINLINE void pk_eval_win_only_neon(
    const pk_plan * restrict p,
    int16_t surf_idx,
    const uint8_t * restrict buf,
    uint32_t n,
    uint64_t * restrict out_best,
    int32_t * restrict out_end
) {
    const ragel_c_surface_plan * restrict sp = p->surfaces[surf_idx];
    const uint64_t * restrict win_lut = p->surf_win_lut[surf_idx];
    uint64_t win_prev = 0u, win_cur = 0u, win_best = 0u;
    int32_t win_end = 0;
    uint32_t i = 0u;
#if defined(PK_HAS_NEON) && defined(__aarch64__) && defined(__AARCH64EL__)
    if (sp->win_byte_ok != 0u && n >= 16u) {
        uint8x16x4_t wt0, wt1;
        wt0.val[0] = vld1q_u8(sp->win_byte);
        wt0.val[1] = vld1q_u8(sp->win_byte + 16);
        wt0.val[2] = vld1q_u8(sp->win_byte + 32);
        wt0.val[3] = vld1q_u8(sp->win_byte + 48);
        wt1.val[0] = vld1q_u8(sp->win_byte + 64);
        wt1.val[1] = vld1q_u8(sp->win_byte + 80);
        wt1.val[2] = vld1q_u8(sp->win_byte + 96);
        wt1.val[3] = vld1q_u8(sp->win_byte + 112);
        for (; i + 32u <= n; i += 32u) {
            uint8x16_t c0 = pk_win16_cats(vld1q_u8(buf + i), wt0, wt1);
            uint8x16_t c1 = pk_win16_cats(vld1q_u8(buf + i + 16u), wt0, wt1);
            uint64_t wc = (vmaxvq_u8(vorrq_u8(c0, c1)) != 0u) ? pk_win32_from_cats(c0, c1) : 0u;
            if (i >= 32u) {
                pk_surf_win_consider(win_prev, wc, &win_best, &win_end, i + 32u);
            }
            win_prev = wc;
        }
        if (i + 16u <= n) {
            uint8x16_t c0 = pk_win16_cats(vld1q_u8(buf + i), wt0, wt1);
            if (vmaxvq_u8(c0) != 0u) win_cur = pk_win16_from_cats(c0);
            i += 16u;
        }
        for (; i < n; i++) {
            win_cur += win_lut[buf[i]];
        }
    } else
#endif
    {
        for (; i < n; i++) {
            win_cur += win_lut[buf[i]];
            if ((i & 31u) == 31u) {
                if (i >= 63u) {
                    pk_surf_win_consider(win_prev, win_cur, &win_best, &win_end, i + 1u);
                }
                win_prev = win_cur;
                win_cur = 0u;
            }
        }
    }
    if (n < 64u || (n & 31u) != 0u) {
        pk_surf_win_consider(win_prev, win_cur, &win_best, &win_end, n);
    }
    *out_best = win_best;
    *out_end = win_end;
}

static RAGEL_NOINLINE uint32_t pk_eval_surface_paren_only(
    const pk_plan * restrict p,
    int16_t surf_idx,
    const uint8_t * restrict buf,
    uint32_t n
) {
    const ragel_c_surface_fast * restrict fops = p->surfaces[surf_idx]->fops;
    uint32_t counts[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint32_t v_imbalance = 0u;
    uint32_t i = 0u;
#ifdef PK_HAS_NEON
    if (n >= 16u) {
        const uint8x16_t plo = vld1q_u8(p->surf_paren_lo[surf_idx]);
        const uint8x16_t phi = vld1q_u8(p->surf_paren_hi[surf_idx]);
        const uint8x16_t mask0f = vdupq_n_u8(0x0fu);
        const uint8x16_t vzero = vdupq_n_u8(0u);
        for (; i + 16u <= n; i += 16u) {
            uint8x16_t v = vld1q_u8(buf + i);
            uint8x16_t ph = vandq_u8(
                vqtbl1q_u8(plo, vandq_u8(v, mask0f)),
                vqtbl1q_u8(phi, vshrq_n_u8(v, 4))
            );
            if (vmaxvq_u8(ph) != 0u) {
                uint64_t pm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(ph, vzero)), 4)), 0);
                while (pm) {
                    uint32_t k = (uint32_t)(__builtin_ctzll(pm) >> 2);
                    int8_t q = fops[buf[i + k]].paren;
                    if (q > 0) {
                        counts[q - 1]++;
                        v_imbalance++;
                    } else if (q < 0) {
                        if (counts[-q - 1] > 0u) {
                            counts[-q - 1]--;
                            v_imbalance--;
                        } else {
                            v_imbalance++;
                        }
                    }
                    pm &= ~(UINT64_C(0xf) << (k * 4u));
                }
            }
        }
    }
#endif
    for (; i < n; i++) {
        int8_t q = fops[buf[i]].paren;
        if (q != 0) {
            if (q > 0) {
                counts[q - 1]++;
                v_imbalance++;
            } else if (counts[-q - 1] > 0u) {
                counts[-q - 1]--;
                v_imbalance--;
            } else {
                v_imbalance++;
            }
        }
    }
    return v_imbalance;
}

static RAGEL_NOINLINE void pk_eval_surface_qb_only(
    const pk_plan * restrict p,
    int16_t surf_idx,
    const uint8_t * restrict buf,
    uint32_t n,
    const uint64_t * restrict mask4,
    int has_quote,
    int has_cmt,
    uint32_t * restrict out_imbalance,
    uint8_t * restrict out_quote
) {
    const ragel_c_surface_plan * restrict sp = p->surfaces[surf_idx];
    const ragel_c_surface_fast * restrict fops = sp->fops;
    const uint64_t m0 = mask4[0], m1 = mask4[1];
    uint32_t counts[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint32_t v_imbalance = 0u;
    uint8_t quote = 0u;
    int has_infix = 0;
    if (has_quote && sp->infix_char != 0u) {
        if (sp->infix_char < 128u) {
            has_infix = (int)(((sp->infix_char < 64u ? (m0 >> sp->infix_char) : (m1 >> (sp->infix_char - 64u))) & 1u) != 0u);
        } else {
            has_infix = 1;
        }
    }
    if (!has_quote && !has_cmt) {
        v_imbalance = pk_eval_surface_paren_only(p, surf_idx, buf, n);
    } else if (!has_cmt && !has_infix && sp->esc_char < 128u) {
        const uint8_t esc_c = sp->esc_char;
        uint32_t esc_next = UINT32_MAX;
        uint32_t i = 0u;
#ifdef PK_HAS_NEON
        if (n >= 16u) {
            const uint8x16_t qlo = vld1q_u8(p->surf_qbe_lo[surf_idx]);
            const uint8x16_t qhi = vld1q_u8(p->surf_qbe_hi[surf_idx]);
            const uint8x16_t mask0f = vdupq_n_u8(0x0fu);
            const uint8x16_t vzero = vdupq_n_u8(0u);
            for (; i + 16u <= n; i += 16u) {
                uint8x16_t v = vld1q_u8(buf + i);
                uint8x16_t qh = vandq_u8(
                    vqtbl1q_u8(qlo, vandq_u8(v, mask0f)),
                    vqtbl1q_u8(qhi, vshrq_n_u8(v, 4))
                );
                if (vmaxvq_u8(qh) != 0u) {
                    uint64_t qm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(qh, vzero)), 4)), 0);
                    while (qm != 0u) {
                        uint32_t k = (uint32_t)(__builtin_ctzll(qm) >> 2);
                        qm &= ~(UINT64_C(0xf) << (k * 4u));
                        uint32_t pos = i + k;
                        uint8_t b = buf[pos];
                        if (quote != 0u) {
                            if (pos == esc_next) {
                                esc_next = UINT32_MAX;
                            } else if (esc_c != 0u && b == esc_c) {
                                esc_next = pos + 1u;
                            } else if (b == quote) {
                                quote = 0u;
                            }
                        } else {
                            ragel_c_surface_fast fop = fops[b];
                            if (fop.flags & RAGEL_SOP_QUOTE) {
                                quote = b;
                            } else {
                                int8_t q = fop.paren;
                                if (q > 0) {
                                    counts[q - 1]++;
                                    v_imbalance++;
                                } else if (q < 0) {
                                    if (counts[-q - 1] > 0u) {
                                        counts[-q - 1]--;
                                        v_imbalance--;
                                    } else {
                                        v_imbalance++;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
#endif
        for (; i < n; i++) {
            uint8_t b = buf[i];
            if (quote != 0u) {
                if (i == esc_next) {
                    esc_next = UINT32_MAX;
                } else if (esc_c != 0u && b == esc_c) {
                    esc_next = i + 1u;
                } else if (b == quote) {
                    quote = 0u;
                }
            } else {
                ragel_c_surface_fast fop = fops[b];
                if (fop.flags & RAGEL_SOP_QUOTE) {
                    quote = b;
                } else {
                    int8_t q = fop.paren;
                    if (q > 0) {
                        counts[q - 1]++;
                        v_imbalance++;
                    } else if (q < 0) {
                        if (counts[-q - 1] > 0u) {
                            counts[-q - 1]--;
                            v_imbalance--;
                        } else {
                            v_imbalance++;
                        }
                    }
                }
            }
        }
    } else {
        uint8_t last = 0, prev = 0;
        uint8_t escape = 0, line = 0, block = 0, pending = 0, maybe_line = 0, tail = 0, infix = 0;
#ifdef PK_HAS_NEON
        const uint8x16_t lean_lo = vld1q_u8(p->surf_lean_lo[surf_idx]);
        const uint8x16_t lean_hi = vld1q_u8(p->surf_lean_hi[surf_idx]);
        const uint8x16_t mask0f = vdupq_n_u8(0x0fu);
        const uint8x16_t vzero = vdupq_n_u8(0u);
#endif
        uint32_t i = 0u;
        while (i < n) {
#ifdef PK_HAS_NEON
            if (i + 16u <= n) {
                if (!(pending | line | block | infix | escape)) {
                    uint8x16_t v = vld1q_u8(buf + i);
                    uint8x16_t bad;
                    if (quote == 0u) {
                        bad = vandq_u8(vqtbl1q_u8(lean_lo, vandq_u8(v, mask0f)), vqtbl1q_u8(lean_hi, vshrq_n_u8(v, 4)));
                    } else {
                        bad = vceqq_u8(v, vdupq_n_u8(quote));
                        if (sp->esc_char != 0u) bad = vorrq_u8(bad, vceqq_u8(v, vdupq_n_u8(sp->esc_char)));
                    }
                    uint64_t bm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(bad, vzero)), 4)), 0);
                    uint32_t clean = (bm == 0u) ? 16u : (uint32_t)(__builtin_ctzll(bm) >> 2);
                    if (clean == 16u) {
                        if (quote == 0u) maybe_line = 0;
                        prev = buf[i + 14u];
                        last = buf[i + 15u];
                        i += 16u;
                        continue;
                    }
                    if (clean > 0u) {
                        if (quote == 0u) maybe_line = 0;
                        if (clean >= 2u) {
                            prev = buf[i + clean - 2u];
                            last = buf[i + clean - 1u];
                        } else {
                            prev = last;
                            last = buf[i + clean - 1u];
                        }
                        i += clean;
                    }
                } else if (line) {
                    uint8x16_t v = vld1q_u8(buf + i);
                    uint8x16_t bad = vceqq_u8(v, vdupq_n_u8(sp->line_end));
                    if (vmaxvq_u8(bad) == 0u) {
                        prev = buf[i + 14u];
                        last = buf[i + 15u];
                        i += 16u;
                        continue;
                    }
                } else if (block && !tail) {
                    uint8x16_t v = vld1q_u8(buf + i);
                    uint8x16_t bad = vceqq_u8(v, vdupq_n_u8(sp->block_close[0]));
                    if (vmaxvq_u8(bad) == 0u) {
                        prev = buf[i + 14u];
                        last = buf[i + 15u];
                        i += 16u;
                        continue;
                    }
                }
            }
#endif
            uint8_t b = buf[i];
            ragel_c_surface_fast fop = fops[b];
            if ((fop.flags & RAGEL_SOP_FAST_LANE) &&
                !(pending | line | block | infix | escape)) {
                if (quote == 0u) maybe_line = 0;
            } else {
                int8_t q = fop.paren;
                if (line) {
                    if (b == sp->line_end) line = 0;
                } else if (block) {
                    if (tail && b == sp->block_close[1]) {
                        block = 0;
                        tail = 0;
                    } else {
                        tail = (uint8_t)(b == sp->block_close[0]);
                    }
                } else {
                    if (infix) {
                        infix = 0;
                        if (fop.flags & RAGEL_SOP_ALPHA) quote = 0;
                    }
                    if (quote != 0u) {
                        if (escape) {
                            escape = 0;
                        } else if (sp->esc_char != 0u && b == sp->esc_char) {
                            escape = 1;
                        } else if (b == quote) {
                            quote = 0;
                        }
                    } else {
                        int entered_comment = 0;
                        if (pending) {
                            pending = 0;
                            if (maybe_line && b == sp->line_open[1]) {
                                line = 1;
                                entered_comment = 1;
                            } else if (sp->has_block_open && last == sp->block_open[0] && b == sp->block_open[1]) {
                                block = 1;
                                entered_comment = 1;
                            }
                        }
                        if (!entered_comment) {
                            maybe_line = (uint8_t)(sp->has_line_open && b == sp->line_open[0] &&
                                                   (sp->except_before_line == 0u || last != sp->except_before_line));
                            pending = (uint8_t)(maybe_line || (sp->has_block_open && b == sp->block_open[0]));
                            if (fop.flags & RAGEL_SOP_QUOTE) {
                                quote = b;
                                infix = (uint8_t)(b == sp->infix_char &&
                                                  (fops[last].flags & RAGEL_SOP_ALPHA) != 0u &&
                                                  ((fops[last].flags & RAGEL_SOP_PREFIX) == 0u ||
                                                   (fops[prev].flags & RAGEL_SOP_ALPHA) != 0u));
                            } else if (q > 0) {
                                counts[q - 1]++;
                                v_imbalance++;
                            } else if (q < 0) {
                                if (counts[-q - 1] > 0u) {
                                    counts[-q - 1]--;
                                    v_imbalance--;
                                } else {
                                    v_imbalance++;
                                }
                            }
                        }
                    }
                }
            }
            prev = last;
            last = b;
            i++;
        }
    }
    *out_imbalance = v_imbalance;
    *out_quote = quote;
}

static inline void pk_materialize_deferred_surf(
    const pk_plan * restrict p,
    int16_t surf_idx,
    const uint8_t * restrict buf,
    uint32_t n,
    pk_field_rec * restrict rec,
    pk_surface_out * restrict sout
) {
    if (rec->aux_flags & PK_AF_DEFER_UTF8) {
        sout->valid_utf8 = pk_validate_utf8_fast(p->surfaces[surf_idx], buf, n);
        rec->aux_flags &= (uint8_t)~PK_AF_DEFER_UTF8;
    }
    if (rec->aux_flags & PK_AF_DEFER_IMB) {
        sout->imbalance = (int32_t)pk_eval_surface_paren_only(p, surf_idx, buf, n);
        rec->aux_flags &= (uint8_t)~PK_AF_DEFER_IMB;
    }
    if (rec->aux_flags & PK_AF_DEFER_WIN) {
        pk_eval_win_only_neon(p, surf_idx, buf, n, &sout->win_best, &sout->win_end);
        sout->win_known = 1u;
        rec->aux_flags &= (uint8_t)~PK_AF_DEFER_WIN;
    }
}

static void pk_eval_surface_action_lean(
    const pk_plan * restrict p,
    int16_t surf_idx,
    const pk_role_spec * restrict expr_rs,
    const pk_role_cold * restrict expr_rc,
    const uint8_t * restrict buf,
    uint32_t n,
    uint64_t * restrict mask4,
    pk_surface_out * restrict out,
    uint8_t * restrict out_raw_status,
    int32_t * restrict out_recoveries,
    uint32_t * restrict out_expr_trig_cnt,
    int defer_win,
    uint8_t * restrict out_deferred_win,
    int defer_utf8,
    uint8_t * restrict out_deferred_utf8
) {
    const ragel_c_surface_plan * restrict sp = p->surfaces[surf_idx];
    const ragel_c_surface_fast * restrict fops = sp->fops;
    const uint64_t * restrict win_lut = p->surf_win_lut[surf_idx];
    const uint8_t do_syntax = (defer_win == 2) ? 0u : sp->do_syntax;
    const uint8_t check_utf8 = sp->check_utf8;

    uint64_t m0 = 0, m1 = 0, m2 = 0, m3 = 0;
    uint64_t win_prev = 0, win_cur = 0, win_best = 0;
    int32_t win_end = 0;
    const uint64_t wm0 = p->surf_win_mask[surf_idx][0];
    const uint64_t wm1 = p->surf_win_mask[surf_idx][1];
    const int fuse_win = (do_syntax != 0u) && (n > 64u || !defer_win);
    uint32_t i = 0u;
#ifdef PK_HAS_NEON
    uint64x2_t m_vec = vdupq_n_u64(0u);
    uint64x2_t m_hi_vec = vdupq_n_u64(0u);
    if (fuse_win) {
        const uint64x2_t wm_vec = vld1q_u64(p->surf_win_mask[surf_idx]);
#if defined(__aarch64__) && defined(__AARCH64EL__)
        const int use_neon_win = (sp->win_byte_ok != 0u) && (n >= 16u);
        uint8x16x4_t wt0, wt1;
        if (use_neon_win) {
            wt0.val[0] = vld1q_u8(sp->win_byte);
            wt0.val[1] = vld1q_u8(sp->win_byte + 16);
            wt0.val[2] = vld1q_u8(sp->win_byte + 32);
            wt0.val[3] = vld1q_u8(sp->win_byte + 48);
            wt1.val[0] = vld1q_u8(sp->win_byte + 64);
            wt1.val[1] = vld1q_u8(sp->win_byte + 80);
            wt1.val[2] = vld1q_u8(sp->win_byte + 96);
            wt1.val[3] = vld1q_u8(sp->win_byte + 112);
        }
#endif
        /* 32-byte aligned window stride: one ASCII check, one mask test, one NEON reduction per window. */
        for (; i + 32u <= n; i += 32u) {
            const uint8_t *sp_b = buf + i;
            uint8x16_t v0 = vld1q_u8(sp_b);
            uint8x16_t v1 = vld1q_u8(sp_b + 16u);
            uint64_t wc = 0u;
            if (vmaxvq_u8(vorrq_u8(v0, v1)) < 128u) {
                uint64x2_t cm = vorrq_u64(pk_ascii_mask16(sp_b), pk_ascii_mask16(sp_b + 16u));
                m_vec = vorrq_u64(m_vec, cm);
                uint64x2_t wchk = vandq_u64(cm, wm_vec);
                if (vmaxvq_u32(vreinterpretq_u32_u64(wchk)) != 0u) {
#if defined(__aarch64__) && defined(__AARCH64EL__)
                    if (use_neon_win) {
                        wc = pk_win32_from_cats(pk_win16_cats(v0, wt0, wt1), pk_win16_cats(v1, wt0, wt1));
                    } else
#endif
                    {
                        for (uint32_t j = 0u; j < 32u; j++) wc += win_lut[sp_b[j]];
                    }
                }
            } else {
                uint64x2_t lo_acc = m_vec;
                uint64x2_t hi_acc = m_hi_vec;
                for (uint32_t j = 0u; j < 32u; j++) {
                    uint8_t b = sp_b[j];
                    uint64x2_t mv = vld1q_u64(pk_ascii_mask128[b & 127u]);
                    uint64x2_t hm = vdupq_n_u64((uint64_t)(-(int64_t)(b >> 7)));
                    lo_acc = vorrq_u64(lo_acc, vbicq_u64(mv, hm));
                    hi_acc = vorrq_u64(hi_acc, vandq_u64(mv, hm));
                }
                m_vec = lo_acc;
                m_hi_vec = hi_acc;
#if defined(__aarch64__) && defined(__AARCH64EL__)
                if (use_neon_win) {
                    wc = pk_win32_from_cats(pk_win16_cats(v0, wt0, wt1), pk_win16_cats(v1, wt0, wt1));
                } else
#endif
                {
                    for (uint32_t j = 0u; j < 32u; j++) wc += win_lut[sp_b[j]];
                }
            }
            if (i >= 32u) {
                pk_surf_win_consider(win_prev, wc, &win_best, &win_end, i + 32u);
            }
            win_prev = wc;
        }
        /* Remaining 0..31 bytes (at most one 16-byte chunk + 0..15 scalar bytes; never crosses a 32B boundary). */
        if (i + 16u <= n) {
            const uint8_t *sp_b = buf + i;
            uint8x16_t v = vld1q_u8(sp_b);
            if (vmaxvq_u8(v) < 128u) {
                uint64x2_t cm = pk_ascii_mask16(sp_b);
                m_vec = vorrq_u64(m_vec, cm);
                uint64x2_t wchk = vandq_u64(cm, wm_vec);
                if (vmaxvq_u32(vreinterpretq_u32_u64(wchk)) != 0u) {
#if defined(__aarch64__) && defined(__AARCH64EL__)
                    if (use_neon_win) {
                        win_cur = pk_win16_from_cats(pk_win16_cats(v, wt0, wt1));
                    } else
#endif
                    {
                        for (uint32_t j = 0u; j < 16u; j++) win_cur += win_lut[sp_b[j]];
                    }
                }
            } else {
                uint64x2_t lo_acc = m_vec;
                uint64x2_t hi_acc = m_hi_vec;
                for (uint32_t j = 0u; j < 16u; j++) {
                    uint8_t b = sp_b[j];
                    uint64x2_t mv = vld1q_u64(pk_ascii_mask128[b & 127u]);
                    uint64x2_t hm = vdupq_n_u64((uint64_t)(-(int64_t)(b >> 7)));
                    lo_acc = vorrq_u64(lo_acc, vbicq_u64(mv, hm));
                    hi_acc = vorrq_u64(hi_acc, vandq_u64(mv, hm));
                }
                m_vec = lo_acc;
                m_hi_vec = hi_acc;
#if defined(__aarch64__) && defined(__AARCH64EL__)
                if (use_neon_win) {
                    win_cur = pk_win16_from_cats(pk_win16_cats(v, wt0, wt1));
                } else
#endif
                {
                    for (uint32_t j = 0u; j < 16u; j++) win_cur += win_lut[sp_b[j]];
                }
            }
            i += 16u;
        }
        for (; i < n; i++) {
            uint8_t b = buf[i];
            if (RAGEL_LIKELY(b < 128u)) {
                m_vec = vorrq_u64(m_vec, vld1q_u64(pk_ascii_mask128[b]));
            } else {
                uint64_t bit = UINT64_C(1) << (b & 63u);
                if (b < 192u) m2 |= bit; else m3 |= bit;
            }
            win_cur += win_lut[b];
        }
    } else {
        /* Mask-only pass (zero window table register pressure). */
        for (; i + 16u <= n; i += 16u) {
            const uint8_t *sp_b = buf + i;
            uint8x16_t v = vld1q_u8(sp_b);
            if (vmaxvq_u8(v) < 128u) {
                m_vec = vorrq_u64(m_vec, pk_ascii_mask16(sp_b));
            } else {
                uint64x2_t lo_acc = m_vec;
                uint64x2_t hi_acc = m_hi_vec;
                for (uint32_t j = 0u; j < 16u; j++) {
                    uint8_t b = sp_b[j];
                    uint64x2_t mv = vld1q_u64(pk_ascii_mask128[b & 127u]);
                    uint64x2_t hm = vdupq_n_u64((uint64_t)(-(int64_t)(b >> 7)));
                    lo_acc = vorrq_u64(lo_acc, vbicq_u64(mv, hm));
                    hi_acc = vorrq_u64(hi_acc, vandq_u64(mv, hm));
                }
                m_vec = lo_acc;
                m_hi_vec = hi_acc;
            }
        }
        if (n >= 16u && i < n) {
            const uint8_t *sp_b = buf + (n - 16u);
            uint8x16_t v = vld1q_u8(sp_b);
            if (vmaxvq_u8(v) < 128u) {
                m_vec = vorrq_u64(m_vec, pk_ascii_mask16(sp_b));
                i = n;
            }
        }
        for (; i < n; i++) {
            uint8_t b = buf[i];
            if (RAGEL_LIKELY(b < 128u)) {
                m_vec = vorrq_u64(m_vec, vld1q_u64(pk_ascii_mask128[b]));
            } else {
                uint64_t bit = UINT64_C(1) << (b & 63u);
                if (b < 192u) m2 |= bit; else m3 |= bit;
            }
        }
    }
    m0 |= vgetq_lane_u64(m_vec, 0);
    m1 |= vgetq_lane_u64(m_vec, 1);
    m2 |= vgetq_lane_u64(m_hi_vec, 0);
    m3 |= vgetq_lane_u64(m_hi_vec, 1);
#else
    for (; i < n; i++) {
        uint8_t b = buf[i];
        uint64_t bit = UINT64_C(1) << (b & 63u);
        if (b < 128u) {
            if (b < 64u) m0 |= bit; else m1 |= bit;
        } else {
            if (b < 192u) m2 |= bit; else m3 |= bit;
        }
        if (fuse_win) {
            win_cur += win_lut[b];
            if ((i & 31u) == 31u) {
                if (i >= 63u) {
                    pk_surf_win_consider(win_prev, win_cur, &win_best, &win_end, i + 1u);
                }
                win_prev = win_cur;
                win_cur = 0;
            }
        }
    }
#endif

    uint32_t expr_cnt = 0u;
    if (expr_rs != NULL &&
        ((m0 & expr_rc->expr_trigger_mask[0]) | (m1 & expr_rc->expr_trigger_mask[1]) |
         (m2 & expr_rc->expr_trigger_mask[2]) | (m3 & expr_rc->expr_trigger_mask[3])) != 0u) {
        const uint32_t expr_budget = (expr_rs->expr_limit > expr_rs->expr_max_prec)
            ? (uint32_t)(expr_rs->expr_limit - expr_rs->expr_max_prec) : 1u;
        uint64_t mm_e[4] = { m0, m1, m2, m3 };
        if (expr_rs->expr_open != 0u &&
            ((mm_e[expr_rs->expr_open >> 6] >> (expr_rs->expr_open & 63u)) & 1u) != 0u) {
            expr_cnt = expr_budget;
        }
        uint32_t j = 0u;
#ifdef PK_HAS_NEON
        if (expr_cnt < expr_budget && expr_rs->expr_ascii_only && n >= 16u) {
            const uint8x16_t elo = vld1q_u8(expr_rc->expr_lo);
            const uint8x16_t ehi = vld1q_u8(expr_rc->expr_hi);
            const uint8x16_t emask0f = vdupq_n_u8(0x0fu);
            const uint8x16_t ezero = vdupq_n_u8(0u);
            while (j + 16u <= n && expr_cnt < expr_budget) {
                uint32_t lim = n;
                if (lim > j + 3840u) lim = j + 3840u;
                uint8x16_t acc = ezero;
                for (; j + 16u <= lim; j += 16u) {
                    uint8x16_t v = vld1q_u8(buf + j);
                    uint8x16_t eh = vandq_u8(
                        vqtbl1q_u8(elo, vandq_u8(v, emask0f)),
                        vqtbl1q_u8(ehi, vshrq_n_u8(v, 4))
                    );
                    acc = vsubq_u8(acc, vcgtq_u8(eh, ezero));
                }
                expr_cnt += (uint32_t)vaddlvq_u8(acc);
            }
        }
#endif
        if (expr_cnt < expr_budget) {
            for (; j < n; j++) {
                uint8_t b = buf[j];
                expr_cnt += (uint32_t)((expr_rc->expr_trigger_mask[b >> 6] >> (b & 63u)) & 1u);
                if (expr_cnt >= expr_budget) break;
            }
        }
    }
    if (out_expr_trig_cnt) *out_expr_trig_cnt = expr_cnt;

    uint32_t v_imbalance = 0u;
    uint8_t quote = 0u;
    uint8_t valid_utf8 = check_utf8;
    if (out_deferred_utf8) *out_deferred_utf8 = 0u;
    if (check_utf8 && (m2 | m3) != 0u) {
        if (defer_utf8) {
            if (out_deferred_utf8) *out_deferred_utf8 = 1u;
        } else {
            valid_utf8 = pk_validate_utf8_fast(sp, buf, n);
        }
    }
    int need_qb = (((m0 & p->surf_qb_mask[surf_idx][0]) | (m1 & p->surf_qb_mask[surf_idx][1])) != 0u);
    if (need_qb) {
        uint32_t counts[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        int has_quote = (((m0 & p->surf_qc_mask[surf_idx][0]) | (m1 & p->surf_qc_mask[surf_idx][1])) != 0u);
        int has_infix = 0;
        if (has_quote && sp->infix_char != 0u) {
            if (sp->infix_char < 128u) {
                has_infix = (int)(((sp->infix_char < 64u ? (m0 >> sp->infix_char) : (m1 >> (sp->infix_char - 64u))) & 1u) != 0u);
            } else {
                has_infix = 1;
            }
        }
        int has_cmt = 0;
        if (!has_quote || !has_infix) {
            if (sp->has_line_open &&
                (((sp->line_open[0] < 64u ? (m0 >> sp->line_open[0]) : (m1 >> (sp->line_open[0] - 64u))) & 1u) != 0u) &&
                (((sp->line_open[1] < 64u ? (m0 >> sp->line_open[1]) : (m1 >> (sp->line_open[1] - 64u))) & 1u) != 0u)) {
                has_cmt = pk_has_line_open(buf, n, sp->line_open[0], sp->line_open[1], sp->except_before_line);
            }
            if (!has_cmt && sp->has_block_open &&
                (((sp->block_open[0] < 64u ? (m0 >> sp->block_open[0]) : (m1 >> (sp->block_open[0] - 64u))) & 1u) != 0u) &&
                (((sp->block_open[1] < 64u ? (m0 >> sp->block_open[1]) : (m1 >> (sp->block_open[1] - 64u))) & 1u) != 0u)) {
                has_cmt = pk_has_2byte_seq(buf, n, sp->block_open[0], sp->block_open[1]);
            }
        }
        if (!has_quote && !has_cmt) {
            /* Zero quotes and zero 2-byte comment openers: only ASCII brackets affect imbalance. */
            i = 0u;
#ifdef PK_HAS_NEON
            if (n >= 16u) {
                const uint8x16_t plo = vld1q_u8(p->surf_paren_lo[surf_idx]);
                const uint8x16_t phi = vld1q_u8(p->surf_paren_hi[surf_idx]);
                const uint8x16_t mask0f = vdupq_n_u8(0x0fu);
                const uint8x16_t vzero = vdupq_n_u8(0u);
                for (; i + 16u <= n; i += 16u) {
                    uint8x16_t v = vld1q_u8(buf + i);
                    uint8x16_t ph = vandq_u8(
                        vqtbl1q_u8(plo, vandq_u8(v, mask0f)),
                        vqtbl1q_u8(phi, vshrq_n_u8(v, 4))
                    );
                    if (vmaxvq_u8(ph) != 0u) {
                        uint64_t pm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(ph, vzero)), 4)), 0);
                        while (pm) {
                            uint32_t k = (uint32_t)(__builtin_ctzll(pm) >> 2);
                            int8_t q = fops[buf[i + k]].paren;
                            if (q > 0) {
                                counts[q - 1]++;
                                v_imbalance++;
                            } else if (q < 0) {
                                if (counts[-q - 1] > 0u) {
                                    counts[-q - 1]--;
                                    v_imbalance--;
                                } else {
                                    v_imbalance++;
                                }
                            }
                            pm &= ~(UINT64_C(0xf) << (k * 4u));
                        }
                    }
                }
            }
#endif
            for (; i < n; i++) {
                int8_t q = fops[buf[i]].paren;
                if (q != 0) {
                    if (q > 0) {
                        counts[q - 1]++;
                        v_imbalance++;
                    } else if (counts[-q - 1] > 0u) {
                        counts[-q - 1]--;
                        v_imbalance--;
                    } else {
                        v_imbalance++;
                    }
                }
            }
        } else if (!has_cmt && !has_infix && sp->esc_char < 128u) {
            /* Comment-free and infix-free quoted/bracketed fast path:
             * extract all quote/bracket/escape hits per 16-byte chunk in one vector load. */
            const uint8_t esc_c = sp->esc_char;
            uint32_t esc_next = UINT32_MAX;
            i = 0u;
#ifdef PK_HAS_NEON
            if (n >= 16u) {
                const uint8x16_t qlo = vld1q_u8(p->surf_qbe_lo[surf_idx]);
                const uint8x16_t qhi = vld1q_u8(p->surf_qbe_hi[surf_idx]);
                const uint8x16_t mask0f = vdupq_n_u8(0x0fu);
                const uint8x16_t vzero = vdupq_n_u8(0u);
                for (; i + 16u <= n; i += 16u) {
                    uint8x16_t v = vld1q_u8(buf + i);
                    uint8x16_t qh = vandq_u8(
                        vqtbl1q_u8(qlo, vandq_u8(v, mask0f)),
                        vqtbl1q_u8(qhi, vshrq_n_u8(v, 4))
                    );
                    if (vmaxvq_u8(qh) != 0u) {
                        uint64_t qm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(qh, vzero)), 4)), 0);
                        while (qm != 0u) {
                            uint32_t k = (uint32_t)(__builtin_ctzll(qm) >> 2);
                            qm &= ~(UINT64_C(0xf) << (k * 4u));
                            uint32_t pos = i + k;
                            uint8_t b = buf[pos];
                            if (quote != 0u) {
                                if (pos == esc_next) {
                                    esc_next = UINT32_MAX;
                                } else if (esc_c != 0u && b == esc_c) {
                                    esc_next = pos + 1u;
                                } else if (b == quote) {
                                    quote = 0u;
                                }
                            } else {
                                ragel_c_surface_fast fop = fops[b];
                                if (fop.flags & RAGEL_SOP_QUOTE) {
                                    quote = b;
                                } else {
                                    int8_t q = fop.paren;
                                    if (q > 0) {
                                        counts[q - 1]++;
                                        v_imbalance++;
                                    } else if (q < 0) {
                                        if (counts[-q - 1] > 0u) {
                                            counts[-q - 1]--;
                                            v_imbalance--;
                                        } else {
                                            v_imbalance++;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
#endif
            for (; i < n; i++) {
                uint8_t b = buf[i];
                if (quote != 0u) {
                    if (i == esc_next) {
                        esc_next = UINT32_MAX;
                    } else if (esc_c != 0u && b == esc_c) {
                        esc_next = i + 1u;
                    } else if (b == quote) {
                        quote = 0u;
                    }
                } else {
                    ragel_c_surface_fast fop = fops[b];
                    if (fop.flags & RAGEL_SOP_QUOTE) {
                        quote = b;
                    } else {
                        int8_t q = fop.paren;
                        if (q > 0) {
                            counts[q - 1]++;
                            v_imbalance++;
                        } else if (q < 0) {
                            if (counts[-q - 1] > 0u) {
                                counts[-q - 1]--;
                                v_imbalance--;
                            } else {
                                v_imbalance++;
                            }
                        }
                    }
                }
            }
        } else {
        uint8_t last = 0, prev = 0;
        uint8_t escape = 0, line = 0, block = 0, pending = 0, maybe_line = 0, tail = 0, infix = 0;
#ifdef PK_HAS_NEON
        const uint8x16_t lean_lo = vld1q_u8(p->surf_lean_lo[surf_idx]);
        const uint8x16_t lean_hi = vld1q_u8(p->surf_lean_hi[surf_idx]);
        const uint8x16_t mask0f = vdupq_n_u8(0x0fu);
        const uint8x16_t vzero = vdupq_n_u8(0u);
#endif
        i = 0u;
        while (i < n) {
#ifdef PK_HAS_NEON
            if (i + 16u <= n) {
                if (!(pending | line | block | infix | escape)) {
                    uint8x16_t v = vld1q_u8(buf + i);
                    uint8x16_t bad;
                    if (quote == 0u) {
                        bad = vandq_u8(vqtbl1q_u8(lean_lo, vandq_u8(v, mask0f)), vqtbl1q_u8(lean_hi, vshrq_n_u8(v, 4)));
                    } else {
                        bad = vceqq_u8(v, vdupq_n_u8(quote));
                        if (sp->esc_char != 0u) bad = vorrq_u8(bad, vceqq_u8(v, vdupq_n_u8(sp->esc_char)));
                    }
                    uint64_t bm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(bad, vzero)), 4)), 0);
                    uint32_t clean = (bm == 0u) ? 16u : (uint32_t)(__builtin_ctzll(bm) >> 2);
                    if (clean == 16u) {
                        if (quote == 0u) maybe_line = 0;
                        prev = buf[i + 14u];
                        last = buf[i + 15u];
                        i += 16u;
                        continue;
                    }
                    if (clean > 0u) {
                        if (quote == 0u) maybe_line = 0;
                        if (clean >= 2u) {
                            prev = buf[i + clean - 2u];
                            last = buf[i + clean - 1u];
                        } else {
                            prev = last;
                            last = buf[i + clean - 1u];
                        }
                        i += clean;
                    }
                } else if (line) {
                    uint8x16_t v = vld1q_u8(buf + i);
                    uint8x16_t bad = vceqq_u8(v, vdupq_n_u8(sp->line_end));
                    if (vmaxvq_u8(bad) == 0u) {
                        prev = buf[i + 14u];
                        last = buf[i + 15u];
                        i += 16u;
                        continue;
                    }
                } else if (block && !tail) {
                    uint8x16_t v = vld1q_u8(buf + i);
                    uint8x16_t bad = vceqq_u8(v, vdupq_n_u8(sp->block_close[0]));
                    if (vmaxvq_u8(bad) == 0u) {
                        prev = buf[i + 14u];
                        last = buf[i + 15u];
                        i += 16u;
                        continue;
                    }
                }
            }
#endif
            uint8_t b = buf[i];
            ragel_c_surface_fast fop = fops[b];
            if ((fop.flags & RAGEL_SOP_FAST_LANE) &&
                !(pending | line | block | infix | escape)) {
                if (quote == 0u) maybe_line = 0;
            } else {
                int8_t q = fop.paren;
                if (line) {
                    if (b == sp->line_end) line = 0;
                } else if (block) {
                    if (tail && b == sp->block_close[1]) {
                        block = 0;
                        tail = 0;
                    } else {
                        tail = (uint8_t)(b == sp->block_close[0]);
                    }
                } else {
                    if (infix) {
                        infix = 0;
                        if (fop.flags & RAGEL_SOP_ALPHA) quote = 0;
                    }
                    if (quote != 0u) {
                        if (escape) {
                            escape = 0;
                        } else if (sp->esc_char != 0u && b == sp->esc_char) {
                            escape = 1;
                        } else if (b == quote) {
                            quote = 0;
                        }
                    } else {
                        int entered_comment = 0;
                        if (pending) {
                            pending = 0;
                            if (maybe_line && b == sp->line_open[1]) {
                                line = 1;
                                entered_comment = 1;
                            } else if (sp->has_block_open && last == sp->block_open[0] && b == sp->block_open[1]) {
                                block = 1;
                                entered_comment = 1;
                            }
                        }
                        if (!entered_comment) {
                            maybe_line = (uint8_t)(sp->has_line_open && b == sp->line_open[0] &&
                                                   (sp->except_before_line == 0u || last != sp->except_before_line));
                            pending = (uint8_t)(maybe_line || (sp->has_block_open && b == sp->block_open[0]));
                            if (fop.flags & RAGEL_SOP_QUOTE) {
                                quote = b;
                                infix = (uint8_t)(b == sp->infix_char &&
                                                  (fops[last].flags & RAGEL_SOP_ALPHA) != 0u &&
                                                  ((fops[last].flags & RAGEL_SOP_PREFIX) == 0u ||
                                                   (fops[prev].flags & RAGEL_SOP_ALPHA) != 0u));
                            } else if (q > 0) {
                                counts[q - 1]++;
                                v_imbalance++;
                            } else if (q < 0) {
                                if (counts[-q - 1] > 0u) {
                                    counts[-q - 1]--;
                                    v_imbalance--;
                                } else {
                                    v_imbalance++;
                                }
                            }
                        }
                    }
                }
            }
            prev = last;
            last = b;
            i++;
        }
        }
    }

    if (quote != 0u) {
        *out_raw_status |= (PK_ST_INVALID | PK_ST_RECOVERED);
        (*out_recoveries)++;
    }
    memset(out, 0, sizeof(*out));
    if (out_deferred_win) *out_deferred_win = 0u;
    if (do_syntax) {
        if (fuse_win) {
            if (n < 64u || (n & 31u) != 0u) {
                pk_surf_win_consider(win_prev, win_cur, &win_best, &win_end, n);
            }
            out->win_best = win_best;
            out->win_end = win_end;
            out->win_known = 1u;
        } else if (((m0 & wm0) | (m1 & wm1)) == 0u) {
            out->win_best = 0u;
            out->win_end = (int32_t)n;
            out->win_known = 1u;
        } else if (quote == 0u && out_deferred_win != NULL) {
            *out_deferred_win = 1u;
            out->win_known = 0u;
        } else {
            uint64_t wb = 0u;
            for (uint32_t j = 0u; j < n; j++) wb += fops[buf[j]].win;
            out->win_best = wb;
            out->win_end = (int32_t)n;
            out->win_known = 1u;
        }
    }
    mask4[0] = m0; mask4[1] = m1; mask4[2] = m2; mask4[3] = m3;
    out->imbalance = (int32_t)v_imbalance;
    out->utf8_checked = check_utf8;
    out->valid_utf8 = valid_utf8;
    out->unclosed = (uint8_t)(quote != 0u);
    out->committed = 1u;
}

static void pk_eval_surface_nolex_hist(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    int16_t surf_idx,
    const uint64_t * restrict expr_trig_mask,
    const uint8_t * restrict buf,
    uint32_t n,
    uint64_t * restrict mask4,
    pk_surface_out * restrict out,
    uint8_t * restrict out_raw_status,
    int32_t * restrict out_recoveries,
    uint32_t * restrict out_expr_trig_cnt
) {
    const ragel_c_surface_plan * restrict sp = p->surfaces[surf_idx];
    const ragel_c_surface_fast * restrict fops = sp->fops;
    const uint8_t do_syntax = sp->do_syntax;
    const uint8_t check_utf8 = sp->check_utf8;
    uint32_t * restrict hist = w->surf_hist;

    uint64_t m0 = 0, m1 = 0, m2 = 0, m3 = 0;
    uint64_t win_prev = 0, win_cur = 0, win_best = 0;
    int32_t win_end = 0;
    uint32_t atoms = 0, bounds = 0;
    uint32_t v_depth = 0, v_imbalance = 0;
    uint32_t leading = 0, trimmed = 0;
    uint32_t levels[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint32_t counts[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t last_kind = 0, last = 0, prev = 0;
    uint8_t utf8 = 0, quote = 0, escape = 0, line = 0, block = 0, pending = 0, maybe_line = 0, tail = 0, infix = 0;

#ifdef PK_HAS_NEON
    const uint8x16_t lut_lo = vld1q_u8(p->surf_slow_lo[surf_idx]);
    const uint8x16_t lut_hi = vld1q_u8(p->surf_slow_hi[surf_idx]);
    const uint8x16_t mask0f = vdupq_n_u8(0x0fu);
#endif

    uint32_t i = 0u;
    while (i < n) {
#ifdef PK_HAS_NEON
        if (i + 16u <= n && !(pending | line | block | infix | escape) && (utf8 == 0u || utf8 == 12u)) {
            uint8x16_t v = vld1q_u8(buf + i);
            uint8x16_t lo = vqtbl1q_u8(lut_lo, vandq_u8(v, mask0f));
            uint8x16_t hi = vqtbl1q_u8(lut_hi, vshrq_n_u8(v, 4));
            /* Non-ASCII bytes have hi >= 8 => lut_hi[hi] == 0xff; if lo == 0, still check high bit! */
            uint8x16_t bad = vorrq_u8(vandq_u8(lo, hi), vcgeq_u8(v, vdupq_n_u8(128u)));
            if (vmaxvq_u8(bad) == 0u) {
                /* All 16 bytes are strictly ASCII FAST_LANE & non-TRIM! */
                uint32_t end16 = i + 16u;
                for (uint32_t j = i; j < end16; j++) {
                    uint8_t b = buf[j];
                    hist[b]++;
                    if (b < 64u) m0 |= UINT64_C(1) << b;
                    else m1 |= UINT64_C(1) << (b - 64u);
                    ragel_c_surface_fast fop = fops[b];
                    uint8_t mk = fop.morph_kind;
                    uint32_t delta = sp->delta[mk & 31u][last_kind & 31u];
                    atoms += delta >> 31;
                    bounds |= fop.bound | (delta & 0x7fffffffu);
                    last_kind = mk;
                    if (do_syntax) {
                        win_cur += fop.win;
                        if ((j & 31u) == 31u) {
                            if (j >= 63u) {
                                pk_surf_win_consider(win_prev, win_cur, &win_best, &win_end, j + 1u);
                            }
                            win_prev = win_cur;
                            win_cur = 0;
                        }
                    }
                }
                trimmed = end16 - leading;
                if (quote == 0u) maybe_line = 0;
                prev = buf[end16 - 2u];
                last = buf[end16 - 1u];
                i = end16;
                continue;
            }
        }
#endif
        uint8_t b = buf[i];
        hist[b]++;
        uint64_t bit = UINT64_C(1) << (b & 63u);
        if (b < 128u) {
            if (b < 64u) m0 |= bit; else m1 |= bit;
        } else {
            if (b < 192u) m2 |= bit; else m3 |= bit;
        }
        ragel_c_surface_fast fop = fops[b];
        uint8_t mk = fop.morph_kind;
        uint32_t delta = sp->delta[mk & 31u][last_kind & 31u];
        atoms += delta >> 31;
        bounds |= fop.bound | (delta & 0x7fffffffu);
        last_kind = mk;

        if (do_syntax) {
            win_cur += fop.win;
            if ((i & 31u) == 31u) {
                if (i >= 63u) {
                    pk_surf_win_consider(win_prev, win_cur, &win_best, &win_end, i + 1u);
                }
                win_prev = win_cur;
                win_cur = 0;
            }
        }
        if (fop.flags & RAGEL_SOP_TRIM) {
            if (trimmed == 0u) leading++;
        } else {
            trimmed = i + 1u - leading;
        }
        if ((fop.flags & RAGEL_SOP_FAST_LANE) &&
            !(pending | line | block | infix | escape) &&
            (utf8 == 0u || utf8 == 12u) && b < 128u) {
            if (quote == 0u) maybe_line = 0;
        } else {
            if (check_utf8 && utf8 != 12u && (b >= 128u || utf8 != 0u)) {
                utf8 = sp->utf8_trans[(uint32_t)utf8 + (uint32_t)sp->utf8_class[b]];
            }
            int8_t q = fop.paren;
            if (q > 0) {
                uint32_t lv = ++levels[q - 1];
                if (lv > v_depth) v_depth = lv;
            } else if (q < 0 && levels[-q - 1] != 0u) {
                levels[-q - 1]--;
            }
            if (line) {
                if (b == sp->line_end) line = 0;
            } else if (block) {
                if (tail && b == sp->block_close[1]) {
                    block = 0;
                    tail = 0;
                } else {
                    tail = (uint8_t)(b == sp->block_close[0]);
                }
            } else {
                if (infix) {
                    infix = 0;
                    if (fop.flags & RAGEL_SOP_ALPHA) quote = 0;
                }
                if (quote != 0u) {
                    if (escape) {
                        escape = 0;
                    } else if (sp->esc_char != 0u && b == sp->esc_char) {
                        escape = 1;
                    } else if (b == quote) {
                        quote = 0;
                    }
                } else {
                    int entered_comment = 0;
                    if (pending) {
                        pending = 0;
                        if (maybe_line && b == sp->line_open[1]) {
                            line = 1;
                            entered_comment = 1;
                        } else if (sp->has_block_open && last == sp->block_open[0] && b == sp->block_open[1]) {
                            block = 1;
                            entered_comment = 1;
                        }
                    }
                    if (!entered_comment) {
                        maybe_line = (uint8_t)(sp->has_line_open && b == sp->line_open[0] &&
                                               (sp->except_before_line == 0u || last != sp->except_before_line));
                        pending = (uint8_t)(maybe_line || (sp->has_block_open && b == sp->block_open[0]));
                        if (fop.flags & RAGEL_SOP_QUOTE) {
                            quote = b;
                            infix = (uint8_t)(b == sp->infix_char &&
                                              (fops[last].flags & RAGEL_SOP_ALPHA) != 0u &&
                                              ((fops[last].flags & RAGEL_SOP_PREFIX) == 0u ||
                                               (fops[prev].flags & RAGEL_SOP_ALPHA) != 0u));
                        } else if (q > 0) {
                            counts[q - 1]++;
                            v_imbalance++;
                        } else if (q < 0) {
                            if (counts[-q - 1] > 0u) {
                                counts[-q - 1]--;
                                v_imbalance--;
                            } else {
                                v_imbalance++;
                            }
                        }
                    }
                }
            }
        }
        prev = last;
        last = b;
        i++;
    }

    /* Reduce Count, Distinct, Quotes, Totals[8], surf_flags, and optional expr_trig_cnt from sparse hist[256] and clear hist! */
    uint32_t v_count = 0, v_distinct = 0, v_quotes = 0, expr_cnt = 0;
    uint32_t totals[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint16_t surf_flags = 0;
    const uint16_t * restrict sflags = sp->surf_flags;
    uint64_t mm[4] = {m0, m1, m2, m3};
    for (int widx = 0; widx < 4; widx++) {
        uint64_t m = mm[widx];
        uint64_t em = expr_trig_mask ? expr_trig_mask[widx] : 0u;
        while (m) {
            int bit_idx = __builtin_ctzll(m);
            int k = widx * 64 + bit_idx;
            uint32_t cnt = hist[k];
            hist[k] = 0u;
            if (em & (UINT64_C(1) << bit_idx)) {
                expr_cnt += cnt;
            }
            ragel_c_surface_fast fop = fops[k];
            surf_flags |= sflags[k];
            if (fop.flags & RAGEL_SOP_COUNTED) {
                v_count += cnt;
                v_distinct++;
            }
            if (fop.flags & RAGEL_SOP_QUOTE) {
                v_quotes += cnt;
            }
            uint8_t tm = fop.totals_mask;
            if (tm != 0u) {
                totals[__builtin_ctz((unsigned)tm)] += cnt;
                tm &= (uint8_t)(tm - 1u);
                while (tm) {
                    totals[__builtin_ctz((unsigned)tm)] += cnt;
                    tm &= (uint8_t)(tm - 1u);
                }
            }
            m &= m - 1u;
        }
    }
    if (out_expr_trig_cnt) *out_expr_trig_cnt = expr_cnt;

    if (quote != 0u) {
        *out_raw_status |= (PK_ST_INVALID | PK_ST_RECOVERED);
        bounds |= (1u << 23); /* MorphBoundUnparseable */
        (*out_recoveries)++;
    }
    bounds |= (1u << 21); /* MorphBoundEOF */

    memset(out, 0, sizeof(*out));
    if (do_syntax) {
        if (n < 64u || (n & 31u) != 0u) {
            pk_surf_win_consider(win_prev, win_cur, &win_best, &win_end, n);
        }
        out->win_best = win_best;
        out->win_end = win_end;
        out->win_known = 1u;
    }

    mask4[0] = m0; mask4[1] = m1; mask4[2] = m2; mask4[3] = m3;
    memcpy(out->totals, totals, sizeof(totals));
    out->boundaries = bounds;
    out->atoms = (int32_t)atoms;
    out->count = (int32_t)v_count;
    out->distinct = (int32_t)v_distinct;
    out->trimmed = (int32_t)trimmed;
    out->depth = (int32_t)v_depth;
    out->quotes = (int32_t)v_quotes;
    out->imbalance = (int32_t)v_imbalance;
    out->surf_flags = surf_flags;
    out->utf8_checked = check_utf8;
    out->valid_utf8 = (uint8_t)(check_utf8 && utf8 == 0u);
    out->unclosed = (uint8_t)(quote != 0u);
    out->marked = 0u;
    out->committed = 1u;
}

/* Ultra-lean branch-minimal surface evaluator for short fields (n < 32) without lexicon. */
static void pk_eval_surface_nolex_short(
    const ragel_c_surface_plan * restrict sp,
    const uint8_t * restrict buf,
    uint32_t n,
    uint64_t * restrict mask4,
    pk_surface_out * restrict out,
    uint8_t * restrict out_raw_status,
    int32_t * restrict out_recoveries
) {
    memset(out, 0, sizeof(*out));
    const ragel_c_surface_fast * restrict fops = sp->fops;
    const uint16_t * restrict sflags = sp->surf_flags;
    const uint8_t do_syntax = sp->do_syntax;
    const uint8_t check_utf8 = sp->check_utf8;

    uint64_t m0 = 0, m1 = 0, m2 = 0, m3 = 0;
    uint64_t win_cur = 0;
    uint32_t atoms = 0, bounds = 0;
    uint32_t v_count = 0, v_distinct = 0, v_quotes = 0, v_depth = 0, v_imbalance = 0;
    uint32_t leading = 0, trimmed = 0;
    uint32_t totals[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint32_t levels[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint32_t counts[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint16_t surf_flags = 0;
    uint8_t last_kind = 0, last = 0, prev = 0;
    uint8_t utf8 = 0, quote = 0, escape = 0, line = 0, block = 0, pending = 0, maybe_line = 0, tail = 0, infix = 0;

    /* Fast prefix while all bytes are ASCII FAST_LANE & non-TRIM (90%+ of short fields!). */
    uint32_t i = 0u;
    for (; i < n; i++) {
        uint8_t b = buf[i];
        ragel_c_surface_fast fop = fops[b];
        if (b >= 128u || (fop.flags & (RAGEL_SOP_FAST_LANE | RAGEL_SOP_TRIM)) != RAGEL_SOP_FAST_LANE) {
            break;
        }
        uint64_t bit = UINT64_C(1) << (b & 63u);
        uint64_t *mp = (b < 64u) ? &m0 : &m1;
        int seen = ((*mp) & bit) != 0u;
        *mp |= bit;
        uint8_t mk = fop.morph_kind;
        uint32_t delta = sp->delta[mk & 31u][last_kind & 31u];
        atoms += delta >> 31;
        bounds |= fop.bound | (delta & 0x7fffffffu);
        last_kind = mk;
        surf_flags |= sflags[b];
        win_cur += fop.win;
        uint8_t tm = fop.totals_mask;
        if (tm != 0u) {
            totals[__builtin_ctz((unsigned)tm)]++;
            tm &= (uint8_t)(tm - 1u);
            while (tm) {
                totals[__builtin_ctz((unsigned)tm)]++;
                tm &= (uint8_t)(tm - 1u);
            }
        }
        if (fop.flags & RAGEL_SOP_COUNTED) {
            v_count++;
            v_distinct += (uint32_t)(!seen);
        }
        prev = last;
        last = b;
    }
    trimmed = i;

    /* General tail if any special byte was encountered. */
    for (; i < n; i++) {
        uint8_t b = buf[i];
        uint64_t bit = UINT64_C(1) << (b & 63u);
        uint64_t *mp = (b < 128u) ? ((b < 64u) ? &m0 : &m1) : ((b < 192u) ? &m2 : &m3);
        int seen = ((*mp) & bit) != 0u;
        *mp |= bit;
        ragel_c_surface_fast fop = fops[b];
        uint8_t mk = fop.morph_kind;
        uint32_t delta = sp->delta[mk & 31u][last_kind & 31u];
        atoms += delta >> 31;
        bounds |= fop.bound | (delta & 0x7fffffffu);
        last_kind = mk;
        surf_flags |= sflags[b];
        win_cur += fop.win;
        uint8_t tm = fop.totals_mask;
        if (tm != 0u) {
            totals[__builtin_ctz((unsigned)tm)]++;
            tm &= (uint8_t)(tm - 1u);
            while (tm) {
                totals[__builtin_ctz((unsigned)tm)]++;
                tm &= (uint8_t)(tm - 1u);
            }
        }
        if (fop.flags & RAGEL_SOP_TRIM) {
            if (trimmed == 0u) leading++;
        } else {
            trimmed = i + 1u - leading;
        }
        if (fop.flags & RAGEL_SOP_COUNTED) {
            v_count++;
            v_distinct += (uint32_t)(!seen);
        }
        if (fop.flags & RAGEL_SOP_QUOTE) {
            v_quotes++;
        }
        if ((fop.flags & RAGEL_SOP_FAST_LANE) &&
            !(pending | line | block | infix | escape) &&
            (utf8 == 0u || utf8 == 12u) && b < 128u) {
            if (quote == 0u) maybe_line = 0;
        } else {
            if (check_utf8 && utf8 != 12u && (b >= 128u || utf8 != 0u)) {
                utf8 = sp->utf8_trans[(uint32_t)utf8 + (uint32_t)sp->utf8_class[b]];
            }
            int8_t q = fop.paren;
            if (q > 0) {
                uint32_t lv = ++levels[q - 1];
                if (lv > v_depth) v_depth = lv;
            } else if (q < 0 && levels[-q - 1] != 0u) {
                levels[-q - 1]--;
            }
            if (line) {
                if (b == sp->line_end) line = 0;
            } else if (block) {
                if (tail && b == sp->block_close[1]) {
                    block = 0;
                    tail = 0;
                } else {
                    tail = (uint8_t)(b == sp->block_close[0]);
                }
            } else {
                if (infix) {
                    infix = 0;
                    if (fop.flags & RAGEL_SOP_ALPHA) quote = 0;
                }
                if (quote != 0u) {
                    if (escape) {
                        escape = 0;
                    } else if (sp->esc_char != 0u && b == sp->esc_char) {
                        escape = 1;
                    } else if (b == quote) {
                        quote = 0;
                    }
                } else {
                    int entered_comment = 0;
                    if (pending) {
                        pending = 0;
                        if (maybe_line && b == sp->line_open[1]) {
                            line = 1;
                            entered_comment = 1;
                        } else if (sp->has_block_open && last == sp->block_open[0] && b == sp->block_open[1]) {
                            block = 1;
                            entered_comment = 1;
                        }
                    }
                    if (!entered_comment) {
                        maybe_line = (uint8_t)(sp->has_line_open && b == sp->line_open[0] &&
                                               (sp->except_before_line == 0u || last != sp->except_before_line));
                        pending = (uint8_t)(maybe_line || (sp->has_block_open && b == sp->block_open[0]));
                        if (fop.flags & RAGEL_SOP_QUOTE) {
                            quote = b;
                            infix = (uint8_t)(b == sp->infix_char &&
                                              (fops[last].flags & RAGEL_SOP_ALPHA) != 0u &&
                                              ((fops[last].flags & RAGEL_SOP_PREFIX) == 0u ||
                                               (fops[prev].flags & RAGEL_SOP_ALPHA) != 0u));
                        } else if (q > 0) {
                            counts[q - 1]++;
                            v_imbalance++;
                        } else if (q < 0) {
                            if (counts[-q - 1] > 0u) {
                                counts[-q - 1]--;
                                v_imbalance--;
                            } else {
                                v_imbalance++;
                            }
                        }
                    }
                }
            }
        }
        prev = last;
        last = b;
    }

    if (quote != 0u) {
        *out_raw_status |= (PK_ST_INVALID | PK_ST_RECOVERED);
        bounds |= (1u << 23); /* MorphBoundUnparseable */
        (*out_recoveries)++;
    }
    bounds |= (1u << 21); /* MorphBoundEOF */

    if (do_syntax) {
        out->win_best = win_cur;
        out->win_end = (int32_t)n;
        out->win_known = 1u;
    }

    mask4[0] = m0; mask4[1] = m1; mask4[2] = m2; mask4[3] = m3;
    memcpy(out->totals, totals, sizeof(totals));
    out->boundaries = bounds;
    out->atoms = (int32_t)atoms;
    out->count = (int32_t)v_count;
    out->distinct = (int32_t)v_distinct;
    out->trimmed = (int32_t)trimmed;
    out->depth = (int32_t)v_depth;
    out->quotes = (int32_t)v_quotes;
    out->imbalance = (int32_t)v_imbalance;
    out->surf_flags = surf_flags;
    out->utf8_checked = check_utf8;
    out->valid_utf8 = (uint8_t)(check_utf8 && utf8 == 0u);
    out->unclosed = (uint8_t)(quote != 0u);
    out->marked = 0u;
    out->committed = 1u;
}

/* Single-pass terminal evaluator for freq_only && !rp->partitioned && pure-ASCII rollup.
 * For n >= 16, a 16-byte NEON invalid_bm pre-check rejects non-scalars before touching
 * forms, word, or rollup state; valid inputs fuse forms + word + rollup + mask + histogram
 * into one single pass over buf[0..n). */
static RAGEL_NOINLINE int pk_eval_terminal_fast(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    const pk_forms_plan * restrict fp,
    const pk_word_plan * restrict wp,
    const pk_rollup_plan * restrict rp,
    const uint8_t * restrict buf,
    uint32_t n,
    uint8_t defer_sketch,
    pk_scalar_out * restrict out,
    uint64_t * restrict out_m0,
    uint64_t * restrict out_m1
) {
#ifdef PK_HAS_NEON
    if (n >= 16u) {
        static const uint8_t bit_lut_arr[16] = {1,2,4,8,16,32,64,128, 0,0,0,0,0,0,0,0};
        const uint8x16_t bit_lut = vld1q_u8(bit_lut_arr);
        const uint8x16_t mask7 = vdupq_n_u8(7u);
        uint8x16x2_t bm2;
        bm2.val[0] = vld1q_u8(rp->invalid_bm);
        bm2.val[1] = vld1q_u8(rp->invalid_bm + 16);
        uint32_t vi = 0u;
        for (; vi + 16u <= n; vi += 16u) {
            uint8x16_t v = vld1q_u8(buf + vi);
            uint8x16_t hit = vtstq_u8(vqtbl2q_u8(bm2, vshrq_n_u8(v, 3)), vqtbl1q_u8(bit_lut, vandq_u8(v, mask7)));
            if (vmaxvq_u8(hit) != 0u) return 0;
        }
        if (vi < n) {
            uint8x16_t v = vld1q_u8(buf + (n - 16u));
            uint8x16_t hit = vtstq_u8(vqtbl2q_u8(bm2, vshrq_n_u8(v, 3)), vqtbl1q_u8(bit_lut, vandq_u8(v, mask7)));
            if (vmaxvq_u8(hit) != 0u) return 0;
        }
    } else
#endif
    {
        const uint8_t * restrict inv = rp->invalid_bm;
        for (uint32_t vi = 1u; vi + 1u < n; vi++) {
            uint8_t b = buf[vi];
            if (inv[b >> 3] & (uint8_t)(1u << (b & 7u))) return 0;
        }
    }

    uint8_t gen = (uint8_t)(w->roll_gen + 1u);
    if (RAGEL_UNLIKELY(gen == 0u)) {
        memset(w->roll_idx, 0, sizeof(w->roll_idx));
        gen = 1u;
    }
    w->roll_gen = gen;
    const uint16_t tag1 = (uint16_t)(((uint16_t)gen << 8) | 1u);

    const pk_word_sym * restrict wsyms = wp->sym;
    const uint8_t * restrict wout = wp->out;
    const uint16_t * restrict fflat = fp->flat;
    const uint8_t * restrict falpha = fp->alpha;
    const pk_rollup_sym * restrict syms = rp->syms;
    const pk_rollup_edge (* restrict edges)[16] = rp->edges;
    uint16_t * restrict ridx = w->roll_idx;

    uint16_t f_off = fp->start_off;
    uint32_t w_base = 0u, w_prev = 0u;
    uint8_t w_hits = 0u, w_tags = 0u, w_whole = 1u;
    uint8_t w_followed = 0u, w_initial = 0u, w_at = 0u;

    uint64_t m0 = 0u, m1 = 0u;
    uint64_t rep0 = 0u, rep1 = 0u;
    uint64_t r_counts = 0u, r_channels = 0u;
    uint64_t halves0 = 0u, halves1 = 0u;
    uint32_t history = 0u;
    uint32_t rep_packed = 0u; /* bits 0..7=adj, 8..15=lag3, 16..23=lag2 */
    uint8_t prev_cls = 0u, r_tags = 0u;

    for (uint32_t i = 0u; i < n; i++) {
        uint8_t b = buf[i];
        const pk_rollup_sym sym = syms[b];
        uint8_t cls = sym.cls;
        const pk_word_sym ws = wsyms[b];
        if (ws.code != 0u) {
            uint8_t hit = wout[w_base + (uint32_t)ws.code];
            w_hits |= hit;
            w_tags |= ws.tags;
            w_base = w_prev + (uint32_t)ws.s1;
            w_prev = ws.s2;
            if (w_at < 3u) {
                w_at++;
                if (w_at == 3u) w_initial = hit;
            }
        } else {
            w_whole = 0u;
            if (wp->followed_by[b >> 6] & (UINT64_C(1) << (b & 63u))) {
                w_followed |= w_initial;
            }
            w_at = 0u; w_initial = 0u;
            w_base = 0u; w_prev = 0u;
        }
        if (f_off != 0u) {
            f_off = fflat[(uint32_t)f_off + (uint32_t)falpha[b]];
        }
        uint8_t fl = sym.flags;
        uint64_t bit = UINT64_C(1) << (b & 63u);
        uint64_t mhi = (uint64_t)(0u - (uint64_t)(b >> 6));
        m0 |= bit & ~mhi;
        m1 |= bit & mhi;
        const pk_rollup_edge ed = edges[prev_cls & 15u][cls & 15u];
        r_counts += sym.counts + ed.counts;
        r_channels += ed.channels;
        prev_cls = cls;
        r_tags |= sym.tags;
        halves0 |= (uint64_t)(fl & 1u) << i;
        halves1 |= (uint64_t)((fl >> 1) & 1u) << i;
        if (i > 0u) {
            if ((uint8_t)history == b) rep_packed += 1u;
            if (i >= 3u && (uint8_t)(history >> 16) == b) {
                rep_packed += (1u << 8);
            } else if (i >= 2u && (fl & 4u) != 0u && (uint8_t)(history >> 8) == b) {
                rep_packed += (1u << 16);
            }
        }
        history = (history << 8) | (uint32_t)b;
        uint16_t v = ridx[b];
        if (v < tag1) {
            ridx[b] = tag1;
        } else {
            ridx[b] = (uint16_t)(v + 1u);
            rep0 |= bit & ~mhi;
            rep1 |= bit & mhi;
        }
    }

    uint32_t fid = (uint32_t)(((uint64_t)f_off * fp->magic) >> 32);
    uint64_t forms_val = fp->output[fid];

    if (p->scalar_admit.enabled) {
        const pk_scalar_admit *sa = &p->scalar_admit;
        int maybe_admit = (n <= sa->decimal_limit && (forms_val & sa->integer_mask) != 0u) ||
                          (n == 36u && (forms_val & sa->uuid_mask) != 0u) ||
                          ((n == 32u || n == 40u || n == 64u) && (forms_val & sa->digest_mask) != 0u && (forms_val & sa->letters_af_mask) == 0u) ||
                          (n <= sa->ident_limit && (forms_val & sa->dash_mask) == 0u &&
                           (n < sa->carrier_min_len || (forms_val & sa->carrier_mask) == 0u) &&
                           w_whole != 0u && (w_tags & sa->has_letter_tag) != 0u &&
                           (w_hits == 0u || ((forms_val & sa->text_word_mask) != 0u && n < sa->alpha_mask_len && (w_hits & sa->alpha_mask[n]) == 0u)));
        if (!maybe_admit) {
            return 0;
        }
    }

    uint32_t * restrict sk_dst = NULL;
    uint32_t sk_nwords = 0u;
    const uint8_t sk_zero_copy = (uint8_t)(rp->sketch && defer_sketch && n >= 5u && rp->folded_is_ascii_lower);
    if (rp->sketch && defer_sketch && n >= 5u && !sk_zero_copy) {
        sk_nwords = (n + 3u) >> 2;
        if (pk_ensure_sketch_keys_cap(w, sk_nwords)) {
            sk_dst = w->sketch_keys + w->sketch_keys_len;
        }
    }
    if (sk_dst != NULL) {
        if (rp->folded_is_ascii_lower) {
            uint32_t j = 0u;
#ifdef PK_HAS_NEON
            if (n >= 16u) {
                const uint8x16_t vA = vdupq_n_u8('A');
                const uint8x16_t v26 = vdupq_n_u8(26u);
                const uint8x16_t v32 = vdupq_n_u8(32u);
                for (; j + 16u <= n; j += 16u) {
                    uint8x16_t v = vld1q_u8(buf + j);
                    uint8x16_t up = vcltq_u8(vsubq_u8(v, vA), v26);
                    uint8x16_t f = vorrq_u8(v, vandq_u8(up, v32));
                    vst1q_u32(sk_dst + (j >> 2), vreinterpretq_u32_u8(vrev32q_u8(f)));
                }
            }
#endif
            for (; j + 4u <= n; j += 4u) {
                uint8_t b0 = buf[j], b1 = buf[j + 1u], b2 = buf[j + 2u], b3 = buf[j + 3u];
                if ((uint8_t)(b0 - 'A') < 26u) b0 |= 32u;
                if ((uint8_t)(b1 - 'A') < 26u) b1 |= 32u;
                if ((uint8_t)(b2 - 'A') < 26u) b2 |= 32u;
                if ((uint8_t)(b3 - 'A') < 26u) b3 |= 32u;
                sk_dst[j >> 2] = ((uint32_t)b0 << 24) | ((uint32_t)b1 << 16) | ((uint32_t)b2 << 8) | (uint32_t)b3;
            }
            if (j < n) {
                uint32_t kw = 0u;
                for (; j < n; j++) {
                    uint8_t b = buf[j];
                    if ((uint8_t)(b - 'A') < 26u) b |= 32u;
                    kw = (kw << 8) | (uint32_t)b;
                }
                sk_dst[n >> 2] = kw;
            }
        } else {
            uint32_t kw = 0u;
            for (uint32_t j = 0u; j < n; j++) {
                kw = (kw << 8) | (uint32_t)syms[buf[j]].folded;
                if ((j & 3u) == 3u) sk_dst[j >> 2] = kw;
            }
            if ((n & 3u) != 0u) sk_dst[n >> 2] = kw;
        }
    }

    out->width = (int32_t)n;
    out->forms = forms_val;
    out->run_hits = w_hits;
    out->followed_hits = w_followed;
    if (w_whole) {
        out->word_tags = w_tags;
        out->word_hits = w_hits;
        out->word_whole = 1u;
    } else {
        out->word_tags = 0u;
        out->word_hits = 0u;
        out->word_whole = 0u;
    }
    out->counts = r_counts;
    out->channels = r_channels;
    out->adjacent = (uint8_t)rep_packed;
    out->lag3 = (uint8_t)(rep_packed >> 8);
    out->lag2_only = (uint8_t)(rep_packed >> 16);
    out->tags = r_tags;
    out->complete = 1u;
    out->entropy_known = 1u;
    out->spread = 0.0;
    out->sketch_deferred = 0u;
    out->sketch_key_off = 0u;
    out->sketch_key_len = 0u;

    uint64_t head_mask = (n / 2u >= 64u) ? ~UINT64_C(0) : ((UINT64_C(1) << (n / 2u)) - 1u);
    out->split_head[0] = (uint8_t)__builtin_popcountll(halves0 & head_mask);
    out->split_total[0] = (uint8_t)__builtin_popcountll(halves0);
    out->split_head[1] = (uint8_t)__builtin_popcountll(halves1 & head_mask);
    out->split_total[1] = (uint8_t)__builtin_popcountll(halves1);
    out->partitioned = 0u;

    double sum = 0.0;
    while (rep0) {
        int k = __builtin_ctzll(rep0);
        sum += p->weight_tab[(uint8_t)ridx[k]];
        rep0 &= rep0 - 1u;
    }
    while (rep1) {
        int k = 64 + __builtin_ctzll(rep1);
        sum += p->weight_tab[(uint8_t)ridx[k]];
        rep1 &= rep1 - 1u;
    }
    double ent = p->log2_tab[n] - sum / (double)n;
    out->entropy = (ent > 0.0) ? ent : 0.0;

    if (sk_zero_copy) {
        out->sketch_deferred = 2u;
        out->sketch_key_off = 0u;
        out->sketch_key_len = 0u;
    } else if (sk_dst != NULL) {
        out->sketch_deferred = 1u;
        out->sketch_key_off = w->sketch_keys_len;
        out->sketch_key_len = (uint16_t)sk_nwords;
    } else if (rp->sketch) {
        int16_t sketch[12] = {0};
        if (n < 3u) {
            uint64_t h = UINT64_C(0x9e3779b97f4a7c15);
            if (n == 2u) {
                h = (h ^ (uint64_t)rp->sym_folded[buf[0]]) * UINT64_C(0xbf58476d1ce4e5b9);
            }
            h = (h ^ (uint64_t)rp->sym_folded[buf[n - 1u]]) * UINT64_C(0xbf58476d1ce4e5b9);
            sketch[h % 12u] = (int16_t)(4 - (int16_t)((h >> 4) & 1u) * 8);
        } else {
            const uint8_t * restrict sf = rp->sym_folded;
            uint32_t gram = ((uint32_t)sf[buf[0]] << 8) | (uint32_t)sf[buf[1]];
            uint32_t g3 = (gram << 8) | (uint32_t)sf[buf[2]];
            gram = g3 & 0xffffffu;
            {
                uint64_t h = pk_sketch_hash3((uint64_t)gram);
                sketch[h % 12u] += (int16_t)(4 - (int16_t)((h >> 5) & 1u) * 8);
            }
            for (uint32_t i = 3u; i < n; i++) {
                uint32_t g = (gram << 8) | (uint32_t)sf[buf[i]];
                gram = g & 0xffffffu;
                uint64_t h4 = pk_sketch_hash4((uint64_t)g);
                sketch[h4 % 12u] += (int16_t)(3 - (int16_t)((h4 >> 6) & 1u) * 6);
                uint64_t h3 = pk_sketch_hash3((uint64_t)gram);
                sketch[h3 % 12u] += (int16_t)(4 - (int16_t)((h3 >> 5) & 1u) * 8);
            }
        }
        memcpy(out->sketch, sketch, sizeof(sketch));
    } else {
        memset(out->sketch, 0, sizeof(out->sketch));
    }
    if (out_m0) *out_m0 = m0;
    if (out_m1) *out_m1 = m1;
    return 1;
}

/* Evaluates compact terminal (Forms + Word + Rollup) for n <= rp->limit (<= 64).
 * When out_m0/out_m1 are non-NULL, also records the ASCII byte mask[0..1].
 * Returns 1 if Rollup.Complete (or valid terminal) produced; 0 if retired/dead/rejected. */
static int pk_eval_terminal(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    const pk_forms_plan * restrict fp,
    const pk_word_plan * restrict wp,
    const pk_rollup_plan * restrict rp,
    uint8_t retire_dead,
    const uint8_t * restrict buf,
    uint32_t n,
    uint8_t defer_sketch,
    pk_scalar_out * restrict out,
    uint64_t * restrict out_m0,
    uint64_t * restrict out_m1
) {
    (void)retire_dead;
    if (n == 0u || n > rp->limit) {
        return 0;
    }

    /* O(1) 3-byte spot check (start/mid/end) rejects 95%+ of non-scalars in ~1ns with zero extra pass. */
    if (rp->sym_class[buf[0]] == 0u || rp->sym_class[buf[n - 1u]] == 0u || rp->sym_class[buf[n >> 1]] == 0u) {
        return 0;
    }

    if (rp->counts[n] == 0u && !rp->partitioned && (rp->valid_mask[2] | rp->valid_mask[3]) == 0u) {
        return pk_eval_terminal_fast(p, w, fp, wp, rp, buf, n, defer_sketch, out, out_m0, out_m1);
    }
    out->sketch_deferred = 0u;
    out->sketch_key_off = 0u;
    out->sketch_key_len = 0u;

    /* Advance rollup generation tag. */
    uint8_t gen = (uint8_t)(w->roll_gen + 1u);
    if (gen == 0u) {
        memset(w->roll_idx, 0, sizeof(w->roll_idx));
        gen = 1u;
    }
    w->roll_gen = gen;
    const uint16_t tag = (uint16_t)((uint16_t)gen << 8);
    const int freq_only = (rp->counts[n] == 0u);
    const pk_word_sym * restrict wsyms = wp->sym;
    uint16_t * restrict ridx = w->roll_idx;

    uint64_t m0 = 0u, m1 = 0u;
    uint64_t r_counts = 0, r_channels = 0;
    uint64_t halves0 = 0, halves1 = 0;
    uint64_t groups[6] = {0, 0, 0, 0, 0, 0};
    uint64_t repeated[4] = {0, 0, 0, 0};
    uint32_t history = 0;
    uint8_t prev_cls = 0, used_pos = 0;
    uint8_t adj = 0, lag3 = 0, lag2 = 0, r_tags = 0;

    uint16_t f_off = fp->start_off;
    uint32_t w_base = 0, w_prev = 0;
    uint8_t w_hits = 0, w_tags = 0, w_whole = 1u;
    uint8_t w_followed = 0, w_initial = 0, w_at = 0;

    const int want_mask = (out_m0 != NULL);
    if (freq_only && !rp->partitioned) {
        for (uint32_t i = 0; i < n; i++) {
            uint8_t b = buf[i];
            uint8_t cls = rp->sym_class[b];
            if (cls == 0u) {
                return 0;
            }
            if (want_mask) {
                uint64_t bit = UINT64_C(1) << (b & 63u);
                uint64_t mhi = (uint64_t)(0u - (uint64_t)(b >> 6));
                m0 |= bit & ~mhi;
                m1 |= bit & mhi;
            }
            r_counts += rp->sym_counts[b] + rp->edge_counts[prev_cls & 15u][cls & 15u];
            r_channels += rp->edge_channels[prev_cls & 15u][cls & 15u];
            prev_cls = cls;
            r_tags |= rp->sym_tags[b];
            halves0 |= (uint64_t)rp->sym_split_a[b] << (i & 63u);
            halves1 |= (uint64_t)rp->sym_split_b[b] << (i & 63u);
            if (i > 0u && (uint8_t)history == b) adj++;
            if (i >= 3u && (uint8_t)(history >> 16) == b) {
                lag3++;
            } else if (i >= 2u && rp->sym_alt[b] && (uint8_t)(history >> 8) == b) {
                lag2++;
            }
            history = ((history << 8) | (uint32_t)b) & 0xffffffu;
            uint16_t v = ridx[b];
            if ((v >> 8) != (uint16_t)gen) {
                ridx[b] = (uint16_t)(tag | 1u);
            } else {
                ridx[b] = (uint16_t)(v + 1u);
                repeated[b >> 6] |= UINT64_C(1) << (b & 63u);
            }

            const pk_word_sym ws = wsyms[b];
            if (ws.code != 0u) {
                uint8_t hit = wp->out[w_base + (uint32_t)ws.code];
                w_hits |= hit;
                w_tags |= ws.tags;
                w_base = w_prev + (uint32_t)ws.s1;
                w_prev = ws.s2;
                if (w_at < 3u) {
                    w_at++;
                    if (w_at == 3u) w_initial = hit;
                }
            } else {
                w_whole = 0u;
                if (wp->followed_by[b >> 6] & (UINT64_C(1) << (b & 63u))) {
                    w_followed |= w_initial;
                }
                w_at = 0; w_initial = 0;
                w_base = 0; w_prev = 0;
            }

            if (f_off != 0u) {
                f_off = fp->flat[(uint32_t)f_off + (uint32_t)fp->alpha[b]];
            }
        }
    } else {
        for (uint32_t i = 0; i < n; i++) {
            uint8_t b = buf[i];
            uint8_t cls = rp->sym_class[b];
            if (cls == 0u) {
                return 0;
            }
            if (want_mask) {
                uint64_t bit = UINT64_C(1) << (b & 63u);
                uint64_t mhi = (uint64_t)(0u - (uint64_t)(b >> 6));
                m0 |= bit & ~mhi;
                m1 |= bit & mhi;
            }
            r_counts += rp->sym_counts[b] + rp->edge_counts[prev_cls & 15u][cls & 15u];
            r_channels += rp->edge_channels[prev_cls & 15u][cls & 15u];
            prev_cls = cls;
            r_tags |= rp->sym_tags[b];
            halves0 |= (uint64_t)rp->sym_split_a[b] << (i & 63u);
            halves1 |= (uint64_t)rp->sym_split_b[b] << (i & 63u);
            if (rp->partitioned) {
                groups[rp->sym_group[b]] |= UINT64_C(1) << (i & 63u);
            }
            if (i > 0u && (uint8_t)history == b) adj++;
            if (i >= 3u && (uint8_t)(history >> 16) == b) {
                lag3++;
            } else if (i >= 2u && rp->sym_alt[b] && (uint8_t)(history >> 8) == b) {
                lag2++;
            }
            history = ((history << 8) | (uint32_t)b) & 0xffffffu;
            uint16_t v = ridx[b];
            if (freq_only) {
                if ((v >> 8) != (uint16_t)gen) {
                    ridx[b] = (uint16_t)(tag | 1u);
                } else {
                    ridx[b] = (uint16_t)(v + 1u);
                    repeated[b >> 6] |= UINT64_C(1) << (b & 63u);
                }
            } else {
                if ((v >> 8) != (uint16_t)gen) {
                    ridx[b] = (uint16_t)(tag | (uint16_t)(i + 1u));
                } else if ((v & 0x80u) == 0u) {
                    uint8_t k = used_pos & 31u;
                    used_pos++;
                    w->roll_pos[k] = (UINT64_C(1) << (((uint8_t)v - 1u) & 63u)) | (UINT64_C(1) << (i & 63u));
                    ridx[b] = (uint16_t)(tag | 0x80u | k);
                    repeated[b >> 6] |= UINT64_C(1) << (b & 63u);
                } else {
                    w->roll_pos[v & 31u] |= UINT64_C(1) << (i & 63u);
                }
            }

            const pk_word_sym ws = wsyms[b];
            if (ws.code != 0u) {
                uint8_t hit = wp->out[w_base + (uint32_t)ws.code];
                w_hits |= hit;
                w_tags |= ws.tags;
                w_base = w_prev + (uint32_t)ws.s1;
                w_prev = ws.s2;
                if (w_at < 3u) {
                    w_at++;
                    if (w_at == 3u) w_initial = hit;
                }
            } else {
                w_whole = 0u;
                if (wp->followed_by[b >> 6] & (UINT64_C(1) << (b & 63u))) {
                    w_followed |= w_initial;
                }
                w_at = 0; w_initial = 0;
                w_base = 0; w_prev = 0;
            }

            if (f_off != 0u) {
                f_off = fp->flat[(uint32_t)f_off + (uint32_t)fp->alpha[b]];
            }
        }
    }

    uint32_t fid = (uint32_t)(((uint64_t)f_off * fp->magic) >> 32);
    uint64_t forms_val = fp->output[fid];

    /* Fast rejection before writing output or computing entropy/spread/sketch when
     * scalar_admit proves this terminal cannot be admitted regardless of lexicon words. */
    if (p->scalar_admit.enabled) {
        const pk_scalar_admit *sa = &p->scalar_admit;
        int maybe_admit = (n <= sa->decimal_limit && (forms_val & sa->integer_mask) != 0u) ||
                          (n == 36u && (forms_val & sa->uuid_mask) != 0u) ||
                          ((n == 32u || n == 40u || n == 64u) && (forms_val & sa->digest_mask) != 0u && (forms_val & sa->letters_af_mask) == 0u) ||
                          (n <= sa->ident_limit && (forms_val & sa->dash_mask) == 0u &&
                           (n < sa->carrier_min_len || (forms_val & sa->carrier_mask) == 0u) &&
                           w_whole != 0u && (w_tags & sa->has_letter_tag) != 0u &&
                           (w_hits == 0u || ((forms_val & sa->text_word_mask) != 0u && n < sa->alpha_mask_len && (w_hits & sa->alpha_mask[n]) == 0u)));
        if (!maybe_admit) {
            return 0;
        }
    }

    out->width = (int32_t)n;
    out->forms = forms_val;
    out->run_hits = w_hits;
    out->followed_hits = w_followed;
    if (w_whole) {
        out->word_tags = w_tags;
        out->word_hits = w_hits;
        out->word_whole = 1u;
    } else {
        out->word_tags = 0u;
        out->word_hits = 0u;
        out->word_whole = 0u;
    }
    out->counts = r_counts;
    out->channels = r_channels;
    out->adjacent = adj;
    out->lag3 = lag3;
    out->lag2_only = lag2;
    out->tags = r_tags;
    out->complete = 1u;
    out->entropy_known = 1u;
    out->spread = 0.0;

    uint64_t head_mask = (n / 2u >= 64u) ? ~UINT64_C(0) : ((UINT64_C(1) << (n / 2u)) - 1u);
    out->split_head[0] = (uint8_t)__builtin_popcountll(halves0 & head_mask);
    out->split_total[0] = (uint8_t)__builtin_popcountll(halves0);
    out->split_head[1] = (uint8_t)__builtin_popcountll(halves1 & head_mask);
    out->split_total[1] = (uint8_t)__builtin_popcountll(halves1);
    if (rp->partitioned) {
        out->partitioned = 1u;
        for (int g = 0; g < 6; g++) {
            out->group_head[g] = (uint8_t)__builtin_popcountll(groups[g] & head_mask);
            out->group_total[g] = (uint8_t)__builtin_popcountll(groups[g]);
        }
    } else {
        out->partitioned = 0u;
        memset(out->group_head, 0, sizeof(out->group_head));
        memset(out->group_total, 0, sizeof(out->group_total));
    }

    double sum = 0.0;
    for (int j = 0; j < 4; j++) {
        uint64_t m = repeated[j];
        while (m) {
            int k = j * 64 + __builtin_ctzll(m);
            uint32_t cnt = (uint8_t)w->roll_idx[k];
            if (!freq_only) {
                cnt = (uint32_t)__builtin_popcountll(w->roll_pos[cnt & 31u]);
            }
            sum += p->weight_tab[cnt];
            m &= m - 1u;
        }
    }
    double ent = p->log2_tab[n] - sum / (double)n;
    out->entropy = (ent > 0.0) ? ent : 0.0;

    uint8_t wcnt = rp->counts[n];
    if (wcnt != 0u && used_pos != 0u) {
        uint8_t scores[64];
        double low = 8.0, high = 0.0;
        for (uint8_t wi = 0; wi < wcnt; wi++) {
            uint64_t wmask = rp->windows[wi];
            uint64_t live = 0;
            for (uint8_t pi = 0; pi < used_pos; pi++) {
                uint64_t m = w->roll_pos[pi] & wmask;
                if (m & (m - 1u)) {
                    int pos0 = __builtin_ctzll(m) & 63;
                    scores[pos0] = (uint8_t)__builtin_popcountll(m);
                    live |= m & (0u - m);
                }
            }
            double wsum = 0.0;
            while (live) {
                int pos0 = __builtin_ctzll(live) & 63;
                wsum += p->weight_tab[scores[pos0]];
                live &= live - 1u;
            }
            double wh = p->log2_tab[rp->window] - wsum * rp->inv_window;
            if (wh < 0.0) wh = 0.0;
            if (wh < low) low = wh;
            if (wh > high) high = wh;
        }
        out->spread = high - low;
    }

    if (rp->sketch) {
        int16_t sketch[12] = {0};
        if (n < 3u) {
            uint64_t h = UINT64_C(0x9e3779b97f4a7c15);
            if (n == 2u) {
                h = (h ^ (uint64_t)rp->sym_folded[buf[0]]) * UINT64_C(0xbf58476d1ce4e5b9);
            }
            h = (h ^ (uint64_t)rp->sym_folded[buf[n - 1u]]) * UINT64_C(0xbf58476d1ce4e5b9);
            sketch[h % 12u] = (int16_t)(4 - (int16_t)((h >> 4) & 1u) * 8);
        } else {
            const uint8_t * restrict sf = rp->sym_folded;
            uint32_t gram = ((uint32_t)sf[buf[0]] << 8) | (uint32_t)sf[buf[1]];
            uint32_t g3 = (gram << 8) | (uint32_t)sf[buf[2]];
            gram = g3 & 0xffffffu;
            {
                uint64_t h = pk_sketch_hash3((uint64_t)gram);
                sketch[h % 12u] += (int16_t)(4 - (int16_t)((h >> 5) & 1u) * 8);
            }
            for (uint32_t i = 3u; i < n; i++) {
                uint32_t g = (gram << 8) | (uint32_t)sf[buf[i]];
                gram = g & 0xffffffu;
                uint64_t h4 = pk_sketch_hash4((uint64_t)g);
                sketch[h4 % 12u] += (int16_t)(3 - (int16_t)((h4 >> 6) & 1u) * 6);
                uint64_t h3 = pk_sketch_hash3((uint64_t)gram);
                sketch[h3 % 12u] += (int16_t)(4 - (int16_t)((h3 >> 5) & 1u) * 8);
            }
        }
        memcpy(out->sketch, sketch, sizeof(sketch));
    } else {
        memset(out->sketch, 0, sizeof(out->sketch));
    }
    if (out_m0) *out_m0 = m0;
    if (out_m1) *out_m1 = m1;
    return 1;
}

/* List deduplication matching Go ListNames.observe. */
static void pk_list_observe_name(
    pk_worker * restrict w,
    const uint8_t * restrict key,
    uint32_t klen,
    uint32_t hash,
    uint32_t max_names,
    int * restrict out_dup,
    int * restrict out_dup_unk
) {
    if (klen > max_names - w->list_space_used) {
        /* Still check if already stored (matching Go flowRuntime.candidates). */
        for (uint32_t i = 0; i < PK_MAX_LIST_SLOTS; i++) {
            uint32_t slot = (hash + i) & (PK_MAX_LIST_SLOTS - 1u);
            if ((w->list_used_mask & (UINT64_C(1) << slot)) == 0u) {
                *out_dup = 0;
                *out_dup_unk = 1;
                return;
            }
            if (w->list_hashes[slot] == hash && w->list_lens[slot] == klen &&
                memcmp(w->list_space + w->list_offs[slot], key, klen) == 0) {
                *out_dup = 1;
                *out_dup_unk = 0;
                return;
            }
        }
        *out_dup = 0;
        *out_dup_unk = 1;
        return;
    }
    for (uint32_t i = 0; i < PK_MAX_LIST_SLOTS; i++) {
        uint32_t slot = (hash + i) & (PK_MAX_LIST_SLOTS - 1u);
        if ((w->list_used_mask & (UINT64_C(1) << slot)) == 0u) {
            uint32_t off = w->list_space_used;
            memcpy(w->list_space + off, key, klen);
            w->list_space_used = off + klen;
            w->list_used_mask |= UINT64_C(1) << slot;
            w->list_hashes[slot] = hash;
            w->list_offs[slot] = (uint16_t)off;
            w->list_lens[slot] = (uint16_t)klen;
            *out_dup = 0;
            *out_dup_unk = 0;
            return;
        }
        if (w->list_hashes[slot] == hash && w->list_lens[slot] == klen &&
            memcmp(w->list_space + w->list_offs[slot], key, klen) == 0) {
            *out_dup = 1;
            *out_dup_unk = 0;
            return;
        }
    }
    *out_dup = 0;
    *out_dup_unk = 1;
}

/* Nesting frame matching Go machineStack. */
typedef struct {
    uint16_t key_role;
    uint16_t after;
    uint32_t key_ord;
    int32_t  key_start;
    int32_t  key_end;
    int32_t  id;
    uint8_t  tag;
} pk_nest_frame;

/* Per-packet active transducer state. */
typedef struct {
    const pk_plan *p;
    pk_worker     *w;
    const uint8_t *src;
    int32_t        len;

    uint16_t state;
    uint16_t after;
    uint16_t resume;
    uint64_t flags;
    uint64_t last_cls;
    uint8_t  status;
    uint8_t  done;
    uint8_t  counted;
    uint8_t  have_number;
    uint8_t  bad_number;
    int32_t  pos;
    int32_t  remaining;
    int32_t  number;
    int32_t  dropped;
    int32_t  recoveries;
    uint64_t raw_bytes;
    uint32_t fields_count;
    uint32_t derived_used;

    /* Active field state. */
    uint8_t  active;
    uint16_t cur_role;
    int32_t  cur_start;
    int32_t  cur_end;
    uint8_t  cur_status;
    uint8_t  pad_runs;
    uint8_t  pad_last;

    /* Flow runtime linked/property/list state. */
    uint32_t      group_parent;
    int32_t       group_start;
    uint16_t      group_role;
    uint16_t      expect_role;
    uint16_t      owner_role;
    pk_prop_field cur_prop;
    pk_prop_field outer_prop;
    int           cur_prop_valid;

    /* Active list pair state (when group_role has PK_RF_LIST_KEY). */
    uint8_t  list_active;
    uint8_t  list_separated;
    uint8_t  list_first;
    uint8_t  list_name_match;
    uint8_t  list_bad_name;
    uint8_t  list_dup;
    uint8_t  list_dup_unk;
    uint8_t  ledger_overflow;
    uint8_t  list_val_indexed;
    int32_t  list_equal;
    int32_t  list_end;
    uint32_t list_name_shape;

    /* Dynamic delimiter cursor scalar state (arrays live in pk_worker). */
    int32_t  delim_n;
    int32_t  delim_held;
    int32_t  delim_matched;
    int32_t  delim_suffix;
    int32_t  delim_leading_at;
    int32_t  delim_start;
    uint16_t delim_role;
    uint8_t  delim_sealed;
    uint8_t  delim_bad;
    uint8_t  delim_miss;
    uint8_t  delim_leading;
    uint8_t  delim_started;

    /* Fallback indicator & caller mode. */
    uint8_t  fast_sink;
    uint8_t  fallback;
    int32_t  fallback_reason;

    /* Nesting stack (kept last so packet init memset skips the 1.5 KiB array). */
    int32_t       nest_serial;
    uint8_t       nest_depth;
    pk_nest_frame nest[PK_MAX_NESTING];
} pk_ctx;

static inline void pk_fallback(pk_ctx *c, int32_t reason) {
    c->fallback = 1u;
    c->fallback_reason = reason;
    c->done = 1u;
}

static inline int pk_unhex(uint8_t b) {
    if (b >= '0' && b <= '9') return (int)(b - '0');
    if (b >= 'a' && b <= 'f') return (int)(b - 'a' + 10);
    if (b >= 'A' && b <= 'F') return (int)(b - 'A' + 10);
    return -1;
}

/* Decodes valid PercentView / FormView bytes into dst[0..].
 * Returns decoded length >= 0 on clean decode, or -1 if any invalid/truncated
 * escape occurs (caller falls back that single field to Go stream). */
static int32_t pk_decode_percent_form(uint8_t view, const uint8_t * restrict src, uint32_t n, uint8_t * restrict dst) {
    uint32_t out = 0u;
    const int is_form = (view == PK_VIEW_FORM);
    for (uint32_t i = 0u; i < n; ) {
        uint8_t b = src[i];
        if (b == '%') {
            if (i + 2u >= n) return -1;
            int h1 = pk_unhex(src[i + 1u]);
            int h2 = pk_unhex(src[i + 2u]);
            if ((h1 | h2) < 0) return -1;
            dst[out++] = (uint8_t)((h1 << 4) | h2);
            i += 3u;
        } else if (is_form && b == '+') {
            dst[out++] = ' ';
            i++;
        } else {
            dst[out++] = b;
            i++;
        }
    }
    return (int32_t)out;
}

/* Decodes valid escaped-string view bytes (with strict UTF-8 validation and
 * backslash/unicode escape decoding) into dst[0..]. Sets *out_saw_escape = 1
 * iff any escape sequence was decoded; sets 0 if bytes are pure valid UTF-8.
 * Returns decoded length >= 0 on clean decode, or -1 on invalid escape/UTF-8/ctrl/quote. */
static int32_t pk_decode_escaped_view(
    const uint8_t * restrict src,
    uint32_t n,
    uint8_t * restrict dst,
    int * restrict out_saw_escape
) {
    uint32_t out = 0u;
    int saw_esc = 0;
    for (uint32_t i = 0u; i < n; ) {
        uint8_t b = src[i];
        if (b >= 0x20u && b < 0x80u && b != '\\' && b != '"') {
            dst[out++] = b;
            i++;
            continue;
        }
        if (b < 0x20u || b == '"') {
            return -1;
        }
        if (b == '\\') {
            if (i + 1u >= n) return -1;
            saw_esc = 1;
            uint8_t c = src[i + 1u];
            switch (c) {
            case '"': case '\\': case '/': dst[out++] = c; i += 2u; continue;
            case 'b': dst[out++] = '\b'; i += 2u; continue;
            case 'f': dst[out++] = '\f'; i += 2u; continue;
            case 'n': dst[out++] = '\n'; i += 2u; continue;
            case 'r': dst[out++] = '\r'; i += 2u; continue;
            case 't': dst[out++] = '\t'; i += 2u; continue;
            case 'u': {
                if (i + 5u >= n) return -1;
                int h0 = pk_unhex(src[i + 2u]), h1 = pk_unhex(src[i + 3u]);
                int h2 = pk_unhex(src[i + 4u]), h3 = pk_unhex(src[i + 5u]);
                if ((h0 | h1 | h2 | h3) < 0) return -1;
                uint32_t cp = ((uint32_t)h0 << 12) | ((uint32_t)h1 << 8) | ((uint32_t)h2 << 4) | (uint32_t)h3;
                i += 6u;
                if (cp >= 0xdc00u && cp <= 0xdfffu) return -1;
                if (cp >= 0xd800u && cp <= 0xdbffu) {
                    if (i + 5u >= n || src[i] != '\\' || src[i + 1u] != 'u') return -1;
                    int l0 = pk_unhex(src[i + 2u]), l1 = pk_unhex(src[i + 3u]);
                    int l2 = pk_unhex(src[i + 4u]), l3 = pk_unhex(src[i + 5u]);
                    if ((l0 | l1 | l2 | l3) < 0) return -1;
                    uint32_t lo = ((uint32_t)l0 << 12) | ((uint32_t)l1 << 8) | ((uint32_t)l2 << 4) | (uint32_t)l3;
                    if (lo < 0xdc00u || lo > 0xdfffu) return -1;
                    cp = 0x10000u + (((cp - 0xd800u) << 10) | (lo - 0xdc00u));
                    i += 6u;
                }
                if (cp < 0x80u) {
                    dst[out++] = (uint8_t)cp;
                } else if (cp < 0x800u) {
                    dst[out++] = (uint8_t)(0xc0u | (cp >> 6));
                    dst[out++] = (uint8_t)(0x80u | (cp & 0x3fu));
                } else if (cp < 0x10000u) {
                    dst[out++] = (uint8_t)(0xe0u | (cp >> 12));
                    dst[out++] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu));
                    dst[out++] = (uint8_t)(0x80u | (cp & 0x3fu));
                } else {
                    dst[out++] = (uint8_t)(0xf0u | (cp >> 18));
                    dst[out++] = (uint8_t)(0x80u | ((cp >> 12) & 0x3fu));
                    dst[out++] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu));
                    dst[out++] = (uint8_t)(0x80u | (cp & 0x3fu));
                }
                continue;
            }
            default:
                return -1;
            }
        }
        /* Strict UTF-8 validation matching decoder rawUTF. */
        if (b < 0xc2u) return -1;
        if (b < 0xe0u) {
            if (i + 1u >= n || src[i + 1u] < 0x80u || src[i + 1u] > 0xbfu) return -1;
            dst[out++] = b;
            dst[out++] = src[i + 1u];
            i += 2u;
        } else if (b < 0xf0u) {
            uint8_t lo = (b == 0xe0u) ? 0xa0u : 0x80u;
            uint8_t hi = (b == 0xedu) ? 0x9fu : 0xbfu;
            if (i + 2u >= n || src[i + 1u] < lo || src[i + 1u] > hi ||
                src[i + 2u] < 0x80u || src[i + 2u] > 0xbfu) return -1;
            dst[out++] = b;
            dst[out++] = src[i + 1u];
            dst[out++] = src[i + 2u];
            i += 3u;
        } else if (b < 0xf5u) {
            uint8_t lo = (b == 0xf0u) ? 0x90u : 0x80u;
            uint8_t hi = (b == 0xf4u) ? 0x8fu : 0xbfu;
            if (i + 3u >= n || src[i + 1u] < lo || src[i + 1u] > hi ||
                src[i + 2u] < 0x80u || src[i + 2u] > 0xbfu ||
                src[i + 3u] < 0x80u || src[i + 3u] > 0xbfu) return -1;
            dst[out++] = b;
            dst[out++] = src[i + 1u];
            dst[out++] = src[i + 2u];
            dst[out++] = src[i + 3u];
            i += 4u;
        } else {
            return -1;
        }
    }
    *out_saw_escape = saw_esc;
    return (int32_t)out;
}

/* Fast O(n / keep) stride check for any non-skipped byte run > keep. */
static int pk_has_long_run(const uint8_t * restrict buf, uint32_t n, uint32_t keep, const uint8_t * restrict skip) {
    uint32_t t = keep + 1u;
    if (n < t || keep == 0u) return 0;
    uint32_t pos = t - 1u;
    while (pos < n) {
        uint8_t b = buf[pos];
        if (b != buf[pos - 1u]) {
            if (pos + 1u >= n || buf[pos + 1u] != b) {
                pos += t;
                continue;
            }
        }
        uint32_t r = pos + 1u;
        while (r < n && buf[r] == b) r++;
        if (!skip[b]) {
            int32_t l = (int32_t)pos - 1;
            while (l >= 0 && buf[l] == b) l--;
            if (r - (uint32_t)(l + 1) >= t) return 1;
        }
        pos = r + t - 1u;
    }
    return 0;
}

/* Exact overflowOnly expression depth check matching Go exprCursor + surface masking.
 * Returns 1 iff the expression stack actually reaches expr_limit (or tables are unavailable). */
static int pk_expr_may_overflow(
    const pk_plan * restrict p,
    const pk_role_spec * restrict rs,
    const uint64_t * restrict mask4,
    const uint8_t * restrict buf,
    uint32_t n
) {
    const uint32_t limit = rs->expr_limit;
    if (n < limit || limit == 0u) return 0;
    if (limit > 16u || rs->expr_idx < 0 || rs->surf_idx < 0) return 1;
    const pk_expr_plan *ep = &p->exprs[rs->expr_idx];
    if (ep->two_op_len == 255u) return 1;
    const ragel_c_surface_plan *sp = p->surfaces[rs->surf_idx];
    const ragel_c_surface_fast *fops = sp->fops;

    /* Fast O(n) segmented upper-bound proof before entering exact precedence parser:
     * When no actual 2-byte comment opener exists in buf, hard boundary bytes (fast_cls==2)
     * outside quotes unconditionally reset stack depth to 0. If no single unbroken
     * segment contains >= budget stack-growing triggers, overflow is impossible. */
    if (mask4 != NULL) {
        const uint64_t m0 = mask4[0], m1 = mask4[1];
        int has_cmt = 0;
        if (sp->has_line_open &&
            (((sp->line_open[0] < 64u ? (m0 >> sp->line_open[0]) : (m1 >> (sp->line_open[0] - 64u))) & 1u) != 0u) &&
            (((sp->line_open[1] < 64u ? (m0 >> sp->line_open[1]) : (m1 >> (sp->line_open[1] - 64u))) & 1u) != 0u)) {
            has_cmt = pk_has_line_open(buf, n, sp->line_open[0], sp->line_open[1], sp->except_before_line);
        }
        if (!has_cmt && sp->has_block_open &&
            (((sp->block_open[0] < 64u ? (m0 >> sp->block_open[0]) : (m1 >> (sp->block_open[0] - 64u))) & 1u) != 0u) &&
            (((sp->block_open[1] < 64u ? (m0 >> sp->block_open[1]) : (m1 >> (sp->block_open[1] - 64u))) & 1u) != 0u)) {
            has_cmt = pk_has_2byte_seq(buf, n, sp->block_open[0], sp->block_open[1]);
        }
        if (!has_cmt) {
            const uint32_t budget = (limit > rs->expr_max_prec) ? (limit - rs->expr_max_prec) : 1u;
            const uint8_t * restrict fcls = ep->fast_cls;
            int has_q = (((m0 & p->surf_qc_mask[rs->surf_idx][0]) | (m1 & p->surf_qc_mask[rs->surf_idx][1])) != 0u);
            if (!has_q) {
                uint32_t seg = 0u;
                uint32_t i = 0u;
#ifdef PK_HAS_NEON
                if (n >= 16u) {
                    static const uint8_t bit_lut_e[16] = {1,2,4,8,16,32,64,128, 0,0,0,0,0,0,0,0};
                    const uint8x16_t bit_lut = vld1q_u8(bit_lut_e);
                    const uint8x16_t mask7 = vdupq_n_u8(7u);
                    uint8x16x2_t nz_bm;
                    nz_bm.val[0] = vld1q_u8(ep->fast_nz_bm);
                    nz_bm.val[1] = vld1q_u8(ep->fast_nz_bm + 16);
                    for (; i + 16u <= n; i += 16u) {
                        uint8x16_t v = vld1q_u8(buf + i);
                        uint8x16_t row = vqtbl2q_u8(nz_bm, vshrq_n_u8(v, 3));
                        uint8x16_t bit = vqtbl1q_u8(bit_lut, vandq_u8(v, mask7));
                        uint8x16_t hit = vtstq_u8(row, bit);
                        uint64_t hm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)), 0);
                        while (hm != 0u) {
                            uint32_t k = (uint32_t)(__builtin_ctzll(hm) >> 2);
                            uint32_t pos = i + k;
                            uint8_t c = fcls[buf[pos]];
                            if (c == 2u) {
                                seg = 0u;
                            } else if (c == 4u && pos > 0u && buf[pos - 1u] < 128u &&
                                       ((ep->fast_id_ok[buf[pos - 1u] >> 6] >> (buf[pos - 1u] & 63u)) & 1u) != 0u) {
                                /* Preceded by identifier/numeric byte: infix left-assoc or exponent sign. */
                            } else {
                                seg += (c == 5u) ? (1u + (uint32_t)rs->expr_max_prec) : 1u;
                                if (seg >= budget) goto exact_parse;
                            }
                            hm &= ~(UINT64_C(0xf) << (k * 4u));
                        }
                    }
                }
#endif
                for (; i < n; i++) {
                    uint8_t c = fcls[buf[i]];
                    if (c == 0u) continue;
                    if (c == 2u) { seg = 0u; continue; }
                    if (c == 4u && i > 0u && buf[i - 1u] < 128u &&
                        ((ep->fast_id_ok[buf[i - 1u] >> 6] >> (buf[i - 1u] & 63u)) & 1u) != 0u) {
                        continue;
                    }
                    seg += (c == 5u) ? (1u + (uint32_t)rs->expr_max_prec) : 1u;
                    if (seg >= budget) goto exact_parse;
                }
                return 0;
            } else {
                /* Quotes present without comments: NEON-skip both non-trigger spans and quoted spans. */
                uint32_t seg = 0u;
                const uint8_t esc = sp->esc_char;
                const uint8_t inf = sp->infix_char;
#ifdef PK_HAS_NEON
                static const uint8_t bit_lut_q[16] = {1,2,4,8,16,32,64,128, 0,0,0,0,0,0,0,0};
                const uint8x16_t bit_lut = vld1q_u8(bit_lut_q);
                const uint8x16_t mask7 = vdupq_n_u8(7u);
                uint8x16x2_t nz_bm;
                nz_bm.val[0] = vld1q_u8(ep->fast_nz_bm);
                nz_bm.val[1] = vld1q_u8(ep->fast_nz_bm + 16);
#endif
                for (uint32_t i = 0u; i < n; i++) {
#ifdef PK_HAS_NEON
                    while (i + 16u <= n) {
                        uint8x16_t v = vld1q_u8(buf + i);
                        uint8x16_t row = vqtbl2q_u8(nz_bm, vshrq_n_u8(v, 3));
                        uint8x16_t bit = vqtbl1q_u8(bit_lut, vandq_u8(v, mask7));
                        uint8x16_t hit = vtstq_u8(row, bit);
                        uint64_t hm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)), 0);
                        if (hm == 0u) { i += 16u; continue; }
                        i += (uint32_t)(__builtin_ctzll(hm) >> 2);
                        break;
                    }
                    if (i >= n) break;
#endif
                    uint8_t b = buf[i];
                    uint8_t c = fcls[b];
                    if (c == 0u) continue;
                    if (c == 2u) { seg = 0u; continue; }
                    if (c == 4u) {
                        if (i > 0u && buf[i - 1u] < 128u &&
                            ((ep->fast_id_ok[buf[i - 1u] >> 6] >> (buf[i - 1u] & 63u)) & 1u) != 0u) {
                            continue;
                        }
                        if (++seg >= budget) goto exact_parse;
                        continue;
                    }
                    if (c == 1u || c == 5u) {
                        seg += (c == 5u) ? (1u + (uint32_t)rs->expr_max_prec) : 1u;
                        if (seg >= budget) goto exact_parse;
                        continue;
                    }
                    /* c == 3u: quote opener. Defer apostrophe-infix edge case to exact_parse. */
                    if (b == inf && i > 0u && (fops[buf[i - 1u]].flags & RAGEL_SOP_ALPHA) != 0u) {
                        goto exact_parse;
                    }
                    uint8_t q = b;
                    i++;
#ifdef PK_HAS_NEON
                    const uint8x16_t vq = vdupq_n_u8(q);
                    const uint8x16_t ve = vdupq_n_u8(esc);
#endif
                    while (i < n) {
#ifdef PK_HAS_NEON
                        if (i + 16u <= n) {
                            uint8x16_t v = vld1q_u8(buf + i);
                            uint8x16_t bad = vceqq_u8(v, vq);
                            if (esc != 0u) bad = vorrq_u8(bad, vceqq_u8(v, ve));
                            if (vmaxvq_u8(bad) == 0u) { i += 16u; continue; }
                            uint64_t bm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(bad), 4)), 0);
                            i += (uint32_t)(__builtin_ctzll(bm) >> 2);
                        }
#endif
                        uint8_t qb = buf[i];
                        if (esc != 0u && qb == esc) {
                            i += 2u;
                            continue;
                        }
                        if (qb == q) break;
                        i++;
                    }
                }
                return 0;
            }
        }
    }

exact_parse:;
    const uint8_t open_ch = rs->expr_open;
    const uint8_t close_ch = ep->close_ch;
    const uint8_t arg_ch = ep->arg_ch;
    const uint8_t gaps = ep->gaps;
    const uint32_t call_gap = (uint32_t)ep->call_gap_max;

    uint8_t st_pow[16];
    uint8_t st_flags[16]; /* bit0: group, bit1: call, bit2: member */
    uint32_t top = 0u;
    uint8_t val_kind = 0u; /* 0: none, 1: ident, 2: other */
    uint8_t pending = 0u, sym = 0u;
    uint8_t in_quote_op = 0u;
    uint8_t have_ident = 0u, cand_valid = 0u;
    uint32_t cand_end = 0u;

    uint8_t num_active = 0u, num_point = 0u, num_hex = 0u, num_exp = 0u;
    uint8_t num_sign = 0u, num_exp_digits = 0u, num_val0 = 0u;
    uint32_t num_digits = 0u;

    uint8_t quote = 0u, escape = 0u, line = 0u, block = 0u;
    uint8_t pending_cmt = 0u, maybe_line = 0u, tail = 0u, infix = 0u;
    uint8_t last = 0u, prev = 0u;

#define PK_EXPR_RESET() do { \
    top = 0u; val_kind = 0u; pending = 0u; num_active = 0u; in_quote_op = 0u; \
} while (0)

#define PK_EXPR_DRAIN(min_pow, is_right) do { \
    while (top != 0u && val_kind != 0u) { \
        uint8_t _sf = st_flags[top - 1u]; \
        if ((_sf & 1u) != 0u) break; \
        uint8_t _sp = st_pow[top - 1u]; \
        if (_sp < (min_pow) || (_sp == (min_pow) && (is_right))) break; \
        top--; \
        if ((_sf & 4u) != 0u && val_kind != 1u) { \
            PK_EXPR_RESET(); \
            break; \
        } \
        val_kind = 2u; \
    } \
} while (0)

#define PK_EXPR_BOUNDARY() do { \
    if (top != 0u) { \
        PK_EXPR_DRAIN(0u, 0u); \
        top = 0u; \
    } \
    val_kind = 0u; \
} while (0)

#define PK_EXPR_OPERAND(knd) do { \
    if (val_kind != 0u) { PK_EXPR_BOUNDARY(); } \
    val_kind = (knd); \
} while (0)

#define PK_EXPR_END_NUM() do { \
    num_active = 0u; \
    if ((num_exp && !num_exp_digits) || num_digits == 0u) { \
        top = 0u; val_kind = 0u; \
    } else { \
        if (val_kind != 0u) { PK_EXPR_BOUNDARY(); } \
        val_kind = 2u; \
    } \
} while (0)

#define PK_EXPR_OPERATION(bpow, apow_r, amem) do { \
    uint8_t _pw, _rt, _mm; \
    if (val_kind == 0u) { \
        _pw = (bpow); _rt = 1u; _mm = 0u; \
    } else { \
        _pw = (uint8_t)((apow_r) >> 1); _rt = (uint8_t)((apow_r) & 1u); _mm = (amem); \
    } \
    if (_pw == 0u) { \
        if (top != 0u) { PK_EXPR_BOUNDARY(); } \
        else { val_kind = 0u; } \
    } else { \
        if (val_kind != 0u) { PK_EXPR_DRAIN(_pw, _rt); } \
        if (top >= limit) return 1; \
        st_pow[top] = _pw; \
        st_flags[top] = _mm ? 4u : 0u; \
        top++; \
        val_kind = 0u; \
    } \
} while (0)

#define PK_EXPR_FLUSH_PENDING() do { \
    uint8_t _s = sym; \
    pending = 0u; \
    PK_EXPR_OPERATION(ep->op_before[_s], ep->op_after[_s], ep->op_after_mem[_s]); \
} while (0)

    for (uint32_t i = 0u; i < n; i++) {
        if (n - i < limit - top && !pending) return 0;
#ifdef PK_HAS_NEON
        if (i + 16u <= n) {
            if (quote != 0u && !escape && !infix) {
                uint8x16_t v = vld1q_u8(buf + i);
                uint8x16_t bad = vceqq_u8(v, vdupq_n_u8(quote));
                if (sp->esc_char != 0u) bad = vorrq_u8(bad, vceqq_u8(v, vdupq_n_u8(sp->esc_char)));
                uint64_t bm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(bad, vdupq_n_u8(0u))), 4)), 0);
                uint32_t clean = (bm == 0u) ? 16u : (uint32_t)(__builtin_ctzll(bm) >> 2);
                if (clean > 0u) {
                    if (clean >= 2u) { prev = buf[i + clean - 2u]; last = buf[i + clean - 1u]; }
                    else { prev = last; last = buf[i + clean - 1u]; }
                    i += clean - 1u;
                    continue;
                }
            } else if (line) {
                uint8x16_t v = vld1q_u8(buf + i);
                uint8x16_t bad = vceqq_u8(v, vdupq_n_u8(sp->line_end));
                uint64_t bm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(bad, vdupq_n_u8(0u))), 4)), 0);
                uint32_t clean = (bm == 0u) ? 16u : (uint32_t)(__builtin_ctzll(bm) >> 2);
                if (clean > 0u) {
                    if (clean >= 2u) { prev = buf[i + clean - 2u]; last = buf[i + clean - 1u]; }
                    else { prev = last; last = buf[i + clean - 1u]; }
                    i += clean - 1u;
                    continue;
                }
            } else if (block && !tail) {
                uint8x16_t v = vld1q_u8(buf + i);
                uint8x16_t bad = vceqq_u8(v, vdupq_n_u8(sp->block_close[0]));
                uint64_t bm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(bad, vdupq_n_u8(0u))), 4)), 0);
                uint32_t clean = (bm == 0u) ? 16u : (uint32_t)(__builtin_ctzll(bm) >> 2);
                if (clean > 0u) {
                    if (clean >= 2u) { prev = buf[i + clean - 2u]; last = buf[i + clean - 1u]; }
                    else { prev = last; last = buf[i + clean - 1u]; }
                    i += clean - 1u;
                    continue;
                }
            } else if (top == 0u && quote == 0u && !pending && !pending_cmt && !infix && !escape) {
                uint8x16_t v = vld1q_u8(buf + i);
                uint8x16_t slo = vld1q_u8(ep->stop_lo);
                uint8x16_t shi = vld1q_u8(ep->stop_hi);
                uint8x16_t bad = vandq_u8(vqtbl1q_u8(slo, vandq_u8(v, vdupq_n_u8(0x0fu))), vqtbl1q_u8(shi, vshrq_n_u8(v, 4)));
                uint64_t bm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vcgtq_u8(bad, vdupq_n_u8(0u))), 4)), 0);
                uint32_t clean = (bm == 0u) ? 16u : (uint32_t)(__builtin_ctzll(bm) >> 2);
                if (clean >= 2u) {
                    /* Find the last hard non-ident, non-gap separator inside buf[i..i+clean). */
                    int32_t sep = -1;
                    for (int32_t k = (int32_t)clean - 1; k >= 0; k--) {
                        uint8_t c = buf[i + (uint32_t)k];
                        if (!pk_is_ident(c) && !(c == ' ' || c == '\t' || c == '\n' || c == '\r') &&
                            ((gaps & 4u) == 0u || (c >= 32u && c != 127u))) {
                            sep = k;
                            break;
                        }
                    }
                    if (sep >= 0) {
                        uint32_t adv = (uint32_t)sep + 1u;
                        val_kind = 0u; have_ident = 0u; num_active = 0u; cand_valid = 0u; maybe_line = 0u;
                        if (adv >= 2u) { prev = buf[i + adv - 2u]; last = buf[i + adv - 1u]; }
                        else { prev = last; last = buf[i]; }
                        i += adv - 1u;
                        continue;
                    }
                    if (have_ident && !num_active) {
                        int all_id = 1;
                        for (uint32_t k = 0u; k < clean; k++) {
                            if (!pk_is_ident(buf[i + k])) { all_id = 0; break; }
                        }
                        if (all_id) {
                            maybe_line = 0u;
                            prev = buf[i + clean - 2u];
                            last = buf[i + clean - 1u];
                            i += clean - 1u;
                            continue;
                        }
                    }
                }
            }
        }
#endif
        uint8_t b = buf[i];
        uint8_t was_quote = (uint8_t)(quote != 0u);
        int masked = 0;

        /* Exact surfaceTransition quote/comment state machine. */
        if (line) {
            if (b == sp->line_end) line = 0u;
            masked = 1;
        } else if (block) {
            if (tail && b == sp->block_close[1]) {
                block = 0u;
                tail = 0u;
            } else {
                tail = (uint8_t)(b == sp->block_close[0]);
            }
            masked = 1;
        } else {
            if (infix) {
                infix = 0u;
                if (fops[b].flags & RAGEL_SOP_ALPHA) quote = 0u;
            }
            if (quote != 0u) {
                if (escape) {
                    escape = 0u;
                } else if (sp->esc_char != 0u && b == sp->esc_char) {
                    escape = 1u;
                } else if (b == quote) {
                    quote = 0u;
                }
                masked = 1;
            } else {
                if (pending_cmt) {
                    pending_cmt = 0u;
                    if (maybe_line && b == sp->line_open[1]) {
                        line = 1u;
                        masked = 1;
                    } else if (sp->has_block_open && last == sp->block_open[0] && b == sp->block_open[1]) {
                        block = 1u;
                        masked = 1;
                    }
                }
                if (!masked) {
                    maybe_line = (uint8_t)(sp->has_line_open && b == sp->line_open[0] &&
                                           (sp->except_before_line == 0u || last != sp->except_before_line));
                    pending_cmt = (uint8_t)(maybe_line || (sp->has_block_open && b == sp->block_open[0]));
                    if (fops[b].flags & RAGEL_SOP_QUOTE) {
                        quote = b;
                        infix = (uint8_t)(b == sp->infix_char &&
                                          (fops[last].flags & RAGEL_SOP_ALPHA) != 0u &&
                                          ((fops[last].flags & RAGEL_SOP_PREFIX) == 0u ||
                                           (fops[prev].flags & RAGEL_SOP_ALPHA) != 0u));
                    }
                }
            }
        }
        prev = last;
        last = b;

        if (masked) {
            if (was_quote) {
                if (quote == 0u && in_quote_op != 0u) {
                    in_quote_op = 0u;
                    PK_EXPR_OPERAND(2u);
                }
            } else {
                pending = 0u;
                if ((gaps & 8u) == 0u) {
                    PK_EXPR_BOUNDARY();
                }
            }
            continue;
        }

        int is_id = pk_is_ident(b);
        if (have_ident && !is_id) {
            cand_end = i;
            have_ident = 0u;
            PK_EXPR_OPERAND(1u);
        }

        int num_consumed = 0;
        if (pending) {
            if (ep->numeric[sym] == 4u && ep->numeric[b] == 1u && val_kind == 0u) {
                num_active = 1u; num_point = 1u; num_hex = 0u; num_exp = 0u;
                num_sign = 0u; num_exp_digits = 0u; num_digits = 0u; num_val0 = 0u;
                pending = 0u;
            } else {
                int matched2 = 0;
                if (ep->op_has_tail[sym]) {
                    for (uint8_t ti = 0u; ti < ep->two_op_len; ti++) {
                        if (ep->two_op[ti][0] == sym && ep->two_op[ti][1] == b) {
                            pending = 0u;
                            PK_EXPR_OPERATION(ep->two_op[ti][2], ep->two_op[ti][3], ep->two_op[ti][4]);
                            matched2 = 1;
                            num_consumed = 1;
                            break;
                        }
                    }
                }
                if (!matched2) {
                    PK_EXPR_FLUSH_PENDING();
                }
            }
        }

        if (!num_consumed && num_active) {
            uint8_t nk = ep->numeric[b];
            int took = 0;
            if (num_hex) {
                if ((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
                    num_digits++;
                    took = 1;
                }
            } else if (num_exp) {
                if (!num_sign && !num_exp_digits && (b == '+' || b == '-')) {
                    num_sign = 1u;
                    took = 1;
                } else if (nk == 1u) {
                    num_exp_digits = 1u;
                    took = 1;
                }
            } else if (nk == 8u && !num_point && num_digits == 1u && num_val0) {
                num_hex = 1u;
                num_digits = 0u;
                took = 1;
            } else if (nk == 1u) {
                num_digits++;
                if (num_digits > 1u) num_val0 = 0u;
                took = 1;
            } else if (nk == 4u && !num_point && num_digits > 0u) {
                num_point = 1u;
                took = 1;
            } else if (nk == 2u && num_digits != 0u) {
                num_exp = 1u;
                took = 1;
            }
            if (took) {
                num_consumed = 1;
            } else {
                PK_EXPR_END_NUM();
            }
        }

        if (!num_consumed) {
            if (have_ident && is_id) {
                continue;
            }
            if (ep->numeric[b] == 1u) {
                num_active = 1u; num_point = 0u; num_hex = 0u; num_exp = 0u;
                num_sign = 0u; num_exp_digits = 0u; num_digits = 1u; num_val0 = (uint8_t)(b == '0');
                cand_valid = 0u;
                continue;
            }
            if (is_id) {
                cand_valid = (uint8_t)(b < '0' || b > '9');
                have_ident = 1u;
                continue;
            }
            if (quote != 0u) {
                in_quote_op = 1u;
            } else if (b == open_ch) {
                int call = (cand_valid != 0u && call_gap > 0u && (i - cand_end) <= call_gap);
                if (call) {
                    while (top > 0u && (st_flags[top - 1u] & 4u) != 0u && val_kind != 0u) {
                        top--;
                        if (val_kind != 1u) {
                            PK_EXPR_RESET();
                            break;
                        }
                        val_kind = 2u;
                    }
                } else if (val_kind != 0u) {
                    PK_EXPR_BOUNDARY();
                }
                if (top >= limit) return 1;
                st_pow[top] = 0u;
                st_flags[top] = (uint8_t)(1u | (call ? 2u : 0u));
                top++;
                val_kind = 0u;
            } else if (b == close_ch) {
                PK_EXPR_DRAIN(0u, 0u);
                if (top == 0u || (st_flags[top - 1u] & 1u) == 0u) {
                    PK_EXPR_BOUNDARY();
                } else {
                    top--;
                    if ((st_flags[top] & 2u) != 0u) {
                        val_kind = 2u;
                    } else if (val_kind == 0u) {
                        PK_EXPR_BOUNDARY();
                    } else {
                        val_kind = 2u;
                    }
                }
            } else if (b == arg_ch && arg_ch != 0u) {
                if (top != 0u) {
                    PK_EXPR_DRAIN(0u, 0u);
                    if (top > 0u && (st_flags[top - 1u] & 2u) != 0u) {
                        val_kind = 0u;
                    } else {
                        PK_EXPR_BOUNDARY();
                    }
                } else {
                    val_kind = 0u;
                }
            } else if (b == ' ' || b == '\t' || b == '\n' || b == '\r' || b < 32u || b == 127u) {
                uint8_t g = (b == '\n' || b == '\r') ? 2u : ((b == ' ' || b == '\t') ? 1u : 4u);
                if ((gaps & g) == 0u) {
                    PK_EXPR_BOUNDARY();
                }
            } else {
                int defer_sym = (ep->op_has_tail[b] != 0u) ||
                                (ep->numeric[b] == 4u) ||
                                (sp->has_line_open && b == sp->line_open[0]) ||
                                (sp->has_block_open && b == sp->block_open[0]);
                if (defer_sym) {
                    pending = 1u;
                    sym = b;
                } else {
                    PK_EXPR_OPERATION(ep->op_before[b], ep->op_after[b], ep->op_after_mem[b]);
                }
            }
            if (cand_valid && !(b == ' ' || b == '\t' || b == '\n' || b == '\r')) {
                cand_valid = 0u;
            }
        } else {
            cand_valid = 0u;
        }
    }

    if (have_ident) {
        PK_EXPR_OPERAND(1u);
    }
    if (pending) {
        PK_EXPR_FLUSH_PENDING();
    }

#undef PK_EXPR_RESET
#undef PK_EXPR_DRAIN
#undef PK_EXPR_BOUNDARY
#undef PK_EXPR_OPERAND
#undef PK_EXPR_END_NUM
#undef PK_EXPR_OPERATION
#undef PK_EXPR_FLUSH_PENDING
    return 0;
}

static inline int pk_has_derived_trigger(uint8_t view, const uint8_t *buf, uint32_t n) {
    uint32_t i = 0u;
    if (view == PK_VIEW_PERCENT) {
#ifdef PK_HAS_NEON
        if (n >= 16u) {
            const uint8x16_t vp = vdupq_n_u8('%');
            for (; i + 16u <= n; i += 16u) {
                if (vmaxvq_u8(vceqq_u8(vld1q_u8(buf + i), vp)) != 0u) return 1;
            }
            if (i < n && vmaxvq_u8(vceqq_u8(vld1q_u8(buf + n - 16u), vp)) != 0u) return 1;
            return 0;
        }
#endif
        for (; i < n; i++) {
            if (buf[i] == '%') return 1;
        }
        return 0;
    }
    if (view == PK_VIEW_FORM) {
#ifdef PK_HAS_NEON
        if (n >= 16u) {
            const uint8x16_t vp = vdupq_n_u8('%');
            const uint8x16_t vpl = vdupq_n_u8('+');
            for (; i + 16u <= n; i += 16u) {
                uint8x16_t v = vld1q_u8(buf + i);
                if (vmaxvq_u8(vorrq_u8(vceqq_u8(v, vp), vceqq_u8(v, vpl))) != 0u) return 1;
            }
            if (i < n) {
                uint8x16_t v = vld1q_u8(buf + n - 16u);
                if (vmaxvq_u8(vorrq_u8(vceqq_u8(v, vp), vceqq_u8(v, vpl))) != 0u) return 1;
            }
            return 0;
        }
#endif
        for (; i < n; i++) {
            uint8_t b = buf[i];
            if (b == '%' || b == '+') return 1;
        }
        return 0;
    }
    if (view == PK_VIEW_JSON) {
#ifdef PK_HAS_NEON
        if (n >= 16u) {
            const uint8x16_t v32 = vdupq_n_u8(32u);
            const uint8x16_t v128 = vdupq_n_u8(128u);
            const uint8x16_t vbs = vdupq_n_u8('\\');
            const uint8x16_t vqt = vdupq_n_u8('"');
            for (; i + 16u <= n; i += 16u) {
                uint8x16_t v = vld1q_u8(buf + i);
                uint8x16_t hit = vorrq_u8(
                    vorrq_u8(vcltq_u8(v, v32), vcgeq_u8(v, v128)),
                    vorrq_u8(vceqq_u8(v, vbs), vceqq_u8(v, vqt))
                );
                if (vmaxvq_u8(hit) != 0u) return 1;
            }
            if (i < n) {
                uint8x16_t v = vld1q_u8(buf + n - 16u);
                uint8x16_t hit = vorrq_u8(
                    vorrq_u8(vcltq_u8(v, v32), vcgeq_u8(v, v128)),
                    vorrq_u8(vceqq_u8(v, vbs), vceqq_u8(v, vqt))
                );
                if (vmaxvq_u8(hit) != 0u) return 1;
            }
            return 0;
        }
#endif
        for (; i < n; i++) {
            uint8_t b = buf[i];
            if (b < 32u || b >= 128u || b == '\\' || b == '"') return 1;
        }
        return 0;
    }
    return 0;
}

static inline void pk_begin_field(pk_ctx *c, uint16_t role) {
    c->active = 1u;
    c->cur_role = role;
    c->cur_start = c->pos;
    c->cur_end = c->pos;
    c->cur_status = 0;
    c->pad_runs = 0;
    c->pad_last = 0;
}

/* Checks via ragel_part_advance_closed whether an eval_len > parts_short field
 * reduces to a single plain unfenced partition matching surface unclosed/imbalance.
 * Returns 2 when proven equivalent to surface without scanning, 1 when scanned and
 * outputs populated, 0 when multi-part or fenced. */
static int pk_check_single_plain_part(
    const pk_action_plan * restrict ap,
    const uint64_t * restrict mask4,
    const uint8_t * restrict buf,
    int32_t n,
    int matches_surf,
    uint8_t * restrict out_unclosed,
    int32_t * restrict out_imbalance
) {
    const ragel_c_part_plan *pp = ap->part_plan;
    if (!pp || n <= 0) return 0;
    int32_t eff_target = (n > ap->part_wide_after && ap->part_target != ap->part_wide_target)
        ? ap->part_wide_target : ap->part_target;
    /* O(1) proof 1: single-line without run/open markers cannot cut < eff_target (or < 2*eff_target without cut punctuation),
     * and when partition syntax matches surface syntax, (unclosed, imbalance) equals surface exactly. */
    if (n < eff_target) {
        if (matches_surf && (n <= ap->part_wide_after || ap->part_target == ap->part_wide_target) &&
            ((mask4[0] & ~pp->single_line_safe_mask[0]) |
             (mask4[1] & ~pp->single_line_safe_mask[1]) |
             (mask4[2] & ~pp->single_line_safe_mask[2]) |
             (mask4[3] & ~pp->single_line_safe_mask[3])) == 0u) {
            return 2;
        }
        if (((mask4[0] & ~pp->plain_safe_mask[0]) |
             (mask4[1] & ~pp->plain_safe_mask[1]) |
             (mask4[2] & ~pp->plain_safe_mask[2]) |
             (mask4[3] & ~pp->plain_safe_mask[3])) == 0u) {
            *out_unclosed = 0u;
            *out_imbalance = 0;
            return 1;
        }
    } else if (n < 2 * eff_target) {
        if (matches_surf && (n <= ap->part_wide_after || ap->part_target == ap->part_wide_target) &&
            ((mask4[0] & ~pp->single_line_nocut_mask[0]) |
             (mask4[1] & ~pp->single_line_nocut_mask[1]) |
             (mask4[2] & ~pp->single_line_nocut_mask[2]) |
             (mask4[3] & ~pp->single_line_nocut_mask[3])) == 0u) {
            return 2;
        }
        if (((mask4[0] & ~pp->plain_nocut_mask[0]) |
             (mask4[1] & ~pp->plain_nocut_mask[1]) |
             (mask4[2] & ~pp->plain_nocut_mask[2]) |
             (mask4[3] & ~pp->plain_nocut_mask[3])) == 0u) {
            *out_unclosed = 0u;
            *out_imbalance = 0;
            return 1;
        }
    } else if (n >= 2 * eff_target + 2) {
        /* O(1) proof 2: without an actual comment opener in [0..2*eff_target+2), n >= 2*eff_target+2 guarantees a cut or fence. */
        uint32_t cmt_lim = (uint32_t)(2 * eff_target + 2);
        int has_cmt = (pp->has_line_open &&
            ((mask4[pp->line_open[0] >> 6] >> (pp->line_open[0] & 63u)) & 1u) != 0u &&
            ((mask4[pp->line_open[1] >> 6] >> (pp->line_open[1] & 63u)) & 1u) != 0u &&
            pk_has_line_open(buf, cmt_lim, pp->line_open[0], pp->line_open[1], pp->except_before_line)) ||
            (pp->has_block_open &&
            ((mask4[pp->block_open[0] >> 6] >> (pp->block_open[0] & 63u)) & 1u) != 0u &&
            ((mask4[pp->block_open[1] >> 6] >> (pp->block_open[1] & 63u)) & 1u) != 0u &&
            pk_has_2byte_seq(buf, cmt_lim, pp->block_open[0], pp->block_open[1]));
        if (!has_cmt) {
            return 0;
        }
    }
    ragel_c_part_state st;
    memset(&st, 0, sizeof(st));
    st.line_start = 1u;
    st.cuts_target = ap->part_target;
    ragel_c_part parts[2];
    if (n > ap->part_wide_after && ap->part_target != ap->part_wide_target) {
        int32_t pre = ap->part_target - 1;
        if (pre > n) pre = n;
        int32_t r1 = ragel_part_advance_closed(pp, &st, buf, 0, pre, parts, 2);
        if (r1 < pre || st.cuts_len != 0 || st.cuts_start != 0 || st.cuts_overflow != 0u) {
            return 0;
        }
        st.cuts_target = ap->part_wide_target;
        if (st.closing) {
            st.ckpt_target = ap->part_wide_target;
        }
        int32_t r2 = ragel_part_advance_closed(pp, &st, buf, pre, n, parts, 2);
        if (r2 < n) return 0;
    } else {
        int32_t r1 = ragel_part_advance_closed(pp, &st, buf, 0, n, parts, 2);
        if (r1 < n) return 0;
    }
    if (st.cuts_len != 0 || st.cuts_start != 0 || st.cuts_overflow != 0u ||
        st.marker != 0u || st.enclosed != 0u || st.closing != 0u) {
        return 0;
    }
    *out_unclosed = (uint8_t)(st.quote != 0u);
    *out_imbalance = st.depth + st.excess;
    return 1;
}

static void pk_commit_field(pk_ctx *c, uint16_t role, int link, uint8_t link_byte, int need_last) {
    if (!c->active) {
        if (role == 0u) return;
        pk_begin_field(c, role);
    } else if (role != 0u && role != c->cur_role) {
        c->status |= (PK_ST_INVALID | PK_ST_RECOVERED);
    }
    c->pad_runs = 0;
    const pk_plan *p = c->p;
    pk_worker *w = c->w;
    const uint16_t frole = c->cur_role;
    const pk_role_spec *rs = &p->roles[frole];
    const uint32_t fstart = (uint32_t)c->cur_start;
    const uint32_t fend = (uint32_t)c->cur_end;
    const uint32_t flen = (fend >= fstart) ? (fend - fstart) : 0u;
    const uint8_t *fbuf = c->src + fstart;
    c->active = 0u;

    /* Check unsupported role flags (guards, rules, triggers, islands). */
    if (rs->flags & (PK_RF_HAS_GUARD | PK_RF_HAS_RULES_TRIG | PK_RF_HAS_ISLANDS)) {
        pk_fallback(c, 10);
        return;
    }

    /* Resolve FlowRuntime open/linked group semantics. */
    uint32_t ordinal = c->fields_count;
    int linked_in = (c->expect_role == frole);
    if (!linked_in) {
        c->group_parent = ordinal;
        c->group_role = frole;
        c->group_start = (int32_t)fstart;
        c->cur_prop_valid = 0;
        memset(&c->cur_prop, 0, sizeof(c->cur_prop));
        c->cur_prop.exact_idx = -1;
        if (rs->flags & PK_RF_LIST_KEY) {
            c->list_active = 1u;
            c->list_first = (uint8_t)(!c->list_separated);
            c->list_separated = 0u;
            c->list_equal = -1;
            c->list_end = 0;
            c->list_name_match = 0;
            c->list_bad_name = 0;
            c->list_dup = 0;
            c->list_dup_unk = 0;
            c->list_val_indexed = 0;
            c->list_name_shape = 0;
        } else {
            c->list_active = 0u;
            c->list_separated = 0u;
        }
    }
    c->expect_role = 0u;

    uint32_t parent_ord = c->group_parent;
    pk_prop_field prop_id = c->cur_prop;
    if (c->owner_role != 0u && rs->inherit_role == c->owner_role) {
        prop_id = c->outer_prop;
    }

    /* Determine Property exact dictionary if linked from a valid property key. */
    int16_t exact_idx = rs->exact_idx;
    if (linked_in && (p->roles[c->group_role].flags & PK_RF_PROP_KEY) && c->cur_prop_valid) {
        if (c->cur_prop.exact_idx >= 0) {
            exact_idx = c->cur_prop.exact_idx;
        }
    }

    /* Check field limit BEFORE emitting; overflow fields stay in-place (update status/framing/dropped). */
    c->fields_count++;
    c->raw_bytes += flen;
    const int is_dropped_overflow = (c->fields_count > p->max_fields);
    pk_field_rec dummy_rec;
    pk_field_rec *rec;
    if (is_dropped_overflow) {
        c->status |= PK_ST_OVERFLOW;
        c->dropped++;
        rec = &dummy_rec;
    } else {
        if (!pk_ensure_field_cap(w)) {
            pk_fallback(c, 12);
            return;
        }
        rec = &w->out_fields[w->out_len++];
    }
    memset(rec, 0, sizeof(*rec));
    rec->raw_start = fstart;
    rec->raw_end = fend;
    rec->ordinal = ordinal;
    rec->parent_ord = parent_ord;
    rec->surf_idx = -1;
    rec->scalar_idx = -1;
    rec->dec_off = -1;
    rec->role = frole;
    rec->bound_role = rs->bound_role;
    rec->part = rs->part;
    rec->view = PK_VIEW_RAW;

    if (c->nest_depth > 0u) {
        const pk_nest_frame *top = &c->nest[c->nest_depth - 1u];
        rec->scope_id = top->id;
        rec->scope_tag = top->tag;
        rec->scope_depth = c->nest_depth;
        rec->scope_parent = (c->nest_depth > 1u) ? c->nest[c->nest_depth - 2u].id : 0;
        /* bindScopeKey */
        if (rs->scoped_by != 0u) {
            pk_nest_frame *mtop = &c->nest[c->nest_depth - 1u];
            if (frole == rs->scoped_by) {
                mtop->key_role = frole;
                mtop->key_ord = ordinal;
                mtop->key_start = (int32_t)fstart;
                mtop->key_end = (int32_t)fend;
            } else if (mtop->key_role == rs->scoped_by) {
                rec->parent_ord = mtop->key_ord;
                rec->key_start = mtop->key_start;
                rec->key_end = mtop->key_end;
                rec->rec_flags |= PK_F_HAS_SCOPED;
            }
        }
    }

    if (rs->next_role != 0u && !link) {
        rec->rec_flags |= PK_F_BARE;
    }

    /* Handle Property key commit on link. */
    int prop_exact_span = 0;
    if (link) {
        c->expect_role = rs->next_role;
        if ((rs->flags & PK_RF_PROP_KEY) && p->prop.enabled) {
            pk_eval_prop_key(&p->prop, fbuf, flen, 1, link_byte, &c->cur_prop, &c->cur_prop_valid, &prop_exact_span);
            prop_id = c->cur_prop;
            c->owner_role = frole;
            c->outer_prop = prop_id;
            if (c->cur_prop_valid) rec->rec_flags |= PK_F_PROP_VALID;
        }
    }

    rec->prop_id = prop_id.id;
    rec->prop_role = prop_id.role;
    rec->prop_val_mask = prop_id.val_mask;
    rec->prop_class = prop_id.cls;

    /* Handle List key/value commit. */
    uint16_t list_val_tok = 0;
    if (c->list_active && p->list.enabled) {
        const pk_list_plan *lp = &p->list;
        if (link) {
            /* Key committed at '=' (link): single-pass shape, name NFA, invalid & FNV-1a hash. */
            uint32_t h = 2166136261u;
            uint32_t shape = 0u;
            uint8_t inv = 0u;
            uint64_t nst = 0u, seen = 0u;
            if (flen > 0u) {
                const uint64_t n_starts = lp->name_starts;
                const uint64_t n_keep = ~lp->name_anchored;
                uint8_t b0 = fbuf[0];
                h = (h ^ b0) * 16777619u;
                shape = lp->name_shape[b0];
                inv = lp->name_invalid[b0];
                nst = (n_starts | lp->name_anchored) & lp->name_pos[b0];
                seen = nst;
                for (uint32_t i = 1u; i < flen; i++) {
                    uint8_t b = fbuf[i];
                    h = (h ^ b) * 16777619u;
                    shape += lp->name_shape[b];
                    inv |= lp->name_invalid[b];
                    nst = (((nst << 1) & n_keep) | n_starts) & lp->name_pos[b];
                    seen |= nst;
                }
            }
            c->list_equal = c->pos - c->group_start;
            c->list_end = c->list_equal + 1;
            c->list_name_shape = shape;
            c->list_name_match = (uint8_t)(((seen & lp->name_hit) != 0u) || ((nst & lp->name_exact) != 0u));
            c->list_bad_name = (uint8_t)((inv != 0u) || (c->list_equal == 0));
            int dup = 0, dup_unk = 0;
            if (c->list_equal > 0 && flen == (uint32_t)c->list_equal) {
                pk_list_observe_name(w, fbuf, flen, h, lp->max_names, &dup, &dup_unk);
            } else if (c->list_equal > 0) {
                pk_fallback(c, 25);
                return;
            }
            c->list_dup = (uint8_t)dup;
            c->list_dup_unk = (uint8_t)dup_unk;
            c->list_val_indexed = (uint8_t)(lp->values_exact_idx >= 0 && !c->list_name_match && c->list_equal > 0);
        } else {
            /* End of list item (either bare name or linked value). */
            int32_t item_end = c->list_end;
            uint8_t left_q = 0, right_q = 0;
            if (c->list_equal < 0) {
                /* Bare key item. */
                c->list_bad_name = 1u;
                item_end = 0;
                for (int32_t k = (int32_t)flen - 1; k >= 0; k--) {
                    if ((lp->table[fbuf[k]] & PK_LIST_TRIM) == 0u) {
                        item_end = k + 1;
                        break;
                    }
                }
            } else {
                /* Linked value item: O(1) backward trim/quote check + early-exit ExactWords trie! */
                int32_t base_off = (int32_t)fstart - c->group_start;
                int32_t last_ns = -1;
                for (int32_t k = (int32_t)flen - 1; k >= 0; k--) {
                    if ((lp->table[fbuf[k]] & PK_LIST_TRIM) == 0u) {
                        last_ns = k;
                        break;
                    }
                }
                int32_t lq_idx = (c->list_equal + 1) - base_off;
                if (lq_idx >= 0 && (uint32_t)lq_idx < flen) {
                    left_q = (uint8_t)((lp->table[fbuf[lq_idx]] & PK_LIST_QUOTE) != 0u);
                }
                if (last_ns >= 0) {
                    item_end = base_off + last_ns + 1;
                    right_q = (uint8_t)((lp->table[fbuf[last_ns]] & PK_LIST_QUOTE) != 0u);
                    const pk_exact_dict *vex = (c->list_val_indexed && lp->values_exact_idx >= 0) ? &p->exacts[lp->values_exact_idx] : NULL;
                    if (vex != NULL) {
                        uint16_t lit_st = 1u;
                        for (int32_t k = 0; k <= last_ns; k++) {
                            lit_st = vex->next[(uint32_t)lit_st * vex->width + (uint32_t)vex->cls[fbuf[k]]];
                            if (lit_st == 0u) break;
                        }
                        list_val_tok = vex->out[lit_st];
                    }
                }
            }
            rec->rec_flags |= PK_F_HAS_ITEM;
            if (c->list_first) rec->rec_flags |= PK_F_ITEM_FIRST;
            if (c->list_bad_name) rec->rec_flags |= PK_F_ITEM_BAD_NAME;
            if (c->list_dup) rec->rec_flags |= PK_F_ITEM_DUP;
            if (c->list_dup_unk) rec->rec_flags |= PK_F_ITEM_DUP_UNK;
            if (c->list_name_match) rec->rec_flags |= PK_F_ITEM_MATCH;
            if (c->list_val_indexed) rec->rec_flags |= PK_F_ITEM_VAL_IDX;
            if (left_q && right_q && item_end - (c->list_equal + 1) >= 2) rec->rec_flags |= PK_F_ITEM_QUOTED;
            else if (left_q || right_q) rec->rec_flags |= PK_F_ITEM_UNBAL;
            if (c->list_dup_unk) c->ledger_overflow = 1u;
            if (c->list_bad_name || (rec->rec_flags & PK_F_ITEM_UNBAL)) c->status |= (PK_ST_INVALID | PK_ST_RECOVERED);
            rec->item_start = c->group_start;
            rec->item_equal = (c->list_equal >= 0) ? (c->group_start + c->list_equal) : -1;
            rec->item_end = c->group_start + item_end;
            rec->item_name_shape = c->list_name_shape;
            c->list_separated = 1u;
        }
    }

    /* Evaluate Exact dictionary. */
    if (list_val_tok != 0u) {
        rec->exact_tok = list_val_tok;
    } else if (exact_idx >= 0) {
        rec->exact_tok = pk_eval_exact(&p->exacts[exact_idx], fbuf, flen);
    }

    /* Determine effective spelling (raw or inline decoded for Percent/Form effectiveOnly)
     * and check if this single field must defer to Go GrammarStream. */
    int go_field = 0;
    int forked_inline = 0;
    const uint8_t *eval_buf = fbuf;
    uint32_t eval_len = flen;

    if ((rs->flags & PK_RF_DERIVED) && flen > 0u) {
        uint32_t dec_cap = p->derived_budget;
        if (dec_cap > (1u << 20)) dec_cap = (1u << 20);
        if (c->derived_used + flen > p->derived_budget) {
            go_field = 1;
            rec->rec_flags |= PK_F_DERIVED_FORK;
        } else if (pk_has_derived_trigger(rs->derived_view, fbuf, flen)) {
            rec->rec_flags |= PK_F_DERIVED_FORK;
            if ((rs->flags & PK_RF_EFFECTIVE_ONLY) &&
                (rs->derived_view == PK_VIEW_PERCENT || rs->derived_view == PK_VIEW_FORM) &&
                flen <= dec_cap && pk_ensure_dec_cap(w, flen)) {
                int32_t dlen = pk_decode_percent_form(rs->derived_view, fbuf, flen, w->dec_arena + w->dec_len);
                if (dlen > 0 && c->derived_used + (uint32_t)dlen <= p->derived_budget) {
                    rec->dec_off = (int32_t)w->dec_len;
                    rec->dec_len = dlen;
                    w->dec_len += (uint32_t)dlen;
                    eval_buf = w->dec_arena + rec->dec_off;
                    eval_len = (uint32_t)dlen;
                    forked_inline = 1;
                } else {
                    go_field = 1;
                }
            } else if ((rs->flags & PK_RF_EFFECTIVE_ONLY) &&
                       rs->derived_view == PK_VIEW_JSON &&
                       flen <= dec_cap && pk_ensure_dec_cap(w, flen)) {
                int saw_esc = 0;
                int32_t dlen = pk_decode_escaped_view(fbuf, flen, w->dec_arena + w->dec_len, &saw_esc);
                if (dlen > 0 && c->derived_used + (uint32_t)dlen <= p->derived_budget) {
                    if (saw_esc) {
                        rec->dec_off = (int32_t)w->dec_len;
                        rec->dec_len = dlen;
                        w->dec_len += (uint32_t)dlen;
                        eval_buf = w->dec_arena + rec->dec_off;
                        eval_len = (uint32_t)dlen;
                        forked_inline = 1;
                    } else {
                        /* Pure valid UTF-8 with zero escapes stays joined/aliased. */
                        rec->rec_flags &= (uint16_t)~PK_F_DERIVED_FORK;
                    }
                } else {
                    go_field = 1;
                }
            } else {
                go_field = 1;
            }
        }
    }
    int sampled_c99 = 0;
    if (!go_field && (rs->flags & PK_RF_HAS_SELECTION) && eval_len >= rs->sel_min) {
        if (rs->sel_keep > 0u && pk_has_long_run(eval_buf, eval_len, rs->sel_keep, p->sel_skip)) {
            go_field = 1;
        } else if (rs->sel_sample_limit > 0u && eval_len > rs->sel_sample_limit) {
            if (c->fast_sink != 0u && !is_dropped_overflow &&
                p->sample.enabled != 0u &&
                eval_len <= (uint32_t)p->sample.max_source &&
                ((rs->flags & (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) == (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) &&
                rs->surf_idx >= 0) {
                sampled_c99 = 1;
            } else {
                go_field = 1;
            }
        }
    }

    if (is_dropped_overflow) {
        if (go_field) {
            if (forked_inline) {
                w->dec_len = (uint32_t)rec->dec_off;
            }
            if ((rs->flags & PK_RF_DERIVED) && flen > 0u) {
                if (c->derived_used + flen > p->derived_budget) {
                    c->status |= PK_ST_OVERFLOW;
                } else {
                    /* Invalid/complex derived view on dropped field: conservative fallback preserves exact status. */
                    pk_fallback(c, 11);
                    return;
                }
            }
        }
        uint8_t raw_st = c->cur_status;
        if (rs->guard_idx >= 0) {
            const pk_forms_plan *gp = &p->forms[rs->guard_idx];
            uint16_t f_off = gp->start_off;
            for (uint32_t i = 0; i < flen && f_off != 0u; i++) {
                f_off = gp->flat[(uint32_t)f_off + (uint32_t)gp->alpha[fbuf[i]]];
            }
            uint32_t gid = (uint32_t)(((uint64_t)f_off * gp->magic) >> 32);
            if (gp->output[gid] == 0u) {
                raw_st |= (PK_ST_INVALID | PK_ST_RECOVERED);
                c->recoveries++;
            }
        }
        if (rs->surf_idx >= 0 && eval_len > 0u) {
            pk_surface_out tmp_so;
            uint64_t tmp_m[4] = {0, 0, 0, 0};
            pk_eval_surface_action_lean(p, rs->surf_idx, NULL, NULL, eval_buf, eval_len, tmp_m, &tmp_so, &raw_st, &c->recoveries, NULL, 1, NULL, 0, NULL);
        }
        if (rs->lex_idx >= 0 && need_last) {
            uint64_t tw = 0, tc = 0;
            pk_eval_lex(&p->lexicons[rs->lex_idx], eval_buf, eval_len, &tw, &tc, NULL, 0, 0u, 0u, 0, NULL);
            c->last_cls = tc;
        } else {
            c->last_cls = 0;
        }
        if (rs->flags & PK_RF_DERIVED) {
            c->derived_used += forked_inline ? eval_len : flen;
        }
        if (forked_inline) {
            w->dec_len = (uint32_t)rec->dec_off;
        }
        uint8_t field_st = c->cur_status | raw_st;
        if ((rs->flags & PK_RF_ISOLATED) && (rs->flags & PK_RF_DERIVED)) {
            field_st = (uint8_t)(c->cur_status | (field_st & ~(PK_ST_INVALID | PK_ST_RECOVERED)));
        }
        c->status |= field_st;
        return;
    }

    if (go_field) {
        /* Roll back inline decode arena allocation if any. */
        if (forked_inline) {
            w->dec_len = (uint32_t)rec->dec_off;
            rec->dec_off = -1;
            rec->dec_len = 0;
        }
        rec->mask[0] = rec->mask[1] = rec->mask[2] = rec->mask[3] = 0u;
        if (rs->lex_idx >= 0 && (rs->flags & PK_RF_NEED_LEX_ALWAYS)) {
            uint64_t tw = 0, tc = 0;
            pk_eval_lex(&p->lexicons[rs->lex_idx], fbuf, flen, &tw, &tc, rec->mask, 1, 0u, 0u, 0, NULL);
            c->last_cls = tc;
        } else {
            c->last_cls = 0;
        }
        rec->view = rs->derived_view;
        rec->raw_status = c->cur_status;
        rec->field_status = c->cur_status;
        rec->outcome = PK_OUT_GO_FIELD;
        c->status |= rec->field_status;
        return;
    }

    uint8_t raw_st = c->cur_status;
    int32_t prev_recoveries = c->recoveries;
    uint32_t expr_trig_cnt = UINT32_MAX;
    int lex_evaluated = 0;
    int scalar_tried = 0;

    /* Evaluate compiled ASCII guard classifier (e.g. literal validation) on raw bytes. */
    if (rs->guard_idx >= 0) {
        const pk_forms_plan *gp = &p->forms[rs->guard_idx];
        uint16_t f_off = gp->start_off;
        for (uint32_t i = 0; i < flen && f_off != 0u; i++) {
            f_off = gp->flat[(uint32_t)f_off + (uint32_t)gp->alpha[fbuf[i]]];
        }
        uint32_t gid = (uint32_t)(((uint64_t)f_off * gp->magic) >> 32);
        if (gp->output[gid] == 0u) {
            raw_st |= (PK_ST_INVALID | PK_ST_RECOVERED);
            c->recoveries++;
        }
    }

    /* Scalar-First Fusion (when fast_sink == 1 & PK_RF_SCALAR_FIRST proven at compile time):
     * evaluate compact terminal FIRST in a single pass; on admitted scalars (~351k fields),
     * derive exact SyntaxWindow directly from rollup counts and skip pk_eval_surface entirely! */
    if (c->fast_sink != 0u &&
        (rs->flags & (PK_RF_SCALAR_FIRST | PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) == (PK_RF_SCALAR_FIRST | PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION) &&
        !need_last && raw_st == 0u && c->cur_status == 0u && rec->exact_tok == 0u &&
        eval_len > 0u && eval_len <= rs->rollup_limit) {
        scalar_tried = 1;
        if (!pk_ensure_scalar_cap(w) || !pk_ensure_surf_cap(w)) {
            pk_fallback(c, 14);
            return;
        }
        const pk_rollup_plan *rp = &p->rollups[rs->rollup_idx];
        int32_t sc_idx = (int32_t)w->scalar_len;
        pk_scalar_out *scout = &w->out_scalars[sc_idx];
        uint64_t sm0 = 0u, sm1 = 0u;
        int complete = pk_eval_terminal(
            p, w,
            &p->forms[rs->forms_idx],
            &p->words[rs->word_idx],
            rp,
            (uint8_t)((rs->flags & PK_RF_RETIRE_DEAD) != 0u),
            eval_buf, eval_len, c->fast_sink, scout, &sm0, &sm1
        );
        if (complete) {
            uint64_t tw = 0u, tc = 0u;
            if (rs->lex_idx >= 0 && ((scout->word_whole && scout->word_hits != 0u) || scout->partitioned)) {
                pk_eval_lex(&p->lexicons[rs->lex_idx], eval_buf, eval_len, &tw, &tc, NULL, 0, 0u, 0u, 0, NULL);
            }
            pk_surface_out tmp_so;
            tmp_so.words = tw;
            tmp_so.classes = tc;
            int admit = pk_scalar_admitted(p, scout, &tmp_so, eval_len);
            if (admit) {
                scout->admit_kind = p->scalar_admit.enabled ? (uint8_t)admit : 0u;
                int expr_ok = 1;
                if ((rs->flags & PK_RF_EXPR_OVERFLOW_ONLY) && eval_len >= rs->expr_limit) {
                    const pk_role_cold *rc_sf = &p->role_cold[frole];
                    uint64_t em0 = sm0 & rc_sf->expr_trigger_mask[0];
                    uint64_t em1 = sm1 & rc_sf->expr_trigger_mask[1];
                    if ((em0 | em1) != 0u) {
                        const uint32_t eb = (rs->expr_limit > rs->expr_max_prec)
                            ? (uint32_t)(rs->expr_limit - rs->expr_max_prec) : 1u;
                        const int freq_only_e = (rp->counts[eval_len] == 0u);
                        uint32_t ecnt = 0u;
                        uint64_t ems[2] = { em0, em1 };
                        for (int wi = 0; wi < 2; wi++) {
                            uint64_t em = ems[wi];
                            while (em) {
                                int bit = __builtin_ctzll(em);
                                int k = (wi << 6) | bit;
                                uint16_t rv = w->roll_idx[k];
                                uint32_t c_k = freq_only_e ? (uint32_t)(uint8_t)rv
                                                           : (((rv & 0x80u) == 0u) ? 1u : (uint32_t)__builtin_popcountll(w->roll_pos[rv & 31u]));
                                ecnt += (rs->expr_open != 0u && k == (int)rs->expr_open) ? c_k * (1u + (uint32_t)rs->expr_max_prec) : c_k;
                                em &= em - 1u;
                            }
                        }
                        if (ecnt >= eb) {
                            uint64_t sm4[4] = { sm0, sm1, 0u, 0u };
                            if (pk_expr_may_overflow(p, rs, sm4, eval_buf, eval_len)) {
                                expr_ok = 0;
                            }
                        }
                    }
                }
                if (!expr_ok) goto scalar_first_abort;
                const ragel_c_surface_plan *sp = p->surfaces[rs->surf_idx];
                int32_t sidx = (int32_t)w->surf_len++;
                pk_surface_out *sout = &w->out_surfs[sidx];
                uint64_t win_best = 0u;
                if (sp->do_syntax) {
                    uint64_t wm0 = sm0 & p->surf_win_mask[rs->surf_idx][0];
                    uint64_t wm1 = sm1 & p->surf_win_mask[rs->surf_idx][1];
                    if ((wm0 | wm1) != 0u) {
                        const int freq_only = (rp->counts[eval_len] == 0u);
                        uint64_t wms[2] = { wm0, wm1 };
                        for (int wi = 0; wi < 2; wi++) {
                            uint64_t wm = wms[wi];
                            while (wm) {
                                int bit = __builtin_ctzll(wm);
                                int k = (wi << 6) | bit;
                                uint16_t rv = w->roll_idx[k];
                                uint32_t cnt = freq_only ? (uint32_t)(uint8_t)rv
                                                         : (((rv & 0x80u) == 0u) ? 1u : (uint32_t)__builtin_popcountll(w->roll_pos[rv & 31u]));
                                win_best += (uint64_t)cnt * sp->fops[k].win;
                                wm &= wm - 1u;
                            }
                        }
                    }
                }
                sout->words = tw;
                sout->classes = tc;
                sout->win_best = win_best;
                sout->win_end = sp->do_syntax ? (int32_t)eval_len : 0;
                sout->win_known = sp->do_syntax;
                sout->utf8_checked = sp->check_utf8;
                sout->valid_utf8 = sp->check_utf8;
                sout->unclosed = 0u;
                sout->marked = 0u;
                sout->committed = 1u;
                w->scalar_len++;
                if (scout->sketch_deferred) {
                    w->sketch_keys_len += scout->sketch_key_len;
                }
                rec->mask[0] = sm0; rec->mask[1] = sm1; rec->mask[2] = 0u; rec->mask[3] = 0u;
                rec->surf_idx = sidx;
                rec->scalar_idx = sc_idx;
                rec->rec_flags |= (PK_F_HAS_SURFACE | PK_F_HAS_SCALAR);
                rec->aux_flags |= PK_AF_SKIP_SURF;
                if (rs->flags & PK_RF_DERIVED) {
                    if (forked_inline) {
                        c->derived_used += eval_len;
                        rec->view = rs->derived_view;
                    } else {
                        c->derived_used += flen;
                        rec->rec_flags |= PK_F_ALIAS;
                        rec->view = rs->derived_view;
                    }
                }
                rec->raw_status = 0u;
                rec->field_status = 0u;
                rec->outcome = PK_OUT_SCALAR_READY;
                c->last_cls = tc;
                return;
            }
        }
    }
scalar_first_abort:

    /* Surface + trigger-gated Lexicon evaluation over eval_buf[0..eval_len).
     * Always run fast NEON+sparse-hist (>=32B) or branch-minimal short (<32B) surface first,
     * then run lexicon ONLY when:
     * (a) framing edge actually needs c->last_cls (with active flag guard!), OR
     * (b) !effectiveOnly (full observation mode), OR
     * (c) rec->mask intersects compile-time surf_mark_trigger (e.g. '~', '`', '<' -> <0.1% of fields!). */
    if (rs->surf_idx >= 0) {
        if (c->fast_sink != 0u &&
            (rs->flags & PK_RF_ACTION) == 0u &&
            !need_last &&
            ((rs->flags & PK_RF_EXPR_OVERFLOW_ONLY) == 0u || eval_len < rs->expr_limit)) {
            /* Fast-sink non-action wire role: only an unclosed quote can alter status/recoveries. */
            int has_q = 0;
            if (eval_len > 0u) {
                uint8_t qcnt = p->surf_quote_cnt[rs->surf_idx];
                if (qcnt > 0u && qcnt <= 3u) {
                    uint8_t q0 = p->surf_quote_bytes[rs->surf_idx][0];
                    uint8_t q1 = p->surf_quote_bytes[rs->surf_idx][1];
                    uint8_t q2 = p->surf_quote_bytes[rs->surf_idx][2];
                    uint32_t qi = 0u;
#ifdef PK_HAS_NEON
                    if (eval_len >= 16u) {
                        const uint8x16_t vq0 = vdupq_n_u8(q0);
                        const uint8x16_t vq1 = vdupq_n_u8(q1);
                        const uint8x16_t vq2 = vdupq_n_u8(q2);
                        for (; qi + 16u <= eval_len; qi += 16u) {
                            uint8x16_t v = vld1q_u8(eval_buf + qi);
                            uint8x16_t h = vorrq_u8(vorrq_u8(vceqq_u8(v, vq0), vceqq_u8(v, vq1)), vceqq_u8(v, vq2));
                            if (vmaxvq_u8(h) != 0u) { has_q = 1; break; }
                        }
                        if (!has_q && qi < eval_len) {
                            uint8x16_t v = vld1q_u8(eval_buf + eval_len - 16u);
                            uint8x16_t h = vorrq_u8(vorrq_u8(vceqq_u8(v, vq0), vceqq_u8(v, vq1)), vceqq_u8(v, vq2));
                            if (vmaxvq_u8(h) != 0u) has_q = 1;
                        }
                        qi = eval_len;
                    }
#endif
                    for (; qi < eval_len; qi++) {
                        uint8_t b = eval_buf[qi];
                        if (b == q0 || b == q1 || b == q2) { has_q = 1; break; }
                    }
                } else if (qcnt > 3u) {
                    const ragel_c_surface_fast *fops_q = p->surfaces[rs->surf_idx]->fops;
                    for (uint32_t qi = 0u; qi < eval_len; qi++) {
                        if (fops_q[eval_buf[qi]].flags & RAGEL_SOP_QUOTE) { has_q = 1; break; }
                    }
                }
            }
            if (!has_q) {
                c->last_cls = 0u;
                goto wire_surface_done;
            }
        }
        if (!pk_ensure_surf_cap(w)) {
            pk_fallback(c, 13);
            return;
        }
        int32_t sidx = (int32_t)w->surf_len++;
        pk_surface_out *sout = &w->out_surfs[sidx];
        int is_drop_prop = p->act.enabled && !need_last && (raw_st == 0u) &&
                           ((rs->flags & (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) == (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) &&
                           (rs->rollup_idx < 0) &&
                           (eval_len >= (uint32_t)p->act.min_c99_bytes) &&
                           (eval_len <= (uint32_t)p->act.parts_short) &&
                           (rec->prop_role < 256u) &&
                           ((p->drop_prop_roles[rec->prop_role >> 6] & (UINT64_C(1) << (rec->prop_role & 63u))) != 0u);
        int skipped_surf = 0;
        if (is_drop_prop) {
            uint64_t m0 = 0, m1 = 0, m2 = 0, m3 = 0;
            uint32_t di = 0u;
            int has_high = 0;
#ifdef PK_HAS_NEON
            if (eval_len >= 16u) {
                const uint8x16_t v128 = vdupq_n_u8(128u);
                uint64x2_t m_vec = vdupq_n_u64(0u);
                for (; di + 16u <= eval_len; di += 16u) {
                    const uint8_t *sp_b = eval_buf + di;
                    uint8x16_t v = vld1q_u8(sp_b);
                    if (vmaxvq_u8(vcgeq_u8(v, v128)) != 0u) {
                        has_high = 1;
                        break;
                    }
                    m_vec = vorrq_u64(m_vec, pk_ascii_mask16(sp_b));
                }
                m0 = vgetq_lane_u64(m_vec, 0);
                m1 = vgetq_lane_u64(m_vec, 1);
            }
#endif
            if (!has_high) {
                for (; di < eval_len; di++) {
                    uint8_t b = eval_buf[di];
                    if (b >= 128u) {
                        has_high = 1;
                        break;
                    }
                    uint64_t bit = UINT64_C(1) << (b & 63u);
                    if (b < 64u) m0 |= bit; else m1 |= bit;
                }
            }
            const uint64_t qbc0 = (UINT64_C(1) << '\'') | (UINT64_C(1) << '"') |
                                  (UINT64_C(1) << '(') | (UINT64_C(1) << ')') |
                                  (UINT64_C(1) << '<') | UINT64_C(0xffffffff);
            const uint64_t qbc1 = (UINT64_C(1) << ('`' - 64)) | (UINT64_C(1) << ('[' - 64)) |
                                  (UINT64_C(1) << (']' - 64)) | (UINT64_C(1) << ('{' - 64)) |
                                  (UINT64_C(1) << ('}' - 64)) | (UINT64_C(1) << ('~' - 64)) |
                                  (UINT64_C(1) << ('\\' - 64)) | (UINT64_C(1) << 63);
            const pk_role_cold *rc_drop = &p->role_cold[frole];
            if (!has_high && (m2 | m3) == 0u &&
                ((m0 & (qbc0 | rc_drop->surf_mark_trigger[0])) | (m1 & (qbc1 | rc_drop->surf_mark_trigger[1]))) == 0u &&
                (eval_len < rs->expr_limit || ((m0 & rc_drop->expr_trigger_mask[0]) | (m1 & rc_drop->expr_trigger_mask[1])) == 0u)) {
                rec->mask[0] = m0; rec->mask[1] = m1; rec->mask[2] = 0u; rec->mask[3] = 0u;
                memset(sout, 0, sizeof(*sout));
                sout->utf8_checked = p->surfaces[rs->surf_idx]->check_utf8;
                sout->valid_utf8 = sout->utf8_checked;
                sout->committed = 1u;
                rec->aux_flags |= PK_AF_SKIP_SURF;
                expr_trig_cnt = 0u;
                skipped_surf = 1;
            }
        }
        if (!skipped_surf) {
            if (eval_len == 0u) {
                const ragel_c_surface_plan *sp0 = p->surfaces[rs->surf_idx];
                memset(sout, 0, sizeof(*sout));
                rec->mask[0] = rec->mask[1] = rec->mask[2] = rec->mask[3] = 0u;
                sout->boundaries = (1u << 21);
                sout->win_known = sp0->do_syntax;
                sout->utf8_checked = sp0->check_utf8;
                sout->valid_utf8 = sp0->check_utf8;
                sout->committed = 1u;
                expr_trig_cnt = 0u;
            } else {
                int wire_fast = (c->fast_sink != 0u) && ((rs->flags & PK_RF_ACTION) == 0u);
                int const_fast = (c->fast_sink != 0u) && (rec->exact_tok != 0u) && (raw_st == 0u) && (c->cur_status == 0u) &&
                                 ((rs->flags & (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) == (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION));
                int use_defer_lean = !wire_fast && !const_fast && !sampled_c99 &&
                                     p->act.enabled && (c->fast_sink != 0u) &&
                                     ((rs->flags & (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) == (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) &&
                                     ((rs->flags & PK_RF_NEED_LEX_CLASS) == 0u) &&
                                     !need_last && (raw_st == 0u) && (c->cur_status == 0u) &&
                                     (rec->exact_tok == 0u) &&
                                     (eval_len >= (uint32_t)p->act.min_c99_bytes) &&
                                     (eval_len <= 65535u) &&
                                     (eval_len <= (uint32_t)p->act.max_bytes) &&
                                     (eval_len <= rs->action_max) &&
                                     (scalar_tried || rs->rollup_idx < 0 || eval_len > rs->rollup_limit);
                int use_lean = wire_fast || const_fast || sampled_c99 ||
                               (((rs->flags & (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) == (PK_RF_EFFECTIVE_ONLY | PK_RF_ACTION)) &&
                                (raw_st == 0u) &&
                                (eval_len <= rs->action_max) &&
                                (c->fast_sink != 0u || (eval_len >= 16u && (rs->rollup_idx < 0 || eval_len > rs->rollup_limit))));
                if (use_defer_lean) {
                    const int16_t sp_i = rs->surf_idx;
                    const ragel_c_surface_plan *sp = p->surfaces[sp_i];
                    pk_compute_mask4(eval_buf, eval_len, rec->mask);
                    const uint64_t m0 = rec->mask[0], m1 = rec->mask[1], m2 = rec->mask[2], m3 = rec->mask[3];
                    if ((rs->flags & PK_RF_EXPR_OVERFLOW_ONLY) && eval_len >= rs->expr_limit) {
                        expr_trig_cnt = pk_count_expr_triggers(rs, &p->role_cold[frole], eval_buf, eval_len, rec->mask);
                    } else {
                        expr_trig_cnt = 0u;
                    }
                    memset(sout, 0, sizeof(*sout));
                    sout->utf8_checked = sp->check_utf8;
                    sout->valid_utf8 = sp->check_utf8;
                    sout->committed = 1u;
                    if (sp->check_utf8 && (m2 | m3) != 0u) {
                        rec->aux_flags |= PK_AF_DEFER_UTF8;
                    }
                    if (sp->do_syntax) {
                        if (((m0 & p->surf_win_mask[sp_i][0]) | (m1 & p->surf_win_mask[sp_i][1])) == 0u) {
                            sout->win_best = 0u;
                            sout->win_end = (eval_len >= 64u) ? 64 : (int32_t)eval_len;
                            sout->win_known = 1u;
                        } else {
                            rec->aux_flags |= PK_AF_DEFER_WIN;
                        }
                    }
                    if (((m0 & p->surf_qb_mask[sp_i][0]) | (m1 & p->surf_qb_mask[sp_i][1])) != 0u) {
                        int has_quote = (((m0 & p->surf_qc_mask[sp_i][0]) | (m1 & p->surf_qc_mask[sp_i][1])) != 0u);
                        int has_cmt = 0;
                        if (!has_quote) {
                            if (sp->has_line_open &&
                                (((sp->line_open[0] < 64u ? (m0 >> sp->line_open[0]) : (m1 >> (sp->line_open[0] - 64u))) & 1u) != 0u) &&
                                (((sp->line_open[1] < 64u ? (m0 >> sp->line_open[1]) : (m1 >> (sp->line_open[1] - 64u))) & 1u) != 0u)) {
                                has_cmt = pk_has_line_open(eval_buf, eval_len, sp->line_open[0], sp->line_open[1], sp->except_before_line);
                            }
                            if (!has_cmt && sp->has_block_open &&
                                (((sp->block_open[0] < 64u ? (m0 >> sp->block_open[0]) : (m1 >> (sp->block_open[0] - 64u))) & 1u) != 0u) &&
                                (((sp->block_open[1] < 64u ? (m0 >> sp->block_open[1]) : (m1 >> (sp->block_open[1] - 64u))) & 1u) != 0u)) {
                                has_cmt = pk_has_2byte_seq(eval_buf, eval_len, sp->block_open[0], sp->block_open[1]);
                            }
                        }
                        if (!has_quote && !has_cmt && p->surf_paren_matches_morph[sp_i] && p->act.collect_morph) {
                            rec->aux_flags |= PK_AF_DEFER_IMB;
                        } else {
                            if (has_quote) {
                                int has_infix = 0;
                                if (sp->infix_char != 0u) {
                                    has_infix = (sp->infix_char < 128u)
                                        ? (int)(((sp->infix_char < 64u ? (m0 >> sp->infix_char) : (m1 >> (sp->infix_char - 64u))) & 1u) != 0u)
                                        : 1;
                                }
                                if (!has_infix) {
                                    if (sp->has_line_open &&
                                        (((sp->line_open[0] < 64u ? (m0 >> sp->line_open[0]) : (m1 >> (sp->line_open[0] - 64u))) & 1u) != 0u) &&
                                        (((sp->line_open[1] < 64u ? (m0 >> sp->line_open[1]) : (m1 >> (sp->line_open[1] - 64u))) & 1u) != 0u)) {
                                        has_cmt = pk_has_line_open(eval_buf, eval_len, sp->line_open[0], sp->line_open[1], sp->except_before_line);
                                    }
                                    if (!has_cmt && sp->has_block_open &&
                                        (((sp->block_open[0] < 64u ? (m0 >> sp->block_open[0]) : (m1 >> (sp->block_open[0] - 64u))) & 1u) != 0u) &&
                                        (((sp->block_open[1] < 64u ? (m0 >> sp->block_open[1]) : (m1 >> (sp->block_open[1] - 64u))) & 1u) != 0u)) {
                                        has_cmt = pk_has_2byte_seq(eval_buf, eval_len, sp->block_open[0], sp->block_open[1]);
                                    }
                                }
                            }
                            uint32_t v_imb = 0u;
                            uint8_t q_open = 0u;
                            pk_eval_surface_qb_only(p, sp_i, eval_buf, eval_len, rec->mask, has_quote, has_cmt, &v_imb, &q_open);
                            if (q_open != 0u) {
                                raw_st |= (PK_ST_INVALID | PK_ST_RECOVERED);
                                c->recoveries++;
                            }
                            sout->imbalance = (int32_t)v_imb;
                            sout->unclosed = (uint8_t)(q_open != 0u);
                        }
                    }
                } else if (use_lean) {
                    const pk_role_spec *expr_rs = ((rs->flags & PK_RF_EXPR_OVERFLOW_ONLY) && eval_len >= rs->expr_limit) ? rs : NULL;
                    const pk_role_cold *expr_rc = expr_rs ? &p->role_cold[frole] : NULL;
                    int defer_mode = 0;
                    if (wire_fast) {
                        defer_mode = 2;
                    } else if (const_fast) {
                        defer_mode = 2;
                    } else if (p->act.enabled && (c->fast_sink != 0u) &&
                               (eval_len >= (uint32_t)p->act.min_c99_bytes) &&
                               (eval_len <= 64u) &&
                               (eval_len <= (uint32_t)p->act.parts_short) &&
                               (eval_len <= (uint32_t)p->act.max_bytes) &&
                               (raw_st == 0u) && (c->cur_status == 0u) &&
                               (rec->exact_tok == 0u) &&
                               (scalar_tried || rs->rollup_idx < 0 || eval_len > rs->rollup_limit)) {
                        defer_mode = 1;
                    }
                    int defer_utf8 = !wire_fast && !const_fast && !sampled_c99 &&
                                     p->act.enabled && (c->fast_sink != 0u) &&
                                     (eval_len >= (uint32_t)p->act.min_c99_bytes) &&
                                     (eval_len <= 65535u) &&
                                     (eval_len <= (uint32_t)p->act.max_bytes) &&
                                     (raw_st == 0u) && (c->cur_status == 0u) &&
                                     (rec->exact_tok == 0u) &&
                                     ((rs->flags & PK_RF_EFFECTIVE_ONLY) != 0u);
                    uint8_t deferred_win = 0u;
                    uint8_t deferred_utf8 = 0u;
                    pk_eval_surface_action_lean(p, rs->surf_idx, expr_rs, expr_rc, eval_buf, eval_len, rec->mask, sout, &raw_st, &c->recoveries, &expr_trig_cnt, defer_mode, &deferred_win, defer_utf8, &deferred_utf8);
                    if (deferred_win) {
                        rec->aux_flags |= PK_AF_DEFER_WIN;
                    }
                    if (deferred_utf8) {
                        rec->aux_flags |= PK_AF_DEFER_UTF8;
                    }
                    if (const_fast && raw_st != 0u && p->surfaces[rs->surf_idx]->do_syntax) {
                        /* Rare unclosed quote on an exact-token field: materialize syntax window now. */
                        const uint64_t *wl = p->surf_win_lut[rs->surf_idx];
                        uint64_t wp0 = 0u, wc0 = 0u, wb0 = 0u;
                        int32_t we0 = 0;
                        for (uint32_t wi = 0u; wi < eval_len; wi++) {
                            wc0 += wl[eval_buf[wi]];
                            if ((wi & 31u) == 31u) {
                                if (wi >= 63u) pk_surf_win_consider(wp0, wc0, &wb0, &we0, wi + 1u);
                                wp0 = wc0; wc0 = 0u;
                            }
                        }
                        if (eval_len < 64u || (eval_len & 31u) != 0u) {
                            pk_surf_win_consider(wp0, wc0, &wb0, &we0, eval_len);
                        }
                        sout->win_best = wb0;
                        sout->win_end = we0;
                        sout->win_known = 1u;
                    }
                } else if (eval_len >= 32u) {
                    const uint64_t *em = (rs->flags & PK_RF_EXPR_OVERFLOW_ONLY) ? p->role_cold[frole].expr_trigger_mask : NULL;
                    pk_eval_surface_nolex_hist(p, w, rs->surf_idx, em, eval_buf, eval_len, rec->mask, sout, &raw_st, &c->recoveries, &expr_trig_cnt);
                } else {
                    pk_eval_surface_nolex_short(p->surfaces[rs->surf_idx], eval_buf, eval_len, rec->mask, sout, &raw_st, &c->recoveries);
                }
            }
            if (rs->lex_idx >= 0) {
                int need_lex_now = (need_last != 0) || ((rs->flags & PK_RF_EFFECTIVE_ONLY) == 0u) || ((rs->flags & PK_RF_NEED_LEX_CLASS) != 0u);
                if (!need_lex_now && rs->has_surf_mark) {
                    const pk_role_cold *rc_lex = &p->role_cold[frole];
                    need_lex_now = (((rec->mask[0] & rc_lex->surf_mark_trigger[0]) |
                                     (rec->mask[1] & rc_lex->surf_mark_trigger[1]) |
                                     (rec->mask[2] & rc_lex->surf_mark_trigger[2]) |
                                     (rec->mask[3] & rc_lex->surf_mark_trigger[3])) != 0u);
                }
                if (need_lex_now) {
                    pk_eval_lex(&p->lexicons[rs->lex_idx], eval_buf, eval_len,
                        &sout->words, &sout->classes, rec->mask, 0,
                        p->surf_markers[rs->surf_idx], p->surfaces[rs->surf_idx]->t_interior,
                        p->surf_minimum[rs->surf_idx], &sout->marked);
                    lex_evaluated = 1;
                }
            }
            if ((rec->aux_flags & PK_AF_DEFER_WIN) && (raw_st != 0u || sout->marked != 0u)) {
                if (eval_len <= 64u) {
                    const ragel_c_surface_plan *sp = p->surfaces[rs->surf_idx];
                    uint64_t wb = 0u;
                    for (uint32_t wi = 0u; wi < eval_len; wi++) {
                        wb += sp->fops[eval_buf[wi]].win;
                    }
                    sout->win_best = wb;
                    sout->win_end = (int32_t)eval_len;
                } else {
                    pk_eval_win_only_neon(p, rs->surf_idx, eval_buf, eval_len, &sout->win_best, &sout->win_end);
                }
                sout->win_known = 1u;
                rec->aux_flags &= (uint8_t)~PK_AF_DEFER_WIN;
            }
        }
        rec->surf_idx = sidx;
        rec->rec_flags |= PK_F_HAS_SURFACE;
        c->last_cls = sout->classes;
    } else if (rs->lex_idx >= 0) {
        int wire_nomask = (c->fast_sink != 0u) && ((rs->flags & (PK_RF_ACTION | PK_RF_EXPR_OVERFLOW_ONLY)) == 0u);
        if (link && (rs->flags & PK_RF_PROP_LEX_FUSED) && prop_exact_span && wire_nomask) {
            c->last_cls = prop_id.lex_cls;
            lex_evaluated = 1;
        } else {
            if (!wire_nomask) {
                rec->mask[0] = rec->mask[1] = rec->mask[2] = rec->mask[3] = 0u;
            }
            if (need_last || (rs->flags & PK_RF_EFFECTIVE_ONLY) == 0u) {
                uint64_t tw = 0, tc = 0;
                pk_eval_lex(&p->lexicons[rs->lex_idx], eval_buf, eval_len, &tw, &tc, rec->mask, !wire_nomask, 0u, 0u, 0, NULL);
                c->last_cls = tc;
                lex_evaluated = 1;
            } else {
                if (!wire_nomask) {
                    for (uint32_t i = 0; i < eval_len; i++) {
                        uint8_t b = eval_buf[i];
                        rec->mask[b >> 6] |= UINT64_C(1) << (b & 63u);
                    }
                }
                c->last_cls = 0;
            }
        }
    } else {
        int wire_nomask = (c->fast_sink != 0u) && ((rs->flags & (PK_RF_ACTION | PK_RF_EXPR_OVERFLOW_ONLY)) == 0u);
        if (!wire_nomask) {
            rec->mask[0] = rec->mask[1] = rec->mask[2] = rec->mask[3] = 0u;
            for (uint32_t i = 0; i < eval_len; i++) {
                uint8_t b = eval_buf[i];
                rec->mask[b >> 6] |= UINT64_C(1) << (b & 63u);
            }
        }
        c->last_cls = 0;
    }
wire_surface_done:

    /* Mask- and histogram-count-gated overflowOnly expression depth check (0 extra pass on 99.8%!). */
    if ((rs->flags & PK_RF_EXPR_OVERFLOW_ONLY) && eval_len >= rs->expr_limit) {
        const pk_role_cold *rc_expr = &p->role_cold[frole];
        uint32_t budget = (rs->expr_limit > rs->expr_max_prec) ? (uint32_t)(rs->expr_limit - rs->expr_max_prec) : 1u;
        int has_expr_open = (rs->expr_open != 0u) &&
            ((rec->mask[rs->expr_open >> 6] >> (rs->expr_open & 63u)) & 1u) != 0u;
        if ((expr_trig_cnt >= budget || has_expr_open) &&
            ((rec->mask[0] & rc_expr->expr_trigger_mask[0]) |
             (rec->mask[1] & rc_expr->expr_trigger_mask[1]) |
             (rec->mask[2] & rc_expr->expr_trigger_mask[2]) |
             (rec->mask[3] & rc_expr->expr_trigger_mask[3])) != 0u &&
            pk_expr_may_overflow(p, rs, rec->mask, eval_buf, eval_len)) {
            /* Roll back surface & inline decode and defer this single field to Go. */
            if (rec->rec_flags & PK_F_HAS_SURFACE) {
                w->surf_len--;
                rec->surf_idx = -1;
                rec->rec_flags &= (uint16_t)~PK_F_HAS_SURFACE;
            }
            if (forked_inline) {
                w->dec_len = (uint32_t)rec->dec_off;
                rec->dec_off = -1;
                rec->dec_len = 0;
            }
            c->recoveries = prev_recoveries;
            rec->view = rs->derived_view;
            rec->raw_status = c->cur_status;
            rec->field_status = c->cur_status;
            rec->outcome = PK_OUT_GO_FIELD;
            c->status |= rec->field_status;
            return;
        }
    }

    /* Update shared derived budget for derived roles. */
    if (rs->flags & PK_RF_DERIVED) {
        if (forked_inline) {
            c->derived_used += eval_len;
            rec->view = rs->derived_view;
        } else {
            c->derived_used += flen;
            rec->rec_flags |= PK_F_ALIAS;
            rec->view = rs->derived_view;
        }
    }

    /* Apply isolated syntax status rule matching MachineCursor.commit. */
    uint8_t field_st = c->cur_status | raw_st;
    if ((rs->flags & PK_RF_ISOLATED) && (rs->flags & PK_RF_DERIVED)) {
        field_st = (uint8_t)(c->cur_status | (field_st & ~(PK_ST_INVALID | PK_ST_RECOVERED)));
    }
    rec->raw_status = raw_st;
    rec->field_status = field_st;
    c->status |= field_st;

    /* Classify outcome & evaluate compact terminal scalar when <= rollup_limit. */
    if ((rs->flags & PK_RF_ACTION) == 0u) {
        rec->outcome = PK_OUT_WIRE;
        return;
    }
    if (flen == 0u) {
        if ((rs->flags & PK_RF_EFFECTIVE) != 0u) {
            rec->outcome = PK_OUT_EMPTY;
        } else {
            if (rec->rec_flags & PK_F_HAS_SURFACE) {
                w->surf_len--;
                rec->surf_idx = -1;
                rec->rec_flags &= (uint16_t)~PK_F_HAS_SURFACE;
            }
            rec->outcome = PK_OUT_GO_FIELD;
        }
        return;
    }
    if (sampled_c99) {
        rec->outcome = PK_OUT_ACTION_SAMPLED;
        return;
    }
    if (field_st == 0u && rec->exact_tok != 0u) {
        rec->outcome = PK_OUT_CONSTANT;
        return;
    }
    if (!scalar_tried && (c->fast_sink == 0u || (field_st == 0u && raw_st == 0u)) && rs->rollup_idx >= 0 && rs->forms_idx >= 0 && rs->word_idx >= 0 && eval_len <= rs->rollup_limit) {
        const pk_rollup_plan *rp = &p->rollups[rs->rollup_idx];
        if (((rec->mask[0] & ~rp->valid_mask[0]) |
             (rec->mask[1] & ~rp->valid_mask[1]) |
             (rec->mask[2] & ~rp->valid_mask[2]) |
             (rec->mask[3] & ~rp->valid_mask[3])) == 0u) {
            if (!pk_ensure_scalar_cap(w)) {
                pk_fallback(c, 14);
                return;
            }
            int32_t sc_idx = (int32_t)w->scalar_len;
            pk_scalar_out *scout = &w->out_scalars[sc_idx];
            int complete = pk_eval_terminal(
                p, w,
                &p->forms[rs->forms_idx],
                &p->words[rs->word_idx],
                rp,
                (uint8_t)((rs->flags & PK_RF_RETIRE_DEAD) != 0u),
                eval_buf, eval_len, c->fast_sink, scout, NULL, NULL
            );
            if (complete) {
                /* Lazily evaluate lexicon ONLY when whole-word trigram hit or partitioned rollup could inspect v.Words/v.Classes! */
                pk_surface_out *sout_ptr = (rec->surf_idx >= 0) ? &w->out_surfs[rec->surf_idx] : NULL;
                if (!lex_evaluated && rs->lex_idx >= 0 && ((scout->word_whole && scout->word_hits != 0u) || scout->partitioned) && sout_ptr != NULL) {
                    uint64_t tw = 0, tc = 0;
                    uint64_t dmask[4] = {0, 0, 0, 0};
                    pk_eval_lex(&p->lexicons[rs->lex_idx], eval_buf, eval_len, &tw, &tc, dmask, 0, 0u, 0u, 0, NULL);
                    sout_ptr->words = tw;
                    sout_ptr->classes = tc;
                }
                int admit = pk_scalar_admitted(p, scout, sout_ptr, eval_len);
                if (admit) {
                    scout->admit_kind = p->scalar_admit.enabled ? (uint8_t)admit : 0u;
                    w->scalar_len++;
                    if (scout->sketch_deferred) {
                        w->sketch_keys_len += scout->sketch_key_len;
                    }
                    rec->scalar_idx = sc_idx;
                    rec->rec_flags |= PK_F_HAS_SCALAR;
                    rec->outcome = PK_OUT_SCALAR_READY;
                    return;
                }
            }
        }
    }
    rec->outcome = PK_OUT_ACTION_NEED;
    if (p->act.enabled &&
        (rs->flags & PK_RF_EFFECTIVE_ONLY) != 0u &&
        (rec->rec_flags & PK_F_HAS_SURFACE) != 0u && rec->surf_idx >= 0 &&
        eval_len >= (uint32_t)p->act.min_c99_bytes &&
        eval_len <= 65535u &&
        eval_len <= (uint32_t)p->act.max_bytes) {
        const pk_surface_out *so_chk = &w->out_surfs[rec->surf_idx];
        int can_exec = 0;
        if (eval_len <= (uint32_t)p->act.parts_short) {
            can_exec = (so_chk->committed != 0u && so_chk->marked == 0u);
        } else if (c->fast_sink != 0u && p->act.part_plan != NULL &&
                   p->act.part_retain_primary == 0u && so_chk->committed != 0u) {
            uint8_t pu = 0u;
            int32_t pi = 0;
            int msurf = (rs->surf_idx >= 0 && rs->surf_idx < (int16_t)PK_MAX_SURF &&
                         ((p->act.part_matches_surf_mask & (uint16_t)(1u << rs->surf_idx)) != 0u));
            int pr = pk_check_single_plain_part(&p->act, rec->mask, eval_buf, (int32_t)eval_len, msurf, &pu, &pi);
            if (pr == 1 && (rec->aux_flags & PK_AF_DEFER_IMB) != 0u) {
                w->out_surfs[rec->surf_idx].imbalance = (int32_t)pk_eval_surface_paren_only(p, rs->surf_idx, eval_buf, eval_len);
                rec->aux_flags &= (uint8_t)~PK_AF_DEFER_IMB;
            }
            if (pr == 2 || (pr == 1 && pu == so_chk->unclosed && pi == so_chk->imbalance)) {
                can_exec = 1;
            }
        }
        if (can_exec && pk_ensure_action_cap(w)) {
            w->action_idxs[w->action_len++] = (int32_t)(w->out_len - 1u);
            return;
        }
    }
    if ((rec->aux_flags & (PK_AF_DEFER_UTF8 | PK_AF_DEFER_IMB | PK_AF_DEFER_WIN)) != 0u && rec->surf_idx >= 0 && rs->surf_idx >= 0) {
        pk_materialize_deferred_surf(p, rs->surf_idx, eval_buf, eval_len, rec, &w->out_surfs[rec->surf_idx]);
    }
}

static inline void pk_enter_scope(pk_ctx *c, uint8_t tag, uint16_t to_state, uint16_t zero_state) {
    const pk_plan *p = c->p;
    if (c->nest_depth >= p->max_depth || c->nest_depth >= PK_MAX_NESTING) {
        c->status |= (PK_ST_OVERFLOW | PK_ST_RECOVERED);
        c->state = zero_state;
        return;
    }
    c->nest_serial++;
    pk_nest_frame nf;
    memset(&nf, 0, sizeof(nf));
    nf.id = c->nest_serial;
    nf.after = to_state;
    nf.tag = tag;
    if (c->nest_depth > 0u) {
        const pk_nest_frame *prev = &c->nest[c->nest_depth - 1u];
        nf.key_role = prev->key_role;
        nf.key_ord = prev->key_ord;
        nf.key_start = prev->key_start;
        nf.key_end = prev->key_end;
    }
    c->nest[c->nest_depth++] = nf;
}

static inline void pk_leave_scope(pk_ctx *c, uint8_t tag, uint16_t to_state) {
    if (c->nest_depth == 0u) {
        c->status |= (PK_ST_INVALID | PK_ST_RECOVERED);
        c->state = to_state;
        return;
    }
    c->nest_depth--;
    const pk_nest_frame *top = &c->nest[c->nest_depth];
    if (top->tag != tag) {
        c->status |= (PK_ST_INVALID | PK_ST_RECOVERED);
    }
    c->state = top->after;
}

static inline void pk_take_byte_at(pk_ctx *c, uint16_t role, int32_t at) {
    if (!c->active) {
        c->active = 1u;
        c->cur_role = role;
        c->cur_start = at;
        c->cur_end = at;
        c->cur_status = 0u;
        c->pad_runs = 0u;
        c->pad_last = 0u;
    } else if (c->cur_role != role) {
        c->status |= (PK_ST_INVALID | PK_ST_RECOVERED);
        pk_commit_field(c, 0u, 0, 0, 1);
        if (c->fallback) return;
        c->active = 1u;
        c->cur_role = role;
        c->cur_start = at;
        c->cur_end = at;
        c->cur_status = 0u;
        c->pad_runs = 0u;
        c->pad_last = 0u;
    }
    if (c->pad_runs != 0u) {
        c->pad_runs = 0u;
        c->cur_end = at;
    }
    if (c->cur_end != at) {
        pk_fallback(c, 20);
        return;
    }
    c->cur_end = at + 1;
}

static void pk_save_token(pk_ctx *c, uint8_t b) {
    const pk_delim_plan *dp = &c->p->delim;
    if (!dp->enabled || c->delim_bad) return;
    if (c->delim_sealed) {
        c->delim_bad = 1u;
        c->status |= (PK_ST_AMBIGUOUS | PK_ST_INVALID);
    } else if (c->delim_n >= (int32_t)dp->limit) {
        c->delim_bad = 1u;
        c->status |= (PK_ST_OVERFLOW | PK_ST_INVALID);
    } else if (b == dp->line_end || (dp->before_end != 0u && b == dp->before_end)) {
        c->delim_bad = 1u;
        c->status |= PK_ST_INVALID;
    } else {
        c->w->delim_token[c->delim_n++] = b;
    }
}

static void pk_seal_token(pk_ctx *c) {
    if (!c->p->delim.enabled) return;
    if (c->delim_n == 0 || c->delim_sealed || c->delim_bad) {
        c->delim_bad = 1u;
        c->status |= PK_ST_INVALID;
        return;
    }
    c->delim_sealed = 1u;
}

static inline void pk_delim_hold(pk_ctx *c, uint8_t b, int32_t at) {
    c->w->delim_pending[c->delim_held] = b;
    c->w->delim_pos[c->delim_held] = at;
    c->delim_held++;
}

static void pk_release_marker(pk_ctx *c) {
    int32_t saved_pos = c->pos;
    c->delim_miss = 1u;
    for (int32_t i = 0; i < c->delim_held; i++) {
        int32_t at = c->w->delim_pos[i];
        c->pos = at;
        pk_take_byte_at(c, c->delim_role, at);
        if (c->fallback) {
            c->pos = saved_pos;
            return;
        }
    }
    c->pos = saved_pos;
    c->delim_held = 0;
}

static void pk_delim_literal(pk_ctx *c, uint8_t b, int32_t at) {
    const pk_delim_plan *dp = &c->p->delim;
    if (!c->delim_miss) {
        int32_t n = (int32_t)dp->prefix_len + c->delim_n;
        int ok = 0;
        if (c->delim_matched < (int32_t)dp->prefix_len) {
            ok = (b == dp->prefix[c->delim_matched]);
        } else if (c->delim_matched < n) {
            ok = (b == c->w->delim_token[c->delim_matched - (int32_t)dp->prefix_len]);
        } else if (c->delim_suffix == 0 && c->delim_matched == n && b == dp->final_sfx[0]) {
            c->delim_suffix++;
            ok = 1;
        } else if (c->delim_suffix > 0 && c->delim_suffix < (int32_t)dp->final_len) {
            if (b == dp->final_sfx[c->delim_suffix]) {
                c->delim_suffix++;
                ok = 1;
            }
        } else {
            ok = (dp->pad[b] != 0u);
        }
        if (ok && c->delim_held < (int32_t)PK_MAX_DELIM_PENDING) {
            c->delim_matched++;
            pk_delim_hold(c, b, at);
            return;
        }
        if (ok) {
            c->status |= (PK_ST_OVERFLOW | PK_ST_RECOVERED);
        }
        pk_release_marker(c);
        if (c->fallback) return;
    }
    int32_t saved_pos = c->pos;
    c->pos = at;
    pk_take_byte_at(c, c->delim_role, at);
    c->pos = saved_pos;
}

static int pk_end_marker(pk_ctx *c, int eof) {
    const pk_delim_plan *dp = &c->p->delim;
    if (c->delim_miss || c->delim_matched < (int32_t)dp->prefix_len + c->delim_n ||
        (c->delim_suffix > 0 && c->delim_suffix != (int32_t)dp->final_len)) {
        pk_release_marker(c);
        c->delim_miss = 0u;
        c->delim_matched = 0;
        c->delim_suffix = 0;
        return 0;
    }
    int final = (c->delim_suffix != 0);
    if (c->active) {
        pk_commit_field(c, 0u, 0, 0, 1);
        if (c->fallback) return 1;
    } else if (dp->emit_empty && (c->delim_started || dp->tag == 0u)) {
        int32_t saved_pos = c->pos;
        c->pos = c->delim_start;
        pk_commit_field(c, c->delim_role, 0, 0, 1);
        c->pos = saved_pos;
        if (c->fallback) return 1;
    }
    if (dp->tag != 0u && c->delim_started) {
        pk_leave_scope(c, dp->tag, dp->done_state);
    }
    if (final) {
        c->state = dp->done_state;
    } else {
        c->state = dp->more_state;
        if (dp->tag != 0u) {
            pk_enter_scope(c, dp->tag, dp->more_state, dp->done_state);
        }
        if (eof) {
            c->status |= PK_ST_PARTIAL;
        }
    }
    c->delim_matched = 0;
    c->delim_suffix = 0;
    c->delim_held = 0;
    c->delim_started = (uint8_t)(!final);
    c->delim_leading = 0u;
    c->delim_role = 0u;
    return 1;
}

static void pk_delimited(pk_ctx *c, uint16_t role, uint8_t b) {
    const pk_delim_plan *dp = &c->p->delim;
    if (!dp->enabled || c->delim_bad || !c->delim_sealed) {
        c->status |= (PK_ST_INVALID | PK_ST_RECOVERED);
        pk_take_byte_at(c, role, c->pos);
        return;
    }
    if (c->delim_role == 0u) {
        c->delim_role = role;
        c->delim_start = c->pos;
    }
    if (b == dp->line_end) {
        if (!pk_end_marker(c, 0)) {
            if (c->fallback) return;
            if (c->delim_leading) {
                pk_delim_hold(c, dp->before_end, c->delim_leading_at);
            }
            pk_delim_hold(c, b, c->pos);
        }
        c->delim_leading = 0u;
        return;
    }
    if (c->delim_leading) {
        pk_delim_literal(c, dp->before_end, c->delim_leading_at);
        c->delim_leading = 0u;
        if (c->fallback) return;
    }
    if (dp->before_end != 0u && b == dp->before_end) {
        c->delim_leading = 1u;
        c->delim_leading_at = c->pos;
    } else {
        pk_delim_literal(c, b, c->pos);
    }
}

static void pk_flush_delimiter(pk_ctx *c) {
    if (c->delim_leading) {
        pk_delim_literal(c, c->p->delim.before_end, c->delim_leading_at);
        c->delim_leading = 0u;
    }
    pk_release_marker(c);
    c->delim_role = 0u;
}

static void pk_end_delimiter(pk_ctx *c) {
    if (c->delim_leading) {
        pk_delim_literal(c, c->p->delim.before_end, c->delim_leading_at);
        c->delim_leading = 0u;
        if (c->fallback) return;
    }
    if (!pk_end_marker(c, 1)) {
        c->delim_role = 0u;
        c->status |= PK_ST_PARTIAL;
    }
}

static void pk_run_ops(pk_ctx *c, uint32_t op_start, uint16_t op_len, uint8_t b, int edge_need_last) {
    const pk_plan *p = c->p;
    for (uint16_t i = 0; i < op_len; i++) {
        const pk_instr *o = &p->instrs[op_start + i];
        if ((c->flags & o->require_mask) != o->require_mask ||
            (c->flags & o->exclude_mask) != 0u ||
            (o->class_mask != 0u && (c->last_cls & o->class_mask) == 0u)) {
            continue;
        }
        switch (o->kind) {
        case PK_OP_TAKE: {
            uint16_t role = (uint16_t)o->arg;
            if (!c->active) {
                pk_begin_field(c, role);
            } else if (c->cur_role != role) {
                c->status |= (PK_ST_INVALID | PK_ST_RECOVERED);
                pk_commit_field(c, 0u, 0, 0, 1);
                if (c->fallback) return;
                pk_begin_field(c, role);
            }
            if (c->pad_runs != 0u) {
                c->pad_runs = 0u;
                c->cur_end = c->pos;
            }
            if (c->cur_end != c->pos) {
                /* Discontinuous field gap -> fallback. */
                pk_fallback(c, 20);
                return;
            }
            c->cur_end = c->pos + 1;
            break;
        }
        case PK_OP_PAD: {
            uint16_t role = (uint16_t)o->arg;
            if (!c->active) {
                pk_begin_field(c, role);
            } else if (c->cur_role != role) {
                c->status |= (PK_ST_INVALID | PK_ST_RECOVERED);
                break;
            }
            if (c->pad_runs == 0u || c->pad_last != b) {
                if (c->pad_runs >= 32u) {
                    pk_fallback(c, 21);
                    return;
                }
                c->pad_runs++;
                c->pad_last = b;
            }
            break;
        }
        case PK_OP_EMIT:
            pk_commit_field(c, (uint16_t)o->arg, 0, 0, edge_need_last);
            if (c->fallback) return;
            break;
        case PK_OP_LINK:
            pk_commit_field(c, (uint16_t)o->arg, 1, b, edge_need_last);
            if (c->fallback) return;
            break;
        case PK_OP_FLUSH:
            pk_commit_field(c, 0u, 0, 0, edge_need_last);
            if (c->fallback) return;
            break;
        case PK_OP_PROBE: {
            c->last_cls = 0u;
            if (c->active) {
                const pk_role_spec *rs = &p->roles[c->cur_role];
                if (rs->lex_idx >= 0) {
                    uint64_t tw = 0, tc = 0;
                    uint64_t dmask[4] = {0, 0, 0, 0};
                    uint32_t flen = (uint32_t)(c->cur_end - c->cur_start);
                    pk_eval_lex(&p->lexicons[rs->lex_idx], c->src + c->cur_start, flen, &tw, &tc, dmask, 0, 0u, 0u, 0, NULL);
                    c->last_cls = tc;
                }
            }
            break;
        }
        case PK_OP_MARK:
            c->flags |= o->arg;
            break;
        case PK_OP_FORGET:
            c->flags &= ~o->arg;
            break;
        case PK_OP_JUMP:
            c->state = o->to_state;
            break;
        case PK_OP_REPORT:
            c->status |= (uint8_t)o->arg;
            break;
        case PK_OP_DIGIT: {
            if (c->bad_number) break;
            int base = (int)o->arg;
            int d = -1;
            if (b >= '0' && b <= '9') d = (int)(b - '0');
            else if (b >= 'a' && b <= 'f') d = (int)(b - 'a' + 10);
            else if (b >= 'A' && b <= 'F') d = (int)(b - 'A' + 10);
            if (d < 0 || d >= base) {
                c->status |= PK_ST_INVALID;
                c->bad_number = 1u;
                break;
            }
            if (c->number > (INT32_MAX - d) / base) {
                c->status |= (PK_ST_OVERFLOW | PK_ST_INVALID);
                c->bad_number = 1u;
                break;
            }
            c->number = c->number * base + d;
            c->have_number = 1u;
            break;
        }
        case PK_OP_BOUND: {
            if (c->counted || !c->have_number || c->bad_number) {
                c->status |= (PK_ST_INVALID | PK_ST_PARTIAL);
                c->done = 1u;
                return;
            }
            c->remaining = c->number;
            c->number = 0;
            c->have_number = 0u;
            if (c->resume != 0u) {
                c->state = c->resume;
                c->resume = 0u;
            }
            if (c->remaining > 0) {
                c->after = o->to_state;
                c->counted = 1u;
                break;
            }
            /* Zero-length bound: run EOF at logical boundary. */
            c->pos++;
            if (c->delim_role != 0u) {
                pk_end_delimiter(c);
                if (c->fallback) {
                    c->pos--;
                    return;
                }
            }
            uint16_t eof_id = p->eof_edge[c->state];
            if (eof_id == 0u) {
                if (c->delim_role != 0u) pk_flush_delimiter(c);
                c->status |= (PK_ST_PARTIAL | p->short_status);
                if (p->short_status && c->active) {
                    c->cur_status |= (PK_ST_PARTIAL | p->short_status);
                    pk_commit_field(c, 0u, 0, 0, 0);
                }
            } else {
                const pk_edge *ee = &p->edges[eof_id];
                pk_run_ops(c, ee->op_start, ee->op_len, 0, (int)ee->need_last);
            }
            c->pos--;
            c->done = 1u;
            return;
        }
        case PK_OP_ENTER:
            pk_enter_scope(c, (uint8_t)o->arg, o->to_state, o->zero_state);
            break;
        case PK_OP_LEAVE:
            pk_leave_scope(c, (uint8_t)o->arg, o->to_state);
            break;
        case PK_OP_SAVE_TOKEN:
            pk_save_token(c, b);
            break;
        case PK_OP_SEAL_TOKEN:
            pk_seal_token(c);
            break;
        case PK_OP_DELIMITED:
            pk_delimited(c, (uint16_t)o->arg, b);
            if (c->fallback) return;
            break;
        case PK_OP_ENVELOPE:
            /* Caller verified envelope.sink == nil; envelope begin is a no-op. */
            break;
        case PK_OP_STOP:
            c->done = 1u;
            return;
        case PK_OP_RECOVER:
            if (c->active) {
                c->cur_status |= (PK_ST_INVALID | PK_ST_RECOVERED);
                c->recoveries++;
                pk_commit_field(c, 0u, 0, 0, edge_need_last);
                if (c->fallback) return;
            }
            c->nest_depth = 0u;
            c->status |= (PK_ST_INVALID | PK_ST_RECOVERED);
            break;
        case PK_OP_DISCARD_PAD:
            if (c->active && c->cur_end == c->cur_start && c->pad_runs != 0u) {
                c->pad_runs = 0u;
                c->pad_last = 0u;
                c->active = 0u;
                c->cur_role = 0u;
                c->cur_status = 0u;
                c->expect_role = 0u;
            }
            break;
        default:
            /* PK_OP_SEGMENT */
            pk_fallback(c, (int32_t)(100 + o->kind));
            return;
        }
    }
}

void ragel_pk_fill_surface(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    int32_t field_idx,
    const uint8_t * restrict src
) {
    if (!p || !w || field_idx < 0 || (uint32_t)field_idx >= w->out_len) return;
    pk_field_rec *rec = &w->out_fields[field_idx];
    if ((rec->aux_flags & (PK_AF_SKIP_SURF | PK_AF_DEFER_UTF8 | PK_AF_DEFER_IMB | PK_AF_DEFER_WIN)) == 0u || rec->surf_idx < 0) return;
    const pk_role_spec *rs = &p->roles[rec->role];
    if (rs->surf_idx < 0) return;
    const uint8_t *eval_buf = (rec->dec_off >= 0) ? (w->dec_arena + rec->dec_off) : (src + rec->raw_start);
    uint32_t eval_len = (rec->dec_off >= 0) ? (uint32_t)rec->dec_len : (rec->raw_end - rec->raw_start);
    pk_surface_out *sout = &w->out_surfs[rec->surf_idx];
    if ((rec->aux_flags & PK_AF_SKIP_SURF) == 0u) {
        pk_materialize_deferred_surf(p, rs->surf_idx, eval_buf, eval_len, rec, sout);
        return;
    }
    uint64_t saved_words = sout->words;
    uint64_t saved_classes = sout->classes;
    uint8_t dummy_st = 0u;
    int32_t dummy_rec = 0;
    if (eval_len >= 32u) {
        pk_eval_surface_nolex_hist(p, w, rs->surf_idx, NULL, eval_buf, eval_len, rec->mask, sout, &dummy_st, &dummy_rec, NULL);
    } else {
        pk_eval_surface_nolex_short(p->surfaces[rs->surf_idx], eval_buf, eval_len, rec->mask, sout, &dummy_st, &dummy_rec);
    }
    sout->words = saved_words;
    sout->classes = saved_classes;
    rec->aux_flags &= (uint8_t)~(PK_AF_SKIP_SURF | PK_AF_DEFER_UTF8 | PK_AF_DEFER_IMB | PK_AF_DEFER_WIN);
}

#ifdef PK_HAS_NEON
static RAGEL_NOINLINE int32_t pk_scan_span_neon(
    const uint8_t * restrict src,
    int32_t q,
    int32_t stop,
    const uint8_t * restrict stop_bm
) {
    static const uint8_t bit_lut_arr[16] = {1,2,4,8,16,32,64,128, 0,0,0,0,0,0,0,0};
    const uint8x16_t bit_lut = vld1q_u8(bit_lut_arr);
    const uint8x16_t mask7 = vdupq_n_u8(7u);
    uint8x16x2_t bm2;
    bm2.val[0] = vld1q_u8(stop_bm);
    bm2.val[1] = vld1q_u8(stop_bm + 16);
    while (q + 32 <= stop) {
        uint8x16_t v0 = vld1q_u8(src + q);
        uint8x16_t v1 = vld1q_u8(src + q + 16);
        uint8x16_t hit0 = vtstq_u8(vqtbl2q_u8(bm2, vshrq_n_u8(v0, 3)), vqtbl1q_u8(bit_lut, vandq_u8(v0, mask7)));
        uint8x16_t hit1 = vtstq_u8(vqtbl2q_u8(bm2, vshrq_n_u8(v1, 3)), vqtbl1q_u8(bit_lut, vandq_u8(v1, mask7)));
        if (RAGEL_UNLIKELY(vmaxvq_u8(vorrq_u8(hit0, hit1)) != 0u)) {
            uint64_t hm0 = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit0), 4)), 0);
            if (hm0 != 0u) return q + (int32_t)(__builtin_ctzll(hm0) >> 2);
            uint64_t hm1 = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit1), 4)), 0);
            return q + 16 + (int32_t)(__builtin_ctzll(hm1) >> 2);
        }
        q += 32;
    }
    if (q + 16 <= stop) {
        uint8x16_t v = vld1q_u8(src + q);
        uint8x16_t hit = vtstq_u8(vqtbl2q_u8(bm2, vshrq_n_u8(v, 3)), vqtbl1q_u8(bit_lut, vandq_u8(v, mask7)));
        if (vmaxvq_u8(hit) != 0u) {
            uint64_t hm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)), 0);
            return q + (int32_t)(__builtin_ctzll(hm) >> 2);
        }
        q += 16;
    }
    if (q < stop) {
        int32_t tail = stop - 16;
        uint8x16_t v = vld1q_u8(src + tail);
        uint8x16_t hit = vtstq_u8(vqtbl2q_u8(bm2, vshrq_n_u8(v, 3)), vqtbl1q_u8(bit_lut, vandq_u8(v, mask7)));
        if (vmaxvq_u8(hit) != 0u) {
            uint64_t hm = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)), 0);
            return tail + (int32_t)(__builtin_ctzll(hm) >> 2);
        }
        return stop;
    }
    return q;
}
#endif

void ragel_pk_run_packet(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    const uint8_t * restrict src,
    int32_t len,
    uint8_t fast_sink,
    pk_run_result * restrict res
) {
    if (!res) return;
    memset(res, 0, sizeof(*res));
    if (!p || !w || len < 0 || (len > 0 && !src)) {
        res->fallback = 1u;
        res->fallback_reason = 1;
        return;
    }

    w->out_len = 0u;
    w->surf_len = 0u;
    w->scalar_len = 0u;
    w->zero_len = 0u;
    w->dec_zero_len = 0u;
    w->compact_len = 0u;
    w->compact_chain_len = 0u;
    w->dec_zero_buf_len = 0u;
    w->action_len = 0u;
    w->action_pos = 0u;
    w->dec_len = 0u;
    w->sketch_keys_len = 0u;
    w->last_fast_sink = fast_sink;
    w->list_used_mask = 0u;
    w->list_space_used = 0u;

    pk_ctx c;
    memset(&c, 0, offsetof(pk_ctx, nest));
    c.p = p;
    c.w = w;
    c.src = src;
    c.len = len;
    c.fast_sink = fast_sink;
    c.state = p->start_state;
    c.cur_prop.exact_idx = -1;
    c.outer_prop.exact_idx = -1;
    c.list_equal = -1;

    const uint8_t * restrict eq = p->eq_class;
    const uint16_t * restrict trans = p->trans;
    const pk_edge * restrict edges = p->edges;
    const uint32_t ncls = (uint32_t)p->num_classes;
#ifdef PK_HAS_NEON
    const pk_span_accel * restrict span_accel = p->span_accel;
#endif

    while (c.pos < len && !c.done) {
        uint8_t b = src[c.pos];
        uint32_t row_off = (uint32_t)c.state * ncls;
        uint16_t eid = trans[row_off + (uint32_t)eq[b]];
        const pk_edge *e = &edges[eid];
        int bounded = c.counted;

        if (e->fast_kind == PK_EDGE_TAKE) {
            uint16_t trole = e->take_role;
            if (!c.active) {
                pk_begin_field(&c, trole);
            } else if (c.cur_role != trole) {
                c.status |= (PK_ST_INVALID | PK_ST_RECOVERED);
                pk_commit_field(&c, 0u, 0, 0, 1);
                if (c.fallback) goto do_fallback;
                pk_begin_field(&c, trole);
            }
            if (c.pad_runs != 0u) {
                c.pad_runs = 0u;
                c.cur_end = c.pos;
            }
            if (c.cur_end != c.pos) {
                pk_fallback(&c, 22);
                goto do_fallback;
            }
            c.state = e->next_state;
            c.pos++;
            c.cur_end = c.pos;
            if (bounded) {
                c.remaining--;
                if (c.remaining == 0) {
                    c.counted = 0u;
                    if (c.after == 0u) {
                        goto finish_eof;
                    }
                    c.resume = c.state;
                    c.state = c.after;
                    continue;
                }
            }
            /* Tight self-loop span scan (L1D-hot trans table, zero per-byte field logic!). */
            if (c.pos < len) {
                int32_t stop = len;
                if (bounded) {
                    int32_t lim = c.pos + c.remaining - 1;
                    if (lim < stop) stop = lim;
                }
                if (c.pos < stop) {
                    uint32_t lrow = (uint32_t)c.state * ncls;
                    uint16_t leid = trans[lrow + (uint32_t)eq[src[c.pos]]];
                    const pk_edge *le = &edges[leid];
                    if (le->fast_kind == PK_EDGE_TAKE && le->take_role == trole && le->next_state == c.state) {
                        int32_t p0 = c.pos;
                        if (p->row_universal[c.state]) {
                            c.pos = stop;
                        } else {
                            int32_t q = p0 + 1;
#ifdef PK_HAS_NEON
                            const pk_span_accel *sa = &span_accel[c.state];
                            if (sa->edge_id == leid && q + 16 <= stop) {
                                q = pk_scan_span_neon(src, q, stop, sa->stop_bm);
                            } else
#endif
                            {
                                while (q < stop && trans[lrow + (uint32_t)eq[src[q]]] == leid) {
                                    q++;
                                }
                            }
                            c.pos = q;
                        }
                        c.cur_end = c.pos;
                        if (bounded) {
                            c.remaining -= (c.pos - p0);
                        }
                    }
                }
            }
            continue;
        }

        if (e->fast_kind == PK_EDGE_NOP) {
            c.state = e->fast_next;
            c.flags = (c.flags & ~e->fast_forget) | e->fast_mark;
            c.status |= e->fast_report;
            c.pos++;
            if (bounded) {
                c.remaining--;
                if (c.remaining == 0) {
                    c.counted = 0u;
                    if (c.after == 0u) goto finish_eof;
                    c.resume = c.state;
                    c.state = c.after;
                    continue;
                }
            }
            /* Tight NOP chain loop. */
            int32_t nlim = len;
            if (bounded) {
                int32_t rem = c.pos + c.remaining - 1;
                if (rem < nlim) nlim = rem;
            }
            int32_t p0 = c.pos;
            while (c.pos < nlim) {
                const pk_edge *ne = &edges[trans[(uint32_t)c.state * ncls + (uint32_t)eq[src[c.pos]]]];
                if (ne->fast_kind != PK_EDGE_NOP) break;
                c.state = ne->fast_next;
                c.flags = (c.flags & ~ne->fast_forget) | ne->fast_mark;
                c.status |= ne->fast_report;
                c.pos++;
            }
            if (bounded && c.pos > p0) {
                c.remaining -= (c.pos - p0);
            }
            continue;
        }

        if (e->fast_kind == PK_EDGE_COMMIT) {
            c.state = e->fast_next;
            c.flags = (c.flags & ~e->fast_forget) | e->fast_mark;
            c.status |= e->fast_report;
            int need_last = (e->need_last != 0u) || ((c.flags & e->need_last_flags) != 0u);
            pk_commit_field(&c, e->fast_role, (int)e->fast_link, e->fast_link ? b : 0u, need_last);
            if (c.fallback) goto do_fallback;
            c.pos++;
            if (bounded && !c.done) {
                c.remaining--;
                if (c.remaining == 0) {
                    c.counted = 0u;
                    if (c.after == 0u) goto finish_eof;
                    c.resume = c.state;
                    c.state = c.after;
                }
            }
            continue;
        }

        if (e->fast_kind == PK_EDGE_DELIM) {
            c.state = e->next_state;
            pk_delimited(&c, e->delim_role, b);
            if (c.fallback) goto do_fallback;
            c.pos++;
            if (bounded && !c.done) {
                c.remaining--;
                if (c.remaining == 0) {
                    c.counted = 0u;
                    if (c.after == 0u) goto finish_eof;
                    c.resume = c.state;
                    c.state = c.after;
                    continue;
                }
            }
            /* Fast memchr line-end jump inside a non-matching delimited body line! */
            if (!c.done && p->delim.enabled && c.delim_miss != 0u && c.delim_sealed != 0u &&
                !c.delim_bad && !c.delim_leading && c.delim_role != 0u &&
                c.active && c.cur_role == c.delim_role && c.pad_runs == 0u && c.cur_end == c.pos &&
                p->row_universal[c.state]) {
                uint16_t deid = trans[(uint32_t)c.state * ncls + (uint32_t)eq[0]];
                const pk_edge *de = &edges[deid];
                if (de->fast_kind == PK_EDGE_DELIM && de->delim_role == c.delim_role && de->next_state == c.state) {
                    int32_t stop = len;
                    if (bounded) {
                        int32_t lim = c.pos + c.remaining - 1;
                        if (lim < stop) stop = lim;
                    }
                    if (c.pos < stop) {
                        const uint8_t *hit = (const uint8_t *)memchr(src + c.pos, (int)p->delim.line_end, (size_t)(stop - c.pos));
                        int32_t adv = hit ? (int32_t)(hit - src) : stop;
                        if (hit && p->delim.before_end != 0u && adv > c.pos && src[adv - 1] == p->delim.before_end) {
                            adv--;
                        }
                        if (adv > c.pos) {
                            int32_t delta = adv - c.pos;
                            c.pos = adv;
                            c.cur_end = adv;
                            if (bounded) c.remaining -= delta;
                        }
                    }
                }
            }
            continue;
        }

        /* Slow edge with instruction list. */
        c.state = e->next_state;
        if (e->op_len != 0u) {
            int need_last = (e->need_last != 0u) || ((c.flags & e->need_last_flags) != 0u);
            pk_run_ops(&c, e->op_start, e->op_len, b, need_last);
            if (c.fallback) goto do_fallback;
        }
        c.pos++;
        if (bounded && !c.done) {
            c.remaining--;
            if (c.remaining == 0) {
                c.counted = 0u;
                if (c.after == 0u) goto finish_eof;
                c.resume = c.state;
                c.state = c.after;
            }
        }
    }

finish_eof:
    if (!c.done) {
        if (c.counted || c.resume != 0u) {
            if (c.delim_role != 0u) {
                pk_flush_delimiter(&c);
                if (c.fallback) goto do_fallback;
            }
            c.status |= (PK_ST_PARTIAL | p->short_status);
            if (p->short_status && c.active) {
                c.cur_status |= (PK_ST_PARTIAL | p->short_status);
                pk_commit_field(&c, 0u, 0, 0, 0);
                if (c.fallback) goto do_fallback;
            }
        } else {
            if (c.delim_role != 0u) {
                pk_end_delimiter(&c);
                if (c.fallback) goto do_fallback;
            }
            uint16_t eof_id = p->eof_edge[c.state];
            if (eof_id == 0u) {
                if (c.delim_role != 0u) {
                    pk_flush_delimiter(&c);
                    if (c.fallback) goto do_fallback;
                }
                c.status |= (PK_ST_PARTIAL | p->short_status);
                if (p->short_status && c.active) {
                    c.cur_status |= (PK_ST_PARTIAL | p->short_status);
                    pk_commit_field(&c, 0u, 0, 0, 0);
                    if (c.fallback) goto do_fallback;
                }
            } else {
                const pk_edge *ee = &p->edges[eof_id];
                int need_last = (ee->need_last != 0u) || ((c.flags & ee->need_last_flags) != 0u);
                pk_run_ops(&c, ee->op_start, ee->op_len, 0u, need_last);
                if (c.fallback) goto do_fallback;
                if (c.nest_depth != 0u) {
                    c.status |= (PK_ST_PARTIAL | p->short_status);
                }
                if (c.active) {
                    c.status |= PK_ST_PARTIAL;
                }
            }
        }
        c.done = 1u;
    }

    res->consumed = c.pos;
    res->num_fields = (int32_t)w->out_len;
    res->num_surfs = (int32_t)w->surf_len;
    res->num_scalars = (int32_t)w->scalar_len;
    res->dropped = c.dropped;
    res->recoveries = c.recoveries;
    res->wire_bytes = c.pos;
    res->raw_bytes = c.raw_bytes;
    res->flags = c.flags;
    res->status = c.status;
    res->done = c.done;
    res->fallback = 0u;
    res->ledger_overflow = c.ledger_overflow;
    return;

do_fallback:
    res->fallback = 1u;
    res->fallback_reason = c.fallback_reason;
}

/* ==================== In-Place Native Action Execution ==================== */

/* Exact conservative verifier proving ragel_sd_step_raw_byte cannot fork,
 * set raw_decode_flags, or emit any decode counter on buf[0..dlim), and no
 * numeric character reference prefix exists in buf[0..n). */
static inline int pk_bytes_no_decode(
    const uint64_t * restrict m,
    const uint8_t * restrict buf,
    int32_t n,
    int32_t dlim
) {
    /* 1. Core unconditional leads: NUL, '%', '\\'. */
    const uint64_t core0 = (UINT64_C(1) << 0) | (UINT64_C(1) << '%');
    const uint64_t core1 = UINT64_C(1) << ('\\' - 64);
    if ((m[0] & core0) != 0u || (m[1] & core1) != 0u) return 0;

    /* 2. Exact 8 UTF-8 fork lead bytes in ragel_sd_lead[192..255].
     * All bytes in 0x80..0xbf (m[2]) and all other bytes in 0xc0..0xff have lead == 0. */
    const uint64_t sd_high3 =
        (UINT64_C(1) << (0xc0 - 192)) | (UINT64_C(1) << (0xc1 - 192)) |
        (UINT64_C(1) << (0xc4 - 192)) | (UINT64_C(1) << (0xe0 - 192)) |
        (UINT64_C(1) << (0xe2 - 192)) | (UINT64_C(1) << (0xe5 - 192)) |
        (UINT64_C(1) << (0xef - 192)) | (UINT64_C(1) << (0xf0 - 192));
    if ((m[3] & sd_high3) != 0u) return 0;

    /* 3. Short empty quotes (dlim < RAGEL_SD_QUOTE_LIMIT): only triggers on adjacent
     * '' or "" preceded by ASCII alpha, '/', or '*'. */
    if (dlim >= 2 && dlim < RAGEL_SD_QUOTE_LIMIT) {
        if ((m[0] & (UINT64_C(1) << '"')) != 0u) {
            const uint8_t *p = buf + 1;
            const uint8_t *end = buf + dlim - 1;
            while (p < end && (p = (const uint8_t *)memchr(p, '"', (size_t)(end - p))) != NULL) {
                if (p[1] == '"') {
                    uint8_t prev = p[-1];
                    if ((unsigned)((prev | 32u) - 'a') < 26u || prev == '/' || prev == '*') return 0;
                }
                p++;
            }
        }
        if ((m[0] & (UINT64_C(1) << '\'')) != 0u) {
            const uint8_t *p = buf + 1;
            const uint8_t *end = buf + dlim - 1;
            while (p < end && (p = (const uint8_t *)memchr(p, '\'', (size_t)(end - p))) != NULL) {
                if (p[1] == '\'') {
                    uint8_t prev = p[-1];
                    if ((unsigned)((prev | 32u) - 'a') < 26u || prev == '/' || prev == '*') return 0;
                }
                p++;
            }
        }
    }

    /* 4. Inline block comment: '/' followed by '*' with i+3 < dlim and trigger context. */
    if (dlim >= 4 && (m[0] & (UINT64_C(1) << '/')) != 0u && (m[0] & (UINT64_C(1) << '*')) != 0u) {
        const uint8_t *p = buf + 1;
        const uint8_t *end = buf + dlim - 2;
        while (p < end && (p = (const uint8_t *)memchr(p, '*', (size_t)(end - p))) != NULL) {
            if (p[-1] == '/') {
                if (p[1] == '!' || (p[1] == '*' && p[2] == '/')) return 0;
                if (p > buf + 1) {
                    uint8_t prev = p[-2];
                    if ((unsigned)((prev | 32u) - 'a') < 26u || (unsigned)(prev - '0') < 10u || prev == '_') return 0;
                }
            }
            p++;
        }
    }

    /* 5. Hex-encoded dot pair: requires '0' followed by 'x'/'X' within dlim-7. */
    if (dlim >= 8 && (m[0] & (UINT64_C(1) << '0')) != 0u && (m[0] & (UINT64_C(1) << '2')) != 0u &&
        (m[1] & ((UINT64_C(1) << ('x' - 64)) | (UINT64_C(1) << ('X' - 64)))) != 0u &&
        (m[1] & ((UINT64_C(1) << ('e' - 64)) | (UINT64_C(1) << ('E' - 64)))) != 0u) {
        const uint8_t *p = buf;
        const uint8_t *end = buf + dlim - 7;
        while (p < end && (p = (const uint8_t *)memchr(p, '0', (size_t)(end - p))) != NULL) {
            if ((p[1] | 32u) == 'x') return 0;
            p++;
        }
    }

    /* 6. Named/numeric entity: '&' followed by '#' (full n for narrowing) or named entity. */
    if ((m[0] & (UINT64_C(1) << '&')) != 0u &&
        (m[0] & ((UINT64_C(1) << ';') | (UINT64_C(1) << '#'))) != 0u) {
        const uint8_t *p = buf;
        const uint8_t *end = buf + n;
        while (p < end && (p = (const uint8_t *)memchr(p, '&', (size_t)(end - p))) != NULL) {
            int32_t off = (int32_t)(p - buf);
            if (off + 2 < n && p[1] == '#') return 0;
            if (off + 3 < dlim && ragel_sd_has_amp_entity(buf, off, dlim)) return 0;
            p++;
        }
    }

    /* 7. Brace interpolation: '$' followed by '{' with '}' present and dlim >= 5. */
    if (dlim >= 5 && (m[0] & (UINT64_C(1) << '$')) != 0u &&
        (m[1] & (UINT64_C(1) << ('{' - 64))) != 0u &&
        (m[1] & (UINT64_C(1) << ('}' - 64))) != 0u) {
        const uint8_t *p = buf;
        const uint8_t *end = buf + dlim - 4;
        while (p < end && (p = (const uint8_t *)memchr(p, '$', (size_t)(end - p))) != NULL) {
            if (p[1] == '{') return 0;
            p++;
        }
    }

    /* 8. Split tag marker: alpha + '<' + [xyzX] + '>' within dlim >= 4. */
    if (dlim >= 4 && (m[0] & (UINT64_C(1) << '<')) != 0u && (m[0] & (UINT64_C(1) << '>')) != 0u &&
        (m[1] & ((UINT64_C(1) << ('x' - 64)) | (UINT64_C(1) << ('y' - 64)) |
                 (UINT64_C(1) << ('z' - 64)) | (UINT64_C(1) << ('X' - 64)))) != 0u) {
        const uint8_t *p = buf + 1;
        const uint8_t *end = buf + dlim - 2;
        while (p < end && (p = (const uint8_t *)memchr(p, '<', (size_t)(end - p))) != NULL) {
            if (p[2] == '>' && (p[1] == 'x' || p[1] == 'y' || p[1] == 'z' || p[1] == 'X')) return 0;
            p++;
        }
    }

    return 1;
}

static inline int pk_source_mask_no_b64(const uint64_t * restrict m, int32_t n, const uint8_t *pfx, uint8_t pfx_len) {
    if (n < 12) return 1;
    if (pfx_len == 3u &&
        (m[pfx[0] >> 6] & (UINT64_C(1) << (pfx[0] & 63u))) != 0u &&
        (m[pfx[1] >> 6] & (UINT64_C(1) << (pfx[1] & 63u))) != 0u &&
        (m[pfx[2] >> 6] & (UINT64_C(1) << (pfx[2] & 63u))) != 0u) {
        return 0;
    }
    if (n < 16 || (m[1] & (UINT64_C(0x3ffffff) << ('A' - 64))) == 0u) return 1;
    const uint64_t b64_punct0 = (UINT64_C(1) << '+') | (UINT64_C(1) << '/') |
                                (UINT64_C(1) << '-') | (UINT64_C(1) << '=');
    const uint64_t b64_other0 = (UINT64_C(0x3ff) << '0') | b64_punct0;
    const uint64_t b64_other1 = (UINT64_C(0x3ffffff) << ('a' - 64)) | (UINT64_C(1) << ('_' - 64));
    if ((m[0] & b64_other0) == 0u && (m[1] & b64_other1) == 0u) return 1;
    return (n < 24 && (m[0] & b64_punct0) == 0u && (m[1] & (UINT64_C(1) << ('_' - 64))) == 0u);
}

/* Exact conservative verifier proving b64Tracker cannot emit B64Len > 0 on buf[0..dec_lim).
 * Returns 1 only when no priority prefix, >=12B padded run, or >=16B eligible unpadded run exists. */
static inline int pk_bytes_no_b64(
    const uint64_t * restrict m,
    const uint8_t * restrict buf,
    int32_t dec_lim,
    const uint8_t *pfx,
    uint8_t pfx_len
) {
    static const uint8_t cls_tab[256] = {
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x12,0x80,0x12,0x80,0x12,
        0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x80,0x80,0x80,0x22,0x80,0x80,
        0x80,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
        0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x80,0x80,0x80,0x80,0x12,
        0x80,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
        0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80
    };
    const int check_pfx = (pfx_len == 3u) &&
        (m == NULL ||
         ((m[pfx[0] >> 6] & (UINT64_C(1) << (pfx[0] & 63u))) != 0u &&
          (m[pfx[1] >> 6] & (UINT64_C(1) << (pfx[1] & 63u))) != 0u &&
          (m[pfx[2] >> 6] & (UINT64_C(1) << (pfx[2] & 63u))) != 0u));
    const uint8_t p0 = check_pfx ? pfx[0] : 0u;
    int32_t j = 0;
    int32_t run = 0;
    uint8_t cls = 0u;
#ifdef PK_HAS_NEON
    if (dec_lim >= 32) {
        static const uint8_t lo_lut_arr[16] = {
            0x2a,0x3e,0x3e,0x3e,0x3e,0x3e,0x3e,0x3e,
            0x3e,0x3e,0x3c,0x15,0x14,0x17,0x14,0x1d
        };
        static const uint8_t hi_lut_arr[16] = {
            0x00,0x00,0x01,0x02,0x04,0x08,0x10,0x20,
            0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
        };
        static const uint8_t bit_pos_arr[16] = {1,2,4,8,16,32,64,128, 1,2,4,8,16,32,64,128};
        const uint8x16_t lo_lut = vld1q_u8(lo_lut_arr);
        const uint8x16_t hi_lut = vld1q_u8(hi_lut_arr);
        const uint8x16_t bit_pos = vld1q_u8(bit_pos_arr);
        const uint8x16_t m15 = vdupq_n_u8(15u);
        const uint8x16_t vp0 = vdupq_n_u8(p0);
        int32_t run_start = 0;
        while (j + 16 <= dec_lim) {
            uint8x16_t v = vld1q_u8(buf + j);
            uint8x16_t is_b64 = vtstq_u8(vqtbl1q_u8(lo_lut, vandq_u8(v, m15)),
                                         vqtbl1q_u8(hi_lut, vshrq_n_u8(v, 4)));
            uint8x16_t bm = vandq_u8(is_b64, bit_pos);
            uint32_t b64_16 = (uint32_t)vaddv_u8(vget_low_u8(bm)) |
                              ((uint32_t)vaddv_u8(vget_high_u8(bm)) << 8);
            uint32_t sep_16 = (~b64_16) & 0xffffu;
            int pfx_hit = check_pfx && (vmaxvq_u8(vceqq_u8(v, vp0)) != 0u);
            if (!pfx_hit && sep_16 != 0u) {
                int32_t lead = (int32_t)__builtin_ctz(sep_16);
                uint32_t z = b64_16;
                z &= z >> 1;
                z &= z >> 2;
                z &= z >> 4;
                z &= z >> 4;
                if ((j + lead) - run_start < 12 && z == 0u) {
                    run_start = j + 32 - (int32_t)__builtin_clz(sep_16);
                    j += 16;
                    continue;
                }
            }
            /* Verify candidate run or prefix hit in scalar until the run terminates past j+16. */
            int32_t block_end = j + 16;
            int32_t k = run_start;
            run = 0;
            cls = 0u;
            for (; k < dec_lim; k++) {
                uint8_t b = buf[k];
                uint8_t c = cls_tab[b];
                if (c & 0x80u) {
                    run = 0;
                    cls = 0u;
                    if (k + 1 >= block_end) {
                        k++;
                        break;
                    }
                    continue;
                }
                if (check_pfx && b == p0 && k + 2 < dec_lim && buf[k + 1] == pfx[1] && buf[k + 2] == pfx[2]) {
                    return 0;
                }
                run++;
                cls |= c;
                if (run >= 12) {
                    if ((cls & 0x20u) != 0u) return 0;
                    if (run >= 16 && (cls & 3u) == 3u && (run >= 24 || (cls & 0x10u) != 0u)) return 0;
                }
            }
            j = k;
            run_start = k;
        }
        /* Reconstruct run/cls for the trailing <16 bytes from run_start. */
        j = run_start;
        run = 0;
        cls = 0u;
    }
#endif
    for (; j < dec_lim; j++) {
        uint8_t b = buf[j];
        uint8_t c = cls_tab[b];
        if (c & 0x80u) {
            run = 0;
            cls = 0u;
            continue;
        }
        if (check_pfx && b == p0 && j + 2 < dec_lim && buf[j + 1] == pfx[1] && buf[j + 2] == pfx[2]) {
            return 0;
        }
        run++;
        cls |= c;
        if (run >= 12) {
            if ((cls & 0x20u) != 0u) return 0;
            if (run >= 16 && (cls & 3u) == 3u && (run >= 24 || (cls & 0x10u) != 0u)) return 0;
        }
    }
    return 1;
}

static inline void pk_apply_source_mask_prune(
    const pk_action_plan * restrict ap,
    const uint64_t * restrict m,
    const uint8_t * restrict buf,
    int32_t n,
    uint64_t * restrict active_prod,
    uint16_t * restrict prod_states,
    uint64_t * restrict active_dfa,
    uint16_t * restrict dfa_states,
    uint8_t * restrict no_dec,
    uint8_t * restrict no_b64
) {
    uint64_t apm = ap->active_prod_init;
    uint64_t adm = ap->active_dfa_init;
    for (uint32_t i = 0; i < ap->num_prods; i++) prod_states[i] = 0u;
    for (uint64_t dm = adm; dm != 0u; dm &= dm - 1u) {
        dfa_states[__builtin_ctzll(dm)] = 0u;
    }
    for (uint32_t k = 0; k < ap->num_kill_prods; k++) {
        const pk_kill_prod *kp = &ap->kill_prods[k];
        if (kp->killable &&
            ((m[0] & kp->kill_all_mask[0]) | (m[1] & kp->kill_all_mask[1]) |
             (m[2] & kp->kill_all_mask[2]) | (m[3] & kp->kill_all_mask[3])) != 0u) {
            apm &= ~(UINT64_C(1) << kp->idx);
            prod_states[kp->idx] = ap->prod_dead_state[kp->idx];
            continue;
        }
        if (kp->no_eff_prunable &&
            (((m[0] & kp->entry_mask[0]) | (m[1] & kp->entry_mask[1]) |
              (m[2] & kp->entry_mask[2]) | (m[3] & kp->entry_mask[3])) == 0u ||
             ((m[0] & kp->effect_mask[0]) | (m[1] & kp->effect_mask[1]) |
              (m[2] & kp->effect_mask[2]) | (m[3] & kp->effect_mask[3])) == 0u)) {
            apm &= ~(UINT64_C(1) << kp->idx);
            prod_states[kp->idx] = ap->prod_dead_state[kp->idx];
        }
    }
    if (n > 0 && ap->cprog != NULL && (adm & ap->prefix_prune_dfa_mask) != 0u) {
        const uint8_t b0 = buf[0];
        uint64_t dchk = adm & ap->prefix_prune_dfa_mask;
        while (dchk != 0u) {
            int id = __builtin_ctzll(dchk);
            dchk &= dchk - 1u;
            const ragel_c_prod *pr = &ap->cprog->s_dfas[id];
            uint32_t v = pr->trans[pr->alpha_map[b0]];
            if ((v & 0x80000000u) == 0u && (uint16_t)v == RAGEL_DEAD_DFA_STATE) {
                adm &= ~(UINT64_C(1) << id);
                dfa_states[id] = RAGEL_DEAD_DFA_STATE;
            }
        }
    }
    *active_prod = apm;
    *active_dfa = adm;
    int32_t dlim = (ap->decode_cap > 0 && n > ap->decode_cap) ? ap->decode_cap : n;
    if (no_dec != NULL) {
        *no_dec = (uint8_t)(ap->enable_inline_decode && pk_bytes_no_decode(m, buf, n, dlim));
    }
    if (no_b64 != NULL) {
        uint8_t nb = (uint8_t)(ap->enable_b64 && pk_source_mask_no_b64(m, n, ap->b64_pfx, ap->b64_pfx_len));
        if (ap->enable_b64 && !nb && n <= 1024) {
            nb = (uint8_t)pk_bytes_no_b64(m, buf, dlim, ap->b64_pfx, ap->b64_pfx_len);
        }
        *no_b64 = nb;
    }
}

static inline void pk_reset_c99_decoder_dirty(ragel_c_sd_state * restrict sd) {
    sd->forked = 0u;
    sd->finished = 0u;
    sd->q1_len = 0;
    sd->q1_nul_count = 0;
    sd->q1_byte_mask[0] = sd->q1_byte_mask[1] = sd->q1_byte_mask[2] = sd->q1_byte_mask[3] = 0u;
    sd->used_query_plus = 0u;
    sd->url_has_upper = 0u;
    sd->s0_non_url = 0u;
    sd->single_layer_url = 0u;
    sd->s0_changed = 0u;
    sd->has_decoded = 0u;
    sd->norm_valid_utf8 = 1u;
    sd->s0_next_idx = 0;
    sd->norm_out = 0;
    sd->url_enc_bytes = 0;
    sd->html_ent_count = 0;
    sd->hex_uni_esc = 0;
    sd->json_ascii_escapes = 0;
    sd->html_numeric_ascii = 0;
    sd->confusable_seq_hits = 0;
    sd->bidi_mark_hits = 0;
    sd->latin_fold_hits = 0;
    sd->latin_infix_hits = 0;
    sd->comment_hits = 0;
    sd->null_bytes = 0;
    sd->nested_layers = 0;
    sd->sketch.cnt = 0;
    sd->sketch.b0 = 0u;
    sd->sketch.b1 = 0u;
    sd->sketch.g3 = 0u;
    memset(sd->sketch.acc, 0, sizeof(sd->sketch.acc));
}

static inline void pk_init_c99_decoder(
    const pk_action_plan * restrict ap,
    ragel_c_sd_state * restrict sd,
    int32_t raw_total,
    int32_t dec_limit,
    int32_t norm_stride,
    int32_t stage_cap,
    int32_t stage_bytes,
    int32_t stage_words
) {
    int was_forked = (sd->forked != 0 || sd->has_decoded != 0 || sd->used_query_plus != 0 ||
                      sd->url_has_upper != 0 || sd->s0_non_url != 0 || sd->single_layer_url != 0 ||
                      sd->q1_len != 0 || sd->norm_out != 0 || sd->nested_layers != 0);
    sd->prefix_program = ap->has_prefix_prog ? (uintptr_t)ap->cprog : 0u;
    sd->split_program = ap->has_split_prog ? (uintptr_t)ap->cprog : 0u;
    sd->prefix_sum = 0u;
    sd->prefix_stop = 0;
    sd->content_enabled = 0u;
    sd->seen_space = 0u;
    sd->seen_plus = 0u;
    sd->finished = 0u;
    sd->raw_total = raw_total;
    sd->dec_limit = dec_limit;
    sd->norm_cap = ap->decode_cap;
    sd->norm_stride = norm_stride;
    sd->stage_cap = stage_cap;
    sd->stage_bytes = stage_bytes;
    sd->stage_words = stage_words;
    sd->s0_query_plus_checked = 0u;
    sd->json_string = 0u;
    sd->s0_convert_query_plus = 0u;
    sd->s0_short_flags_checked = 0u;
    sd->s0_strip_delim_split = 0u;
    sd->s0_strip_doubled_bs = 0u;
    sd->s0_strip_empty_quotes = 0u;
    sd->s0_strip_esc_braces = 0u;
    sd->raw_decode_flags = 0u;
    sd->norm_decode_flags = 0u;
    if (!was_forked && sd->norm_valid_utf8 == 1u) {
        return;
    }
    pk_reset_c99_decoder_dirty(sd);
}

static int pk_sub_eof_subset_decoded(
    const pk_sub_eof_subset * restrict ss,
    const uint8_t * restrict buf,
    int32_t track_len
) {
    if (ss->decoded_kind == 1u) {
        int32_t n = track_len;
        while (n > 0 && buf[n - 1] == '=') {
            n--;
        }
        if (n < 4 || (n & 3) == 1) {
            return 0;
        }
        uint32_t acc = 0u;
        int bits = 0;
        int out = 0;
        uint8_t b0 = 0u;
        int allow_nul = 0;
        for (int32_t i = 0; i < n; i++) {
            uint8_t c = buf[i];
            uint32_t v;
            if (c >= 'A' && c <= 'Z') {
                v = (uint32_t)(c - 'A');
            } else if (c >= 'a' && c <= 'z') {
                v = (uint32_t)(c - 'a') + 26u;
            } else if (c >= '0' && c <= '9') {
                v = (uint32_t)(c - '0') + 52u;
            } else if (c == '+' || c == '-') {
                v = 62u;
            } else if (c == '/' || c == '_') {
                v = 63u;
            } else {
                return 0;
            }
            acc = (acc << 6) | v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                uint8_t b = (uint8_t)(acc >> (unsigned)bits);
                if (out == 0) {
                    b0 = b;
                } else if (out == 1) {
                    uint16_t p2 = (uint16_t)(((uint16_t)b0 << 8) | (uint16_t)b);
                    for (uint8_t mi = 0u; mi < ss->magic_prefix2_count; mi++) {
                        if (ss->magic_prefix2[mi] == p2) {
                            return 1;
                        }
                    }
                    if ((ss->decoded_mask[b0 >> 6] & (UINT64_C(1) << (b0 & 63u))) == 0u ||
                        (ss->decoded_mask[b >> 6] & (UINT64_C(1) << (b & 63u))) == 0u) {
                        return 0;
                    }
                    for (uint8_t ni = 0u; ni < ss->allow_nul_prefix2_count; ni++) {
                        if (ss->allow_nul_prefix2[ni] == p2) {
                            allow_nul = 1;
                            break;
                        }
                    }
                } else {
                    if ((ss->decoded_mask[b >> 6] & (UINT64_C(1) << (b & 63u))) == 0u &&
                        !(b == 0u && allow_nul)) {
                        return 0;
                    }
                }
                out++;
            }
        }
        return out >= 4;
    }
    if (ss->decoded_kind == 2u) {
        int32_t n = track_len;
        if (n < 4 || (n & 1) != 0) {
            return 0;
        }
        uint8_t nib[4];
        for (int k = 0; k < 4; k++) {
            uint8_t c = buf[k];
            if (c >= '0' && c <= '9') nib[k] = (uint8_t)(c - '0');
            else if (c >= 'a' && c <= 'f') nib[k] = (uint8_t)(c - 'a' + 10u);
            else if (c >= 'A' && c <= 'F') nib[k] = (uint8_t)(c - 'A' + 10u);
            else return 0;
        }
        uint8_t b0 = (uint8_t)((nib[0] << 4) | nib[1]);
        uint8_t b1 = (uint8_t)((nib[2] << 4) | nib[3]);
        uint16_t p2 = (uint16_t)(((uint16_t)b0 << 8) | (uint16_t)b1);
        for (uint8_t mi = 0u; mi < ss->magic_prefix2_count; mi++) {
            if (ss->magic_prefix2[mi] == p2) {
                return 1;
            }
        }
        if ((ss->decoded_mask[b0 >> 6] & (UINT64_C(1) << (b0 & 63u))) == 0u ||
            (ss->decoded_mask[b1 >> 6] & (UINT64_C(1) << (b1 & 63u))) == 0u) {
            return 0;
        }
        for (int32_t i = 4; i < n; i += 2) {
            uint8_t c0 = buf[i], c1 = buf[i + 1];
            uint8_t hi, lo;
            if (c0 >= '0' && c0 <= '9') hi = (uint8_t)(c0 - '0');
            else if (c0 >= 'a' && c0 <= 'f') hi = (uint8_t)(c0 - 'a' + 10u);
            else if (c0 >= 'A' && c0 <= 'F') hi = (uint8_t)(c0 - 'A' + 10u);
            else return 0;
            if (c1 >= '0' && c1 <= '9') lo = (uint8_t)(c1 - '0');
            else if (c1 >= 'a' && c1 <= 'f') lo = (uint8_t)(c1 - 'a' + 10u);
            else if (c1 >= 'A' && c1 <= 'F') lo = (uint8_t)(c1 - 'A' + 10u);
            else return 0;
            uint8_t b = (uint8_t)((hi << 4) | lo);
            if ((ss->decoded_mask[b >> 6] & (UINT64_C(1) << (b & 63u))) == 0u) {
                return 0;
            }
        }
        return 1;
    }
    return 1;
}

static inline uint64_t pk_filter_guarded_subs(
    const pk_action_plan * restrict ap,
    const ragel_c_scan_state * restrict st,
    const ragel_c_track_fixed * restrict tf,
    const uint64_t * restrict bm,
    const uint8_t * restrict buf,
    int32_t track_len,
    uint8_t first_byte,
    uint8_t last_byte,
    int32_t first_non_ws,
    int32_t max_ws_run,
    uint64_t live_subs,
    uint8_t track_kind,
    int dec_esc_bits
) {
    int has_chain = ((st->dirty_chain_mask[0] | st->dirty_chain_mask[1] |
                      st->dirty_chain_mask[2] | st->dirty_chain_mask[3]) != 0u);
    if (!has_chain && (st->dirty_flag_words & ap->sub_eof_flag_words_union) == 0u) {
        live_subs &= ~ap->sub_eof_flag_only_mask;
    }
    if (track_kind < 3u) {
        live_subs &= ~ap->sub_skip_track_mask[track_kind];
    }
    uint64_t rem = live_subs & ap->sub_eof_guard_mask;
    if (rem == 0u) {
        return live_subs;
    }
    const uint64_t bm0 = bm[0], bm1 = bm[1], bm2 = bm[2], bm3 = bm[3];
    const int have_bm = ((bm0 | bm1 | bm2 | bm3) != 0u);
    const uint8_t track_bit = (uint8_t)(1u << track_kind);
    const uint32_t dfw = st->dirty_flag_words;
    while (rem != 0u) {
        int id = __builtin_ctzll(rem);
        uint64_t bit = UINT64_C(1) << id;
        rem &= ~bit;
        int8_t gi = ap->sub_guard_idx[id];
        if (gi < 0) continue;
        const pk_sub_guard_hot *h = &ap->sub_guards_hot[gi];
        if (track_len < h->min_len || (h->max_len > 0 && track_len > h->max_len)) {
            live_subs &= ~bit;
            continue;
        }
        const uint8_t fl = h->flags;
        if (RAGEL_UNLIKELY((fl & 0x20u) != 0u) && have_bm) {
            const pk_sub_eof_guard *g = &ap->sub_guards[gi];
            if (((bm0 & g->reject_byte_mask[0]) | (bm1 & g->reject_byte_mask[1]) |
                 (bm2 & g->reject_byte_mask[2]) | (bm3 & g->reject_byte_mask[3])) != 0u &&
                (!g->has_reject_byte_mask2 ||
                 ((bm0 & g->reject_byte_mask2[0]) | (bm1 & g->reject_byte_mask2[1]) |
                  (bm2 & g->reject_byte_mask2[2]) | (bm3 & g->reject_byte_mask2[3])) != 0u)) {
                live_subs &= ~bit;
                continue;
            }
        }
        if (RAGEL_UNLIKELY(h->reject_first_byte != 0u) && first_non_ws >= 0 && first_byte == h->reject_first_byte) {
            live_subs &= ~bit;
            continue;
        }
        if ((fl & 0x10u) != 0u && has_chain) {
            continue;
        }
        if (h->or_min_nest != 0u && track_kind == 0u && st->raw_max_nest >= (int32_t)h->or_min_nest) {
            continue;
        }
        if (RAGEL_UNLIKELY((fl & 0x08u) != 0u) && have_bm) {
            const pk_sub_eof_guard *g = &ap->sub_guards[gi];
            int sub_hit = 0;
            for (int si = 0; si < 2; si++) {
                const pk_sub_eof_subset *ss = &g->subsets[si];
                if (!ss->enabled || (ss->tracks & track_bit) == 0u ||
                    track_len < ss->min_len || track_len > ss->max_len ||
                    (ss->len_mod_mask != 0u && ((uint32_t)track_len & (uint32_t)ss->len_mod_mask) != 0u) ||
                    ((bm0 & ~ss->mask[0]) | (bm1 & ~ss->mask[1]) |
                     (bm2 & ~ss->mask[2]) | (bm3 & ~ss->mask[3])) != 0u) {
                    continue;
                }
                int req_ok = 1;
                for (int k = 0; k < 3; k++) {
                    const uint64_t *rm = ss->req[k];
                    if (((rm[0] | rm[1] | rm[2] | rm[3]) != 0u) &&
                        (((bm0 & rm[0]) | (bm1 & rm[1]) | (bm2 & rm[2]) | (bm3 & rm[3])) == 0u)) {
                        req_ok = 0;
                        break;
                    }
                }
                if (req_ok && ss->step_stride != 0u && buf != NULL) {
                    int32_t stride = (int32_t)ss->step_stride;
                    for (int32_t idx = 0; idx < track_len; idx += stride) {
                        uint8_t ch = buf[idx];
                        if ((ss->step_mask[ch >> 6] & (UINT64_C(1) << (ch & 63u))) == 0u) {
                            req_ok = 0;
                            break;
                        }
                    }
                }
                if (req_ok && ss->decoded_kind != 0u && buf != NULL) {
                    req_ok = pk_sub_eof_subset_decoded(ss, buf, track_len);
                }
                if (req_ok) {
                    sub_hit = 1;
                    break;
                }
            }
            if (sub_hit) {
                continue;
            }
        }
        if ((fl & 0x01u) != 0u) {
            uint32_t mw = dfw & h->flag_words_mask;
            if (mw == 0u) {
                live_subs &= ~bit;
                continue;
            }
            const pk_sub_eof_guard *g = &ap->sub_guards[gi];
            int hit = 0;
            while (mw != 0u) {
                int wi = __builtin_ctz(mw);
                mw &= mw - 1u;
                if ((tf->flags[wi] & g->flag_mask[wi]) != 0u) {
                    hit = 1;
                    break;
                }
            }
            if (!hit) {
                live_subs &= ~bit;
                continue;
            }
        }
        if ((fl & 0x02u) != 0u && tf->regs[h->reg_id] == 0) {
            live_subs &= ~bit;
            continue;
        }
        if (RAGEL_UNLIKELY((fl & 0x40u) != 0u) && track_kind == 1u && dec_esc_bits != 0) {
            const pk_sub_eof_guard *g = &ap->sub_guards[gi];
            if ((g->allow_on_dec_esc && (dec_esc_bits & 1) != 0) ||
                (g->allow_on_dec_comment && (dec_esc_bits & 2) != 0)) {
                continue;
            }
        }
        if ((fl & 0x04u) != 0u && have_bm) {
            if (((bm0 & h->byte_mask[0]) | (bm1 & h->byte_mask[1]) |
                 (bm2 & h->byte_mask[2]) | (bm3 & h->byte_mask[3])) == 0u) {
                if (!(h->allow_wrap_byte != 0u &&
                      first_non_ws >= 0 && first_byte == h->allow_wrap_byte && last_byte == h->allow_wrap_byte &&
                      track_len >= ap->sub_guards[gi].allow_wrap_min_len)) {
                    live_subs &= ~bit;
                    continue;
                }
            }
        }
        if (h->clause_count > 0u && have_bm) {
            const uint8_t cof = h->clause_or_flags;
            if (cof != 0u) {
                if ((cof & 0x06u) != 0u) {
                    const pk_sub_eof_guard *g = &ap->sub_guards[gi];
                    if ((g->or_min_ws_run > 0 && max_ws_run >= g->or_min_ws_run) ||
                        (g->or_min_len > 0 && track_len >= g->or_min_len)) {
                        continue;
                    }
                }
                if ((cof & 0x01u) != 0u) {
                    uint32_t mw = dfw & h->or_flag_words_mask;
                    if (mw != 0u) {
                        const pk_sub_eof_guard *g = &ap->sub_guards[gi];
                        int or_hit = 0;
                        while (mw != 0u) {
                            int wi = __builtin_ctz(mw);
                            mw &= mw - 1u;
                            if ((tf->flags[wi] & g->or_flag_mask[wi]) != 0u) {
                                or_hit = 1;
                                break;
                            }
                        }
                        if (or_hit) {
                            continue;
                        }
                    }
                }
            }
            if (track_len < h->clause_min_len ||
                (h->clause_max_len != 0 && track_len > h->clause_max_len)) {
                live_subs &= ~bit;
                continue;
            }
            if ((fl & 0x80u) != 0u &&
                ((bm0 & h->byte_mask[0]) | (bm1 & h->byte_mask[1]) |
                 (bm2 & h->byte_mask[2]) | (bm3 & h->byte_mask[3])) == 0u) {
                live_subs &= ~bit;
                continue;
            }
            int hit = 0;
            if (h->bp_idx != 0xffu && track_kind < 3u) {
                const pk_sub_bp_table *bp = &ap->bp_tables[h->bp_idx];
                uint64_t base_mask = bp->track_mask[track_kind];
                if (first_non_ws < 0) {
                    if ((bp->all_ws_mask & base_mask) != 0u) {
                        hit = 1;
                    } else {
                        base_mask &= bp->no_fnw_ok;
                    }
                } else {
                    base_mask &= (first_non_ws == 0) ? bp->lead_ws_0_ok : bp->lead_ws_gt0_ok;
                    base_mask &= bp->first_ok[first_byte];
                    base_mask &= (last_byte < 128u) ? bp->last_ok[last_byte] : bp->no_last_mask;
                }
                if (!hit && base_mask != 0u) {
                    uint64_t cand = bp->always_cand;
                    uint64_t t0 = bm0 & bp->trig_union[0];
                    while (t0 != 0u) { int b = __builtin_ctzll(t0); t0 &= t0 - 1u; cand |= bp->byte_enables[b]; }
                    uint64_t t1 = bm1 & bp->trig_union[1];
                    while (t1 != 0u) { int b = __builtin_ctzll(t1); t1 &= t1 - 1u; cand |= bp->byte_enables[64 + b]; }
                    uint64_t t2 = bm2 & bp->trig_union[2];
                    while (t2 != 0u) { int b = __builtin_ctzll(t2); t2 &= t2 - 1u; cand |= bp->byte_enables[128 + b]; }
                    uint64_t t3 = bm3 & bp->trig_union[3];
                    while (t3 != 0u) { int b = __builtin_ctzll(t3); t3 &= t3 - 1u; cand |= bp->byte_enables[192 + b]; }
                    cand &= base_mask;
                    while (cand != 0u) {
                        int c = __builtin_ctzll(cand);
                        cand &= cand - 1u;
                        const pk_sub_eof_clause *cl = &ap->sub_clauses[h->clause_start + (uint16_t)c];
                        if ((cl->min_len != 0 && track_len < cl->min_len) ||
                            (cl->max_len != 0 && track_len > cl->max_len)) {
                            continue;
                        }
                        if ((bm0 & cl->req_all[0]) != cl->req_all[0] ||
                            (bm1 & cl->req_all[1]) != cl->req_all[1]) {
                            continue;
                        }
                        int ok = 1;
                        for (uint8_t k = 0; k < cl->num_req_any; k++) {
                            const uint64_t *rm = cl->req_any[k];
                            if (((bm0 & rm[0]) | (bm1 & rm[1]) | (bm2 & rm[2]) | (bm3 & rm[3])) == 0u) {
                                ok = 0;
                                break;
                            }
                        }
                        if (!ok) continue;
                        if (cl->num_pos > 0u && buf != NULL) {
                            for (uint8_t pi = 0; pi < cl->num_pos; pi++) {
                                int32_t idx = first_non_ws + (int32_t)cl->pos_off[pi];
                                if (idx >= track_len || buf[idx] != cl->pos_byte[pi]) {
                                    ok = 0;
                                    break;
                                }
                            }
                            if (!ok) continue;
                        }
                        hit = 1;
                        break;
                    }
                }
            } else {
                uint16_t cend = (uint16_t)(h->clause_start + h->clause_count);
                for (uint16_t ci = h->clause_start; ci < cend; ci++) {
                    const pk_sub_eof_clause *cl = &ap->sub_clauses[ci];
                    if (cl->tracks != 0u && (cl->tracks & track_bit) == 0u) {
                        continue;
                    }
                    if (cl->allow_all_ws) {
                        if (first_non_ws < 0) {
                            hit = 1;
                            break;
                        }
                        continue;
                    }
                    if ((cl->min_len != 0 && track_len < cl->min_len) ||
                        (cl->max_len != 0 && track_len > cl->max_len)) {
                        continue;
                    }
                    if ((bm0 & cl->req_all[0]) != cl->req_all[0] ||
                        (bm1 & cl->req_all[1]) != cl->req_all[1]) {
                        continue;
                    }
                    if (cl->req_no_lead_ws && first_non_ws != 0) {
                        continue;
                    }
                    if (cl->req_lead_ws && first_non_ws == 0) {
                        continue;
                    }
                    if (cl->has_first) {
                        if (first_non_ws < 0 ||
                            (cl->first_mask[first_byte >> 6] & (UINT64_C(1) << (first_byte & 63u))) == 0u) {
                            continue;
                        }
                    }
                    if (cl->has_last) {
                        if (first_non_ws < 0 || last_byte >= 128u ||
                            (cl->last_mask[last_byte >> 6] & (UINT64_C(1) << (last_byte & 63u))) == 0u) {
                            continue;
                        }
                    }
                    int ok = 1;
                    for (uint8_t k = 0; k < cl->num_req_any; k++) {
                        const uint64_t *rm = cl->req_any[k];
                        if (((bm0 & rm[0]) | (bm1 & rm[1]) | (bm2 & rm[2]) | (bm3 & rm[3])) == 0u) {
                            ok = 0;
                            break;
                        }
                    }
                    if (!ok) {
                        continue;
                    }
                    if (cl->num_pos > 0u) {
                        if (first_non_ws < 0) {
                            continue;
                        }
                        if (buf != NULL) {
                            for (uint8_t pi = 0; pi < cl->num_pos; pi++) {
                                int32_t idx = first_non_ws + (int32_t)cl->pos_off[pi];
                                if (idx >= track_len || buf[idx] != cl->pos_byte[pi]) {
                                    ok = 0;
                                    break;
                                }
                            }
                            if (!ok) {
                                continue;
                            }
                        }
                    }
                    hit = 1;
                    break;
                }
            }
            if (!hit) {
                live_subs &= ~bit;
                continue;
            }
        }
    }
    return live_subs;
}

/* Exact check matching b64Tracker.finish / decodeB64Preview in stream_decode.go.
 * Returns 0 only when Base64 preview is provably empty (B64Len == 0). */
static int pk_b64_may_emit(const uint8_t * restrict buf, int32_t dec_lim, const ragel_c_scan_state * restrict st) {
    if (st->b64_pfx_matched != 0u ||
        (st->b64_pfx_active != 0u && st->b64_pfx_end - st->b64_pfx_start >= 12 && st->b64_pfx_end - st->b64_pfx_start <= 320)) {
        return 1;
    }
    int32_t best_from = st->b64_best_from;
    int32_t best_to = st->b64_best_to;
    if (st->b64_cur_start >= 0) {
        int32_t l = dec_lim - st->b64_cur_start;
        if (st->b64_cur_pad > 0) {
            if (l >= 12 && l > best_to - best_from) {
                best_from = st->b64_cur_start;
                best_to = dec_lim;
            }
        } else if (l > best_to - best_from) {
            best_from = st->b64_cur_start;
            best_to = dec_lim;
        }
    }
    int32_t best_len = best_to - best_from;
    if (best_len < 16) return 0;
    if (best_len > 680) best_len = 680;
    const uint8_t *seg = buf + best_from;
    if ((best_len & 3) == 1 && seg[best_len - 1] != '=') return 0;

    /* Single ISO C99 LUT: 0x01=upper, 0x02=other, 0x16=other|std|punct, 0x1a=other|url|punct, 0x12=other|punct, 0x80=invalid. */
    static const uint8_t b64_cls[256] = {
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x16,0x80,0x1a,0x80,0x16,
        0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x80,0x80,0x80,0x12,0x80,0x80,
        0x80,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
        0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x80,0x80,0x80,0x80,0x1a,
        0x80,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
        0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80
    };
    uint8_t cls = 0u;
    int32_t i = 0;
    for (; i + 4 <= best_len; i += 4) {
        cls |= b64_cls[seg[i]] | b64_cls[seg[i + 1]] | b64_cls[seg[i + 2]] | b64_cls[seg[i + 3]];
    }
    for (; i < best_len; i++) cls |= b64_cls[seg[i]];
    if (cls & 0x80u) return 0;
    const int plain = (cls & 0x10u) == 0u;
    if ((cls & 3u) != 3u || (plain && best_len < 24) || ((cls & 12u) == 12u)) {
        return 0;
    }

    int32_t tlen = best_len;
    if ((tlen & 3) != 0) {
        while (tlen > 0 && seg[tlen - 1] == '=') tlen--;
        if ((tlen & 3) == 1) return 0;
    } else {
        if (tlen >= 1 && seg[tlen - 1] == '=') {
            tlen--;
            if (tlen >= 1 && seg[tlen - 1] == '=') tlen--;
        }
    }
    int32_t rem = tlen & 3;
    int32_t total_dlen = (tlen >> 2) * 3 + (rem == 2 ? 1 : (rem == 3 ? 2 : 0));
    if (total_dlen < 4) return 0;

    /* Stored as value+1 (1..64); 0 means invalid ('=' or non-alphabet). */
    static const uint8_t b64_dec1[256] = {
        ['A']=1,['B']=2,['C']=3,['D']=4,['E']=5,['F']=6,['G']=7,['H']=8,
        ['I']=9,['J']=10,['K']=11,['L']=12,['M']=13,['N']=14,['O']=15,['P']=16,
        ['Q']=17,['R']=18,['S']=19,['T']=20,['U']=21,['V']=22,['W']=23,['X']=24,
        ['Y']=25,['Z']=26,['a']=27,['b']=28,['c']=29,['d']=30,['e']=31,['f']=32,
        ['g']=33,['h']=34,['i']=35,['j']=36,['k']=37,['l']=38,['m']=39,['n']=40,
        ['o']=41,['p']=42,['q']=43,['r']=44,['s']=45,['t']=46,['u']=47,['v']=48,
        ['w']=49,['x']=50,['y']=51,['z']=52,['0']=53,['1']=54,['2']=55,['3']=56,
        ['4']=57,['5']=58,['6']=59,['7']=60,['8']=61,['9']=62,['+']=63,['/']=64,
        ['-']=63,['_']=64
    };
    /* bit0: printable (0x20..0x7e or \t\n\r), bit1: space or op (" '\"<>()=;/:$") */
    static const uint8_t b64_out[256] = {
        0,0,0,0,0,0,0,0,0,1,1,0,0,1,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        3,1,3,1,3,1,1,3,3,3,1,1,1,1,1,3,
        1,1,1,1,1,1,1,1,1,1,3,3,3,3,3,1,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0
    };

    const double min_p = plain ? 0.88 : 0.72;
    const int32_t max_bad = total_dlen - (int32_t)(min_p * (double)total_dlen) + 1;
    int32_t bad = 0;
    uint8_t op_seen = 0u;
    int32_t pos = 0;

    /* First 4-char group: check 2-byte binary header marker (0xac, 0xed) immediately. */
    {
        int v0 = (int)b64_dec1[seg[0]] - 1, v1 = (int)b64_dec1[seg[1]] - 1;
        int v2 = (int)b64_dec1[seg[2]] - 1, v3 = (int)b64_dec1[seg[3]] - 1;
        if ((v0 | v1 | v2 | v3) < 0) return 0;
        uint8_t b0 = (uint8_t)((v0 << 2) | (v1 >> 4));
        uint8_t b1 = (uint8_t)(((v1 & 15) << 4) | (v2 >> 2));
        uint8_t b2 = (uint8_t)(((v2 & 3) << 6) | v3);
        if (b0 == 0xacu && b1 == 0xedu) {
            if (!plain && memchr(seg + 4, '=', (size_t)(tlen - 4)) != NULL) return 0;
            return 1;
        }
        uint8_t f0 = b64_out[b0], f1 = b64_out[b1], f2 = b64_out[b2];
        bad += (int32_t)((f0 & 1u) ^ 1u) + (int32_t)((f1 & 1u) ^ 1u) + (int32_t)((f2 & 1u) ^ 1u);
        op_seen |= (uint8_t)((f0 | f1 | f2) >> 1);
        pos = 4;
    }

    int32_t full_end = tlen & ~3;
    for (; pos < full_end; pos += 4) {
        int v0 = (int)b64_dec1[seg[pos]] - 1, v1 = (int)b64_dec1[seg[pos + 1]] - 1;
        int v2 = (int)b64_dec1[seg[pos + 2]] - 1, v3 = (int)b64_dec1[seg[pos + 3]] - 1;
        if ((v0 | v1 | v2 | v3) < 0) return 0;
        uint8_t b0 = (uint8_t)((v0 << 2) | (v1 >> 4));
        uint8_t b1 = (uint8_t)(((v1 & 15) << 4) | (v2 >> 2));
        uint8_t b2 = (uint8_t)(((v2 & 3) << 6) | v3);
        uint8_t f0 = b64_out[b0], f1 = b64_out[b1], f2 = b64_out[b2];
        bad += (int32_t)((f0 & 1u) ^ 1u) + (int32_t)((f1 & 1u) ^ 1u) + (int32_t)((f2 & 1u) ^ 1u);
        op_seen |= (uint8_t)((f0 | f1 | f2) >> 1);
        if (bad > max_bad) return 0;
    }
    if (rem >= 2) {
        int v0 = (int)b64_dec1[seg[pos]] - 1, v1 = (int)b64_dec1[seg[pos + 1]] - 1;
        if ((v0 | v1) < 0) return 0;
        uint8_t b0 = (uint8_t)((v0 << 2) | (v1 >> 4));
        uint8_t f0 = b64_out[b0];
        bad += (int32_t)((f0 & 1u) ^ 1u);
        op_seen |= (uint8_t)(f0 >> 1);
        if (rem == 3) {
            int v2 = (int)b64_dec1[seg[pos + 2]] - 1;
            if (v2 < 0) return 0;
            uint8_t b1 = (uint8_t)(((v1 & 15) << 4) | (v2 >> 2));
            uint8_t f1 = b64_out[b1];
            bad += (int32_t)((f1 & 1u) ^ 1u);
            op_seen |= (uint8_t)(f1 >> 1);
        }
    }

    int32_t printable = total_dlen - bad;
    if ((double)printable / (double)total_dlen >= min_p && (!plain || op_seen != 0u)) {
        return 1;
    }
    return 0;
}

/* Exact single-token Base64 decoder matching appendDecodedB64TokenInto + decodeB64Preview in stream_decode.go.
 * Writes lowercased decoded bytes into dec_buf[512] and returns decoded length (0 if rejected). */
static int32_t pk_b64_decode_one_token(
    const uint8_t * restrict seg,
    int32_t seg_len,
    int require_space_or_op,
    uint8_t cls_hint,
    uint8_t dec_buf[512]
) {
    static const uint8_t b64_cls[256] = {
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x16,0x80,0x1a,0x80,0x16,
        0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x80,0x80,0x80,0x12,0x80,0x80,
        0x80,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
        0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x80,0x80,0x80,0x80,0x1a,
        0x80,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
        0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80
    };
    static const uint8_t b64_dec1[256] = {
        ['A']=1,['B']=2,['C']=3,['D']=4,['E']=5,['F']=6,['G']=7,['H']=8,
        ['I']=9,['J']=10,['K']=11,['L']=12,['M']=13,['N']=14,['O']=15,['P']=16,
        ['Q']=17,['R']=18,['S']=19,['T']=20,['U']=21,['V']=22,['W']=23,['X']=24,
        ['Y']=25,['Z']=26,['a']=27,['b']=28,['c']=29,['d']=30,['e']=31,['f']=32,
        ['g']=33,['h']=34,['i']=35,['j']=36,['k']=37,['l']=38,['m']=39,['n']=40,
        ['o']=41,['p']=42,['q']=43,['r']=44,['s']=45,['t']=46,['u']=47,['v']=48,
        ['w']=49,['x']=50,['y']=51,['z']=52,['0']=53,['1']=54,['2']=55,['3']=56,
        ['4']=57,['5']=58,['6']=59,['7']=60,['8']=61,['9']=62,['+']=63,['/']=64,
        ['-']=63,['_']=64
    };
    static const uint8_t b64_out[256] = {
        0,0,0,0,0,0,0,0,0,1,1,0,0,1,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        3,1,3,1,3,1,1,3,3,3,1,1,1,1,1,3,
        1,1,1,1,1,1,1,1,1,1,3,3,3,3,3,1,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0
    };
    int32_t tlen = (seg_len > 680) ? 680 : seg_len;
    uint8_t cls = cls_hint;
    if (cls == 0u) {
        for (int32_t i = 0; i < seg_len; i++) cls |= b64_cls[seg[i]];
    }
    if ((cls & 0x80u) != 0u || (cls & 12u) == 12u) return 0;

    if ((tlen & 3) != 0) {
        while (tlen > 0 && seg[tlen - 1] == '=') tlen--;
        if ((tlen & 3) == 1) return 0;
    } else {
        if (tlen >= 1 && seg[tlen - 1] == '=') {
            tlen--;
            if (tlen >= 1 && seg[tlen - 1] == '=') tlen--;
        }
    }
    int32_t rem = tlen & 3;
    int32_t total_dlen = (tlen >> 2) * 3 + (rem == 2 ? 1 : (rem == 3 ? 2 : 0));
    if (total_dlen < 4 || total_dlen > 512) return 0;

    int32_t printable = 0;
    uint8_t op_seen = 0u;
    int32_t out_n = 0;
    int32_t pos = 0;
    int32_t full_end = tlen & ~3;
    for (; pos < full_end; pos += 4) {
        int v0 = (int)b64_dec1[seg[pos]] - 1, v1 = (int)b64_dec1[seg[pos + 1]] - 1;
        int v2 = (int)b64_dec1[seg[pos + 2]] - 1, v3 = (int)b64_dec1[seg[pos + 3]] - 1;
        if ((v0 | v1 | v2 | v3) < 0) return 0;
        uint8_t b0 = (uint8_t)((v0 << 2) | (v1 >> 4));
        uint8_t b1 = (uint8_t)(((v1 & 15) << 4) | (v2 >> 2));
        uint8_t b2 = (uint8_t)(((v2 & 3) << 6) | v3);
        uint8_t f0 = b64_out[b0], f1 = b64_out[b1], f2 = b64_out[b2];
        printable += (int32_t)(f0 & 1u) + (int32_t)(f1 & 1u) + (int32_t)(f2 & 1u);
        op_seen |= (uint8_t)((f0 | f1 | f2) >> 1);
        dec_buf[out_n++] = (b0 >= 'A' && b0 <= 'Z') ? (uint8_t)(b0 | 32u) : b0;
        dec_buf[out_n++] = (b1 >= 'A' && b1 <= 'Z') ? (uint8_t)(b1 | 32u) : b1;
        dec_buf[out_n++] = (b2 >= 'A' && b2 <= 'Z') ? (uint8_t)(b2 | 32u) : b2;
    }
    if (rem >= 2) {
        int v0 = (int)b64_dec1[seg[pos]] - 1, v1 = (int)b64_dec1[seg[pos + 1]] - 1;
        if ((v0 | v1) < 0) return 0;
        uint8_t b0 = (uint8_t)((v0 << 2) | (v1 >> 4));
        uint8_t f0 = b64_out[b0];
        printable += (int32_t)(f0 & 1u);
        op_seen |= (uint8_t)(f0 >> 1);
        dec_buf[out_n++] = (b0 >= 'A' && b0 <= 'Z') ? (uint8_t)(b0 | 32u) : b0;
        if (rem == 3) {
            int v2 = (int)b64_dec1[seg[pos + 2]] - 1;
            if (v2 < 0) return 0;
            uint8_t b1 = (uint8_t)(((v1 & 15) << 4) | (v2 >> 2));
            uint8_t f1 = b64_out[b1];
            printable += (int32_t)(f1 & 1u);
            op_seen |= (uint8_t)(f1 >> 1);
            dec_buf[out_n++] = (b1 >= 'A' && b1 <= 'Z') ? (uint8_t)(b1 | 32u) : b1;
        }
    }
    int is_java_magic = (out_n >= 4 && dec_buf[0] == 0xacu && dec_buf[1] == 0xedu);
    double min_p = require_space_or_op ? 0.88 : 0.72;
    if (is_java_magic || ((double)printable / (double)out_n >= min_p && (!require_space_or_op || op_seen != 0u))) {
        return out_n;
    }
    return 0;
}

/* Exact Base64 preview extractor matching b64Tracker.finish in stream_decode.go.
 * Writes preview bytes into out_buf[512], computes out_mask[4] and trim edges, returns length (0 if empty). */
static int32_t pk_b64_extract_preview(
    const uint8_t * restrict buf,
    int32_t dec_lim,
    const ragel_c_scan_state * restrict st,
    uint8_t out_buf[512],
    uint64_t out_mask[4],
    uint8_t * restrict out_fb,
    uint8_t * restrict out_lb,
    uint8_t * restrict out_pfx_ok
) {
    static const uint8_t b64_cls[256] = {
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x16,0x80,0x1a,0x80,0x16,
        0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x80,0x80,0x80,0x12,0x80,0x80,
        0x80,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,
        0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x80,0x80,0x80,0x80,0x1a,
        0x80,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,
        0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,
        0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80
    };
    int32_t write_pos = 0;
    uint8_t dec_tmp[512];
    uint8_t pfx_ok = 0u;

    int pfx_matched = (st->b64_pfx_matched != 0u);
    if (!pfx_matched && st->b64_pfx_active != 0u) {
        int32_t pl = st->b64_pfx_end - st->b64_pfx_start;
        if (pl >= 12 && pl <= 320) pfx_matched = 1;
    }
    if (pfx_matched && st->b64_pfx_start >= 0 && st->b64_pfx_end > st->b64_pfx_start) {
        int32_t pl = st->b64_pfx_end - st->b64_pfx_start;
        int32_t dn = pk_b64_decode_one_token(buf + st->b64_pfx_start, pl, 0, 0u, dec_tmp);
        if (dn > 0) {
            int32_t avail = 512 - write_pos;
            if (dn <= avail) pfx_ok = 1u;
            if (dn > avail) dn = avail;
            memcpy(out_buf + write_pos, dec_tmp, (size_t)dn);
            write_pos += dn;
        }
    }

    int32_t best_from = st->b64_best_from;
    int32_t best_to = st->b64_best_to;
    if (st->b64_cur_start >= 0) {
        int32_t l = dec_lim - st->b64_cur_start;
        if (st->b64_cur_pad > 0) {
            if (l >= 12 && l > best_to - best_from) {
                best_from = st->b64_cur_start;
                best_to = dec_lim;
            }
        } else if (l > best_to - best_from) {
            best_from = st->b64_cur_start;
            best_to = dec_lim;
        }
    }
    int32_t best_len = best_to - best_from;
    if (best_len >= 16 && write_pos + 8 < 512) {
        if (best_len > 680) best_len = 680;
        const uint8_t *seg = buf + best_from;
        if (!((best_len & 3) == 1 && seg[best_len - 1] != '=')) {
            uint8_t cls = 0u;
            int32_t i = 0;
            for (; i + 4 <= best_len; i += 4) {
                cls |= b64_cls[seg[i]] | b64_cls[seg[i + 1]] | b64_cls[seg[i + 2]] | b64_cls[seg[i + 3]];
            }
            for (; i < best_len; i++) cls |= b64_cls[seg[i]];
            int plain = (cls & 0x10u) == 0u;
            if ((cls & 0x80u) == 0u && (cls & 3u) == 3u && (!plain || best_len >= 24) && (cls & 12u) != 12u) {
                int32_t dn = pk_b64_decode_one_token(seg, best_len, plain, cls, dec_tmp);
                if (dn > 0) {
                    if (write_pos > 0 && write_pos < 512) {
                        out_buf[write_pos++] = ' ';
                    }
                    int32_t avail = 512 - write_pos;
                    if (dn > avail) dn = avail;
                    memcpy(out_buf + write_pos, dec_tmp, (size_t)dn);
                    write_pos += dn;
                }
            }
        }
    }

    if (write_pos <= 0) return 0;
    out_mask[0] = out_mask[1] = out_mask[2] = out_mask[3] = 0u;
    uint8_t fb = 0u, lb = 0u;
    int seen_nws = 0;
    for (int32_t i = 0; i < write_pos; i++) {
        uint8_t c = out_buf[i];
        out_mask[c >> 6] |= UINT64_C(1) << (c & 63);
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != '\v' && c != '\f') {
            if (!seen_nws) { fb = c; seen_nws = 1; }
            lb = c;
        }
    }
    *out_fb = fb;
    *out_lb = lb;
    *out_pfx_ok = pfx_ok;
    return write_pos;
}

static inline void pk_dirty_reset_lane(
    const ragel_c_scan_state * restrict st,
    ragel_c_track_fixed * restrict tf,
    int64_t * restrict roles48,
    int clear_roles
) {
    uint32_t fw = st->dirty_flag_words;
    while (fw != 0u) {
        int wi = __builtin_ctz(fw);
        fw &= fw - 1u;
        tf->flags[wi] = 0u;
        tf->unf_flags[wi] = 0u;
    }
    for (int w = 0; w < 2; w++) {
        uint64_t rm = st->dirty_reg_mask[w];
        if (rm != 0u) {
            int base = w * 64;
            while (rm != 0u) {
                int bit = __builtin_ctzll(rm);
                rm &= rm - 1u;
                tf->regs[base + bit] = 0;
            }
        }
    }
    if (st->dirty_slot_mask[0] | st->dirty_slot_mask[1]) {
        for (int sw = 0; sw < 2; sw++) {
            uint64_t sm = st->dirty_slot_mask[sw];
            if (sm != 0u) {
                int base = sw * 64;
                while (sm != 0u) {
                    int bit = __builtin_ctzll(sm);
                    sm &= sm - 1u;
                    tf->slots[base + bit] = 0;
                }
            }
        }
    }
    if (st->dirty_cat_mask) {
        uint16_t cm = st->dirty_cat_mask;
        while (cm) {
            tf->cat_hits[__builtin_ctz(cm)] = 0u;
            cm &= (uint16_t)(cm - 1u);
        }
    }
    if (st->dirty_bigram_row) {
        uint16_t bm2 = st->dirty_bigram_row;
        while (bm2) {
            memset(tf->bigram[__builtin_ctz(bm2)], 0, sizeof(tf->bigram[0]));
            bm2 &= (uint16_t)(bm2 - 1u);
        }
    }
    if (st->has_pending_trim) {
        tf->pend_exact_flags[0] = tf->pend_exact_flags[1] = 0u;
        tf->pend_exact_unf[0] = tf->pend_exact_unf[1] = 0u;
        tf->pend_suffix_flags[0] = tf->pend_suffix_flags[1] = 0u;
        tf->pend_suffix_unf[0] = tf->pend_suffix_unf[1] = 0u;
    }
    if (clear_roles && roles48 != NULL) {
        memset(roles48, 0, 48u * sizeof(int64_t));
    }
}

static inline uint8_t pk_has_lead_ident64(const uint8_t * restrict b, int32_t n) {
    if (n < 256) return 0u;
    for (int i = 0; i < 64; i++) {
        uint8_t c = b[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return 0u;
        }
    }
    return 1u;
}

#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif
/* Exact sketchAccum.finish matching Go stream_decode.go normalizeSketch. */
static void pk_finish_sketch_eager(const ragel_c_sketch * restrict sk, float * restrict out12) {
    float acc[12];
    if (sk->cnt == 0) {
        memset(acc, 0, sizeof(acc));
    } else if (sk->cnt < 3) {
        memset(acc, 0, sizeof(acc));
        uint64_t h = UINT64_C(0x9e3779b97f4a7c15);
        h = (h ^ (uint64_t)sk->b0) * UINT64_C(0xbf58476d1ce4e5b9);
        if (sk->cnt == 2) {
            h = (h ^ (uint64_t)sk->b1) * UINT64_C(0xbf58476d1ce4e5b9);
        }
        acc[h % 12u] = (((h >> 4) & 1u) == 0u) ? 1.0f : -1.0f;
    } else {
        memcpy(acc, sk->acc, sizeof(acc));
        uint64_t h = pk_sketch_hash3(sk->g3);
        acc[h % 12u] += (((h >> 5) & 1u) == 0u) ? 1.0f : -1.0f;
    }
    double sq = 0.0;
    for (int k = 0; k < 12; k++) {
        float x = acc[k];
        float xx = x * x;
        sq += (double)xx;
    }
    if (sq > 1e-12) {
        float inv = (float)(1.0 / sqrt(sq));
        for (int k = 0; k < 12; k++) {
            acc[k] *= inv;
        }
    }
    memcpy(out12, acc, sizeof(acc));
}

static void pk_finish_zero_out(
    const pk_action_plan * restrict ap,
    pk_worker * restrict w,
    const ragel_c_scan_state * restrict st,
    const ragel_c_track_fixed * restrict tf,
    ragel_c_scratch_fixed * restrict sf,
    int64_t * restrict roles48,
    uint32_t raw_decode_flags,
    const uint8_t * restrict buf,
    int32_t n,
    int skip_sketch,
    pk_action_zero_out * restrict z
) {
    z->track_only = 0u;
    z->dec_zero_idx = -1;
    z->capture_reg_val = 0;
    z->bytes_total = n;
    z->raw_decode_flags = raw_decode_flags & RAGEL_DEC_FLAG_PUBLIC_MASK;
    z->dirty_flag_words = st->dirty_flag_words;
    uint32_t fw = st->dirty_flag_words;
    while (fw != 0u) {
        int wi = __builtin_ctz(fw);
        fw &= fw - 1u;
        z->flags[wi] = tf->flags[wi];
    }

    z->raw_byte_mask[0] = st->raw_byte_mask[0];
    z->raw_byte_mask[1] = st->raw_byte_mask[1];
    z->raw_byte_mask[2] = st->raw_byte_mask[2];
    z->raw_byte_mask[3] = st->raw_byte_mask[3];

    /* Exact histogram & Shannon entropy reduction matching Go histogram.go foldRegionBins
     * and shannonEntropyMasked for n in [1..65535].
     * Compute char class totals via NEON range sums over L1D-hot freq[256] (eliminating
     * 4 KB hist_class tables & 2 serial 64-bit MADDs per distinct byte), then 2x-unroll
     * the sparse entropy/clear loop while preserving bit-exact ascending FP order. */
    uint32_t * restrict freq = sf->freq256;
    const uint64_t m0 = z->raw_byte_mask[0];
    const uint64_t m1 = z->raw_byte_mask[1];
    const uint64_t m2 = z->raw_byte_mask[2];
    const uint64_t m3 = z->raw_byte_mask[3];
    uint32_t f_space = freq[' '], f_plus = freq['+'], f_eq = freq['='], f_dash = freq['-'];
    uint32_t f_under = freq['_'], f_slash = freq['/'], f_bslash = freq['\\'];
    uint32_t f_sq = freq['\''], f_dq = freq['"'], f_tick = freq['`'];
    z->freq_dot = (uint16_t)freq['.'];
    z->freq_dash = (uint16_t)f_dash;
    z->freq_gt = (uint16_t)freq['>'];
    z->freq_under = (uint16_t)f_under;
    z->freq_pct = (uint16_t)freq['%'];
    z->b64_len = 0u;
    z->b64_pfx_ok = 0u;
    z->b64_mask_hit = 0u;
    if (RAGEL_UNLIKELY((st->dirty_slot_mask[0] | st->dirty_slot_mask[1]) != 0u)) {
        z->has_allow_slots = 1u;
        z->freq_semi = (uint16_t)freq[';'];
        z->freq_comma = (uint16_t)freq[','];
        z->freq_lbrace = (uint16_t)freq['{'];
        for (uint8_t si = 0; si < ap->num_zero_capture_slots; si++) {
            int32_t sv = tf->slots[ap->zero_capture_slots[si]];
            z->capture_slots[si] = (sv <= 0) ? 0u : (sv > 65535 ? 65535u : (uint16_t)sv);
        }
        for (uint8_t si = ap->num_zero_capture_slots; si < 4u; si++) {
            z->capture_slots[si] = 0u;
        }
    } else {
        z->has_allow_slots = 0u;
    }

    uint32_t digits = 0u, uppers = 0u, lowers = 0u, hex_chars = 0u;
    uint32_t vowels = 0u, weird_spaces = 0u, ctrls = freq[127], high_bytes = 0u;
    if (m0 & (UINT64_C(0x3ff) << '0')) {
#ifdef PK_HAS_NEON
        uint32x4_t vd = vaddq_u32(vld1q_u32(freq + '0'), vld1q_u32(freq + '0' + 4));
        digits = vaddvq_u32(vd) + freq['8'] + freq['9'];
#else
        for (int k = '0'; k <= '9'; k++) digits += freq[k];
#endif
        hex_chars = digits;
    }
    if (m1 & (UINT64_C(0x3ffffff) << ('A' - 64))) {
        uint32_t hu = freq['A'] + freq['B'] + freq['C'] + freq['D'] + freq['E'] + freq['F'];
        hex_chars += hu;
#ifdef PK_HAS_NEON
        uint32x4_t vu = vaddq_u32(
            vaddq_u32(vld1q_u32(freq + 'G'), vld1q_u32(freq + 'K')),
            vaddq_u32(vld1q_u32(freq + 'O'), vld1q_u32(freq + 'S'))
        );
        vu = vaddq_u32(vu, vld1q_u32(freq + 'W'));
        uppers = hu + vaddvq_u32(vu);
#else
        uppers = hu;
        for (int k = 'G'; k <= 'Z'; k++) uppers += freq[k];
#endif
        vowels += freq['A'] + freq['E'] + freq['I'] + freq['O'] + freq['U'];
    }
    if (m1 & (UINT64_C(0x3ffffff) << ('a' - 64))) {
        uint32_t hl = freq['a'] + freq['b'] + freq['c'] + freq['d'] + freq['e'] + freq['f'];
        hex_chars += hl;
#ifdef PK_HAS_NEON
        uint32x4_t vl = vaddq_u32(
            vaddq_u32(vld1q_u32(freq + 'g'), vld1q_u32(freq + 'k')),
            vaddq_u32(vld1q_u32(freq + 'o'), vld1q_u32(freq + 's'))
        );
        vl = vaddq_u32(vl, vld1q_u32(freq + 'w'));
        lowers = hl + vaddvq_u32(vl);
#else
        lowers = hl;
        for (int k = 'g'; k <= 'z'; k++) lowers += freq[k];
#endif
        vowels += freq['a'] + freq['e'] + freq['i'] + freq['o'] + freq['u'];
    }
    if (RAGEL_UNLIKELY((m0 & UINT64_C(0xffffffff)) != 0u)) {
        if (m0 & (UINT64_C(0x1f) << 9)) {
            weird_spaces = freq[9] + freq[10] + freq[11] + freq[12] + freq[13];
        }
        uint64_t cm = m0 & (UINT64_C(0xffffffff) & ~(UINT64_C(0x1f) << 9));
        while (cm != 0u) {
            ctrls += freq[__builtin_ctzll(cm)];
            cm &= cm - 1u;
        }
    }

    double sum = 0.0;
    int want_ent = (ap->histogram_entropy != 0u && n > 0 && n <= 65535);
    int fast_ent = (want_ent && n < (int32_t)PK_HIST_LOG_LIMIT);
    const double * restrict lpt = ap->log_prod_tab;
    if (RAGEL_LIKELY(fast_ent)) {
        uint64_t m = m0;
        while (m & (m - 1u)) {
            int c0 = __builtin_ctzll(m); m &= m - 1u;
            int c1 = __builtin_ctzll(m); m &= m - 1u;
            uint32_t n0 = freq[c0], n1 = freq[c1];
            freq[c0] = 0u; freq[c1] = 0u;
            sum = (sum + lpt[n0 & (PK_HIST_LOG_LIMIT - 1u)]) + lpt[n1 & (PK_HIST_LOG_LIMIT - 1u)];
        }
        if (m) {
            int c0 = __builtin_ctzll(m);
            uint32_t n0 = freq[c0]; freq[c0] = 0u;
            sum += lpt[n0 & (PK_HIST_LOG_LIMIT - 1u)];
        }
        m = m1;
        while (m & (m - 1u)) {
            int c0 = 64 | __builtin_ctzll(m); m &= m - 1u;
            int c1 = 64 | __builtin_ctzll(m); m &= m - 1u;
            uint32_t n0 = freq[c0], n1 = freq[c1];
            freq[c0] = 0u; freq[c1] = 0u;
            sum = (sum + lpt[n0 & (PK_HIST_LOG_LIMIT - 1u)]) + lpt[n1 & (PK_HIST_LOG_LIMIT - 1u)];
        }
        if (m) {
            int c0 = 64 | __builtin_ctzll(m);
            uint32_t n0 = freq[c0]; freq[c0] = 0u;
            sum += lpt[n0 & (PK_HIST_LOG_LIMIT - 1u)];
        }
        if (RAGEL_UNLIKELY((m2 | m3) != 0u)) {
            for (int wi = 2; wi < 4; wi++) {
                uint64_t mh = z->raw_byte_mask[wi];
                int base = wi << 6;
                while (mh != 0u) {
                    int c = base | __builtin_ctzll(mh);
                    uint32_t cnt = freq[c];
                    freq[c] = 0u;
                    high_bytes += cnt;
                    sum += lpt[cnt & (PK_HIST_LOG_LIMIT - 1u)];
                    mh &= mh - 1u;
                }
            }
        }
    } else {
        for (int wi = 0; wi < 4; wi++) {
            uint64_t m = z->raw_byte_mask[wi];
            int base = wi << 6;
            while (m != 0u) {
                int c = base | __builtin_ctzll(m);
                uint32_t cnt = freq[c];
                freq[c] = 0u;
                if (wi >= 2) high_bytes += cnt;
                if (want_ent && cnt > 1u) {
                    if (cnt < PK_HIST_LOG_LIMIT) {
                        sum += lpt[cnt];
                    } else {
                        volatile double term = (double)cnt * log2((double)cnt);
                        sum += term;
                    }
                }
                m &= m - 1u;
            }
        }
    }
    if (want_ent) {
        double log2n = fast_ent ? ap->log2_tab[n] : log2((double)n);
        double ent = log2n - sum / (double)n;
        z->entropy = (ent > 0.0) ? ent : 0.0;
        z->has_entropy = 1u;
    } else {
        z->entropy = 0.0;
        z->has_entropy = 0u;
    }
    z->digits = (int32_t)digits;
    z->uppers = (int32_t)uppers;
    z->lowers = (int32_t)lowers;
    z->hex_chars = (int32_t)hex_chars;
    z->vowels = (int32_t)vowels;
    z->weird_spaces = (int32_t)weird_spaces;
    z->ctrls = (int32_t)ctrls;
    z->high_bytes = (int32_t)high_bytes;
    z->alphas = z->uppers + z->lowers;
    z->spaces = z->weird_spaces + (int32_t)f_space;
    z->b64_chars = z->alphas + z->digits + (int32_t)(f_plus + f_eq + f_dash + f_under + f_slash);
    z->symbols = n - (z->alphas + z->digits + z->spaces + z->ctrls + z->high_bytes);
    z->distinct_syms = __builtin_popcountll(z->raw_byte_mask[0] & ap->hist_symbols[0]) +
                       __builtin_popcountll(z->raw_byte_mask[1] & ap->hist_symbols[1]);
    z->slashes = (int32_t)f_slash;
    z->backslashes = (int32_t)f_bslash;
    z->q_single = (int32_t)f_sq;
    z->q_double = (int32_t)f_dq;
    z->q_tick = (int32_t)f_tick;

    /* Exact trimAccum.finish(n). */
    if (st->first_non_ws < 0) {
        z->first_non_ws = -1;
        z->last_non_ws = -1;
        z->trim_len = 0;
        z->lead_ws = n;
        z->trail_ws = 0;
        z->first_byte = 0u;
        z->last_byte = 0u;
        z->trim_spaces = 0;
        z->trim_newlines = 0;
    } else {
        z->first_non_ws = st->first_non_ws;
        z->last_non_ws = st->last_non_ws;
        z->trim_len = st->last_non_ws - st->first_non_ws + 1;
        z->lead_ws = st->first_non_ws;
        z->trail_ws = n - 1 - st->last_non_ws;
        z->first_byte = st->first_byte;
        z->last_byte = st->last_byte;
        z->trim_spaces = st->blanks_committed;
        z->trim_newlines = st->nl_committed;
    }
    z->lead_ident64 = pk_has_lead_ident64(buf, n);
    z->max_ws_run = st->max_ws_run;
    z->indented_lines = st->indented_lines;

    z->repeat_adj = st->repeat_adj;
    z->periodic_adj = st->periodic_adj;
    z->token_switches = st->token_switches;
    z->case_flips = st->case_flips;
    z->alpha_adj = st->alpha_adj;
    z->raw_max_nest = st->raw_max_nest;
    z->valid_utf8 = (uint8_t)(st->utf8_state == 0u);
    int32_t tail_ascii = n - st->ascii_start;
    z->longest_ascii = (st->longest_ascii > tail_ascii) ? st->longest_ascii : tail_ascii;
    z->raw_bracket_imb = st->bracket_imb + st->round_depth + st->sq_depth + st->curly_depth;
    z->has_win_entropy = st->has_win_entropy;
    z->min_win_entropy = st->min_win_entropy;
    z->max_win_entropy = st->max_win_entropy;

    if (roles48 != NULL) {
        /* Narrow 48 x int64_t role/transition counts to uint16_t and clear roles48 in one pass.
         * Write into a local tmp48[48] buffer before copying to each subobject separately so
         * GCC -O3 strict subobject bounds analysis never treats k>=6 as out-of-bounds on head_roles[6]. */
#ifdef PK_HAS_NEON
        uint16_t tmp48[48];
        const int64x2_t vz = vdupq_n_s64(0);
        for (int k = 0; k < 48; k += 4) {
            uint64x2_t a0 = vreinterpretq_u64_s64(vld1q_s64(roles48 + k));
            uint64x2_t a1 = vreinterpretq_u64_s64(vld1q_s64(roles48 + k + 2));
            vst1q_s64(roles48 + k, vz);
            vst1q_s64(roles48 + k + 2, vz);
            uint32x4_t u32 = vcombine_u32(vmovn_u64(a0), vmovn_u64(a1));
            vst1_u16(tmp48 + k, vmovn_u32(u32));
        }
        memcpy(z->head_roles, tmp48, sizeof(z->head_roles));
        memcpy(z->tail_roles, tmp48 + 6, sizeof(z->tail_roles));
        memcpy(z->trans, tmp48 + 12, sizeof(z->trans));
#else
        for (int k = 0; k < 6; k++) { z->head_roles[k] = (uint16_t)roles48[k]; roles48[k] = 0; }
        for (int k = 0; k < 6; k++) { z->tail_roles[k] = (uint16_t)roles48[6 + k]; roles48[6 + k] = 0; }
        for (int k = 0; k < 36; k++) { z->trans[k] = (uint16_t)roles48[12 + k]; roles48[12 + k] = 0; }
#endif
    }

    z->sketch_deferred = 0u;
    z->sketch_key_off = 0u;
    z->sketch_key_len = 0u;
    if (ap->enable_sketch12 && !skip_sketch) {
        if (st->defer_raw_sketch == 3u && n >= 5 && n <= 65535) {
            z->sketch_deferred = 2u;
        } else if (st->defer_raw_sketch == 2u && st->sketch.cnt == n && n >= 5 && n <= 65535 && st->ext_raw_keys != 0u) {
            uint32_t nwords = (uint32_t)((n + 3) >> 2);
            z->sketch_deferred = 1u;
            z->sketch_key_off = w->sketch_keys_len;
            z->sketch_key_len = (uint16_t)nwords;
            w->sketch_keys_len += nwords;
        } else {
            pk_finish_sketch_eager(&st->sketch, z->raw_sketch12);
        }
    }

    if (ap->has_runs && ap->runs_threshold > 0 && st->repeat_adj >= ap->runs_threshold - 1) {
        z->run_hit = (uint8_t)pk_has_long_run(buf, (uint32_t)n, (uint32_t)(ap->runs_threshold - 1), ap->runs_skip);
    } else {
        z->run_hit = 0u;
    }
}
#if defined(__clang__)
#pragma STDC FP_CONTRACT DEFAULT
#endif

static inline int pk_trim_ws(uint8_t b) {
    return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f';
}

static int pk_pack_compact_track(
    const ragel_c_scan_state * restrict st,
    const ragel_c_track_fixed * restrict tf,
    uint16_t *out_cat_mask, uint16_t *out_bg_row, uint16_t out_cats[16],
    uint8_t *out_nslots, uint8_t slot_ids[PK_COMPACT_MAX_SLOTS], int32_t slot_vals[PK_COMPACT_MAX_SLOTS],
    uint8_t *out_nregs, uint8_t reg_ids[PK_COMPACT_MAX_REGS], int32_t reg_vals[PK_COMPACT_MAX_REGS],
    uint8_t *out_nbg, uint8_t bg_key[PK_COMPACT_MAX_BIGRAMS], uint16_t bg_val[PK_COMPACT_MAX_BIGRAMS]
) {
    uint8_t ns = 0u;
    if ((st->dirty_slot_mask[0] | st->dirty_slot_mask[1]) != 0u) {
        for (int sw = 0; sw < 2; sw++) {
            uint64_t sm = st->dirty_slot_mask[sw];
            int base = sw * 64;
            while (sm != 0u) {
                int sid = base + __builtin_ctzll(sm);
                sm &= sm - 1u;
                int32_t v = tf->slots[sid];
                if (v != 0) {
                    if (ns >= PK_COMPACT_MAX_SLOTS) return 0;
                    slot_ids[ns] = (uint8_t)sid;
                    slot_vals[ns] = v;
                    ns++;
                }
            }
        }
    }
    uint8_t nr = 0u;
    if ((st->dirty_reg_mask[0] | st->dirty_reg_mask[1]) != 0u) {
        for (int rw = 0; rw < 2; rw++) {
            uint64_t rm = st->dirty_reg_mask[rw];
            int base = rw * 64;
            while (rm != 0u) {
                int rid = base + __builtin_ctzll(rm);
                rm &= rm - 1u;
                int32_t v = tf->regs[rid];
                if (v != 0) {
                    if (nr >= PK_COMPACT_MAX_REGS) return 0;
                    reg_ids[nr] = (uint8_t)rid;
                    reg_vals[nr] = v;
                    nr++;
                }
            }
        }
    }
    uint8_t nb = 0u;
    uint16_t bm = st->dirty_bigram_row;
    if (bm != 0u) {
        uint16_t tmp = bm;
        while (tmp != 0u) {
            int r = __builtin_ctz(tmp);
            tmp &= (uint16_t)(tmp - 1u);
            const uint16_t *row = tf->bigram[r];
            for (int c = 0; c < 16; c++) {
                uint16_t v = row[c];
                if (v != 0u) {
                    if (nb >= PK_COMPACT_MAX_BIGRAMS) return 0;
                    bg_key[nb] = (uint8_t)((r << 4) | c);
                    bg_val[nb] = v;
                    nb++;
                }
            }
        }
    }
    *out_cat_mask = st->dirty_cat_mask;
    if (st->dirty_cat_mask != 0u) {
        memcpy(out_cats, tf->cat_hits, 16u * sizeof(uint16_t));
    }
    *out_bg_row = bm;
    *out_nslots = ns;
    *out_nregs = nr;
    *out_nbg = nb;
    return 1;
}

static inline uint32_t pk_count_dirty_chains(const ragel_c_scan_state * restrict st) {
    uint64_t m0 = st->dirty_chain_mask[0];
    uint64_t m1 = st->dirty_chain_mask[1];
    uint64_t m2 = st->dirty_chain_mask[2];
    uint64_t m3 = st->dirty_chain_mask[3];
    if ((m0 | m1 | m2 | m3) == 0u) return 0u;
    return (uint32_t)(__builtin_popcountll(m0) + __builtin_popcountll(m1) +
                      __builtin_popcountll(m2) + __builtin_popcountll(m3));
}

static int pk_pack_compact_chains(
    const ragel_c_prog * restrict prog,
    const ragel_c_scan_state * restrict st,
    const int32_t * restrict chain_arena,
    int reject_unfenced_span,
    uint8_t * restrict out_nchains,
    pk_compact_chain out_chains[PK_COMPACT_MAX_CHAINS]
) {
    uint64_t any = st->dirty_chain_mask[0] | st->dirty_chain_mask[1] |
                   st->dirty_chain_mask[2] | st->dirty_chain_mask[3];
    if (any == 0u) {
        *out_nchains = 0u;
        return 1;
    }
    if (chain_arena == NULL || prog == NULL || prog->num_chains == 0u ||
        prog->num_chains > (uint32_t)(RAGEL_DIRTY_CHAIN_WORDS * 64u)) {
        return 0;
    }
    size_t n_hist = (size_t)prog->total_step_slots * RAGEL_STEP_HIST_SLOTS;
    size_t nc = (size_t)prog->num_chains;
    size_t i32_words = 3u * n_hist + 6u * nc;
    size_t u16_words = (3u * nc + 1u) >> 1;
    const int32_t *last_hit_end = chain_arena + 3u * n_hist;
    const int32_t *last_unfenced_end = last_hit_end + nc;
    const int32_t *unfenced_span_from = last_hit_end + 2u * nc;
    const int32_t *unfenced_span_to = last_hit_end + 3u * nc;
    const int32_t *first_span_from = last_hit_end + 4u * nc;
    const int32_t *first_span_to = last_hit_end + 5u * nc;
    const uint16_t *chain_u16 = (const uint16_t *)(chain_arena + i32_words);
    const uint16_t *chain_hits = chain_u16;
    const uint16_t *unfenced_hits = chain_u16 + nc;
    const uint16_t *fenced_hits = chain_u16 + 2u * nc;
    const uint8_t *chain_u8 = (const uint8_t *)(chain_arena + i32_words + u16_words);
    const uint8_t *max_step_reached = chain_u8;
    const uint8_t *max_unfenced_step = chain_u8 + nc;

    uint8_t nch = 0u;
    for (int cw = 0; cw < RAGEL_DIRTY_CHAIN_WORDS; cw++) {
        uint64_t cm = st->dirty_chain_mask[cw];
        if (cm == 0u) continue;
        uint32_t wbase = (uint32_t)(cw << 6);
        while (cm != 0u) {
            uint32_t cid = wbase + (uint32_t)__builtin_ctzll(cm);
            cm &= cm - 1u;
            if (cid >= prog->num_chains) break;
            if (nch >= PK_COMPACT_MAX_CHAINS) return 0;
            if (reject_unfenced_span && unfenced_span_from[cid] >= 0 && unfenced_span_to[cid] > unfenced_span_from[cid]) {
                return 0;
            }
            pk_compact_chain *dst = &out_chains[nch++];
            dst->last_hit_end = last_hit_end[cid];
            dst->last_unfenced_end = last_unfenced_end[cid];
            dst->unfenced_span_from = unfenced_span_from[cid];
            dst->unfenced_span_to = unfenced_span_to[cid];
            dst->first_span_from = first_span_from[cid];
            dst->first_span_to = first_span_to[cid];
            dst->cid = (uint16_t)cid;
            dst->chain_hits = chain_hits[cid];
            dst->unfenced_hits = unfenced_hits[cid];
            dst->fenced_hits = fenced_hits[cid];
            dst->max_step_reached = max_step_reached[cid];
            dst->max_unfenced_step = max_unfenced_step[cid];
            dst->pad[0] = 0u;
            dst->pad[1] = 0u;
        }
    }
    *out_nchains = nch;
    return 1;
}

void ragel_pk_exec_actions(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    const uint8_t * restrict src,
    int32_t len,
    int32_t start_idx,
    int32_t end_idx,
    ragel_c_cgo_scratch * restrict cgo,
    ragel_c_track_fixed * restrict tf,
    ragel_c_scratch_fixed * restrict sf,
    int64_t * restrict roles48,
    int32_t * restrict chain_arena,
    uint8_t * restrict norm_buf,
    int32_t * restrict norm_span,
    int32_t norm_stride,
    int32_t stage_cap,
    int32_t stage_bytes,
    int32_t stage_words,
    ragel_c_track_fixed * restrict dec_tf,
    int32_t * restrict dec_ca,
    pk_exec_result * restrict eres
) {
    memset(eres, 0, sizeof(*eres));
    eres->next_idx = end_idx;
    if (!p || !w || !p->act.enabled || !cgo || !tf || !sf || start_idx >= end_idx) {
        eres->num_zero_acts = (int32_t)w->zero_len;
        eres->num_dec_zero_acts = (int32_t)w->dec_zero_len;
        eres->num_compact_hits = (int32_t)w->compact_len;
        return;
    }
    const pk_action_plan *ap = &p->act;
    const uint64_t bin_ctrl0 = UINT64_C(0xffffffff) & ~((UINT64_C(1) << '\t') | (UINT64_C(1) << '\n') | (UINT64_C(1) << '\r'));
    (void)len;
    pk_field_rec * restrict out_fields = w->out_fields;
    pk_surface_out * restrict out_surfs = w->out_surfs;
    const int32_t * restrict action_idxs = w->action_idxs;
    const uint32_t action_len = w->action_len;
    uint32_t ap_pos = (start_idx == 0) ? 0u : w->action_pos;
    while (ap_pos < action_len && action_idxs[ap_pos] < start_idx) {
        ap_pos++;
    }

    for (; ap_pos < action_len; ap_pos++) {
        int32_t idx = action_idxs[ap_pos];
        if (idx >= end_idx) break;
        pk_field_rec *rec = &out_fields[idx];
        const pk_role_spec *rs = &p->roles[rec->role];
        pk_surface_out *sout = &out_surfs[rec->surf_idx];
        const uint8_t *eval_buf;
        int32_t eval_len;
        if (rec->dec_off >= 0) {
            eval_buf = w->dec_arena + rec->dec_off;
            eval_len = rec->dec_len;
        } else {
            eval_buf = src + rec->raw_start;
            eval_len = (int32_t)(rec->raw_end - rec->raw_start);
        }

        const int is_long = (ap->through_limit > 0 && eval_len > ap->through_limit);
        const uint64_t skip_subs = (is_long ? ap->long_skip_subs : ap->short_skip_subs) | ap->part_skip_subs[rec->part];
        const uint64_t all_subs = ((is_long ? ap->long_auto_subs : ap->short_auto_subs) & ~ap->sub_no_eof_mask) & ~skip_subs;

        /* Fast-path A: DropPropertyRoles track-only screening (no morph/sketch/win24/histogram!). */
        int is_drop = (rec->field_status == 0u) && (rec->prop_role < 256u) &&
                      ((p->drop_prop_roles[rec->prop_role >> 6] & (UINT64_C(1) << (rec->prop_role & 63u))) != 0u);
        if (is_drop) {
            const uint64_t *m = rec->mask;
            int32_t drop_dlim = (ap->decode_cap > 0 && eval_len > ap->decode_cap) ? ap->decode_cap : eval_len;
            int no_dec = pk_bytes_no_decode(m, eval_buf, eval_len, drop_dlim);
            if (no_dec &&
                (m[2] | m[3]) == 0u &&
                (m[0] & bin_ctrl0) == 0u &&
                (m[1] >> 63) == 0u) {
                int no_b64 = pk_source_mask_no_b64(m, eval_len, ap->b64_pfx, ap->b64_pfx_len);
                if (!no_b64 && eval_len <= 1024) {
                    no_b64 = pk_bytes_no_b64(m, eval_buf, drop_dlim, ap->b64_pfx, ap->b64_pfx_len);
                }
                if (no_b64) {
                /* Compute exact first/last non-ws bytes, spaces, and max_ws_run for trim & regionEOF.
                 * When raw byte mask proves zero ASCII whitespace, answer in O(1) without scanning! */
                int32_t fnw = -1, lnw = -1, sp_cnt = 0, ws_run = 0, max_ws = 0;
                const uint64_t ws_m0 = (UINT64_C(1) << ' ') | (UINT64_C(0x1f) << 9);
                if ((m[0] & ws_m0) == 0u) {
                    if (eval_len > 0) {
                        fnw = 0;
                        lnw = eval_len - 1;
                    }
                } else {
                    for (int32_t j = 0; j < eval_len; j++) {
                        uint8_t ch = eval_buf[j];
                        if (pk_trim_ws(ch)) {
                            sp_cnt++;
                            ws_run++;
                            if (ws_run > max_ws) max_ws = ws_run;
                        } else {
                            ws_run = 0;
                            if (fnw < 0) fnw = j;
                            lnw = j;
                        }
                    }
                }
                uint8_t fb = (fnw >= 0) ? eval_buf[fnw] : 0u;
                uint8_t lb = (lnw >= 0) ? eval_buf[lnw] : 0u;
                if (lb != '#') {
                    ragel_c_scan_state *st = &cgo->st;
                    memset(st, 0, offsetof(ragel_c_scan_state, prod_states));
                    cgo->can_fuse_dec = 0u;
                    cgo->dec_fused = 0u;
                    cgo->narrow.done = 1u;
                    cgo->narrow.count = 0;
                    st->scan_limit = eval_len;
                    st->n = eval_len;
                    st->next_win_end = -1;
                    st->track_only = 2u;
                    st->raw_byte_mask[0] = m[0];
                    st->raw_byte_mask[1] = m[1];
                    st->raw_byte_mask[2] = 0u;
                    st->raw_byte_mask[3] = 0u;
                    st->prev_cat_from = -1;
                    st->raw_soi_state = ap->raw_soi_init;
                    st->trim_soi_state = ap->trim_soi_init;
                    st->in_lead_trim = ap->in_lead_trim_init;
                    st->sol_strict_state = ap->sol_strict_init;
                    st->sol_indent_state = ap->sol_indent_init;
                    st->in_line_indent = ap->in_line_indent_init;
                    st->skip_sub_mask = skip_subs;
                    uint64_t apm = 0u, adm = 0u;
                    pk_apply_source_mask_prune(ap, m, eval_buf, eval_len, &apm, st->prod_states, &adm, st->dfa_states, NULL, NULL);
                    st->active_prod_mask = apm;
                    st->active_dfa_mask = adm;
                    st->dfa_entered_mask = adm;
                    st->new_dfa_mask = 0u;
                    int32_t end_i = ragel_scan_raw_fast(ap->cprog, NULL, eval_buf, cgo, tf, NULL, NULL, chain_arena, NULL, NULL, NULL, NULL, NULL, 0u);
                    int drop_ok = (end_i == eval_len) && (st->eof_done != 0u) &&
                                  (st->ctx == 0u) && (st->total_fence_toggles == 0u) &&
                                  (ap->zero_ignore_cats != 0u || ((st->dirty_cat_mask == 0u) && (st->dirty_bigram_row == 0u))) &&
                                  (w->last_fast_sink != 0u
                                      ? (((st->dirty_slot_mask[0] & ~ap->zero_allow_slot_mask[0]) |
                                          (st->dirty_slot_mask[1] & ~ap->zero_allow_slot_mask[1])) == 0u)
                                      : ((st->dirty_slot_mask[0] | st->dirty_slot_mask[1]) == 0u)) &&
                                  ((st->dirty_chain_mask[0] | st->dirty_chain_mask[1] |
                                    st->dirty_chain_mask[2] | st->dirty_chain_mask[3]) == 0u);
                    if (drop_ok) {
                        uint32_t fw = st->dirty_flag_words & ~ap->fact_word;
                        while (fw != 0u) {
                            int wi = __builtin_ctz(fw);
                            fw &= fw - 1u;
                            uint64_t fv = tf->flags[wi];
                            if ((fv & ~ap->zero_allow_flags[wi]) != 0u ||
                                (ap->has_drop_reject && (fv & ap->drop_reject_flags[wi]) != 0u)) {
                                drop_ok = 0;
                                break;
                            }
                        }
                    }
                    if (drop_ok) {
                        for (uint8_t ri = 0; ri < ap->num_zero_regs; ri++) {
                            if (tf->regs[ap->zero_check_regs[ri]] != 0) {
                                drop_ok = 0;
                                break;
                            }
                        }
                    }
                    uint64_t drop_rem_subs = 0u;
                    if (drop_ok) {
                        drop_rem_subs = pk_filter_guarded_subs(ap, st, tf, m, eval_buf, eval_len, fb, lb, fnw, max_ws, all_subs, 0u, 0);
                        if (drop_rem_subs != 0u && (!ap->has_region_eof || (drop_rem_subs & ~ap->sub_eof_only_mask) != 0u)) {
                            drop_ok = 0;
                        }
                    }
                    if (drop_ok && pk_ensure_zero_cap(w)) {
                        int32_t zidx = (int32_t)w->zero_len++;
                        pk_action_zero_out *z = &w->out_zero_acts[zidx];
                        z->track_only = 1u;
                        z->dec_zero_idx = -1;
                        z->capture_reg_val = 0;
                        z->freq_pct = 0u;
                        z->sketch_deferred = 0u;
                        z->sketch_key_off = 0u;
                        z->sketch_key_len = 0u;
                        z->pending_eof_subs = drop_rem_subs;
                        z->num_dirty_regs = 0u;
                        z->dirty_regs_overflow = 0u;
                        if (drop_rem_subs != 0u) {
                            for (uint8_t ri = 0; ri < ap->num_region_eof_regs; ri++) {
                                z->region_eof_reg_vals[ri] = tf->regs[ap->region_eof_regs[ri]];
                            }
                        }
                        z->bytes_total = eval_len;
                        z->raw_byte_mask[0] = m[0]; z->raw_byte_mask[1] = m[1];
                        z->raw_byte_mask[2] = 0u;   z->raw_byte_mask[3] = 0u;
                        z->dirty_flag_words = st->dirty_flag_words;
                        uint32_t fw = st->dirty_flag_words;
                        while (fw != 0u) {
                            int wi = __builtin_ctz(fw);
                            fw &= fw - 1u;
                            z->flags[wi] = tf->flags[wi];
                        }
                        z->first_non_ws = fnw;
                        z->last_non_ws = lnw;
                        z->trim_len = (fnw >= 0) ? (lnw - fnw + 1) : 0;
                        z->lead_ws = (fnw >= 0) ? fnw : eval_len;
                        z->trail_ws = (fnw >= 0) ? (eval_len - 1 - lnw) : 0;
                        z->spaces = sp_cnt;
                        z->max_ws_run = max_ws;
                        z->first_byte = fb;
                        z->last_byte = lb;
                        z->valid_utf8 = 1u;
                        z->high_bytes = 0;
                        z->ctrls = 0;
                        z->freq_dot = 0u;
                        z->freq_dash = 0u;
                        z->freq_gt = (uint16_t)((m[0] & (UINT64_C(1) << '>')) != 0u);
                        z->freq_under = 0u;
                        z->b64_pending_eof_subs = 0u;
                        z->b64_arena_off = 0u;
                        z->b64_len = 0u;
                        z->b64_pfx_ok = 0u;
                        z->b64_mask_hit = 0u;
                        z->has_allow_slots = ((st->dirty_slot_mask[0] | st->dirty_slot_mask[1]) != 0u) ? 1u : 0u;
                        rec->scalar_idx = zidx;
                        rec->outcome = PK_OUT_DROPPED;
                        pk_dirty_reset_lane(st, tf, NULL, 0);
                        continue;
                    }
                    /* Track-only found a non-zero signal (<= 0.01% of dropped headers):
                     * reset tf and fall through to full scan below! */
                    pk_dirty_reset_lane(st, tf, NULL, 0);
                    if ((st->dirty_chain_mask[0] | st->dirty_chain_mask[1] |
                         st->dirty_chain_mask[2] | st->dirty_chain_mask[3]) != 0u) {
                        /* Rare chain hit on dropped field: defer cleanly to Go full path. */
                        if (rec->aux_flags & PK_AF_SKIP_SURF) {
                            uint8_t dummy_st = 0;
                            int32_t dummy_rec = 0;
                            pk_eval_surface_action_lean(p, rs->surf_idx, NULL, NULL, eval_buf, (uint32_t)eval_len, rec->mask, sout, &dummy_st, &dummy_rec, NULL, 0, NULL, 0, NULL);
                            rec->aux_flags &= (uint8_t)~(PK_AF_SKIP_SURF | PK_AF_DEFER_UTF8 | PK_AF_DEFER_IMB | PK_AF_DEFER_WIN);
                        } else if (rec->aux_flags & (PK_AF_DEFER_UTF8 | PK_AF_DEFER_IMB | PK_AF_DEFER_WIN)) {
                            pk_materialize_deferred_surf(p, rs->surf_idx, eval_buf, (uint32_t)eval_len, rec, sout);
                        }
                        /* Yield with has_live = 0? No, tf->chainArena was dirtied; leave Go to reset via PK_OUT_ACTION_NEED! */
                        w->action_pos = ap_pos + 1u;
                        eres->next_idx = idx;
                        eres->has_live = 0u;
                        eres->has_more_actions = (uint8_t)(w->action_pos < action_len);
                        eres->num_zero_acts = (int32_t)w->zero_len;
                        eres->num_dec_zero_acts = (int32_t)w->dec_zero_len;
                        eres->num_compact_hits = (int32_t)w->compact_len;
                        return;
                    }
                } /* end if (lb != '#') */
                } /* end if (no_b64) */
            }
            /* Lazily populate skipped surface window if falling through to full scan. */
            if (rec->aux_flags & PK_AF_SKIP_SURF) {
                uint8_t dummy_st = 0;
                int32_t dummy_rec = 0;
                pk_eval_surface_action_lean(p, rs->surf_idx, NULL, NULL, eval_buf, (uint32_t)eval_len, rec->mask, sout, &dummy_st, &dummy_rec, NULL, 0, NULL, 0, NULL);
                rec->aux_flags &= (uint8_t)~(PK_AF_SKIP_SURF | PK_AF_DEFER_UTF8);
            }
        }

        /* Fast-path B: Full in-place C99 ragel_scan_raw_fast directly on a.lane. */
        ragel_c_scan_state *st = &cgo->st;
        memset(st, 0, offsetof(ragel_c_scan_state, prod_states));
        cgo->narrow.done = 0u;
        cgo->narrow.count = 0;
        cgo->sd.raw_decode_flags = 0u;
        cgo->sd.norm_decode_flags = 0u;
        cgo->dec_fused = 0u;
        cgo->can_fuse_dec = 0u;

        int32_t dec_lim = (eval_len < ap->decode_cap) ? eval_len : ap->decode_cap;
        int32_t win_step = (eval_len > 512) ? (eval_len / 32) : 12;
        int32_t next_win = (ap->enable_win_entropy && eval_len >= 48) ? 23 : -1;

        uint64_t apm = 0u, adm = 0u;
        uint8_t no_dec = 0u, no_b64 = 0u;
        pk_apply_source_mask_prune(ap, rec->mask, eval_buf, eval_len, &apm, st->prod_states, &adm, st->dfa_states, &no_dec, &no_b64);

        st->scan_limit = eval_len;
        st->n = eval_len;
        st->half = eval_len / 2;
        st->dec_limit = dec_lim;
        st->win_step = win_step;
        st->next_win_end = next_win;
        st->collect_morph = ap->collect_morph;
        st->has_role_lut = ap->has_role_lut;
        st->need_quote_bracket = 1u;
        const uint8_t zero_copy_sketch = (uint8_t)((w->last_fast_sink != 0u || ap->defer_raw_sketch != 0u) && ap->enable_sketch12 != 0u && eval_len >= 5 && eval_len <= 65535);
        st->enable_sketch12 = ap->enable_sketch12;
        if (zero_copy_sketch) {
            st->defer_raw_sketch = 3u;
        }
        st->enable_b64 = (uint8_t)(ap->enable_b64 && !no_b64);
        st->enable_inline_decode = (uint8_t)(ap->enable_inline_decode && !no_dec);
        st->mask_known = 1u;
        st->raw_byte_mask[0] = rec->mask[0];
        st->raw_byte_mask[1] = rec->mask[1];
        st->raw_byte_mask[2] = rec->mask[2];
        st->raw_byte_mask[3] = rec->mask[3];
        st->min_win_entropy = (next_win >= 0) ? 8.0 : 0.0;
        st->max_win_entropy = 0.0;
        st->first_non_ws = -1;
        st->last_non_ws = -1;
        st->prev_role = -1;
        st->b64_pfx_start = -1;
        st->b64_pfx_end = -1;
        st->b64_cur_start = -1;
        st->prev_cat_from = -1;
        st->raw_soi_state = ap->raw_soi_init;
        st->trim_soi_state = ap->trim_soi_init;
        st->in_lead_trim = ap->in_lead_trim_init;
        st->sol_strict_state = ap->sol_strict_init;
        st->sol_indent_state = ap->sol_indent_init;
        st->in_line_indent = ap->in_line_indent_init;
        st->skip_sub_mask = skip_subs;
        st->active_prod_mask = apm;
        st->active_dfa_mask = adm;
        st->dfa_entered_mask = adm;
        st->new_dfa_mask = 0u;

        if (st->enable_inline_decode && norm_buf != NULL && norm_span != NULL) {
            pk_init_c99_decoder(ap, &cgo->sd, eval_len, dec_lim, norm_stride, stage_cap, stage_bytes, stage_words);
            if (dec_tf != NULL) {
                cgo->can_fuse_dec = 1u;
            }
        } else if ((rec->mask[3] & ~UINT64_C(0xf)) == 0u) {
            cgo->narrow.done = 1u;
            cgo->narrow.count = 0;
        }

        int32_t end_i = ragel_scan_raw_fast(
            ap->cprog,
            ap->has_role_lut ? ap->role_lut : NULL,
            eval_buf,
            cgo,
            tf,
            sf,
            roles48,
            chain_arena,
            st->enable_inline_decode ? norm_buf : NULL,
            st->enable_inline_decode ? norm_span : NULL,
            (st->enable_inline_decode && cgo->can_fuse_dec) ? dec_tf : NULL,
            (st->enable_inline_decode && cgo->can_fuse_dec) ? dec_ca : NULL,
            NULL,
            0u
        );

        /* Materialize deferred UTF-8 validity in O(1) from st->utf8_state when full scan completed! */
        if (rec->aux_flags & PK_AF_DEFER_UTF8) {
            if (end_i == eval_len) {
                sout->valid_utf8 = (uint8_t)(st->utf8_state == 0u);
            } else {
                sout->valid_utf8 = pk_validate_utf8_fast(p->surfaces[rs->surf_idx], eval_buf, (uint32_t)eval_len);
            }
            rec->aux_flags &= (uint8_t)~PK_AF_DEFER_UTF8;
        }

        /* Materialize deferred paren-only imbalance in O(1) from morphology state when full scan completed! */
        if (rec->aux_flags & PK_AF_DEFER_IMB) {
            if (end_i == eval_len && st->collect_morph != 0u) {
                sout->imbalance = st->bracket_imb + st->round_depth + st->sq_depth + st->curly_depth;
            } else {
                sout->imbalance = (int32_t)pk_eval_surface_paren_only(p, rs->surf_idx, eval_buf, (uint32_t)eval_len);
            }
            rec->aux_flags &= (uint8_t)~PK_AF_DEFER_IMB;
        }

        /* Materialize deferred SyntaxWindow: O(popcount) from sf->freq256 for <=64B, NEON window for >64B. */
        if (rec->aux_flags & PK_AF_DEFER_WIN) {
            if (eval_len <= 64) {
                const uint64_t *wl = p->surf_win_lut[rs->surf_idx];
                uint64_t wb = 0u;
                if (end_i == eval_len) {
                    uint64_t w0 = rec->mask[0] & p->surf_win_mask[rs->surf_idx][0];
                    uint64_t w1 = rec->mask[1] & p->surf_win_mask[rs->surf_idx][1];
                    if ((w0 | w1) != 0u) {
                        while (w0) {
                            int k = __builtin_ctzll(w0);
                            wb += (uint64_t)sf->freq256[k] * wl[k];
                            w0 &= w0 - 1u;
                        }
                        while (w1) {
                            int k = 64 | __builtin_ctzll(w1);
                            wb += (uint64_t)sf->freq256[k] * wl[k];
                            w1 &= w1 - 1u;
                        }
                    }
                } else {
                    for (int32_t wi = 0; wi < eval_len; wi++) {
                        wb += wl[eval_buf[wi]];
                    }
                }
                sout->win_best = wb;
                sout->win_end = eval_len;
            } else {
                pk_eval_win_only_neon(p, rs->surf_idx, eval_buf, (uint32_t)eval_len, &sout->win_best, &sout->win_end);
            }
            sout->win_known = 1u;
            rec->aux_flags &= (uint8_t)~PK_AF_DEFER_WIN;
        }

        /* Check if this field is provably ZeroEff + no Go sub-EOF + no decode/b64/narrow. */
        int zero_ok = (end_i == eval_len) && (eval_len <= 65535) && (st->eof_done != 0u) &&
                      (cgo->dec_fused == 0u) &&
                      (!st->enable_inline_decode || (cgo->sd.forked == 0u && cgo->sd.has_decoded == 0u &&
                          (cgo->sd.comment_hits | cgo->sd.hex_uni_esc | cgo->sd.url_enc_bytes |
                           cgo->sd.html_ent_count | cgo->sd.confusable_seq_hits | cgo->sd.bidi_mark_hits |
                           cgo->sd.latin_fold_hits | cgo->sd.latin_infix_hits | cgo->sd.null_bytes) == 0)) &&
                      (cgo->narrow.done != 0u && cgo->narrow.count == 0) &&
                      (st->ctx == 0u) && (st->total_fence_toggles == 0u) &&
                      (ap->zero_ignore_cats != 0u || ((st->dirty_cat_mask == 0u) && (st->dirty_bigram_row == 0u))) &&
                      (w->last_fast_sink != 0u
                          ? ((((st->dirty_slot_mask[0] & ~ap->zero_allow_slot_mask[0]) |
                               (st->dirty_slot_mask[1] & ~ap->zero_allow_slot_mask[1])) == 0u) &&
                             (((st->dirty_slot_mask[0] | st->dirty_slot_mask[1]) == 0u) ||
                              ((st->raw_byte_mask[2] | st->raw_byte_mask[3]) == 0u &&
                               (st->last_non_ws < 0 || st->last_byte != '#'))))
                          : ((st->dirty_slot_mask[0] | st->dirty_slot_mask[1]) == 0u)) &&
                      ((st->dirty_chain_mask[0] | st->dirty_chain_mask[1] |
                        st->dirty_chain_mask[2] | st->dirty_chain_mask[3]) == 0u);
        uint8_t b64_buf[512];
        uint64_t b64_mask[4];
        uint8_t b64_fb = 0u, b64_lb = 0u, b64_pfx_ok = 0u;
        int32_t b64_len = 0;
        if (zero_ok && st->enable_b64) {
            if (w->last_fast_sink != 0u && dec_tf != NULL && dec_ca != NULL) {
                b64_len = pk_b64_extract_preview(eval_buf, dec_lim, st, b64_buf, b64_mask, &b64_fb, &b64_lb, &b64_pfx_ok);
            } else if (pk_b64_may_emit(eval_buf, dec_lim, st)) {
                zero_ok = 0;
            }
        }
        if (zero_ok && b64_len > 0) {
            if (st->last_non_ws >= 0 && st->last_byte == '#') {
                zero_ok = 0;
            } else if ((st->raw_byte_mask[2] | st->raw_byte_mask[3]) != 0u) {
                uint32_t rh = 0u;
                for (int wi = 2; wi < 4; wi++) {
                    uint64_t mh = st->raw_byte_mask[wi];
                    int base = wi << 6;
                    while (mh != 0u) {
                        rh += sf->freq256[base | __builtin_ctzll(mh)];
                        mh &= mh - 1u;
                    }
                }
                if (rh >= 12u) zero_ok = 0;
            }
        }
        if (zero_ok) {
            uint32_t fw = st->dirty_flag_words & ~ap->fact_word;
            while (fw != 0u) {
                int wi = __builtin_ctz(fw);
                fw &= fw - 1u;
                if ((tf->flags[wi] & ~ap->zero_allow_flags[wi]) != 0u) {
                    zero_ok = 0;
                    break;
                }
            }
        }
        if (zero_ok) {
            for (uint8_t ri = 0; ri < ap->num_zero_regs; ri++) {
                if (tf->regs[ap->zero_check_regs[ri]] != 0) {
                    zero_ok = 0;
                    break;
                }
            }
        }
        uint64_t zero_rem_subs = 0u;
        if (zero_ok) {
            uint8_t fb = (st->first_non_ws >= 0) ? st->first_byte : 0u;
            uint8_t lb = (st->last_non_ws >= 0) ? st->last_byte : 0u;
            zero_rem_subs = pk_filter_guarded_subs(ap, st, tf, st->raw_byte_mask, eval_buf, eval_len, fb, lb, st->first_non_ws, st->max_ws_run, all_subs, 0u, 0);
            if (zero_rem_subs != 0u && (!ap->has_region_eof || (zero_rem_subs & ~ap->sub_eof_only_mask) != 0u)) {
                zero_ok = 0;
            }
        }

        if (zero_ok && b64_len > 0) {
            ragel_c_scan_state *bst = &cgo->dec_st;
            memset(bst, 0, offsetof(ragel_c_scan_state, prod_states));
            bst->next_win_end = -1;
            bst->track_only = 1u;
            bst->track_kind = 2u;
            bst->ctx = 0u;
            bst->prev_cat_from = -1;
            bst->raw_soi_state = ap->raw_soi_init;
            bst->trim_soi_state = ap->trim_soi_init;
            bst->in_lead_trim = ap->in_lead_trim_init;
            bst->sol_strict_state = ap->sol_strict_init;
            bst->sol_indent_state = ap->sol_indent_init;
            bst->in_line_indent = ap->in_line_indent_init;
            bst->skip_sub_mask = skip_subs;
            uint64_t bpm = 0u, bdm = 0u;
            pk_apply_source_mask_prune(ap, b64_mask, b64_buf, b64_len, &bpm, bst->prod_states, &bdm, bst->dfa_states, NULL, NULL);
            bst->active_prod_mask = bpm;
            bst->active_dfa_mask = bdm;
            bst->dfa_entered_mask = bdm;
            bst->new_dfa_mask = 0u;
            int32_t b64_end = ragel_scan_b64_track_fast(ap->cprog, b64_buf, b64_len, cgo, bst, dec_tf, dec_ca, b64_mask);
            int b64_zero_ok = (rec->field_status == 0u) && (b64_end == b64_len) && (bst->eof_done != 0u) &&
                              (bst->ctx == 0u) && (bst->total_fence_toggles == 0u) &&
                              (ap->zero_ignore_cats != 0u || ((bst->dirty_cat_mask == 0u) && (bst->dirty_bigram_row == 0u))) &&
                              (((bst->dirty_slot_mask[0] & ~ap->zero_allow_slot_mask[0]) |
                                (bst->dirty_slot_mask[1] & ~ap->zero_allow_slot_mask[1])) == 0u) &&
                              ((bst->dirty_chain_mask[0] | bst->dirty_chain_mask[1] |
                                bst->dirty_chain_mask[2] | bst->dirty_chain_mask[3]) == 0u);
            if (b64_zero_ok) {
                uint32_t fw = bst->dirty_flag_words & ~ap->fact_word;
                while (fw != 0u) {
                    int wi = __builtin_ctz(fw);
                    fw &= fw - 1u;
                    if ((dec_tf->flags[wi] & ~ap->zero_allow_flags[wi]) != 0u) {
                        b64_zero_ok = 0;
                        break;
                    }
                }
            }
            if (b64_zero_ok) {
                for (uint8_t ri = 0; ri < ap->num_zero_regs; ri++) {
                    if (dec_tf->regs[ap->zero_check_regs[ri]] != 0) {
                        b64_zero_ok = 0;
                        break;
                    }
                }
            }
            uint64_t b64_rem_subs = 0u;
            if (b64_zero_ok) {
                b64_rem_subs = pk_filter_guarded_subs(ap, bst, dec_tf, b64_mask, b64_buf, b64_len, b64_fb, b64_lb, -1, 0, all_subs, 2u, 0);
                if (b64_rem_subs != 0u && (!ap->has_region_eof || (b64_rem_subs & ~ap->sub_eof_only_mask) != 0u)) {
                    b64_zero_ok = 0;
                }
            }
            if (b64_zero_ok && pk_ensure_dec_zero_buf_cap(w, (uint32_t)b64_len) && pk_ensure_zero_cap(w)) {
                int32_t zidx = (int32_t)w->zero_len++;
                pk_action_zero_out *z = &w->out_zero_acts[zidx];
                uint32_t rdf = st->enable_inline_decode ? (uint32_t)cgo->sd.raw_decode_flags : 0u;
                pk_finish_zero_out(ap, w, st, tf, sf, roles48, rdf, eval_buf, eval_len, 0, z);
                uint32_t boff = w->dec_zero_buf_len;
                memcpy(w->dec_zero_buf + boff, b64_buf, (size_t)b64_len);
                w->dec_zero_buf_len = boff + (uint32_t)b64_len;
                z->b64_arena_off = boff;
                z->b64_len = (uint16_t)b64_len;
                z->b64_pfx_ok = b64_pfx_ok;
                z->b64_mask_hit = (uint8_t)(((b64_mask[0] & ap->zero_b64_observe_mask[0]) |
                                             (b64_mask[1] & ap->zero_b64_observe_mask[1]) |
                                             (b64_mask[2] & ap->zero_b64_observe_mask[2]) |
                                             (b64_mask[3] & ap->zero_b64_observe_mask[3])) != 0u);
                z->b64_pending_eof_subs = b64_rem_subs;
                z->pending_eof_subs = zero_rem_subs;
                z->num_dirty_regs = 0u;
                z->dirty_regs_overflow = 0u;
                if (zero_rem_subs != 0u) {
                    for (uint8_t ri = 0; ri < ap->num_region_eof_regs; ri++) {
                        z->region_eof_reg_vals[ri] = tf->regs[ap->region_eof_regs[ri]];
                    }
                    for (int rw = 0; rw < 2; rw++) {
                        uint64_t rm = st->dirty_reg_mask[rw];
                        int base = rw * 64;
                        while (rm != 0u) {
                            int bit = __builtin_ctzll(rm);
                            rm &= rm - 1u;
                            int rid = base + bit;
                            int32_t val = tf->regs[rid];
                            if (val != 0) {
                                if (z->num_dirty_regs < 8u) {
                                    z->dirty_reg_ids[z->num_dirty_regs] = (uint8_t)rid;
                                    z->dirty_reg_vals[z->num_dirty_regs] = val;
                                    z->num_dirty_regs++;
                                } else {
                                    z->dirty_regs_overflow = 1u;
                                }
                            }
                        }
                    }
                }
                rec->scalar_idx = zidx;
                rec->outcome = PK_OUT_ACTION_B64_ZERO;
                pk_dirty_reset_lane(st, tf, NULL, 0);
                pk_dirty_reset_lane(bst, dec_tf, NULL, 0);
                continue;
            }
            pk_dirty_reset_lane(bst, dec_tf, NULL, 0);
            if ((bst->dirty_chain_mask[0] | bst->dirty_chain_mask[1] |
                 bst->dirty_chain_mask[2] | bst->dirty_chain_mask[3]) != 0u ||
                dec_tf->positions.count != 0u) {
                ragel_reset_dirty_chains_fast(ap->cprog, bst, dec_tf, dec_ca);
            }
            zero_ok = 0;
        }

        if (zero_ok && pk_ensure_zero_cap(w)) {
            int32_t zidx = (int32_t)w->zero_len++;
            pk_action_zero_out *z = &w->out_zero_acts[zidx];
            uint32_t rdf = st->enable_inline_decode ? (uint32_t)cgo->sd.raw_decode_flags : 0u;
            pk_finish_zero_out(ap, w, st, tf, sf, roles48, rdf, eval_buf, eval_len, 0, z);
            z->pending_eof_subs = zero_rem_subs;
            z->num_dirty_regs = 0u;
            z->dirty_regs_overflow = 0u;
            if (zero_rem_subs != 0u || rec->field_status != 0u) {
                for (uint8_t ri = 0; ri < ap->num_region_eof_regs; ri++) {
                    z->region_eof_reg_vals[ri] = tf->regs[ap->region_eof_regs[ri]];
                }
                for (int rw = 0; rw < 2; rw++) {
                    uint64_t rm = st->dirty_reg_mask[rw];
                    int base = rw * 64;
                    while (rm != 0u) {
                        int bit = __builtin_ctzll(rm);
                        rm &= rm - 1u;
                        int rid = base + bit;
                        int32_t val = tf->regs[rid];
                        if (val != 0) {
                            if (z->num_dirty_regs < 8u) {
                                z->dirty_reg_ids[z->num_dirty_regs] = (uint8_t)rid;
                                z->dirty_reg_vals[z->num_dirty_regs] = val;
                                z->num_dirty_regs++;
                            } else {
                                z->dirty_regs_overflow = 1u;
                            }
                        }
                    }
                }
            }
            rec->scalar_idx = zidx;
            rec->outcome = PK_OUT_ACTION_ZERO;
            /* roles48 was already cleared inside pk_finish_zero_out. */
            pk_dirty_reset_lane(st, tf, NULL, 0);
            continue;
        }

        /* Fast-path B2: Fused decoded-track ZeroEff (TrackRaw + TrackDecoded both zero-effects). */
        if (w->last_fast_sink != 0u && rec->field_status == 0u && cgo->dec_fused != 0u && end_i == eval_len && eval_len <= 65535 &&
            st->eof_done != 0u && st->utf8_state == 0u && dec_tf != NULL && norm_buf != NULL &&
            cgo->sd.finished != 0u && cgo->sd.has_decoded != 0u &&
            cgo->sd.norm_out > 0 && cgo->sd.norm_out <= 65535 &&
            cgo->sd.norm_valid_utf8 != 0u && (cgo->sd.norm_byte_mask[0] & 1u) == 0u &&
            cgo->sd.null_bytes == 0 && cgo->sd.confusable_seq_hits == 0 &&
            cgo->sd.hex_uni_esc < 5 && cgo->sd.html_ent_count < 6 && cgo->sd.norm_high_bytes < 12 &&
            cgo->narrow.done != 0u && cgo->narrow.count == 0) {
            ragel_c_scan_state *dst = &cgo->dec_st;
            const int32_t norm_out = cgo->sd.norm_out;
            uint8_t raw_fb = (st->first_non_ws >= 0) ? st->first_byte : 0u;
            uint8_t raw_lb = (st->last_non_ws >= 0) ? st->last_byte : 0u;
            uint8_t dec_fb = (cgo->sd.nt_first_non_ws >= 0) ? cgo->sd.nt_first_byte : 0u;
            uint8_t dec_lb = (cgo->sd.nt_last_non_ws >= 0) ? cgo->sd.nt_last_byte : 0u;
            int dec_zero_ok = (dst->pos == norm_out) && (dst->eof_done != 0u) &&
                              (raw_lb != '#') && (dec_lb != '#') &&
                              (st->ctx == 0u) && (st->total_fence_toggles == 0u) &&
                              (dst->ctx == 0u) && (dst->total_fence_toggles == 0u) &&
                              (ap->zero_ignore_cats != 0u ||
                               ((st->dirty_cat_mask == 0u) && (st->dirty_bigram_row == 0u) &&
                                (dst->dirty_cat_mask == 0u) && (dst->dirty_bigram_row == 0u))) &&
                              ((((st->dirty_slot_mask[0] & ~ap->zero_allow_slot_mask[0]) |
                                 (st->dirty_slot_mask[1] & ~ap->zero_allow_slot_mask[1])) == 0u) &&
                               (((st->dirty_slot_mask[0] | st->dirty_slot_mask[1]) == 0u) ||
                                ((st->raw_byte_mask[2] | st->raw_byte_mask[3]) == 0u))) &&
                              ((((dst->dirty_slot_mask[0] & ~ap->zero_allow_slot_mask[0]) |
                                 (dst->dirty_slot_mask[1] & ~ap->zero_allow_slot_mask[1])) == 0u) &&
                               (((dst->dirty_slot_mask[0] | dst->dirty_slot_mask[1]) == 0u) ||
                                ((cgo->sd.norm_byte_mask[2] | cgo->sd.norm_byte_mask[3]) == 0u))) &&
                              ((st->dirty_chain_mask[0] | st->dirty_chain_mask[1] |
                                st->dirty_chain_mask[2] | st->dirty_chain_mask[3]) == 0u) &&
                              ((dst->dirty_chain_mask[0] | dst->dirty_chain_mask[1] |
                                dst->dirty_chain_mask[2] | dst->dirty_chain_mask[3]) == 0u);
            if (dec_zero_ok && (st->raw_byte_mask[2] | st->raw_byte_mask[3]) != 0u) {
                uint32_t rh = 0u;
                for (int wi = 2; wi < 4; wi++) {
                    uint64_t mh = st->raw_byte_mask[wi];
                    int base = wi << 6;
                    while (mh != 0u) {
                        rh += sf->freq256[base | __builtin_ctzll(mh)];
                        mh &= mh - 1u;
                    }
                }
                if (rh >= 12u) dec_zero_ok = 0;
            }
            if (dec_zero_ok && st->enable_b64) {
                if (pk_b64_may_emit(eval_buf, dec_lim, st)) {
                    dec_zero_ok = 0;
                }
            }
            if (dec_zero_ok) {
                uint32_t fw = st->dirty_flag_words & ~ap->fact_word;
                while (fw != 0u) {
                    int wi = __builtin_ctz(fw);
                    fw &= fw - 1u;
                    if ((tf->flags[wi] & ~ap->zero_allow_flags[wi]) != 0u) {
                        dec_zero_ok = 0;
                        break;
                    }
                }
            }
            if (dec_zero_ok) {
                uint32_t fw = dst->dirty_flag_words & ~ap->fact_word;
                while (fw != 0u) {
                    int wi = __builtin_ctz(fw);
                    fw &= fw - 1u;
                    if ((dec_tf->flags[wi] & ~ap->zero_allow_flags[wi]) != 0u) {
                        dec_zero_ok = 0;
                        break;
                    }
                }
            }
            if (dec_zero_ok) {
                for (uint8_t ri = 0; ri < ap->num_zero_regs; ri++) {
                    uint16_t rid = ap->zero_check_regs[ri];
                    if (tf->regs[rid] != 0 || dec_tf->regs[rid] != 0) {
                        dec_zero_ok = 0;
                        break;
                    }
                }
            }
            uint64_t raw_rem_subs = 0u, dec_rem_subs = 0u;
            if (dec_zero_ok) {
                raw_rem_subs = pk_filter_guarded_subs(ap, st, tf, st->raw_byte_mask, eval_buf, eval_len, raw_fb, raw_lb, st->first_non_ws, st->max_ws_run, all_subs, 0u, 0);
                if (raw_rem_subs != 0u && (!ap->has_region_eof || (raw_rem_subs & ~ap->sub_eof_only_mask) != 0u)) {
                    dec_zero_ok = 0;
                }
            }
            if (dec_zero_ok) {
                int dec_esc_bits = ((cgo->sd.hex_uni_esc != 0 || cgo->sd.confusable_seq_hits != 0) ? 1 : 0) |
                                   ((cgo->sd.comment_hits != 0) ? 2 : 0);
                dec_rem_subs = pk_filter_guarded_subs(ap, dst, dec_tf, cgo->sd.norm_byte_mask, norm_buf, norm_out, dec_fb, dec_lb, cgo->sd.nt_first_non_ws, cgo->sd.nt_max_ws_run, all_subs, 1u, dec_esc_bits);
                if (dec_rem_subs != 0u && (!ap->has_region_eof || (dec_rem_subs & ~ap->sub_eof_only_mask) != 0u)) {
                    dec_zero_ok = 0;
                }
            }
            const int has_any_eof = (raw_rem_subs != 0u || dec_rem_subs != 0u);
            if (dec_zero_ok && (!has_any_eof || pk_ensure_dec_zero_buf_cap(w, (uint32_t)norm_out)) &&
                pk_ensure_zero_cap(w) && pk_ensure_dec_zero_cap(w)) {
                int32_t zidx = (int32_t)w->zero_len++;
                int32_t dzidx = (int32_t)w->dec_zero_len++;
                pk_action_zero_out *z = &w->out_zero_acts[zidx];
                pk_action_dec_zero_out *dz = &w->out_dec_zero[dzidx];
                uint32_t rdf = (uint32_t)cgo->sd.raw_decode_flags;
                pk_finish_zero_out(ap, w, st, tf, sf, roles48, rdf, eval_buf, eval_len, has_any_eof ? 0 : 1, z);
                z->dec_zero_idx = dzidx;
                z->pending_eof_subs = raw_rem_subs;
                z->num_dirty_regs = 0u;
                z->dirty_regs_overflow = 0u;
                if (has_any_eof) {
                    for (uint8_t ri = 0; ri < ap->num_region_eof_regs; ri++) {
                        z->region_eof_reg_vals[ri] = tf->regs[ap->region_eof_regs[ri]];
                    }
                    for (int rw = 0; rw < 2; rw++) {
                        uint64_t rm = st->dirty_reg_mask[rw];
                        int base = rw * 64;
                        while (rm != 0u) {
                            int bit = __builtin_ctzll(rm);
                            rm &= rm - 1u;
                            int rid = base + bit;
                            int32_t val = tf->regs[rid];
                            if (val != 0) {
                                if (z->num_dirty_regs < 8u) {
                                    z->dirty_reg_ids[z->num_dirty_regs] = (uint8_t)rid;
                                    z->dirty_reg_vals[z->num_dirty_regs] = val;
                                    z->num_dirty_regs++;
                                } else {
                                    z->dirty_regs_overflow = 1u;
                                }
                            }
                        }
                    }
                }

                ragel_c_sd_state *sd = &cgo->sd;
                dz->norm_byte_mask[0] = sd->norm_byte_mask[0];
                dz->norm_byte_mask[1] = sd->norm_byte_mask[1];
                dz->norm_byte_mask[2] = sd->norm_byte_mask[2];
                dz->norm_byte_mask[3] = sd->norm_byte_mask[3];
                dz->dec_dirty_flag_words = dst->dirty_flag_words;
                for (uint32_t fw = dst->dirty_flag_words; fw != 0u; fw &= fw - 1u) {
                    int wi = __builtin_ctz(fw);
                    dz->dec_flags[wi] = dec_tf->flags[wi];
                }
                dz->dec_pending_eof_subs = dec_rem_subs;
                dz->norm_prefix_sum = sd->prefix_sum;
                dz->norm_decode_flags = (uint32_t)(sd->norm_decode_flags & RAGEL_DEC_FLAG_PUBLIC_MASK);
                dz->norm_len = norm_out;
                dz->url_enc_bytes = sd->url_enc_bytes;
                dz->html_ent_count = sd->html_ent_count;
                dz->hex_uni_esc = sd->hex_uni_esc;
                dz->json_ascii_escapes = sd->json_ascii_escapes;
                dz->html_numeric_ascii = sd->html_numeric_ascii;
                dz->confusable_seq_hits = sd->confusable_seq_hits;
                dz->bidi_mark_hits = sd->bidi_mark_hits;
                dz->latin_fold_hits = sd->latin_fold_hits;
                dz->latin_infix_hits = sd->latin_infix_hits;
                dz->comment_hits = sd->comment_hits;
                dz->null_bytes = sd->null_bytes;
                dz->nested_layers = sd->nested_layers;
                dz->norm_digits = sd->norm_digits;
                dz->norm_alphas = sd->norm_alphas;
                dz->norm_vowels = sd->norm_vowels;
                dz->norm_blanks = sd->norm_blanks;
                dz->norm_spaces = sd->norm_spaces;
                dz->norm_newlines = sd->norm_newlines;
                dz->norm_slashes = sd->norm_slashes;
                dz->norm_high_bytes = sd->norm_high_bytes;
                dz->norm_letter_bytes = sd->norm_letter_bytes;
                dz->norm_overlong_leads = sd->norm_overlong_leads;
                dz->norm_symbols = sd->norm_symbols;
                if (sd->nt_first_non_ws < 0) {
                    dz->nt_first_non_ws = -1;
                    dz->nt_last_non_ws = -1;
                    dz->nt_trim_len = 0;
                    dz->nt_lead_ws = norm_out;
                    dz->nt_trail_ws = 0;
                    dz->nt_first_byte = 0u;
                    dz->nt_last_byte = 0u;
                    dz->nt_trim_spaces = 0;
                    dz->nt_trim_newlines = 0;
                } else {
                    dz->nt_first_non_ws = sd->nt_first_non_ws;
                    dz->nt_last_non_ws = sd->nt_last_non_ws;
                    dz->nt_trim_len = sd->nt_last_non_ws - sd->nt_first_non_ws + 1;
                    dz->nt_lead_ws = sd->nt_first_non_ws;
                    dz->nt_trail_ws = norm_out - 1 - sd->nt_last_non_ws;
                    dz->nt_first_byte = sd->nt_first_byte;
                    dz->nt_last_byte = sd->nt_last_byte;
                    dz->nt_trim_spaces = sd->nt_blanks_committed;
                    dz->nt_trim_newlines = sd->nt_nl_committed;
                }
                dz->nt_lead_ident64 = pk_has_lead_ident64(norm_buf, norm_out);
                dz->nt_max_ws_run = sd->nt_max_ws_run;
                dz->nt_indented_lines = sd->nt_indented_lines;
                dz->norm_valid_utf8 = sd->norm_valid_utf8;
                dz->query_plus_decoded = sd->used_query_plus;
                dz->single_layer_url = sd->single_layer_url;
                dz->url_decoded_upper = sd->url_has_upper;
                dz->raw_cat_mask = st->dirty_cat_mask;
                dz->dec_cat_mask = dst->dirty_cat_mask;
                if (RAGEL_UNLIKELY((dst->dirty_slot_mask[0] | dst->dirty_slot_mask[1]) != 0u)) {
                    dz->dec_has_allow_slots = 1u;
                    for (uint8_t si = 0; si < ap->num_zero_capture_slots; si++) {
                        int32_t sv = dec_tf->slots[ap->zero_capture_slots[si]];
                        dz->dec_capture_slots[si] = (sv <= 0) ? 0u : (sv > 65535 ? 65535u : (uint16_t)sv);
                    }
                    for (uint8_t si = ap->num_zero_capture_slots; si < 4u; si++) {
                        dz->dec_capture_slots[si] = 0u;
                    }
                } else {
                    dz->dec_has_allow_slots = 0u;
                }
                if (ap->enable_sketch12) {
                    pk_finish_sketch_eager(&sd->sketch, dz->norm_sketch12);
                }
                dz->dec_num_dirty_regs = 0u;
                dz->dec_dirty_regs_overflow = 0u;
                dz->dec_capture_reg_val = 0;
                dz->has_norm_buf = 0u;
                dz->norm_arena_off = 0u;
                if (has_any_eof) {
                    uint32_t doff = w->dec_zero_buf_len;
                    memcpy(w->dec_zero_buf + doff, norm_buf, (size_t)norm_out);
                    w->dec_zero_buf_len = doff + (uint32_t)norm_out;
                    dz->has_norm_buf = 1u;
                    dz->norm_arena_off = doff;
                    for (uint8_t ri = 0; ri < ap->num_region_eof_regs; ri++) {
                        dz->dec_region_eof_reg_vals[ri] = dec_tf->regs[ap->region_eof_regs[ri]];
                    }
                    for (int rw = 0; rw < 2; rw++) {
                        uint64_t rm = dst->dirty_reg_mask[rw];
                        int base = rw * 64;
                        while (rm != 0u) {
                            int bit = __builtin_ctzll(rm);
                            rm &= rm - 1u;
                            int rid = base + bit;
                            int32_t val = dec_tf->regs[rid];
                            if (val != 0) {
                                if (dz->dec_num_dirty_regs < 8u) {
                                    dz->dec_dirty_reg_ids[dz->dec_num_dirty_regs] = (uint8_t)rid;
                                    dz->dec_dirty_reg_vals[dz->dec_num_dirty_regs] = val;
                                    dz->dec_num_dirty_regs++;
                                } else {
                                    dz->dec_dirty_regs_overflow = 1u;
                                }
                            }
                        }
                    }
                }
                rec->scalar_idx = zidx;
                rec->outcome = PK_OUT_ACTION_DEC_ZERO;
                pk_dirty_reset_lane(st, tf, NULL, 0);
                pk_dirty_reset_lane(dst, dec_tf, NULL, 0);
                pk_reset_c99_decoder_dirty(sd);
                cgo->dec_fused = 0u;
                continue;
            }
        }

        /* Fast-path C: Compact non-zero hit (<=4 dirty chains, fence-free, non-narrowed, non-b64).
         * Serializes completed C99 track state (flags, <=16 slots/regs/bigrams, <=4 chains, cat_hits)
         * without yielding via PK_CONT or resetting w.execLane in Go! */
        if (end_i == eval_len && eval_len > 0 && eval_len <= 65535 &&
            st->eof_done != 0u &&
            st->ctx == 0u && st->total_fence_toggles == 0u &&
            ap->cprog != NULL && ap->cprog->num_chains <= (uint32_t)(RAGEL_DIRTY_CHAIN_WORDS * 64u) &&
            pk_count_dirty_chains(st) <= PK_COMPACT_MAX_CHAINS &&
            tf->positions.count == 0u &&
            cgo->narrow.done != 0u && cgo->narrow.count == 0 &&
            (!st->enable_b64 || !pk_b64_may_emit(eval_buf, dec_lim, st))) {
            uint8_t raw_fb = (st->first_non_ws >= 0) ? st->first_byte : 0u;
            uint8_t raw_lb = (st->last_non_ws >= 0) ? st->last_byte : 0u;
            if (cgo->dec_fused == 0u) {
                const ragel_c_sd_state *sd_chk = &cgo->sd;
                int raw_only_ok = !st->enable_inline_decode ||
                    (sd_chk->finished != 0u && sd_chk->has_decoded == 0u &&
                     sd_chk->norm_out == 0 && sd_chk->used_query_plus == 0u &&
                     (sd_chk->comment_hits | sd_chk->hex_uni_esc | sd_chk->url_enc_bytes |
                      sd_chk->html_ent_count | sd_chk->json_ascii_escapes | sd_chk->html_numeric_ascii |
                      sd_chk->confusable_seq_hits | sd_chk->bidi_mark_hits | sd_chk->latin_fold_hits |
                      sd_chk->latin_infix_hits | sd_chk->null_bytes | sd_chk->nested_layers) == 0);
                if (raw_only_ok) {
                    uint64_t raw_rem = pk_filter_guarded_subs(ap, st, tf, st->raw_byte_mask, eval_buf, eval_len, raw_fb, raw_lb, st->first_non_ws, st->max_ws_run, all_subs, 0u, 0);
                    if ((raw_rem & ~ap->sub_eof_only_mask) == 0u &&
                        pk_ensure_zero_cap(w) && pk_ensure_compact_cap(w) &&
                        pk_ensure_compact_chain_cap(w, PK_COMPACT_MAX_CHAINS)) {
                        pk_action_compact_hit *ch = &w->out_compact_hits[w->compact_len];
                        uint32_t raw_off = w->compact_chain_len;
                        if (pk_pack_compact_track(st, tf,
                                &ch->raw_dirty_cat_mask, &ch->raw_dirty_bigram_row, ch->raw_cat_hits,
                                &ch->raw_num_slots, ch->raw_slot_ids, ch->raw_slot_vals,
                                &ch->raw_num_regs, ch->raw_reg_ids, ch->raw_reg_vals,
                                &ch->raw_num_bigrams, ch->raw_bigram_key, ch->raw_bigram_val) &&
                            pk_pack_compact_chains(ap->cprog, st, chain_arena, 0, &ch->raw_num_chains, w->out_compact_chains + raw_off)) {
                            int32_t zidx = (int32_t)w->zero_len++;
                            int32_t cidx = (int32_t)w->compact_len++;
                            ch->raw_chain_off = (uint16_t)raw_off;
                            ch->dec_chain_off = 0u;
                            w->compact_chain_len = raw_off + (uint32_t)ch->raw_num_chains;
                            pk_action_zero_out *z = &w->out_zero_acts[zidx];
                            uint32_t rdf = st->enable_inline_decode ? (uint32_t)cgo->sd.raw_decode_flags : 0u;
                            pk_finish_zero_out(ap, w, st, tf, sf, roles48, rdf, eval_buf, eval_len, 0, z);
                            z->pending_eof_subs = raw_rem;
                            z->has_allow_slots = 0u;
                            z->num_dirty_regs = 0u;
                            z->dirty_regs_overflow = 0u;
                            ch->zero_idx = zidx;
                            ch->dec_zero_idx = -1;
                            ch->dec_num_chains = 0u;
                            rec->scalar_idx = cidx;
                            rec->outcome = PK_OUT_ACTION_COMPACT_HIT;
                            pk_dirty_reset_lane(st, tf, NULL, 0);
                            if (ch->raw_num_chains != 0u) {
                                ragel_reset_dirty_chains_fast(ap->cprog, st, tf, chain_arena);
                            }
                            if (st->enable_inline_decode && cgo->sd.forked) {
                                pk_reset_c99_decoder_dirty(&cgo->sd);
                            }
                            continue;
                        }
                    }
                }
            } else if (w->last_fast_sink != 0u && dec_tf != NULL && norm_buf != NULL &&
                       cgo->sd.finished != 0u && cgo->sd.has_decoded != 0u &&
                       cgo->sd.norm_out > 0 && cgo->sd.norm_out <= 65535) {
                ragel_c_scan_state *dst = &cgo->dec_st;
                const int32_t norm_out = cgo->sd.norm_out;
                if (dst->pos == norm_out && dst->eof_done != 0u &&
                    dst->ctx == 0u && dst->total_fence_toggles == 0u &&
                    pk_count_dirty_chains(dst) <= PK_COMPACT_MAX_CHAINS &&
                    dec_tf->positions.count == 0u) {
                    uint8_t dec_fb = (cgo->sd.nt_first_non_ws >= 0) ? cgo->sd.nt_first_byte : 0u;
                    uint8_t dec_lb = (cgo->sd.nt_last_non_ws >= 0) ? cgo->sd.nt_last_byte : 0u;
                    uint64_t raw_rem = pk_filter_guarded_subs(ap, st, tf, st->raw_byte_mask, eval_buf, eval_len, raw_fb, raw_lb, st->first_non_ws, st->max_ws_run, all_subs, 0u, 0);
                    if ((raw_rem & ~ap->sub_eof_only_mask) == 0u) {
                        int dec_esc_bits = ((cgo->sd.hex_uni_esc != 0 || cgo->sd.confusable_seq_hits != 0) ? 1 : 0) |
                                           ((cgo->sd.comment_hits != 0) ? 2 : 0);
                        uint64_t dec_rem = pk_filter_guarded_subs(ap, dst, dec_tf, cgo->sd.norm_byte_mask, norm_buf, norm_out, dec_fb, dec_lb, cgo->sd.nt_first_non_ws, cgo->sd.nt_max_ws_run, all_subs, 1u, dec_esc_bits);
                        if ((dec_rem & ~ap->sub_eof_only_mask) == 0u &&
                            pk_ensure_dec_zero_buf_cap(w, (uint32_t)norm_out) &&
                            pk_ensure_zero_cap(w) && pk_ensure_dec_zero_cap(w) && pk_ensure_compact_cap(w) &&
                            pk_ensure_compact_chain_cap(w, 2u * PK_COMPACT_MAX_CHAINS)) {
                            pk_action_compact_hit *ch = &w->out_compact_hits[w->compact_len];
                            uint32_t raw_off = w->compact_chain_len;
                            if (pk_pack_compact_track(st, tf,
                                    &ch->raw_dirty_cat_mask, &ch->raw_dirty_bigram_row, ch->raw_cat_hits,
                                    &ch->raw_num_slots, ch->raw_slot_ids, ch->raw_slot_vals,
                                    &ch->raw_num_regs, ch->raw_reg_ids, ch->raw_reg_vals,
                                    &ch->raw_num_bigrams, ch->raw_bigram_key, ch->raw_bigram_val) &&
                                pk_pack_compact_chains(ap->cprog, st, chain_arena, 0, &ch->raw_num_chains, w->out_compact_chains + raw_off) &&
                                pk_pack_compact_track(dst, dec_tf,
                                    &ch->dec_dirty_cat_mask, &ch->dec_dirty_bigram_row, ch->dec_cat_hits,
                                    &ch->dec_num_slots, ch->dec_slot_ids, ch->dec_slot_vals,
                                    &ch->dec_num_regs, ch->dec_reg_ids, ch->dec_reg_vals,
                                    &ch->dec_num_bigrams, ch->dec_bigram_key, ch->dec_bigram_val) &&
                                pk_pack_compact_chains(ap->cprog, dst, dec_ca, 1, &ch->dec_num_chains, w->out_compact_chains + raw_off + (uint32_t)ch->raw_num_chains)) {
                                int32_t zidx = (int32_t)w->zero_len++;
                                int32_t dzidx = (int32_t)w->dec_zero_len++;
                                int32_t cidx = (int32_t)w->compact_len++;
                                uint32_t dec_off = raw_off + (uint32_t)ch->raw_num_chains;
                                ch->raw_chain_off = (uint16_t)raw_off;
                                ch->dec_chain_off = (uint16_t)dec_off;
                                w->compact_chain_len = dec_off + (uint32_t)ch->dec_num_chains;
                                pk_action_zero_out *z = &w->out_zero_acts[zidx];
                                pk_action_dec_zero_out *dz = &w->out_dec_zero[dzidx];
                                ragel_c_sd_state *sd = &cgo->sd;
                                pk_finish_zero_out(ap, w, st, tf, sf, roles48, (uint32_t)sd->raw_decode_flags, eval_buf, eval_len, 0, z);
                                z->dec_zero_idx = dzidx;
                                z->pending_eof_subs = raw_rem;
                                z->has_allow_slots = 0u;
                                z->num_dirty_regs = 0u;
                                z->dirty_regs_overflow = 0u;

                                dz->norm_byte_mask[0] = sd->norm_byte_mask[0];
                                dz->norm_byte_mask[1] = sd->norm_byte_mask[1];
                                dz->norm_byte_mask[2] = sd->norm_byte_mask[2];
                                dz->norm_byte_mask[3] = sd->norm_byte_mask[3];
                                dz->dec_dirty_flag_words = dst->dirty_flag_words;
                                for (uint32_t fw = dst->dirty_flag_words; fw != 0u; fw &= fw - 1u) {
                                    int wi = __builtin_ctz(fw);
                                    dz->dec_flags[wi] = dec_tf->flags[wi];
                                }
                                dz->dec_pending_eof_subs = dec_rem;
                                dz->norm_prefix_sum = sd->prefix_sum;
                                dz->norm_decode_flags = (uint32_t)(sd->norm_decode_flags & RAGEL_DEC_FLAG_PUBLIC_MASK);
                                dz->norm_len = norm_out;
                                dz->url_enc_bytes = sd->url_enc_bytes;
                                dz->html_ent_count = sd->html_ent_count;
                                dz->hex_uni_esc = sd->hex_uni_esc;
                                dz->json_ascii_escapes = sd->json_ascii_escapes;
                                dz->html_numeric_ascii = sd->html_numeric_ascii;
                                dz->confusable_seq_hits = sd->confusable_seq_hits;
                                dz->bidi_mark_hits = sd->bidi_mark_hits;
                                dz->latin_fold_hits = sd->latin_fold_hits;
                                dz->latin_infix_hits = sd->latin_infix_hits;
                                dz->comment_hits = sd->comment_hits;
                                dz->null_bytes = sd->null_bytes;
                                dz->nested_layers = sd->nested_layers;
                                dz->norm_digits = sd->norm_digits;
                                dz->norm_alphas = sd->norm_alphas;
                                dz->norm_vowels = sd->norm_vowels;
                                dz->norm_blanks = sd->norm_blanks;
                                dz->norm_spaces = sd->norm_spaces;
                                dz->norm_newlines = sd->norm_newlines;
                                dz->norm_slashes = sd->norm_slashes;
                                dz->norm_high_bytes = sd->norm_high_bytes;
                                dz->norm_letter_bytes = sd->norm_letter_bytes;
                                dz->norm_overlong_leads = sd->norm_overlong_leads;
                                dz->norm_symbols = sd->norm_symbols;
                                if (sd->nt_first_non_ws < 0) {
                                    dz->nt_first_non_ws = -1;
                                    dz->nt_last_non_ws = -1;
                                    dz->nt_trim_len = 0;
                                    dz->nt_lead_ws = norm_out;
                                    dz->nt_trail_ws = 0;
                                    dz->nt_first_byte = 0u;
                                    dz->nt_last_byte = 0u;
                                    dz->nt_trim_spaces = 0;
                                    dz->nt_trim_newlines = 0;
                                } else {
                                    dz->nt_first_non_ws = sd->nt_first_non_ws;
                                    dz->nt_last_non_ws = sd->nt_last_non_ws;
                                    dz->nt_trim_len = sd->nt_last_non_ws - sd->nt_first_non_ws + 1;
                                    dz->nt_lead_ws = sd->nt_first_non_ws;
                                    dz->nt_trail_ws = norm_out - 1 - sd->nt_last_non_ws;
                                    dz->nt_first_byte = sd->nt_first_byte;
                                    dz->nt_last_byte = sd->nt_last_byte;
                                    dz->nt_trim_spaces = sd->nt_blanks_committed;
                                    dz->nt_trim_newlines = sd->nt_nl_committed;
                                }
                                dz->nt_lead_ident64 = pk_has_lead_ident64(norm_buf, norm_out);
                                dz->nt_max_ws_run = sd->nt_max_ws_run;
                                dz->nt_indented_lines = sd->nt_indented_lines;
                                dz->norm_valid_utf8 = sd->norm_valid_utf8;
                                dz->query_plus_decoded = sd->used_query_plus;
                                dz->single_layer_url = sd->single_layer_url;
                                dz->url_decoded_upper = sd->url_has_upper;
                                dz->raw_cat_mask = st->dirty_cat_mask;
                                dz->dec_cat_mask = dst->dirty_cat_mask;
                                dz->dec_has_allow_slots = 0u;
                                if (ap->enable_sketch12) {
                                    pk_finish_sketch_eager(&sd->sketch, dz->norm_sketch12);
                                }
                                dz->dec_num_dirty_regs = 0u;
                                dz->dec_dirty_regs_overflow = 0u;
                                dz->dec_capture_reg_val = 0;
                                uint32_t doff = w->dec_zero_buf_len;
                                memcpy(w->dec_zero_buf + doff, norm_buf, (size_t)norm_out);
                                w->dec_zero_buf_len = doff + (uint32_t)norm_out;
                                dz->has_norm_buf = 1u;
                                dz->norm_arena_off = doff;

                                ch->zero_idx = zidx;
                                ch->dec_zero_idx = dzidx;
                                ch->q1_byte_mask[0] = sd->q1_byte_mask[0];
                                ch->q1_byte_mask[1] = sd->q1_byte_mask[1];
                                ch->q1_byte_mask[2] = sd->q1_byte_mask[2];
                                ch->q1_byte_mask[3] = sd->q1_byte_mask[3];
                                ch->q1_len = sd->q1_len;
                                ch->q1_nul_count = sd->q1_nul_count;

                                rec->scalar_idx = cidx;
                                rec->outcome = PK_OUT_ACTION_DEC_COMPACT_HIT;
                                pk_dirty_reset_lane(st, tf, NULL, 0);
                                if (ch->raw_num_chains != 0u) {
                                    ragel_reset_dirty_chains_fast(ap->cprog, st, tf, chain_arena);
                                }
                                pk_dirty_reset_lane(dst, dec_tf, NULL, 0);
                                if (ch->dec_num_chains != 0u) {
                                    ragel_reset_dirty_chains_fast(ap->cprog, dst, dec_tf, dec_ca);
                                }
                                pk_reset_c99_decoder_dirty(sd);
                                cgo->dec_fused = 0u;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        /* Non-zero / decoded / b64 / sub-EOF field: zero-copy byte-backed sketch when plan defers raw sketch and full raw scan completed, else materialize via NEON. */
        uint8_t live_sk_def = 0u;
        uint32_t live_sk_off = 0u;
        uint16_t live_sk_len = 0u;
        if (zero_copy_sketch) {
            if (ap->defer_raw_sketch != 0u && end_i == eval_len) {
                live_sk_def = 2u;
            } else {
                st->enable_sketch12 = ap->enable_sketch12;
                st->defer_raw_sketch = 0u;
                st->ext_raw_keys = 0u;
                st->ext_raw_keys_cap = 0u;
                memset(&st->sketch, 0, sizeof(st->sketch));
                if (end_i > 0) {
                    ragel_sketch_block_c(&st->sketch, eval_buf, (unsigned)end_i);
                }
            }
        } else if (st->defer_raw_sketch != 0u) {
            if (ap->defer_raw_sketch != 0u && st->defer_raw_sketch == 2u && st->ext_raw_keys != 0u && eval_len >= 5 && eval_len <= 65535) {
                uint32_t nwords = (uint32_t)((eval_len + 3) >> 2);
                live_sk_def = 1u;
                live_sk_off = w->sketch_keys_len;
                live_sk_len = (uint16_t)nwords;
                w->sketch_keys_len += nwords;
                st->ext_raw_keys = 0u;
                st->ext_raw_keys_cap = 0u;
            } else {
                int32_t committed_sk = st->sketch.cnt;
                st->defer_raw_sketch = 0u;
                st->ext_raw_keys = 0u;
                st->ext_raw_keys_cap = 0u;
                memset(&st->sketch, 0, sizeof(st->sketch));
                if (committed_sk > 0) {
                    ragel_sketch_block_c(&st->sketch, eval_buf, (unsigned)committed_sk);
                }
            }
        }
        w->action_pos = ap_pos + 1u;
        rec->outcome = PK_OUT_ACTION_LIVE;
        eres->has_live = 1u;
        eres->live_idx = idx;
        eres->next_idx = idx + 1;
        eres->live_end_i = end_i;
        eres->live_pre_prod = apm;
        eres->live_pre_dfa = adm;
        eres->live_no_dec = no_dec;
        eres->live_no_b64 = no_b64;
        eres->live_is_long = (uint8_t)is_long;
        eres->live_sketch_deferred = live_sk_def;
        eres->has_more_actions = (uint8_t)(w->action_pos < action_len);
        eres->live_sketch_off = live_sk_off;
        eres->live_sketch_len = live_sk_len;
        eres->num_zero_acts = (int32_t)w->zero_len;
        eres->num_dec_zero_acts = (int32_t)w->dec_zero_len;
        eres->num_compact_hits = (int32_t)w->compact_len;
        return;
    }

    w->action_pos = ap_pos;
    eres->next_idx = end_idx;
    eres->has_live = 0u;
    eres->has_more_actions = 0u;
    eres->num_zero_acts = (int32_t)w->zero_len;
    eres->num_dec_zero_acts = (int32_t)w->dec_zero_len;
    eres->num_compact_hits = (int32_t)w->compact_len;
}

void ragel_pk_run_packet_ex(
    const pk_plan * restrict p,
    pk_worker * restrict w,
    const uint8_t * restrict src,
    int32_t len,
    uint8_t fast_sink,
    ragel_c_cgo_scratch * restrict cgo,
    ragel_c_track_fixed * restrict tf,
    ragel_c_scratch_fixed * restrict sf,
    int64_t * restrict roles48,
    int32_t * restrict chain_arena,
    uint8_t * restrict norm_buf,
    int32_t * restrict norm_span,
    int32_t norm_stride,
    int32_t stage_cap,
    int32_t stage_bytes,
    int32_t stage_words,
    ragel_c_track_fixed * restrict dec_tf,
    int32_t * restrict dec_ca,
    pk_run_result * restrict res,
    pk_exec_result * restrict eres
) {
    ragel_pk_run_packet(p, w, src, len, fast_sink, res);
    memset(eres, 0, sizeof(*eres));
    if (res->fallback == 0u && p->act.enabled && cgo != NULL && res->num_fields > 0) {
        ragel_pk_exec_actions(
            p, w, src, len, 0, res->num_fields,
            cgo, tf, sf, roles48, chain_arena,
            norm_buf, norm_span, norm_stride, stage_cap, stage_bytes, stage_words,
            dec_tf, dec_ca, eres
        );
    } else {
        eres->next_idx = res->num_fields;
    }
}
