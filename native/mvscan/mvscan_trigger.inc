/* Ordered joins use per-literal, forward hit lists. Teddy emits starts in
 * ascending order, so the ends of any one literal are also sorted. */
typedef struct {
    const int32_t *pairs, *next, *offset, *slots;
    const uint8_t *text, *data;
    const tr_history *history;
    uint32_t gen;
    int32_t len;
} tr_input;

static int32_t tr_low(int32_t end, int32_t width) { return width < 0 || width > end ? 0 : end - width; }
static int32_t tr_high(int32_t end, int32_t width, int32_t len) {
    return width < 0 || width > len - end ? len : end + width;
}
static int32_t tr_rune_edge(const tr_input *in, int32_t cut, int upper) {
    if (cut > 0 && cut < in->len && (in->data[cut] & 192) == 128) {
        for (int32_t j = cut - 1; j >= 0 && cut - j <= 3; j--) {
            if ((in->data[j] & 192) != 128) {
                int32_t rune;
                int32_t end = j + mvs_decode_rune(in->data + j, (size_t)(in->len - j), &rune);
                if (end > cut)
                    return upper ? end : j;
                break;
            }
        }
    }
    return cut;
}
static void tr_union(int32_t *lo, int32_t *hi, int32_t a, int32_t b) {
    if (a < *lo)
        *lo = a;
    if (b > *hi)
        *hi = b;
}
static int32_t tr_end(const tr_input *in, int32_t hit) { return in->pairs[(size_t)hit * 2]; }

/* Match alignRuneStart used by the localized PCRE2 verifier, including
 * its conservative leftward adjustment on malformed UTF-8. */
static int32_t tr_gate_start(const uint8_t *data, int32_t end, int32_t head) {
    if (head < 0)
        return -1;
    int32_t lo = end <= head ? 0 : end - head - 1;
    while (lo > 0 && (data[lo] & 192) == 128)
        lo--;
    return lo;
}

static void tr_join(const tr_input *in, const tr_chain *plan, tr_state *st) {
    st->chainLo = in->len;
    st->chainHi = -1;
    const int32_t *slots = in->slots + plan->start;
    for (int a = 0; a < plan->split; a++) {
        int slot = slots[a], off = in->offset[slot], width = in->offset[slot + 1] - off;
        const tr_history *left = &in->history[slot];
        if (plan->prefix) {
            if (width > in->len || !ascii_equal_lower(in->data, in->text + off, (size_t)width))
                continue;
        } else if (left->gen != in->gen)
            continue;
        for (int b = plan->split; b < plan->count; b++) {
            int rs = slots[b], rw = in->offset[rs + 1] - in->offset[rs];
            const tr_history *right = &in->history[rs];
            if (right->gen != in->gen)
                continue;
            int32_t first = plan->prefix ? width : tr_end(in, left->first), last = tr_end(in, right->last);
            if ((int64_t)last - rw - first < plan->minGap)
                continue;
            if (plan->maxGap >= 0) {
                int32_t i = plan->prefix ? -1 : left->first;
                first = -1;
                last = -1;
                for (int32_t j = right->first; j >= 0; j = in->next[j]) {
                    int32_t end = tr_end(in, j), start = end - rw;
                    while (i >= 0 && (int64_t)start - tr_end(in, i) > plan->maxGap)
                        i = in->next[i];
                    if (i < 0 && !plan->prefix)
                        break;
                    int32_t le = plan->prefix ? width : tr_end(in, i);
                    int64_t gap = (int64_t)start - le;
                    if (gap < plan->minGap || gap > plan->maxGap)
                        continue;
                    if (first < 0)
                        first = le;
                    last = end;
                }
                if (last < 0)
                    continue;
            }
            tr_union(&st->chainLo, &st->chainHi, tr_low(first - width, plan->head),
                     tr_high(last, plan->tail, in->len));
        }
    }
}

/* No pointers escape. On a cold hit-buffer overflow, publish only the
 * required capacity. Each pattern produces at most one replay event. */
static int32_t tr_scan(const mvscan_db *db, const mrehs_pf *pf, const uint8_t *data, int32_t len,
                       const tr_rule *rules, const tr_literal *lits, const tr_edge *edges,
                       const tr_chain *chains, const int32_t *slots, const uint8_t *text,
                       const int32_t *offset, tr_state *state, tr_history *history, uint32_t gen,
                       int32_t *pairs, int32_t capacity, int32_t *next, int32_t *queues, tr_event *out,
                       int deferred, int32_t *required) {
    int32_t hits = mrehs_pf_scan(pf, data, (size_t)len, pairs, capacity);
    if (hits > capacity) {
        *required = hits;
        return -1;
    }
    tr_input in = {pairs, next, offset, slots, text, data, history, gen, len};
    for (int32_t i = 0; i < hits; i++) {
        int slot = lits[pairs[(size_t)i * 2 + 1]].slot - 1;
        if (slot < 0)
            continue;
        tr_history *h = &history[slot];
        if (h->gen != gen) {
            h->gen = gen;
            h->first = i;
        } else
            next[h->last] = i;
        h->last = i;
        next[i] = -1;
    }
    /* Queues retain first encounter order independently at each original
     * replay stage: immediate, batch, anchored, bidirectional, deferred. */
    int32_t *batch = queues, *anchor = batch + db->npat, *bi = anchor + db->npat, *gates = bi + db->npat;
    int32_t nb = 0, na = 0, ni = 0, ng = 0, no = 0;
    for (int32_t i = 0; i < hits; i++) {
        int32_t end = tr_end(&in, i), lit = pairs[(size_t)i * 2 + 1];
        for (int32_t j = lits[lit].start; j < lits[lit + 1].start; j++) {
            const tr_edge *edge = &edges[j];
            int32_t idx = edge->idx;
            const tr_rule *r = &rules[idx];
            tr_state *s = &state[idx];
            int fresh = s->gen != gen;
            if (fresh) {
                *s = (tr_state){.gen = gen, .lo = len, .hi = -1, .revLo = len, .revHi = -1};
                if (r->chain > 0) {
                    tr_join(&in, &chains[r->chain - 1], s);
                    if (s->chainHi < 0)
                        s->done = 1;
                }
            }
            if (s->done)
                continue;
            if (r->wide)
                return -2; /* use original large-unit workspace */
            switch (r->route) {
            case TR_WINDOW: {
                /* Keep decoded runes intact on both sides of the window. */
                int32_t lo = tr_rune_edge(&in, tr_low(end, r->width), 0);
                int32_t hi = tr_rune_edge(&in, tr_high(end, r->width, len), 1);
                int rc = mvscan_db_nfa_exists(db, idx, data + lo, (size_t)(hi - lo));
                if (rc < 0)
                    return -2;
                if (rc) {
                    out[no++] = (tr_event){idx, TR_HIT, 0, 0};
                    s->done = 1;
                }
                break;
            }
            case TR_BATCH:
                if (fresh)
                    batch[nb++] = idx;
                if (r->chain > 0 && r->clamp) {
                    s->lo = s->chainLo;
                    s->hi = s->chainHi;
                    s->done = 1;
                } else
                    tr_union(&s->lo, &s->hi, tr_low(end, r->head), tr_high(end, r->tail, len));
                break;
            case TR_ANCHOR:
            case TR_ASSERT_ANCHOR:
            case TR_BI:
                if (fresh) {
                    if (r->route == TR_BI)
                        bi[ni++] = idx;
                    else
                        anchor[na++] = idx;
                }
                if (r->route != TR_BI || edge->head >= 0)
                    tr_union(&s->lo, &s->hi, tr_low(end, edge->head), end);
                if (r->route == TR_BI && edge->tail >= 0)
                    tr_union(&s->revLo, &s->revHi, end, tr_high(end, edge->tail, len));
                break;
            case TR_GO:
                if (end < s->lo)
                    s->lo = end;
                if (fresh) {
                    if (deferred)
                        gates[ng++] = idx;
                    else
                        out[no++] = (tr_event){idx, TR_VERIFY, 0, 0};
                }
                break;
            }
        }
    }
    if (!deferred) {
        for (int32_t j = 0; j < no; j++) {
            tr_event *e = &out[j];
            if (e->kind == TR_VERIFY)
                e->lo = tr_gate_start(data, state[e->idx].lo, rules[e->idx].gateHead);
        }
    }
    for (int32_t j = 0; j < nb; j++) {
        int32_t idx = batch[j];
        const tr_state *s = &state[idx];
        /* Align after union, for both ordinary literals and ordered chains. */
        int32_t lo = tr_rune_edge(&in, s->lo, 0), hi = tr_rune_edge(&in, s->hi, 1);
        int rc = mvscan_db_nfa_exists(db, idx, data + lo, (size_t)(hi - lo));
        if (rc)
            out[no++] = (tr_event){idx, rc < 0 ? TR_ERROR : TR_HIT, rc, 0};
    }
    for (int phase = 0; phase < 2; phase++) {
        int32_t *queue = phase ? bi : anchor, count = phase ? ni : na;
        for (int32_t j = 0; j < count; j++) {
            int32_t idx = queue[j];
            const tr_state *s = &state[idx];
            if (rules[idx].route == TR_ASSERT_ANCHOR) {
                out[no++] = (tr_event){idx, TR_ASSERT, s->lo, s->hi};
                continue;
            }
            /* A convex hull adds only legal injection sites for the same
             * full-language NFA. False candidates cannot become matches. */
            int rc =
                s->hi < 0 ? 0 : mvscan_db_nfa_exists_anchored(db, idx, data, (size_t)len, &s->lo, &s->hi, 1);
            if (rc)
                out[no++] = (tr_event){idx, rc < 0 ? TR_ANCHOR_ERROR : TR_HIT, rc, 0};
            else if (phase && s->revHi >= 0)
                out[no++] = (tr_event){idx, TR_REVERSE, s->revLo, s->revHi};
        }
    }
    for (int32_t j = 0; j < ng; j++) {
        int32_t idx = gates[j];
        out[no++] = (tr_event){idx, TR_DEFER, tr_gate_start(data, state[idx].lo, rules[idx].gateHead), 0};
    }
    return no;
}
