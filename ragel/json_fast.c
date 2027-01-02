//go:build cgo && go1.24

#include "json_fast.h"
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) && !defined(RAGEL_SCALAR_STATS)
#include <arm_neon.h>
#define RAGEL_JSON_NEON 1
#elif defined(__AVX2__) && defined(RAGEL_ENABLE_AVX2_RAW) && !defined(RAGEL_SCALAR_STATS)
#include <immintrin.h>
#define RAGEL_JSON_AVX2 1
#endif

#define RAGEL_JSON_LIKELY(x)   __builtin_expect(!!(x), 1)
#define RAGEL_JSON_UNLIKELY(x) __builtin_expect(!!(x), 0)

#define RAGEL_JSON_FNV_OFFSET UINT64_C(14695981039346656037)
#define RAGEL_JSON_FNV_PRIME  UINT64_C(1099511628211)
#define RAGEL_JSON_STOP_BIT   ((uint32_t)(1u << 24))

static const uint8_t json_ascii_lower[256] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
    32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,
    64,'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o','p','q','r','s','t','u','v','w','x','y','z',91,92,93,94,95,
    96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,
    128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,
    160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,
    192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,
    224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255
};

ragel_c_json_plan *ragel_json_plan_new(void) {
    return (ragel_c_json_plan *)calloc(1, sizeof(ragel_c_json_plan));
}

void ragel_json_plan_free(ragel_c_json_plan *p) {
    free(p);
}

int ragel_json_plan_init(
    ragel_c_json_plan *p,
    int32_t max_depth,
    int32_t max_events,
    int32_t max_derived,
    int32_t max_key_bytes,
    int32_t max_str_bytes,
    int16_t scalar_frac,
    int16_t scalar_exp,
    uint64_t folded_key_seed,
    uint8_t records,
    uint8_t loose,
    uint8_t boundaries_only,
    uint8_t paths,
    uint8_t check_delimiters,
    uint8_t key_has_names,
    uint8_t key_has_spelling,
    uint8_t key_spelling_changed_only,
    uint8_t key_has_words,
    uint8_t str_has_names,
    uint8_t str_ascii_tags,
    uint8_t str_has_spelling,
    uint8_t str_has_words,
    const uint32_t *key_raw256,
    const uint64_t *key_name_pos256,
    const uint32_t *key_name_shape256,
    uint64_t key_name_starts,
    uint64_t key_name_anchored,
    uint64_t key_name_hit,
    uint64_t key_name_exact,
    const uint32_t *str_raw256
) {
    if (!p || !key_raw256 || !str_raw256) return -1;
    p->max_depth = max_depth;
    p->max_events = max_events;
    p->max_derived = max_derived;
    p->max_key_bytes = max_key_bytes;
    p->max_str_bytes = max_str_bytes;
    p->scalar_frac = scalar_frac;
    p->scalar_exp = scalar_exp;
    p->folded_key_seed = folded_key_seed;
    p->records = records;
    p->loose = loose ? 1u : 0u;
    p->boundaries_only = boundaries_only ? 1u : 0u;
    p->paths = paths ? 1u : 0u;
    p->check_delimiters = check_delimiters ? 1u : 0u;
    p->key_has_names = key_has_names ? 1u : 0u;
    p->key_has_spelling = key_has_spelling ? 1u : 0u;
    p->key_spelling_changed_only = key_spelling_changed_only ? 1u : 0u;
    p->key_has_words = key_has_words ? 1u : 0u;
    p->str_has_names = str_has_names ? 1u : 0u;
    p->str_ascii_tags = str_ascii_tags ? 1u : 0u;
    p->str_has_spelling = str_has_spelling ? 1u : 0u;
    p->str_has_words = str_has_words ? 1u : 0u;

    for (int i = 0; i < 256; i++) {
        uint32_t stop = (i < 32 || i >= 128 || i == '"' || i == '\\') ? RAGEL_JSON_STOP_BIT : 0u;
        p->key_raw[i] = (key_raw256[i] & ~RAGEL_JSON_STOP_BIT) | stop;
        p->str_raw[i] = (str_raw256[i] & ~RAGEL_JSON_STOP_BIT) | stop;
    }

    memset(p->str_tag_lo, 0, sizeof(p->str_tag_lo));
    memset(p->str_tag_hi, 0, sizeof(p->str_tag_hi));
    for (int hi = 2; hi <= 7; hi++) {
        p->str_tag_hi[hi] = (uint8_t)(1u << (hi - 2));
    }
    for (int c = 0x20; c < 0x80; c++) {
        if (c == '"' || c == '\\') continue;
        if ((p->str_raw[c] & 0xffffu) != 0) {
            p->str_tag_lo[c & 0x0f] |= (uint8_t)(1u << ((c >> 4) - 2));
        }
    }

    if (key_has_names && key_name_pos256 && key_name_shape256) {
        memcpy(p->key_name_pos, key_name_pos256, 256u * sizeof(uint64_t));
        memcpy(p->key_name_shape, key_name_shape256, 256u * sizeof(uint32_t));
        p->key_name_starts = key_name_starts;
        p->key_name_anchored = key_name_anchored;
        p->key_name_hit = key_name_hit;
        p->key_name_exact = key_name_exact;
    }
    return 0;
}

static inline uint64_t json_load64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline int32_t json_skip_ws(const uint8_t *b, int32_t i, int32_t n, uint8_t *newline) {
    while (i < n && b[i] <= ' ') {
        uint8_t c = b[i];
        if (c == ' ') {
            if (n - i >= 8 && json_load64(b + i) == UINT64_C(0x2020202020202020)) {
                i += 8;
                continue;
            }
            i++;
            continue;
        }
        if (c == '\t') {
            i++;
            continue;
        }
        if (c == '\n' || c == '\r') {
            *newline = 1u;
            i++;
            continue;
        }
        break;
    }
    return i;
}

/* Update jsonDelimiters for punctuation. Returns 0 if CloseMismatch would fire (caller must bail). */
static inline int json_delim_punct(uint8_t *dflags, uint8_t kind, uint8_t first, int32_t depth, int is_array, int allowed, int rec_break) {
    uint8_t df = *dflags;
    if ((df & RAGEL_JSON_DELIM_ACTIVE) == 0) return 1;
    if ((df & RAGEL_JSON_DELIM_NUMERIC) && !(df & RAGEL_JSON_DELIM_DIGIT)) {
        *dflags = (uint8_t)(df & ~RAGEL_JSON_DELIM_ACTIVE);
        return 1;
    }
    if (kind == RAGEL_JSON_KIND_CLOSE) {
        uint8_t expected = 0;
        if (depth != 0) expected = is_array ? (uint8_t)']' : (uint8_t)'}';
        if (expected != first) return 0; /* CloseMismatch -> bail to Go */
    }
    if (df & RAGEL_JSON_DELIM_NUMERIC) {
        allowed = (kind == RAGEL_JSON_KIND_CLOSE) || (kind == RAGEL_JSON_KIND_COMMA && depth > 0);
        df &= (uint8_t)~(RAGEL_JSON_DELIM_NUMERIC | RAGEL_JSON_DELIM_DIGIT | RAGEL_JSON_DELIM_SPACE);
    }
    if (allowed && !rec_break && !(df & RAGEL_JSON_DELIM_AWAIT)) {
        df |= RAGEL_JSON_DELIM_ACTIVE;
    } else {
        df &= (uint8_t)~RAGEL_JSON_DELIM_ACTIVE;
    }
    *dflags = df;
    return 1;
}

int32_t ragel_json_drain(
    const ragel_c_json_plan *p,
    const uint8_t *data,
    int32_t data_len,
    ragel_c_json_state *st,
    ragel_c_json_frame *frames,
    int32_t max_frames,
    ragel_c_json_ev *out,
    int32_t max_out
) {
    if (!p || !data || !st || !frames || max_frames <= 0 || !out || max_out <= 0 || p->records == RAGEL_JSON_REC_QUOTED) {
        return 0;
    }

    int32_t pos = st->pos;
    int32_t depth = st->depth;
    if (depth > max_frames) {
        st->bailed = 1u;
        return 0;
    }
    int32_t max_depth = st->max_depth;
    int32_t events = st->events;
    int32_t fields = st->fields;
    int32_t derived = st->derived_bytes;
    int32_t member_start = st->member_start;
    int32_t member_end = st->member_end;
    uint64_t member_hash = st->member_hash;
    uint8_t jstate = st->state;
    uint8_t expect = st->expect;
    uint8_t newline = st->newline;
    uint8_t split = st->split;
    uint8_t dflags = st->delim_flags;
    int32_t delim_num_end = st->delim_num_end;
    const uint8_t probe_containers = st->probe_containers;
    const uint8_t loose = p->loose;
    const uint8_t paths = p->paths;
    const uint8_t records = p->records;
    const int32_t lim_depth = p->max_depth;
    const int32_t lim_events = p->max_events;
    const int32_t lim_derived = p->max_derived;
    const int want_str_tags = !p->boundaries_only && p->str_ascii_tags;

    /* Cached current frame registers (avoids frames[depth-1] lookup per token) */
    int cur_is_array = 0;
    int32_t cur_scope = -1;
    uint64_t cur_path = 0;
    int32_t cur_arr_start = 0;
    int32_t cur_arr_end = 0;
    if (depth > 0 && depth <= lim_depth) {
        const ragel_c_json_frame *top = &frames[depth - 1];
        cur_scope = top->at;
        cur_is_array = (top->open == '[');
        cur_path = top->path;
        cur_arr_start = top->arr_name_start;
        cur_arr_end = top->arr_name_end;
    } else if (depth == 0 && paths) {
        cur_path = st->root;
    }

#ifdef RAGEL_JSON_NEON
    const uint8x16_t v_sp = vdupq_n_u8(0x20u);
    const uint8x16_t v_60 = vdupq_n_u8(0x60u);
    const uint8x16_t v_qt = vdupq_n_u8('"');
    const uint8x16_t v_bs = vdupq_n_u8('\\');
    const uint8x16_t v_n0f = vdupq_n_u8(0x0fu);
    const uint8x16_t v_tag_lo = vld1q_u8(p->str_tag_lo);
    const uint8x16_t v_tag_hi = vld1q_u8(p->str_tag_hi);
#elif defined(RAGEL_JSON_AVX2)
    const __m256i v_qt = _mm256_set1_epi8('"');
    const __m256i v_bs = _mm256_set1_epi8('\\');
    const __m256i v_20 = _mm256_set1_epi8(0x20);
#endif

    st->reached_eof = 0;
    st->bailed = 0;

    int32_t emitted = 0;

    while (emitted < max_out && events < lim_events) {
        if (RAGEL_JSON_UNLIKELY(pos < data_len && data[pos] <= ' ')) {
            pos = json_skip_ws(data, pos, data_len, &newline);
        }
        if (RAGEL_JSON_UNLIKELY(pos >= data_len)) {
            st->reached_eof = 1u;
            break;
        }

        uint8_t c = data[pos];

        /* Optional multi-record newRoot check */
        uint8_t rec_break = split;
        uint8_t saved_newline = newline;
        uint8_t saved_jstate = jstate;
        uint8_t saved_expect = expect;
        int32_t saved_ms = member_start;
        int32_t saved_me = member_end;

        if (RAGEL_JSON_UNLIKELY(records != RAGEL_JSON_REC_SINGLE && depth == 0 && jstate == 'v' && !loose)) {
            int do_split = 0;
            if (records == RAGEL_JSON_REC_LINES || records == RAGEL_JSON_REC_TEXT_LINES) {
                if (newline && c > ' ') {
                    if (records == RAGEL_JSON_REC_TEXT_LINES && c != '{' && c != '[') {
                        st->bailed = 1u;
                        break;
                    }
                    newline = 0;
                    do_split = 1;
                }
            } else if (records == RAGEL_JSON_REC_CONTAINERS) {
                if (!st->syntax_error && !st->broken && (c == '{' || c == '[')) {
                    do_split = 1;
                }
            }
            if (do_split) {
                rec_break = 1u;
                member_start = 0;
                member_end = 0;
                expect = 0;
                jstate = 0;
            }
        }

        ragel_c_json_ev *ev = &out[emitted];

        /* ==================== 1. Double-Quoted String (Hottest!) ==================== */
        if (RAGEL_JSON_LIKELY(c == '"')) {
            int wants_key = (jstate == '{' || jstate == 'o');
            int is_key = wants_key || (jstate == 'v' && cur_scope >= 0 && !cur_is_array);

            if (RAGEL_JSON_UNLIKELY(probe_containers && !is_key && pos + 1 < data_len && (data[pos + 1] == '{' || data[pos + 1] == '['))) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                break;
            }

            int32_t str_start = pos + 1;
            int32_t max_k = data_len - str_start;
            const uint8_t *sp = data + str_start;
            int32_t slen = 0;
            uint8_t ev_status = 0;
            uint8_t str_status = 0;
            uint16_t tags16 = 0;
            uint8_t spell_tags = 0;
            uint32_t n_shape = 0, n_fshape = 0;
            uint64_t n_first = 0, mhash = 0, fhash = 0;
            uint16_t ev_flags = rec_break ? RAGEL_JSON_EV_RECORD_BREAK : 0u;

            if (is_key) {
                if (RAGEL_JSON_UNLIKELY(p->key_has_words || (p->key_has_spelling && !p->key_spelling_changed_only))) {
                    newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                    member_start = saved_ms; member_end = saved_me;
                    st->bailed = 1u;
                    break;
                }

                /* Single-pass ASCII key scan (tags + NamePlan + path hash + folded hash) */
                const uint32_t *kraw = p->key_raw;
                uint32_t tag_acc = 0;
                if (paths) mhash = cur_path ^ RAGEL_JSON_FNV_OFFSET;
                fhash = p->folded_key_seed;

                if (p->key_has_names) {
                    const uint64_t *npos = p->key_name_pos;
                    const uint32_t *nshp = p->key_name_shape;
                    const uint64_t nanch = p->key_name_anchored;
                    const uint64_t nhit = p->key_name_hit;
                    const uint64_t nsm = p->key_name_starts;
                    uint64_t ns = nsm | nanch;
                    uint64_t nst = 0;
                    int32_t k = 0;
                    if (RAGEL_JSON_LIKELY(fhash == 0 && paths)) {
                        for (; k < max_k; k++) {
                            uint8_t ch = sp[k];
                            uint32_t op = kraw[ch];
                            if (RAGEL_JSON_UNLIKELY(op & RAGEL_JSON_STOP_BIT)) break;
                            tag_acc |= op;
                            n_shape += nshp[ch];
                            nst = (((nst << 1) & ~nanch) | ns) & npos[ch];
                            ns = nsm;
                            uint64_t h = nst & nhit;
                            if (RAGEL_JSON_UNLIKELY(h != 0 && n_first == 0)) {
                                n_first = h;
                                n_fshape = n_shape;
                            }
                            mhash = (mhash ^ (uint64_t)ch) * RAGEL_JSON_FNV_PRIME;
                        }
                    } else if (fhash != 0) {
                        for (; k < max_k; k++) {
                            uint8_t ch = sp[k];
                            uint32_t op = kraw[ch];
                            if (RAGEL_JSON_UNLIKELY(op & RAGEL_JSON_STOP_BIT)) break;
                            tag_acc |= op;
                            n_shape += nshp[ch];
                            nst = (((nst << 1) & ~nanch) | ns) & npos[ch];
                            ns = nsm;
                            uint64_t h = nst & nhit;
                            if (RAGEL_JSON_UNLIKELY(h != 0 && n_first == 0)) {
                                n_first = h;
                                n_fshape = n_shape;
                            }
                            if (paths) mhash = (mhash ^ (uint64_t)ch) * RAGEL_JSON_FNV_PRIME;
                            fhash = (fhash ^ (uint64_t)json_ascii_lower[ch]) * RAGEL_JSON_FNV_PRIME;
                        }
                    } else {
                        for (; k < max_k; k++) {
                            uint8_t ch = sp[k];
                            uint32_t op = kraw[ch];
                            if (RAGEL_JSON_UNLIKELY(op & RAGEL_JSON_STOP_BIT)) break;
                            tag_acc |= op;
                            n_shape += nshp[ch];
                            nst = (((nst << 1) & ~nanch) | ns) & npos[ch];
                            ns = nsm;
                            uint64_t h = nst & nhit;
                            if (RAGEL_JSON_UNLIKELY(h != 0 && n_first == 0)) {
                                n_first = h;
                                n_fshape = n_shape;
                            }
                        }
                    }
                    slen = k;
                    if (RAGEL_JSON_UNLIKELY(slen >= max_k || sp[slen] != '"')) {
                        newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                        member_start = saved_ms; member_end = saved_me;
                        st->bailed = (slen < max_k && (sp[slen] == '\\' || sp[slen] >= 0x80u)) ? 2u : 1u;
                        break;
                    }
                    if (nst & p->key_name_exact) ev_flags |= RAGEL_JSON_EV_NAME_EXACT;
                    if (n_first != 0) {
                        ev_flags |= RAGEL_JSON_EV_NAME_CONTAINS;
                    } else {
                        n_fshape = n_shape;
                    }
                } else {
                    int32_t k = 0;
                    for (; k < max_k; k++) {
                        uint8_t ch = sp[k];
                        uint32_t op = kraw[ch];
                        if (RAGEL_JSON_UNLIKELY(op & RAGEL_JSON_STOP_BIT)) break;
                        tag_acc |= op;
                        if (paths) mhash = (mhash ^ (uint64_t)ch) * RAGEL_JSON_FNV_PRIME;
                        if (fhash != 0) fhash = (fhash ^ (uint64_t)json_ascii_lower[ch]) * RAGEL_JSON_FNV_PRIME;
                    }
                    slen = k;
                    if (RAGEL_JSON_UNLIKELY(slen >= max_k || sp[slen] != '"')) {
                        newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                        member_start = saved_ms; member_end = saved_me;
                        st->bailed = (slen < max_k && (sp[slen] == '\\' || sp[slen] >= 0x80u)) ? 2u : 1u;
                        break;
                    }
                }

                int32_t str_end = str_start + slen;
                int32_t after_ws = str_end + 1;
                uint8_t post_nl = 0;
                if (RAGEL_JSON_UNLIKELY(after_ws < data_len && data[after_ws] <= ' ')) {
                    after_ws = json_skip_ws(data, after_ws, data_len, &post_nl);
                }
                if (RAGEL_JSON_UNLIKELY(after_ws >= data_len || data[after_ws] != ':')) {
                    newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                    member_start = saved_ms; member_end = saved_me;
                    st->bailed = 1u;
                    break;
                }
                if (RAGEL_JSON_UNLIKELY(!wants_key && !loose)) {
                    newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                    member_start = saved_ms; member_end = saved_me;
                    st->bailed = 1u;
                    break;
                }

                tags16 = (uint16_t)tag_acc;
                if (p->key_has_spelling) {
                    if (RAGEL_JSON_UNLIKELY(slen > 64)) {
                        uint32_t st_acc = 0;
                        for (int32_t j = 0; j < 64; j++) st_acc |= kraw[sp[j]];
                        spell_tags = (uint8_t)(st_acc >> 16);
                        ev_flags |= RAGEL_JSON_EV_SPEC_OVERFLOW;
                        ev_status |= RAGEL_JSON_STATUS_OVERFLOW;
                    } else {
                        spell_tags = (uint8_t)(tag_acc >> 16);
                    }
                }
                if (p->max_key_bytes > 0) {
                    int32_t rem_der = lim_derived - derived;
                    int32_t cap = p->max_key_bytes < rem_der ? p->max_key_bytes : rem_der;
                    if (cap < 0) cap = 0;
                    int32_t add = slen < cap ? slen : cap;
                    derived += add;
                    if (RAGEL_JSON_UNLIKELY(slen > cap)) {
                        str_status |= RAGEL_JSON_STATUS_OVERFLOW;
                        ev_status |= RAGEL_JSON_STATUS_OVERFLOW;
                    }
                }
                if (post_nl) ev_flags |= RAGEL_JSON_EV_AFTER_NEWLINE;
                if (expect) ev_flags |= RAGEL_JSON_EV_AFTER_EXPECT;

                if (dflags & RAGEL_JSON_DELIM_ACTIVE) {
                    if ((dflags & (RAGEL_JSON_DELIM_NUMERIC | RAGEL_JSON_DELIM_AWAIT)) || rec_break || !wants_key) {
                        dflags &= (uint8_t)~RAGEL_JSON_DELIM_ACTIVE;
                    }
                }

                jstate = 'k';
                member_start = str_start;
                member_end = str_end;
                member_hash = mhash;
                newline = post_nl;
                split = 0;

                ev->start = pos;
                ev->end = str_end + 1;
                ev->next_pos = after_ws;
                ev->name_shape = n_shape;
                ev->first_shape = n_fshape;
                ev->flags = ev_flags;
                ev->tags = tags16;
                ev->kind = RAGEL_JSON_KIND_KEY;
                ev->first = '"';
                ev->status = ev_status;
                ev->str_status = str_status;
                ev->after_state = 'k';
                ev->after_delim = dflags;
                ev->scalar_kind = 0;
                ev->spell_tags = spell_tags;
                ev->aux0 = n_first;
                ev->aux1 = mhash;
                ev->aux2 = fhash;

                pos = after_ws;
                fields++;
                events++;
                emitted++;

                /* Fused JSONColon immediately following JSONKey (data[pos] == ':') */
                if (RAGEL_JSON_LIKELY(emitted < max_out && events < lim_events &&
                    !(dflags & (RAGEL_JSON_DELIM_NUMERIC | RAGEL_JSON_DELIM_AWAIT)))) {
                    ragel_c_json_ev *cev = &out[emitted];
                    expect = 1u;
                    jstate = ':';
                    newline = 0;
                    cev->start = pos;
                    cev->end = pos + 1;
                    cev->next_pos = pos + 1;
                    cev->flags = RAGEL_JSON_EV_AFTER_EXPECT;
                    cev->kind = RAGEL_JSON_KIND_COLON;
                    cev->first = ':';
                    cev->status = 0;
                    cev->after_state = ':';
                    cev->after_delim = dflags;
                    pos++;
                    events++;
                    emitted++;
                }
                continue;
            }

            /* ---- String Value (is_key == 0) ---- */
            if (RAGEL_JSON_UNLIKELY(p->str_has_names || p->str_has_spelling || p->str_has_words)) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                break;
            }

            uint32_t tag_acc = 0;
            const uint32_t *sraw = p->str_raw;
            int32_t k = 0;
#ifdef RAGEL_JSON_NEON
            if (want_str_tags) {
                for (; k <= max_k - 16; k += 16) {
                    uint8x16_t v = vld1q_u8(sp + k);
                    uint8x16_t vstop = vorrq_u8(
                        vcgeq_u8(vsubq_u8(v, v_sp), v_60),
                        vorrq_u8(vceqq_u8(v, v_qt), vceqq_u8(v, v_bs))
                    );
                    uint8x16_t vtag = vtstq_u8(
                        vqtbl1q_u8(v_tag_lo, vandq_u8(v, v_n0f)),
                        vqtbl1q_u8(v_tag_hi, vshrq_n_u8(v, 4))
                    );
                    uint8x16_t vany = vorrq_u8(vstop, vtag);
                    uint8x8_t nib_any = vshrn_n_u16(vreinterpretq_u16_u8(vany), 4);
                    uint64_t m_any = vget_lane_u64(vreinterpret_u64_u8(nib_any), 0);
                    if (m_any == 0) continue;

                    uint8x8_t nib_stop = vshrn_n_u16(vreinterpretq_u16_u8(vstop), 4);
                    uint64_t m_stop = vget_lane_u64(vreinterpret_u64_u8(nib_stop), 0);
                    if (m_stop != 0) {
                        int32_t off = (int32_t)(__builtin_ctzll(m_stop) >> 2);
                        uint64_t before_mask = (off == 0) ? 0u : ((UINT64_C(1) << (off << 2)) - 1u);
                        if ((m_any & before_mask) == 0) {
                            k += off;
                            goto str_val_done;
                        }
                        for (int32_t j = 0; j < off; j++) {
                            tag_acc |= sraw[sp[k + j]];
                        }
                        k += off;
                        goto str_val_done;
                    }
                    uint64_t mt = m_any;
                    while (mt != 0) {
                        int32_t off = (int32_t)(__builtin_ctzll(mt) >> 2);
                        tag_acc |= sraw[sp[k + off]];
                        mt &= ~(UINT64_C(0xf) << (off << 2));
                    }
                }
            } else {
                for (; k <= max_k - 16; k += 16) {
                    uint8x16_t v = vld1q_u8(sp + k);
                    uint8x16_t bad = vorrq_u8(
                        vcgeq_u8(vsubq_u8(v, v_sp), v_60),
                        vorrq_u8(vceqq_u8(v, v_qt), vceqq_u8(v, v_bs))
                    );
                    uint8x8_t nib = vshrn_n_u16(vreinterpretq_u16_u8(bad), 4);
                    uint64_t m = vget_lane_u64(vreinterpret_u64_u8(nib), 0);
                    if (m != 0) {
                        k += (int32_t)(__builtin_ctzll(m) >> 2);
                        goto str_val_done;
                    }
                }
            }
#elif defined(RAGEL_JSON_AVX2)
            for (; k <= max_k - 32; k += 32) {
                __m256i v = _mm256_loadu_si256((const __m256i *)(const void *)(sp + k));
                __m256i lt20 = _mm256_cmpgt_epi8(v_20, v);
                __m256i q_or_b = _mm256_or_si256(_mm256_cmpeq_epi8(v, v_qt), _mm256_cmpeq_epi8(v, v_bs));
                uint32_t m = (uint32_t)_mm256_movemask_epi8(_mm256_or_si256(lt20, q_or_b));
                if (m != 0) {
                    int32_t off = __builtin_ctz(m);
                    if (want_str_tags) {
                        for (int32_t j = 0; j < off; j++) tag_acc |= sraw[sp[k + j]];
                    }
                    k += off;
                    goto str_val_done;
                }
                if (want_str_tags) {
                    for (int32_t j = 0; j < 32; j++) tag_acc |= sraw[sp[k + j]];
                }
            }
#endif
            for (; k < max_k; k++) {
                uint32_t op = sraw[sp[k]];
                if (RAGEL_JSON_UNLIKELY(op & RAGEL_JSON_STOP_BIT)) break;
                tag_acc |= op;
            }
#if defined(RAGEL_JSON_NEON) || defined(RAGEL_JSON_AVX2)
str_val_done:
#endif
            slen = k;
            if (RAGEL_JSON_UNLIKELY(slen >= max_k || sp[slen] != '"')) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = (slen < max_k && (sp[slen] == '\\' || sp[slen] >= 0x80u)) ? 2u : 1u;
                break;
            }

            int32_t str_end = str_start + slen;
            int32_t after_ws = str_end + 1;
            uint8_t post_nl = 0;
            if (RAGEL_JSON_UNLIKELY(after_ws < data_len && data[after_ws] <= ' ')) {
                after_ws = json_skip_ws(data, after_ws, data_len, &post_nl);
            }
            if (RAGEL_JSON_UNLIKELY(after_ws < data_len && data[after_ws] == ':')) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                break;
            }
            int ok = (jstate == 0 || jstate == '[' || jstate == ':' || jstate == 'a');
            if (RAGEL_JSON_UNLIKELY(!ok && !loose)) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                break;
            }

            if (want_str_tags) tags16 = (uint16_t)tag_acc;
            if (p->max_str_bytes > 0) {
                int32_t rem_der = lim_derived - derived;
                int32_t cap = p->max_str_bytes < rem_der ? p->max_str_bytes : rem_der;
                if (cap < 0) cap = 0;
                int32_t add = slen < cap ? slen : cap;
                derived += add;
                if (RAGEL_JSON_UNLIKELY(slen > cap)) {
                    str_status |= RAGEL_JSON_STATUS_OVERFLOW;
                    ev_status |= RAGEL_JSON_STATUS_OVERFLOW;
                }
            }
            if (post_nl) ev_flags |= RAGEL_JSON_EV_AFTER_NEWLINE;
            if (dflags & RAGEL_JSON_DELIM_ACTIVE) {
                if ((dflags & (RAGEL_JSON_DELIM_NUMERIC | RAGEL_JSON_DELIM_AWAIT)) || rec_break || !ok) {
                    dflags &= (uint8_t)~RAGEL_JSON_DELIM_ACTIVE;
                }
            }

            jstate = 'v';
            member_start = 0;
            member_end = 0;
            expect = 0;
            newline = post_nl;
            split = 0;

            ev->start = pos;
            ev->end = str_end + 1;
            ev->next_pos = after_ws;
            ev->flags = ev_flags;
            ev->tags = tags16;
            ev->kind = RAGEL_JSON_KIND_STRING;
            ev->first = '"';
            ev->status = ev_status;
            ev->str_status = str_status;
            ev->after_state = 'v';
            ev->after_delim = dflags;

            pos = after_ws;
            fields++;
            events++;
            emitted++;

            /* Fused JSONComma immediately following string value inside container */
            if (RAGEL_JSON_LIKELY(pos < data_len && data[pos] == ',' && depth > 0 &&
                emitted < max_out && events < lim_events &&
                !(dflags & (RAGEL_JSON_DELIM_NUMERIC | RAGEL_JSON_DELIM_AWAIT)))) {
                ragel_c_json_ev *cev = &out[emitted];
                expect = cur_is_array ? 1u : 0u;
                jstate = cur_is_array ? (uint8_t)'a' : (uint8_t)'o';
                newline = 0;
                cev->start = pos;
                cev->end = pos + 1;
                cev->next_pos = pos + 1;
                cev->flags = expect ? RAGEL_JSON_EV_AFTER_EXPECT : 0u;
                cev->kind = RAGEL_JSON_KIND_COMMA;
                cev->first = ',';
                cev->status = 0;
                cev->after_state = jstate;
                cev->after_delim = dflags;
                pos++;
                events++;
                emitted++;
            }
            continue;
        }

        /* ==================== 2. Punctuation ==================== */
        switch (c) {
        case ',': {
            uint8_t next_dflags = dflags;
            int ok = (depth > 0 && jstate == 'v');
            int broken = (member_start != 0);
            if (RAGEL_JSON_UNLIKELY(broken || (!ok && !loose) ||
                !json_delim_punct(&next_dflags, RAGEL_JSON_KIND_COMMA, c, depth, cur_is_array, ok, rec_break))) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                goto done;
            }
            member_start = 0;
            member_end = 0;
            expect = cur_is_array ? 1u : 0u;
            jstate = cur_is_array ? (uint8_t)'a' : (uint8_t)'o';
            dflags = next_dflags;
            newline = 0;
            split = 0;

            ev->start = pos;
            ev->end = pos + 1;
            ev->next_pos = pos + 1;
            ev->kind = RAGEL_JSON_KIND_COMMA;
            ev->first = ',';
            ev->status = 0;
            ev->after_state = jstate;
            ev->after_delim = dflags;
            ev->flags = (rec_break ? RAGEL_JSON_EV_RECORD_BREAK : 0u) |
                        (expect ? RAGEL_JSON_EV_AFTER_EXPECT : 0u);
            pos++;
            events++;
            emitted++;
            continue;
        }
        case ':': {
            uint8_t next_dflags = dflags;
            int ok = (jstate == 'k');
            if (RAGEL_JSON_UNLIKELY((!ok && !loose) ||
                !json_delim_punct(&next_dflags, RAGEL_JSON_KIND_COLON, c, depth, cur_is_array, ok, rec_break))) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                goto done;
            }
            expect = 1u;
            jstate = ':';
            dflags = next_dflags;
            newline = 0;
            split = 0;

            ev->start = pos;
            ev->end = pos + 1;
            ev->next_pos = pos + 1;
            ev->kind = RAGEL_JSON_KIND_COLON;
            ev->first = ':';
            ev->status = 0;
            ev->after_state = ':';
            ev->after_delim = dflags;
            ev->flags = (rec_break ? RAGEL_JSON_EV_RECORD_BREAK : 0u) | RAGEL_JSON_EV_AFTER_EXPECT;
            pos++;
            events++;
            emitted++;
            continue;
        }
        case '{':
        case '[': {
            uint8_t next_dflags = dflags;
            int ok = (jstate == 0 || jstate == '[' || jstate == ':' || jstate == 'a');
            if (RAGEL_JSON_UNLIKELY((!ok && !loose) || depth >= lim_depth || depth >= max_frames ||
                !json_delim_punct(&next_dflags, RAGEL_JSON_KIND_OPEN, c, depth, cur_is_array, ok, rec_break))) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                goto done;
            }
            int32_t e_name_start = member_start;
            int32_t e_name_end = member_end;
            if (cur_is_array && member_start == 0) {
                e_name_start = cur_arr_start;
                e_name_end = cur_arr_end;
            }
            uint64_t new_path = cur_path;
            if (paths) {
                uint64_t h = (member_start != 0) ? member_hash : (cur_path ^ RAGEL_JSON_FNV_OFFSET);
                new_path = (h ^ (uint64_t)c) * RAGEL_JSON_FNV_PRIME;
            }
            ragel_c_json_frame *nf = &frames[depth];
            nf->at = pos;
            nf->open = c;
            nf->path = new_path;
            if (c == '[') {
                nf->arr_name_start = e_name_start;
                nf->arr_name_end = e_name_end;
                cur_is_array = 1;
                cur_arr_start = e_name_start;
                cur_arr_end = e_name_end;
            } else {
                nf->arr_name_start = 0;
                nf->arr_name_end = 0;
                cur_is_array = 0;
                cur_arr_start = 0;
                cur_arr_end = 0;
            }
            cur_scope = pos;
            cur_path = new_path;
            depth++;
            if (depth > max_depth) max_depth = depth;
            member_start = 0;
            member_end = 0;
            expect = (c == '[') ? 1u : 0u;
            jstate = c;
            dflags = next_dflags;
            newline = 0;
            split = 0;

            ev->start = pos;
            ev->end = pos + 1;
            ev->next_pos = pos + 1;
            ev->kind = RAGEL_JSON_KIND_OPEN;
            ev->first = c;
            ev->status = 0;
            ev->after_state = jstate;
            ev->after_delim = dflags;
            ev->flags = (rec_break ? RAGEL_JSON_EV_RECORD_BREAK : 0u) |
                        (expect ? RAGEL_JSON_EV_AFTER_EXPECT : 0u);
            ev->aux0 = new_path;
            pos++;
            events++;
            emitted++;
            continue;
        }
        case '}':
        case ']': {
            uint8_t next_dflags = dflags;
            int ok = (jstate == 'v') || (c == '}' && jstate == '{') || (c == ']' && jstate == '[');
            int broken = (depth == 0) || (depth <= lim_depth && ((frames[depth - 1].open == '{') != (c == '}'))) || (member_start != 0);
            if (RAGEL_JSON_UNLIKELY(broken || (!ok && !loose) ||
                !json_delim_punct(&next_dflags, RAGEL_JSON_KIND_CLOSE, c, depth, cur_is_array, ok, rec_break))) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                goto done;
            }
            depth--;
            if (depth > 0 && depth <= lim_depth) {
                const ragel_c_json_frame *top = &frames[depth - 1];
                cur_scope = top->at;
                cur_is_array = (top->open == '[');
                cur_path = top->path;
                cur_arr_start = top->arr_name_start;
                cur_arr_end = top->arr_name_end;
            } else {
                cur_scope = -1;
                cur_is_array = 0;
                cur_arr_start = 0;
                cur_arr_end = 0;
                cur_path = (depth == 0 && paths) ? st->root : 0;
            }
            member_start = 0;
            member_end = 0;
            expect = 0;
            jstate = 'v';
            dflags = next_dflags;
            newline = 0;
            split = 0;

            ev->start = pos;
            ev->end = pos + 1;
            ev->next_pos = pos + 1;
            ev->kind = RAGEL_JSON_KIND_CLOSE;
            ev->first = c;
            ev->status = 0;
            ev->after_state = 'v';
            ev->after_delim = dflags;
            ev->flags = rec_break ? RAGEL_JSON_EV_RECORD_BREAK : 0u;
            pos++;
            events++;
            emitted++;
            continue;
        }
        default:
            break;
        }

        /* ==================== 3. Scalar (Number / true / false / null) ==================== */
        if ((expect || (!loose && jstate == 0)) &&
            ((uint8_t)(c - '0') <= 9u || c == '-' || c == 't' || c == 'f' || c == 'n')) {
            int ok = (jstate == 0 || jstate == '[' || jstate == ':' || jstate == 'a');
            if (!ok && !loose) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                break;
            }

            if (loose) {
                int32_t j = pos;
                while (j < data_len) {
                    uint8_t b = data[j];
                    if (b == ',' || b == '}' || b == ']' || b <= ' ') break;
                    j++;
                }
                jstate = 'v';
                member_start = 0;
                member_end = 0;
                expect = 0;
                newline = 0;
                split = 0;

                ev->start = pos;
                ev->end = j;
                ev->next_pos = j;
                ev->flags = rec_break ? RAGEL_JSON_EV_RECORD_BREAK : 0u;
                ev->kind = RAGEL_JSON_KIND_SCALAR;
                ev->first = c;
                ev->status = 0;
                ev->after_state = 'v';
                ev->after_delim = dflags;
                ev->scalar_kind = 0;
                ev->aux0 = 0;
                ev->aux1 = 0;
                pos = j;
                fields++;
                events++;
                emitted++;
                continue;
            }

            /* Strict scalar */
            int32_t j = pos;
            uint8_t skind = 0;
            uint8_t sstatus = 0;
            uint16_t sflags = rec_break ? RAGEL_JSON_EV_RECORD_BREAK : 0u;
            uint64_t coeff = 0;
            int16_t power = 0;
            int16_t exp_val = 0;
            int exp_inv = 0;
            int valid_scalar = 0;

            if (c == 't') {
                if (pos + 4 <= data_len && data[pos + 1] == 'r' && data[pos + 2] == 'u' && data[pos + 3] == 'e') {
                    skind = RAGEL_JSON_SCALAR_TRUE;
                    j = pos + 4;
                    valid_scalar = 1;
                }
            } else if (c == 'f') {
                if (pos + 5 <= data_len && data[pos + 1] == 'a' && data[pos + 2] == 'l' && data[pos + 3] == 's' && data[pos + 4] == 'e') {
                    skind = RAGEL_JSON_SCALAR_FALSE;
                    j = pos + 5;
                    valid_scalar = 1;
                }
            } else if (c == 'n') {
                if (pos + 4 <= data_len && data[pos + 1] == 'u' && data[pos + 2] == 'l' && data[pos + 3] == 'l') {
                    skind = RAGEL_JSON_SCALAR_NULL;
                    j = pos + 4;
                    valid_scalar = 1;
                }
            } else {
                skind = RAGEL_JSON_SCALAR_NUM;
                if (c == '-') {
                    sflags |= RAGEL_JSON_EV_SCALAR_NEG;
                    j++;
                }
                if (j < data_len && (uint8_t)(data[j] - '0') <= 9u) {
                    if (data[j] == '0') {
                        j++;
                    } else {
                        coeff = (uint64_t)(data[j] - '0');
                        j++;
                        while (j < data_len && (uint8_t)(data[j] - '0') <= 9u) {
                            uint64_t d = (uint64_t)(data[j] - '0');
                            if (RAGEL_JSON_UNLIKELY(coeff > (UINT64_MAX - d) / 10u)) {
                                sstatus |= RAGEL_JSON_STATUS_OVERFLOW;
                            } else {
                                coeff = coeff * 10u + d;
                            }
                            j++;
                        }
                    }
                    valid_scalar = 1;
                    if (j < data_len && data[j] == '.') {
                        sflags |= RAGEL_JSON_EV_SCALAR_REAL;
                        j++;
                        if (j >= data_len || (uint8_t)(data[j] - '0') > 9u) {
                            valid_scalar = 0;
                        } else {
                            while (j < data_len && (uint8_t)(data[j] - '0') <= 9u) {
                                uint64_t d = (uint64_t)(data[j] - '0');
                                if (RAGEL_JSON_UNLIKELY(coeff > (UINT64_MAX - d) / 10u)) {
                                    sstatus |= RAGEL_JSON_STATUS_OVERFLOW;
                                } else {
                                    coeff = coeff * 10u + d;
                                }
                                if (power > -p->scalar_frac) {
                                    power--;
                                } else {
                                    sstatus |= RAGEL_JSON_STATUS_OVERFLOW;
                                }
                                j++;
                            }
                        }
                    }
                    if (valid_scalar && j < data_len && (data[j] == 'e' || data[j] == 'E')) {
                        sflags |= RAGEL_JSON_EV_SCALAR_REAL;
                        j++;
                        if (j < data_len && (data[j] == '-' || data[j] == '+')) {
                            if (data[j] == '-') {
                                exp_inv = 1;
                                sflags |= RAGEL_JSON_EV_SCALAR_INV;
                            }
                            j++;
                        }
                        if (j >= data_len || (uint8_t)(data[j] - '0') > 9u) {
                            valid_scalar = 0;
                        } else {
                            while (j < data_len && (uint8_t)(data[j] - '0') <= 9u) {
                                int32_t nxt = (int32_t)exp_val * 10 + (int32_t)(data[j] - '0');
                                if (nxt > (int32_t)p->scalar_exp) {
                                    sflags |= RAGEL_JSON_EV_SCALAR_EXPOV;
                                    sstatus |= RAGEL_JSON_STATUS_OVERFLOW;
                                } else {
                                    exp_val = (int16_t)nxt;
                                }
                                j++;
                            }
                        }
                    }
                    if (valid_scalar) {
                        if (exp_inv) power = (int16_t)(power - exp_val);
                        else power = (int16_t)(power + exp_val);
                    }
                }
            }

            if (!valid_scalar) {
                newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
                member_start = saved_ms; member_end = saved_me;
                st->bailed = 1u;
                break;
            }

            if (dflags & RAGEL_JSON_DELIM_ACTIVE) {
                if (!ok || (dflags & (RAGEL_JSON_DELIM_AWAIT | RAGEL_JSON_DELIM_NUMERIC)) || rec_break) {
                    dflags &= (uint8_t)~RAGEL_JSON_DELIM_ACTIVE;
                } else if (skind == RAGEL_JSON_SCALAR_NUM) {
                    delim_num_end = j;
                    dflags |= (uint8_t)(RAGEL_JSON_DELIM_NUMERIC | RAGEL_JSON_DELIM_DIGIT);
                }
            }

            jstate = 'v';
            member_start = 0;
            member_end = 0;
            expect = 0;
            newline = 0;
            split = 0;

            ev->start = pos;
            ev->end = j;
            ev->next_pos = j;
            ev->flags = sflags;
            ev->kind = RAGEL_JSON_KIND_SCALAR;
            ev->first = c;
            ev->status = sstatus;
            ev->after_state = 'v';
            ev->after_delim = dflags;
            ev->scalar_kind = skind;
            ev->aux0 = coeff;
            ev->aux1 = ((uint64_t)(uint16_t)exp_val << 32) | (uint64_t)(uint16_t)power;
            pos = j;
            fields++;
            events++;
            emitted++;

            /* Fused JSONComma immediately following scalar inside container */
            if (RAGEL_JSON_LIKELY(pos < data_len && data[pos] == ',' && depth > 0 &&
                emitted < max_out && events < lim_events && !(dflags & RAGEL_JSON_DELIM_AWAIT))) {
                if (dflags & RAGEL_JSON_DELIM_ACTIVE) {
                    dflags &= (uint8_t)~(RAGEL_JSON_DELIM_NUMERIC | RAGEL_JSON_DELIM_DIGIT | RAGEL_JSON_DELIM_SPACE);
                }
                ragel_c_json_ev *cev = &out[emitted];
                expect = cur_is_array ? 1u : 0u;
                jstate = cur_is_array ? (uint8_t)'a' : (uint8_t)'o';
                cev->start = pos;
                cev->end = pos + 1;
                cev->next_pos = pos + 1;
                cev->flags = expect ? RAGEL_JSON_EV_AFTER_EXPECT : 0u;
                cev->kind = RAGEL_JSON_KIND_COMMA;
                cev->first = ',';
                cev->status = 0;
                cev->after_state = jstate;
                cev->after_delim = dflags;
                pos++;
                events++;
                emitted++;
            }
            continue;
        }

        /* Unhandled token -> bail cleanly to Go */
        newline = saved_newline; jstate = saved_jstate; expect = saved_expect;
        member_start = saved_ms; member_end = saved_me;
        st->bailed = 1u;
        break;
    }

done:
    st->pos = pos;
    st->depth = depth;
    st->max_depth = max_depth;
    st->events = events;
    st->fields = fields;
    st->derived_bytes = derived;
    st->member_start = member_start;
    st->member_end = member_end;
    st->member_hash = member_hash;
    st->state = jstate;
    st->expect = expect;
    st->newline = newline;
    st->split = split;
    st->delim_flags = dflags;
    st->delim_num_end = delim_num_end;
    return emitted;
}
