#include "stream_fast.h"
#include <string.h>
#if RAGEL_RAW_WIDTH == 16
#include <arm_neon.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#define RAGEL_SD_NOINLINE __attribute__((noinline))
#define RAGEL_SD_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define RAGEL_SD_LIKELY(x)   __builtin_expect(!!(x), 1)
#else
#define RAGEL_SD_NOINLINE
#define RAGEL_SD_UNLIKELY(x) (x)
#define RAGEL_SD_LIKELY(x)   (x)
#endif

static const uint8_t sd_utf8_class[256] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    8, 8, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    10, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 3, 3, 11, 6, 6, 6, 5, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
};

static const uint8_t sd_utf8_trans[108] = {
    0, 12, 24, 36, 60, 96, 84, 12, 12, 12, 48, 72,
    12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
    12, 0, 12, 12, 12, 12, 12, 0, 12, 0, 12, 12,
    12, 24, 12, 12, 12, 12, 12, 24, 12, 24, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 24, 12, 12, 12, 12,
    12, 24, 12, 12, 12, 12, 12, 12, 12, 24, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12,
    12, 36, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12,
    12, 36, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
};

static inline uint8_t sd_lower(uint8_t b) {
    return (b >= 'A' && b <= 'Z') ? (uint8_t)(b + ('a' - 'A')) : b;
}

static inline int sd_is_alpha(uint8_t b) {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z');
}

static inline int sd_is_word(uint8_t b) {
    return sd_is_alpha(b) || (b >= '0' && b <= '9') || b == '_';
}

static inline int sd_is_hex(uint8_t b) {
    return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
}

static inline int sd_is_trim_ws(uint8_t b) {
    return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f';
}

/* Shared by the raw loop and all three decoder stages. */
const uint8_t ragel_sd_lead[256] = {
    [0] = RAGEL_SD_FORK,
    ['%'] = RAGEL_SD_FORK,
    ['\\'] = RAGEL_SD_FORK,
    ['&'] = RAGEL_SD_FORK,
    ['/'] = RAGEL_SD_FORK,
    ['$'] = RAGEL_SD_FORK,
    ['<'] = RAGEL_SD_FORK,
    ['0'] = RAGEL_SD_FORK,
    ['\''] = RAGEL_SD_FORK,
    ['"'] = RAGEL_SD_FORK,
    [0xc0] = RAGEL_SD_FORK,
    [0xc1] = RAGEL_SD_FORK,
    [0xc4] = RAGEL_SD_FORK,
    [0xe0] = RAGEL_SD_FORK,
    [0xe2] = RAGEL_SD_FORK,
    [0xe5] = RAGEL_SD_FORK,
    [0xef] = RAGEL_SD_FORK,
    [0xf0] = RAGEL_SD_FORK,
    ['*'] = RAGEL_SD_CONTINUE,
    ['\t'] = RAGEL_SD_CONTINUE,
    ['\r'] = RAGEL_SD_CONTINUE,
    ['\n'] = RAGEL_SD_CONTINUE,
    ['+'] = RAGEL_SD_PLUS,
};

static inline int sd_has_prefix_fold(const uint8_t *s, int32_t n, const char *p, int32_t plen) {
    if (n < plen) return 0;
    for (int32_t i = 0; i < plen; i++) {
        if (sd_lower(s[i]) != (uint8_t)p[i]) return 0;
    }
    return 1;
}

static void sd_compute_short_strip_flags(
    const uint8_t *src, int32_t n,
    uint8_t *json_split, uint8_t *dbl_bs, uint8_t *empty_q, uint8_t *esc_el
) {
    *json_split = 0;
    *dbl_bs = 0;
    *empty_q = 0;
    *esc_el = 0;
    if (n < 10 || n >= 512) return;
    /* The four predicates are independent. Keep separate next positions for
     * each non-overlapping count so a backslash can still start another rule. */
    if (!memchr(src, '\\', (size_t)n) && !memchr(src, '"', (size_t)n) &&
        !memchr(src, '\'', (size_t)n)) return;
    int32_t next_split = 0, next_pair = 0;
    int splits = 0, pairs = 0, shell = 0, empty = 0, brace = 0, colons = 0;
    for (int32_t i = 0; i < n; ++i) {
        uint8_t c = src[i];
        if (c == '\\') {
            if (i >= next_pair && i + 1 < n && src[i + 1] == '\\') {
                ++pairs;
                next_pair = i + 2;
            }
            if (i >= next_split && i + 4 < n && memcmp(src + i, "\\\",\\\"", 5) == 0) {
                ++splits;
                next_split = i + 5;
            }
            if (i && src[i - 1] == '$' && i + 1 < n && src[i + 1] == '{') brace = 1;
        } else if ((c == '\'' || c == '"') && i + 1 < n && src[i + 1] == c) {
            empty = 1;
        } else if (c == ':' && i + 1 < n && src[i + 1] == ':') {
            colons = 1;
        } else if (c == ';' || c == '|' || c == '&' || c == '{') {
            shell = 1;
        }
    }
    *json_split = src[0] != '{' && src[0] != '[' && splits >= 2;
    *dbl_bs = shell && pairs >= 4;
    *empty_q = shell && empty;
    *esc_el = brace && colons;
}

static int sd_has_utf8_evasion_at(const uint8_t *src, int32_t i, int32_t n) {
    uint8_t b = src[i];
    switch (b) {
        case 0xc0:
        case 0xc1:
            return (i + 1 < n && src[i + 1] >= 0x80 && src[i + 1] <= 0xbf);
        case 0xc4:
            return (i + 1 < n && (src[i + 1] == 0x8a || src[i + 1] == 0x8d));
        case 0xe0:
            return (i + 2 < n && src[i + 1] == 0x80 && src[i + 2] >= 0x80 && src[i + 2] <= 0xbf);
        case 0xe2: case 0xe5: case 0xef:
            return sd_utf8_triple(src + i, n - i) >= 0;
        case 0xf0:
            return (i + 3 < n && src[i + 1] == 0x80 && src[i + 2] == 0x80 && src[i + 3] >= 0x80 && src[i + 3] <= 0xbf);
        default:
            return 0;
    }
}

static int32_t sd_decode_html_entity(const uint8_t *s, int32_t n, uint8_t *out_b);

int ragel_sd_has_amp_entity(const uint8_t *src, int32_t i, int32_t n) {
    if (i + 3 >= n) return 0;
    uint8_t dummy = 0;
    return sd_decode_html_entity(src + i, n - i, &dummy) > 0;
}

static int sd_has_escape_trigger_at(const uint8_t *src, int32_t i, int32_t n) {
    uint8_t b = src[i];
    switch (b) {
        case 0:
            return 1;
        case 0xc0: case 0xc1: case 0xc4: case 0xe0: case 0xe2: case 0xe5: case 0xef: case 0xf0:
            return sd_has_utf8_evasion_at(src, i, n);
        case '0':
            return (i + 7 < n && (src[i + 1] | 0x20) == 'x' && src[i + 2] == '2' && (src[i + 3] | 0x20) == 'e' &&
                    src[i + 4] == '0' && (src[i + 5] | 0x20) == 'x' && src[i + 6] == '2' && (src[i + 7] | 0x20) == 'e');
        case '\'':
        case '"':
            return (n < RAGEL_SD_QUOTE_LIMIT && i > 0 && i + 1 < n && src[i + 1] == b &&
                    (sd_is_alpha(src[i - 1]) || src[i - 1] == '/' || src[i - 1] == '*'));
        case '<':
            return (i > 0 && i + 2 < n && sd_is_alpha(src[i - 1]) && src[i + 2] == '>' &&
                    (src[i + 1] == 'x' || src[i + 1] == 'y' || src[i + 1] == 'z' || src[i + 1] == 'X'));
        case '%':
            return (i + 2 < n && ((sd_is_hex(src[i + 1]) && sd_is_hex(src[i + 2])) ||
                                  src[i + 1] == 'u' || src[i + 1] == 'U' ||
                                  ((src[i + 1] | 0x20) == 'b' && (src[i + 2] | 0x20) == 'g') ||
                                  ((src[i + 1] | 0x20) == 'q' && (src[i + 2] | 0x20) == 'f')));
        case '\\':
            if (i + 1 < n) {
                uint8_t nx = src[i + 1];
                if (nx == '"') {
                    return (i > 0 && (src[i - 1] == '=' || src[i - 1] == '<' || src[i - 1] == '(')) ||
                           (i + 2 < n && (src[i + 2] == '<' || src[i + 2] == '>' || src[i + 2] == '=' || src[i + 2] == ';' || src[i + 2] == ',')) ||
                           (i + 5 < n && src[i + 2] == ' ' && ((src[i + 3] | 0x20) == 'o' && (src[i + 4] | 0x20) == 'r' && src[i + 5] == ' '));
                }
                if (nx == '/') {
                    return (i > 0 && src[i - 1] == '<') ||
                           (i >= 2 && src[i - 1] == ':' && i + 3 < n && src[i + 2] == '\\' && src[i + 3] == '/');
                }
                if (nx == '0' && i > 0 && i + 2 < n && sd_is_alpha(src[i - 1]) && sd_is_alpha(src[i + 2])) return 1;
                if (nx == '\\' && i + 2 < n && (sd_is_alpha(src[i + 2]) || src[i + 2] == '/')) return 1;
                if (i + 5 < n && sd_is_hex(nx) && sd_is_hex(src[i + 2]) && src[i + 3] == '\\' && sd_is_hex(src[i + 4]) && sd_is_hex(src[i + 5])) return 1;
                if (i + 2 < n && (nx == 'x' || nx == 'X' || nx == 'u' || nx == 'U' || (nx >= '0' && nx <= '7'))) return 1;
                if (sd_is_alpha(nx) && n < 512 && i > 0 && (src[i - 1] == '{' || src[i - 1] == ',' || (i >= 2 && src[i - 2] == '<'))) return 1;
            }
            return 0;
        case '&':
            if (i + 3 < n) {
                uint8_t dummy = 0;
                return sd_decode_html_entity(src + i, n - i, &dummy) > 0;
            }
            return 0;
        case '/':
            if (i + 3 < n && src[i + 1] == '*') {
                if (src[i + 2] == '!') {
                    if (src[i + 3] == ' ') return (i + 4 < n && src[i + 4] >= '0' && src[i + 4] <= '9');
                    return src[i + 3] != '\n' && src[i + 3] != '\r' && src[i + 3] != '*';
                }
                return (src[i + 2] == '*' && src[i + 3] == '/') || (i > 0 && sd_is_word(src[i - 1]));
            }
            return 0;
        case '$':
            if (i + 4 < n && src[i + 1] == '{') {
                uint8_t nx = src[i + 2];
                return nx == '$' || nx == ':' || nx == 'l' || nx == 'L' || nx == 'u' || nx == 'U' || nx == 'e' || nx == 'E';
            }
            return 0;
        default:
            return 0;
    }
}

// Same lookahead as isSplitURISchemeAt. The queued negative check
// and the recognizer must always use the same horizon.
enum { SD_SCHEME_LOOKAHEAD = 24 };

static int sd_is_split_uri_scheme_at(const uint8_t *prev_bytes, int32_t prev_len, const uint8_t *src, int32_t n) {
    if (prev_len == 0 || !sd_is_alpha(prev_bytes[prev_len - 1])) return 0;
    uint8_t word[16];
    int32_t back = prev_len;
    while (back > 0 && prev_len - back < 10 && sd_is_alpha(prev_bytes[back - 1])) {
        back--;
    }
    int32_t wl = 0;
    for (int32_t k = back; k < prev_len && wl < 15; k++) {
        word[wl++] = sd_lower(prev_bytes[k]);
    }
    int32_t j = 0;
    int found_colon = 0;
    while (j < n && j < SD_SCHEME_LOOKAHEAD && wl < 15) {
        uint8_t c = src[j];
        if (c == '\t' || c == '\r' || c == '\n') {
            j++;
            continue;
        }
        if (c == ':') {
            found_colon = 1;
            break;
        }
        if (sd_is_alpha(c)) {
            word[wl++] = sd_lower(c);
            j++;
            continue;
        }
        break;
    }
    if (!found_colon) return 0;
    switch (wl) {
        case 3: return !memcmp(word, "ftp", 3) || !memcmp(word, "jar", 3) ||
                       !memcmp(word, "rmi", 3) || !memcmp(word, "php", 3);
        case 4: return !memcmp(word, "http", 4) || !memcmp(word, "data", 4) ||
                       !memcmp(word, "file", 4) || !memcmp(word, "ldap", 4) ||
                       !memcmp(word, "dict", 4);
        case 5: return !memcmp(word, "https", 5) || !memcmp(word, "ldaps", 5);
        case 6: return !memcmp(word, "gopher", 6);
        case 8: return !memcmp(word, "vbscript", 8);
        case 10: return !memcmp(word, "javascript", 10);
        default: return 0;
    }
}

static int sd_css_hex_escape_at(const uint8_t *src, int32_t n, uint8_t *out_val, int32_t *out_adv) {
    if (n < 3 || src[0] != '\\') return 0;
    int h1 = sd_unhex(src[1]);
    int h2 = sd_unhex(src[2]);
    if (h1 < 0 || h2 < 0) return 0;
    uint8_t val = (uint8_t)((h1 << 4) | h2);
    if (val < 0x20 || val > 0x7e) return 0;
    *out_val = val;
    *out_adv = (n > 3 && src[3] == ' ') ? 4 : 3;
    return 1;
}

static int sd_count_consecutive_css_hex(const uint8_t *src, int32_t n) {
    int cnt = 0;
    int32_t pos = 0;
    uint8_t dummy_v;
    int32_t adv;
    while (pos < n && cnt < 4) {
        if (!sd_css_hex_escape_at(src + pos, n - pos, &dummy_v, &adv)) break;
        cnt++;
        pos += adv;
    }
    return cnt;
}

static int32_t sd_decode_html_entity(const uint8_t *s, int32_t n, uint8_t *out_b) {
    if (n >= 4 && s[1] == '#') {
        if (s[2] == 'x' || s[2] == 'X') {
            int32_t j = 3;
            while (j < n && j < 40 && s[j] == '0') j++;
            int32_t sig_start = j;
            int val = 0;
            while (j < n && j - sig_start < 6 && s[j] != ';') {
                int h = sd_unhex(s[j]);
                if (h < 0) break;
                if (val < 0x10000) val = (val << 4) | h;
                j++;
            }
            if (j > 3 && val > 0 && val < 128) {
                if (j < n && s[j] == ';') {
                    *out_b = (uint8_t)val;
                    return j + 1;
                }
                if (j >= 5 && (j == n || !sd_is_alpha(s[j]))) {
                    *out_b = (uint8_t)val;
                    return j;
                }
            }
            return 0;
        }
        int32_t j = 2;
        while (j < n && j < 40 && s[j] == '0') j++;
        int32_t sig_start = j;
        int val = 0;
        while (j < n && j - sig_start < 6 && s[j] != ';') {
            if (s[j] < '0' || s[j] > '9') break;
            if (val < 100000) val = val * 10 + (int)(s[j] - '0');
            j++;
        }
        if (j > 2 && val > 0 && val < 128) {
            if (j < n && s[j] == ';') {
                *out_b = (uint8_t)val;
                return j + 1;
            }
            if (j >= 4 && (j == n || !sd_is_alpha(s[j]))) {
                *out_b = (uint8_t)val;
                return j;
            }
        }
        return 0;
    }
    if (sd_has_prefix_fold(s, n, "&lt;", 4))      { *out_b = '<';  return 4; }
    if (sd_has_prefix_fold(s, n, "&gt;", 4))      { *out_b = '>';  return 4; }
    if (sd_has_prefix_fold(s, n, "&amp;", 5))     { *out_b = '&';  return 5; }
    if (sd_has_prefix_fold(s, n, "&quot;", 6))    { *out_b = '"';  return 6; }
    if (sd_has_prefix_fold(s, n, "&apos;", 6))    { *out_b = '\''; return 6; }
    if (sd_has_prefix_fold(s, n, "&tab;", 5))     { *out_b = '\t'; return 5; }
    if (sd_has_prefix_fold(s, n, "&newline;", 9)) { *out_b = '\n'; return 9; }
    if (sd_has_prefix_fold(s, n, "&comma;", 7))   { *out_b = ',';  return 7; }
    if (sd_has_prefix_fold(s, n, "&colon;", 7))   { *out_b = ':';  return 7; }
    if (sd_has_prefix_fold(s, n, "&sol;", 5))     { *out_b = '/';  return 5; }
    if (sd_has_prefix_fold(s, n, "&lpar;", 6))    { *out_b = '(';  return 6; }
    if (sd_has_prefix_fold(s, n, "&rpar;", 6))    { *out_b = ')';  return 6; }
    return 0;
}

static int32_t sd_unroll_lookup_char(const uint8_t *s, int32_t n, uint8_t *out_b) {
    int32_t limit = (n > 36) ? 36 : n;
    int32_t end = -1;
    for (int32_t i = 2; i < limit; i++) {
        if (s[i] == '$' && i + 1 < limit && s[i + 1] == '{') return 0;
        if (s[i] == '}') {
            end = i;
            break;
        }
    }
    if (end < 4) return 0;
    const uint8_t *inner = s + 2;
    int32_t inner_len = end - 2;
    if (inner_len == 7 && (sd_has_prefix_fold(inner, 7, "lower:", 6) || sd_has_prefix_fold(inner, 7, "upper:", 6))) {
        *out_b = inner[6];
        return end + 1;
    }
    for (int32_t i = 0; i + 2 < inner_len; i++) {
        if (inner[i] == ':' && inner[i + 1] == '-' && i + 3 == inner_len) {
            *out_b = inner[i + 2];
            return end + 1;
        }
    }
    return 0;
}

typedef struct {
    int32_t url_enc_bytes;
    int32_t html_ent_count;
    int32_t hex_uni_esc;
    int32_t json_ascii_escapes;
    int32_t html_numeric_ascii;
    int32_t evasion_unicode_hits;
    int32_t bidi_mark_hits;
    int32_t latin_fold_hits;
    int32_t latin_infix_hits;
    int32_t comment_hits;
    int32_t null_bytes;
} sd_counters;

typedef struct {
    int32_t consumed;
    int32_t emit_len;
    uint8_t emit[RAGEL_SD_MAX_EMIT];
    uint8_t changed;
    uint8_t in_css_hex;
    uint8_t orig_upper;
    uint8_t non_url;
} sd_step_res;

static RAGEL_SD_NOINLINE sd_step_res sd_decode_special(
    const uint8_t *src, int32_t n,
    const uint8_t *prev_trail, int32_t prev_len,
    int pass,
    uint8_t convert_query_plus,
    uint8_t strip_json_split,
    uint8_t strip_shell_dbl_bs,
    uint8_t strip_shell_empty_q,
    uint8_t strip_esc_el_braces,
    uint8_t in_css_hex_run,
    int32_t tag_open_age,
    sd_counters *cnt
) {
    sd_step_res res;
    res.consumed = 0;
    res.emit_len = 0;
    res.emit[0] = 0;
    res.emit[1] = 0;
    res.emit[2] = 0;
    res.changed = 0;
    res.in_css_hex = 0;
    res.orig_upper = 0;
    res.non_url = 1;

    uint8_t b = src[0];
    int has_last = (prev_len > 0);
    uint8_t last_byte = has_last ? prev_trail[prev_len - 1] : 0;

    if (b == 0) {
        cnt->null_bytes++;
        res.consumed = 1;
        res.emit_len = 1;
        res.emit[0] = ' ';
        res.changed = 1;
        return res;
    }
    if ((b == 0xc0 || b == 0xc1) && n > 1 && src[1] >= 0x80 && src[1] <= 0xbf) {
        uint8_t dec = src[1] & 0x3f;
        if (b == 0xc1) dec |= 0x40;
        if (dec == 0) { cnt->null_bytes++; dec = ' '; }
        cnt->hex_uni_esc++;
        cnt->evasion_unicode_hits++;
        res.consumed = 2;
        res.emit_len = 1;
        res.emit[0] = sd_lower(dec);
        res.changed = 1;
        return res;
    }
    if (b == 0xe0 && n > 2 && src[1] == 0x80 && src[2] >= 0x80 && src[2] <= 0xbf) {
        uint8_t dec = src[2] & 0x3f;
        if (dec == 0) { cnt->null_bytes++; dec = ' '; }
        cnt->hex_uni_esc++;
        cnt->evasion_unicode_hits++;
        res.consumed = 3;
        res.emit_len = 1;
        res.emit[0] = sd_lower(dec);
        res.changed = 1;
        return res;
    }
    if (b == 0xf0 && n > 3 && src[1] == 0x80 && src[2] == 0x80 && src[3] >= 0x80 && src[3] <= 0xbf) {
        uint8_t dec = src[3] & 0x3f;
        if (dec == 0) { cnt->null_bytes++; dec = ' '; }
        cnt->hex_uni_esc++;
        cnt->evasion_unicode_hits++;
        res.consumed = 4;
        res.emit_len = 1;
        res.emit[0] = sd_lower(dec);
        res.changed = 1;
        return res;
    }
    if (b == 0xc4 && n > 1 && (src[1] == 0x8a || src[1] == 0x8d)) {
        cnt->hex_uni_esc++;
        cnt->evasion_unicode_hits++;
        int left = has_last && (uint8_t)((last_byte | 32u) - 'a') < 26;
        int right = n > 2 && (uint8_t)((src[2] | 32u) - 'a') < 26;
        cnt->latin_fold_hits += left || right;
        cnt->latin_infix_hits += left && right;
        res.consumed = 2;
        res.emit_len = 1;
        res.emit[0] = (src[1] == 0x8a) ? '\n' : '\r';
        res.changed = 1;
        return res;
    }
    if (b == 0xe2 || b == 0xe5 || b == 0xef) {
        int emit = sd_utf8_triple(src, n);
        if (emit >= 0) {
            if (sd_count_triple(last_byte, src, n)) {
                cnt->hex_uni_esc++;
                cnt->evasion_unicode_hits++;
                cnt->bidi_mark_hits += sd_bidi_mark(src);
            }
            res.emit[0] = (uint8_t)emit;
            res.emit_len = emit != 0;
            res.consumed = 3;
            res.changed = 1;
            return res;
        }
    }
    // This is the only step that emits multiple bytes. Keep the
    // queue-end reservation in ragel_fork_prefix in sync with it.
    if (b == '0' && n >= 8 && (src[1] == 'x' || src[1] == 'X') && src[2] == '2' && (src[3] == 'e' || src[3] == 'E') &&
        src[4] == '0' && (src[5] == 'x' || src[5] == 'X') && src[6] == '2' && (src[7] == 'e' || src[7] == 'E')) {
        cnt->hex_uni_esc += 2;
        cnt->evasion_unicode_hits += 2;
        res.emit[0] = '.';
        res.emit[1] = '.';
        res.emit_len = 2;
        res.consumed = 8;
        if (n >= 12 && src[8] == '0' && (src[9] == 'x' || src[9] == 'X')) {
            if (src[10] == '2' && (src[11] == 'f' || src[11] == 'F')) {
                res.consumed = 12;
                res.emit[2] = '/';
                res.emit_len = 3;
            } else if (src[10] == '5' && (src[11] == 'c' || src[11] == 'C')) {
                res.consumed = 12;
                res.emit[2] = '\\';
                res.emit_len = 3;
            }
        }
        res.changed = 1;
        return res;
    }
    if ((b == '\t' || b == '\r' || b == '\n') && sd_is_split_uri_scheme_at(prev_trail, prev_len, src, n)) {
        res.consumed = 1;
        res.changed = 1;
        return res;
    }
    if (convert_query_plus && b == '+') {
        res.consumed = 1;
        res.emit_len = 1;
        res.emit[0] = ' ';
        res.changed = 1;
        res.non_url = 0;
        return res;
    }
    if (b == '<' && n >= 3 && has_last && sd_is_alpha(last_byte) &&
        ((src[1] | 0x20) == 'x' || (src[1] | 0x20) == 'y' || (src[1] | 0x20) == 'z') && src[2] == '>') {
        cnt->hex_uni_esc++;
        cnt->evasion_unicode_hits++;
        res.consumed = 3;
        res.changed = 1;
        return res;
    }
    if (strip_shell_empty_q && (b == '\'' || b == '"') && n >= 2 && src[1] == b &&
        has_last && (sd_is_alpha(last_byte) || last_byte == '/' || last_byte == '*')) {
        cnt->hex_uni_esc++;
        cnt->evasion_unicode_hits++;
        res.consumed = 2;
        res.changed = 1;
        return res;
    }
    if (strip_json_split && b == '\\' && n >= 6 && has_last && sd_is_alpha(last_byte) &&
        src[1] == '"' && src[2] == ',' && src[3] == '\\' && src[4] == '"' && sd_is_alpha(src[5])) {
        cnt->hex_uni_esc++;
        cnt->evasion_unicode_hits++;
        res.consumed = 5;
        res.changed = 1;
        return res;
    }
    // 1. Percent encoding
    if (b == '%' && n >= 3) {
        if (n >= 6 && sd_lower(src[1]) == 'b' && sd_lower(src[2]) == 'g' && src[3] == '%' &&
            sd_lower(src[4]) == 'q' && sd_lower(src[5]) == 'f') {
            cnt->hex_uni_esc++;
            cnt->evasion_unicode_hits++;
            res.consumed = 6;
            res.emit_len = 1;
            res.emit[0] = '/';
            res.changed = 1;
            return res;
        }
        int hi = sd_unhex(src[1]);
        int lo = sd_unhex(src[2]);
        if (hi >= 0 && lo >= 0) {
            uint8_t dec = (uint8_t)((hi << 4) | lo);
            if (pass == 0) cnt->url_enc_bytes += 3;
            if ((dec == 0xc0 || dec == 0xc1) && n >= 6 && src[3] == '%') {
                uint8_t c4 = sd_lower(src[4]);
                uint8_t c5 = sd_lower(src[5]);
                int hi2 = sd_unhex(c4);
                int lo2 = sd_unhex(c5);
                if (hi2 >= 0 && lo2 >= 0) {
                    uint8_t b2 = (uint8_t)((hi2 << 4) | lo2);
                    if (b2 >= 0x80 && b2 <= 0xbf) {
                        if (pass == 0) cnt->url_enc_bytes += 3;
                        uint8_t ov = b2 & 0x3f;
                        if (dec == 0xc1) ov |= 0x40;
                        if (ov == 0) { cnt->null_bytes++; ov = ' '; }
                        cnt->hex_uni_esc++;
                        cnt->evasion_unicode_hits++;
                        res.consumed = 6;
                        res.emit_len = 1;
                        res.emit[0] = sd_lower(ov);
                        res.changed = 1;
                        return res;
                    }
                    if (dec == 0xc0 && b2 == 0x2e) {
                        if (pass == 0) cnt->url_enc_bytes += 3;
                        cnt->hex_uni_esc++;
                        cnt->evasion_unicode_hits++;
                        res.consumed = 6;
                        res.emit_len = 1;
                        res.emit[0] = '.';
                        res.changed = 1;
                        return res;
                    }
                    if (dec == 0xc1 && b2 == 0x1c) {
                        if (pass == 0) cnt->url_enc_bytes += 3;
                        cnt->hex_uni_esc++;
                        cnt->evasion_unicode_hits++;
                        res.consumed = 6;
                        res.emit_len = 1;
                        res.emit[0] = '/';
                        res.changed = 1;
                        return res;
                    }
                } else if ((dec == 0xc0 && ((c4 == 'q' && c5 == 'f') || (c4 == '9' && c5 == 'v'))) ||
                           (dec == 0xc1 && c4 == 'p' && c5 == 'c')) {
                    cnt->hex_uni_esc++;
                    cnt->evasion_unicode_hits++;
                    res.consumed = 6;
                    res.emit_len = 1;
                    res.emit[0] = (dec == 0xc1) ? '\\' : '/';
                    res.changed = 1;
                    return res;
                }
            }
            if (dec == 0xe0 && n >= 9 && src[3] == '%' && src[6] == '%') {
                int h2a = sd_unhex(src[4]), h2b = sd_unhex(src[5]);
                int h3a = sd_unhex(src[7]), h3b = sd_unhex(src[8]);
                if (h2a == 8 && h2b == 0 && h3a >= 8 && h3a <= 11 && h3b >= 0) {
                    uint8_t ov = (uint8_t)(((h3a << 4) | h3b) & 0x3f);
                    if (pass == 0) cnt->url_enc_bytes += 6;
                    cnt->hex_uni_esc++;
                    cnt->evasion_unicode_hits++;
                    if (ov == 0) { cnt->null_bytes++; ov = ' '; }
                    res.consumed = 9;
                    res.emit_len = 1;
                    res.emit[0] = sd_lower(ov);
                    res.changed = 1;
                    return res;
                }
            }
            if (dec == 0xf0 && n >= 12 && src[3] == '%' && src[6] == '%' && src[9] == '%') {
                if (sd_unhex(src[4]) == 8 && sd_unhex(src[5]) == 0 && sd_unhex(src[7]) == 8 && sd_unhex(src[8]) == 0) {
                    int h4a = sd_unhex(src[10]), h4b = sd_unhex(src[11]);
                    if (h4a >= 8 && h4a <= 11 && h4b >= 0) {
                        uint8_t ov = (uint8_t)(((h4a << 4) | h4b) & 0x3f);
                        if (pass == 0) cnt->url_enc_bytes += 9;
                        cnt->hex_uni_esc++;
                        cnt->evasion_unicode_hits++;
                        if (ov == 0) { cnt->null_bytes++; ov = ' '; }
                        res.consumed = 12;
                        res.emit_len = 1;
                        res.emit[0] = sd_lower(ov);
                        res.changed = 1;
                        return res;
                    }
                }
            }
            uint8_t was_nul = (dec == 0);
            if (dec == 0) {
                cnt->null_bytes++;
                dec = ' ';
            }
            /* Preserve token separators except inside a recognized URI scheme. */
            if ((dec == '\t' || dec == '\r' || dec == '\n') && n > 3 &&
                sd_is_split_uri_scheme_at(prev_trail, prev_len, src + 3, n - 3)) {
                res.consumed = 3;
                res.changed = 1;
                return res;
            }
            res.consumed = 3;
            res.emit_len = 1;
            res.emit[0] = sd_lower(dec);
            res.changed = 1;
            res.non_url = was_nul;
            res.orig_upper = (uint8_t)((unsigned)(dec - 'A') < 26u);
            return res;
        }
        if ((src[1] == 'u' || src[1] == 'U') && n >= 6) {
            int h1 = sd_unhex(src[2]), h2 = sd_unhex(src[3]), h3 = sd_unhex(src[4]), h4 = sd_unhex(src[5]);
            if (h1 >= 0 && h2 >= 0 && h3 >= 0 && h4 >= 0) {
                int cp = (h1 << 12) | (h2 << 8) | (h3 << 4) | h4;
                uint8_t mapped = 0;
                if (cp > 0 && cp < 128) mapped = sd_lower((uint8_t)cp);
                else if (cp == 0xff0e) mapped = '.';
                else if (cp == 0x2215 || cp == 0xff0f) mapped = '/';
                else if (cp == 0x2216 || cp == 0xff3c) mapped = '\\';
                else if (cp == 0xff1c) mapped = '<';
                else if (cp == 0xff1e) mapped = '>';
                else if (cp == 0xff07) mapped = '\'';
                else if (cp == 0xff02) mapped = '"';
                if (mapped != 0) {
                    cnt->hex_uni_esc++;
                    cnt->evasion_unicode_hits++;
                    res.consumed = 6;
                    res.emit_len = 1;
                    res.emit[0] = mapped;
                    res.changed = 1;
                    return res;
                }
            }
        }
    }
    // 2. Backslash escapes
    if (b == '\\' && n >= 2) {
        uint8_t nx = src[1];
        if (nx == '0' && has_last && sd_is_alpha(last_byte) && n >= 3 && sd_is_alpha(src[2])) {
            cnt->null_bytes++;
            res.consumed = 2;
            res.changed = 1;
            return res;
        }
        uint8_t css_val = 0;
        int32_t css_adv = 0;
        if (sd_css_hex_escape_at(src, n, &css_val, &css_adv) && (in_css_hex_run || sd_count_consecutive_css_hex(src, n) >= 3)) {
            cnt->hex_uni_esc++;
            res.consumed = css_adv;
            res.emit_len = 1;
            res.emit[0] = sd_lower(css_val);
            res.changed = 1;
            res.in_css_hex = 1;
            return res;
        }
        if (strip_shell_dbl_bs && nx == '\\' && n >= 3 && (sd_is_alpha(src[2]) || src[2] == '/')) {
            cnt->hex_uni_esc++;
            res.consumed = 2;
            res.changed = 1;
            return res;
        }
        if (strip_shell_empty_q && sd_is_alpha(nx) && has_last && (last_byte == '{' || last_byte == ',' || sd_is_alpha(last_byte))) {
            cnt->hex_uni_esc++;
            res.consumed = 1;
            res.changed = 1;
            return res;
        }
        if (strip_esc_el_braces && (nx == '{' || nx == '}')) {
            cnt->hex_uni_esc++;
            res.consumed = 2;
            res.emit_len = 1;
            res.emit[0] = nx;
            res.changed = 1;
            return res;
        }
        if (tag_open_age >= 0 && tag_open_age <= 24 && (sd_is_alpha(nx) || nx == '>')) {
            cnt->hex_uni_esc++;
            res.consumed = 1;
            res.changed = 1;
            return res;
        }
        if (pass == 0 && (nx == '"' || nx == '/')) {
            res.consumed = 2;
            res.emit_len = 1;
            res.emit[0] = nx;
            res.changed = 1;
            return res;
        }
        if (n >= 3) {
            if (n >= 4 && (nx == 'x' || nx == 'X')) {
                int hi = sd_unhex(src[2]), lo = sd_unhex(src[3]);
                if (hi >= 0 && lo >= 0) {
                    cnt->hex_uni_esc++;
                    res.consumed = 4;
                    res.emit_len = 1;
                    res.emit[0] = sd_lower((uint8_t)((hi << 4) | lo));
                    res.changed = 1;
                    return res;
                }
            }
            if (n >= 6 && (nx == 'u' || nx == 'U')) {
                int h1 = sd_unhex(src[2]), h2 = sd_unhex(src[3]), h3 = sd_unhex(src[4]), h4 = sd_unhex(src[5]);
                if (h1 == 0 && h2 == 0 && h3 >= 0 && h4 >= 0) {
                    cnt->hex_uni_esc++;
                    cnt->json_ascii_escapes += nx == 'u' && h3 >= 2 && ((h3 << 4) | h4) < 127;
                    res.consumed = 6;
                    res.emit_len = 1;
                    res.emit[0] = sd_lower((uint8_t)((h3 << 4) | h4));
                    res.changed = 1;
                    return res;
                }
            }
            if (n >= 4 && nx == '1' && src[2] >= '0' && src[2] <= '7' && src[3] >= '0' && src[3] <= '7') {
                int val = 64 + (int)(src[2] - '0') * 8 + (int)(src[3] - '0');
                if (val >= 64 && val < 127) {
                    cnt->hex_uni_esc++;
                    res.consumed = 4;
                    res.emit_len = 1;
                    res.emit[0] = sd_lower((uint8_t)val);
                    res.changed = 1;
                    return res;
                }
            }
            if (nx == '7' && (src[2] == '4' || src[2] == '5' || src[2] == '6')) {
                cnt->hex_uni_esc++;
                res.consumed = 3;
                res.emit_len = 1;
                res.emit[0] = (uint8_t)(56 + (int)(src[2] - '0'));
                res.changed = 1;
                return res;
            }
        }
    }
    // 3. HTML entities
    if (b == '&' && n >= 4) {
        uint8_t dec = 0;
        int32_t adv = sd_decode_html_entity(src, n, &dec);
        if (adv > 0) {
            cnt->html_ent_count++;
            cnt->html_numeric_ascii += src[1] == '#' && src[adv - 1] == ';' && dec >= 32 && dec < 127;
            if (dec < 0x20 && has_last && sd_is_alpha(last_byte)) {
                res.consumed = adv;
                res.changed = 1;
                return res;
            }
            res.consumed = adv;
            res.emit_len = 1;
            res.emit[0] = sd_lower(dec);
            res.changed = 1;
            return res;
        }
    }
    // 4. Log4j/EL single-char lookup
    if (b == '$' && n >= 5 && src[1] == '{') {
        uint8_t ch = 0;
        int32_t adv = sd_unroll_lookup_char(src, n, &ch);
        if (adv > 0) {
            cnt->hex_uni_esc++;
            res.consumed = adv;
            res.emit_len = 1;
            res.emit[0] = sd_lower(ch);
            res.changed = 1;
            return res;
        }
    }
    // 5. SQL inline comments
    if (b == '/' && n >= 4 && src[1] == '*') {
        if (src[2] == '!' && src[3] != '\n' && src[3] != '\r' && src[3] != ' ' && src[3] != '*') {
            cnt->comment_hits += 2;
            int32_t j = 3;
            while (j < n && src[j] >= '0' && src[j] <= '9') j++;
            res.consumed = j;
            res.emit_len = 1;
            res.emit[0] = ' ';
            res.changed = 1;
            return res;
        }
        int32_t end = -1;
        int32_t limit = (n > 1026) ? 1026 : n;
        int has_nl = 0;
        for (int32_t j = 2; j + 1 < limit; j++) {
            if (src[j] == '\n') {
                has_nl = 1;
                break;
            }
            if (src[j] == '*' && src[j + 1] == '/') {
                end = j + 2;
                break;
            }
        }
        if (end > 0 && !has_nl) {
            cnt->comment_hits++;
            res.consumed = end;
            res.emit_len = 1;
            res.emit[0] = ' ';
            res.changed = 1;
            return res;
        }
    }
    if (b == '*' && n >= 2 && src[1] == '/' && cnt->comment_hits > 0) {
        res.consumed = 2;
        res.emit_len = 1;
        res.emit[0] = ' ';
        res.changed = 1;
        return res;
    }

    res.consumed = 1;
    res.emit_len = 1;
    res.emit[0] = sd_lower(b);
    res.changed = 0;
    res.non_url = 0;
    res.orig_upper = (uint8_t)((unsigned)(b - 'A') < 26u);
    return res;
}

/* After a fork the decoder also recognizes continuations that cannot
 * initiate a fork (a comment closer, split scheme or form separator). */
static inline sd_step_res sd_decode_one_step(
    const uint8_t *src, int32_t n,
    const uint8_t *prev_trail, int32_t prev_len,
    int pass,
    uint8_t convert_query_plus,
    uint8_t strip_json_split,
    uint8_t strip_shell_dbl_bs,
    uint8_t strip_shell_empty_q,
    uint8_t strip_esc_el_braces,
    uint8_t in_css_hex_run,
    int32_t tag_open_age,
    sd_counters *cnt
) {
    uint8_t b = src[0];
    uint8_t kind = ragel_sd_lead[b];
    if (RAGEL_SD_LIKELY(!kind || (kind == RAGEL_SD_PLUS && !convert_query_plus))) {
        sd_step_res r = {0};
        r.consumed = r.emit_len = 1;
        r.emit[0] = sd_lower(b);
        r.orig_upper = (uint8_t)((unsigned)(b - 'A') < 26u);
        return r;
    }
    // Keep this fast path identical to direct first-queue emission.
    if (b == '%') {
        uint8_t decoded = ragel_sd_percent_byte(src, n);
        if (decoded) {
            sd_step_res r = {0};
            r.consumed = 3;
            r.emit_len = r.changed = 1;
            r.emit[0] = sd_lower(decoded);
            r.orig_upper = (uint8_t)((unsigned)(decoded - 'A') < 26u);
            if (!pass) cnt->url_enc_bytes += 3;
            return r;
        }
    }
    return sd_decode_special(src, n, prev_trail, prev_len, pass, convert_query_plus,
                             strip_json_split, strip_shell_dbl_bs, strip_shell_empty_q,
                             strip_esc_el_braces, in_css_hex_run, tag_open_age, cnt);
}

// Match decodeStageBuf: only compact a full queue. Moving the next
// capacity drain changes the amount of lookahead visible at EOF. Keep
// consumed history outside the logical queue even when it is empty.
static inline void sd_compact_queue(
    uint8_t *qdata, int32_t *qrf, int32_t *qrt, int32_t *head, int32_t *tail,
    ragel_sd_history *history
) {
    if (!*head) return;
    int32_t rem = *tail - *head;
    if (rem < SD_TRAIL) {
        history->saved = (uint8_t)(SD_TRAIL - rem);
        memcpy(history->data, qdata + *tail - SD_TRAIL, history->saved);
    }
    memmove(qdata, qdata + *head, (size_t)rem);
    memmove(qrf, qrf + *head, (size_t)rem * sizeof(int32_t));
    memmove(qrt, qrt + *head, (size_t)rem * sizeof(int32_t));
    *head = 0;
    *tail = rem;
}

static inline const uint8_t *sd_queue_trail(const uint8_t *data, int32_t tail,
    const ragel_sd_history *history, uint8_t *scratch, int32_t *n) {
    if (tail >= SD_TRAIL) {
        *n = SD_TRAIL;
        return data + tail - SD_TRAIL;
    }
    if (!history->saved) {
        *n = tail;
        return data;
    }
    int32_t need = SD_TRAIL - tail;
    memcpy(scratch, history->data + history->saved - need, (size_t)need);
    memcpy(scratch + need, data, (size_t)tail);
    *n = SD_TRAIL;
    return scratch;
}

static inline void sd_q_push(
    int32_t capacity,
    uint8_t *qdata, int32_t *qrf, int32_t *qrt, int32_t *head, int32_t *tail,
    ragel_sd_history *history, uint8_t b, int32_t rf, int32_t rt
) {
    if (*tail >= capacity) {
        sd_compact_queue(qdata, qrf, qrt, head, tail, history);
        if (*tail >= capacity) return;
    }
    int32_t t = *tail;
    qdata[t] = b;
    qrf[t] = rf;
    qrt[t] = rt;
    *tail = t + 1;
}

/* One read-only bit per Unicode code point, shared across all lanes.
 * Initialized by c99InitOnce before the first native program is published. */
static uint64_t sd_letters[0x110000 / 64];

void ragel_sd_add_letter_range(uint32_t lo, uint32_t hi, uint32_t stride) {
    if (!stride || stride > 0x110000 || hi >= 0x110000) return;
    for (uint32_t r = lo; r <= hi; r += stride)
        sd_letters[r >> 6] |= UINT64_C(1) << (r & 63);
}

// Classification is independent of the UTF-8 decoder and trim state.
// Initialize once alongside the other byte tables.
typedef struct {
    uint8_t digits, alphas, vowels, blanks, spaces, newlines, slashes, high_bytes, overlong_leads, symbols;
} sd_byte_class;

static sd_byte_class sd_classes[256];
static uint64_t sd_counts[256][2];
static uint64_t sd_presence[128][2];

void ragel_sd_init_classes(void) {
    for (unsigned b = 0; b < 256; b++) {
        if (b < 128) sd_presence[b][b >> 6] = UINT64_C(1) << (b & 63u);
        sd_byte_class *c = &sd_classes[b];
        // Fold ASCII for classification only. The five set bits in the
        // vowel mask correspond to a, e, i, o and u. Mask the shift even
        // for nonletters, which can be arbitrary binary input.
        unsigned letter = (b | 32u) - 'a';
        unsigned digit = b - (unsigned)'0' < 10;
        unsigned alpha = letter < 26;
        c->digits = digit;
        c->alphas = alpha;
        c->vowels = alpha & (0x104111u >> (letter & 31));
        c->symbols = ((unsigned)b - 33u < 94) & !(alpha | digit);
        c->blanks = b == ' ';
        c->spaces = sd_is_trim_ws(b);
        c->newlines = b == '\n';
        c->slashes = b == '/';
        c->high_bytes = b >= 0x80;
        c->overlong_leads = (b & 0xfe) == 0xc0;
        sd_counts[b][0] = c->digits | ((uint64_t)c->alphas << 16) |
                          ((uint64_t)c->vowels << 32) | ((uint64_t)c->symbols << 48);
        sd_counts[b][1] = c->blanks | ((uint64_t)c->spaces << 16) |
                          ((uint64_t)c->newlines << 32) | ((uint64_t)c->slashes << 48);
    }
}

static inline void sd_commit_non_ws(ragel_c_sd_state *sd, int32_t idx, int32_t width,
                                    uint8_t first, uint8_t last) {
    if (sd->nt_first_non_ws < 0) {
        sd->nt_first_non_ws = idx;
        sd->nt_first_byte = first;
    } else if ((sd->nt_blanks_seen | sd->nt_nl_seen) != 0) {
        sd->nt_blanks_committed += sd->nt_blanks_seen;
        sd->nt_nl_committed += sd->nt_nl_seen;
        sd->nt_blanks_seen = 0;
        sd->nt_nl_seen = 0;
    }
    sd->nt_last_non_ws = idx + width - 1;
    sd->nt_last_byte = last;
}

static inline void sd_accum_norm_state(ragel_c_sd_state *sd, uint8_t b, int32_t idx) {
    if (sd->content_enabled) {
        if (idx == 0) memset(sd->norm_freq, 0, sizeof(sd->norm_freq));
        sd->norm_freq[b]++;
    }
    sd->norm_byte_mask[b >> 6] |= 1ULL << (b & 63);
    if (sd_is_trim_ws(b)) {
        if (sd->nt_first_non_ws >= 0) {
            if (b == ' ') sd->nt_blanks_seen++;
            else if (b == '\n') sd->nt_nl_seen++;
        }
    } else {
        sd_commit_non_ws(sd, idx, 1, b, b);
    }
    if (b >= 0x80 || sd->dec_utf8_state != 0) {
        if (sd->dec_utf8_state != 12) {
            uint32_t r = sd->dec_utf8_state ? (sd->dec_rune << 6) | (b & 63u) :
                         b & (31u >> ((b >= 0xe0) + (b >= 0xf0)));
            sd->dec_rune = r;
            sd->dec_utf8_state = sd_utf8_trans[sd->dec_utf8_state + sd_utf8_class[b]];
            if (!sd->dec_utf8_state && r < 0x110000 &&
                (sd_letters[r >> 6] & (UINT64_C(1) << (r & 63))))
                sd->norm_letter_bytes += 2 + (r >= 0x800) + (r >= 0x10000);
        }
    }
}

static inline void sd_accum_norm_byte_stats(ragel_c_sd_state *sd, uint8_t b, int32_t idx) {
    sd_accum_norm_state(sd, b, idx);
    const sd_byte_class *c = &sd_classes[b];
    sd->norm_digits += c->digits;
    sd->norm_alphas += c->alphas;
    sd->norm_vowels += c->vowels;
    sd->norm_blanks += c->blanks;
    sd->norm_spaces += c->spaces;
    sd->norm_newlines += c->newlines;
    sd->norm_slashes += c->slashes;
    sd->norm_high_bytes += c->high_bytes;
    sd->norm_overlong_leads += c->overlong_leads;
    sd->norm_symbols += c->symbols;
}

/* Append a bit at v+i and a page count. Reuse storage while keeping
 * prefixes readable across pauses. See norm_offsets.go for the bounds. */
static inline void sd_put_bitmap_endpoint(int32_t *table, int32_t limit, int32_t stride, int32_t i, int32_t v) {
    if (RAGEL_SD_UNLIKELY((uint32_t)v > (uint32_t)limit)) return;
    uint32_t x = (uint32_t)i + (uint32_t)v;
    int32_t page = (int32_t)(x >> 8);
    int32_t start = 1 + 9 * page;
    if (RAGEL_SD_UNLIKELY(i == 0 || table[0] != page)) {
        int32_t prev = i == 0 ? -1 : table[0];
        for (int32_t j = prev + 1; j < page; j++) table[1 + 9 * j] = i;
        memset(table + start + 1, 0, 8 * sizeof(int32_t));
        table[0] = page;
    }
    table[start] = i + 1;
    int32_t *word = table + start + 1 + ((x >> 5) & 7);
    *word = (int32_t)((uint32_t)*word | (1u << (x & 31)));
    if (!(i & 63)) table[stride - 1 - (i >> 6)] = page;
}

/* Compact monotone endpoints. The layout and bounded spill proof are in
 * norm_offsets.go. Shift unsigned words so both backends agree on all CPUs. */
static inline void sd_put_endpoint(int32_t *table, int32_t limit, int32_t stride, int32_t i, int32_t v) {
    /* Above the dense limit only a bitmap can have this stride. */
    if (stride < limit / 4) {
        sd_put_bitmap_endpoint(table, limit, stride, i, v);
        return;
    }
    int32_t *block = table + 5 * (i >> 4);
    int32_t j = i & 15;
    if (j == 0) block[0] = v;
    int32_t base = block[0];
    if (RAGEL_SD_UNLIKELY(base < 0)) {
        table[(~base) + j] = v;
        return;
    }
    uint32_t delta = (uint32_t)v - (uint32_t)base;
    if (RAGEL_SD_UNLIKELY(delta >= 256)) {
        /* Every endpoint is derived from consumed raw bytes, never a
         * decoded length. Bound the bucket address before writing to Go. */
        if (v < 256 || v > limit) return;
        int32_t spill = 5 * (((limit - 1) >> 4) + 1) + 16 * ((v >> 8) - 1);
        for (int32_t k = 0; k < j; ++k) {
            uint32_t word = (uint32_t)block[1 + (k >> 2)];
            table[spill + k] = base + (int32_t)((word >> (8 * (k & 3))) & 255u);
        }
        block[0] = ~spill;
        table[spill + j] = v;
        return;
    }
    int32_t *word = block + 1 + (j >> 2);
    if (!(j & 3)) *word = (int32_t)delta;
    else *word = (int32_t)((uint32_t)*word | (delta << (8 * (j & 3))));
}

// Endpoints are nondecreasing. When a complete group fits the byte
// delta format, the final delta proves all 16 fit without spilling.
static inline void sd_endpoint_group(int32_t *dst, const int32_t *src) {
    dst[0] = src[0];
    uint8_t delta[16];
    for (int j = 0; j < 16; ++j)
        delta[j] = (uint8_t)(src[j] - src[0]);
    for (int j = 0; j < 4; ++j) {
        const uint8_t *v = delta + 4 * j;
        dst[1 + j] = (int32_t)(v[0] | (v[1] << 8) | (v[2] << 16) | ((uint32_t)v[3] << 24));
    }
}

// Called only for compact storage. Keep the scalar path for bitmap
// pages, partial groups and both halves of a potential spill.
static inline void sd_put_ranges(int32_t *from, int32_t *to, int32_t limit, int32_t stride,
                                 int32_t start, int32_t n, const int32_t *rf, const int32_t *rt) {
    int32_t i = 0;
    while (i < n) {
        int32_t pos = start + i;
        if (!(pos & 15) && n - i >= 16 && stride >= limit / 4 &&
            (uint32_t)rf[i + 15] - (uint32_t)rf[i] < 256 &&
            (uint32_t)rt[i + 15] - (uint32_t)rt[i] < 256) {
            int32_t block = 5 * (pos >> 4);
            sd_endpoint_group(from + block, rf + i);
            sd_endpoint_group(to + block, rt + i);
            i += 16;
        } else {
            sd_put_endpoint(from, limit, stride, pos, rf[i]);
            sd_put_endpoint(to, limit, stride, pos, rt[i]);
            i++;
        }
    }
}

static inline void sd_push_norm_byte(
    ragel_c_sd_state *sd, uint8_t b, int32_t rf, int32_t rt,
    uint8_t *norm_buf, int32_t *norm_raw_from, int32_t *norm_raw_to
) {
    if (sd->norm_out >= sd->norm_cap) return;
    int32_t idx = sd->norm_out;
    norm_buf[idx] = b;
    if (RAGEL_SD_UNLIKELY(sd->norm_stride != sd->norm_cap)) {
        sd_put_endpoint(norm_raw_from, sd->norm_cap, sd->norm_stride, idx, rf);
        sd_put_endpoint(norm_raw_to, sd->norm_cap, sd->norm_stride, idx, rt);
    } else {
        norm_raw_from[idx] = rf;
        norm_raw_to[idx] = rt;
    }
    sd_accum_norm_byte_stats(sd, b, idx);
    sd->norm_out = idx + 1;
}

static inline sd_counters sd_load_counters(const ragel_c_sd_state *sd) {
    sd_counters c;
    c.url_enc_bytes = sd->url_enc_bytes;
    c.html_ent_count = sd->html_ent_count;
    c.hex_uni_esc = sd->hex_uni_esc;
    c.json_ascii_escapes = sd->json_ascii_escapes;
    c.html_numeric_ascii = sd->html_numeric_ascii;
    c.evasion_unicode_hits = sd->evasion_unicode_hits;
    c.bidi_mark_hits = sd->bidi_mark_hits;
    c.latin_fold_hits = sd->latin_fold_hits;
    c.latin_infix_hits = sd->latin_infix_hits;
    c.comment_hits = sd->comment_hits;
    c.null_bytes = sd->null_bytes;
    return c;
}

static inline void sd_store_counters(ragel_c_sd_state *sd, const sd_counters *c) {
    sd->url_enc_bytes = c->url_enc_bytes;
    sd->html_ent_count = c->html_ent_count;
    sd->hex_uni_esc = c->hex_uni_esc;
    sd->json_ascii_escapes = c->json_ascii_escapes;
    sd->html_numeric_ascii = c->html_numeric_ascii;
    sd->evasion_unicode_hits = c->evasion_unicode_hits;
    sd->bidi_mark_hits = c->bidi_mark_hits;
    sd->latin_fold_hits = c->latin_fold_hits;
    sd->latin_infix_hits = c->latin_infix_hits;
    sd->comment_hits = c->comment_hits;
    sd->null_bytes = c->null_bytes;
}

// No decoded-layer '+' conversion. Other leads below need an
// adjacent byte from the same queue to be anything but a literal.
// The fork prefix, literal writer and each substitution already fold
// ASCII letters before enqueueing them. A literal on either queue can
// therefore be copied unchanged. New substitutions still fold their own
// output, and advancing a literal still updates the current tag age.
static int sd_queued_lead(const uint8_t *data, int32_t h, int32_t tail) {
    uint8_t b = data[h];
    // Both queues keep the full lookahead (or have reached EOF).
    // Check all required continuation bytes on this layer only.
    if (b >= 128) return !sd_has_utf8_evasion_at(data + h, 0, tail - h);
    uint8_t next = h + 1 < tail ? data[h + 1] : 0;
    switch (b) {
        case '+': return 1;
        case '\r': case '\n': case '\t': {
            // Only a split URI scheme can consume this whitespace.
            int32_t available = tail - h;
            if (available > SD_SCHEME_LOOKAHEAD) available = SD_SCHEME_LOOKAHEAD;
            return !memchr(data + h, ':', (size_t)available);
        }
        case '/': return next != '*';
        case '*': return next != '/';
        case '\'': case '"': return b != next;
        case '$': return next != '{';
        case '<':
            return (unsigned)((next | 32) - 'x') > 2 || tail - h < 3 || data[h + 2] != '>';
        case '0': case '%': case '&':
            // These three leads depend only on this queue's suffix.
            // Recheck the emitted byte on the next layer with its new neighbors.
            return !sd_has_escape_trigger_at(data + h, 0, tail - h);
        case '\\':
            // Only the raw pass unescapes a backslash before a slash or quote.
            // A later layer can still join a split JSON token.
            return next == '/' || (next == '"' && (tail - h < 6 || data[h + 2] != ','));
        default: return 0;
    }
}

static inline RAGEL_FORCEINLINE int sd_queued_literal(const uint8_t *data, int32_t h, int32_t tail) {
    uint8_t b = data[h];
    if (!ragel_sd_lead[b]) return 1;
    return sd_queued_lead(data, h, tail);
}

#if RAGEL_RAW_WIDTH == 16
// One byte of lookahead is available after this block.
static inline int sd_literal_prefix16(const uint8_t *data, int32_t n, int ascii_only) {
    // Below 64, encode an unconditional stop in the high bit or
    // require the next byte after OR with 32. The latter can only
    // add false positives (e.g. control bytes folding to symbols).
    // Keep '<' for tag age even if no substitution follows. Above
    // 63 also check backslashes and possible UTF-8 substitutions.
    static const uint8_t lead[64] = {
        [0] = 128, ['%'] = 128, ['&'] = 128, ['<'] = 128,
        ['\t'] = 128, ['\n'] = 128, ['\r'] = 128,
        ['/'] = '*', ['*'] = '/', ['0'] = 'x', ['$'] = '{',
        ['\''] = '\'', ['"'] = '"'
    };
    uint8x16x4_t leads = {{vld1q_u8(lead), vld1q_u8(lead + 16),
                          vld1q_u8(lead + 32), vld1q_u8(lead + 48)}};
    uint8x16_t x = vld1q_u8(data);
    uint8x16_t y = vld1q_u8(data + 1);
    uint8x16_t need = vqtbl4q_u8(leads, x);
    uint8x16_t hit = vceqq_u8(need, vorrq_u8(y, vdupq_n_u8(32)));
    hit = vorrq_u8(hit, vceqq_u8(x, vdupq_n_u8('\\')));
    if (!ascii_only) {
        // Byte copies retain each source span. Only the final histogram
        // path requires ASCII. Index the same lead table as the decoder:
        // XOR maps 0xc0..0xff to 0..63 and all other bytes out of range.
        // Ordinary 0xe5 sequences are common and only 0xe5 0x98 can
        // start a substitution. Let that pair go to the scalar decoder.
        const uint8_t *lead_hi = ragel_sd_lead + 192;
        uint8x16x4_t table = {{vld1q_u8(lead_hi), vld1q_u8(lead_hi + 16),
                              vld1q_u8(lead_hi + 32), vld1q_u8(lead_hi + 48)}};
        uint8x16_t special = vqtbl4q_u8(table, veorq_u8(x, vdupq_n_u8(192)));
        uint8x16_t plain = vbicq_u8(vceqq_u8(x, vdupq_n_u8(0xe5)), vceqq_u8(y, vdupq_n_u8(0x98)));
        x = vbicq_u8(vcgtq_u8(special, vdupq_n_u8(0)), plain);
    }
    hit = vorrq_u8(hit, vorrq_u8(x, need));
    // Keep one nibble per byte in input order (little-endian NEON).
    // A set lane is only a candidate. Resolve it against this queue's
    // actual suffix, which may extend well beyond the vector.
    uint8x16_t stops = vcltq_s8(vreinterpretq_s8_u8(hit), vdupq_n_s8(0));
    uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(
        vshrn_n_u16(vreinterpretq_u16_u8(stops), 4)), 0);
    while (mask) {
        unsigned i = (unsigned)__builtin_ctzll(mask) >> 2;
        // Leave tag changes, percent escapes and non-ASCII histogram
        // updates to their own handlers. A later layer checks its own
        // neighbors; a literal here need not be a literal there.
        uint8_t b = data[i];
        if (b == '<' || b == '%' || (ascii_only && b >= 128) ||
            !sd_queued_lead(data, (int32_t)i, n)) return (int)i;
        mask &= ~(UINT64_C(15) << (4 * i));
    }
    return 16;
}
#endif

// Each 16-bit lane accumulates at most UINT16_MAX bytes. A queued
// literal run can start after an earlier prefix, so add to existing sums.
static inline void sd_add_counts(ragel_c_sd_state *sd, uint64_t a, uint64_t b) {
    sd->norm_digits += (uint16_t)a;
    sd->norm_alphas += (uint16_t)(a >> 16);
    sd->norm_vowels += (uint16_t)(a >> 32);
    sd->norm_symbols += (uint16_t)(a >> 48);
    sd->norm_blanks += (uint16_t)b;
    sd->norm_spaces += (uint16_t)(b >> 16);
    sd->norm_newlines += (uint16_t)(b >> 32);
    sd->norm_slashes += (uint16_t)(b >> 48);
}

// A complete pair can extend a valid stream or an absorbing reject state.
// In the latter case only the byte masks and trim bounds advance here.
static inline void sd_commit_utf8_pair(ragel_c_sd_state *sd, int32_t idx, uint8_t v, uint8_t x) {
    if (!sd->dec_utf8_state) {
        uint32_t r = ((v & 31u) << 6) | (x & 63u);
        sd->dec_rune = r;
        sd->norm_letter_bytes += 2 * ((sd_letters[r >> 6] >> (r & 63)) & 1);
    }
    sd->norm_byte_mask[3] |= UINT64_C(1) << (v & 63);
    sd->norm_byte_mask[2] |= UINT64_C(1) << (x & 63);
    sd_commit_non_ws(sd, idx, 2, v, x);
}

static inline void sd_commit_utf8_triple(ragel_c_sd_state *sd, int32_t idx, uint8_t v, uint8_t x, uint8_t y) {
    uint32_t r = ((v & 15u) << 12) | ((x & 63u) << 6) | (y & 63u);
    sd->dec_rune = r;
    sd->norm_letter_bytes += 3 * ((sd_letters[r >> 6] >> (r & 63)) & 1);
    sd_commit_non_ws(sd, idx, 3, v, y);
    sd->norm_byte_mask[3] |= UINT64_C(1) << (v & 63);
    sd->norm_byte_mask[2] |= (UINT64_C(1) << (x & 63)) | (UINT64_C(1) << (y & 63));
}

typedef struct {
    uint64_t lo, hi, counts0, counts1;
} sd_ascii_run;

// The caller proves a complete, ordinary ASCII group. Keep the two
// packed count vectors in the same lanes as sd_add_counts.
static inline RAGEL_FORCEINLINE void sd_copy_ascii(sd_ascii_run *r, const uint8_t *p,
                                                   uint8_t *dst, unsigned len) {
    memcpy(dst, p, len);
    for (unsigned k = 0; k < len; ++k) {
        unsigned c = p[k];
        r->lo |= sd_presence[c][0];
        r->hi |= sd_presence[c][1];
        r->counts0 += sd_counts[c][0];
        r->counts1 += sd_counts[c][1];
    }
}

// A closed ASCII group cannot change an accepting or rejected UTF-8
// state. Both tests exclude '<', so the byte mask and length suffice
// to advance an open tag, including a closer in the middle of a group.
// End each run on a non-space. This makes the interior blank counts
// final even when the next byte starts a substitution.
static inline int32_t sd_emit_ascii(ragel_c_sd_state *sd, ragel_sd_buffers q,
                                    int32_t pos, int32_t end, uint8_t *dst, int32_t start,
                                    uint64_t *a, uint64_t *b, int32_t *age) {
    int32_t j = pos;
    sd_ascii_run r = {0};
#if RAGEL_RAW_WIDTH == 16
    while (end - j >= 16 && sd->q2_tail - j >= 17 &&
           !sd_is_trim_ws(q.q2_data[j + 15])) {
        const uint8_t *src = q.q2_data + j;
        int take = sd_literal_prefix16(src, sd->q2_tail - j, 1);
        if (take < 16) {
            if (take && !sd_is_trim_ws(src[take - 1])) {
                sd_copy_ascii(&r, src, dst + (j - pos), (unsigned)take);
                j += take;
                end = j; // Do not probe across the known stop below.
            }
            break;
        }
        sd_copy_ascii(&r, src, dst + (j - pos), 16);
        j += 16;
    }
#endif
    // Recover short runs after a special character or between vectors.
    while (end - j >= 4) {
        const uint8_t *p = q.q2_data + j;
        unsigned stop = 0;
        for (int k = 0; k < 4; ++k) stop |= (p[k] >> 7) | ragel_sd_lead[p[k]];
        if (stop || sd_is_trim_ws(p[3])) break;
        sd_copy_ascii(&r, p, dst + (j - pos), 4);
        j += 4;
    }
    if (j > pos) {
        if (*age >= 0) {
            const uint64_t close = (UINT64_C(1) << ' ') | (UINT64_C(1) << '>') | (UINT64_C(1) << '\n');
            *age = (r.lo & close) ? -1 : *age + (j - pos);
        }
        sd->norm_byte_mask[0] |= r.lo;
        sd->norm_byte_mask[1] |= r.hi;
        sd_commit_non_ws(sd, start, j - pos, q.q2_data[pos], q.q2_data[j - 1]);
        sd->nt_blanks_committed += (uint16_t)r.counts1;
        sd->nt_nl_committed += (uint16_t)(r.counts1 >> 32);
        *a += r.counts0;
        *b += r.counts1;
    }
    return j;
}

// A literal cannot inspect a pending escape beyond this run. Keep the
// exact UTF-8, trimming, content and tag states for the next substitution.
// Its decoder still sees the original lookahead and committed history.
static inline void sd_emit_literals(ragel_c_sd_state *sd, ragel_sd_buffers q, int32_t end,
                                    uint8_t *buf, int32_t *from, int32_t *to) {
    int32_t start = sd->norm_out, h = sd->q2_head, j = h;
    int32_t age = sd->s2_tag_age;
    uint64_t a = 0, b = 0;
    uint32_t high = 0, overlong = 0;
    if (end - h > UINT16_MAX) end = h + UINT16_MAX;
    if (end - h > sd->norm_cap - start) end = h + (sd->norm_cap - start);
    // The caller checked the first literal. Test the next lead on
    // this layer after every committed group or scalar.
    do {
        uint8_t v = q.q2_data[j];
        // The queue already proved this lead is literal. A complete
        // pair is one non-space scalar. The absorbing reject state keeps
        // its old rune and never contributes another letter.
        if (v >= 0xc2 && v < 0xe0 && end - j >= 2 && !sd->content_enabled &&
            (sd->dec_utf8_state == 0 || sd->dec_utf8_state == 12)) {
            uint8_t x = q.q2_data[j + 1];
            if ((x & 192) == 128) {
                sd_commit_utf8_pair(sd, start + (j - h), v, x);
                if (age >= 0) age += 2;
                memcpy(buf + start + (j - h), q.q2_data + j, 2);
                high += 2;
                j += 2;
                continue;
            }
        }
        // From a UTF-8 boundary, E1..EF (except ED) and two
        // continuations are one scalar. Leave overlong and surrogate
        // checks to the DFA. Continuations cannot trigger decoding.
        // All three bytes are non-space with zero ASCII counts.
        if (v >= 0xe1 && v < 0xf0 && v != 0xed && end - j >= 3 &&
            !sd->content_enabled && !sd->dec_utf8_state) {
            int32_t first = j;
            do {
                uint8_t x = q.q2_data[j + 1], y = q.q2_data[j + 2];
                if ((x & 192) != 128 || (y & 192) != 128) break;
                sd_commit_utf8_triple(sd, start + (j - h), v, x, y);
                if (age >= 0) age += 3;
                memcpy(buf + start + (j - h), q.q2_data + j, 3);
                high += 3;
                j += 3;
            } while (end - j >= 3 && (v = q.q2_data[j]) >= 0xe1 &&
                     v < 0xf0 && v != 0xed && sd_queued_literal(q.q2_data, j, sd->q2_tail));
            if (j != first) continue;
        }
        if (v < 128 && end - j >= 4 && !sd->content_enabled &&
            (sd->dec_utf8_state == 0 || sd->dec_utf8_state == 12) &&
            (sd->nt_first_non_ws >= 0 || !sd_is_trim_ws(v))) {
            int32_t idx = start + (j - h);
            int32_t next = sd_emit_ascii(sd, q, j, end, buf + idx, idx, &a, &b, &age);
            if (next > j) {
                j = next;
                continue;
            }
        }
        age = sd_update_tag_age(age, v);
        buf[start + (j - h)] = v;
        sd_accum_norm_state(sd, v, start + (j - h));
        a += sd_counts[v][0];
        b += sd_counts[v][1];
        high += v >= 128;
        overlong += (v & 0xfe) == 0xc0;
        ++j;
    } while (j < end && sd_queued_literal(q.q2_data, j, sd->q2_tail));
    sd_add_counts(sd, a, b);
    sd->norm_high_bytes += high;
    sd->norm_overlong_leads += overlong;
    if (sd->norm_stride == sd->norm_cap) {
        memcpy(from + start, q.q2_rf + h, (size_t)(j - h) * sizeof(*from));
        memcpy(to + start, q.q2_rt + h, (size_t)(j - h) * sizeof(*to));
    } else {
        sd_put_ranges(from, to, sd->norm_cap, sd->norm_stride, start, j - h, q.q2_rf + h, q.q2_rt + h);
    }
    sd->q2_head = j;
    sd->s2_tag_age = age;
    sd->s2_css_hex_run = 0;
    sd->norm_out = start + (j - h);
}

static void sd_drain_q2(
    ragel_c_sd_state *sd, int at_eof,
    uint8_t *norm_buf, int32_t *norm_raw_from, int32_t *norm_raw_to
) {
    ragel_sd_buffers q = ragel_sd_views(sd, norm_buf, norm_raw_to);
    int32_t min_keep = at_eof ? 0 : RAGEL_SD_LOOKAHEAD;
    if (!sd->s2_flags_checked && sd->q2_tail - sd->q2_head > min_keep) {
        sd->s2_flags_checked = 1;
        uint8_t js, dbs, eq, el;
        sd_compute_short_strip_flags(q.q2_data + sd->q2_head, sd->q2_tail - sd->q2_head, &js, &dbs, &eq, &el);
        sd->s2_strip_json_split = sd->s1_strip_json_split || js;
        sd->s2_strip_shell_dbl_bs = sd->s1_strip_shell_dbl_bs || dbs;
        sd->s2_strip_shell_empty_q = sd->s1_strip_shell_empty_q || eq;
        sd->s2_strip_esc_el_braces = sd->s1_strip_esc_el_braces || el;
    }
    sd_counters cnt = sd_load_counters(sd);
    while (sd->q2_tail - sd->q2_head > min_keep) {
        int32_t h = sd->q2_head;
        uint8_t b = q.q2_data[h];
        if (sd_queued_literal(q.q2_data, h, sd->q2_tail)) {
            if (sd->q2_tail - min_keep - h >= 16 && sd->norm_cap - sd->norm_out >= 16) {
                sd_emit_literals(sd, q, sd->q2_tail - min_keep, norm_buf, norm_raw_from, norm_raw_to);
                continue;
            }
            sd->q2_head++;
            sd->s2_css_hex_run = 0;
            sd->s2_tag_age = sd_update_tag_age(sd->s2_tag_age, b);
            sd_push_norm_byte(sd, b, q.q2_rf[h], q.q2_rt[h], norm_buf, norm_raw_from, norm_raw_to);
            continue;
        }
        // Every step emits at most as many bytes as it consumes. The
        // normalized buffer covers dec_limit and never slides, so its
        // committed suffix is also the exact history across queue drains.
        int32_t trail_len = sd->norm_out < SD_TRAIL ? sd->norm_out : SD_TRAIL;
        sd_step_res res = sd_decode_one_step(
            q.q2_data + h, sd->q2_tail - h,
            norm_buf + (sd->norm_out - trail_len), trail_len,
            2, 0,
            sd->s2_strip_json_split, sd->s2_strip_shell_dbl_bs,
            sd->s2_strip_shell_empty_q, sd->s2_strip_esc_el_braces,
            sd->s2_css_hex_run, sd->s2_tag_age, &cnt
        );
        if (res.consumed <= 0) res.consumed = 1;
        if (h + res.consumed > sd->q2_tail) res.consumed = sd->q2_tail - h;
        int32_t rf = q.q2_rf[h];
        int32_t rt = q.q2_rt[h + res.consumed - 1];
        sd->q2_head += res.consumed;
        sd->s2_css_hex_run = res.in_css_hex;
        if (res.changed) {
            sd->q3_changed = 1;
            if (sd->s2_tag_age >= 0) sd->s2_tag_age += res.emit_len;
        } else if (res.emit_len == 1) {
            sd->s2_tag_age = sd_update_tag_age(sd->s2_tag_age, res.emit[0]);
        }
        for (int32_t e = 0; e < res.emit_len; e++) {
            uint8_t eb = res.emit[e];
            sd_push_norm_byte(sd, eb, rf, rt, norm_buf, norm_raw_from, norm_raw_to);
        }
    }
    sd_store_counters(sd, &cnt);
}

/* Finish a stable queue directly, preserving the source range of every
 * output byte. This path is used only before any decoded bytes are released. */
static inline void sd_finish_stable(
    ragel_c_sd_state *sd, const uint8_t *data, const int32_t *rf, const int32_t *rt,
    int32_t *head, int32_t tail, uint8_t *buf, int32_t *from, int32_t *to
) {
    int32_t n = tail - *head;
    if (n > sd->norm_cap) n = sd->norm_cap;
    if (n <= 0) return;
    memcpy(buf, data + *head, (size_t)n);
    if (RAGEL_SD_UNLIKELY(sd->norm_stride != sd->norm_cap)) {
        for (int32_t i = 0; i < n; ++i) {
            sd_put_endpoint(from, sd->norm_cap, sd->norm_stride, i, rf[*head + i]);
            sd_put_endpoint(to, sd->norm_cap, sd->norm_stride, i, rt[*head + i]);
        }
    } else {
        memcpy(from, rf + *head, (size_t)n * sizeof(int32_t));
        memcpy(to, rt + *head, (size_t)n * sizeof(int32_t));
    }
    // Fold a bounded ASCII prefix using two groups of four counters.
    // Continue from the first non-ASCII byte with the original UTF-8 state.
    int32_t i = 0;
    if (!sd->content_enabled && n <= UINT16_MAX) {
        uint64_t a = 0, b = 0, lo = 0, hi = 0, first = 0, last = 0;
        int32_t begin = -1, end = -1;
        // Once a non-space has been seen, only the last column of
        // each committed group can affect the trailing counters.
        if (!sd_is_trim_ws(buf[0]) && buf[0] < 128) {
            while (n - i >= 4) {
                unsigned w = buf[i], x = buf[i+1], y = buf[i+2], z = buf[i+3];
                if (((w | x | y | z) & 128) || sd_is_trim_ws(z)) break;
                lo |= sd_presence[w][0] | sd_presence[x][0] | sd_presence[y][0] | sd_presence[z][0];
                hi |= sd_presence[w][1] | sd_presence[x][1] | sd_presence[y][1] | sd_presence[z][1];
                a += sd_counts[w][0] + sd_counts[x][0] + sd_counts[y][0] + sd_counts[z][0];
                b += sd_counts[w][1] + sd_counts[x][1] + sd_counts[y][1] + sd_counts[z][1];
                i += 4;
            }
            if (i) {
                begin = 0;
                end = i - 1;
                last = b;
            }
        }
        for (; i < n; ++i) {
            unsigned c = buf[i];
            if (c >= 128) break;
            uint64_t f = sd_counts[c][1];
            a += sd_counts[c][0];
            b += f;
            lo |= sd_presence[c][0];
            hi |= sd_presence[c][1];
            if (!(f & (1u << 16))) {
                if (begin < 0) {
                    begin = i;
                    first = b;
                }
                end = i;
                last = b;
            }
        }
        sd->norm_byte_mask[0] = lo;
        sd->norm_byte_mask[1] = hi;
        sd_add_counts(sd, a, b);
        if (begin >= 0) {
            sd->nt_first_non_ws = begin;
            sd->nt_last_non_ws = end;
            sd->nt_first_byte = buf[begin];
            sd->nt_last_byte = buf[end];
            sd->nt_blanks_committed = (uint16_t)(last - first);
            sd->nt_nl_committed = (uint16_t)((last - first) >> 32);
            sd->nt_blanks_seen = (uint16_t)(b - last);
            sd->nt_nl_seen = (uint16_t)((b - last) >> 32);
        }
    }
    // This queue is final. Commit only complete, unambiguous runes.
    // Preserve the byte path for content histograms and partial or invalid UTF-8.
    while (i < n) {
        uint8_t v = buf[i];
        if (v >= 0xc2 && v < 0xf0 && !sd->content_enabled && !sd->dec_utf8_state) {
            if (v < 0xe0 && n - i >= 2 && (buf[i + 1] & 192) == 128) {
                sd_commit_utf8_pair(sd, i, v, buf[i + 1]);
                sd->norm_high_bytes += 2;
                i += 2;
                continue;
            }
            if (v >= 0xe1 && v != 0xed && n - i >= 3 &&
                (buf[i + 1] & 192) == 128 && (buf[i + 2] & 192) == 128) {
                sd_commit_utf8_triple(sd, i, v, buf[i + 1], buf[i + 2]);
                sd->norm_high_bytes += 3;
                i += 3;
                continue;
            }
        }
        sd_accum_norm_byte_stats(sd, v, i);
        ++i;
    }
    sd->norm_out = n;
    *head += n;
}

static inline void sd_forward_plain(ragel_c_sd_state *sd, ragel_sd_buffers q) {
    int32_t src = sd->q1_head++, dst = sd->q2_tail++;
    uint8_t b = q.q1_data[src];
    q.q2_data[dst] = b;
    q.q2_rf[dst] = q.q1_rf[src];
    q.q2_rt[dst] = q.q1_rt[src];
    sd->s1_css_hex_run = 0;
    sd->s1_tag_age = sd_update_tag_age(sd->s1_tag_age, b);
}

/* The first queue already owns folded bytes and exact source spans.
 * At EOF it is also the final view up to the first possible second
 * substitution. A zero, slash or quote alone cannot start one. */
static inline int32_t sd_stable_prefix(const uint8_t *data, int32_t n) {
    int32_t tag = n;
    int32_t i = 0;
#if RAGEL_RAW_WIDTH == 16
    while (n - i >= 17) {
        int take = sd_literal_prefix16(data + i, n - i, 0);
        i += take;
        if (take < 16) break;
    }
#endif
    for (; i < n; ++i) {
        uint8_t b = data[i];
        if (!ragel_sd_lead[b]) continue;
        // A literal '<' affects subsequent backslashes. If a later
        // substitution is possible, replay from the first tag boundary
        // in the normal decoder to keep the exact age and trail.
        if (b == '<' && tag == n) tag = i;
        if (sd_queued_literal(data, i, n)) continue;
        return i < tag ? i : tag;
    }
    return n;
}

// A comment close reads a shared counter. The version following a
// comment opener can also extend past the normal lookahead. Process
// these two events in byte order, including across the two queues.
// Each stage can overrun a drain boundary by at most one emission.
enum { SD_FENCE = 2 * RAGEL_SD_MAX_EMIT, SD_PROBE = RAGEL_SD_DRAIN_BATCH + SD_FENCE };

// Probe bytes that are already present. No decision relies on a
// character that the preceding stage might still change.
static inline int sd_ordered_span(const uint8_t *src) {
    const uint8_t *at = src, *end = src + SD_PROBE;
    while (at < end) {
        const uint8_t *star = memchr(at, '*', (size_t)(end - at));
        if (!star) break;
        if ((star != src && star[-1] == '/') || (star + 1 < end && star[1] == '/')) {
            int pos = (int)(star - src);
            return pos > SD_FENCE ? pos - SD_FENCE : 1;
        }
        at = star + 1;
    }
    return RAGEL_SD_DRAIN_BATCH;
}

static inline uint16_t sd_next_drain(const ragel_c_sd_state *sd, ragel_sd_buffers q) {
    int n1 = sd->q1_tail - sd->q1_head, n2 = sd->q2_tail - sd->q2_head;
    if (2 * SD_PROBE > RAGEL_SD_LOOKAHEAD || n1 < SD_PROBE) return RAGEL_SD_LOOKAHEAD + 1;
    int batch = sd_ordered_span(q.q1_data + sd->q1_head);
    // A shorter second queue cannot reach the lookahead limit
    // during this batch, even with the final emissions.
    if (n2 >= SD_PROBE && batch > 1) {
        int span = sd_ordered_span(q.q2_data + sd->q2_head);
        if (batch > span) batch = span;
    }
    return RAGEL_SD_LOOKAHEAD + batch;
}

// Only for literal blocks proven free of '<'. No byte can reopen a
// closed tag, so the closure tests are independent across the block.
static inline int32_t sd_literal_age(int32_t age, const uint8_t *src, int n) {
    if (age < 0) return age;
    int closed = 0;
    for (int i = 0; i < n; i++) closed |= sd_update_tag_age(0, src[i]) < 0;
    return closed ? -1 : age + n;
}

static void sd_drain_q1(
    ragel_c_sd_state *sd, int at_eof,
    uint8_t *norm_buf, int32_t *norm_raw_from, int32_t *norm_raw_to
) {
    ragel_sd_buffers q = ragel_sd_views(sd, norm_buf, norm_raw_to);
    int32_t prefix = 0;
    if (at_eof && !sd->s1_flags_checked && sd->norm_out == 0 &&
        sd->q1_head == 0 && sd->q2_tail == 0) {
        prefix = sd->q1_may_decode ? sd_stable_prefix(q.q1_data, sd->q1_tail) : sd->q1_tail;
        if (prefix == sd->q1_tail) {
            sd_finish_stable(sd, q.q1_data, q.q1_rf, q.q1_rt, &sd->q1_head,
                             sd->q1_tail, norm_buf, norm_raw_from, norm_raw_to);
            return;
        }
    }
    int32_t min_keep = at_eof ? 0 : RAGEL_SD_LOOKAHEAD;
    if (!sd->s1_flags_checked && sd->q1_tail - sd->q1_head > min_keep) {
        sd->s1_flags_checked = 1;
        uint8_t js, dbs, eq, el;
        sd_compute_short_strip_flags(q.q1_data + sd->q1_head, sd->q1_tail - sd->q1_head, &js, &dbs, &eq, &el);
        sd->s1_strip_json_split = sd->s0_strip_json_split || js;
        sd->s1_strip_shell_dbl_bs = sd->s0_strip_shell_dbl_bs || dbs;
        sd->s1_strip_shell_empty_q = sd->s0_strip_shell_empty_q || eq;
        sd->s1_strip_esc_el_braces = sd->s0_strip_esc_el_braces || el;
    }
    // No '<' occurs in the prefix, so the initial tag age remains -1.
    // Carry the suffix history and both endpoints into the general path.
    if (prefix > 0) {
        memcpy(q.q2_data, q.q1_data, (size_t)prefix);
        memcpy(q.q2_rf, q.q1_rf, (size_t)prefix * sizeof(int32_t));
        memcpy(q.q2_rt, q.q1_rt, (size_t)prefix * sizeof(int32_t));
        sd->q1_head = sd->q2_tail = prefix;
    }
    sd_counters cnt = sd_load_counters(sd);
    while (sd->q1_tail - sd->q1_head > min_keep) {
        int32_t h = sd->q1_head;
        // Ordinary queued bytes cannot begin a substitution or start
        // a tag. Keep the source interval of every byte, including
        // repeated endpoints after a multi-byte emission.
        if (sd->q1_tail - min_keep - h >= 4 &&
            sd->stage_cap - 4 - sd->q2_tail >= 4) {
            const uint8_t *src = q.q1_data + h;
#if RAGEL_RAW_WIDTH == 16
            if (sd->q1_tail - min_keep - h >= 16 && sd->q1_tail - h >= 17 &&
                sd->stage_cap - 4 - sd->q2_tail >= 16) {
                int take = sd_literal_prefix16(src, sd->q1_tail - h, 0);
                if (take == 16) {
                    int32_t dst = sd->q2_tail;
                    vst1q_u8(q.q2_data + dst, vld1q_u8(src));
                    memcpy(q.q2_rf + dst, q.q1_rf + h, 16 * sizeof(int32_t));
                    memcpy(q.q2_rt + dst, q.q1_rt + h, 16 * sizeof(int32_t));
                    sd->s1_tag_age = sd_literal_age(sd->s1_tag_age, src, 16);
                    sd->q1_head = h + 16;
                    sd->q2_tail = dst + 16;
                    sd->s1_css_hex_run = 0;
                    continue;
                }
                // Forward exactly the proven prefix with its source
                // intervals. Resume at the stop without probing it again
                // as the first byte of a new block.
                for (int k = 0; k < take; ++k) sd_forward_plain(sd, q);
                h += take;
            } else
#endif
            if (!(ragel_sd_lead[src[0]] | ragel_sd_lead[src[1]] | ragel_sd_lead[src[2]] | ragel_sd_lead[src[3]])) {
                int32_t dst = sd->q2_tail;
                memcpy(q.q2_data + dst, src, 4);
                memcpy(q.q2_rf + dst, q.q1_rf + h, 4 * sizeof(int32_t));
                memcpy(q.q2_rt + dst, q.q1_rt + h, 4 * sizeof(int32_t));
                sd->s1_tag_age = sd_literal_age(sd->s1_tag_age, src, 4);
                sd->q1_head = h + 4;
                sd->q2_tail = dst + 4;
                sd->s1_css_hex_run = 0;
                continue;
            }
        }
        if (sd_queued_literal(q.q1_data, h, sd->q1_tail) && sd->q2_tail < sd->stage_cap - 4) {
            sd_forward_plain(sd, q);
            continue;
        }
        int32_t trail_len;
        uint8_t scratch[SD_TRAIL];
        const uint8_t *trail = sd_queue_trail(q.q2_data, sd->q2_tail, &sd->q2_history, scratch, &trail_len);
        sd_step_res res = sd_decode_one_step(
            q.q1_data + h, sd->q1_tail - h,
            trail, trail_len,
            1, 0,
            sd->s1_strip_json_split, sd->s1_strip_shell_dbl_bs,
            sd->s1_strip_shell_empty_q, sd->s1_strip_esc_el_braces,
            sd->s1_css_hex_run, sd->s1_tag_age, &cnt
        );
        if (res.consumed <= 0) res.consumed = 1;
        if (h + res.consumed > sd->q1_tail) res.consumed = sd->q1_tail - h;
        int32_t rf = q.q1_rf[h];
        int32_t rt = q.q1_rt[h + res.consumed - 1];
        sd->q1_head += res.consumed;
        sd->s1_css_hex_run = res.in_css_hex;
        if (res.changed) {
            sd->q2_changed = 1;
            if (sd->s1_tag_age >= 0) sd->s1_tag_age += res.emit_len;
        } else if (res.emit_len == 1) {
            sd->s1_tag_age = sd_update_tag_age(sd->s1_tag_age, res.emit[0]);
        }
        for (int32_t e = 0; e < res.emit_len; e++) {
            uint8_t eb = res.emit[e];
            if (sd->q2_tail >= sd->stage_cap - 4) {
                sd_store_counters(sd, &cnt);
                sd_drain_q2(sd, 0, norm_buf, norm_raw_from, norm_raw_to);
                cnt = sd_load_counters(sd);
            }
            sd_q_push(sd->stage_cap, q.q2_data, q.q2_rf, q.q2_rt, &sd->q2_head, &sd->q2_tail, &sd->q2_history, eb, rf, rt);
        }
    }
    sd_store_counters(sd, &cnt);

    if (at_eof && !sd->q2_changed && sd->norm_out == 0) {
        sd_finish_stable(sd, q.q2_data, q.q2_rf, q.q2_rt, &sd->q2_head,
                         sd->q2_tail, norm_buf, norm_raw_from, norm_raw_to);
        return;
    }
    sd_drain_q2(sd, at_eof, norm_buf, norm_raw_from, norm_raw_to);
    if (!at_eof) sd->q1_drain_at = sd_next_drain(sd, q);
}

void ragel_sd_drain_live(
    ragel_c_sd_state *sd,
    uint8_t *norm_buf,
    int32_t *norm_raw_from,
    int32_t *norm_raw_to
) {
    if (sd->forked && !sd->finished && sd->q1_tail - sd->q1_head > RAGEL_SD_LOOKAHEAD) {
        sd_drain_q1(sd, 0, norm_buf, norm_raw_from, norm_raw_to);
    }
}

static void sd_lazy_init_pipeline(ragel_c_sd_state *sd) {
    sd->url_has_upper = 0;
    sd->s0_non_url = 0;
    sd->single_layer_url = 0;
    sd->s0_in_css_hex = 0;
    sd->s0_tag_age = -1;
    sd->s1_css_hex_run = 0;
    sd->s1_tag_age = -1;
    sd->s2_css_hex_run = 0;
    sd->s2_tag_age = -1;
    sd->s1_flags_checked = 0;
    sd->s1_strip_json_split = 0;
    sd->s1_strip_shell_dbl_bs = 0;
    sd->s1_strip_shell_empty_q = 0;
    sd->s1_strip_esc_el_braces = 0;
    sd->s2_flags_checked = 0;
    sd->s2_strip_json_split = 0;
    sd->s2_strip_shell_dbl_bs = 0;
    sd->s2_strip_shell_empty_q = 0;
    sd->s2_strip_esc_el_braces = 0;
    sd->q1_history.saved = sd->q2_history.saved = 0;
    sd->q1_may_decode = 0;
    sd->q1_drain_at = RAGEL_SD_LOOKAHEAD + 1;
    sd->q2_changed = 0;
    sd->q3_changed = 0;
    sd->dec_utf8_state = 0;
    sd->norm_byte_mask[0] = 0;
    sd->norm_byte_mask[1] = 0;
    sd->norm_byte_mask[2] = 0;
    sd->norm_byte_mask[3] = 0;
    sd->norm_digits = 0;
    sd->norm_alphas = 0;
    sd->norm_vowels = 0;
    sd->norm_blanks = 0;
    sd->norm_spaces = 0;
    sd->norm_newlines = 0;
    sd->norm_slashes = 0;
    sd->norm_high_bytes = 0;
    sd->norm_letter_bytes = 0;
    sd->norm_overlong_leads = 0;
    sd->norm_symbols = 0;
    sd->nt_first_non_ws = -1;
    sd->nt_last_non_ws = -1;
    sd->nt_first_byte = 0;
    sd->nt_last_byte = 0;
    sd->nt_blanks_seen = 0;
    sd->nt_blanks_committed = 0;
    sd->nt_nl_seen = 0;
    sd->nt_nl_committed = 0;
    sd->q1_head = 0;
    sd->q1_tail = 0;
    sd->q2_head = 0;
    sd->q2_tail = 0;
}

static int sd_has_pct_hex_in(const uint8_t *src, int32_t len) {
    for (int32_t i = 0; i + 2 < len; i++) {
        if (src[i] == '%' && sd_unhex(src[i + 1]) >= 0 && sd_unhex(src[i + 2]) >= 0) return 1;
    }
    return 0;
}

/* Every complete hex escape changes the stream, including compound
 * forms. A translated plus in the prefix also requires a fork. The
 * real step still handles tag context, counters and raw endpoints. */
static inline int sd_changes_at(
    const ragel_c_sd_state *sd, const uint8_t *raw, int32_t i
) {
    if ((sd->s0_convert_query_plus && sd->seen_plus) ||
        (raw[i] == '%' && sd->dec_limit - i >= 3 && sd_is_hex(raw[i+1]) && sd_is_hex(raw[i+2])))
        return 1;
    uint8_t tmp_trail[10];
    int32_t t_len = 0;
    int32_t start_t = (i > 10) ? (i - 10) : 0;
    for (int32_t k = start_t; k < i; k++) {
        uint8_t ch = sd_lower(raw[k]);
        if (sd->s0_convert_query_plus && ch == '+') ch = ' ';
        tmp_trail[t_len++] = ch;
    }
    int32_t tag_age = -1;
    if (i > 0) {
        int32_t start_tag = (i > 25) ? (i - 25) : 0;
        for (int32_t k = start_tag; k < i; k++) {
            tag_age = sd_update_tag_age(tag_age, sd_lower(raw[k]));
        }
    }
    sd_counters probe_cnt;
    memset(&probe_cnt, 0, sizeof(probe_cnt));
    probe_cnt.comment_hits = sd->comment_hits;
    sd_step_res probe = sd_decode_one_step(
        raw + i, sd->dec_limit - i,
        tmp_trail, t_len,
        0,
        sd->s0_convert_query_plus, sd->s0_strip_json_split,
        sd->s0_strip_shell_dbl_bs, sd->s0_strip_shell_empty_q,
        sd->s0_strip_esc_el_braces,
        0, tag_age, &probe_cnt
    );
    return probe.changed;
}

#if RAGEL_RAW_WIDTH == 16
// Look up all lanes in the same lead table as the scalar decoder.
// XOR places one quarter in [0,64). TBX retains the other lanes.
static inline uint8x16_t sd_leads16(uint8x16_t b) {
    uint8x16_t kinds = vdupq_n_u8(0);
    for (unsigned i = 0; i < 256; i += 64) {
        const uint8_t *t = ragel_sd_lead + i;
        uint8x16x4_t table = {{vld1q_u8(t), vld1q_u8(t + 16), vld1q_u8(t + 32), vld1q_u8(t + 48)}};
        kinds = vqtbx4q_u8(kinds, table, veorq_u8(b, vdupq_n_u8((uint8_t)i)));
    }
    return kinds;
}

// Before the first substitution each output byte owns [k,k+1), even
// when a form plus becomes a space. The caller reserves whole blocks
// only up to the next drain. After compaction the queue offset can
// differ from the raw offset.
static RAGEL_SD_NOINLINE void sd_seed_prefix(
    ragel_c_sd_state *sd, ragel_sd_buffers q, const uint8_t *raw, int32_t start, int32_t n
) {
    const uint8x16_t lanes = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const int32x4_t offsets = {0, 1, 2, 3};
    const uint8x16_t convert = vdupq_n_u8(sd->s0_convert_query_plus ? 255 : 0);
    uint8x16_t upper = vdupq_n_u8(0), plus = upper, leads = upper;
    int32_t age = sd->s0_tag_age;
    for (int32_t k = 0; k < n; k += 16) {
        int32_t dst = sd->q1_tail + k;
        uint8x16_t b = vld1q_u8(raw + start + k);
        uint8x16_t caps = vcltq_u8(vsubq_u8(b, vdupq_n_u8('A')), vdupq_n_u8(26));
        uint8x16_t space = vandq_u8(convert, vceqq_u8(b, vdupq_n_u8('+')));
        upper = vorrq_u8(upper, caps);
        plus = vorrq_u8(plus, space);
        b = vorrq_u8(b, vandq_u8(caps, vdupq_n_u8(32)));
        b = vbslq_u8(space, vdupq_n_u8(' '), b);
        leads = vorrq_u8(leads, sd_leads16(b));
        vst1q_u8(q.q1_data + dst, b);
        for (int j = 0; j < 16; j += 4) {
            int32x4_t ix = vaddq_s32(offsets, vdupq_n_s32(start + k + j));
            vst1q_s32(q.q1_rf + dst + j, ix);
            vst1q_s32(q.q1_rt + dst + j, vaddq_s32(ix, vdupq_n_s32(1)));
        }

        // Only the last opener or closer changes the outgoing tag age.
        uint8x16_t close = vorrq_u8(vceqq_u8(b, vdupq_n_u8('>')), vceqq_u8(b, vdupq_n_u8(' ')));
        close = vorrq_u8(close, vceqq_u8(b, vdupq_n_u8('\n')));
        int open = vmaxvq_u8(vandq_u8(lanes, vceqq_u8(b, vdupq_n_u8('<'))));
        int stop = vmaxvq_u8(vandq_u8(lanes, close));
        if (open > stop) age = 16 - open;
        else if (stop) age = -1;
        else if (age >= 0) age += 16;
    }
    sd->url_has_upper |= (vmaxvq_u8(upper) != 0);
    if (vmaxvq_u8(plus)) sd->used_query_plus = sd->s0_changed = 1;
    // Preserve the bitwise union of lead classes, including previous spans.
    uint64x2_t halves = vreinterpretq_u64_u8(leads);
    uint64_t bits = vgetq_lane_u64(halves, 0) | vgetq_lane_u64(halves, 1);
    bits |= bits >> 32;
    bits |= bits >> 16;
    sd->q1_may_decode |= (uint8_t)(bits | (bits >> 8));
    sd->s0_tag_age = age;
    sd->q1_tail += n;
}
#endif

RAGEL_SD_NOINLINE void ragel_sd_step_raw_byte(
    ragel_c_sd_state *sd,
    const uint8_t *raw,
    int32_t i,
    uint8_t *norm_buf,
    int32_t *norm_raw_from,
    int32_t *norm_raw_to
) {
    ragel_sd_buffers q = ragel_sd_views(sd, norm_buf, norm_raw_to);
    if (i >= sd->dec_limit) return;
    uint8_t b = raw[i];
    if (!sd->forked) {
        if (ragel_sd_lead[b] == RAGEL_SD_FORK &&
            ((sd->json_string && b == '\\' && i + 1 < sd->dec_limit &&
              (raw[i + 1] == '"' || raw[i + 1] == '/')) ||
             sd_has_escape_trigger_at(raw, i, sd->dec_limit))) {
            if (!sd->s0_query_plus_checked) {
                sd->s0_query_plus_checked = 1;
                sd->s0_convert_query_plus = !sd->seen_space &&
                    !memchr(raw + i, ' ', (size_t)(sd->dec_limit - i)) &&
                    sd_has_pct_hex_in(raw + i, sd->dec_limit - i);
            }
            if (!sd->s0_short_flags_checked) {
                sd->s0_short_flags_checked = 1;
                sd_compute_short_strip_flags(
                    raw, sd->dec_limit,
                    &sd->s0_strip_json_split, &sd->s0_strip_shell_dbl_bs,
                    &sd->s0_strip_shell_empty_q, &sd->s0_strip_esc_el_braces
                );
            }
            if (!sd_changes_at(sd, raw, i)) {
                if (b == ' ') sd->seen_space = 1;
                return;
            }
            sd_lazy_init_pipeline(sd);
            sd->forked = 1;
            for (int32_t k = 0; k < i;) {
#if RAGEL_RAW_WIDTH == 16
                // Keep the tail and every drain/compaction on the scalar path.
                int32_t room = sd->stage_cap - 4 - sd->q1_tail;
                if (room > i - k) room = i - k;
                if (room >= 16) {
                    int32_t count = room & ~15;
                    sd_seed_prefix(sd, q, raw, k, count);
                    k += count;
                    continue;
                }
#endif
                uint8_t rk = raw[k];
                sd->url_has_upper |= (uint8_t)((unsigned)(rk - 'A') < 26u);
                uint8_t out_b = sd_lower(rk);
                if (sd->s0_convert_query_plus && rk == '+') {
                    sd->used_query_plus = 1;
                    out_b = ' ';
                    sd->s0_changed = 1;
                }
                if (sd->q1_tail >= sd->stage_cap - 4) {
                    sd_drain_q1(sd, 0, norm_buf, norm_raw_from, norm_raw_to);
                }
                sd_q_push(sd->stage_cap, q.q1_data, q.q1_rf, q.q1_rt, &sd->q1_head, &sd->q1_tail, &sd->q1_history, out_b, k, k + 1);
                sd->q1_may_decode |= ragel_sd_lead[out_b];
                sd->s0_tag_age = sd_update_tag_age(sd->s0_tag_age, out_b);
                ++k;
            }
            sd->s0_next_idx = i;
        } else {
            if (b == ' ') sd->seen_space = 1;
            if (b == '+') sd->seen_plus = 1;
            return;
        }
    }

    if (i == sd->s0_next_idx) {
        if (!ragel_sd_lead[b] && sd->q1_tail < sd->stage_cap - 4) {
            ragel_sd_plain_byte(sd, norm_buf, norm_raw_to, b, sd_lower(b), i);
            int32_t drain_thr = sd->q1_drain_at;
            if (sd->q1_tail - sd->q1_head >= drain_thr || sd->q1_tail >= sd->stage_cap - 4) {
                sd_drain_q1(sd, 0, norm_buf, norm_raw_from, norm_raw_to);
            }
            return;
        }
        sd_counters cnt = sd_load_counters(sd);
        int32_t trail_len;
        uint8_t scratch[SD_TRAIL];
        const uint8_t *trail = sd_queue_trail(q.q1_data, sd->q1_tail, &sd->q1_history, scratch, &trail_len);
        sd_step_res res = sd_decode_one_step(
            raw + i, sd->dec_limit - i,
            trail, trail_len,
            0,
            sd->s0_convert_query_plus, sd->s0_strip_json_split,
            sd->s0_strip_shell_dbl_bs, sd->s0_strip_shell_empty_q,
            sd->s0_strip_esc_el_braces,
            sd->s0_in_css_hex, sd->s0_tag_age, &cnt
        );
        sd_store_counters(sd, &cnt);
        sd->url_has_upper |= res.orig_upper;
        sd->s0_non_url |= res.non_url;
        if (res.consumed <= 0) res.consumed = 1;
        if (i + res.consumed > sd->dec_limit) res.consumed = sd->dec_limit - i;
        sd->s0_in_css_hex = res.in_css_hex;
        if (b == '+' && sd->s0_convert_query_plus) sd->used_query_plus = 1;
        if (res.changed) {
            sd->s0_changed = 1;
            if (sd->s0_tag_age >= 0) sd->s0_tag_age += res.emit_len;
        } else if (res.emit_len == 1) {
            sd->s0_tag_age = sd_update_tag_age(sd->s0_tag_age, res.emit[0]);
        }
        int32_t rf = i;
        int32_t rt = i + res.consumed;
        for (int32_t e = 0; e < res.emit_len; e++) {
            uint8_t out_b = res.emit[e];
            if (sd->q1_tail >= sd->stage_cap - 4) {
                sd_drain_q1(sd, 0, norm_buf, norm_raw_from, norm_raw_to);
            }
            sd_q_push(sd->stage_cap, q.q1_data, q.q1_rf, q.q1_rt, &sd->q1_head, &sd->q1_tail, &sd->q1_history, out_b, rf, rt);
            sd->q1_may_decode |= ragel_sd_lead[out_b];
        }
        sd->s0_next_idx = i + res.consumed;
        int32_t drain_thr = sd->q1_drain_at;
        if (sd->q1_tail - sd->q1_head >= drain_thr || sd->q1_tail >= sd->stage_cap - 4) {
            sd_drain_q1(sd, 0, norm_buf, norm_raw_from, norm_raw_to);
        }
    }
}

void ragel_sd_step_one_and_sketch(
    ragel_c_sd_state *sd,
    ragel_c_scan_state *st,
    const uint8_t *raw,
    int32_t i,
    uint8_t enable_sk,
    uint8_t *norm_buf,
    int32_t *norm_raw_from,
    int32_t *norm_raw_to
) {
    ragel_sd_step_raw_byte(sd, raw, i, norm_buf, norm_raw_from, norm_raw_to);
    ragel_sd_drain_live(sd, norm_buf, norm_raw_from, norm_raw_to);
    if (sd->norm_out > st->dec_sketch_cursor) {
        if (enable_sk) {
            ragel_sketch_block(&sd->sketch, norm_buf + st->dec_sketch_cursor,
                               (unsigned)(sd->norm_out - st->dec_sketch_cursor));
        }
        st->dec_sketch_cursor = sd->norm_out;
    }
}

void ragel_sd_finish(
    ragel_c_sd_state *sd,
    ragel_c_scan_state *st,
    uint8_t enable_sk,
    uint8_t *norm_buf,
    int32_t *norm_raw_from,
    int32_t *norm_raw_to
) {
    if (sd->finished) return;
    sd->finished = 1;
    if (!sd->forked || !sd->s0_changed) {
        sd->has_decoded = 0;
        sd->single_layer_url = 0;
        sd->url_has_upper = 0;
        sd->norm_out = 0;
        sd->nested_layers = 0;
        sd->norm_valid_utf8 = 1;
        return;
    }
    sd_drain_q1(sd, 1, norm_buf, norm_raw_from, norm_raw_to);
    if (sd->norm_out > st->dec_sketch_cursor) {
        if (enable_sk) {
            ragel_sketch_block(&sd->sketch, norm_buf + st->dec_sketch_cursor,
                               (unsigned)(sd->norm_out - st->dec_sketch_cursor));
        }
        st->dec_sketch_cursor = sd->norm_out;
    }
    sd->has_decoded = 1;
    sd->norm_valid_utf8 = (sd->dec_utf8_state == 0) ? 1 : 0;
    int32_t layers = 1;
    if (sd->q2_changed) layers = 2;
    if (sd->q3_changed) layers = 3;
    sd->nested_layers = layers;
    sd->single_layer_url = (layers == 1 &&
                            sd->s0_non_url == 0 &&
                            sd->dec_limit == sd->raw_total &&
                            sd->norm_out < sd->norm_cap &&
                            sd->url_enc_bytes > 0 &&
                            (sd->dec_limit - sd->norm_out) == 2 * (sd->url_enc_bytes / 3) &&
                            (sd->norm_byte_mask[0] & (UINT64_C(1) << '%')) == 0) ? 1 : 0;
    sd->url_has_upper &= sd->single_layer_url;
}
