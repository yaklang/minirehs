#include "morpheme_fast.h"
#include <string.h>

ragel_c_morph_op_table ragel_morph_default_op_table;

void ragel_morph_set_default_op_table(const ragel_morph_op_word *words, uint32_t count) {
    ragel_c_morph_op_table *tbl = &ragel_morph_default_op_table;
    __atomic_store_n(&tbl->len_mask, 0u, __ATOMIC_RELEASE);
    memset(tbl->slots, 0, sizeof(tbl->slots));
    tbl->count = 0;
    tbl->max_len = 0;
    tbl->first_mask = 0;

    if (words == NULL || count == 0) {
        return;
    }
    if (count > RAGEL_MORPH_MAX_OP_WORDS) {
        count = RAGEL_MORPH_MAX_OP_WORDS;
    }
    uint32_t new_len_mask = 0;
    uint32_t max_len = 0;
    uint32_t first_mask = 0;
    uint32_t installed = 0;
    for (uint32_t i = 0; i < count; i++) {
        ragel_morph_op_word w = words[i];
        if (w.word_len == 0 || w.word_len > RAGEL_MORPH_OP_MAX_LEN) {
            continue;
        }
        if (w.op_code >= 30u) {
            continue;
        }
        uint8_t lo0 = (uint8_t)(w.pack8 & 0xffu);
        if (lo0 < 'a' || lo0 > 'z') {
            continue;
        }
        if (w.sym_hash == 0) {
            w.sym_hash = 1;
        }
        uint32_t slot = (uint32_t)((w.sym_hash ^ (w.sym_hash >> 32)) & RAGEL_MORPH_OP_TAB_MASK);
        for (uint32_t probe = 0; probe < RAGEL_MORPH_OP_TAB_SIZE; probe++) {
            ragel_morph_op_word *dst = &tbl->slots[slot];
            if (dst->sym_hash == 0 ||
                (dst->sym_hash == w.sym_hash && dst->word_len == w.word_len && dst->pack8 == w.pack8)) {
                if (dst->sym_hash == 0) {
                    installed++;
                }
                *dst = w;
                new_len_mask |= (1u << w.word_len);
                first_mask |= (1u << (lo0 - 'a'));
                if (w.word_len > max_len) {
                    max_len = w.word_len;
                }
                break;
            }
            slot = (slot + 1u) & RAGEL_MORPH_OP_TAB_MASK;
        }
    }
    tbl->count = installed;
    tbl->max_len = max_len;
    tbl->first_mask = first_mask;
    __atomic_store_n(&tbl->len_mask, new_len_mask, __ATOMIC_RELEASE);
}
