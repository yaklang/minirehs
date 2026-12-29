//go:build cgo

package ragel

/*
#include "morpheme_fast.h"
*/
import "C"
import "unsafe"

func syncMorphemeKeywordOpsC(words []morphOpWordCompiled) {
	if len(words) == 0 {
		C.ragel_morph_set_default_op_table(nil, 0)
		return
	}
	var buf [MaxMorphemeKeywordOps]C.ragel_morph_op_word
	n := len(words)
	if n > MaxMorphemeKeywordOps {
		n = MaxMorphemeKeywordOps
	}
	for i := 0; i < n; i++ {
		buf[i] = C.ragel_morph_op_word{
			sym_hash: C.uint64_t(words[i].symHash),
			pack8:    C.uint64_t(words[i].pack8),
			word_len: C.uint8_t(words[i].wordLen),
			op_code:  C.uint8_t(words[i].opCode),
			flags:    C.uint8_t(words[i].flags),
		}
	}
	C.ragel_morph_set_default_op_table((*C.ragel_morph_op_word)(unsafe.Pointer(&buf[0])), C.uint32_t(n))
}
