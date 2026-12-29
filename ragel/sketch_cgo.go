//go:build cgo

package ragel

/*
#cgo noescape ragel_sketch_block
#cgo nocallback ragel_sketch_block
#include "stream_fast.h"
*/
import "C"

import (
	"unicode"
	"unsafe"
)

const cgoSketchMinBytes = 80

func ensureC99SketchTables() {
	c99InitOnce.Do(func() {
		for _, r := range unicode.Letter.R16 {
			C.ragel_sd_add_letter_range(C.uint32_t(r.Lo), C.uint32_t(r.Hi), C.uint32_t(r.Stride))
		}
		for _, r := range unicode.Letter.R32 {
			C.ragel_sd_add_letter_range(C.uint32_t(r.Lo), C.uint32_t(r.Hi), C.uint32_t(r.Stride))
		}
		C.ragel_c_init_tables((*C.uint64_t)(unsafe.Pointer(&syntaxWindowTable[0])))
		C.ragel_c_set_win24_lut(C.double(winEntropyLog2_24), (*C.double)(unsafe.Pointer(&winEntropyCLog2CLUT[0])))
	})
}

func writeSketch12Fast(dst *[12]float32, src []byte) {
	if len(src) >= cgoSketchMinBytes && len(src) <= (1<<28) {
		ensureC99SketchTables()
		var s C.ragel_c_sketch
		C.ragel_sketch_block(&s, (*C.uint8_t)(unsafe.Pointer(&src[0])), C.uint(len(src)))
		var a sketchAccum
		a.cnt = int(s.cnt)
		a.b0 = byte(s.b0)
		a.b1 = byte(s.b1)
		a.g3 = uint64(s.g3)
		a.acc = *cgoSketch(&s.acc)
		a.finish(dst)
		return
	}
	var a sketchAccum
	a.pushSlice(src)
	a.finish(dst)
}
