//go:build cgo

package ragel

/*
#cgo noescape response_advance
#cgo nocallback response_advance
#include "stream_fast.h"

// A raw AC run contains no extension, live runner or callback before
// the first output. Return sparse observer bytes, not a copy of the
// sample. Each event holds its offset, the preceding byte (for a plain
// run's final trim observation) and this byte. The output transition
// itself is committed, but the ordinary Go action dispatcher owns it.
typedef struct {
    uint32_t events[64];
    uint16_t next, state;
    uint8_t count, last, output;
} response_run;

static response_run response_advance(const ragel_c_prog *p, uint16_t state,
        const uint8_t *data, uint16_t n, const uint8_t *observe, const uint8_t *line) {
    response_run r = {0};
    r.state = state;
    if (!p || p->ac_use32 || !p->ac_trans16)
        return r;
    while (r.next < n) {
        uint8_t b = data[r.next];
        uint16_t v = p->ac_trans16[r.state * (uint32_t)p->ac_stride + p->ac_alpha_map[b]];
        if (observe[b] | line[b])
            r.events[r.count++] = ((uint32_t)r.next << 16) | ((uint32_t)r.last << 8) | b;
        ++r.next;
        r.last = b;
        r.state = v & 0x7fff;
        r.output = v >> 15;
        if (r.output || r.count == 64)
            break;
    }
    return r;
}
*/
import "C"

import (
	"sync"
	"unsafe"
)

// Only bytes with no trim, line, quote or bracket effect may advance as
// an opaque run. No active prefix or string can enter this path.
// The stream package populates morphByteLUT in init.
var responseObserve = sync.OnceValue(func() *[256]C.uint8_t {
	table := new([256]C.uint8_t)
	for i := range table {
		if trimWSLUT[i] || morphByteLUT[i] >= 3 {
			table[i] = 1
		}
	}
	return table
})

func (r *ResponseReader) nativeRun(src []byte, keys []ResponseKey, p *Program, sc *Scratch, loop *scanLoopVars) {
	start := r.f.End
	tr := &sc.rawTrack
	n := min(len(src)-start, 65535)
	v := C.response_advance((*C.ragel_c_prog)(p.cProg), C.uint16_t(tr.acState),
		(*C.uint8_t)(unsafe.Pointer(&src[start])), C.uint16_t(n),
		&responseObserve()[0], (*C.uint8_t)(unsafe.Pointer(&r.p.line[0])))
	for _, event := range v.events[:v.count] {
		r.plainUntil(start+int(event>>16), byte(event>>8), loop)
		r.observeRaw(byte(event), keys, loop, sc)
	}
	r.plainUntil(start+int(v.next), byte(v.last), loop)
	tr.acState = int(v.state)
	if v.output != 0 {
		p.responseOutput(src, r.f.End-1, sc)
	}
}

func (r *ResponseReader) plainUntil(end int, last byte, loop *scanLoopVars) {
	if end > r.f.End {
		r.f.End, r.f.TrimEnd = end, end
		loop.rawTrimAcc.step(end-1, last)
	}
}
