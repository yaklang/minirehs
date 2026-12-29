//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#cgo noescape ragel_cookie_drain
#cgo nocallback ragel_cookie_drain
#include "cookie_fast.h"
*/
import "C"
import (
	"runtime"
	"unsafe"
)

type cookieNative struct {
	cg *C.ragel_c_cookie_grammar
}

type cookieBatchNative struct {
	evs            [32]C.ragel_c_cookie_ev
	inline         []C.ragel_c_cookie_ev
	inlineRaw      []byte
	idx            int
	count          int
	inlineLineEnd  int
	inlineNextOff  int
	inlineValStart int
	inlineValEnd   int
	inlineTerm     bool
	inlineNUL      bool
	inlineActive   bool
}

func (g *CookieGrammar) rebuildNative() {
	if g == nil || g.compact == nil {
		g.native = nil
		return
	}
	cg := C.ragel_cookie_grammar_new()
	if cg == nil {
		g.native = nil
		return
	}
	ok := true
	h := g.compact
	hout := make([]C.ragel_c_cookie_head_out, len(h.out))
	for i, o := range h.out {
		hout[i] = C.ragel_c_cookie_head_out{
			fragment:       C.uint64_t(o.fragment),
			fragment_facts: C.uint64_t(o.fragmentFacts),
			forms:          C.uint64_t(o.forms),
			resume:         C.uint32_t(o.resume),
			name_hit:       C.uint16_t(o.nameHit),
			name_end:       C.uint16_t(o.nameEnd),
			exact:          boolToU8(o.exact),
			orphan:         boolToU8(o.orphan),
		}
	}
	if C.ragel_cookie_grammar_set_head(
		cg,
		(*C.uint64_t)(unsafe.Pointer(&h.symbol[0])),
		C.uint8_t(h.shift),
		boolToU8(h.names),
		C.uint64_t(h.sticky),
		(*C.uint16_t)(unsafe.Pointer(&h.next[0])),
		C.int32_t(len(h.next)),
		(*C.ragel_c_cookie_head_out)(unsafe.Pointer(&hout[0])),
		C.int32_t(len(hout)),
	) != 0 {
		ok = false
	}
	if ok && h.nameSideNext != nil && len(h.nameSideNext) > 0 && len(h.nameSideOut) > 0 {
		if C.ragel_cookie_grammar_set_name_side(
			cg,
			(*C.uint8_t)(unsafe.Pointer(&h.nameSideClass[0])),
			C.uint8_t(h.nameSideShift),
			(*C.uint16_t)(unsafe.Pointer(&h.nameSideNext[0])),
			C.int32_t(len(h.nameSideNext)),
			(*C.uint64_t)(unsafe.Pointer(&h.nameSideOut[0])),
			C.int32_t(len(h.nameSideOut)),
		) != 0 {
			ok = false
		}
	}
	if ok && g.values != nil && len(g.values.next) > 0 && len(g.values.out) > 0 {
		if C.ragel_cookie_grammar_set_values(
			cg,
			(*C.uint16_t)(unsafe.Pointer(&g.values.class[0])),
			C.int32_t(g.values.width),
			(*C.uint16_t)(unsafe.Pointer(&g.values.next[0])),
			C.int32_t(len(g.values.next)),
			(*C.uint16_t)(unsafe.Pointer(&g.values.out[0])),
			C.int32_t(len(g.values.out)),
		) != 0 {
			ok = false
		}
	}
	if ok && g.fields != nil && g.fields.forms == nil && g.fields.objects != nil {
		cg.has_objects = 1
	}
	if ok && g.fields != nil && g.fields.forms != nil && g.fields.steps != nil {
		p := g.fields
		s := p.steps
		var blocksPtr *C.ragel_c_cookie_block_pair
		var cblocks []C.ragel_c_cookie_block_pair
		if len(s.blocks) > 0 {
			cblocks = make([]C.ragel_c_cookie_block_pair, len(s.blocks))
			for i, b := range s.blocks {
				cblocks[i] = C.ragel_c_cookie_block_pair{
					primary: C.ragel_c_cookie_block_step{
						mask0: C.uint64_t(b.primary.mask[0]),
						mask1: C.uint64_t(b.primary.mask[1]),
						next:  C.uint16_t(b.primary.next),
					},
					alt: C.ragel_c_cookie_block_step{
						mask0: C.uint64_t(b.alt.mask[0]),
						mask1: C.uint64_t(b.alt.mask[1]),
						next:  C.uint16_t(b.alt.next),
					},
				}
			}
			blocksPtr = (*C.ragel_c_cookie_block_pair)(unsafe.Pointer(&cblocks[0]))
		}
		var pairStride C.int32_t
		var pairNextPtr *C.uint16_t
		var pairNextLen C.int32_t
		var pairCodePtr *C.uint8_t
		if s.cookieSteps != nil && len(s.cookieSteps.next) > 0 {
			pairStride = C.int32_t(s.cookieSteps.stride)
			pairNextPtr = (*C.uint16_t)(unsafe.Pointer(&s.cookieSteps.next[0]))
			pairNextLen = C.int32_t(len(s.cookieSteps.next))
			pairCodePtr = (*C.uint8_t)(unsafe.Pointer(&s.cookieSteps.code[0][0]))
		}
		if C.ragel_cookie_grammar_set_forms(
			cg,
			C.int32_t(p.limit),
			C.int32_t(p.formLimit),
			boolToU8(p.objects != nil),
			(*C.uint8_t)(unsafe.Pointer(&s.class[0])),
			C.uint8_t(s.shift),
			(*C.uint16_t)(unsafe.Pointer(&s.single[0])),
			C.int32_t(len(s.single)),
			(*C.uint64_t)(unsafe.Pointer(&p.forms.output[0])),
			C.int32_t(len(p.forms.output)),
			blocksPtr,
			C.int32_t(len(cblocks)),
			pairStride,
			pairNextPtr,
			pairNextLen,
			pairCodePtr,
		) != 0 {
			ok = false
		}
		if ok && p.contains != nil {
			ct := p.contains
			C.ragel_cookie_grammar_set_contains(
				cg,
				C.uint64_t(ct.begin),
				C.uint64_t(ct.end),
				C.uint64_t(ct.output),
				C.uint64_t(ct.first[0]),
				C.uint64_t(ct.first[1]),
				C.uint64_t(ct.second[0]),
				C.uint64_t(ct.second[1]),
				boolToU8(ct.hasLen1),
				(*C.uint64_t)(unsafe.Pointer(&ct.byteStep[0])),
			)
		}
		if ok && p.windows != nil {
			for _, w := range p.windows.jobs {
				q := w.Classifier
				flat := make([]C.uint16_t, len(q.next)*256)
				for si := range q.next {
					for bi := 0; bi < 256; bi++ {
						flat[si*256+bi] = C.uint16_t(q.next[si][bi])
					}
				}
				if C.ragel_cookie_grammar_add_window(
					cg,
					C.uint16_t(w.Start),
					C.uint16_t(w.Width),
					C.uint8_t(w.Shift),
					(*C.uint16_t)(unsafe.Pointer(&flat[0])),
					C.int32_t(len(flat)),
					(*C.uint64_t)(unsafe.Pointer(&q.output[0])),
					C.int32_t(len(q.output)),
				) != 0 {
					ok = false
					break
				}
			}
		}
		if ok && g.object != nil && p.objects != nil {
			d := g.object
			ob := make([]C.ragel_c_cookie_block_step, len(d.blocks))
			for i, b := range d.blocks {
				ob[i] = C.ragel_c_cookie_block_step{
					mask0: C.uint64_t(b.mask[0]),
					mask1: C.uint64_t(b.mask[1]),
					next:  C.uint16_t(b.next),
				}
			}
			olb := make([]C.ragel_c_cookie_block_step, len(d.lexBlocks))
			for i, b := range d.lexBlocks {
				olb[i] = C.ragel_c_cookie_block_step{
					mask0: C.uint64_t(b.mask[0]),
					mask1: C.uint64_t(b.mask[1]),
					next:  C.uint16_t(b.next),
				}
			}
			orw := make([]C.ragel_c_cookie_obj_row, len(d.rows))
			for i, r := range d.rows {
				orw[i] = C.ragel_c_cookie_obj_row{form: C.uint64_t(r.form), flag: boolToU8(r.flag)}
			}
			oout := make([]C.ragel_c_cookie_obj_row, len(d.outputs))
			for i, r := range d.outputs {
				oout[i] = C.ragel_c_cookie_obj_row{form: C.uint64_t(r.form), flag: boolToU8(r.flag)}
			}
			var wh [2]C.ragel_c_cookie_win_head
			for i := 0; i < 2; i++ {
				h := p.windowHead[i]
				wn := h.next
				if p.windows == nil || wn < 0 || wn > 0x7fffffff || int(h.job) >= len(p.windows.jobs) {
					wn = 0x7fffffff
				}
				wh[i] = C.ragel_c_cookie_win_head{
					next:  C.int32_t(wn),
					bits:  C.uint64_t(h.bits),
					job:   C.uint16_t(h.job),
					state: C.uint16_t(h.state),
				}
			}
			var wordh [2]C.ragel_c_cookie_word_head
			if p.contains != nil {
				for i := 0; i < 2; i++ {
					wordh[i] = C.ragel_c_cookie_word_head{
						active: C.uint64_t(p.contains.head[i].active),
						seen:   C.uint64_t(p.contains.head[i].seen),
					}
				}
			}
			if C.ragel_cookie_grammar_set_object(
				cg,
				C.int32_t(p.objects.minSingle),
				C.int32_t(p.objects.limit),
				(*C.uint8_t)(unsafe.Pointer(&d.class[0])),
				C.uint8_t(d.shift),
				(*C.uint16_t)(unsafe.Pointer(&d.initial[0])),
				(*C.uint16_t)(unsafe.Pointer(&d.begin[0])),
				(*C.uint16_t)(unsafe.Pointer(&d.next[0])),
				C.int32_t(len(d.next)),
				(*C.uint16_t)(unsafe.Pointer(&d.lex[0])),
				C.int32_t(len(d.lex)),
				(*C.ragel_c_cookie_block_step)(unsafe.Pointer(&ob[0])),
				C.int32_t(len(ob)),
				(*C.ragel_c_cookie_block_step)(unsafe.Pointer(&olb[0])),
				C.int32_t(len(olb)),
				(*C.ragel_c_cookie_obj_row)(unsafe.Pointer(&orw[0])),
				C.int32_t(len(orw)),
				(*C.ragel_c_cookie_obj_row)(unsafe.Pointer(&oout[0])),
				C.int32_t(len(oout)),
				&wh[0],
				&wordh[0],
			) != 0 {
				ok = false
			}
		}
	}
	if !ok {
		C.ragel_cookie_grammar_free(cg)
		g.native = nil
		return
	}
	cn := &cookieNative{cg: cg}
	runtime.SetFinalizer(cn, func(x *cookieNative) {
		if x.cg != nil {
			C.ragel_cookie_grammar_free(x.cg)
			x.cg = nil
		}
	})
	g.native = cn
}

func (c *CookieBatch) resetNative() {
	c.native.idx = 0
	c.native.count = 0
	c.native.inline = nil
	c.native.inlineRaw = nil
	c.native.inlineActive = false
}

func (c *CookieBatch) nextNative(out *CookieEvent, names *CookieNames) (ok bool, handled bool) {
	if c.native.inlineActive {
		if c.native.idx >= c.native.count {
			return false, true
		}
		ev := &c.native.inline[c.native.idx]
		c.native.idx++
		fillCookieEventFromC(ev, c.native.inlineRaw, names, out)
		return true, true
	}
	g := c.grammar
	if g == nil || g.native == nil || g.native.cg == nil {
		return false, false
	}
	cur := &c.cursor
	if c.native.idx >= c.native.count {
		raw := cur.data
		if len(raw) == 0 || cur.pos >= len(raw) || cur.wire.done {
			return false, false
		}
		// Standalone CGO framing has per-call boundary overhead; Pure Go is ~40%
		// faster for ordinary Cookie headers (< 4 KB). Keep C99 for giant headers
		// and inline HTTPHeadBatch framing.
		if len(raw)-cur.pos < 4096 {
			return false, false
		}
		ccur := C.ragel_c_cookie_cursor{
			pos:         C.int32_t(cur.pos),
			wire_start:  C.int32_t(cur.wire.start),
			wire_end:    C.int32_t(cur.wire.end),
			wire_active: boolToU8(cur.wire.active),
			wire_done:   boolToU8(cur.wire.done),
			wire_nul:    boolToU8(cur.wire.nul),
		}
		n := int(C.ragel_cookie_drain(
			g.native.cg,
			(*C.uint8_t)(unsafe.Pointer(&raw[0])),
			C.int32_t(len(raw)),
			&ccur,
			&c.native.evs[0],
			C.int32_t(len(c.native.evs)),
		))
		if n == 0 {
			// Either EOF/LF reached (ccur updated) or cold fallback pair (ccur restored).
			cur.pos = int(ccur.pos)
			cur.wire.start = int(ccur.wire_start)
			cur.wire.end = int(ccur.wire_end)
			cur.wire.done = ccur.wire_done != 0
			cur.wire.nul = ccur.wire_nul != 0
			if cur.wire.done || cur.pos >= len(raw) {
				return false, true
			}
			return false, false
		}
		c.native.idx = 0
		c.native.count = n
	}

	ev := &c.native.evs[c.native.idx]
	c.native.idx++

	cur.pos = int(ev.next_pos)
	cur.wire.start = int(ev.wire_start)
	cur.wire.end = int(ev.wire_end)
	cur.wire.done = ev.wire_done != 0
	cur.wire.nul = ev.wire_nul != 0

	fillCookieEventFromC(ev, cur.data, names, out)
	return true, true
}

func fillCookieEventFromC(ev *C.ragel_c_cookie_ev, raw []byte, names *CookieNames, out *CookieEvent) {
	flags := uint16(ev.flags)
	start, eq, end := int(ev.start), int(ev.equal), int(ev.end)
	var dup, dupUnk bool
	if eq > start && names != nil {
		dup, dupUnk = names.observe(raw[start:eq], uint32(ev.name_hash))
	}
	var status GrammarStatus
	if dupUnk {
		status |= Overflow
	}
	if flags&(C.RAGEL_COOKIE_EV_BAD_NAME|C.RAGEL_COOKIE_EV_UNBALANCED) != 0 {
		status |= Invalid | Recovered
	}
	*out = CookieEvent{
		ValueID:      uint16(ev.value_id),
		ValueIndexed: flags&C.RAGEL_COOKIE_EV_VAL_INDEXED != 0,
		NameKnown:    flags&C.RAGEL_COOKIE_EV_NAME_KNOWN != 0,
		NameClasses:  Class(ev.name_classes),
		NameForms:    uint64(ev.name_forms),
		ExtraKnown:   flags&C.RAGEL_COOKIE_EV_EXTRA_KNOWN != 0,
		ExtraForms:   uint64(ev.extra_forms),
		Status:       status,
		CookiePair: CookiePair{
			Start:            start,
			Equal:            eq,
			End:              end,
			NameShape:        uint32(ev.name_shape),
			AssignmentDepth:  uint8(ev.assign_depth),
			First:            flags&C.RAGEL_COOKIE_EV_FIRST != 0,
			NameMatch:        flags&C.RAGEL_COOKIE_EV_NAME_MATCH != 0,
			BadName:          flags&C.RAGEL_COOKIE_EV_BAD_NAME != 0,
			Quoted:           flags&C.RAGEL_COOKIE_EV_QUOTED != 0,
			Unbalanced:       flags&C.RAGEL_COOKIE_EV_UNBALANCED != 0,
			Duplicate:        dup,
			DuplicateUnknown: dupUnk,
			Value: CookieValue{
				Known:      flags&C.RAGEL_COOKIE_EV_VAL_KNOWN != 0,
				FormsKnown: flags&C.RAGEL_COOKIE_EV_FORMS_KNOWN != 0,
				Mask:       [2]uint64{uint64(ev.val_mask0), uint64(ev.val_mask1)},
				Forms:      uint64(ev.val_forms),
			},
		},
	}
}
