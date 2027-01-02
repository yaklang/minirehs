//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#include "lang_fast.h"
*/
import "C"
import (
	"math/bits"
	"runtime"
	"unsafe"
)

type langPlanNative struct {
	cp     *C.ragel_c_lang_plan
	hasRun bool
}

type langNativeState struct {
	st      C.ragel_c_lang_state
	passive C.ragel_c_passive_state
	prefix  C.ragel_c_prefix_state
}

func (n *langPlanNative) canPassiveRoot() bool {
	return n != nil && n.hasRun && n.cp != nil
}

func compressASCII128(rows int, get func(st, b int) uint16) (alpha [128]uint8, flat []uint16, stride int) {
	if rows == 0 {
		return
	}
	var reps []int
	for b := 0; b < 128; b++ {
		found := -1
		for cls, rb := range reps {
			same := true
			for s := 0; s < rows; s++ {
				if get(s, b) != get(s, rb) {
					same = false
					break
				}
			}
			if same {
				found = cls
				break
			}
		}
		if found < 0 {
			found = len(reps)
			reps = append(reps, b)
		}
		alpha[b] = uint8(found)
	}
	stride = len(reps)
	flat = make([]uint16, rows*stride)
	for s := 0; s < rows; s++ {
		base := s * stride
		for cls, rb := range reps {
			flat[base+cls] = get(s, rb)
		}
	}
	return
}

func compressByte256(rows int, get func(st, b int) uint16) (alpha [256]uint8, flat []uint16, stride int) {
	if rows == 0 {
		return
	}
	var reps []int
	for b := 0; b < 256; b++ {
		found := -1
		for cls, rb := range reps {
			same := true
			for s := 0; s < rows; s++ {
				if get(s, b) != get(s, rb) {
					same = false
					break
				}
			}
			if same {
				found = cls
				break
			}
		}
		if found < 0 {
			found = len(reps)
			reps = append(reps, b)
		}
		alpha[b] = uint8(found)
	}
	stride = len(reps)
	flat = make([]uint16, rows*stride)
	for s := 0; s < rows; s++ {
		base := s * stride
		for cls, rb := range reps {
			flat[base+cls] = get(s, rb)
		}
	}
	return
}

func buildLangPlanNative(p *LanguagePlan) *langPlanNative {
	if p == nil || len(p.nodes) == 0 || len(p.nodes) > 16 || len(p.forms) > 65535 {
		return nil
	}
	cp := C.ragel_lang_plan_new()
	if cp == nil {
		return nil
	}

	for v := range p.nodes {
		for i := 0; i < 256; i++ {
			cp.forks[v][i] = C.uint16_t(p.nodes[v].forks[i])
		}
	}
	for i := 0; i < 256; i++ {
		b := byte(i)
		cp.heads0[i] = C.uint64_t(p.heads[0][i])
		cp.heads1[i] = C.uint64_t(p.heads[1][i])
		cp.clear_order[i] = C.uint64_t(p.clearOrder[i])
		cp.hex_val[i] = C.int8_t(ASCIIHexValue(b))
		var bf C.uint8_t
		bit := uint64(1) << uint(i&63)
		w := i >> 6
		if p.inline != nil && p.inline.Start[w]&bit != 0 {
			bf |= C.RAGEL_LBF_INLINE_START
		}
		if p.prefix != nil && p.prefix.Continue[w]&bit != 0 {
			bf |= C.RAGEL_LBF_PREFIX_CONT
		}
		if p.records != nil {
			if spec := p.records.Boundary; spec != nil {
				if spec.Before[w]&bit != 0 {
					bf |= C.RAGEL_LBF_REC_BEFORE
				}
				if spec.After[w]&bit != 0 {
					bf |= C.RAGEL_LBF_REC_AFTER
				}
			}
			if p.records.interior != nil {
				cp.interior_cls[i] = C.uint8_t(p.records.interior.classes[i])
			}
		}
		if p.counted != nil && p.counted.Boundary[w]&bit != 0 {
			bf |= C.RAGEL_LBF_COUNTED_BND
		}
		if p.span.Values != nil && p.span.Values.Before[w]&bit != 0 {
			bf |= C.RAGEL_LBF_SPAN_BEFORE
		}
		if p.scope != nil {
			if p.scope.Begin[w]&bit != 0 {
				bf |= C.RAGEL_LBF_SCOPE_BEGIN
			}
			if p.scope.End[w]&bit != 0 {
				bf |= C.RAGEL_LBF_SCOPE_END
			}
		}
		cp.bflags[i] = bf
	}

	var tFastPtr, tTransPtr *C.uint16_t
	var tFastLen, tTransLen C.size_t
	var tOutPtr *C.uint64_t
	var tOutPairs C.size_t
	if m := p.terms; m != nil {
		cp.has_terms = 1
		cp.terms_row_shift = C.uint8_t(m.rowShift)
		cp.terms_out_shift = C.uint8_t(m.outputShift)
		for i := 0; i < 256; i++ {
			cp.terms_alpha[i] = C.uint8_t(m.alpha[i])
		}
		if len(m.fastTrans) > 0 {
			tFastPtr = (*C.uint16_t)(unsafe.Pointer(&m.fastTrans[0]))
			tFastLen = C.size_t(len(m.fastTrans))
		}
		if len(m.trans) > 0 {
			tTransPtr = (*C.uint16_t)(unsafe.Pointer(&m.trans[0]))
			tTransLen = C.size_t(len(m.trans))
		}
		if len(m.output) > 0 {
			tOutPtr = (*C.uint64_t)(unsafe.Pointer(&m.output[0][0]))
			tOutPairs = C.size_t(len(m.output))
		}
	}

	var fNextPtr *C.uint16_t
	var fNextLen C.size_t
	var fOutPtr *C.uint64_t
	var fOutLen C.size_t
	if len(p.forms) > 0 && len(p.formsNext) > 0 {
		cp.has_forms = 1
		for i := 0; i < 128; i++ {
			cp.forms_alpha[i] = C.uint8_t(p.formsAlpha[i])
		}
		cp.forms_stride = C.uint32_t(p.formsStride)
		fNextPtr = (*C.uint16_t)(unsafe.Pointer(&p.formsNext[0]))
		fNextLen = C.size_t(len(p.formsNext))
		fOutPtr = (*C.uint64_t)(unsafe.Pointer(&p.formsOut[0]))
		fOutLen = C.size_t(len(p.formsOut))
	}

	var pNextPtr *C.uint16_t
	var pNextLen C.size_t
	var pOutPtr *C.uint64_t
	var pOutLen C.size_t
	if p.prefix != nil && p.prefix.Starts != nil && len(p.prefix.Starts.next) > 0 {
		cp.has_prefix = 1
		if p.prefix.Capture != nil {
			cp.has_prefix_capture = 1
		}
		st := p.prefix.Starts
		pAlpha, pFlat, pStride := compressASCII128(len(st.next), func(s, b int) uint16 {
			return st.next[s][b]
		})
		for i := 0; i < 128; i++ {
			cp.prefix_alpha[i] = C.uint8_t(pAlpha[i])
		}
		cp.prefix_stride = C.uint32_t(pStride)
		if len(pFlat) > 0 {
			pNextPtr = (*C.uint16_t)(unsafe.Pointer(&pFlat[0]))
			pNextLen = C.size_t(len(pFlat))
		}
		if len(st.output) > 0 {
			pOutPtr = (*C.uint64_t)(unsafe.Pointer(&st.output[0]))
			pOutLen = C.size_t(len(st.output))
		}
		defer runtime.KeepAlive(pFlat)
	}

	var aNextPtr *C.uint16_t
	var aNextLen C.size_t
	var aOutPtr *C.uint64_t
	var aOutLen C.size_t
	if p.anchor != nil && len(p.anchor.next) > 0 {
		cp.has_anchor = 1
		st := p.anchor
		aAlpha, aFlat, aStride := compressByte256(len(st.next), func(s, b int) uint16 {
			return st.next[s][b]
		})
		for i := 0; i < 256; i++ {
			cp.anchor_alpha[i] = C.uint8_t(aAlpha[i])
		}
		cp.anchor_stride = C.uint32_t(aStride)
		if len(aFlat) > 0 {
			aNextPtr = (*C.uint16_t)(unsafe.Pointer(&aFlat[0]))
			aNextLen = C.size_t(len(aFlat))
		}
		if len(st.output) > 0 {
			aOutPtr = (*C.uint64_t)(unsafe.Pointer(&st.output[0]))
			aOutLen = C.size_t(len(st.output))
		}
		defer runtime.KeepAlive(aFlat)
	}

	cp.triggers = C.uint64_t(p.triggers)
	cp.span_after = C.uint64_t(p.span.After)
	if len(p.after) > 0 && len(p.after) <= 16 {
		for i := 0; i < 64; i++ {
			cp.after_lanes[i] = C.uint16_t(p.openAfter[i])
		}
		for j, x := range p.after {
			cp.after_limit[j] = C.int32_t(x.Limit)
			m0, m1 := ^uint64(0), ^uint64(0)
			if !x.First && x.Form != nil && len(x.Form.next) > 1 && len(x.Form.output) > 1 && x.Form.output[1] == 0 {
				endOK := x.EndClass == 0 || (x.Terminal < 128 && x.Form.next[1][x.Terminal] == 0)
				if endOK {
					m0, m1 = 0, 0
					row := &x.Form.next[1]
					for b := 0; b < 64; b++ {
						if row[b] != 0 {
							m0 |= uint64(1) << uint(b)
						}
					}
					for b := 64; b < 128; b++ {
						if row[b] != 0 {
							m1 |= uint64(1) << uint(b-64)
						}
					}
				}
			}
			cp.after_first_mask[j][0] = C.uint64_t(m0)
			cp.after_first_mask[j][1] = C.uint64_t(m1)
		}
		cp.has_after_meta = 1
	}
	cp.order_watch = C.uint64_t(p.ends | p.openers)
	var ordOpeners, ordAlwaysFirst uint64
	for _, o := range p.orders {
		ordOpeners |= o.First
		if o.FirstThrough == 0 && o.Reset == [4]uint64{} {
			ordAlwaysFirst |= o.First
		}
	}
	cp.order_openers = C.uint64_t(ordOpeners)
	cp.order_ends = C.uint64_t(p.ends)
	cp.order_always_first = C.uint64_t(ordAlwaysFirst)
	cp.clip_at = C.int32_t(p.clipAt)
	if p.octets != nil {
		cp.octets_views = C.uint16_t(p.octets.Views)
		cp.octet_search = C.int32_t(p.octets.Search)
		if len(p.octets.Prefix) > 0 {
			cp.octet_want0 = C.int8_t(p.octets.Prefix[0] >> 4)
			cp.octet_want1 = C.int8_t(p.octets.Prefix[0] & 15)
		} else {
			cp.octet_want0 = -2
			cp.octet_want1 = -2
		}
	}
	if p.records != nil {
		cp.records_views = C.uint16_t(p.records.Views)
		cp.rec_mask = C.uint64_t(p.records.mask)
		cp.rec_direct = C.uint64_t(p.records.Direct)
		if p.records.Boundary != nil {
			cp.has_rec_boundary = 1
		}
		if p.records.interior != nil {
			cp.has_rec_interior = 1
		}
	}
	if p.radix != nil {
		cp.has_radix = 1
		cp.radix_lead_mask = C.uint64_t(p.radix.leadMask)
		cp.radix_lead = C.uint64_t(p.radix.lead)
	}
	if p.inline != nil {
		cp.inline_views = C.uint16_t(p.inline.Views)
	}
	if p.counted != nil {
		cp.has_counted = 1
		cp.counted_trigger = C.uint64_t(p.counted.Trigger)
	}
	if p.scope != nil {
		cp.has_scope = 1
	}
	if p.span.Values != nil {
		cp.span_views = C.uint16_t(p.span.Values.Views)
	}
	if p.span.Whole != nil {
		cp.has_span_whole = 1
	}

	rc := C.ragel_lang_plan_set_tables(
		cp,
		tFastPtr, tFastLen,
		tTransPtr, tTransLen,
		tOutPtr, tOutPairs,
		fNextPtr, fNextLen,
		fOutPtr, fOutLen,
		pNextPtr, pNextLen,
		pOutPtr, pOutLen,
		aNextPtr, aNextLen,
		aOutPtr, aOutLen,
	)
	if rc != 0 {
		C.ragel_lang_plan_free(cp)
		return nil
	}
	hasRun := false
	if q := p.run; q != nil && tFastLen > 0 && fNextLen > 0 && pNextLen > 0 {
		var col [256]C.ragel_c_run_sym
		var lits []uint16
		litOK := true
		for i := 0; i < 256; i++ {
			c := q.col[i]
			off := uint16(0xffff)
			if q.literal[i] != nil {
				if len(lits) >= 0xff00 {
					litOK = false
					break
				}
				off = uint16(len(lits))
				lits = append(lits, q.literal[i][:]...)
			}
			col[i] = C.ragel_c_run_sym{
				word:    C.uint8_t(c.word),
				form:    C.uint8_t(c.form),
				look:    C.uint8_t(c.look),
				flags:   C.uint8_t(c.flags),
				changed: C.uint16_t(c.changed),
				lit_off: C.uint16_t(off),
			}
		}
		if litOK {
			var litPtr *C.uint16_t
			if len(lits) > 0 {
				litPtr = (*C.uint16_t)(unsafe.Pointer(&lits[0]))
			}
			if C.ragel_lang_plan_set_run(
				cp,
				&col[0],
				litPtr, C.size_t(len(lits)),
				C.uint64_t(q.leadMask), C.uint64_t(q.start),
				C.int32_t(q.octets), C.uint16_t(q.inline),
			) == 0 {
				hasRun = true
			}
			runtime.KeepAlive(lits)
		}
	}
	np := &langPlanNative{cp: cp, hasRun: hasRun}
	runtime.SetFinalizer(np, func(x *langPlanNative) {
		if x.cp != nil {
			C.ragel_lang_plan_free(x.cp)
			x.cp = nil
		}
	})
	return np
}

func (r *languageCursor) runViewNative(viewIdx int, src []byte) int {
	effActive := r.active
	if r.forkAllow != 0 {
		effActive |= ^r.forkAllow
	}
	p := r.plan
	if p == nil || p.native == nil || p.native.cp == nil || len(src) == 0 {
		return 0
	}
	z := &r.cells[viewIdx]
	if z.activeAfter != 0 || z.binding != nil || z.inSpan ||
		(z.values != nil && (z.values.count == 0 || z.values.rows[z.values.count-1].End == 0 || p.span.Values.Prefix >= z.facts.Bytes)) ||
		z.octet.matched != nil || z.octet.count != 0 || z.octet.high ||
		(z.records.scan != nil && (z.records.scan.live != 0 || z.records.scan.active)) ||
		(z.records.alias != nil && (z.records.alias.live != 0 || z.records.alias.active)) ||
		z.records.direct != nil ||
		(z.instructions.run != nil && !z.facts.Inline.Operands.End && z.facts.Inline.Status&Truncated == 0) ||
		z.instructions.width != 0 ||
		z.counted.body.phase != 0 || z.counted.begin != 0 ||
		(p.prefix != nil && p.prefix.Capture != nil) ||
		(p.radix != nil && z.series.phase != seekPart && z.series.phase != donePart) {
		return 0
	}
	if r.native == nil {
		r.native = new(langNativeState)
	}
	st := &r.native.st
	f := &z.facts
	st.mask0 = C.uint64_t(f.Mask[0])
	st.mask1 = C.uint64_t(f.Mask[1])
	st.mask2 = C.uint64_t(f.Mask[2])
	st.mask3 = C.uint64_t(f.Mask[3])
	st.terms0 = C.uint64_t(f.Terms[0])
	st.terms1 = C.uint64_t(f.Terms[1])
	st.repeated = C.uint64_t(f.Repeated)
	st.scoped0 = C.uint64_t(f.Scoped[0])
	st.scoped1 = C.uint64_t(f.Scoped[1])
	st.prefix_val = C.uint64_t(f.Prefix)
	st.head = C.uint64_t(f.Head)
	st.forms_val = C.uint64_t(f.Forms)
	st.bytes = C.int32_t(f.Bytes)

	st.remain = C.uint64_t(z.remain)
	st.prior = C.uint64_t(z.prior)
	st.counted_prec = C.uint64_t(z.counted.preceding)
	st.span_reject = C.uint64_t(z.reject)
	st.radix_hist = C.uint64_t(z.series.history)

	st.int_allowed = C.uint64_t(z.records.interior.allowed)
	st.int_ends = C.uint64_t(z.records.interior.ends)
	st.int_unique = C.uint64_t(z.records.interior.unique)
	st.int_req0 = C.uint64_t(z.records.interior.required[0])
	st.int_req1 = C.uint64_t(z.records.interior.required[1])
	st.int_req2 = C.uint64_t(z.records.interior.required[2])
	st.rec_first_before = C.int32_t(z.records.firstBefore)
	st.rec_last_after = C.int32_t(z.records.lastAfter)

	st.word = C.uint16_t(z.word)
	st.prefix_st = C.uint16_t(z.prefix)
	st.anchor_st = C.uint16_t(z.anchor)
	st.form_st = C.uint32_t(z.form)
	if z.inScope {
		st.in_scope = 1
	} else {
		st.in_scope = 0
	}
	if z.octet.prev {
		st.oct_prev = 1
	} else {
		st.oct_prev = 0
	}
	if z.series.phase == seekPart {
		st.radix_phase = 0
	} else {
		st.radix_phase = 2
	}

	var recPfxPtr *C.uint8_t
	if p.records != nil && p.records.Views&(1<<uint(viewIdx)) != 0 {
		recPfxPtr = (*C.uint8_t)(unsafe.Pointer(&z.records.prefix[0]))
	}
	k := int(C.ragel_lang_view_run(
		p.native.cp,
		C.int(viewIdx),
		C.uint16_t(effActive),
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.int(len(src)),
		st,
		recPfxPtr,
	))
	if k == 0 {
		return 0
	}
	f.Mask[0] = uint64(st.mask0)
	f.Mask[1] = uint64(st.mask1)
	f.Mask[2] = uint64(st.mask2)
	f.Mask[3] = uint64(st.mask3)
	f.Terms[0] = uint64(st.terms0)
	f.Terms[1] = uint64(st.terms1)
	f.Repeated = uint64(st.repeated)
	f.Scoped[0] = uint64(st.scoped0)
	f.Scoped[1] = uint64(st.scoped1)
	f.Prefix = uint64(st.prefix_val)
	f.Head = uint64(st.head)
	f.Forms = uint64(st.forms_val)
	f.Bytes = int(st.bytes)

	z.remain = uint64(st.remain)
	z.prior = uint64(st.prior)
	z.counted.preceding = uint64(st.counted_prec)
	z.reject = uint64(st.span_reject)
	z.series.history = uint64(st.radix_hist)

	z.records.interior.allowed = uint64(st.int_allowed)
	z.records.interior.ends = uint64(st.int_ends)
	z.records.interior.unique = uint64(st.int_unique)
	z.records.interior.required[0] = uint64(st.int_req0)
	z.records.interior.required[1] = uint64(st.int_req1)
	z.records.interior.required[2] = uint64(st.int_req2)
	z.records.firstBefore = int(st.rec_first_before)
	z.records.lastAfter = int(st.rec_last_after)

	z.word = uint16(st.word)
	z.prefix = uint16(st.prefix_st)
	z.anchor = uint16(st.anchor_st)
	z.form = DFAState(st.form_st)
	z.inScope = st.in_scope != 0
	z.octet.prev = st.oct_prev != 0

	runeStart, runeEnd := int(st.rune_start), int(st.rune_end)
	if k < runeEnd && k > runeStart && p.inline != nil && p.inline.Views&(1<<uint(viewIdx)) != 0 && z.instructions.run == nil {
		for j := runeStart; j < k; j++ {
			z.instructions.pending[j-runeStart] = src[j]
		}
		z.instructions.width = uint8(k - runeStart)
	}
	return k
}

func (r *languageCursor) runPrefixRecordsNative(src []byte) int {
	p := r.plan
	if p == nil || p.native == nil || p.native.cp == nil || len(src) == 0 || p.prefix == nil || p.prefix.Capture != nil || p.records == nil {
		return 0
	}
	z := &r.cells[0]
	if r.native == nil {
		r.native = new(langNativeState)
	}
	st := &r.native.prefix
	st.prefix_val = C.uint64_t(z.facts.Prefix)
	st.remain = C.uint64_t(z.remain)
	st.int_allowed = C.uint64_t(z.records.interior.allowed)
	st.int_ends = C.uint64_t(z.records.interior.ends)
	st.int_unique = C.uint64_t(z.records.interior.unique)
	st.int_req0 = C.uint64_t(z.records.interior.required[0])
	st.int_req1 = C.uint64_t(z.records.interior.required[1])
	st.int_req2 = C.uint64_t(z.records.interior.required[2])
	st.bytes = C.int32_t(z.facts.Bytes)
	st.rec_first_before = C.int32_t(z.records.firstBefore)
	st.rec_last_after = C.int32_t(z.records.lastAfter)
	st.prefix_st = C.uint16_t(z.prefix)

	n := len(src)
	if n > 4096 {
		n = 4096
	}
	k := int(C.ragel_lang_prefix_records(
		p.native.cp,
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.int(n),
		st,
		(*C.uint8_t)(unsafe.Pointer(&z.records.prefix[0])),
	))
	if k == 0 {
		return 0
	}
	z.facts.Prefix = uint64(st.prefix_val)
	z.remain = uint64(st.remain)
	z.records.interior.allowed = uint64(st.int_allowed)
	z.records.interior.ends = uint64(st.int_ends)
	z.records.interior.unique = uint64(st.int_unique)
	z.records.interior.required[0] = uint64(st.int_req0)
	z.records.interior.required[1] = uint64(st.int_req1)
	z.records.interior.required[2] = uint64(st.int_req2)
	z.facts.Bytes = int(st.bytes)
	z.records.firstBefore = int(st.rec_first_before)
	z.records.lastAfter = int(st.rec_last_after)
	z.prefix = uint16(st.prefix_st)
	return k
}

func (r *languageCursor) runPassiveRootNative(src []byte, shared, forks uint16, earliest int) int {
	p, z := r.plan, &r.cells[0]
	q := p.run
	f := &z.facts
	k := f.Bytes
	if r.native == nil {
		r.native = new(langNativeState)
	}
	st := &r.native.passive
	st.word = C.uint16_t(z.word)
	st.form = C.uint16_t(z.form)
	st.prefix = C.uint16_t(z.prefix)
	st.hist = C.uint64_t(z.series.history)
	if z.series.phase == seekPart {
		st.lead = C.uint64_t(q.lead)
	} else {
		st.lead = ^C.uint64_t(0)
	}
	st.ia = C.uint64_t(z.records.interior.allowed)
	st.ie = C.uint64_t(z.records.interior.ends)
	st.iu = C.uint64_t(z.records.interior.unique)
	st.e0 = C.uint64_t(z.records.interior.required[0])
	st.e1 = C.uint64_t(z.records.interior.required[1])
	st.e2 = C.uint64_t(z.records.interior.required[2])
	st.ct = C.uint64_t(z.counted.preceding)
	st.sv = C.uint64_t(z.reject)
	if z.octet.prev {
		st.prev = 1
	} else {
		st.prev = 0
	}
	if z.inScope {
		st.in_scope = 1
	} else {
		st.in_scope = 0
	}
	scopeSynced := uint8(1)
	if shared != 0 && p.scope != nil {
		for m := shared; m != 0; m &= m - 1 {
			dk := bits.TrailingZeros16(m)
			if p.nodes[dk].fold == nil && r.cells[dk].inScope != z.inScope {
				scopeSynced = 0
				break
			}
		}
	}
	st.scope_synced = C.uint8_t(scopeSynced)
	n := len(src)
	if n > 4096 {
		n = 4096
	}
	i := int(C.ragel_lang_passive_root(
		p.native.cp,
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.int(n),
		C.uint16_t(shared),
		C.uint16_t(forks),
		C.int32_t(k),
		C.int32_t(earliest),
		st,
		(*C.uint8_t)(unsafe.Pointer(&z.records.prefix[0])),
	))
	r.identity |= uint16(st.identity)
	if st.ev_ready != 0 {
		z.event = languageTransition{uint16(st.ev_word), uint16(st.ev_form), uint16(st.ev_prefix), true}
	}
	f.Bytes = k + i
	z.word, z.form, z.prefix = uint16(st.word), DFAState(st.form), uint16(st.prefix)
	if i == 0 {
		return 0
	}
	mask := [4]uint64{uint64(st.mask0), uint64(st.mask1), uint64(st.mask2), uint64(st.mask3)}
	forms := uint64(st.forms)
	terms0, terms1, repeated := uint64(st.terms0), uint64(st.terms1), uint64(st.repeated)
	scoped0, scoped1 := uint64(st.scoped0), uint64(st.scoped1)
	fb, la := int(st.fb), int(st.la)
	scope := byte(st.scope)
	addRun(z, &mask, forms, fb, la, k)
	if terms0|terms1 != 0 {
		f.Repeated |= (f.Terms[0] & terms0) | repeated
		f.Terms[0] |= terms0
		f.Terms[1] |= terms1
	}
	if scoped0|scoped1 != 0 {
		f.Scoped[0] |= scoped0
		f.Scoped[1] |= scoped1
	}
	z.records.interior.allowed, z.records.interior.ends, z.records.interior.unique = uint64(st.ia), uint64(st.ie), uint64(st.iu)
	z.records.interior.required[0], z.records.interior.required[1], z.records.interior.required[2] = uint64(st.e0), uint64(st.e1), uint64(st.e2)
	z.counted.preceding, z.reject = uint64(st.ct), uint64(st.sv)
	if scope != 0 {
		z.inScope = scope&runOpen != 0
	}
	z.octet.prev = st.prev != 0
	z.series.history = uint64(st.hist)
	if shared != 0 {
		r.distributeWithTerms(shared, z, i, &mask, forms, terms0, terms1, repeated, scoped0, scoped1, fb, la, scope)
	}
	runeStart, runeEnd := int(st.rune_start), int(st.rune_end)
	if i < runeEnd && i > runeStart {
		for m := (shared | 1) & q.inline; m != 0; m &= m - 1 {
			d := &r.cells[bits.TrailingZeros16(m)]
			if d.instructions.run == nil {
				for j := runeStart; j < i; j++ {
					d.instructions.pending[j-runeStart] = z.records.prefix[(k+j)&31]
				}
				d.instructions.width = uint8(i - runeStart)
				d.idle = false
			}
		}
	}
	return i
}
