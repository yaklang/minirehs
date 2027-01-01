//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#include "surface_fast.h"
*/
import "C"
import (
	"runtime"
	"slices"
	"unsafe"
)

type surfacePlanNative struct {
	cp *C.ragel_c_surface_plan
}

type surfaceNativeState struct {
	cst C.ragel_c_surface_state
	rc  C.ragel_c_surface_run
}

func (s *GrammarStream) getSurfaceNativeState() *surfaceNativeState {
	if s.surfNative == nil {
		s.surfNative = new(surfaceNativeState)
	}
	return s.surfNative
}

func buildSurfacePlanNative(t *surfaceTable, laneOps *[256]laneByteOp) *surfacePlanNative {
	if t == nil || laneOps == nil {
		return nil
	}
	cp := C.ragel_surface_plan_new()
	if cp == nil {
		return nil
	}
	var kinds [32]bool
	winByteOK := C.uint8_t(1)
	for i := 0; i < 256; i++ {
		b := byte(i)
		w := syntaxWindowTable[i]
		cp.fops[i].win = C.uint64_t(w)
		cp.win_lut[i] = C.uint64_t(w)
		if i < 128 {
			if (w &^ uint64(0x0101010101010101)) != 0 {
				winByteOK = 0
			} else {
				var wb byte
				for k := uint(0); k < 8; k++ {
					if (w>>(8*k))&1 != 0 {
						wb |= 1 << k
					}
				}
				cp.win_byte[i] = C.uint8_t(wb)
			}
		} else if w != 0 {
			winByteOK = 0
		}
		var mk byte = 255
		if i < 128 {
			cp.fops[i].bound = C.uint32_t(morphASCIIBound[i])
			mk = morphASCIIKind[i]
		}
		cp.surf_flags[i] = C.uint16_t(t.Flags[i])
		// Compress the same shape transitions as the scalar consumer.
		// The byte contributes its own boundary bits, the pair of kinds
		// determines only the contextual bits and atom increment.
		for prev := range shapeStep {
			d := shapeStep[prev][i]
			code := C.uint32_t(d.bound&^uint32(cp.fops[i].bound) | uint32(d.add)<<31)
			// If a later alphabet introduces distinct transitions for
			// one kind, keep the scalar automaton instead of collapsing it.
			if d.add > 1 || d.bound>>31 != 0 || kinds[mk&31] && cp.delta[mk&31][prev] != code {
				C.ragel_surface_plan_free(cp)
				return nil
			}
			cp.delta[mk&31][prev] = code
		}
		kinds[mk&31] = true

		var fl C.uint8_t
		// This plan has no lexicon. Only actual structural introducers
		// require the delimiter automaton. UTF-8 advances independently.
		if t.paren[i] == 0 && t.flags[i]&surfaceQuote == 0 && (t.Escape == 0 || t.Escape != b) &&
			(len(t.LineOpen) == 0 || b != t.LineOpen[0]) &&
			(len(t.BlockOpen) == 0 || b != t.BlockOpen[0]) {
			fl |= C.RAGEL_SOP_FAST_LANE
		}
		if t.Trim[i] {
			fl |= C.RAGEL_SOP_TRIM
		}
		if t.Counted[i] {
			fl |= C.RAGEL_SOP_COUNTED
		}
		if t.flags[i]&surfaceQuote != 0 {
			fl |= C.RAGEL_SOP_QUOTE
		}
		if t.flags[i]&surfacePrefix != 0 {
			fl |= C.RAGEL_SOP_PREFIX
		}
		if isAlphaASCII(b) {
			fl |= C.RAGEL_SOP_ALPHA
		}
		fop := &cp.fops[i]
		fop.flags = fl
		fop.paren = C.int8_t(t.paren[i])
		fop.morph_kind = C.uint8_t(mk)
		fop.totals_mask = C.uint8_t(t.Totals[i])
		cp.utf8_class[i] = C.uint8_t(utf8DFAClass[i])
		if i < 128 {
			if (fl & C.RAGEL_SOP_FAST_LANE) == 0 {
				bit := C.uint8_t(1 << (uint(i) >> 4))
				cp.lean_lo[i&0xf] |= bit
				cp.lean_hi[i>>4] |= bit
			}
			if syntaxWindowTable[i] != 0 {
				cp.win_mask[i>>6] |= C.uint64_t(uint64(1) << (uint(i) & 63))
				bit := C.uint8_t(1 << (uint(i) >> 4))
				cp.win_lo[i&0xf] |= bit
				cp.win_hi[i>>4] = bit
			}
		}
	}
	cp.win_byte_ok = winByteOK
	for i := 0; i < len(utf8DFATrans); i++ {
		cp.utf8_trans[i] = C.uint8_t(utf8DFATrans[i])
	}
	cp.t_interior = C.uint64_t(t.Interior)
	if t.Syntax {
		cp.do_syntax = 1
	}
	if t.CheckUTF8 {
		cp.check_utf8 = 1
	}
	cp.esc_char = C.uint8_t(t.Escape)
	cp.infix_char = C.uint8_t(t.Infix)
	if len(t.LineOpen) == 2 {
		cp.has_line_open = 1
		cp.line_open[0] = C.uint8_t(t.LineOpen[0])
		cp.line_open[1] = C.uint8_t(t.LineOpen[1])
	}
	cp.line_end = C.uint8_t(t.LineEnd)
	cp.except_before_line = C.uint8_t(t.ExceptBeforeLine)
	if len(t.BlockOpen) == 2 && len(t.BlockClose) == 2 {
		cp.has_block_open = 1
		cp.block_open[0] = C.uint8_t(t.BlockOpen[0])
		cp.block_open[1] = C.uint8_t(t.BlockOpen[1])
		cp.block_close[0] = C.uint8_t(t.BlockClose[0])
		cp.block_close[1] = C.uint8_t(t.BlockClose[1])
	}

	np := &surfacePlanNative{cp: cp}
	runtime.SetFinalizer(np, func(x *surfacePlanNative) {
		if x.cp != nil {
			C.ragel_surface_plan_free(x.cp)
			x.cp = nil
		}
	})
	return np
}

func (s *GrammarStream) runSurfaceOnlyNative(row *machineRow, id uint16, universal bool, src []byte) int {
	return s.runSurfaceOnlyNativeCore(row, id, universal, src, nil, nil, nil, nil, nil, nil)
}

// Storage is borrowed only during the call. Pass pointer-free arrays directly,
// never pointers to Go slice headers or a Go object containing other pointers.
func (s *GrammarStream) runSurfaceOnlyNativeActions(row *machineRow, id uint16, universal bool, src []byte, x *flowField) int {
	a := &x.actions
	if !x.selActive {
		// No selection: deferred action symbols still have to be stored.
		start := len(a.raw)
		if !a.deferred || cap(a.raw)-start < len(src) {
			return 0
		}
		dst := a.raw[start : start+len(src)]
		n := s.runSurfaceOnlyNativeCore(row, id, universal, src, nil, &dst[0], nil, nil, nil, nil)
		a.raw = a.raw[:start+n]
		return n
	}
	sel := x.selection
	r, c := &sel.sampler, &sel.runs
	p := r.plan
	sn := s.getSurfaceNativeState()
	rc := &sn.rc
	*rc = C.ragel_c_surface_run{}
	rc.keep = C.uint32_t(min(c.plan.keep, p.MaxSource))
	rc.cur_run = C.uint32_t(c.at - c.start)
	rc.cur_last = C.uint8_t(c.last)
	rc.period = C.uint8_t(p.Run)
	rc.toggle = C.uint8_t(p.Toggle)
	var dst []byte
	var edges *uint64
	var classes *byte
	if r.n < p.first {
		if !a.deferred {
			return 0
		}
		// No suffix can be committed until the first adjustable cut.
		src = src[:min(len(src), p.first-r.n)]
		if cap(a.raw)-len(a.raw) < len(src) {
			return 0
		}
		dst = a.raw[len(a.raw) : len(a.raw)+len(src)]
	} else {
		// Avoid reserving an unbounded field when the current edge
		// finishes early. The next span resumes at the committed cursor.
		src = src[:min(len(src), 65536)]
		off := len(r.suffix)
		r.suffix = slices.Grow(r.suffix, len(src))
		dst = r.suffix[off : off+len(src)]
		words := (off + len(src) + 63) >> 6
		r.edges = slices.Grow(r.edges, words-len(r.edges))
		e := r.edges[:words]
		rc.edge_offset = C.uint32_t(off & 63)
		edges = &e[off>>6][0]
		classes = &p.classes[0]
	}
	n := s.runSurfaceOnlyNativeCore(row, id, universal, src, rc, &dst[0], &c.plan.skip[0], &c.counts[0], classes, edges)
	if n == 0 {
		return 0
	}
	if edges != nil {
		r.suffix = r.suffix[:len(r.suffix)+n]
		r.edges = r.edges[:(len(r.suffix)+63)>>6]
	} else {
		a.raw = a.raw[:len(a.raw)+n]
	}
	// The physical histogram includes every accepted byte. Leave only
	// the unfinished tail out of the RunCursor's closed-run ledger.
	c.counts[c.last] += c.at - c.start
	c.at += n
	c.start = c.at - int(rc.cur_run)
	c.last = byte(rc.cur_last)
	c.counts[c.last] -= int(rc.cur_run)
	if p.Run != 0 {
		for i := 0; i < int(rc.marker_count); i++ {
			r.markers = append(r.markers, r.n+int(rc.markers[i])-p.Run)
		}
		r.run = 0
		if c.last == p.Toggle {
			r.run = int(rc.cur_run)
		}
	}
	r.n += n
	return n
}

func (s *GrammarStream) runSurfaceOnlyNativeCore(row *machineRow, id uint16, universal bool, src []byte, rc *C.ragel_c_surface_run, dst *byte, skip *bool, counts *int, classes *byte, edges *uint64) int {
	np := s.plan.surfaceNative
	if np == nil || np.cp == nil || len(src) == 0 {
		return 0
	}
	l := &s.raw
	v := &s.field.Raw
	st := &l.surfaceState
	sn := s.getSurfaceNativeState()
	cst := &sn.cst
	*cst = C.ragel_c_surface_state{}
	cst.m0 = C.uint64_t(v.Mask[0])
	cst.m1 = C.uint64_t(v.Mask[1])
	cst.m2 = C.uint64_t(v.Mask[2])
	cst.m3 = C.uint64_t(v.Mask[3])
	cst.win_prev = C.uint64_t(st.window.prev)
	cst.win_cur = C.uint64_t(st.window.cur)
	cst.win_best = C.uint64_t(st.window.best)
	cst.win_end = C.int32_t(st.window.end)
	cst.v_words = C.uint64_t(v.Words)
	cst.v_bytes = C.uint32_t(v.Bytes)
	cst.v_atoms = C.uint32_t(v.Atoms)
	cst.v_bounds = C.uint32_t(v.Boundaries)
	cst.v_trimmed = C.uint32_t(v.Surface.Trimmed)
	cst.st_leading = C.uint32_t(st.leading)
	cst.v_count = C.uint32_t(v.Surface.Count)
	cst.v_distinct = C.uint32_t(v.Surface.Distinct)
	cst.v_quotes = C.uint32_t(v.Surface.Quotes)
	cst.v_depth = C.uint32_t(v.Surface.Depth)
	cst.v_imbalance = C.uint32_t(v.Surface.Imbalance)
	for i := 0; i < 8; i++ {
		cst.totals[i] = C.uint32_t(v.Surface.Totals[i])
		cst.levels[i] = C.uint32_t(st.levels[i])
		cst.counts[i] = C.uint32_t(st.counts[i])
	}
	cst.surf_flags = C.uint16_t(v.Surface.Flags)
	cst.last_kind = C.uint8_t(l.lastKind)
	cst.last = C.uint8_t(l.last)
	cst.st_prev = C.uint8_t(st.previous)
	cst.utf8 = C.uint8_t(st.utf8)
	cst.quote = C.uint8_t(l.quote)
	if st.seen {
		cst.seen = 1
	}
	if l.escape {
		cst.escape = 1
	}
	if st.line {
		cst.line = 1
	}
	if st.block {
		cst.block = 1
	}
	if st.pending {
		cst.pending = 1
	}
	if st.maybeLine {
		cst.maybe_line = 1
	}
	if st.tail {
		cst.tail = 1
	}
	if st.infix {
		cst.infix = 1
	}
	if st.priorMarker {
		cst.prior_marker = 1
	}
	if st.dirtyParens {
		cst.dirty_parens = 1
	}

	var rowPtr *C.uint16_t
	if !universal {
		rowPtr = (*C.uint16_t)(unsafe.Pointer(&row.table[0]))
	}
	var leanFlag C.int
	if s.leanSurface {
		leanFlag = 1
	}
	n := int(C.ragel_surface_only_run(
		np.cp,
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.int(len(src)),
		rowPtr,
		C.uint16_t(id),
		cst,
		rc,
		(*C.uint8_t)(unsafe.Pointer(dst)),
		(*C.uint8_t)(unsafe.Pointer(skip)),
		(*C.intptr_t)(unsafe.Pointer(counts)),
		(*C.uint8_t)(unsafe.Pointer(classes)),
		(*C.uint64_t)(unsafe.Pointer(edges)),
		leanFlag,
	))
	runtime.KeepAlive(np)
	if n == 0 {
		return 0
	}
	v.Mask[0] = uint64(cst.m0)
	v.Mask[1] = uint64(cst.m1)
	v.Mask[2] = uint64(cst.m2)
	v.Mask[3] = uint64(cst.m3)
	st.window.prev = uint64(cst.win_prev)
	st.window.cur = uint64(cst.win_cur)
	st.window.best = uint64(cst.win_best)
	st.window.end = int(cst.win_end)
	v.Bytes = int(cst.v_bytes)
	v.Atoms = int(cst.v_atoms)
	v.Boundaries = uint32(cst.v_bounds)
	v.Surface.Trimmed = int(cst.v_trimmed)
	st.leading = int(cst.st_leading)
	v.Surface.Count = int(cst.v_count)
	v.Surface.Distinct = int(cst.v_distinct)
	v.Surface.Quotes = int(cst.v_quotes)
	v.Surface.Depth = int(cst.v_depth)
	v.Surface.Imbalance = int(cst.v_imbalance)
	for i := 0; i < 8; i++ {
		v.Surface.Totals[i] = uint32(cst.totals[i])
		st.levels[i] = int(cst.levels[i])
		st.counts[i] = int(cst.counts[i])
	}
	v.Surface.Flags = uint16(cst.surf_flags)
	l.lastKind = byte(cst.last_kind)
	l.last = byte(cst.last)
	st.previous = byte(cst.st_prev)
	st.utf8 = byte(cst.utf8)
	l.quote = byte(cst.quote)
	st.seen = cst.seen != 0
	l.escape = cst.escape != 0
	st.line = cst.line != 0
	st.block = cst.block != 0
	st.pending = cst.pending != 0
	st.maybeLine = cst.maybe_line != 0
	st.tail = cst.tail != 0
	st.infix = cst.infix != 0
	st.priorMarker = cst.prior_marker != 0
	st.dirtyParens = cst.dirty_parens != 0
	return n
}
