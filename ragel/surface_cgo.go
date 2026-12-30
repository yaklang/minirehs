//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#include "surface_fast.h"
*/
import "C"
import (
	"runtime"
	"unsafe"
)

type surfacePlanNative struct {
	cp *C.ragel_c_surface_plan
}

var (
	_ [MorphBoundWhitespaceRun - C.RAGEL_SMORPH_WS_RUN]byte
	_ [C.RAGEL_SMORPH_WS_RUN - MorphBoundWhitespaceRun]byte
	_ [MorphBoundNumIdent - C.RAGEL_SMORPH_NUM_IDENT]byte
	_ [C.RAGEL_SMORPH_NUM_IDENT - MorphBoundNumIdent]byte
	_ [MorphBoundTypeChange - C.RAGEL_SMORPH_TYPE_CHANGE]byte
	_ [C.RAGEL_SMORPH_TYPE_CHANGE - MorphBoundTypeChange]byte
)

func buildSurfacePlanNative(t *surfaceTable, laneOps *[256]laneByteOp) *surfacePlanNative {
	if t == nil || laneOps == nil {
		return nil
	}
	cp := C.ragel_surface_plan_new()
	if cp == nil {
		return nil
	}
	for i := 0; i < 256; i++ {
		b := byte(i)
		lop := &laneOps[i]
		cp.win_tab[i] = C.uint64_t(syntaxWindowTable[i])
		var mk byte = 255
		if i < 128 {
			cp.morph_bound[i] = C.uint32_t(morphASCIIBound[i])
			mk = morphASCIIKind[i]
		}
		cp.surf_flags[i] = C.uint16_t(t.Flags[i])

		var fl C.uint8_t
		if i < 128 && lop.kind != laneSlow && mk != 0 {
			fl |= C.RAGEL_SOP_FAST_LANE
		}
		isId := grammarIdent(b)
		if isId {
			fl |= C.RAGEL_SOP_IDENT
		}
		if isId || mk == morphKindWhitespace {
			fl |= C.RAGEL_SOP_IDENT_OR_WS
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
	}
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
	cp.morph_digit = C.uint8_t(morphKindDigit)
	cp.morph_alpha = C.uint8_t(morphKindAlpha)
	cp.morph_ws = C.uint8_t(morphKindWhitespace)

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
	return s.runSurfaceOnlyNativeCore(row, id, universal, src, nil)
}

func (s *GrammarStream) runSurfaceOnlyNativeWithRun(row *machineRow, id uint16, universal bool, src []byte, sel *actionSelection) int {
	c := &sel.runs
	prevOpen := 0
	var rc C.ragel_c_surface_run
	rc.skip = (*C.uint8_t)(unsafe.Pointer(&sel.plan.Runs.skip[0]))
	rc.counts = (*C.intptr_t)(unsafe.Pointer(&c.counts[0]))
	rc.keep = C.uint32_t(sel.plan.Runs.keep)
	if c.at > 0 {
		prevOpen = c.at - c.start
		c.counts[c.last] += prevOpen
		rc.cur_run = C.uint32_t(prevOpen)
		rc.cur_last = C.uint8_t(c.last)
	}
	n := s.runSurfaceOnlyNativeCore(row, id, universal, src, &rc)
	if n == 0 {
		if prevOpen > 0 {
			c.counts[c.last] -= prevOpen
		}
		return 0
	}
	c.at += n
	curRun := int(rc.cur_run)
	c.start = c.at - curRun
	c.last = byte(rc.cur_last)
	c.counts[c.last] -= curRun
	return n
}

func (s *GrammarStream) runSurfaceOnlyNativeDeferred(row *machineRow, id uint16, universal bool, src []byte, x *flowField) int {
	sel := x.actions.plan.selection
	var rc C.ragel_c_surface_run
	rc.skip = (*C.uint8_t)(unsafe.Pointer(&sel.Runs.skip[0]))
	rc.keep = C.uint32_t(sel.Runs.keep)
	if len(x.actions.raw) > 0 {
		rc.cur_run = C.uint32_t(x.selRun)
		rc.cur_last = C.uint8_t(x.selLast)
	}
	n := s.runSurfaceOnlyNativeCore(row, id, universal, src, &rc)
	if n == 0 {
		return 0
	}
	x.selRun = int(rc.cur_run)
	x.selLast = byte(rc.cur_last)
	x.actions.raw = append(x.actions.raw, src[:n]...)
	return n
}

func (s *GrammarStream) runSurfaceOnlyNativeCore(row *machineRow, id uint16, universal bool, src []byte, rc *C.ragel_c_surface_run) int {
	np := s.plan.surfaceNative
	if np == nil || np.cp == nil || len(src) == 0 {
		return 0
	}
	l := &s.raw
	v := &s.field.Raw
	st := &l.surfaceState
	var cst C.ragel_c_surface_state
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
	n := int(C.ragel_surface_only_run(
		np.cp,
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.int(len(src)),
		rowPtr,
		C.uint16_t(id),
		&cst,
		rc,
	))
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
