//go:build cgo

package ragel

/*
#cgo CFLAGS: -O3 -std=c99
#include "wide_fast.h"
*/
import "C"
import (
	"runtime"
	"unsafe"
)

type widePlanNative struct {
	cp *C.ragel_c_wide_plan
}

type wideNativeState struct {
	st C.ragel_c_wide_state
}

func (s *GrammarStream) getWideNativeState() *wideNativeState {
	if s.wideNative == nil {
		s.wideNative = new(wideNativeState)
	}
	return s.wideNative
}

func buildWidePlanNative(w *wideProgram, a *spanProgram, k *GrammarPlan) *widePlanNative {
	if w == nil || a == nil || a.word == nil || a.forms == nil || k == nil || k.surface == nil {
		return nil
	}
	if a.word.stride > 255 {
		return nil
	}
	j := k.lex.combined
	if len(j.next) == 0 || len(j.hits) == 0 || len(a.word.out) == 0 {
		return nil
	}
	cp := C.ragel_wide_plan_new()
	if cp == nil {
		return nil
	}
	t := k.surface
	ep := k.expr

	var tailCount uint8
	for i := 0; i < 256; i++ {
		b := byte(i)
		op := &w.ops[i]
		lop := &k.laneOps[i]
		fop := &cp.fast_ops[i]
		fop.row = C.uint16_t(op.row)
		fop.s2 = C.uint16_t(op.s2)
		fop.alpha = C.uint8_t(op.alpha)
		fop.code = C.uint8_t(op.code)
		fop.tags = C.uint8_t(op.tags)
		fop.forms_alpha = C.uint8_t(op.formsAlpha)
		if op.fastIdent {
			cp.fast_ident[i] = 1
		}

		cop := &cp.ops[i]
		cop.or_bits = C.uint64_t(op.orBits)
		if i < 128 {
			cop.morph_bound = C.uint32_t(morphASCIIBound[i])
			cop.morph_kind = C.uint8_t(morphASCIIKind[i])
		} else {
			cop.morph_kind = 255
		}
		cop.surf_flags = C.uint16_t(lop.surfFlags)
		cop.agg_flags = C.uint16_t(t.Flags[i])
		var fl, fl2 C.uint8_t
		if op.in {
			fl |= C.RAGEL_WOP_IN
		}
		if op.ident {
			fl |= C.RAGEL_WOP_IDENT
		}
		if op.follow {
			fl |= C.RAGEL_WOP_FOLLOW
		}
		if op.fastIdent {
			fl |= C.RAGEL_WOP_FAST_IDENT
		}
		if t.Trim[i] {
			fl |= C.RAGEL_WOP_TRIM
		}
		if t.Counted[i] {
			fl |= C.RAGEL_WOP_COUNTED
		}
		if lop.fastInQuote {
			fl |= C.RAGEL_WOP_FAST_IN_QUOTE
		}
		if t.flags[i]&surfaceQuote != 0 {
			fl |= C.RAGEL_WOP_IS_QUOTE
		}
		if lop.lookaheadPunct {
			fl2 |= C.RAGEL_WOP2_LOOKAHEAD_PUNCT
		}
		if t.flags[i]&surfacePrefix != 0 {
			fl2 |= C.RAGEL_WOP2_IS_PREFIX
		}
		if ep != nil {
			switch ep.numeric[i] {
			case numPoint:
				fl2 |= C.RAGEL_WOP2_NUM_POINT
			case numDigit:
				fl2 |= C.RAGEL_WOP2_NUM_DIGIT
			case numExponent:
				fl2 |= C.RAGEL_WOP2_NUM_EXP
			case numHex:
				fl2 |= C.RAGEL_WOP2_NUM_HEX
			}
			if tail := ep.ops[i].tail; tail != nil {
				if tailCount < 32 {
					rowIdx := tailCount
					tailCount++
					cop.tail_row = C.uint8_t(rowIdx + 1)
					for nb := 0; nb < 256; nb++ {
						if tail[nb] != (opChoices{}) {
							cp.tail_bits[rowIdx][nb>>6] |= C.uint64_t(1) << uint(nb&63)
						}
					}
				} else {
					C.ragel_wide_plan_free(cp)
					return nil
				}
			}
		}
		if i < 128 && t.paren[i] != 0 &&
			t.flags[i]&surfaceQuote == 0 && b != t.Escape &&
			(len(t.LineOpen) == 0 || b != t.LineOpen[0]) &&
			(len(t.BlockOpen) == 0 || b != t.BlockOpen[0]) &&
			(k.islands == nil || k.islands.groups[i] == nil) &&
			(ep == nil || (b != ep.open && b != ep.close && b != ep.argument &&
				ep.ops[i].tail == nil && ep.ops[i].before.code == 0 && ep.ops[i].after.code == 0 &&
				ep.numeric[i] != numPoint)) {
			fl2 |= C.RAGEL_WOP2_FAST_PAREN
		}
		cop.flags = fl
		cop.flags2 = fl2
		cop.paren = C.int8_t(t.paren[i])
		cop.lane_kind = C.uint8_t(lop.kind)
		cop.totals_mask = C.uint8_t(t.Totals[i])
		if lop.hasExprOp {
			cop.has_expr_op = 1
		}
		cop.expr_gap = C.uint8_t(lop.exprGap)
		cop.island_gap = C.uint8_t(lop.islandGap)
		cop.total0 = C.int8_t(lop.total0)
		cop.total1 = C.int8_t(lop.total1)
		cop.totals_more = C.uint8_t(lop.totalsMore)
		cp.win_table[i] = C.uint64_t(syntaxWindowTable[i])
		cp.utf8_class[i] = C.uint8_t(utf8DFAClass[i])
	}
	for i := 0; i < len(utf8DFATrans); i++ {
		cp.utf8_trans[i] = C.uint8_t(utf8DFATrans[i])
	}
	for i := 0; i < 64; i++ {
		cp.lex_size[i] = C.uint8_t(k.lex.size[i])
		cp.lex_classes[i] = C.uint64_t(k.lex.classes[i])
	}
	for i := 0; i < 5; i++ {
		cp.lex_modes[i] = C.uint64_t(k.lex.modes[i])
	}
	cp.j_shift = C.uint8_t(j.shift)
	cp.fast_mask0 = C.uint64_t(w.fastMask0)
	cp.fast_mask1 = C.uint64_t(w.fastMask1)
	cp.t_interior = C.uint64_t(t.Interior)
	cp.non_ascii_flags = C.uint16_t(w.nonASCIIFlags)
	cp.non_ascii_totals = C.uint8_t(w.nonASCIITotals)
	if w.fastNonASCII {
		cp.fast_non_ascii = 1
	}
	if w.fastNonASCIIRaw {
		cp.fast_non_ascii_raw = 1
	}
	if t.CheckUTF8 {
		cp.check_utf8 = 1
	}
	if t.Syntax {
		cp.do_syntax = 1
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
	if ep != nil {
		cp.expr_gaps = C.uint8_t(ep.gaps)
	}
	cp.morph_digit = C.uint8_t(morphKindDigit)
	cp.morph_alpha = C.uint8_t(morphKindAlpha)
	cp.morph_ws = C.uint8_t(morphKindWhitespace)

	var formsFlatPtr *C.uint16_t
	var formsFlatLen C.size_t
	if len(a.forms.flat) > 0 {
		formsFlatPtr = (*C.uint16_t)(unsafe.Pointer(&a.forms.flat[0]))
		formsFlatLen = C.size_t(len(a.forms.flat))
	}
	var formsSelfPtr *C.uint64_t
	var formsSelfLen C.size_t
	if len(a.forms.selfMask) > 0 {
		formsSelfPtr = (*C.uint64_t)(unsafe.Pointer(&a.forms.selfMask[0][0]))
		formsSelfLen = C.size_t(len(a.forms.selfMask))
	}
	rc := C.ragel_wide_plan_set_tables(
		cp,
		(*C.uint16_t)(unsafe.Pointer(&j.next[0])), C.size_t(len(j.next)),
		(*C.uint64_t)(unsafe.Pointer(&j.hits[0])), C.size_t(len(j.hits)),
		(*C.uint8_t)(unsafe.Pointer(&a.word.out[0])), C.size_t(len(a.word.out)),
		formsFlatPtr, formsFlatLen,
		formsSelfPtr, formsSelfLen,
		C.uint64_t(a.forms.magic),
	)
	if rc != 0 {
		C.ragel_wide_plan_free(cp)
		return nil
	}
	np := &widePlanNative{cp: cp}
	runtime.SetFinalizer(np, func(x *widePlanNative) {
		if x.cp != nil {
			C.ragel_wide_plan_free(x.cp)
			x.cp = nil
		}
	})
	return np
}

func (n *widePlanNative) disableByte(b byte) {
	if n == nil || n.cp == nil {
		return
	}
	n.cp.ops[b].flags &^= C.RAGEL_WOP_IN
}

func fillCommonState(
	cst *C.ragel_c_wide_state,
	s *GrammarStream,
	pos int,
	r *flowFold,
	state, fs uint16,
	prev, base int,
	at, first, match, follow, tags byte,
) {
	l, v := &s.raw, &s.field.Raw
	st := &l.surfaceState
	cst.prev_ident = C.uint64_t(l.prevIdent)
	cst.v_words = C.uint64_t(v.Words)
	cst.v_classes = C.uint64_t(v.Classes)
	cst.right = C.uint64_t(l.right)
	cst.suffix = C.uint64_t(l.suffix)
	cst.win_prev = C.uint64_t(st.window.prev)
	cst.win_cur = C.uint64_t(st.window.cur)
	cst.win_best = C.uint64_t(st.window.best)
	cst.win_end = C.int32_t(st.window.end)
	cst.v_bytes = C.uint32_t(v.Bytes)
	cst.v_atoms = C.uint32_t(v.Atoms)
	cst.v_boundaries = C.uint32_t(v.Boundaries)
	cst.v_trimmed = C.uint32_t(v.Surface.Trimmed)
	cst.st_leading = C.uint32_t(st.leading)
	cst.v_depth = C.uint32_t(v.Surface.Depth)
	cst.v_imbalance = C.uint32_t(v.Surface.Imbalance)
	cst.ident_start = C.int32_t(l.identStart)
	cst.ident_raw = C.int32_t(l.identRaw)
	cst.pos_base = C.int32_t(pos)
	cst.cand_raw_start = C.int32_t(l.candidate.span.RawStart)
	cst.cand_raw_end = C.int32_t(l.candidate.span.RawEnd)
	cst.cand_start = C.int32_t(l.candidate.span.Start)
	cst.cand_end = C.int32_t(l.candidate.span.End)
	cst.cand_word = C.uint8_t(l.candidate.word)
	if l.candidate.valid {
		cst.cand_valid = 1
	} else {
		cst.cand_valid = 0
	}
	cst.cand_gaps = C.uint8_t(l.candidate.gaps)
	cst.cand_dirty = 0

	cst.expr_numbers = C.uint32_t(v.Expr.Numbers)
	cst.expr_max_width = C.uint32_t(v.Expr.MaxWidth)
	cst.expr_val_kind = C.uint8_t(l.expr.value.kind)
	cst.expr_gap = C.uint8_t(l.expr.gap)
	cst.expr_val_dirty = 0
	cst.expr_quote_raw_start = C.int32_t(l.expr.quote.RawStart)
	cst.expr_quote_raw_end = C.int32_t(l.expr.quote.RawEnd)
	cst.expr_quote_start = C.int32_t(l.expr.quote.Start)
	cst.expr_quote_end = C.int32_t(l.expr.quote.End)
	cst.expr_quote_dirty = 0

	cst.prev = C.uint32_t(prev)
	cst.base = C.uint32_t(base)
	for i := 0; i < 8; i++ {
		cst.levels[i] = C.uint32_t(st.levels[i])
		cst.counts[i] = C.uint32_t(st.counts[i])
	}
	cst.state = C.uint16_t(state)
	cst.fs = C.uint16_t(fs)
	cst.at = C.uint8_t(at)
	cst.first = C.uint8_t(first)
	cst.match = C.uint8_t(match)
	cst.follow = C.uint8_t(follow)
	cst.tags = C.uint8_t(tags)
	if r.whole {
		cst.whole = 1
	} else {
		cst.whole = 0
	}
	cst.last_kind = C.uint8_t(l.lastKind)
	cst.last = C.uint8_t(l.last)
	cst.st_previous = C.uint8_t(st.previous)
	cst.utf8 = C.uint8_t(st.utf8)
	cst.quote = C.uint8_t(l.quote)
	if l.haveIdent {
		cst.have_ident = 1
	} else {
		cst.have_ident = 0
	}
	if st.maybeLine {
		cst.maybe_line = 1
	} else {
		cst.maybe_line = 0
	}
	if st.priorMarker {
		cst.prior_marker = 1
	} else {
		cst.prior_marker = 0
	}
	if st.dirtyParens {
		cst.dirty_parens = 1
	} else {
		cst.dirty_parens = 0
	}
	if st.tail {
		cst.block_tail = 1
	} else {
		cst.block_tail = 0
	}
	if st.line {
		cst.line_comment = 1
	} else {
		cst.line_comment = 0
	}
	if st.block {
		cst.block_comment = 1
	} else {
		cst.block_comment = 0
	}
	if st.infix {
		cst.infix = 1
	} else {
		cst.infix = 0
	}
	if l.escape {
		cst.escape = 1
	} else {
		cst.escape = 0
	}
	if st.pending {
		cst.st_pending = 1
	} else {
		cst.st_pending = 0
	}
	if l.expr.pending {
		cst.expr_pending = 1
	} else {
		cst.expr_pending = 0
	}
	if l.expr.number.active {
		cst.num_active = 1
	} else {
		cst.num_active = 0
	}
	if v.Expr.State == Unsubscribed {
		cst.expr_unsub = 1
	} else {
		cst.expr_unsub = 0
	}
	if l.expr.top != 0 {
		cst.expr_top_nonzero = 1
	} else {
		cst.expr_top_nonzero = 0
	}
	if s.field.Active&(ProjectGroups|ProjectIslands) != 0 {
		cst.active_struct = 1
	} else {
		cst.active_struct = 0
	}
	if s.field.Active&ProjectIslands != 0 {
		cst.islands = 1
	} else {
		cst.islands = 0
	}
	if s.field.Active&ProjectGroups != 0 {
		cst.project_groups = 1
	} else {
		cst.project_groups = 0
	}
	if l.depth != 0 {
		cst.group_depth = 1
	} else {
		cst.group_depth = 0
	}
}

func commitCommonState(cst *C.ragel_c_wide_state, s *GrammarStream, r *flowFold) {
	l, v := &s.raw, &s.field.Raw
	st := &l.surfaceState
	l.prevIdent = uint64(cst.prev_ident)
	v.Words = uint64(cst.v_words)
	v.Classes = Class(cst.v_classes)
	l.right = uint64(cst.right)
	l.suffix = uint64(cst.suffix)
	st.window.prev = uint64(cst.win_prev)
	st.window.cur = uint64(cst.win_cur)
	st.window.best = uint64(cst.win_best)
	st.window.end = int(cst.win_end)
	v.Bytes = int(cst.v_bytes)
	v.Atoms = int(cst.v_atoms)
	v.Boundaries = uint32(cst.v_boundaries)
	v.Surface.Trimmed = int(cst.v_trimmed)
	st.leading = int(cst.st_leading)
	v.Surface.Depth = int(cst.v_depth)
	v.Surface.Imbalance = int(cst.v_imbalance)
	l.identStart = int(cst.ident_start)
	l.identRaw = int(cst.ident_raw)
	if cst.cand_dirty != 0 {
		l.candidate = grammarHead{
			span:  GrammarSpan{int(cst.cand_raw_start), int(cst.cand_raw_end), int(cst.cand_start), int(cst.cand_end)},
			word:  WordID(cst.cand_word),
			valid: cst.cand_valid != 0,
			gaps:  byte(cst.cand_gaps),
		}
	}
	v.Expr.Numbers = int(cst.expr_numbers)
	v.Expr.MaxWidth = int(cst.expr_max_width)
	l.expr.gap = GapFlags(cst.expr_gap)
	if cst.expr_val_dirty != 0 {
		if cst.expr_val_kind == 0 {
			l.expr.value = exprOperand{}
		} else {
			l.expr.value = exprOperand{
				span:  GrammarSpan{int(cst.expr_val_raw_start), int(cst.expr_val_raw_end), int(cst.expr_val_start), int(cst.expr_val_end)},
				value: Constant{Numerator: int64(cst.expr_val_num), Denominator: int64(cst.expr_val_den)},
				kind:  GrammarEventKind(cst.expr_val_kind),
				gaps:  GapFlags(cst.expr_val_gaps),
			}
		}
	}
	if cst.expr_quote_dirty != 0 {
		l.expr.quote = GrammarSpan{int(cst.expr_quote_raw_start), int(cst.expr_quote_raw_end), int(cst.expr_quote_start), int(cst.expr_quote_end)}
	}
	for i := 0; i < 8; i++ {
		st.levels[i] = int(cst.levels[i])
		st.counts[i] = int(cst.counts[i])
	}
	r.whole = cst.whole != 0
	l.lastKind = byte(cst.last_kind)
	l.last = byte(cst.last)
	st.previous = byte(cst.st_previous)
	st.utf8 = byte(cst.utf8)
	l.quote = byte(cst.quote)
	l.escape = cst.escape != 0
	st.infix = cst.infix != 0
	st.line = cst.line_comment != 0
	st.block = cst.block_comment != 0
	l.haveIdent = cst.have_ident != 0
	st.maybeLine = cst.maybe_line != 0
	st.priorMarker = cst.prior_marker != 0
	st.dirtyParens = cst.dirty_parens != 0
	st.tail = cst.block_tail != 0
}

func runWideDelayedNative(
	np *widePlanNative,
	s *GrammarStream,
	src []byte,
	pos int,
	r *flowFold,
	hist *rollupState,
	state, fs uint16,
	prev, base int,
	at, first, match, follow, tags byte,
) (int, uint16, uint16, int, int, byte, byte, byte, byte, byte) {
	if np == nil || np.cp == nil || len(src) == 0 {
		return 0, state, fs, prev, base, at, first, match, follow, tags
	}
	ws := s.getWideNativeState()
	cst := &ws.st
	fillCommonState(cst, s, pos, r, state, fs, prev, base, at, first, match, follow, tags)

	k := int(C.ragel_wide_delayed_run(
		np.cp,
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.int(len(src)),
		(*C.intptr_t)(unsafe.Pointer(&hist.wide[0])),
		cst,
	))
	if k == 0 {
		return 0, state, fs, prev, base, at, first, match, follow, tags
	}
	commitCommonState(cst, s, r)
	return k, uint16(cst.state), uint16(cst.fs), int(cst.prev), int(cst.base),
		byte(cst.at), byte(cst.first), byte(cst.match), byte(cst.follow), byte(cst.tags)
}
