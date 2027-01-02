package morpheme

import "unicode/utf8"

// EscapedOperand borrows one reduced value and its exact original
// coordinates. Bytes are only valid until Reset. A second, independent
// grammar must establish what the value means in the enclosing record.
type EscapedOperand struct {
	Bytes            []byte
	RawStart, RawEnd uint32
	Transform        TransformMask
	Nested           bool
	// SeparatorTransform retains the source of separators that would
	// otherwise be indistinguishable after the operand reduction.
	SeparatorTransform TransformMask
}

// The observer follows one transport view, including the shared prefix
// before the first fork. It accepts the first assignment on the opening
// line only. The decoder uses the ordinary, strict percent production.
type operandObserver struct {
	decoder             derivedDecoder
	pair                pairObserver
	data                [MaxTransferToken]byte
	start, end          uint32
	n                   uint16
	separators          TransformMask
	closed, bad, nested bool
	whole, extraEqual   bool
}

// ObserveEscapedOperand enables optional value reduction for this field.
// Call immediately after Reset, before the first chunk.
func (w *Workspace) ObserveEscapedOperand() {
	if !w.cfg.EnableDerivedView || w.finished || w.rawPos != 0 || w.curFieldID != 0 || w.cfg.HypothesisDecode ||
		!w.cfg.DeclaredOnly && w.cfg.Mode != ModePayload {
		return
	}
	if w.cfg.Budget.MaxDerivedViews == 0 {
		w.Status |= StatusOverflowViews | StatusPartial
		return
	}
	if k := w.cfg.Budget.MaxParallelCandidates; k != 0 && k < 2 {
		w.Status |= StatusOverflowCandidates | StatusPartial
		return
	}
	w.observeOperand = true
	w.operand = operandObserver{}
}

// ObserveEscapedFormValue opts into one compact form value instead of an
// assignment in a line record. The outer layer must itself be a declared
// form or query. Neither physical lane can consume the other's escapes.
func (w *Workspace) ObserveEscapedFormValue() {
	if w.rawPos != 0 || w.finished || w.curFieldID != 0 || !w.cfg.DeclaredOnly ||
		(w.cfg.Mode != ModeQuery && w.cfg.Mode != ModeForm) {
		return
	}
	w.ObserveEscapedOperand()
	if w.observeOperand {
		o := &w.operand
		o.whole = true
		o.decoder.reset(ModeForm, false, w.cfg.Budget.MaxDecodeBytes)
		o.decoder.declaredOnly = true
	}
}

func (o *operandObserver) emit(ev runeEvent) {
	if o.bad {
		return
	}
	if o.pair.active {
		o.emitLinePair(ev)
		return
	}
	if !ev.validUTF8 || ev.r < ' ' || ev.r == 0x7f || ev.r == '%' && ev.transform&TransformURLPercent == 0 ||
		ev.transform & ^(TransformURLPercent|TransformFormPlus|TransformUnicodeCompat) != 0 {
		o.bad = true
		return
	}
	if ev.r == '/' || ev.r == '\\' {
		o.separators |= ev.transform
	}
	o.nested = o.nested || ev.r == '%'
	n := utf8.RuneLen(ev.r)
	if n < 1 || int(o.n)+n > len(o.data) {
		o.bad = true
		return
	}
	o.n += uint16(utf8.EncodeRune(o.data[o.n:], ev.r))
}

func (w *Workspace) collectOperand(o *operandObserver, l *laneLexer, ev runeEvent) {
	if o.bad || o.closed {
		return
	}
	if w.cfg.DeclaredOnly && w.derivedForked {
		if l.view == ViewRaw {
			return
		}
	} else if l.view != ViewRaw {
		return
	}
	if o.pair.active {
		w.collectLinePair(o, l, ev)
		return
	}
	if l.fieldID != 0 || !ev.validUTF8 || ev.r < ' ' || ev.r >= 0x7f ||
		ev.transform & ^(TransformURLPercent|TransformFormPlus|TransformJSONEscape) != 0 {
		o.bad = true
		return
	}
	if o.whole {
		// The inner spelling must start with a transported escape.
		// A real space or a bare assignment is a different production.
		if o.end == 0 && (ev.r != '%' || ev.transform != TransformURLPercent) || ev.r == ' ' || ev.r == '=' {
			o.bad = true
			return
		}
	} else if o.start == 0 {
		if ev.r == '=' {
			o.start, o.end = ev.rawEnd, ev.rawEnd
			o.decoder.reset(ModeQuery, false, w.cfg.Budget.MaxDecodeBytes)
			o.decoder.declaredOnly = true
		}
		return
	}
	if ev.rawStart != o.end {
		o.bad = true
		return
	}
	if ev.r == ' ' {
		o.close()
	} else {
		o.extraEqual = o.extraEqual || ev.r == '='
		if ev.r == '&' || ev.r == '#' || ev.r == '?' {
			o.bad = true
			return
		}
		o.end = ev.rawEnd
		// Never carry outer escape flags into the inner grammar.
		ev.transform = 0
		o.decoder.feedRawRune(ev, o.emit)
	}
	w.checkOperandBudget(o)
}

func (w *Workspace) checkOperandBudget(o *operandObserver) {
	if o.decoder.drv.overflowed || w.cfg.Budget.MaxDecodeBytes != 0 && uint32(o.n) > w.cfg.Budget.MaxDecodeBytes {
		w.Status |= StatusOverflowViews | StatusPartial
		o.bad = true
	}
}

func (o *operandObserver) close() {
	o.closed = true
	if o.decoder.flushEOF(o.emit) || o.decoder.pendingControl != 0 {
		o.bad = true
	}
}

// EscapedFormValue borrows one strictly smaller hypothetical spelling. A
// partial escape, further nesting or a transport boundary within the
// input invalidates it. The original atom stream remains unchanged.
func (w *Workspace) EscapedFormValue() (EscapedOperand, bool) {
	o := &w.operand
	const pair = TransformURLPercent | TransformFormPlus
	if !w.observeOperand || !o.whole || !o.closed || o.bad || o.nested || o.n == 0 ||
		o.end != w.rawPos || uint32(o.n) >= o.end || o.decoder.applied != pair || !w.DeclaredTransportOnly() {
		return EscapedOperand{}, false
	}
	return EscapedOperand{Bytes: o.data[:o.n:o.n], RawEnd: o.end, Transform: pair | TransformHypothesis}, true
}

// EscapedSection returns only complete, length-reducing operands inside
// a closed initial section. The caller must check both the parameter
// boundary and its owning grammar against the returned line terms.
func (w *Workspace) EscapedSection() (LineRecord, EscapedOperand, bool) {
	o := &w.operand
	if !w.observeOperand || o.pair.active || o.whole || !o.closed || o.bad || o.n == 0 || uint32(o.n) >= o.end-o.start ||
		o.decoder.applied&TransformURLPercent == 0 || w.cfg.DeclaredOnly && w.DerivedChanged() && !w.DeclaredTransportOnly() {
		return LineRecord{}, EscapedOperand{}, false
	}
	r, ok := w.recordWithOperand(true, o)
	if !ok {
		return LineRecord{}, EscapedOperand{}, false
	}
	return r, EscapedOperand{Bytes: o.data[:o.n:o.n], RawStart: o.start, RawEnd: o.end, Transform: o.decoder.applied, Nested: o.nested, SeparatorTransform: o.separators}, true
}

// EscapedBinding is a compact path and one named operand. Head and Key
// are the outer terms. Value is reduced from that assignment only and
// always has a strictly shorter spelling than its source. The data is
// borrowed until Reset.
type EscapedBinding struct {
	Head  []Atom
	Key   Atom
	Value EscapedOperand
}

// CompleteEscapedBinding joins the existing assignment observer to an
// adjacent path and question separator in the declared transport. Extra
// assignments, fragments, gaps in the parent, and residual escapes do
// not constitute one complete binding.
func (w *Workspace) CompleteEscapedBinding() (EscapedBinding, bool) {
	o := &w.operand
	if !w.observeOperand || !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 ||
		o.pair.active || o.whole || o.bad || o.extraEqual || !o.closed || o.nested || o.start == 0 || o.n == 0 || o.end <= o.start || o.end != w.rawPos ||
		uint32(o.n) >= o.end-o.start || o.decoder.applied != TransformURLPercent ||
		w.curFieldID > 1 || w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos {
		return EscapedBinding{}, false
	}
	ln := &w.lanes[0]
	if w.cfg.DeclaredOnly && w.DerivedChanged() {
		if !w.DeclaredTransportOnly() {
			return EscapedBinding{}, false
		}
		ln = &w.lanes[1]
	}
	if ln.fences.seen || ln.totalAtoms != uint32(ln.retainedAtomN) {
		return EscapedBinding{}, false
	}
	atoms := ln.retainedAtoms[:ln.retainedAtomN]
	var pos uint32
	for i, a := range atoms {
		if a.FieldID != 0 || a.RawStart != pos || a.RawEnd > o.start || a.RawEnd <= pos ||
			a.Flags&(AtomFlagComplete|AtomFlagNonASCII) != AtomFlagComplete ||
			a.Transform & ^(TransformURLPercent|TransformFormPlus|TransformJSONEscape) != 0 {
			return EscapedBinding{}, false
		}
		pos = a.RawEnd
		if pos != o.start {
			continue
		}
		if i < 3 || a.Op != OpEq || a.ViewEnd-a.ViewStart != 1 || i+1 >= len(atoms) || atoms[i+1].RawStart != pos {
			return EscapedBinding{}, false
		}
		q, key := atoms[i-2], atoms[i-1]
		if q.Kind != AtomSeparator || q.Roles&RoleWildcard == 0 || q.ViewEnd-q.ViewStart != 1 ||
			!key.IsIdentifierLike() || key.Roles&RoleVarSigil != 0 {
			return EscapedBinding{}, false
		}
		if _, n := w.identifierName(key); n == 0 {
			return EscapedBinding{}, false
		}
		v := EscapedOperand{Bytes: o.data[:o.n:o.n], RawStart: o.start, RawEnd: o.end, Transform: o.decoder.applied}
		return EscapedBinding{Head: atoms[: i-2 : i-2], Key: key, Value: v}, true
	}
	return EscapedBinding{}, false
}
