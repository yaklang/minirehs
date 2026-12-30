package morpheme

// EscapedLinePair is a bounded pair of printable rows separated by a
// transport-escaped CRLF. A final CRLF, when present, must have the same
// origin. All offsets are in the enclosing raw field. The rows borrow
// the workspace until Reset. Neither row implies a particular language.
type EscapedLinePair struct {
	First, Second                LiteralForm
	BreakStart, BreakEnd, RawEnd uint32
	Terminated, Outer            bool
	BreakTransform               TransformMask
	// One gap from omitted format marks or a null in the second row is
	// evidence of interruption, never a literal part of an identifier.
	InterruptedStart, InterruptedEnd uint32
	BeforeTerm                       uint8
}

type pairObserver struct {
	value                   EscapedLinePair
	active, pending, second bool
}

// ObserveEscapedLinePair selects this production in place of an escaped
// assignment. The declared enclosing transport is consumed first. At
// most one strict percent hypothesis then shares the operand decoder.
func (w *Workspace) ObserveEscapedLinePair() {
	if w.observeOperand {
		return
	}
	w.ObserveEscapedOperand()
	if w.observeOperand {
		o := &w.operand
		o.pair.active = true
		o.decoder.reset(ModeQuery, false, w.cfg.Budget.MaxDecodeBytes)
		o.decoder.declaredOnly = true
	}
}

func (w *Workspace) collectLinePair(o *operandObserver, l *laneLexer, ev runeEvent) {
	const allowed = TransformURLPercent | TransformFormPlus | TransformJSONEscape
	// Keep a declared interruption separate from the normalized
	// spelling. It cannot create a line or bridge two input fields.
	p := &o.pair.value
	const hidden = TransformUnicodeCompat | TransformControl
	if p.Outer && p.BreakTransform == TransformJSONEscape && o.pair.second && !o.pair.pending &&
		!p.Terminated && p.InterruptedEnd == 0 && ev.validUTF8 && l.fieldID == 0 {
		if ev.rawStart == o.end && ev.r == 0 && ev.transform == TransformJSONEscape && ev.rawEnd > o.end {
			p.InterruptedStart, p.InterruptedEnd, p.BeforeTerm = ev.rawStart, ev.rawEnd, uint8(p.Second.Len())
			o.end, p.RawEnd = ev.rawEnd, ev.rawEnd
			return
		}
		if ev.rawStart > o.end && ev.transform&hidden == hidden && (isASCIIAlpha(ev.r) || isASCIIDigit(ev.r)) {
			p.InterruptedStart, p.InterruptedEnd, p.BeforeTerm = o.end, ev.rawStart, uint8(p.Second.Len())
			o.end, p.RawEnd = ev.rawStart, ev.rawStart
			ev.transform &^= hidden
		}
	}
	if l.fieldID != 0 || !ev.validUTF8 || ev.transform & ^allowed != 0 || ev.rawStart != o.end ||
		ev.rawEnd <= ev.rawStart || ev.r >= 0x7f || ev.r == '+' {
		o.bad = true
		return
	}
	o.end = ev.rawEnd
	if ev.r < ' ' {
		// Only a complete break decoded by the declared container
		// may be used directly. It cannot finish an inner escape.
		if (ev.transform != TransformURLPercent && ev.transform != TransformJSONEscape) || (ev.r != '\r' && ev.r != '\n') ||
			o.decoder.drv.state != drvNormal || o.decoder.applied != 0 {
			o.bad = true
			return
		}
		o.pair.value.Outer = true
		o.emitLinePair(ev)
	} else {
		ev.transform = 0
		o.decoder.feedRawRune(ev, o.emit)
	}
	w.checkOperandBudget(o)
}

func (o *operandObserver) emitLinePair(ev runeEvent) {
	s := &o.pair
	p := &s.value
	if !ev.validUTF8 || ev.transform & ^(TransformURLPercent|TransformJSONEscape) != 0 || ev.r == '%' || ev.r > 126 ||
		p.Terminated || ev.rawStart != p.RawEnd || ev.rawEnd <= ev.rawStart ||
		p.Outer && o.decoder.applied != 0 || o.n >= MaxTransferToken {
		o.bad = true
		return
	}
	o.n++
	p.RawEnd = ev.rawEnd
	row := &p.First
	if s.second {
		row = &p.Second
	}
	if s.pending {
		if ev.r != '\n' || ev.transform != p.BreakTransform {
			o.bad = true
			return
		}
		s.pending = false
		if s.second {
			p.Terminated = true
		} else {
			p.BreakEnd = ev.rawEnd
			s.second = true
		}
		return
	}
	if ev.r == '\r' {
		if ev.transform == 0 || (s.second && (ev.transform != p.BreakTransform || p.InterruptedEnd == ev.rawStart)) || row.Len() == 0 || row.gap {
			o.bad = true
			return
		}
		if !s.second {
			p.BreakStart, p.BreakTransform = ev.rawStart, ev.transform
		}
		s.pending = true
		return
	}
	if ev.r < ' ' || ev.r == ' ' && row.Len() == 0 {
		o.bad = true
		return
	}
	row.feed(ev.r)
	o.bad = row.unsupported
}

// CompleteEscapedLinePair rejects raw line breaks, arbitrary nested
// escapes, a third row, gaps at the ends and any unowned transport data.
func (w *Workspace) CompleteEscapedLinePair() *EscapedLinePair {
	o := &w.operand
	p := &o.pair.value
	if !w.finished || !w.observeOperand || !o.pair.active || !o.closed || o.bad || o.pair.pending ||
		!o.pair.second || p.Second.Len() == 0 || p.Second.gap || p.InterruptedEnd == p.RawEnd || p.RawEnd != w.rawPos ||
		w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 || w.curFieldID > 1 ||
		w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos || w.lanes[0].fences.seen ||
		w.cfg.DeclaredOnly && w.DerivedChanged() && !w.DeclaredTransportOnly() && !w.singleFormatGap(p) {
		return nil
	}
	return p
}

func (w *Workspace) singleFormatGap(p *EscapedLinePair) bool {
	return p.InterruptedEnd > p.InterruptedStart && p.Outer && p.BreakTransform == TransformJSONEscape &&
		w.cfg.Mode == ModeJSON && w.derived.applied == TransformJSONEscape|TransformControl|TransformUnicodeCompat
}
