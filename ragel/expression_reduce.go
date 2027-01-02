package ragel

type exprOperand struct {
	span  GrammarSpan
	value Constant
	ref   int
	kind  GrammarEventKind
	gaps  GapFlags
}
type expressionFrame struct {
	left        exprOperand
	op          opDefinition
	span        GrammarSpan
	gap         GapFlags
	group, call bool
}
type exprCursor struct {
	stack            [expressionSlots]expressionFrame
	top, groups      int
	value            exprOperand
	number           numberState
	pending          bool
	token            GrammarSpan
	symbol           byte
	gap              GapFlags
	quote            GrammarSpan
	headRef, bodyRef int
}

func (x *exprCursor) reset() {
	x.top, x.groups = 0, 0
	x.pending = false
	x.value = exprOperand{}
	x.number.active = false
	x.gap = 0
	x.quote = GrammarSpan{}
	x.headRef, x.bodyRef = 0, 0
}

func (x *exprCursor) activate(v *ViewFacts) {
	f := &v.Expr
	if f.State == Dormant {
		f.State = NoMatch
	}
	if x.top == 0 {
		f.Activations++
	}
}

func (x *exprCursor) push(s *GrammarStream, v *ViewFacts, f expressionFrame) bool {
	if x.top >= s.plan.expr.limit || (f.group && x.groups >= s.plan.limits.Depth) {
		x.reset()
		s.stats.Recoveries++
		v.Expr.Status |= Overflow | Truncated | Recovered
		v.Status |= Overflow | Truncated | Recovered
		v.Expr.State = Uncertain
		return false
	}
	x.stack[x.top] = f
	x.top++
	if f.group {
		x.groups++
		s.stats.MaxDepth = max(s.stats.MaxDepth, x.groups)
	}
	v.Expr.MaxDepth = max(v.Expr.MaxDepth, x.top)
	x.value = exprOperand{}
	x.gap = 0
	return true
}

func exprSpan(a, b GrammarSpan) GrammarSpan {
	return GrammarSpan{RawStart: a.RawStart, RawEnd: b.RawEnd, Start: a.Start, End: b.End}
}

func (x *exprCursor) reduce(s *GrammarStream, v *ViewFacts) {
	x.top--
	f := &x.stack[x.top]
	a, b := &f.left, &x.value
	op := f.op.code
	if s.plan.expr.overflowOnly {
		kind := GrammarArithmetic
		switch {
		case op == Member:
			if b.kind != GrammarIdentifier {
				v.Expr.Status |= Invalid | Recovered
				s.stats.Recoveries++
				x.reset()
				return
			}
			kind = GrammarMember
		case op == AssignOrEqual && (a.kind == GrammarIdentifier || a.kind == GrammarMember):
			kind = GrammarAssignment
		default:
			if op == AssignOrEqual {
				op = Equal
			}
			if op >= Less && op <= NotEqual {
				kind = GrammarComparison
			}
		}
		x.value = exprOperand{kind: kind}
		return
	}
	kind := GrammarArithmetic
	span := a.span
	if a.kind == 0 {
		span = f.span
	}
	span = exprSpan(span, b.span)
	summary := &v.Expr
	var result Constant
	switch {
	case op == Member:
		if b.kind != GrammarIdentifier {
			v.Expr.Status |= Invalid | Recovered
			s.stats.Recoveries++
			x.reset()
			return
		}
		kind = GrammarMember
		summary.Members++
	case op == AssignOrEqual && (a.kind == GrammarIdentifier || a.kind == GrammarMember):
		kind = GrammarAssignment
		result = b.value
		summary.Assignments++
	default:
		if op == AssignOrEqual {
			op = Equal
		}
		result = evalExpr(op, a.value, b.value)
		if op >= Less && op <= NotEqual {
			kind = GrammarComparison
			switch {
			case !result.Known():
				summary.Unknown++
			case result.Numerator == 0:
				summary.False++
			default:
				summary.True++
			}
		}
	}
	gap := f.gap | a.gaps | b.gaps
	ref := 0
	if s.emitting() {
		ref = s.emit(v, GrammarEvent{Kind: kind, GrammarSpan: span, Head: a.span, Body: b.span, Operator: f.span, Op: op, Value: result, Gap: gap, Left: a.ref, Right: b.ref})
	}
	summary.Reductions++
	summary.Last = result
	summary.Gaps |= gap
	if result.Known() {
		summary.Constants++
	}
	if summary.State != Uncertain {
		summary.State = Committed
	}
	x.value = exprOperand{kind: kind, span: span, value: result, ref: ref, gaps: gap}
}

// drain stops before any surrounding group. Every reduction pops exactly
// one frame. Equal precedence reduces left-to-right unless declared otherwise.
func (x *exprCursor) drain(s *GrammarStream, v *ViewFacts, op opDefinition) {
	for x.top != 0 && x.value.kind != 0 {
		f := &x.stack[x.top-1]
		if f.group || f.op.power < op.power || f.op.power == op.power && op.right {
			break
		}
		x.reduce(s, v)
	}
}

func (x *exprCursor) finish(s *GrammarStream, v *ViewFacts) {
	if x.pending {
		x.flushOperator(s, v)
	}
	if x.number.active {
		x.endNumber(s, v)
	}
	x.boundary(s, v)
}
func (x *exprCursor) boundary(s *GrammarStream, v *ViewFacts) {
	if x.top != 0 {
		x.drain(s, v, opDefinition{})
		if x.top != 0 {
			v.Expr.Status |= Invalid | Recovered
			s.stats.Recoveries++
			if v.Expr.State != Uncertain && v.Expr.State != Committed {
				v.Expr.State = NoMatch
			}
		}
		x.top, x.groups = 0, 0
	}
	x.value = exprOperand{}
	x.gap = 0
}
func (x *exprCursor) operand(s *GrammarStream, v *ViewFacts, a exprOperand) {
	if x.value.kind != 0 {
		x.boundary(s, v)
	}
	if !s.plan.expr.overflowOnly && x.top != 0 {
		a.gaps = x.spacing()
		if a.span.End-a.span.Start != a.span.RawEnd-a.span.RawStart {
			a.gaps |= GapEncoded
		}
	}
	x.value = a
	x.gap = 0
}
func (x *exprCursor) spacing() GapFlags {
	if x.gap == 0 {
		return GapAdjacent
	}
	return x.gap
}

func (x *exprCursor) endNumber(s *GrammarStream, v *ViewFacts) {
	if s.plan.expr.overflowOnly {
		n := &x.number
		n.active = false
		if n.exp && !n.expDigits || n.digits == 0 {
			v.Expr.Status |= Invalid | Recovered
			s.stats.Recoveries++
			x.top, x.groups = 0, 0
			x.value = exprOperand{}
			x.gap = 0
			return
		}
		if x.value.kind != 0 {
			x.boundary(s, v)
		}
		x.value = exprOperand{kind: GrammarNumber}
		x.gap = 0
		return
	}
	c, ok := x.number.finish()
	span := x.number.span
	if !ok {
		v.Expr.Status |= Invalid | Recovered
		s.stats.Recoveries++
		x.top, x.groups = 0, 0
		x.value = exprOperand{}
		x.gap = 0
		return
	}
	v.Expr.Numbers++
	v.Expr.MaxWidth = max(v.Expr.MaxWidth, span.End-span.Start)
	ref := 0
	if s.emitting() {
		ref = s.emit(v, GrammarEvent{Kind: GrammarNumber, GrammarSpan: span, Value: c})
	}
	x.operand(s, v, exprOperand{kind: GrammarNumber, span: span, value: c, ref: ref})
}

func (x *exprCursor) flushOperator(s *GrammarStream, v *ViewFacts) {
	c := s.plan.expr.ops[x.symbol].opChoices
	x.pending = false
	x.operation(s, v, c, x.token)
}

func (x *exprCursor) operation(s *GrammarStream, v *ViewFacts, c opChoices, at GrammarSpan) {
	op := c.after
	if x.value.kind == 0 {
		op = c.before
	}
	if op.code == 0 {
		if x.top != 0 {
			x.boundary(s, v)
		} else {
			x.value = exprOperand{}
			x.gap = 0
		}
		return
	}
	if x.value.kind != 0 {
		x.drain(s, v, op)
	}
	if s.plan.expr.overflowOnly {
		x.push(s, v, expressionFrame{op: op, left: x.value})
		return
	}
	x.activate(v)
	gap := x.spacing()
	if at.RawEnd-at.RawStart != at.End-at.Start {
		gap |= GapEncoded
	}
	v.Expr.Operators++
	if s.emitting() {
		s.emit(v, GrammarEvent{Kind: GrammarOperator, GrammarSpan: at, Op: op.code, Gap: gap})
	}
	x.push(s, v, expressionFrame{op: op, span: at, left: x.value, gap: gap})
}

func (x *exprCursor) open(s *GrammarStream, v *ViewFacts, at GrammarSpan, call bool) {
	if call {
		// Member access binds to the callee, not to the call result.
		for x.top > 0 && x.stack[x.top-1].op.code == Member && x.value.kind != 0 {
			x.reduce(s, v)
		}
	} else if x.value.kind != 0 {
		x.boundary(s, v)
	}
	x.activate(v)
	x.push(s, v, expressionFrame{group: true, call: call, span: at, left: x.value, gap: x.spacing()})
}
func (x *exprCursor) close(s *GrammarStream, v *ViewFacts, at GrammarSpan) {
	x.drain(s, v, opDefinition{})
	x.headRef, x.bodyRef = 0, 0
	if x.top == 0 || !x.stack[x.top-1].group {
		x.boundary(s, v)
		return
	}
	x.top--
	x.groups--
	f := &x.stack[x.top]
	y := &x.value
	if f.call {
		x.headRef, x.bodyRef = f.left.ref, y.ref
		x.value = exprOperand{kind: GrammarCall, span: exprSpan(f.left.span, at), gaps: f.gap | y.gaps}
	} else {
		if y.kind == 0 {
			x.boundary(s, v)
			return
		}
		y.span = exprSpan(f.span, at)
		y.kind = GrammarGroup
		if s.emitting() {
			y.ref = s.emit(v, GrammarEvent{Kind: GrammarGrouped, GrammarSpan: y.span, Left: y.ref, Value: y.value})
		}
	}
	x.gap = 0
}

func (x *exprCursor) addGap(s *GrammarStream, v *ViewFacts, g GapFlags, encoded bool) {
	if g&s.plan.expr.gaps == 0 {
		x.boundary(s, v)
		return
	}
	x.gap |= g
	if encoded {
		x.gap |= GapEncoded
	}
}
func (x *exprCursor) masked(s *GrammarStream, v *ViewFacts, l *grammarLane, b byte, end int, wasQuote bool) {
	if wasQuote {
		if l.quote == 0 && x.quote.End != 0 {
			sp := x.quote
			sp.RawEnd = end
			sp.End = v.Bytes + 1
			x.quote = GrammarSpan{}
			ref := 0
			if s.emitting() {
				ref = s.emit(v, GrammarEvent{Kind: GrammarQuoted, GrammarSpan: sp, Quoted: true})
			}
			x.operand(s, v, exprOperand{span: sp, kind: GrammarQuoted, ref: ref})
		}
		return
	}
	// The first byte of a two-byte comment opener was pending, never
	// committed as an operator. The opener is one gap in the expression.
	x.pending = false
	x.addGap(s, v, GapComment, false)
}

// symbol runs immediately before the identifier/group transitions. A
// true return means the byte belongs exclusively to the numeric token.
func (x *exprCursor) symbolStep(s *GrammarStream, v *ViewFacts, l *grammarLane, b byte, start, end int) bool {
	p := s.plan.expr
	sp := GrammarSpan{start, end, v.Bytes, v.Bytes + 1}
	// A decoder can settle a pending %HH before its two hex digits
	// commit as a number or identifier. Malformed prefixes fall through:
	// their initial digit or letter still belongs to the ordinary lexer.
	if e := &s.escape; e.n == 2 && e.unbound && e.digit >= 0 && v.View == RawView {
		x.number.active = false
		l.haveIdent = false
		if s.emitting() {
			sp.RawStart, sp.Start = e.start, v.Bytes-2
			s.emit(v, GrammarEvent{Kind: GrammarEncodedUnit, GrammarSpan: sp})
		}
		return true
	}
	if x.pending {
		if p.numeric[x.symbol] == numPoint && p.numeric[b] == numDigit && x.value.kind == 0 {
			x.number.start(x.token, 0, true)
			x.pending = false
		} else if tail := p.ops[x.symbol].tail; tail != nil && tail[b] != (opChoices{}) {
			x.pending = false
			x.operation(s, v, tail[b], exprSpan(x.token, sp))
			return true
		} else {
			x.flushOperator(s, v)
		}
	}
	if x.number.active {
		if x.number.take(p, b, sp) {
			return true
		}
		x.endNumber(s, v)
	}
	if l.haveIdent && grammarIdent(b) {
		return false
	}
	if p.numeric[b] == numDigit {
		x.number.start(sp, b, false)
		return true
	}
	if grammarIdent(b) {
		return false
	}
	switch {
	case l.quote != 0:
		x.quote = sp
	case b == p.open:
		call := false
		if l.candidate.valid {
			if s.plan.islands != nil {
				call = v.Bytes-l.candidate.span.End <= s.plan.islands.groups[b].width
			} else if p.callGapMax > 0 {
				call = v.Bytes-l.candidate.span.End <= p.callGapMax
			}
		}
		x.open(s, v, sp, call)
	case b == p.close:
		x.close(s, v, sp)
	case b == p.argument && b != 0:
		if x.top != 0 {
			x.drain(s, v, opDefinition{})
			if x.top > 0 && x.stack[x.top-1].call {
				x.value = exprOperand{}
				x.gap = 0
			} else {
				x.boundary(s, v)
			}
		} else {
			x.value = exprOperand{}
			x.gap = 0
		}
	case gapBit(b) != 0 || b < 32 || b == 127:
		gap := GapSpace
		if b == '\n' || b == '\r' {
			gap = GapLine
		} else if b != ' ' && b != '\t' {
			gap = GapControl
		}
		x.addGap(s, v, gap, end-start != 1)
	default:
		o := &p.ops[b]
		if b == '%' && v.View == RawView && (s.field.Derived.View == PercentView || s.field.Derived.View == FormView) {
			s.escape.unbound = x.value.kind == 0 && o.before.code == 0 && o.tail == nil
		}
		if o.tail != nil || p.numeric[b] == numPoint || s.plan.surface != nil && (len(s.plan.surface.LineOpen) > 0 && b == s.plan.surface.LineOpen[0] || len(s.plan.surface.BlockOpen) > 0 && b == s.plan.surface.BlockOpen[0]) {
			x.pending = true
			x.token = sp
			x.symbol = b
		} else {
			x.operation(s, v, o.opChoices, sp)
		}
	}
	return false
}
