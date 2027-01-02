package morpheme

// ScalarExpression is a whole-field arithmetic expression or a single
// projected numeric value. Groups count enclosing, independently closed
// delimiters. Gaps refer to opposite sides of the same operator.
type ScalarExpression struct {
	RawStart, RawEnd  uint32
	View              ViewKind
	Projection        bool
	Groups            uint8
	WordOperator      bool
	Operator          OperatorCode
	LeftGap, RightGap BoundaryMask
	Truth             EvalTruth
}

func (w *Workspace) EffectiveScalarExpression() (s ScalarExpression, ok bool) {
	a, b, _, complete := w.CompleteSymbolicField()
	if !complete || len(a) < 3 {
		return s, false
	}
	for i, t := range a {
		if t.FieldID != 0 || t.Flags&AtomFlagComplete == 0 || b[i].BlocksReduction() ||
			b[i].KindMask&(BoundLineBreak|BoundUnparseable|BoundDocRegion|BoundParameter) != 0 {
			return s, false
		}
	}
	s.View = a[0].View
	comps := w.EffectiveComposites()
	if len(a) == 3 && a[0].IsNumeric() && a[2].IsNumeric() && a[1].Roles&RoleArithOp != 0 {
		if len(comps) != 1 {
			return s, false
		}
		c := comps[0]
		if c.Kind != CompArithmeticExpr || c.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete ||
			c.RawStart != a[0].RawStart || c.RawEnd != a[2].RawEnd || c.Op != a[1].Op {
			return s, false
		}
		s.RawStart, s.RawEnd = c.RawStart, c.RawEnd
		s.Operator, s.Truth = c.Op, c.Truth
		s.WordOperator = a[1].Kind == AtomKeywordCandidate
		s.LeftGap, s.RightGap = b[1].EffectiveKindMask(), b[2].EffectiveKindMask()
		return s, true
	}
	// Each new pair must have reduced as a group, not a call. The
	// stack commits inner groups first, so consume the tape backwards.
	for len(a) > 2 && a[0].Roles&RoleParenOpen != 0 && a[len(a)-1].Roles&RoleParenClose != 0 {
		if len(comps) == 0 {
			return s, false
		}
		c := comps[len(comps)-1]
		if c.Kind != CompGroupExpr || c.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete ||
			c.RawStart != a[0].RawStart || c.RawEnd != a[len(a)-1].RawEnd {
			return s, false
		}
		s.Groups++
		a = a[1 : len(a)-1]
		comps = comps[:len(comps)-1]
	}
	if len(a) != 2 || a[0].Roles&RoleProjection == 0 || !a[1].IsNumeric() || a[1].Flags&AtomFlagFiniteExact == 0 || len(comps) != 0 {
		return s, false
	}
	for _, p := range w.EffectiveProjections() {
		if p.RawStart == a[0].RawStart && p.RawEnd == a[1].RawEnd {
			s.RawStart, s.RawEnd, s.Projection = p.RawStart, p.RawEnd, true
			return s, true
		}
	}
	return s, false
}
