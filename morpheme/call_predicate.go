package morpheme

// CallPredicate links a logical operator to a comparison on a nested
// application. Leaf is a closed nullary call or a projected symbol
// bound to Source. Modifier is optional on a row. Each enclosing call takes
// the previous result as its first argument and only scalar parameters
// thereafter. No symbol lookup or execution is implied.
type CallPredicate struct {
	RawStart, RawEnd                            uint32
	View                                        ViewKind
	Outer, Leaf, Source, Modifier               Atom
	Comparison                                  OperatorCode
	Depth, Parameters                           uint8
	NamedInput, Projection, Escaped, Terminated bool
	Row                                         bool
}

// EffectiveCallPredicate refines an existing predicate island using its
// own retained operands. Require a complete field and a single view.
// The loop descends through calls, then consumes the closing edges in
// reverse nesting order. No source bytes, recursion or new stack.
func (w *Workspace) EffectiveCallPredicate() (CallPredicate, bool) {
	a, gaps, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 9 {
		return CallPredicate{}, false
	}
	var c CallPredicate
	i := 0
	if a[0].IsIdentifierLike() && a[1].Op == OpEq {
		c.NamedInput = true
		i = 2
	}
	if !scalarNumber(&a[i]) {
		return CallPredicate{}, false
	}
	i++
	if a[i].Kind == AtomQuote || a[i].Kind == AtomBracketClose {
		c.Escaped = true
		i++
	}
	if !a[i].IsIdentifierLike() || a[i].Op != OpAnd && a[i].Op != OpOr && a[i].Op != OpXor {
		return CallPredicate{}, false
	}
	for _, g := range w.EffectiveIslands() {
		b, h := g.Binding, g.Head
		if h.Kind != CompPredicateFragment || h.FieldID != 0 || h.Op != a[i].Op || h.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete ||
			b.EdgeAfterPhrase || b.QualifiedEdge || b.OperatorStart != a[i].RawStart || b.OperatorEnd != a[i].RawEnd ||
			b.OperandStart != a[i+1].RawStart || b.OperandEnd != h.RawEnd || c.Escaped != (h.Flags&CompFlagLeftExternalOpen != 0) {
			continue
		}
		if c.Escaped && (b.Edge != a[i-1].Kind || b.EdgeStart != a[i-1].RawStart) {
			continue
		}
		end := len(a)
		for end > i+1 && a[end-1].RawStart >= h.RawEnd {
			end--
		}
		if end <= i+1 || a[end-1].RawEnd != h.RawEnd || end < len(a) && (!b.Terminated || a[end].Kind != AtomCommentBoundary) {
			continue
		}
		valid := true
		for j, t := range a[:end] {
			if gaps[j].BlocksReduction() || t.FieldID != h.FieldID || t.Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		c.RawStart, c.RawEnd, c.View, c.Terminated = a[0].RawStart, h.RawEnd, g.View, b.Terminated
		if c.comparison(a[i+1 : end]) {
			return c, true
		}
		break
	}
	return CallPredicate{}, false
}

func scalarNumber(a *Atom) bool {
	return a.IsNumeric() && a.Kind != AtomNumberSequence && a.Kind != AtomNonCanonicalNumber
}

func boundName(a Atom) bool {
	return a.IsIdentifierLike() && a.Op == OpNone && a.Roles&RoleKeyword == 0
}

func (c *CallPredicate) comparison(a []Atom) bool {
	if len(a) < 7 {
		return false
	}
	c.Outer = a[0]
	i := 0
	for i+2 < len(a) && a[i].IsIdentifierLike() && a[i].Op == OpNone && a[i+1].Roles&RoleParenOpen != 0 {
		if c.Depth >= MaxExprStackDepth {
			return false
		}
		c.Leaf = a[i]
		c.Depth++
		i += 2
		if a[i].Roles&RoleParenClose != 0 {
			break
		}
		if a[i].Roles&RoleParenOpen != 0 && i+1 < len(a) && a[i+1].Roles&RoleProjection != 0 {
			if c.Projection || i+4 >= len(a) {
				return false
			}
			c.Projection = true
			i += 2
			// A row projection has no innermost call. Its closing
			// edge belongs to the projection itself, not its consumer.
			if a[i+1].Roles&RoleSourceClause != 0 {
				if !boundName(a[i]) || !boundName(a[i+2]) {
					return false
				}
				c.Row, c.Leaf, c.Source = true, a[i], a[i+2]
				i += 3
				if i+1 < len(a) && a[i].Roles&RoleKeyword != 0 && a[i].Op == OpNone && a[i+1].Kind == AtomInteger && a[i+1].Flags&AtomFlagFiniteExact != 0 {
					c.Modifier = a[i]
					i += 2
				}
				break
			}
			if a[i+2].Roles&RoleParenClose == 0 {
				return false
			}
		}
	}
	remaining := c.Depth
	if !c.Row {
		if c.Depth < 2 || i >= len(a) || a[i].Roles&RoleParenClose == 0 {
			return false
		}
		remaining--
		i++
	}
	if c.Projection {
		if i >= len(a) || a[i].Roles&RoleParenClose == 0 {
			return false
		}
		i++
	}
	for ; remaining > 0; remaining-- {
		for i+1 < len(a) && a[i].Kind == AtomComma && scalarNumber(&a[i+1]) {
			c.Parameters++
			i += 2
		}
		if i >= len(a) || a[i].Roles&RoleParenClose == 0 {
			return false
		}
		i++
	}
	if i+1 >= len(a) || a[i].Op < OpEq || a[i].Op > OpGte || a[i].Roles&RoleCmpOp == 0 {
		return false
	}
	c.Comparison = a[i].Op
	i++
	if c.Escaped && a[i].Kind == AtomQuote {
		i++
	}
	return i+1 == len(a) && (scalarNumber(&a[i]) || a[i].Kind == AtomStringLiteralCandidate)
}

// CallNullTest is a postfix test on one application. A boundary,
// connective, call and test must belong to the same predicate island.
// Terminal is the punctuation ending a simple final quoted argument.
// The result of the application, and hence of the test, is unknown.
type CallNullTest struct {
	RawStart, RawEnd uint32
	View             ViewKind
	Arguments        uint8
	Terminal         byte
	Negated          bool
}

// EffectiveCallNullTest uses only complete retained terms. It does not
// combine a test from a neighbouring expression with an unrelated call.
func (w *Workspace) EffectiveCallNullTest() (CallNullTest, bool) {
	a, gaps, values, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 10 || w.DerivedChanged() && !w.DeclaredTransportOnly() {
		return CallNullTest{}, false
	}
	n := len(a) - 1
	if !scalarNumber(&a[0]) || a[1].Kind != AtomQuote || a[1].Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 ||
		a[1].Flags&AtomFlagUnclosedQuote == 0 || a[0].ViewEnd != a[1].ViewStart ||
		!a[2].IsIdentifierLike() || (a[2].Op != OpAnd && a[2].Op != OpOr && a[2].Op != OpXor) ||
		!boundName(a[3]) || a[4].Roles&RoleParenOpen == 0 || a[n].Kind != AtomCommentBoundary ||
		a[n].Roles&RoleSuffixOp == 0 || a[n-1].Roles&RoleNullLiteral == 0 {
		return CallNullTest{}, false
	}
	test := n - 2
	c := CallNullTest{RawStart: a[0].RawStart, RawEnd: a[n-1].RawEnd, View: a[0].View}
	if a[test].Op == OpNot && a[test].IsIdentifierLike() {
		test--
		c.Negated = true
	}
	if a[test].Op != OpIs || !a[test].IsIdentifierLike() || a[test-1].Roles&RoleParenClose == 0 || test < 7 || test%2 == 0 {
		return CallNullTest{}, false
	}
	const broken = BoundHTTPField | BoundLineBreak | BoundDocRegion | BoundTruncation | BoundUnparseable | BoundControlChar
	for i := range a {
		if a[i].FieldID != 0 || a[i].Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete ||
			gaps[i].BlocksReduction() || gaps[i].KindMask&broken != 0 || i < n && gaps[i].KindMask&BoundCommentCandidate != 0 {
			return CallNullTest{}, false
		}
	}
	j := 0
	for i := 5; i < test-1; i += 2 {
		if i != 5 && a[i-1].Kind != AtomComma {
			return CallNullTest{}, false
		}
		t := a[i]
		switch {
		case t.Kind == AtomStringLiteralCandidate:
			if j >= len(values) || values[j].RawStart != t.RawStart || values[j].RawEnd != t.RawEnd ||
				values[j].OpaqueEscape || t.Flags&AtomFlagUnclosedQuote != 0 {
				return CallNullTest{}, false
			}
			if i == test-2 {
				c.Terminal = values[j].terminal
			}
			if !values[j].IsName() && c.Terminal == 0 {
				return CallNullTest{}, false
			}
			j++
		case boundName(t), scalarNumber(&t):
		default:
			return CallNullTest{}, false
		}
		c.Arguments++
	}
	if j != len(values) {
		return CallNullTest{}, false
	}
	for _, g := range w.EffectiveIslands() {
		h, b := g.Head, g.Binding
		if h.Kind == CompPredicateFragment && h.FieldID == 0 && h.Op == a[2].Op && h.RawEnd == c.RawEnd &&
			h.Flags&(CompFlagInsideDocFence|CompFlagComplete|CompFlagLeftExternalOpen) == CompFlagComplete|CompFlagLeftExternalOpen &&
			g.FragMask.Has(FragLeftOpenFragment) && b.LeftNumeric && b.Terminated && b.Edge == AtomQuote &&
			!b.EdgeAfterPhrase && !b.QualifiedEdge && b.EdgeStart == a[1].RawStart &&
			b.OperatorStart == a[2].RawStart && b.OperatorEnd == a[2].RawEnd && b.OperandStart == a[3].RawStart && b.OperandEnd == c.RawEnd {
			return c, true
		}
	}
	return CallNullTest{}, false
}

// GuardedCall binds a comparison to a neighbouring unary application.
// The comparison alone has a truth value. Neither the intervening word
// nor the callee carries language-specific meaning in the reducer.
type GuardedCall struct {
	RawStart, RawEnd uint32
	View             ViewKind
	Truth            EvalTruth
	Modifier         OperatorCode
	Transform        TransformMask
	Argument         int64
	name, word       [MaxVerifySpanBytes]byte
	n, m             uint8
}

func (g *GuardedCall) CalleeIs(s string) bool {
	return g.n != 0 && eqFoldSlice(g.name[:g.n], s)
}
func (g *GuardedCall) ModifierIs(s string) bool {
	return g.m != 0 && eqFoldSlice(g.word[:g.m], s)
}

// EffectiveGuardedCall returns one closed suffix owned by a scalar or
// its assignment. Verified names survive rotation of the symbol table.
func (w *Workspace) EffectiveGuardedCall() *GuardedCall {
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 ||
		w.curFieldID > 1 || w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos {
		return nil
	}
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		ln = &w.lanes[1]
	}
	g := &ln.sequences.guarded
	if g.RawEnd == 0 || ln.fences.seen {
		return nil
	}
	return g
}

// callWitness preserves two reduced children even when a larger expression
// becomes the head of their island. Offsets are scoped to one comparison
// in one lane. A later comparison invalidates both children.
type callWitness struct {
	inputStart, operatorStart, testEnd uint32
	callStart, callEnd                 uint32
	op                                 OperatorCode
}

func (s *sequenceState) observeCallWitness(h CompositeAtom, b Binding) {
	if h.FieldID != 0 || h.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete || s.relation.RawEnd == 0 {
		return
	}
	t := &s.witness
	if h.Kind == CompFunctionCall {
		t.callStart, t.callEnd = h.RawStart, h.RawEnd
		return
	}
	r := &s.relation
	if b.Numeric && b.OperandStart == r.RawStart && b.OperandEnd == r.RawEnd &&
		b.OperandTruth == r.Truth && h.RawEnd == r.RawEnd {
		t.inputStart, t.operatorStart, t.testEnd, t.op = h.RawStart, b.OperatorStart, h.RawEnd, h.Op
	}
}

// At the suffix boundary the comparison and call have both reduced.
// Consume only the edges between them, plus the verified input owner.
func (ln reductionLane) bindGuardedCall(end Atom, rel CompositeAtom) {
	s := &ln.sequences.guarded
	n := int(ln.ringCount)
	if s.RawEnd != 0 || n < 11 || end.FieldID != 0 || end.Kind != AtomCommentBoundary {
		return
	}
	at := func(i int) *Atom { return &ln.atomRing[(int(ln.ringHead)+AtomRingSize-1-i)%AtomRingSize] }
	// In reverse order: terminator, close, integer, open, name, modifier.
	if at(1).Roles&RoleParenClose == 0 || at(2).Kind != AtomInteger || at(2).Flags&AtomFlagFiniteExact == 0 ||
		at(3).Roles&RoleParenOpen == 0 || !boundName(*at(4)) || !at(5).IsIdentifierLike() ||
		at(6).RawEnd != rel.RawEnd || at(1).ViewEnd != end.ViewStart {
		return
	}
	left := 6
	for left+2 < n && at(left).RawStart > rel.RawStart {
		left++
	}
	if left+2 >= n || at(left).RawStart != rel.RawStart || !scalarNumber(at(left+2)) {
		return
	}
	op := at(left + 1)
	if op.Op != OpAnd && op.Op != OpOr && op.Op != OpXor {
		return
	}
	start := left + 2
	if at(start).RawStart != 0 {
		if start+2 >= n || at(start+1).Op != OpEq || !boundName(*at(start + 2)) ||
			at(start+2).ViewEnd != at(start+1).ViewStart || at(start+1).ViewEnd != at(start).ViewStart {
			return
		}
		start += 2
		if at(start).RawStart != 0 && (start+1 >= n || at(start+1).Kind != AtomSeparator ||
			at(start+1).Roles&RoleWildcard == 0 || at(start+1).ViewEnd != at(start).ViewStart) {
			return
		}
	}
	seen := &ln.sequences.witness
	if seen.inputStart != at(start).RawStart || seen.operatorStart != op.RawStart || seen.op != op.Op ||
		seen.testEnd != rel.RawEnd || seen.callStart != at(4).RawStart || seen.callEnd != at(1).RawEnd {
		return
	}
	out := GuardedCall{RawStart: at(left + 2).RawStart, RawEnd: end.RawEnd, View: end.View, Truth: rel.Truth, Modifier: at(5).Op, Argument: at(2).IntVal}
	const broken = BoundHTTPField | BoundLineBreak | BoundDocRegion | BoundControlChar | BoundUnparseable | BoundTruncation
	for j := 0; j <= start; j++ {
		t, b := at(j), &ln.boundRing[(int(ln.ringHead)+AtomRingSize-1-j)%AtomRingSize]
		if t.FieldID != 0 || t.Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete || b.BlocksReduction() ||
			b.KindMask&broken != 0 || j > 0 && b.KindMask&BoundCommentCandidate != 0 ||
			(j == 4 || j == 5) && b.KindMask&BoundWhitespace == 0 {
			return
		}
		out.Transform |= t.Transform | b.Transform
	}
	const permitted = TransformURLPercent | TransformFormPlus | TransformJSONEscape | TransformUnicodeCompat
	if out.Transform & ^permitted != 0 {
		return
	}
	out.name, out.n = ln.targetName(*at(4))
	out.word, out.m = ln.targetName(*at(5))
	if out.n != 0 && out.m != 0 {
		*s = out
	}
}
