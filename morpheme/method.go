package morpheme

// MemberCall is a closed application of a named member to a literal,
// optionally extended by a single symbolic operand. Both names retain
// their spelling. No inferred member, receiver or argument crosses a
// transport boundary.
type MemberCall struct {
	RawStart, RawEnd         uint32
	OperandStart, OperandEnd uint32
	FieldID                  uint16
	View                     ViewKind
	Appended                 bool
	Argument                 LiteralForm
	receiver, method         [MaxVerifySpanBytes]byte
	receiverLen, methodLen   uint8
}

// Named requires an exact case-sensitive pair of verified identifiers.
func (m *MemberCall) Named(receiver, method string) bool {
	return m.receiverLen > 0 && m.methodLen > 0 &&
		string(m.receiver[:m.receiverLen]) == receiver && string(m.method[:m.methodLen]) == method
}

// EffectiveMemberCall returns a whole-field application on the selected
// lane. A later statement, incomplete token or inferred decode invalidates
// a whole-field proof. The result is borrowed until the next Reset.
func (w *Workspace) EffectiveMemberCall() *MemberCall {
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		ln = &w.lanes[1]
	}
	m := &ln.method
	if m.methodLen == 0 {
		return nil
	}
	a, _, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 6 {
		return nil
	}
	n := len(a)
	if a[n-1].Kind == AtomStatementBoundary && a[n-1].ViewStart == a[n-2].ViewEnd {
		n--
	}
	if a[n-1].RawEnd != m.RawEnd {
		return nil
	}
	return m
}

// Called at the existing call reduction. The bounded literal register
// still belongs to the sole argument. An additional quote, expression
// or statement cannot silently replace that register.
func (ln reductionLane) bindMethod(c CompositeAtom) {
	n := int(ln.totalAtoms)
	if c.RawStart != 0 || n != 6 && n != 8 || int(ln.ringCount) != n ||
		c.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete || ln.lexer.literal.Len() == 0 {
		return
	}
	a := ln.atomRing[:n]
	if a[1].Op != OpDot || a[3].Roles&RoleParenOpen == 0 || a[n-1].Roles&RoleParenClose == 0 ||
		a[4].Kind != AtomStringLiteralCandidate || a[4].Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 ||
		n == 8 && (a[5].Op != OpAdd || !a[6].IsIdentifierLike() || a[6].Roles&RoleVarSigil != 0) {
		return
	}
	const damaged = BoundHTTPField | BoundControlChar | BoundLineBreak | BoundCommentCandidate | BoundTruncation | BoundDocRegion | BoundUnparseable
	for i := range a {
		if a[i].FieldID != c.FieldID || a[i].Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete ||
			a[i].Transform&TransformControl != 0 || ln.boundRing[i].KindMask&damaged != 0 {
			return
		}
	}
	owner, x := ln.targetName(a[0])
	name, y := ln.targetName(a[2])
	if x == 0 || y == 0 {
		return
	}
	ln.method = MemberCall{RawStart: c.RawStart, RawEnd: c.RawEnd, OperandStart: a[4].RawStart, OperandEnd: a[4].RawEnd,
		FieldID: c.FieldID, View: c.View, Argument: ln.lexer.literal, Appended: n == 8, receiver: owner, receiverLen: x, method: name, methodLen: y}
}

// SchemeOptions recognizes the transition from a scheme-qualified
// reference to a sequence of explicit named arguments. Only complete
// terms from the same literal participate. A query assignment inside a
// reference or whitespace in a path is not an option boundary.
func (v *LiteralForm) SchemeOptions() bool {
	n := v.Len()
	if n < 7 || !v.Word(0) || v.terms[0].numeric {
		return false
	}
	i := 1
	for ; i < n && v.Joined(i) && v.Punct(i) == '-' && v.Joined(i+1) && v.Word(i+1); i += 2 {
	}
	if v.Punct(i) != ':' || !v.Joined(i) || v.Punct(i+1) != '/' || !v.Joined(i+1) {
		return false
	}
	i++
	if v.Punct(i+1) == '/' && v.Joined(i+1) {
		i += 2
		if !v.Word(i) || !v.Joined(i) {
			return false
		}
		for ; i < n && v.Joined(i); i++ {
			switch v.Punct(i) {
			case 0, '.', '-', ':', '/', '?', '&', '%', '=':
			default:
				return false
			}
		}
		if i == n {
			return false
		}
		for i < n {
			if v.Joined(i) || v.Punct(i) != '-' || !v.Joined(i+1) || v.Punct(i+1) != '-' || !v.Joined(i+2) || !v.Word(i+2) {
				return false
			}
			i += 3
			for v.Joined(i) && v.Punct(i) == '-' && v.Joined(i+1) && v.Word(i+1) {
				i += 2
			}
			if !v.Joined(i) || v.Punct(i) != '=' || !v.Joined(i+1) || !v.Word(i+1) {
				return false
			}
			i += 2
			for v.Joined(i) && (v.Punct(i) == '.' || v.Punct(i) == '-') && v.Joined(i+1) && v.Word(i+1) {
				i += 2
			}
		}
		return true
	}
	// A non-authority scheme can carry space-separated /key value
	// pairs. A single slash and a word is indistinguishable from a path.
	pairs := 0
	for i < n {
		if v.Punct(i) != '/' || !v.Joined(i+1) || !v.Word(i+1) || v.Joined(i+2) || !v.Word(i+2) || v.Joined(i+3) {
			return false
		}
		pairs++
		i += 3
	}
	return pairs > 1
}

// ConditionalApplication reports the call on the right of a logical
// edge and its concrete argument. A trailing comment and a quote
// adjacent to the left symbol must delimit the same expression. It
// makes no claim about the return value or the effect of the call.
func (w *Workspace) ConditionalApplication() (CompositeAtom, int64, bool) {
	a, b, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 8 || (!a[0].IsIdentifierLike() && !a[0].IsNumeric()) || a[1].Kind != AtomQuote ||
		a[1].Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 || a[0].ViewEnd != a[1].ViewStart ||
		a[2].Kind != AtomKeywordCandidate || a[2].Op != OpAnd && a[2].Op != OpOr ||
		!a[3].IsIdentifierLike() || a[4].Roles&RoleParenOpen == 0 || a[5].Kind != AtomInteger ||
		a[5].Flags&AtomFlagFiniteExact == 0 || a[6].Roles&RoleParenClose == 0 ||
		a[7].Kind != AtomCommentBoundary || a[7].Roles&RoleSuffixOp == 0 {
		return CompositeAtom{}, 0, false
	}
	const damaged = BoundHTTPField | BoundLineBreak | BoundTruncation | BoundDocRegion | BoundUnparseable | BoundControlChar
	for i, node := range a {
		if node.FieldID != 0 || node.Flags&AtomFlagComplete == 0 || b[i].KindMask&damaged != 0 ||
			i < 7 && b[i].KindMask&BoundCommentCandidate != 0 ||
			i > 7 && node.Kind != AtomCommentBoundary && node.Op != OpSub {
			return CompositeAtom{}, 0, false
		}
	}
	var call bool
	for _, c := range w.EffectiveComposites() {
		if c.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete || c.RawEnd != a[6].RawEnd || c.FieldID != 0 {
			continue
		}
		switch c.Kind {
		case CompFunctionCall:
			call = c.RawStart == a[3].RawStart
		case CompLogicalExpr:
			if call && c.RawStart == a[0].RawStart && c.Op == a[2].Op {
				return c, a[5].IntVal, true
			}
		}
	}
	return CompositeAtom{}, 0, false
}
