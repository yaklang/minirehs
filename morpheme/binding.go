package morpheme

// A bound operand belongs to this exact operator, including when the
// expression has outlived the retained prefix of atom and relation records.
func (op *exprStackNode) binding(rhs *exprStackNode) Binding {
	return Binding{Edge: op.edge.kind, EdgeStart: op.edge.start, EdgeGap: op.edge.gap,
		EdgeAfterPhrase: op.edge.afterPhrase, QualifiedEdge: op.edge.qualified, Numeric: rhs.numericRelation, ProjectionComparison: rhs.projectionComparison,
		OperatorStart: op.rawStart, OperatorEnd: op.rawEnd, OperatorGap: op.before, OperandGap: rhs.before,
		OperandStart: rhs.rawStart, OperandEnd: rhs.rawEnd, OperandTruth: rhs.val.Truth}
}

// A detached quote after prose has a weaker link to the preceding word
// than an adjacent delimiter. Require consecutive natural words or one
// non-segmented international word. Neither physical cuts nor encoding
// changes alone imply a phrase. Never span a control or a comment.
func (ln *laneState) quoteAfterPhrase(b BoundaryEvidence) bool {
	const space = BoundWhitespace | BoundWhitespaceRun | BoundUnicodeSeparator
	const broken = BoundCommentCandidate | BoundControlChar | BoundLineBreak
	if ln.ringCount < 2 || b.BlocksReduction() || b.KindMask&space == 0 || b.KindMask&broken != 0 {
		return false
	}
	i := (int(ln.ringHead) + AtomRingSize - 2) % AtomRingSize
	last := &ln.atomRing[i]
	if last.Roles&RoleNaturalWord == 0 || last.FieldID != b.FieldID {
		return false
	}
	if last.Kind == AtomWord && last.Flags&AtomFlagCJKOrIntlWord != 0 {
		return true
	}
	gap := &ln.boundRing[i]
	prev := &ln.atomRing[(i+AtomRingSize-1)%AtomRingSize]
	return ln.ringCount >= 3 && !gap.BlocksReduction() && gap.KindMask&space != 0 && gap.KindMask&broken == 0 &&
		prev.FieldID == last.FieldID && prev.ScopeID == last.ScopeID && prev.Roles&RoleNaturalWord != 0
}

// recentAtomCount includes the currently reduced expression, bounded by
// the ring. It is an observation count, never proof of completeness.
func (ln *laneState) recentAtomCount(start, end uint32) uint16 {
	n := uint16(0)
	for i := 1; i <= int(ln.ringCount); i++ {
		a := &ln.atomRing[(int(ln.ringHead)+AtomRingSize-i)%AtomRingSize]
		if a.RawStart < start {
			break
		}
		if a.RawEnd <= end {
			n++
		}
	}
	return n
}

// Keep a dense clause prefix when a number changes directly into a
// keyword, the next keyword is distinct from a logical/comparison operator,
// and an operand follows. Numeric units and an isolated keyword cannot
// establish a clause. Interpretation belongs to the caller.
func (w *Workspace) reduceAdjacentClause(idx int, a Atom) {
	ln := w.reduction(idx)
	if ln.ringCount < 4 || a.Kind == AtomKeywordCandidate || a.Flags&AtomFlagComplete == 0 {
		return
	}
	i := (int(ln.ringHead) + AtomRingSize - 4) % AtomRingSize
	n := &ln.atomRing[i]
	if !n.IsNumeric() || n.Kind == AtomNumberSequence || n.Flags&AtomFlagComplete == 0 || n.FieldID != a.FieldID {
		return
	}
	j := (i + 1) % AtomRingSize
	k := (j + 1) % AtomRingSize
	left, right := &ln.atomRing[j], &ln.atomRing[k]
	if left.Kind != AtomKeywordCandidate || right.Kind != AtomKeywordCandidate || left.Op != OpNone || right.Op != OpNone ||
		ln.boundRing[j].KindMask&BoundNumIdent == 0 || left.RawEnd >= right.RawStart || right.RawEnd >= a.RawStart {
		return
	}
	if ln.boundRing[k].BlocksReduction() || ln.boundRing[(k+1)%AtomRingSize].BlocksReduction() {
		return
	}
	flags := CompFlagComplete | CompFlagLeftExternalOpen
	if a.View != ViewRaw {
		flags |= CompFlagFromDecodedView
	}
	if ln.lexer.inFenceRegion {
		flags |= CompFlagInsideDocFence
	}
	w.recordBoundComposite(idx, CompositeAtom{Kind: CompClause, Frag: FragCompleteExpression,
		FieldID: a.FieldID, View: a.View, LeftRole: left.Roles | right.Roles, RightRole: a.Roles, Flags: flags, RawStart: n.RawStart, RawEnd: a.RawEnd},
		Binding{Edge: n.Kind, EdgeStart: n.RawStart, LeftNumeric: true,
			OperatorGap: ln.boundRing[j].EffectiveKindMask(), OperatorStart: left.RawStart, OperatorEnd: right.RawEnd,
			OperandGap: ln.boundRing[(k+1)%AtomRingSize].EffectiveKindMask(), OperandStart: a.RawStart, OperandEnd: a.RawEnd})
	w.recordRelation(idx, SemanticRelation{StructKind: StructOperatorOperand, View: a.View, Flags: RelFlagSameField | RelFlagSameView,
		RawStart: left.RawStart, RawEnd: a.RawEnd})
}

// A relative path segment is a completed structural unit. Retaining one
// pending arithmetic operator per dot and slash makes stack depth grow
// with path length instead of syntax nesting.
func (w *Workspace) reduceRelativeSegment(idx int, a Atom) bool {
	ln := w.reduction(idx)
	sr := &ln.sr
	i := int(sr.depth)
	at := a.RawStart
	for i > 0 && int(sr.depth)-i < 2 {
		op := &sr.stack[i-1]
		if op.itemKind != stkOperator || op.op != OpDot || op.rawEnd != at {
			break
		}
		at = op.rawStart
		i--
	}
	if i == int(sr.depth) {
		return false
	}
	if i > 0 && sr.stack[i-1].compKind == CompPathSequence && sr.stack[i-1].rawEnd == at {
		i--
		at = sr.stack[i].rawStart
	}
	sr.depth = uint8(i)
	flags := CompFlagComplete
	if a.View != ViewRaw {
		flags |= CompFlagFromDecodedView
	}
	if ln.lexer.inFenceRegion {
		flags |= CompFlagInsideDocFence
	}
	w.recordComposite(idx, CompositeAtom{Kind: CompPathSequence, Frag: FragCompleteExpression, Flags: flags,
		Op: a.Op, FieldID: a.FieldID, View: a.View, RawStart: at, RawEnd: a.RawEnd, RightRole: RolePathSlash})
	w.pushStackNode(idx, &exprStackNode{itemKind: stkOperand, compKind: CompPathSequence, roles: RolePathSlash,
		val: AbstractValue{Kind: absSymbol, View: a.View, FieldID: a.FieldID, ScopeID: a.ScopeID}, fieldID: a.FieldID,
		scopeID: a.ScopeID, rawStart: at, rawEnd: a.RawEnd, decoded: a.View != ViewRaw, inFence: ln.lexer.inFenceRegion})
	return true
}

// Compact completed siblings, not open scopes. A bracketed member value
// keeps its key on the opening frame. In particular an n-level mapping
// uses n frames rather than 3*n frames before the first scalar.
func (ln reductionLane) prepareShift(node *exprStackNode) {
	s := &ln.sr
	d := int(s.depth)
	if d == 0 {
		return
	}
	prev := &s.stack[d-1]
	switch node.itemKind {
	case stkOpenDelim:
		if prev.itemKind == stkOperand && node.roles&RoleSquareOpen != 0 &&
			(prev.roles&RoleIdentifier != 0 || prev.compKind == CompMemberAccess || prev.compKind == CompFunctionCall) {
			node.indexed = true
		}
		if (node.callee || node.indexed) && prev.itemKind == stkOperand {
			node.rawStart, node.scopeID, node.val.SymSlot = prev.rawStart, prev.scopeID, prev.val.SymSlot
			node.roles |= prev.roles
			node.lowConf = node.lowConf || prev.lowConf
			node.decoded = node.decoded || prev.decoded
			node.inFence = node.inFence || prev.inFence
			s.depth--
			// A call may be the first term of a named argument. Suspend
			// its assignment while parsing the independent argument list.
			if node.callee && s.depth > 0 {
				op := &s.stack[s.depth-1]
				if op.itemKind == stkOperator && op.op == OpAssign && op.member {
					node.argument = argumentPrefix{start: op.rawStart, end: op.rawEnd, key: op.keyStart, slot: op.val.SymSlot,
						lowConf: op.lowConf, decoded: op.decoded, inFence: op.inFence}
					s.depth--
				}
			}
			return
		}
		if prev.itemKind == stkOperand && node.roles&RoleBraceOpen != 0 {
			// A completed preceding sibling is not an operand of a block.
			// A named child scope has the same pending delimiters as a
			// record member, but no key/value relation or arithmetic value.
			named := prev.roles&RoleIdentifier != 0 && prev.compKind == CompNone
			s.depth--
			if named && s.depth > 0 {
				s.foldRecordPath(node)
			}
			return
		}
		if d < 2 || prev.itemKind != stkOperator || s.stack[d-2].itemKind != stkOperand ||
			d > 2 && s.stack[d-3].itemKind != stkOpenDelim && s.stack[d-3].itemKind != stkTagOpen {
			return
		}
		// A key, attribute or arrow owns the following group. Preserve
		// the original operator; none of these bindings is arithmetic.
		key := &s.stack[d-2]
		container := node.roles&(RoleBraceOpen|RoleSquareOpen) != 0
		switch {
		case prev.op == OpColonKV && container:
		case prev.op == OpArrow:
		case prev.roles&RoleAssignOp != 0 && container && key.roles&RoleIdentifier != 0:
		default:
			return
		}
		node.member, node.op = true, prev.op
		node.keyStart = key.rawStart
		node.lowConf = node.lowConf || key.lowConf || prev.lowConf
		node.inFence = node.inFence || key.inFence || prev.inFence
		node.decoded = node.decoded || key.decoded || prev.decoded
		s.depth -= 2
		if s.depth > 0 {
			s.foldRecordPath(node)
		}
	case stkOperand:
		// A leading .name in a parenthesized expression has no left
		// operand. Retain it as one opaque selector. Leaving an unfillable
		// binary operator per selector consumes the bounded stack even
		// when nesting is shallow. Keep an explicit prefix operator.
		if prev.itemKind == stkOperator && prev.op == OpDot && d >= 2 &&
			node.atomKind != AtomNone && node.roles&RoleIdentifier != 0 && node.compKind == CompNone &&
			prev.rawEnd == node.rawStart && prev.fieldID == node.fieldID && prev.scopeID == node.scopeID {
			i := d - 2
			if i > 0 && s.stack[i].itemKind == stkOperator && s.stack[i].roles&RoleLogicalOp != 0 &&
				prev.before&(BoundWhitespace|BoundWhitespaceRun) != 0 {
				i--
			}
			if s.stack[i].itemKind == stkOpenDelim && s.stack[i].roles&RoleParenOpen != 0 {
				node.rawStart, node.before = prev.rawStart, prev.before
				node.val = AbstractValue{Kind: absUnknown, Truth: TruthUnknown, FieldID: node.fieldID, View: ln.lexer.view, ScopeID: node.scopeID}
				node.decoded, node.inFence = node.decoded || prev.decoded, node.inFence || prev.inFence
				node.lowConf = true
				s.depth--
				return
			}
		}
		// A pair of dots or a dot after a parameter separator has
		// no selector owner. Defer the choice until a value rules
		// out a relative path segment. Do not absorb a lone dot
		// after a slash or after a valid owner. The damaged span
		// cannot lend its final number or name to a constant fold.
		if prev.itemKind == stkOperator && prev.op == OpDot && d >= 2 && s.stack[d-2].itemKind == stkOperator &&
			(s.stack[d-2].op == OpDot || s.stack[d-2].roles&(RoleBitwiseOp|RoleSeparator) == RoleBitwiseOp|RoleSeparator) {
			ln.fragMask |= fragBit(FragMissingOperand)
			i := d - 1
			if s.stack[i-1].op == OpDot {
				i--
				if i > 0 && s.stack[i-1].itemKind == stkOperand {
					i--
				}
			}
			node.rawStart, node.before = s.stack[i].rawStart, s.stack[i].before
			node.val = AbstractValue{Kind: absUnknown, Truth: TruthUnknown, FieldID: node.fieldID, View: ln.lexer.view, ScopeID: node.scopeID}
			node.numericRelation, node.projectionComparison, node.projectionOperand = false, false, false
			node.lowConf = true
			for j := i; j < d; j++ {
				node.decoded = node.decoded || s.stack[j].decoded
				node.inFence = node.inFence || s.stack[j].inFence
			}
			s.depth = uint8(i)
			return
		}
		if prev.itemKind == stkOperand {
			// Adjacent completed groups have no binary operator. Retain only
			// the last operand, and never fold an apparent implicit operation.
			ln.fragMask |= fragBit(FragMissingOperator)
			node.val.Kind = absUnknown
			node.val.Truth = TruthUnknown
			node.numericRelation = false
			s.depth--
		}
	case stkOperator:
		// A named argument begins with a single completed name. Store it
		// on its assignment until the RHS has reduced at normal precedence.
		// This leaves one pending operator per binding even for nested calls.
		if node.op == OpAssign && d >= 2 && s.stack[d-2].itemKind == stkOpenDelim &&
			prev.itemKind == stkOperand && prev.compKind == CompNone && prev.val.Kind == absSymbol &&
			prev.fieldID == node.fieldID && prev.scopeID == node.scopeID {
			node.member, node.keyStart, node.val = true, prev.rawStart, prev.val
			node.lowConf = node.lowConf || prev.lowConf
			node.decoded = node.decoded || prev.decoded
			node.inFence = node.inFence || prev.inFence
			s.depth--
			return
		}
		if prev.itemKind != stkOperator {
			return
		}
		// A wildcard or an arithmetic word immediately qualifying a
		// member can own the selector. A decimal fraction is already a
		// number atom. Only punctuation needs a separate left-edge check.
		owner := prev.roles & RoleWildcard
		if prev.roles&(RoleKeyword|RoleArithOp) == RoleKeyword|RoleArithOp {
			owner = RoleIdentifier
		}
		if node.op == OpDot && owner != 0 && prev.rawEnd == node.rawStart &&
			(owner == RoleIdentifier || d == 1 || s.stack[d-2].itemKind != stkOperand || prev.before&(BoundWhitespace|BoundLineBreak) != 0) {
			prev.itemKind, prev.op, prev.roles = stkOperand, OpNone, owner
			if d > 1 && s.stack[d-2].itemKind == stkOperand {
				s.stack[d-2] = *prev
				s.depth--
			}
			return
		}
		// Unary sign and logical prefix operators can nest. Relative path
		// punctuation is reduced when the segment separator arrives. Other
		// consecutive binary operators cannot form a pending expression.
		if node.op == OpAdd || node.op == OpSub || node.op == OpNot ||
			node.op == OpDot && (prev.op != OpDot || d < 2 || s.stack[d-2].op != OpDot) {
			return
		}
		ln.fragMask |= fragBit(FragMissingOperand)
		s.depth = uint8(findTopBarrierIndex(s) + 1)
	}
}

// Only a matched, single parenthesized expression can export a constant.
// A list, subscript or template has independent semantics.
func matchesCloser(open, close RoleMask) bool {
	return open&RoleParenOpen != 0 && close&RoleParenClose != 0 ||
		open&RoleSquareOpen != 0 && close&RoleSquareClose != 0 ||
		open&RoleBraceOpen != 0 && close&RoleBraceClose != 0
}

// An object immediately introducing a named block or a child record
// has no pending expression. Keep the outer delimiter as a single
// source prefix on the child's frame. This is not recursive: a frame can
// own at most one such prefix, never a call, list or pending operator.
// Loose siblings invalidate a parenthesized constant. A plain brace
// cannot export a constant, so it needs no loose-operand marker.
type recordPrefix struct {
	start, end, key                   uint32
	member, lowConf, decoded, inFence bool
}

func (s *shiftReduceState) foldRecordPath(child *exprStackNode) {
	parent := &s.stack[s.depth-1]
	if (child.op != OpColonKV && child.op != OpNone) || child.roles != RoleBraceOpen || parent.itemKind != stkOpenDelim ||
		parent.roles != RoleBraceOpen || parent.member && parent.op != OpColonKV ||
		parent.argCount != 0 || parent.parent.end != 0 ||
		parent.fieldID != child.fieldID || parent.scopeID+1 != child.scopeID {
		return
	}
	child.parent = recordPrefix{start: parent.rawStart, end: parent.rawEnd, key: parent.keyStart, member: parent.member,
		lowConf: parent.lowConf, decoded: parent.decoded, inFence: parent.inFence}
	s.depth--
}

// A named assignment pending before a call. The destination is a symbol,
// never a numeric operand. Only one name can be saved on each call.
type argumentPrefix struct {
	start, end, key           uint32
	slot                      uint8
	lowConf, decoded, inFence bool
}

// Restore the parent before consuming the next sibling or closing brace.
// Each delimiter and member still emits its own original raw span.
func (s *shiftReduceState) popGroup(idx int, group exprStackNode) {
	s.depth = uint8(idx)
	if a := group.argument; a.end != 0 {
		// Restore into the slot just vacated, before the caller pushes
		// its result. Subsequent arithmetic still belongs to the RHS.
		s.stack[idx] = exprStackNode{itemKind: stkOperator, op: OpAssign, roles: RoleAssignOp, member: true,
			prec: operatorPrecedence(OpAssign, RoleAssignOp), keyStart: a.key, rawStart: a.start, rawEnd: a.end,
			val: AbstractValue{Kind: absSymbol, SymSlot: a.slot}, fieldID: group.fieldID, scopeID: group.scopeID,
			lowConf: a.lowConf, decoded: a.decoded, inFence: a.inFence}
		s.depth++
		return
	}
	p := group.parent
	if p.end == 0 {
		return
	}
	parent := exprStackNode{itemKind: stkOpenDelim, atomKind: AtomBracketOpen, roles: RoleBraceOpen,
		rawStart: p.start, rawEnd: p.end, keyStart: p.key, member: p.member, lowConf: p.lowConf, decoded: p.decoded, inFence: p.inFence,
		fieldID: group.fieldID, scopeID: group.scopeID - 1}
	if p.member {
		parent.op = OpColonKV
	}
	s.stack[idx] = parent
	s.depth++
}

// Retain a leading open quote across precisely one altered identifier.
// Both the identifier and a structural token must be marked independently.
// Ordinary transport encoding and arbitrary natural words are insufficient.
func (ln *laneState) qualifiedEdge(op Atom, gap BoundaryEvidence, lhs exprStackNode) delimiterEdge {
	if ln.ringCount < 3 || lhs.compKind != CompNone || gap.BlocksReduction() {
		return delimiterEdge{}
	}
	i := (int(ln.ringHead) + AtomRingSize - 2) % AtomRingSize
	id := ln.atomRing[i]
	q := ln.atomRing[(i+AtomRingSize-1)%AtomRingSize]
	const damage = BoundLineBreak | BoundParameter | BoundHTTPField | BoundDocRegion | BoundUnparseable | BoundTruncation
	if id.FieldID != op.FieldID || q.FieldID != op.FieldID || lhs.rawStart != id.RawStart || lhs.rawEnd != id.RawEnd ||
		id.Roles&RoleIdentifier == 0 || id.Roles&RoleVarSigil != 0 || q.RawStart != 0 || q.Kind != AtomQuote ||
		q.Flags&AtomFlagUnclosedQuote == 0 || q.Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 ||
		ln.boundRing[i].BlocksReduction() || (ln.boundRing[i].KindMask|gap.KindMask)&damage != 0 {
		return delimiterEdge{}
	}
	marked := func(a Atom) bool {
		return a.Flags&AtomFlagMixedScriptToken != 0 || a.Transform&(TransformUnicodeCompat|TransformControl) != 0
	}
	if !marked(id) || !marked(q) && !marked(op) {
		return delimiterEdge{}
	}
	return delimiterEdge{kind: q.Kind, start: q.RawStart, qualified: true, gap: ln.boundRing[i].EffectiveKindMask()}
}
