package morpheme

// StatementCall is a closed unary application in statement position. Both
// delimiters and the reduction must belong to the same field. The operand
// is one quoted identifier, never a string prefix or a hash-only match.
type StatementCall struct {
	RawStart, RawEnd uint32
	FieldID          uint16
	View             ViewKind
	head, arg        [MaxVerifySpanBytes]byte
	headLen, argLen  uint8
}

// Named compares the complete callee with a lowercase identifier.
func (c *StatementCall) Named(s string) bool {
	return c.headLen != 0 && eqFoldSlice(c.head[:c.headLen], s)
}

// ArgumentIs compares a literal symbol with case preserved.
func (c *StatementCall) ArgumentIs(s string) bool {
	return c.argLen != 0 && string(c.arg[:c.argLen]) == s
}

type callState struct {
	pending     StatementCall
	headStart   uint32
	closed      bool
	calls       [MaxGrammarIslands]StatementCall
	next, count uint8
}

// EffectiveStatementCalls returns committed applications on the selected
// view. The slice is owned by the workspace and is invalidated by Reset.
func (w *Workspace) EffectiveStatementCalls() []StatementCall {
	s := &w.lanes[0].calls
	if w.DerivedChanged() {
		s = &w.lanes[1].calls
	}
	return s.calls[:s.count]
}

func (s *callState) cancel() {
	s.pending.headLen = 0
	s.closed = false
}

func (s *callState) reduce(c CompositeAtom) {
	if s.pending.headLen != 0 && c.Kind == CompFunctionCall &&
		c.Flags&(CompFlagComplete|CompFlagInsideDocFence) == CompFlagComplete &&
		c.RawStart == s.headStart && c.RawEnd == s.pending.RawEnd && c.FieldID == s.pending.FieldID {
		s.closed = true
	}
}

func (ln reductionLane) observeCall(b BoundaryEvidence, a Atom) {
	s := &ln.calls
	const broken = BoundCommentCandidate | BoundDocRegion | BoundLineBreak | BoundUnparseable | BoundTruncation
	if ln.lexer.inFenceRegion || a.Flags&AtomFlagComplete == 0 || b.BlocksReduction() || b.KindMask&broken != 0 {
		s.cancel()
		return
	}
	if s.pending.headLen != 0 {
		if !s.closed && a.Roles&RoleParenClose != 0 && a.FieldID == s.pending.FieldID {
			s.pending.RawEnd = a.RawEnd
			return
		}
		if s.closed && a.Kind == AtomStatementBoundary && a.FieldID == s.pending.FieldID {
			s.pending.RawEnd = a.RawEnd
			s.pending.View = a.View
			s.calls[s.next] = s.pending
			s.next = (s.next + 1) % MaxGrammarIslands
			if int(s.count) < len(s.calls) {
				s.count++
			}
		}
		s.cancel()
	}
	if a.Kind != AtomStringLiteralCandidate || a.Transform&TransformControl != 0 || a.Flags&AtomFlagContainsEscape != 0 || a.Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 ||
		ln.lexer.quotedNameLen == 0 || ln.ringCount < 4 {
		return
	}
	// The current atom has already entered the ring. Use its immediate
	// grammar predecessors, without re-reading any source text.
	i := (ln.ringHead + AtomRingSize - 4) % AtomRingSize
	j, k := (i+1)%AtomRingSize, (i+2)%AtomRingSize
	edge, head, open := &ln.atomRing[i], &ln.atomRing[j], &ln.atomRing[k]
	if edge.Kind != AtomStatementBoundary || edge.FieldID != a.FieldID || open.Roles&RoleParenOpen == 0 ||
		(ln.boundRing[j].KindMask|ln.boundRing[k].KindMask)&broken != 0 {
		return
	}
	name, n := ln.targetName(*head)
	if n == 0 {
		return
	}
	s.headStart = head.RawStart
	s.pending = StatementCall{RawStart: edge.RawStart, FieldID: a.FieldID, head: name, headLen: n, argLen: ln.lexer.quotedNameLen}
	copy(s.pending.arg[:], ln.lexer.inlineBuf[:s.pending.argLen])
}
