package morpheme

// StatementSequence ties a numeric quote edge to a delimited list of
// statements ending at a suffix comment. HeadRoles, SourceFilter and
// the comparison are local to the final nonempty statement. Truth is
// the value of that comparison alone, never of the whole statement.
type StatementSequence struct {
	RawStart, RawEnd               uint32
	ComparisonStart, ComparisonEnd uint32
	HeadRoles                      RoleMask
	FieldID                        uint16
	View                           ViewKind
	Separators                     uint8
	Comparison                     EvalTruth
	SourceFilter                   bool
}

type sequenceState struct {
	tail        StatementTail
	guarded     GuardedCall
	witness     callWitness
	filter      ScalarFilter
	relation    CompositeAtom
	items       [MaxGrammarIslands]StatementSequence
	next, count uint8
}

// EffectiveSequences borrows the bounded set of closed statement lists
// from the selected view. Pending reductions do not escape a field.
func (w *Workspace) EffectiveSequences() []StatementSequence {
	s := &w.lanes[0].sequences
	if w.DerivedChanged() {
		s = &w.lanes[1].sequences
	}
	return s.items[:s.count]
}

// At a suffix marker reduce up to one ring of typed predecessors. An
// intervening marker ends the walk. No source bytes are revisited.
func (ln reductionLane) closeSequence(end Atom) {
	ln.bindStatementTail(end)
	s := &ln.sequences
	c := s.relation
	if ln.lexer.inFenceRegion || end.Roles&RoleSuffixOp == 0 || end.Flags&AtomFlagComplete == 0 ||
		c.RawEnd == 0 || c.RawEnd > end.RawStart || c.FieldID != end.FieldID ||
		c.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete {
		return
	}
	ln.bindScalarFilter(end, c)
	ln.bindGuardedCall(end, c)
	out := StatementSequence{RawEnd: end.RawEnd, FieldID: end.FieldID, View: end.View,
		ComparisonStart: c.RawStart, ComparisonEnd: c.RawEnd, Comparison: c.Truth}
	const broken = BoundLineBreak | BoundDocRegion | BoundTruncation | BoundUnparseable | BoundHTTPField | BoundControlChar
	i := (int(ln.ringHead) + AtomRingSize - 1) % AtomRingSize
	terms, depth := 0, 0
	var filter, final bool
	for n := 1; n < int(ln.ringCount); n++ {
		b := ln.boundRing[i]
		if b.KindMask&broken != 0 || b.BlocksReduction() || n > 1 && b.KindMask&BoundCommentCandidate != 0 {
			return
		}
		i = (i + AtomRingSize - 1) % AtomRingSize
		a := ln.atomRing[i]
		if a.FieldID != end.FieldID || a.Flags&AtomFlagComplete == 0 {
			return
		}
		switch a.Kind {
		case AtomCommentBoundary, AtomInvalidEncoding, AtomControlCharacter, AtomEscape:
			return
		case AtomQuote:
			if depth != 0 || !final || n+1 >= int(ln.ringCount) || a.Flags&AtomFlagUnclosedQuote == 0 ||
				a.Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 {
				return
			}
			prev := ln.atomRing[(i+AtomRingSize-1)%AtomRingSize]
			if prev.FieldID != a.FieldID || prev.ViewEnd != a.ViewStart || !prev.IsNumeric() ||
				prev.Kind == AtomNumberSequence || prev.Flags&AtomFlagComplete == 0 {
				return
			}
			out.RawStart = prev.RawStart
			s.items[s.next] = out
			s.next = (s.next + 1) % MaxGrammarIslands
			if int(s.count) < len(s.items) {
				s.count++
			}
			return
		case AtomStatementBoundary:
			if depth != 0 {
				return
			}
			if n == 1 {
				continue
			} // optional terminal delimiter
			if terms == 0 {
				return
			}
			if !final {
				if a.RawEnd > c.RawStart || out.HeadRoles&RoleIdentifier == 0 {
					return
				}
				final = true
			}
			out.Separators++
			terms = 0
			continue
		}
		switch {
		case a.Roles&RoleParenClose != 0:
			depth++
		case a.Roles&RoleParenOpen != 0:
			if depth == 0 {
				return
			}
			depth--
		case a.Roles&(RoleSquareOpen|RoleSquareClose|RoleBraceOpen|RoleBraceClose) != 0:
			return
		}
		if !final && depth == 0 {
			out.HeadRoles = a.Roles
			if a.Roles&RoleFilterClause != 0 && a.RawEnd <= c.RawStart {
				filter = true
			}
			if filter && a.Roles&RoleSourceClause != 0 {
				out.SourceFilter = true
			}
		}
		terms++
	}
}
