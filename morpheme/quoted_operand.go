package morpheme

// QuotedOperand is a second interpretation of an apparent string.
// The leading quote closes an external value. The paired quote is
// instead the start of an unsigned scalar or colon-separated tuple,
// with its own matching quote and a terminal comment.
type QuotedOperand struct {
	RawStart, RawEnd uint32
	View             ViewKind
	prefix           SymbolicString
	Scalars          uint8
}

func (q *QuotedOperand) HeadIs(s string) bool {
	return q.prefix.split > 0 && eqFoldSlice(q.prefix.name[:q.prefix.split], s)
}
func (q *QuotedOperand) ModifierIs(s string) bool {
	return q.prefix.end > q.prefix.split && eqFoldSlice(q.prefix.name[q.prefix.split:q.prefix.end], s)
}

func (w *Workspace) EffectiveQuotedOperand() (QuotedOperand, bool) {
	no := QuotedOperand{}
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 || w.curFieldID > 1 {
		return no, false
	}
	l := &w.lanes[0]
	if w.DerivedChanged() {
		l = &w.lanes[1]
	}
	n := int(l.totalAtoms)
	if n < 4 || n > 8 || n%2 != 0 || n != int(l.retainedAtomN) || l.strings.count != 1 || l.strings.words[0].split == 0 || l.fences.seen {
		return no, false
	}
	a := l.retainedAtoms[:n]
	first, quote, tail := a[0], a[n-2], a[n-1]
	if first.RawStart != 0 || first.Kind != AtomStringLiteralCandidate || tail.FieldID != 0 || tail.RawEnd != w.rawPos ||
		quote.Kind != AtomQuote || quote.Flags&AtomFlagUnclosedQuote == 0 || first.Roles&quote.Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 ||
		tail.Kind != AtomCommentBoundary || tail.Roles&RoleSuffixOp == 0 {
		return no, false
	}
	for i, t := range a {
		if t.Flags&AtomFlagComplete == 0 || t.Transform&(TransformControl|TransformHypothesis|TransformNested) != 0 || i > 0 && t.ViewStart != a[i-1].ViewEnd {
			return no, false
		}
		if i > 0 && i < n-2 {
			if i%2 == 1 && (t.Kind != AtomInteger && (t.Kind != AtomNonCanonicalNumber || t.Flags&AtomFlagLeadingZero == 0) || t.Flags&(AtomFlagFiniteExact|AtomFlagSignedNeg|AtomFlagSignedPos) != AtomFlagFiniteExact || t.ViewEnd-t.ViewStart > 2) ||
				i%2 == 0 && t.Kind != AtomColon {
				return no, false
			}
		}
	}
	return QuotedOperand{RawStart: first.RawStart, RawEnd: tail.RawEnd, View: first.View, prefix: l.strings.words[0], Scalars: uint8((n - 2) / 2)}, true
}
