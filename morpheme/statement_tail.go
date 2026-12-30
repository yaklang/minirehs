package morpheme

// StatementTail is a final, delimited clause immediately following a
// scalar. A longer form binds a single assignment and a local filter.
// Retain names while their slots are live, even after a long prefix.
// These facts imply neither execution nor the truth of the filter.
type StatementTail struct {
	RawStart, RawEnd         uint32
	View                     ViewKind
	Named, Escaped, Filtered bool
	head, modifier, filter   [MaxVerifySpanBytes]byte
	h, m, f                  uint8
}

func (t *StatementTail) HeadIs(s string) bool {
	return t.h != 0 && eqFoldSlice(t.head[:t.h], s)
}
func (t *StatementTail) ModifierIs(s string) bool {
	return t.m != 0 && eqFoldSlice(t.modifier[:t.m], s)
}
func (t *StatementTail) FilterIs(s string) bool {
	return t.f != 0 && eqFoldSlice(t.filter[:t.f], s)
}

// EffectiveStatementTail borrows a closed suffix from one complete
// field. A marker in a comment, a document or a previous field cannot
// provide evidence for a later clause.
func (w *Workspace) EffectiveStatementTail() *StatementTail {
	if !w.finished || w.curFieldID > 1 || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 {
		return nil
	}
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		if !w.cfg.DeclaredOnly {
			return nil
		}
		ln = &w.lanes[1]
	}
	t := &ln.sequences.tail
	if t.RawEnd == 0 || t.RawEnd != w.rawPos || ln.fences.seen {
		return nil
	}
	return t
}

func tailScalar(a *Atom) bool {
	return scalarNumber(a) || a.Kind == AtomStringLiteralCandidate && a.Flags&AtomFlagUnclosedQuote == 0
}

// The suffix marker occupies slot zero in reverse order. Reduce at
// most one short production in the existing ring, never source bytes.
func (ln reductionLane) bindStatementTail(end Atom) {
	if end.FieldID != 0 || end.Roles&RoleSuffixOp == 0 || ln.ringCount < 6 || ln.fences.seen {
		return
	}
	slot := func(n int) int { return (int(ln.ringHead) + AtomRingSize - 1 - n) % AtomRingSize }
	at := func(n int) *Atom { return &ln.atomRing[slot(n)] }
	n := int(ln.ringCount)
	t := StatementTail{RawEnd: end.RawEnd, View: end.View}
	head, mod, target := 3, 2, 1
	if at(4).Roles&RoleFilterClause != 0 {
		// head target modifier name = scalar filter name cmp scalar
		if n < 13 || !boundName(*at(7)) || at(6).Op != OpEq || !tailScalar(at(5)) ||
			!boundName(*at(3)) || at(2).Roles&RoleCmpOp == 0 || at(2).Op < OpEq || at(2).Op > OpGte || !tailScalar(at(1)) {
			return
		}
		head, mod, target = 10, 8, 9
		t.Filtered = true
		t.filter, t.f = ln.targetName(*at(4))
	}
	if at(head+1).Kind != AtomStatementBoundary || at(head).Roles&RoleKeyword == 0 || at(head).Op != OpNone ||
		!boundName(*at(target)) || !at(mod).IsIdentifierLike() || at(mod).Op != OpNone {
		return
	}
	i := head + 2
	if at(i).Kind == AtomQuote && at(i).Flags&AtomFlagUnclosedQuote != 0 && at(i).Roles&(RoleQuoteSingle|RoleQuoteDouble) != 0 {
		t.Escaped = true
		i++
		if i >= n || at(i).ViewEnd != at(i-1).ViewStart {
			return
		}
	}
	if !scalarNumber(at(i)) {
		return
	}
	if i+2 < n && at(i+1).Op == OpEq && boundName(*at(i + 2)) {
		t.Named = true
		i += 2
	}
	if at(i).RawStart != 0 && (!t.Named || i+1 >= n || at(i+1).Kind != AtomStatementBoundary) {
		return
	}
	const broken = BoundLineBreak | BoundDocRegion | BoundTruncation | BoundUnparseable | BoundHTTPField | BoundControlChar
	for j := 0; j <= i; j++ {
		a, b := at(j), &ln.boundRing[slot(j)]
		if a.FieldID != 0 || a.Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete ||
			b.BlocksReduction() || b.KindMask&broken != 0 || j > 0 && b.KindMask&BoundCommentCandidate != 0 {
			return
		}
	}
	t.RawStart = at(i).RawStart
	t.head, t.h = ln.targetName(*at(head))
	t.modifier, t.m = ln.targetName(*at(mod))
	if t.h != 0 && t.m != 0 && (!t.Filtered || t.f != 0) {
		ln.sequences.tail = t
	}
}
