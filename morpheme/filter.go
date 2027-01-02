package morpheme

// ScalarFilter binds a delimited numeric comparison to a preceding
// scalar and its filter operator. Truth describes only the comparison.
// Named records whether a single name explicitly owns the scalar.
type ScalarFilter struct {
	RawStart, RawEnd               uint32
	ComparisonStart, ComparisonEnd uint32
	View                           ViewKind
	Truth                          EvalTruth
	Transform                      TransformMask
	Named                          bool
}

// EffectiveScalarFilter returns a complete relation from a single
// finished field. A bare scalar must occupy the entire field.
func (w *Workspace) EffectiveScalarFilter() (ScalarFilter, bool) {
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 ||
		w.curFieldID > 1 || w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos {
		return ScalarFilter{}, false
	}
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		ln = &w.lanes[1]
	}
	f := ln.sequences.filter
	if f.RawEnd == 0 || ln.fences.seen || !f.Named && f.RawEnd != w.rawPos {
		return ScalarFilter{}, false
	}
	return f, true
}

// At the existing suffix reduction, match the complete comparison
// already computed by the expression stack. Never infer an operand
// from a nearby true comparison or a field-wide transform flag.
func (ln reductionLane) bindScalarFilter(end Atom, c CompositeAtom) {
	n := int(ln.ringCount)
	if n < 6 || end.FieldID != 0 || ln.sequences.filter.RawEnd != 0 {
		return
	}
	slot := func(i int) int { return (int(ln.ringHead) + AtomRingSize - 1 - i) % AtomRingSize }
	at := func(i int) *Atom { return &ln.atomRing[slot(i)] }
	gap := ln.boundRing[slot(0)]
	if at(1).RawEnd != c.RawEnd || c.RawEnd != end.RawStart &&
		(gap.KindMask&BoundWhitespace == 0 || gap.Flags&BoundFlagLowersConfidence != 0 ||
			gap.ViewStart != at(1).ViewEnd || gap.ViewEnd != end.ViewStart) {
		return
	}
	i := 3
	for i+2 < n && at(i).RawStart > c.RawStart {
		i++
	}
	if i+2 >= n || at(i).RawStart != c.RawStart || at(i+1).Roles&RoleFilterClause == 0 ||
		!scalarNumber(at(i+2)) || ln.boundRing[slot(i)].KindMask&BoundWhitespace == 0 ||
		ln.boundRing[slot(i+1)].KindMask&BoundWhitespace == 0 || at(i+1).ViewEnd >= at(i).ViewStart || at(i+2).ViewEnd >= at(i+1).ViewStart {
		return
	}
	j := i + 2
	f := ScalarFilter{RawStart: at(j).RawStart, RawEnd: end.RawEnd, ComparisonStart: c.RawStart, ComparisonEnd: c.RawEnd, View: c.View, Truth: c.Truth}
	if f.RawStart != 0 {
		if j+2 >= n || at(j+1).Op != OpEq || at(j+1).ViewEnd-at(j+1).ViewStart != 1 ||
			!at(j+2).IsIdentifierLike() || at(j+2).Flags&AtomFlagAlphaNumeric == 0 || at(j+2).ViewEnd != at(j+1).ViewStart || at(j+1).ViewEnd != at(j).ViewStart {
			return
		}
		j += 2
		if at(j).RawStart != 0 {
			if j+1 >= n || at(j+1).ViewEnd != at(j).ViewStart ||
				(at(j+1).Kind != AtomSeparator && at(j+1).Op != OpBitAnd) {
				return
			}
			j++
		}
		f.Named = true
	}
	const damaged = BoundHTTPField | BoundDocRegion | BoundControlChar | BoundLineBreak | BoundTruncation | BoundUnparseable
	for k := 0; k <= j; k++ {
		t, b := at(k), ln.boundRing[slot(k)]
		if t.FieldID != 0 || t.Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete ||
			b.BlocksReduction() || b.KindMask&damaged != 0 || k != 0 && b.KindMask&BoundCommentCandidate != 0 ||
			(t.Transform|b.Transform)&(TransformHypothesis|TransformNested|TransformHTMLEntity) != 0 {
			return
		}
		f.Transform |= t.Transform | b.Transform
	}
	ln.sequences.filter = f
}
