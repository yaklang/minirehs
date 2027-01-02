package morpheme

// ControlDelimitedPredicate identifies an isolated predicate whose two
// operator boundaries are the only damaged bytes. Both must have a C1
// interpretation and both retain the original encoded byte ranges.
// The returned binding is a hypothesis. It never clears invalid encoding
// status or replaces the atoms or gaps of the selected lane.
func (w *Workspace) ControlDelimitedPredicate() (GrammarIsland, bool) {
	none := GrammarIsland{}
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding == 0 || !w.DerivedChanged() ||
		w.curFieldID > 1 || w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos || w.lanes[1].fences.seen {
		return none, false
	}
	a := w.DerivedAtoms()
	if len(a) < 8 || uint32(len(a)) != w.lanes[1].totalAtoms || a[0].RawStart != 0 || !scalarNumber(&a[0]) ||
		a[len(a)-1].RawEnd != w.rawPos || a[len(a)-1].Kind != AtomCommentBoundary {
		return none, false
	}
	for i, t := range a {
		if t.FieldID != 0 || t.Flags&AtomFlagComplete == 0 {
			return none, false
		}
		if i == 1 || i == 3 {
			if t.Kind != AtomInvalidEncoding || t.Transform != TransformURLPercent|TransformControl|TransformHypothesis ||
				t.RawStart != a[i-1].RawEnd || t.RawEnd != a[i+1].RawStart {
				return none, false
			}
		} else if t.Kind == AtomInvalidEncoding || t.Transform & ^(TransformURLPercent|TransformFormPlus) != 0 {
			return none, false
		}
	}
	for _, g := range w.EffectiveIslands() {
		h, b := g.Head, g.Binding
		if h.Kind != CompPredicateFragment || h.Frag != FragIsolatedPredicate || h.RawStart != 0 ||
			h.RawEnd != a[len(a)-2].RawEnd || h.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete ||
			!b.Numeric || !b.Terminated || !b.LeftNumeric || b.OperatorStart != a[2].RawStart || b.OperatorEnd != a[2].RawEnd || b.OperandStart != a[4].RawStart {
			continue
		}
		g.Binding.OperatorGap |= BoundControlChar
		g.Binding.OperandGap |= BoundControlChar
		return g, true
	}
	return none, false
}
