package morpheme

// CompleteRoot returns a field-owned call or element opener. The
// expression must be the sole root of the retained value. A statement
// terminator or a matching empty end tag is outside the returned span.
// It supplies structural coordinates only, never an interpretation.
func (w *Workspace) CompleteRoot() (CompositeAtom, bool) {
	a, gaps, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 3 || w.DerivedChanged() && !w.DeclaredTransportOnly() {
		return CompositeAtom{}, false
	}
	if seen, _ := w.DocumentFences(); seen {
		return CompositeAtom{}, false
	}
	for i, t := range a {
		// Empty positions are grammar-dependent. A comma with no
		// adjacent operand cannot establish an unambiguous root.
		if t.Kind == AtomComma && (i == 0 || i+1 == len(a) || a[i-1].Kind == AtomComma ||
			a[i-1].Roles&RoleParenOpen != 0 || a[i+1].Roles&RoleParenClose != 0) {
			return CompositeAtom{}, false
		}
		const damaged = BoundHTTPField | BoundDocRegion | BoundControlChar | BoundTruncation | BoundUnparseable
		if t.FieldID != 0 || t.Flags&(AtomFlagComplete|AtomFlagUnclosedQuote) != AtomFlagComplete ||
			gaps[i].KindMask&damaged != 0 || i > 0 && t.RawStart < a[i-1].RawEnd {
			return CompositeAtom{}, false
		}
	}

	n := len(a)
	end := a[n-1].RawEnd
	kind := CompFunctionCall
	if a[0].Op == OpLt && a[1].IsIdentifierLike() {
		kind = CompElementStart
		if n >= 6 && a[n-3].Kind == AtomTagOpenCandidate &&
			a[n-1].Op == OpGt && w.SameIdentifier(a[1], a[n-2]) &&
			a[n-4].RawEnd == a[n-3].RawStart {
			end = a[n-4].RawEnd
		}
	} else {
		if a[n-1].Kind == AtomStatementBoundary && a[n-1].Op == OpSemi && a[n-2].ViewEnd == a[n-1].ViewStart {
			n--
			end = a[n-1].RawEnd
		}
		if !a[0].IsIdentifierLike() || a[n-1].Roles&RoleParenClose == 0 {
			return CompositeAtom{}, false
		}
	}
	for _, c := range w.EffectiveComposites() {
		if c.Kind == kind && c.FieldID == 0 && c.RawStart == 0 && c.RawEnd == end &&
			c.Flags&(CompFlagComplete|CompFlagInsideDocFence) == CompFlagComplete {
			return c, true
		}
	}
	return CompositeAtom{}, false
}
