package morpheme

// structuralField admits a whole retained field on one lane. It allows
// compatibility folding and declared transport, never a speculative view,
// a control transformation or a boundary between distinct fields.
func (w *Workspace) structuralField() ([]Atom, []BoundaryEvidence, []SymbolicString, bool) {
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 ||
		w.curFieldID > 1 || w.cfg.HypothesisDecode {
		return nil, nil, nil, false
	}
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		allow := TransformUnicodeCompat
		if w.cfg.DeclaredOnly {
			switch w.cfg.Mode {
			case ModeForm, ModeQuery:
				allow |= TransformURLPercent | TransformFormPlus
			case ModeJSON:
				allow |= TransformJSONEscape
			}
		}
		if w.derived.applied & ^allow != 0 || w.derived.pendingControl != 0 {
			return nil, nil, nil, false
		}
		ln = &w.lanes[1]
	}
	if ln.fences.seen || w.curFieldID == 1 && ln.sealedEnd != w.rawPos {
		return nil, nil, nil, false
	}
	return w.retainedField(ln)
}

// RelativePath summarizes leading parent segments and the following
// named components. Do not conflate a dot within a name with an ascent.
type RelativePath struct {
	RawStart, RawEnd   uint32
	Parents, Names     int
	SeparatorTransform TransformMask
}

// CompleteRelativePath binds dot pairs to adjacent path separators.
// Both the source and selected view must be contiguous. A slash or a
// path-shaped island on its own supplies no parent operation.
func (w *Workspace) CompleteRelativePath() (RelativePath, bool) {
	a, g, _, ok := w.structuralField()
	if !ok || len(a) < 4 || a[0].Op != OpDot {
		return RelativePath{}, false
	}
	const damaged = BoundHTTPField | BoundDocRegion | BoundControlChar | BoundUnparseable | BoundTruncation | BoundCommentCandidate | BoundUnicodeSeparator
	const incomplete = AtomFlagUnclosedQuote | AtomFlagEmbeddedControl | AtomFlagContainsEscape | AtomFlagNonASCII
	var path RelativePath
	var first int
	var separator AtomKind
	for i := range a {
		t := &a[i]
		if t.FieldID != 0 || t.Flags&(AtomFlagComplete|incomplete) != AtomFlagComplete || g[i].BlocksReduction() || g[i].KindMask&damaged != 0 ||
			i > 0 && (t.ViewStart != a[i-1].ViewEnd || t.RawStart != a[i-1].RawEnd) {
			return RelativePath{}, false
		}
		switch {
		case t.Roles&RolePathSlash != 0 && (t.Op == OpDiv || t.Kind == AtomEscape):
			if i == first || t.ViewEnd-t.ViewStart != 1 || first != 0 && t.Kind != separator {
				return RelativePath{}, false
			}
			if a[first].Op == OpDot {
				if i-first != 2 || a[first+1].Op != OpDot || path.Names != 0 {
					return RelativePath{}, false
				}
				path.Parents++
			} else {
				if a[i-1].Op == OpDot {
					return RelativePath{}, false
				}
				path.Names++
			}
			separator = t.Kind
			path.SeparatorTransform |= t.Transform
			first = i + 1
		case t.Op == OpDot && t.ViewEnd-t.ViewStart == 1:
			if i > first && a[i-1].Op == OpDot && i != first+1 {
				return RelativePath{}, false
			}
		case t.IsIdentifierLike() && t.Roles&RoleVarSigil == 0:
			if _, n := w.identifierName(*t); n == 0 || a[first].Op == OpDot || i > first && a[i-1].Op != OpDot {
				return RelativePath{}, false
			}
		default:
			return RelativePath{}, false
		}
	}
	if first >= len(a) || !a[len(a)-1].IsIdentifierLike() || path.Parents == 0 {
		return RelativePath{}, false
	}
	path.Names++
	path.RawStart, path.RawEnd = a[0].RawStart, a[len(a)-1].RawEnd
	return path, true
}

// NetworkFile requires a complete double-rooted name, an authority,
// at least one directory and a file extension. No qualification may
// span whitespace. The extension remains a term in its original view.
func (r FieldLayout) NetworkFile() bool {
	if !r.Tight() || r.Len() < 9 || !r.Is(0, "\\") || !r.Is(1, "\\") || !r.Joined(1) || !r.Joined(2) {
		return false
	}
	i := 3
	if r.atoms[2].Flags&AtomFlagOctetTuple == 0 {
		if !r.Word(2) {
			return false
		}
		for r.Is(i, ".") || r.Is(i, "-") {
			if !r.Joined(i) || !r.Joined(i+1) || !r.Word(i+1) {
				return false
			}
			i += 2
		}
	}
	return r.Joined(i) && r.rootedFile(i, "\\")
}
