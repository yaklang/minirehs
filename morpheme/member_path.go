package morpheme

// MemberPath borrows the names of one assignment. A quoted subscript
// and a bare identifier compare by their whole verified spelling.
// Positions within a path are zero based. No symbol survives Reset.
type MemberPath struct {
	w     *Workspace
	terms []Atom
	words []SymbolicString
	parts [MaxExprStackDepth]uint8
	size  int
}

func (p *MemberPath) Len() int { return p.size }

func (p *MemberPath) Is(i int, name string) bool {
	if i < 0 || i >= p.size {
		return false
	}
	id := int(p.parts[i])
	if id >= MaxRetainedAtoms {
		return p.words[id-MaxRetainedAtoms].Is(name)
	}
	return p.w.IdentifierIs(p.terms[id], name)
}

// MemberWrite covers a whole binding, including its scalar. A field
// with multiple assignments can only supply a single contiguous span.
type MemberWrite struct {
	RawStart, RawEnd uint32
	// Transform covers just this assignment, excluding neighboring
	// fields, separator tokens and unrelated decoding in the lane.
	Transform TransformMask
}

// MatchMemberWrite uses one complete retained lane. The predicate must
// be pure because it may run before the end of an assignment list. No
// match escapes if a later component is incomplete or ambiguous.
func (w *Workspace) MatchMemberWrite(accept func(MemberPath) bool) (MemberWrite, bool) {
	if accept == nil {
		return MemberWrite{}, false
	}
	a, g, s, ok := w.structuralField()
	if !ok || len(a) < 5 {
		return MemberWrite{}, false
	}
	object := a[0].Roles&RoleBraceOpen != 0
	const damaged = BoundHTTPField | BoundDocRegion | BoundControlChar | BoundUnparseable | BoundTruncation | BoundCommentCandidate | BoundUnicodeSeparator
	const incomplete = AtomFlagUnclosedQuote | AtomFlagEmbeddedControl | AtomFlagContainsEscape | AtomFlagNonASCII

	r := memberReader{path: MemberPath{w: w, terms: a, words: s}}
	isHashSep := func(idx int) bool {
		t := &a[idx]
		return t.Kind == AtomCommentBoundary && t.Roles&RoleSeparator != 0 && t.ViewEnd-t.ViewStart == 1 &&
			t.FieldID == 0 && t.Flags&(AtomFlagComplete|incomplete) == AtomFlagComplete &&
			t.Transform&TransformControl == 0 && !g[idx].BlocksReduction() &&
			g[idx].KindMask&(damaged&^BoundCommentCandidate) == 0
	}
	isQueryLead := func() bool {
		t := &a[0]
		return t.Kind == AtomSeparator && t.Roles&RoleWildcard != 0 && t.ViewEnd-t.ViewStart == 1 &&
			t.FieldID == 0 && t.Flags&(AtomFlagComplete|incomplete) == AtomFlagComplete &&
			t.Transform&TransformControl == 0 && !g[0].BlocksReduction() && g[0].KindMask&damaged == 0
	}
	urlFragment := false
	if !object && len(a) >= 6 && a[1].ViewStart == a[0].ViewEnd {
		if isQueryLead() {
			r.i = 1
		} else if isHashSep(0) {
			r.i, urlFragment = 1, true
		}
	}
	var hit MemberWrite
	for r.i < len(a) {
		r.path.size = 0
		first := r.i
		if object {
			if !r.readObject() || r.i != len(a) {
				return MemberWrite{}, false
			}
		} else if !r.readAssignment() {
			return MemberWrite{}, false
		}
		var transform TransformMask
		for i := first; i < r.i; i++ {
			t := &a[i]
			if t.FieldID != 0 || t.Flags&(AtomFlagComplete|incomplete) != AtomFlagComplete || t.Transform&TransformControl != 0 ||
				g[i].KindMask&damaged != 0 || g[i].BlocksReduction() || !object && i > 0 && t.ViewStart != a[i-1].ViewEnd {
				return MemberWrite{}, false
			}
			transform |= t.Transform
			if i > first && g[i].RawEnd > g[i].RawStart {
				transform |= g[i].Transform
			}
		}
		if hit.RawEnd == 0 && r.path.size > 1 && accept(r.path) {
			hit = MemberWrite{RawStart: a[first].RawStart, RawEnd: a[r.i-1].RawEnd, Transform: transform}
		}
		if r.i == len(a) {
			break
		}
		if a[r.i].ViewStart != a[r.i-1].ViewEnd || g[r.i].BlocksReduction() {
			return MemberWrite{}, false
		}
		if g[r.i].KindMask&damaged == 0 && r.operator(OpBitAnd) {
			if r.i == len(a) {
				return MemberWrite{}, false
			}
			continue
		}
		if !object && !urlFragment && isHashSep(r.i) {
			urlFragment = true
			r.i++
			if r.i == len(a) {
				return MemberWrite{}, false
			}
			continue
		}
		return MemberWrite{}, false
	}
	if r.next != len(s) {
		return MemberWrite{}, false
	}
	return hit, hit.RawEnd != 0
}

type memberReader struct {
	path    MemberPath
	i, next int
}

func (r *memberReader) bracket(role RoleMask) bool {
	a := r.path.terms
	if r.i >= len(a) || a[r.i].Roles&role == 0 || a[r.i].ViewEnd-a[r.i].ViewStart != 1 {
		return false
	}
	r.i++
	return true
}

func (r *memberReader) operator(op OperatorCode) bool {
	a := r.path.terms
	if r.i >= len(a) || a[r.i].Op != op || a[r.i].ViewEnd-a[r.i].ViewStart != 1 {
		return false
	}
	r.i++
	return true
}

func (r *memberReader) name(quotes RoleMask) bool {
	p := &r.path
	if r.i >= len(p.terms) || p.size == len(p.parts) {
		return false
	}
	t := p.terms[r.i]
	if t.Kind == AtomStringLiteralCandidate && t.Roles&quotes != 0 {
		if r.next >= len(p.words) {
			return false
		}
		v := &p.words[r.next]
		if !v.IsName() || v.OpaqueEscape || v.RawStart != t.RawStart || v.RawEnd != t.RawEnd {
			return false
		}
		p.parts[p.size] = uint8(MaxRetainedAtoms + r.next)
		r.next++
	} else {
		if _, n := p.w.identifierName(t); n == 0 {
			return false
		}
		p.parts[p.size] = uint8(r.i)
	}
	p.size++
	r.i++
	return true
}

func (r *memberReader) scalar(object bool) bool {
	p := &r.path
	if r.i >= len(p.terms) {
		return false
	}
	t := p.terms[r.i]
	if t.Kind == AtomStringLiteralCandidate {
		if r.next >= len(p.words) || t.Roles&RoleQuoteDouble == 0 {
			return false
		}
		v := &p.words[r.next]
		if !v.IsName() || v.RawStart != t.RawStart || v.RawEnd != t.RawEnd {
			return false
		}
		r.next++
	} else if !indexInteger(t) {
		if _, n := p.w.identifierName(t); n == 0 || object && !(p.w.IdentifierIs(t, "true") || p.w.IdentifierIs(t, "false") || p.w.IdentifierIs(t, "null")) {
			return false
		}
	}
	r.i++
	return true
}

func (r *memberReader) readAssignment() bool {
	if !r.name(0) {
		return false
	}
	for {
		switch {
		case r.operator(OpDot):
			if !r.name(0) {
				return false
			}
		case r.bracket(RoleSquareOpen):
			if !r.name(RoleQuoteSingle|RoleQuoteDouble) || !r.bracket(RoleSquareClose) {
				return false
			}
		default:
			return r.operator(OpEq) && r.scalar(false)
		}
	}
}

// A chain of single-member containers has an unambiguous path.
// General records and lists require the separate scoped member ledger.
func (r *memberReader) readObject() bool {
	for r.bracket(RoleBraceOpen) {
		if r.i >= len(r.path.terms) || r.path.terms[r.i].Roles&RoleQuoteDouble == 0 || !r.name(RoleQuoteDouble) || !r.operator(OpColonKV) {
			return false
		}
	}
	if r.path.size == 0 || !r.scalar(true) {
		return false
	}
	for i := 0; i < r.path.size; i++ {
		if !r.bracket(RoleBraceClose) {
			return false
		}
	}
	return true
}
