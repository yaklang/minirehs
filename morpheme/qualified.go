package morpheme

// WordApplication is a whole-field juxtaposition of a head word and a
// qualified operand. Optional prefix and scheme tokens belong to the same
// expression. It makes no assumptions about what any word denotes.
type WordApplication struct {
	RawStart, RawEnd                     uint32
	FieldID                              uint16
	View                                 ViewKind
	Octets, Qualified, Path, Count, Dash bool
	Interpolated, PathTerm               bool
	Port                                 uint16
	head, prefix, scheme                 [MaxVerifySpanBytes]byte
	headLen, prefixLen, schemeLen        uint8
}

// HeadIs and PrefixIs preserve case, as do the symbols in an application.
func (p WordApplication) HeadIs(s string) bool {
	return p.headLen != 0 && string(p.head[:p.headLen]) == s
}
func (p WordApplication) PrefixIs(s string) bool {
	return p.prefixLen != 0 && string(p.prefix[:p.prefixLen]) == s
}
func (p WordApplication) HasPrefix() bool { return p.prefixLen != 0 }
func (p WordApplication) HasScheme() bool { return p.schemeLen != 0 }
func (p WordApplication) SchemeIs(s string) bool {
	return p.schemeLen != 0 && eqFoldSlice(p.scheme[:p.schemeLen], s)
}

// EffectiveWordApplication requires a single complete field. A partial
// retained suffix, a multi-field stream or a truncation cannot qualify.
func (w *Workspace) EffectiveWordApplication() (WordApplication, bool) {
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		ln = &w.lanes[1]
	}
	p := ln.application
	return p, w.finished && !w.Status.IsIncomplete() && w.curFieldID <= 1 && p.headLen != 0 && p.RawEnd == w.rawPos
}

// Reduce the already typed, non-wrapping prefix at field close. No raw or
// decoded input bytes are revisited. This relation only holds when the last
// operand consumes the field, including after a transport flush.
func (ln *laneState) finishWordApplication() {
	n := int(ln.ringCount)
	if n == 0 {
		return
	}
	ln.application = WordApplication{}
	if n < 2 || n > MaxSymbolSlots || int(ln.totalAtoms) != n || ln.lexer.inFenceRegion {
		return
	}
	a := ln.atomRing[:n]
	if a[0].ViewStart != 0 || a[n-1].ViewEnd != ln.lexer.viewPos || !a[0].IsIdentifierLike() {
		return
	}
	const broken = BoundCommentCandidate | BoundLineBreak | BoundControlChar | BoundDocRegion | BoundUnparseable | BoundTruncation
	for i := range a {
		if a[i].FieldID != a[0].FieldID || a[i].Flags&AtomFlagComplete == 0 || ln.boundRing[i].KindMask&broken != 0 || a[i].Transform&TransformControl != 0 {
			return
		}
	}
	space := func(i int) bool { return i < n && ln.boundRing[i].KindMask&BoundWhitespace != 0 }
	joined := func(i int) bool { return i < n && a[i-1].ViewEnd == a[i].ViewStart }
	p := WordApplication{RawStart: a[0].RawStart, RawEnd: a[n-1].RawEnd, FieldID: a[0].FieldID, View: ln.lexer.view}
	p.head, p.headLen = ln.targetName(a[0])
	if p.headLen == 0 || !space(1) {
		return
	}
	i := 1
	if a[i].Op == OpSub {
		i++
		if !joined(i) {
			return
		}
		p.prefix, p.prefixLen = ln.targetName(a[i])
		if p.prefixLen == 0 {
			return
		}
		i++
		if joined(i) && a[i].Op == OpSub {
			p.Dash = true
			i++
		} else if space(i) && a[i].Kind == AtomInteger && a[i].IntVal > 0 {
			p.Count = true
			i++
		}
		if !space(i) {
			return
		}
	}
	if qualifiedScheme(a[i:]) {
		p.scheme, p.schemeLen = ln.targetName(a[i])
		if p.schemeLen == 0 {
			return
		}
	}
	if p.qualifiedOperand(a[i:]) {
		ln.application = p
	}
}

// CompleteReference reuses the operand grammar without manufacturing an
// application head. A complete reference owns one scheme, authority and
// optional path on the declared view. No fragment of a longer input, a
// second transport field or a hypothetical decoding can supply a term.
func (w *Workspace) CompleteReference() (WordApplication, bool) {
	a, gaps, _, ok := w.CompleteSymbolicField()
	if !ok || !qualifiedScheme(a) || a[0].Flags&AtomFlagAlphaNumeric == 0 || w.DerivedChanged() && !w.DeclaredTransportOnly() {
		return WordApplication{}, false
	}
	const broken = BoundCommentCandidate | BoundLineBreak | BoundControlChar | BoundDocRegion | BoundUnparseable | BoundTruncation | BoundWhitespace
	for i, t := range a {
		if t.FieldID != 0 || t.View != a[0].View || t.Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete ||
			gaps[i].KindMask&broken != 0 || i > 0 && a[i-1].RawEnd != t.RawStart {
			return WordApplication{}, false
		}
	}
	p := WordApplication{RawStart: a[0].RawStart, RawEnd: a[len(a)-1].RawEnd, View: a[0].View}
	p.scheme, p.schemeLen = w.identifierName(a[0])
	if !p.HasScheme() || !p.qualifiedOperand(a) {
		return WordApplication{}, false
	}
	return p, true
}

func qualifiedScheme(a []Atom) bool {
	return len(a) >= 5 && a[1].Kind == AtomColon && a[2].Op == OpDiv && a[3].Op == OpDiv
}

// qualifiedOperand operates only on bounded terms. In either use the
// authority and all of its operands must end at the field boundary.
func (p *WordApplication) qualifiedOperand(a []Atom) bool {
	i, n := 0, len(a)
	if n == 0 || p.HasScheme() && n < 5 {
		return false
	}
	// A compound operand has no unclaimed whitespace or operators.
	for j := 1; j < n; j++ {
		if a[j-1].ViewEnd != a[j].ViewStart {
			return false
		}
	}
	if p.HasScheme() {
		i = 4
	}
	if a[i].Flags&AtomFlagOctetTuple != 0 {
		p.Octets = true
		i++
	} else {
		word := func(j int) bool {
			return j < n && a[j].IsIdentifierLike() && a[j].Flags&AtomFlagAlphaNumeric != 0 && a[j].ByteLen <= 63
		}
		if !word(i) {
			return false
		}
		start := a[i].ViewStart
		for i++; i+1 < n && (a[i].Op == OpDot || a[i].Op == OpSub) && word(i+1); i += 2 {
			if a[i].Op == OpDot {
				p.Qualified = true
			}
		}
		if !p.Qualified || a[i-1].ByteLen < 2 || a[i-1].ViewEnd-start > 253 {
			return false
		}
	}
	if p.HasScheme() && i+1 < n && a[i].Kind == AtomColon && a[i+1].Kind == AtomInteger && a[i+1].IntVal > 0 && a[i+1].IntVal <= 65535 {
		p.Port = uint16(a[i+1].IntVal)
		i += 2
	}
	if p.HasScheme() && i < n && a[i].Op == OpDiv {
		p.Path = true
		p.PathTerm = a[n-1].IsIdentifierLike() || a[n-1].IsNumeric()
		i++
		for i < n {
			switch {
			case a[i].Kind == AtomVariableCandidate && a[i].Roles&RoleDollarSigil != 0:
				p.Interpolated = true
			case a[i].IsIdentifierLike() && a[i].Roles&RoleVarSigil == 0, a[i].IsNumeric(), a[i].Op == OpDiv, a[i].Op == OpDot, a[i].Op == OpSub:
			default:
				return false
			}
			i++
		}
	}
	return i == n
}

// VersionedTail reduces a whole, untransformed sequence of the form
// [name-]alphanumeric.digits.digits.name[.name]. The last numeric token
// owns its trailing dot. Reject a missing, repeated or detached dot.
// Returned atoms borrow the workspace and have no file type semantics.
func (w *Workspace) VersionedTail() []Atom {
	if w.DerivedChanged() {
		return nil
	}
	a, _, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) < 4 || len(a) > 8 {
		return nil
	}
	for i, t := range a {
		if t.Transform != 0 || t.Flags&AtomFlagComplete == 0 || i > 0 && a[i-1].RawEnd != t.RawStart {
			return nil
		}
	}
	if a[0].Flags&AtomFlagAlphaNumeric != 0 && a[1].Op == OpSub {
		a = a[2:]
	}
	if (len(a) != 4 && len(a) != 6) || a[0].Kind != AtomMixedIdentifier || a[0].Flags&AtomFlagAlphaNumeric == 0 ||
		a[1].Op != OpDot || a[2].Flags&AtomFlagDottedPrefix == 0 || a[3].Flags&AtomFlagAlphaNumeric == 0 {
		return nil
	}
	if len(a) == 6 && (a[4].Op != OpDot || a[5].Flags&AtomFlagAlphaNumeric == 0) {
		return nil
	}
	return a[3:]
}
