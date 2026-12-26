package morpheme

// NamedDeclaration is a complete angle declaration with a subject, an
// optional modifier and one or two quoted operands. The application owns
// the meaning of the names. No element opener or closing tag is proof.
type NamedDeclaration struct {
	RawStart, RawEnd uint32
	Head, Modifier   Atom
	Literals         int
}

// DeclarationAt interprets a fixed-size local reduction at an effective
// atom index. A surrounding declaration subset need not be closed for a
// complete inner declaration to be reported. A different field can never
// supply any of its terms.
func (w *Workspace) DeclarationAt(i int) (NamedDeclaration, bool) {
	no := NamedDeclaration{}
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 || w.curFieldID > 1 || w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos {
		return no, false
	}
	a := w.EffectiveAtomsForCheck()
	if i < 0 || i > len(a)-6 {
		return no, false
	}
	a = a[i:]
	if a[0].Op != OpLt || a[1].Op != OpNot || a[1].ViewEnd-a[1].ViewStart != 1 || a[0].ViewEnd != a[1].ViewStart || a[1].ViewEnd != a[2].ViewStart || !a[2].IsIdentifierLike() {
		return no, false
	}
	d := NamedDeclaration{RawStart: a[0].RawStart, Head: a[2]}
	j := 3
	if a[j].Op == OpMod {
		j++
	}
	if !a[j].IsIdentifierLike() {
		return no, false
	}
	j++
	if a[j].IsIdentifierLike() {
		d.Modifier = a[j]
		j++
	}
	for j < len(a) && d.Literals < 2 && a[j].Kind == AtomStringLiteralCandidate {
		if a[j].Flags&(AtomFlagComplete|AtomFlagContainsEscape|AtomFlagUnclosedQuote) != AtomFlagComplete || a[j].Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 {
			return no, false
		}
		d.Literals++
		j++
	}
	if d.Literals == 0 || j >= len(a) || a[j].Op != OpGt {
		return no, false
	}
	b := w.PrimaryBoundaries()
	if w.DerivedChanged() {
		b = w.DerivedBoundaries()
	}
	if i+j >= len(b) {
		return no, false
	}
	for k := 3; k <= j; k++ {
		edge := &b[i+k]
		if edge.BlocksReduction() || edge.KindMask&(BoundCommentCandidate|BoundHTTPField|BoundDocRegion|BoundTruncation|BoundUnparseable) != 0 || k != j && edge.KindMask&(BoundWhitespace|BoundLineBreak|BoundWhitespaceRun) == 0 {
			return no, false
		}
	}
	d.RawEnd = a[j].RawEnd
	return d, true
}
