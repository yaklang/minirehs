package morpheme

// WordKind is the shape of one whitespace- or operator-delimited
// operand. A leading slash on a single name remains ambiguous between
// a switch and a path. Only the caller knows the receiving grammar.
type WordKind uint8

const (
	WordUnknown WordKind = iota
	WordSymbol
	WordNumber
	WordQualified
	WordPath
	WordModifier
	WordQuoted
	WordBoundary
	WordOctets
	WordExpansionOpen
	WordExpansionClose
	WordAnnotation // a spaced, single-line suffix including its marker
)

// ArgumentWord is one complete terminal group. Names are checked
// against verified symbol bytes, never against a hash.
type ArgumentWord struct {
	RawStart, RawEnd uint32
	Kind             WordKind
	Op               OperatorCode
	EscapedGap       bool
	Components       uint8
	Number           int64
	name, tail       [MaxVerifySpanBytes]byte
	n, m             uint8
}

func (a *ArgumentWord) Is(s string) bool       { return a.n > 0 && string(a.name[:a.n]) == s }
func (a *ArgumentWord) IsFold(s string) bool   { return a.n > 0 && eqFoldSlice(a.name[:a.n], s) }
func (a *ArgumentWord) SuffixIs(s string) bool { return a.m > 0 && eqFoldSlice(a.tail[:a.m], s) }
func (a *ArgumentWord) HasSuffix() bool        { return a.m != 0 }

// NameBytes borrows a verified symbol, excluding qualifiers. Its contents
// are read-only and invalidated by the next Reset.
func (a *ArgumentWord) NameBytes() []byte { return a.name[:a.n:a.n] }

// ArgumentList retains the shape and original offsets of a complete
// short expression. A final quoted argument may contain its own terms.
// Unknown operators, incomplete and split operands invalidate the list.
type ArgumentList struct {
	words       [MaxSymbolSlots]ArgumentWord
	count       uint8
	View        ViewKind
	Interrupted bool
	Final       LiteralForm
}

// Words borrows the reduced sequence until the next scan.
func (l *ArgumentList) Words() []ArgumentWord { return l.words[:l.count] }

func (w *Workspace) EffectiveArguments() *ArgumentList {
	if !w.finished || w.Status.IsIncomplete() || w.Status&StatusInvalidEncoding != 0 || w.curFieldID > 1 {
		return nil
	}
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		ln = &w.lanes[1]
	}
	if ln.arguments.count == 0 || ln.arguments.words[ln.arguments.count-1].RawEnd != w.rawPos {
		return nil
	}
	return &ln.arguments
}

func argumentBoundary(a Atom) bool {
	if a.Kind == AtomKeywordCandidate {
		return false
	}
	switch a.Op {
	case OpAnd, OpOr, OpPipe, OpBitAnd, OpSemi, OpGt, OpRedirect:
		return true
	}
	return false
}

// A possible trailing annotation needs its own spaced separator and a
// closed text suffix. Never let a fragment, an embedded operator or a
// second line turn an incomplete application into a complete one.
func annotationTail(a []Atom, b []BoundaryEvidence, i int) bool {
	const prefix = RolePrefixOp | RoleSeparator
	if i < 2 || i+1 >= len(a) || a[i].Kind != AtomCommentBoundary ||
		a[i].Roles&prefix != prefix || a[i].Roles&RoleSuffixOp != 0 ||
		b[i].KindMask&BoundWhitespace == 0 {
		return false
	}
	for j := i + 1; j < len(a); j++ {
		if b[j].KindMask&BoundWhitespace == 0 || b[j].KindMask&BoundCommentCandidate != 0 ||
			!a[j].IsIdentifierLike() && a[j].Kind != AtomInteger || a[j].Roles&RoleVarSigil != 0 {
			return false
		}
	}
	return true
}

// Reduce an intact typed ring at field close. No retained prefix or
// suffix is substituted for the whole expression. The operand stack
// and the symbol table never outlive the current field.
func (ln *laneState) finishArguments() {
	n := int(ln.ringCount)
	if n == 0 {
		return
	}
	list := &ln.arguments
	list.count = 0
	if n < 2 || n > MaxSymbolSlots || int(ln.totalAtoms) != n || ln.lexer.inFenceRegion || ln.fences.seen {
		return
	}
	a, b := ln.atomRing[:n], ln.boundRing[:n]
	if a[0].ViewStart != 0 || a[n-1].ViewEnd != ln.lexer.viewPos || a[0].FieldID != 0 {
		return
	}
	list.View = ln.lexer.view
	list.Interrupted = false
	const broken = BoundDocRegion | BoundUnparseable | BoundLineBreak | BoundHTTPField | BoundTruncation
	annotation := n
	for i, t := range a {
		if t.FieldID != 0 || t.Flags&AtomFlagComplete == 0 || b[i].KindMask&broken != 0 ||
			t.Transform&(TransformHypothesis|TransformHTMLEntity|TransformNested) != 0 {
			return
		}
		if b[i].KindMask&BoundCommentCandidate != 0 {
			if annotation != n || !annotationTail(a, b, i) {
				return
			}
			annotation = i
		}
		list.Interrupted = list.Interrupted || t.Transform&TransformControl != 0
	}
	space := func(i int) bool { return i < n && b[i].KindMask&BoundWhitespace != 0 }
	joined := func(i int) bool { return i < n && a[i-1].ViewEnd == a[i].ViewStart }
	// A value can be followed immediately by a closed expansion.
	// Preserve both edges as words. This keeps the role of the inner
	// application independent of infix control operators or prose.
	enclosed := n >= 4 && joined(1) && joined(2) && joined(n-1) && attachedExpansion(a[1], a[n-1])
	count := 0
	for i := 0; i < n; {
		t := a[i]
		v := ArgumentWord{RawStart: t.RawStart}
		if i > 0 && !space(i) && !argumentBoundary(t) && !argumentBoundary(a[i-1]) && !(enclosed && (i == 1 || i == 2 || i == n-1)) {
			return
		}
		switch {
		case i == annotation:
			v.Kind = WordAnnotation
			v.Components = uint8(n - i - 1)
			i = n
		case enclosed && i == 1:
			v.Kind = WordExpansionOpen
			i++
		case enclosed && i == n-1:
			v.Kind = WordExpansionClose
			i++
		case t.Flags&AtomFlagOctetTuple != 0:
			v.Kind = WordOctets
			i++
		case argumentBoundary(t):
			v.Kind, v.Op = WordBoundary, t.Op
			i++
		case t.IsIdentifierLike() && t.Roles&RoleVarSigil == 0:
			v.Kind = WordSymbol
			v.name, v.n = ln.targetName(t)
			if v.n == 0 {
				return
			}
			i++
			if joined(i) && a[i].Op == OpDot && joined(i+1) {
				v.Kind = WordQualified
				v.tail, v.m = ln.targetName(a[i+1])
				if v.m == 0 {
					return
				}
				i += 2
			}
		case t.Kind == AtomInteger && t.Flags&AtomFlagFiniteExact != 0:
			v.Kind, v.Number = WordNumber, t.IntVal
			i++
		case t.Op == OpDiv || t.Op == OpSub:
			if !joined(i + 1) {
				return
			}
			v.Kind, v.Op = WordModifier, t.Op
			v.name, v.n = ln.targetName(a[i+1])
			if v.n == 0 {
				return
			}
			i += 2
			if joined(i) && a[i].Kind == AtomColon && joined(i+1) {
				v.tail, v.m = ln.targetName(a[i+1])
				if v.m == 0 {
					return
				}
				i += 2
			} else if t.Op == OpDiv && joined(i) && a[i].Op == OpDiv {
				v.Kind = WordPath
				v.Components = 1
				for joined(i) && (a[i].Op == OpDiv || a[i].Op == OpDot) && joined(i+1) {
					if !a[i+1].IsIdentifierLike() || a[i+1].Roles&RoleVarSigil != 0 {
						return
					}
					if a[i].Op == OpDiv {
						v.Components++
					}
					i += 2
				}
				if v.Components < 2 {
					return
				}
			}
		case i+1 == n && t.Kind == AtomStringLiteralCandidate && t.Roles&(RoleQuoteSingle|RoleQuoteDouble) != 0 && t.Flags&AtomFlagContainsEscape == 0 && ln.lexer.literal.Len() > 0:
			v.Kind = WordQuoted
			list.Final = ln.lexer.literal
			i++
		default:
			return
		}
		if v.Kind != WordBoundary && joined(i) && a[i].Op == OpXor && a[i].ViewEnd-a[i].ViewStart == 1 && space(i+1) {
			v.EscapedGap = true
			i++
		}
		v.RawEnd = a[i-1].RawEnd
		list.words[count] = v
		count++
	}
	if count >= 2 {
		if list.words[count-1].Kind != WordQuoted {
			list.Final = LiteralForm{}
		}
		list.count = uint8(count)
	}
}

func attachedExpansion(open, close Atom) bool {
	const parens = RoleTemplateDelim | RoleVarSigil | RoleParenOpen
	return open.Roles&parens == parens && close.Roles&RoleParenClose != 0 ||
		open.Kind == AtomQuote && close.Kind == AtomQuote && open.Roles&close.Roles&RoleQuoteBacktick != 0
}
