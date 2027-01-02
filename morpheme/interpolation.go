package morpheme

// InterpolationForm describes the lexical frame. A form does not
// identify a particular language, a host application or an active sink.
type InterpolationForm uint8

const (
	DoubleBraceExpression InterpolationForm = iota + 1
	SigilBraceExpression
	PercentAngleExpression
	AssignedAngleExpression
	AssignedBraceExpression
	PrefixedApplication
	SequenceApplication
)

// Interpolation is a bounded summary of one complete expression. Postfix
// operations have a left operand, and calls and subscripts must close in
// order. Indices in Body refer to retained terms until the next Reset.
type Interpolation struct {
	RawStart, RawEnd                                                  uint32
	View                                                              ViewKind
	Form                                                              InterpolationForm
	Body                                                              []Atom
	Head, Binding                                                     Atom
	Names, Numbers, Literals, Calls, Members, Indexes, Filters, Infix uint8
	Statement, FoldedFrame, FoldedName                                bool
}

func (p *Interpolation) delimit(a []Atom) bool {
	n := len(a)
	left, right := 1, n-1
	joined := func(i int) bool { return i > 0 && i < n && a[i].ViewStart == a[i-1].ViewEnd }
	width := func(i int) uint32 { return a[i].ViewEnd - a[i].ViewStart }
	switch {
	case a[0].Roles&RoleTemplateDelim != 0 && a[0].Roles&RoleBraceOpen != 0 && a[n-1].Roles&RoleBraceClose != 0:
		p.Form = DoubleBraceExpression
		size := uint32(2)
		if a[0].Roles&RoleVarSigil != 0 {
			p.Form = SigilBraceExpression
			size = 1
		}
		if width(n-1) != size || width(0) != 2 {
			return false
		}
	case n >= 4 && (a[0].Kind == AtomCommentBoundary || a[0].Op == OpMod) && joined(1) &&
		a[1].Roles&RoleBraceOpen != 0 && a[n-1].Roles&RoleBraceClose != 0 &&
		width(0) == 1 && width(1) == 1 && width(n-1) == 1:
		p.Form, left = SigilBraceExpression, 2
	case n >= 5 && a[0].Op == OpLt && a[1].Op == OpMod && joined(1) && a[n-2].Op == OpMod && a[n-1].Op == OpGt && joined(n-1):
		p.Form, left, right = PercentAngleExpression, 2, n-2
		p.Statement = true
		if a[2].Op == OpEq && width(2) == 1 && joined(2) {
			p.Statement = false
			left++
		}
		if a[right-1].Op == OpSemi {
			right--
		}
	case n >= 7 && a[0].Op == OpLt && a[1].Kind == AtomCommentBoundary && width(1) == 1 && joined(1) &&
		a[2].IsIdentifierLike() && joined(2) && a[3].IsIdentifierLike() && !joined(3) &&
		a[4].Op == OpEq && width(4) == 1 && a[n-1].Op == OpGt:
		p.Form, left, p.Head, p.Binding = AssignedAngleExpression, 5, a[2], a[3]
	case n >= 8 && a[0].Roles&RoleBraceOpen != 0 && width(0) == 1 && a[1].Op == OpMod && joined(1) &&
		a[2].IsIdentifierLike() && a[3].IsIdentifierLike() && !joined(3) && a[4].Op == OpEq && width(4) == 1 &&
		a[n-2].Op == OpMod && a[n-1].Roles&RoleBraceClose != 0 && width(n-1) == 1 && joined(n-1):
		p.Form, left, right, p.Head, p.Binding = AssignedBraceExpression, 5, n-2, a[2], a[3]
	default:
		return false
	}
	if left >= right {
		return false
	}
	p.Body = a[left:right:right]
	for i := range a {
		if (i < left || i >= right) && a[i].Transform&TransformUnicodeCompat != 0 {
			p.FoldedFrame = true
		}
	}
	return true
}

// CompleteInterpolation works solely on one retained field. It rejects
// prose, sibling roots, missing values and incomplete transport evidence.
func (w *Workspace) CompleteInterpolation() (Interpolation, bool) {
	a, g, _, ok := w.structuralField()
	if !ok {
		return Interpolation{}, false
	}
	return w.interpolationRange(a, g)
}

// IsolatedInterpolation reduces a complete non-letter interval inside
// a retained raw syntax window. A caller must separately verify both
// margins and the interval's byte width. No pre-existing identifier or
// neighboring field can supply an operand.
func (w *Workspace) IsolatedInterpolation(width int) (Interpolation, bool) {
	a, g, _, ok := w.structuralField()
	if !ok || w.DerivedChanged() || width <= 0 || width > int(w.rawPos) {
		return Interpolation{}, false
	}
	if len(a) > 0 && a[0].IsIdentifierLike() {
		a, g = a[1:], g[1:]
	}
	if n := len(a); n > 0 && a[n-1].IsIdentifierLike() {
		a, g = a[:n-1], g[:n-1]
	}
	if len(a) < 3 || int(a[len(a)-1].RawEnd-a[0].RawStart) != width {
		return Interpolation{}, false
	}
	return w.interpolationRange(a, g)
}

func (w *Workspace) interpolationRange(a []Atom, g []BoundaryEvidence) (Interpolation, bool) {
	var p Interpolation
	if len(a) < 3 || !p.delimit(a) {
		return Interpolation{}, false
	}
	return w.reduceExpression(p, a, g)
}

func (w *Workspace) reduceExpression(p Interpolation, a []Atom, g []BoundaryEvidence) (Interpolation, bool) {
	const damaged = BoundHTTPField | BoundDocRegion | BoundControlChar | BoundUnparseable | BoundTruncation | BoundUnicodeSeparator
	const incomplete = AtomFlagUnclosedQuote | AtomFlagEmbeddedControl | AtomFlagContainsEscape | AtomFlagNonASCII
	for i := range a {
		t := &a[i]
		if t.FieldID != 0 || t.Flags&(AtomFlagComplete|incomplete) != AtomFlagComplete || g[i].BlocksReduction() || g[i].KindMask&damaged != 0 ||
			g[i].KindMask&BoundCommentCandidate != 0 && t.Kind != AtomCommentBoundary ||
			i > 0 && t.ViewStart != a[i-1].ViewEnd && g[i].KindMask&(BoundWhitespace|BoundWhitespaceRun) == 0 {
			return Interpolation{}, false
		}
		if t.IsIdentifierLike() {
			if _, n := w.identifierName(*t); n == 0 {
				return Interpolation{}, false
			}
		}
	}
	if !p.expression() {
		return Interpolation{}, false
	}
	p.RawStart, p.RawEnd, p.View = a[0].RawStart, a[len(a)-1].RawEnd, a[0].View
	return p, true
}

// CompleteBoundInterpolation recognizes a declaration followed by a
// single output expression rooted at the declared symbol. Adjacent
// expressions on their own are insufficient. Both proofs must retain
// exact symbol bytes on the same lane and field.
func (w *Workspace) CompleteBoundInterpolation() (decl, use Interpolation, ok bool) {
	a, g, _, good := w.structuralField()
	if !good || len(a) < 10 || a[len(a)-1].Roles&RoleBraceClose == 0 {
		return
	}
	var from, to InterpolationForm
	switch {
	case a[0].Op == OpLt && a[1].Kind == AtomCommentBoundary:
		from, to = AssignedAngleExpression, SigilBraceExpression
	case a[0].Roles&RoleBraceOpen != 0 && a[1].Op == OpMod:
		from, to = AssignedBraceExpression, DoubleBraceExpression
	default:
		return
	}
	for i := 7; i+2 < len(a); i++ {
		if a[i].Roles&(RoleTemplateDelim|RoleBraceOpen) != RoleTemplateDelim|RoleBraceOpen {
			continue
		}
		if a[i].ViewStart != a[i-1].ViewEnd && g[i].KindMask&(BoundWhitespace|BoundWhitespaceRun) == 0 {
			return
		}
		d, valid := w.interpolationRange(a[:i], g[:i])
		if !valid || d.Form != from {
			return
		}
		u, valid := w.interpolationRange(a[i:], g[i:])
		if !valid || u.Form != to || !u.Body[0].IsIdentifierLike() || !w.SameIdentifier(d.Binding, u.Body[0]) {
			return
		}
		return d, u, true
	}
	return
}

// CompleteCoupledInterpolation recognizes two adjacent DoubleBraceExpression
// blocks on one complete field that mutate and invoke the same 2-level runtime
// receiver object (e.g. {{ recv.env.register(...) }}{{ recv.env.invoke(...) }})
// or a {% for v in ['...'] %}{{ v | filter }}{% endfor %} loop-bound pipe.
func (w *Workspace) CompleteCoupledInterpolation() (Interpolation, bool) {
	a, g, _, good := w.structuralField()
	if !good || len(a) < 12 {
		return Interpolation{}, false
	}
	// Form 1: {{ recv.prop.m1('...') }}{{ e2 }}
	// Either e2 also invokes the same 2-level receiver object, or e1 registers an execution callback on _self.env
	// followed immediately by an evaluation/filter/literal trigger expression e2.
	if a[0].Roles&(RoleTemplateDelim|RoleBraceOpen) == RoleTemplateDelim|RoleBraceOpen &&
		a[len(a)-1].Roles&(RoleTemplateDelim|RoleBraceClose) == RoleTemplateDelim|RoleBraceClose {
		for i := 6; i+3 <= len(a); i++ {
			if a[i].Roles&(RoleTemplateDelim|RoleBraceOpen) != RoleTemplateDelim|RoleBraceOpen ||
				a[i-1].Roles&(RoleTemplateDelim|RoleBraceClose) != RoleTemplateDelim|RoleBraceClose {
				continue
			}
			if a[i].ViewStart != a[i-1].ViewEnd && g[i].KindMask&(BoundWhitespace|BoundWhitespaceRun) == 0 {
				return Interpolation{}, false
			}
			e1, ok1 := w.interpolationRange(a[:i], g[:i])
			if !ok1 || e1.Form != DoubleBraceExpression || e1.Members < 2 || e1.Calls < 1 || e1.Literals < 1 || len(e1.Body) < 6 {
				return Interpolation{}, false
			}
			e2, ok2 := w.interpolationRange(a[i:], g[i:])
			if !ok2 || e2.Form != DoubleBraceExpression || len(e2.Body) == 0 {
				return Interpolation{}, false
			}
			sameRecv := len(e2.Body) >= 6 && e2.Members >= 2 && e2.Calls >= 1 && e2.Literals >= 1 &&
				e1.Body[0].IsIdentifierLike() && e2.Body[0].IsIdentifierLike() && w.SameIdentifier(e1.Body[0], e2.Body[0]) &&
				e1.Body[1].Op == OpDot && e2.Body[1].Op == OpDot &&
				e1.Body[2].IsIdentifierLike() && e2.Body[2].IsIdentifierLike() && w.SameIdentifier(e1.Body[2], e2.Body[2])
			envSetupTrigger := !sameRecv && e1.Body[0].IsIdentifierLike() && w.IdentifierIs(e1.Body[0], "_self") &&
				e1.Body[1].Op == OpDot && e1.Body[2].IsIdentifierLike() && w.IdentifierIs(e1.Body[2], "env") &&
				(e2.Literals >= 1 || e2.Filters >= 1 || e2.Calls >= 1)
			if !sameRecv && !envSetupTrigger {
				return Interpolation{}, false
			}
			e1.RawEnd = e2.RawEnd
			return e1, true
		}
	}
	// Form 2: {% for v in ['...'] %}{{ v | filter }}{% endfor %}
	if len(a) >= 16 && a[0].Roles&RoleBraceOpen != 0 && a[1].Op == OpMod &&
		a[len(a)-1].Roles&RoleBraceClose != 0 && a[len(a)-2].Op == OpMod &&
		a[2].IsIdentifierLike() && w.IdentifierIs(a[2], "for") && a[3].IsIdentifierLike() &&
		a[4].IsIdentifierLike() && w.IdentifierIs(a[4], "in") && a[5].Roles&RoleSquareOpen != 0 {
		loopVar := a[3]
		// Find closing '%}' of the for-header
		hdrEnd := -1
		hasLit := false
		for j := 6; j+7 < len(a); j++ {
			if a[j].Kind == AtomStringLiteralCandidate && a[j].ViewEnd-a[j].ViewStart > 2 {
				hasLit = true
			}
			if a[j].Op == OpMod && a[j+1].Roles&RoleBraceClose != 0 && a[j+1].ViewStart == a[j].ViewEnd {
				hdrEnd = j + 2
				break
			}
		}
		if hdrEnd > 0 && hasLit && len(a)-hdrEnd >= 8 {
			// Verify trailing {% endfor %}
			endStart := len(a) - 5
			if a[endStart].Roles&RoleBraceOpen != 0 && a[endStart+1].Op == OpMod &&
				a[endStart+2].IsIdentifierLike() && w.IdentifierIs(a[endStart+2], "endfor") {
				mid, ok := w.interpolationRange(a[hdrEnd:endStart], g[hdrEnd:endStart])
				if ok && mid.Form == DoubleBraceExpression && mid.Filters >= 1 && len(mid.Body) >= 3 &&
					mid.Body[0].IsIdentifierLike() && w.SameIdentifier(loopVar, mid.Body[0]) {
					mid.Literals++
					mid.RawStart = a[0].RawStart
					mid.RawEnd = a[len(a)-1].RawEnd
					return mid, true
				}
			}
		}
	}
	return Interpolation{}, false
}

// CompleteMemberApplication retains a free expression with an explicit
// receiver. It conveys syntax only. In particular this is not proof
// that the surrounding field actually evaluates expressions.
func (w *Workspace) CompleteMemberApplication() (Interpolation, bool) {
	a, g, _, ok := w.structuralField()
	if !ok || len(a) < 7 {
		return Interpolation{}, false
	}
	var p Interpolation
	switch {
	case a[0].IsIdentifierLike() && a[1].IsIdentifierLike() && a[0].ViewEnd < a[1].ViewStart:
		p.Head, p.Form, p.Body = a[0], PrefixedApplication, a[1:len(a):len(a)]
	case a[0].Roles&RoleSquareOpen != 0:
		p.Form, p.Body = SequenceApplication, a[:len(a):len(a)]
	default:
		return Interpolation{}, false
	}
	q, ok := w.reduceExpression(p, a, g)
	if !ok || q.Calls == 0 || q.Members == 0 || q.Filters != 0 || q.Infix != 0 || q.Indexes != 0 {
		return Interpolation{}, false
	}
	return q, true
}

// AppliedMember binds a single member operator to a literal source.
// Either a constructed receiver accepts the literal in a method,
// or a sequence of literals is called and its result is projected.
// A zero key means the argument is positional.
func (p *Interpolation) AppliedMember() (method, key Atom, ok bool) {
	a := p.Body
	if len(a) < 7 || p.Numbers != 0 || p.Literals == 0 {
		return
	}
	switch p.Form {
	case PrefixedApplication:
		if p.Calls != 2 || p.Literals != 1 || a[len(a)-1].Roles&RoleParenClose == 0 {
			return
		}
		lit := a[len(a)-2]
		if lit.Kind != AtomStringLiteralCandidate || lit.ViewEnd-lit.ViewStart <= 2 {
			return
		}
		i := len(a) - 3
		var argument Atom
		if a[i].Kind == AtomColon {
			argument = a[i-1]
			i -= 2
		}
		if i < 5 || a[i].Roles&RoleParenOpen == 0 || a[i-2].Op != OpDot || a[i-3].Roles&RoleParenClose == 0 ||
			a[i-4].Roles&RoleParenOpen == 0 || !a[i-5].IsIdentifierLike() {
			return
		}
		return a[i-1], argument, true
	case SequenceApplication:
		if p.Calls != 1 || p.Members < 2 || a[0].Roles&RoleSquareOpen == 0 {
			return
		}
		for i := 1; i < len(a); i += 2 {
			if a[i].Kind != AtomStringLiteralCandidate || a[i].ViewEnd-a[i].ViewStart <= 2 || i+1 >= len(a) {
				return
			}
			if a[i+1].Kind == AtomComma {
				continue
			}
			if i+7 >= len(a) || a[i+1].Roles&RoleSquareClose == 0 || a[i+2].Op != OpDot ||
				a[i+4].Roles&RoleParenOpen == 0 || a[i+5].Roles&RoleParenClose == 0 || a[i+6].Op != OpDot {
				return
			}
			return a[i+3], Atom{}, true
		}
	}
	return
}

// Each opening consumes one bounded frame. A call may have no
// arguments. Grouping and indexing always require an expression.
func (p *Interpolation) expression() bool {
	type frame struct {
		open RoleMask
		call bool
		seq  bool
	}
	var stack [MaxExprStackDepth]frame
	depth := 0
	value, name := false, false
	for i, t := range p.Body {
		joined := i > 0 && p.Body[i-1].ViewEnd == t.ViewStart
		if name && !t.IsIdentifierLike() {
			return false
		}
		switch {
		case t.IsIdentifierLike() || t.IsNumeric() || t.Kind == AtomStringLiteralCandidate:
			pipeFilter := name && i > 0 && p.Body[i-1].Op == OpPipe
			if value || name && !joined && !pipeFilter {
				return false
			}
			switch {
			case t.IsIdentifierLike():
				p.Names++
				// A spelling inside an argument or subscript is data,
				// unless it owns another postfix operation.
				if t.Transform&TransformUnicodeCompat != 0 && (depth == 0 ||
					i+1 < len(p.Body) && (p.Body[i+1].Kind == AtomBracketOpen || p.Body[i+1].Op == OpDot)) {
					p.FoldedName = true
				}
			case t.IsNumeric():
				p.Numbers++
			default:
				p.Literals++
			}
			value, name = true, false
		case t.Kind == AtomBracketOpen && t.Roles&RoleTemplateDelim == 0:
			sequence := !value && t.Roles&RoleSquareOpen != 0 && p.Form != PrefixedApplication && (i == 0 || p.Form != SequenceApplication)
			if depth == len(stack) || t.Roles&RoleSquareOpen != 0 && !value && !sequence || value && (!joined || t.Roles&RoleBraceOpen != 0 || p.Body[i-1].IsNumeric()) {
				return false
			}
			f := frame{open: t.Roles, seq: sequence}
			if value {
				if t.Roles&RoleSquareOpen != 0 {
					p.Indexes++
				} else {
					f.call = true
					p.Calls++
				}
			}
			stack[depth] = f
			depth++
			value = false
		case t.Kind == AtomBracketClose:
			if depth == 0 || t.Roles&RoleTemplateDelim != 0 {
				return false
			}
			depth--
			f := stack[depth]
			emptyCallOrSeq := (f.call || f.seq) && i > 0 && p.Body[i-1].Kind == AtomBracketOpen
			if !matchesCloser(f.open, t.Roles) || !value && !emptyCallOrSeq {
				return false
			}
			value = true
		case t.Op == OpDot || t.Kind == AtomSeparator && t.Roles&RoleWildcard != 0:
			if !value || !joined {
				return false
			}
			if t.Op == OpDot {
				p.Members++
			} else {
				p.Filters++
			}
			value, name = false, true
		case t.Op == OpPipe && p.Form != PrefixedApplication && p.Form != SequenceApplication:
			if !value {
				return false
			}
			p.Filters++
			value, name = false, true
		case t.Kind == AtomColon && p.Form == PrefixedApplication:
			if !value || depth == 0 || !stack[depth-1].call || i < 2 || !p.Body[i-1].IsIdentifierLike() ||
				p.Body[i-2].Roles&RoleParenOpen == 0 && p.Body[i-2].Kind != AtomComma {
				return false
			}
			value = false
		case t.Kind == AtomComma:
			if depth == 0 || !value || !stack[depth-1].call && !stack[depth-1].seq {
				return false
			}
			value = false
		case t.Op == OpAdd || t.Op == OpSub || t.Op == OpMul || t.Op == OpDiv || t.Op == OpMod:
			if !value {
				return false
			}
			p.Infix++
			value = false
		default:
			return false
		}
	}
	return depth == 0 && value
}
