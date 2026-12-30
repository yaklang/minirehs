package morpheme

// LiteralForm keeps the word and punctuation structure of a short,
// unescaped quoted operand. Whitespace separates words. No term can
// borrow a suffix from another literal. Missing or unsupported shapes
// contribute no positive proof and do not change outer syntax.
type LiteralForm struct {
	data             [3 * MaxVerifySpanBytes]byte
	terms            [MaxGrammarIslands]literalTerm
	n, used          uint8
	gap, unsupported bool
}

type literalTerm struct {
	start, size, op     byte
	gap, numeric, mixed bool
}

func (v *LiteralForm) reset() {
	// Committed shapes can be borrowed across a workspace reset. Never
	// include unused bytes from the previous value in a new binding.
	*v = LiteralForm{}
}

// feed observes the same rune event as the outer lexer. Only compact
// printable terminals are eligible for exact comparisons.
func (v *LiteralForm) feed(r rune) {
	if v.unsupported {
		return
	}
	if r == ' ' || r == '\t' {
		v.gap = true
		return
	}
	if r < '!' || r > '~' || r == '\\' {
		v.unsupported = true
		return
	}
	word := isASCIIAlpha(r) || isASCIIDigit(r) || r == '_'
	if word && !v.gap && v.n > 0 && v.terms[v.n-1].op == 0 {
		if v.terms[v.n-1].size >= MaxVerifySpanBytes || int(v.used) == len(v.data) {
			v.unsupported = true
			return
		}
		v.data[v.used] = byte(r)
		v.used++
		last := &v.terms[v.n-1]
		last.mixed = last.mixed || last.numeric && !isASCIIDigit(r)
		last.size++
		return
	}
	if int(v.n) == len(v.terms) {
		v.unsupported = true
		return
	}
	t := literalTerm{gap: v.gap}
	if word {
		if int(v.used) == len(v.data) {
			v.unsupported = true
			return
		}
		t.start, t.size, t.numeric = v.used, 1, isASCIIDigit(r)
		v.data[v.used] = byte(r)
		v.used++
	} else {
		t.op = byte(r)
	}
	v.terms[v.n] = t
	v.n++
	v.gap = false
}

// Len is zero for an unknown structure. All comparisons are total.
func (v *LiteralForm) Len() int {
	if v.unsupported {
		return 0
	}
	return int(v.n)
}
func (v *LiteralForm) Word(i int) bool { return i >= 0 && i < v.Len() && v.terms[i].size > 0 }
func (v *LiteralForm) WordIs(i int, s string) bool {
	if !v.Word(i) {
		return false
	}
	t := v.terms[i]
	return eqFoldSlice(v.data[t.start:t.start+t.size], s)
}
func (v *LiteralForm) Punct(i int) byte {
	if i >= 0 && i < v.Len() {
		return v.terms[i].op
	}
	return 0
}
func (v *LiteralForm) Joined(i int) bool { return i > 0 && i < v.Len() && !v.terms[i].gap }

// PrefixedCalls reduces a prefix word followed by calls on integer
// literals. The prefix must be separate and the calls must use a
// uniform join. A single call has no join. The caller decides whether
// a final semicolon is required in the enclosing language.
func (v *LiteralForm) PrefixedCalls() (count int, join byte) {
	n := v.Len()
	if v.Punct(n-1) == ';' {
		n--
	}
	if n < 5 || !v.Word(0) || v.terms[0].numeric || v.Joined(1) {
		return 0, 0
	}
	for i := 1; i < n; i += 5 {
		if i+4 > n || !v.Word(i) || v.terms[i].numeric ||
			v.Punct(i+1) != '(' || !v.terms[i+2].numeric || v.terms[i+2].mixed || v.Punct(i+3) != ')' {
			return 0, 0
		}
		count++
		if i+4 == n {
			return count, join
		}
		op := v.Punct(i + 4)
		if (op != '.' && op != ',' && op != '+') || (join != 0 && join != op) {
			return 0, 0
		}
		join = op
	}
	return 0, 0
}

// LiteralBinding is a value linked to its exact attribute and opening
// element. ElementEnd is zero until the owning tag has reduced completely.
type LiteralBinding struct {
	RawStart, RawEnd, ValueStart uint32
	ElementStart, ElementEnd     uint32
	FieldID                      uint16
	View                         ViewKind
	Value                        LiteralForm
	owner, key                   [MaxVerifySpanBytes]byte
	ownerLen, keyLen             uint8
}

func (b *LiteralBinding) ElementIs(s string) bool {
	return b.ownerLen > 0 && eqFoldSlice(b.owner[:b.ownerLen], s)
}
func (b *LiteralBinding) KeyIs(s string) bool {
	return b.keyLen > 0 && eqFoldSlice(b.key[:b.keyLen], s)
}

type literalState struct {
	owner               [MaxVerifySpanBytes]byte
	start               uint32
	length, next, count uint8
	bindings            [MaxGrammarIslands]LiteralBinding
}

func (w *Workspace) EffectiveLiteralBindings() []LiteralBinding {
	s := &w.lanes[0].literals
	if w.DerivedChanged() {
		s = &w.lanes[1].literals
	}
	return s.bindings[:s.count]
}

func (s *literalState) closeElement(c CompositeAtom) {
	if c.Kind != CompElementStart || c.RawStart != s.start || s.length == 0 {
		return
	}
	s.length = 0
	if c.Flags&(CompFlagComplete|CompFlagInsideDocFence) != CompFlagComplete {
		return
	}
	for i := 0; i < int(s.count); i++ {
		v := &s.bindings[i]
		if v.ElementStart == c.RawStart && v.FieldID == c.FieldID && v.RawEnd < c.RawEnd {
			v.ElementEnd = c.RawEnd
			v.View = c.View
		}
	}
}

func (ln reductionLane) bindLiteral(b BoundaryEvidence, a Atom) {
	s := &ln.literals
	if s.length == 0 || ln.sr.openTags == 0 || ln.ringCount < 5 || ln.lexer.inFenceRegion ||
		a.Kind != AtomStringLiteralCandidate || a.Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 ||
		a.Flags&(AtomFlagComplete|AtomFlagContainsEscape) != AtomFlagComplete || a.Transform&TransformControl != 0 || ln.lexer.literal.Len() == 0 {
		return
	}
	i := (ln.ringHead + AtomRingSize - 3) % AtomRingSize
	j := (i + 1) % AtomRingSize
	eq := ln.atomRing[j]
	const broken = BoundCommentCandidate | BoundDocRegion | BoundUnparseable | BoundTruncation | BoundHTTPField
	if eq.Op != OpEq || eq.ViewEnd-eq.ViewStart != 1 || (b.KindMask|ln.boundRing[j].KindMask)&broken != 0 {
		return
	}
	key, n := ln.targetName(ln.atomRing[i])
	if n == 0 {
		return
	}
	// Attribute names may be compound. Do not promote a suffix of a
	// longer name to an independent binding.
	if ln.boundRing[i].KindMask&BoundWhitespace == 0 && ln.ringCount >= 7 {
		h := (i + AtomRingSize - 2) % AtomRingSize
		dash := ln.atomRing[(h+1)%AtomRingSize]
		if dash.Op != OpSub || dash.ViewStart != ln.atomRing[h].ViewEnd || dash.ViewEnd != ln.atomRing[i].ViewStart {
			return
		}
		prefix, k := ln.targetName(ln.atomRing[h])
		if k == 0 || int(n+k)+1 > len(key) {
			return
		}
		prefix[k] = '-'
		copy(prefix[k+1:], key[:n])
		key, n, i = prefix, k+n+1, h
	}
	head := ln.atomRing[i]
	if ln.boundRing[i].KindMask&(broken|BoundWhitespace) != BoundWhitespace || head.FieldID != a.FieldID || head.RawStart <= s.start {
		return
	}
	p := &s.bindings[s.next]
	*p = LiteralBinding{RawStart: head.RawStart, RawEnd: a.RawEnd, ValueStart: a.RawStart, ElementStart: s.start, FieldID: a.FieldID, View: a.View,
		owner: s.owner, ownerLen: s.length, key: key, keyLen: n, Value: ln.lexer.literal}
	s.next = (s.next + 1) % MaxGrammarIslands
	if int(s.count) < len(s.bindings) {
		s.count++
	}
}

// AssignedCall checks the entire "name: function(...)" expression,
// allowing a trailing semicolon. It returns zero on any dangling group.
// An unrelated label, a second declaration or a quoted call is not one
// such expression.
func (v *LiteralForm) AssignedCall() (maxDepth int) {
	n := v.Len()
	if v.Punct(n-1) == ';' {
		n--
	}
	name := func(i int) bool { return v.Word(i) && !v.terms[i].numeric }
	if !name(0) || v.Punct(1) != ':' || !name(2) || v.Punct(3) != '(' || v.Punct(n-1) != ')' {
		return 0
	}
	depth := 0
	for i := 3; i < n; i++ {
		switch v.Punct(i) {
		case '(':
			if !name(i - 1) {
				return 0
			}
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
		case ')':
			if prev := v.Punct(i - 1); prev == ',' || prev == '.' {
				return 0
			}
			depth--
			if depth < 0 || depth == 0 && i+1 != n {
				return 0
			}
		case 0:
			if v.terms[i].mixed {
				return 0
			}
			switch v.Punct(i - 1) {
			case '(', '.', ',':
			default:
				return 0
			}
		case '.':
			if !v.Word(i-1) || !v.Word(i+1) || v.terms[i-1].numeric != v.terms[i+1].numeric {
				return 0
			}
		case ',':
			if !v.Word(i-1) && v.Punct(i-1) != ')' || !v.Word(i+1) {
				return 0
			}
		default:
			return 0
		}
	}
	if depth != 0 {
		return 0
	}
	return maxDepth
}

// ReferencedValue returns the word assigned in a declaration followed
// by a delimited reference to that same local name. A different name,
// concatenated suffix or additional expression cannot share the binding.
func (v *LiteralForm) ReferencedValue() []byte {
	n := v.Len()
	if n < 8 || !v.Word(0) || !v.Word(1) || v.Joined(1) || v.Punct(2) != '=' || !v.Word(3) {
		return nil
	}
	i := 4
	if v.Punct(i) == '!' && v.Joined(i) {
		i++
	}
	if v.Punct(i) != '&' && v.Punct(i) != ';' {
		return nil
	}
	i++
	if v.Punct(i) == '&' && v.Punct(i-1) == '&' && v.Joined(i) {
		i++
	}
	if i+3 != n || v.Punct(i) != '!' || !v.Word(i+1) || !v.Joined(i+1) || v.Punct(i+2) != '!' || !v.Joined(i+2) {
		return nil
	}
	x, y := v.terms[1], v.terms[i+1]
	if x.numeric || y.numeric || x.size != y.size || string(v.data[x.start:x.start+x.size]) != string(v.data[y.start:y.start+y.size]) {
		return nil
	}
	t := v.terms[3]
	return v.data[t.start : t.start+t.size : t.start+t.size]
}
