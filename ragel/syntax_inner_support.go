package ragel

// In a data container, a keyword, trailing punctuation or an isolated
// call in prose is weak evidence. Keep those languages in Alternatives
// without changing how the same text is interpreted as a program.
func (x *innerState) supported(v *SyntaxSummary) SyntaxLanguage {
	hit := v.Languages
	if hit&SyntaxSQL != 0 {
		q := &v.SQL
		// A fragment may end inside an open projection. Require an
		// operand and a second relation in the same child. Never join
		// keywords or operands across string boundaries.
		partial := q.Projections != 0 && (q.Identifiers != 0 || q.Literals != 0) &&
			(q.BrokenScopes != 0 || q.Operators != 0 || q.Calls != 0)
		closed := q.Clauses != 0 && (q.Projections != 0 || q.Bindings.Mutations != 0 ||
			q.Statements != 0 || q.Comparisons != 0 || q.Calls != 0)
		lead := q.PrefixClauses != 0 && (closed || partial)
		typed := q.TypedCalls != 0 && (q.Calls != 0 || q.Arguments != 0 || q.Keywords > 1)
		if !lead && !typed && q.LinkedClauses == 0 && q.Casts == 0 {
			hit &^= SyntaxSQL
		}
	}
	if hit&SyntaxJavaScript != 0 {
		j := &v.JavaScript
		binding := j.Assignments != 0 || j.Arrows != 0 || j.PropertyWrites != 0 || j.Substitutions != 0
		action := j.NestedCalls != 0 || j.Methods != 0 && j.Statements != 0 || j.Calls != 0 && x.child.terminated && j.Strings != 0
		block := j.Keywords != 0 && (j.Blocks != 0 || j.Calls != 0)
		if j.Recoveries != 0 || !(binding || action || block || j.EmbeddedRelations != 0) {
			hit &^= SyntaxJavaScript
		}
	}
	return hit
}

// Only the five predefined references and ASCII punctuation or spacing
// from numeric references are projected. There is no entity table lookup,
// recursion, external resource access or retokenization of a decoded word.
func referenceMark(t syntaxToken, numeric bool) byte {
	if !numeric {
		switch t.key {
		case wordKey("lt"):
			return '<'
		case wordKey("gt"):
			return '>'
		case wordKey("quot"):
			return '"'
		case wordKey("apos"):
			return '\''
		case wordKey("amp"):
			return '&'
		}
		return 0
	}
	var v uint16
	n := int(t.to - t.from)
	switch {
	case t.number() && n <= 4:
		v = uint16(byte(t.hint) - '0')
		for shift := (n - 2) * 4; shift >= 0; shift -= 4 {
			v = v*10 + ((t.unit >> shift) & 15)
		}
	case byte(t.hint)|32 == 'x' && n >= 2 && n <= 5 && t.hint&hintBadHex == 0:
		v = t.unit
	default:
		return 0
	}
	if v < 32 || v > 126 || v == '_' || v-'0' < 10 || (v|32)-'a' < 26 {
		return 0
	}
	return byte(v)
}

func (x *innerState) flushReference() {
	if x.kind == InnerXMLAttribute && x.held != 0 {
		// A dangling or malformed reference cannot be projected.
		x.lossy = true
	}
	for _, t := range x.reference[:x.held] {
		x.push(t)
	}
	x.held = 0
}

// Buffer at most '&', '#' and a single word before deciding whether
// to emit one punctuation token or the pending original tokens.
func (x *innerState) codeText(t syntaxToken) {
	if x.held != 0 {
		prev := x.reference[x.held-1]
		if prev.to == t.from {
			switch {
			case x.held == 1 && (t.key == '#' || t.name()), x.held == 2 && prev.key == '#' && t.key&lexWord != 0:
				x.reference[x.held] = t
				x.held++
				return
			case t.key == ';' && x.held >= 2 && prev.key&lexWord != 0:
				c := referenceMark(prev, x.held == 3)
				if x.kind == InnerXMLAttribute && x.held == 3 && byte(prev.hint) == 'X' {
					c = 0 // XML's hexadecimal marker is lowercase.
				}
				x.held = 0
				x.escapes++
				if c == 0 {
					x.lossy = true
				} else if c != ' ' {
					x.push(syntaxToken{from: x.reference[0].from, to: t.to, key: uint64(c)})
				}
				return
			}
		}
		x.flushReference()
	}
	if t.key == '&' {
		x.reference[0] = t
		x.held = 1
		return
	}
	x.push(t)
}
