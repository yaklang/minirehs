package ragel

// Observe before the outer parser consumes this token. Priority is the
// owner of the current region. A quoted value cannot start a sibling
// parser, and a string key never enters the child.
func (x *innerState) observe(s *SyntaxState, t syntaxToken) {
	if x.kind == InnerXMLText && x.xmlEnd != 0 {
		m := &s.markup
		switch {
		case m.from != x.xmlEnd || m.mode == markText:
			x.closeXML(s)
		case m.mode == markLess && t.from == m.last && (t.name() || t.key == '!' || t.key == '?'):
			// Mixed content. Discard the tentative prefix, so a child
			// element or CDATA can use the same observer.
			x.kind = 0
		default:
			// The outer parser still owns a possible closing tag.
			return
		}
	}
	if x.fenced(s, t) {
		return
	}
	j, m := &s.json, &s.markup
	switch x.kind {
	case InnerJSONString:
		switch {
		case j.escaped:
			x.jsonEscape(t, j.escape)
		case t.key == '"':
			x.close(t.from, true)
		case t.key == '\\':
		case t.key < 32:
			x.lossy = true
		default:
			x.push(t)
		}
		return
	case InnerCDATA:
		x.cdata(t)
		return
	case InnerXMLAttribute:
		// Only the same lexical quote as the host may close the
		// attribute. A decoded reference is data, never a delimiter.
		if t.key == uint64(m.quote) {
			x.flushReference()
			a := &x.summary.Attributes
			x.attribute.To = t.from
			a.Spans[min(a.Count, MaxInnerEvidence-1)] = x.attribute
			a.Count++
			x.close(t.from, true)
		} else if t.key == '<' {
			x.lossy = true
		} else {
			x.codeText(t)
		}
		return
	case InnerCodeText, InnerXMLText:
		if t.key == '<' {
			x.flushReference()
			if x.kind == InnerXMLText {
				x.xmlEnd = t.from
			} else {
				x.close(t.from, true)
			}
		} else {
			x.codeText(t)
		}
		return
	}
	if j.quoted {
		return
	}
	if m.mode == markCDATA {
		x.begin(InnerCDATA, m.last)
		x.cdata(t)
		return
	}
	if j.begun && j.depth > 0 && t.key == '"' && (j.state == ':' || j.state == '[' || j.state == 'a') && s.out.JSON.Status&SyntaxDepthLimit == 0 {
		x.begin(InnerJSONString, t.to)
		return
	}
	if m.mode == markText && m.depth > 0 && t.key != '<' && s.out.Markup.Status&SyntaxDepthLimit == 0 {
		tag := s.elements[m.depth-1]
		if s.opts.Languages == SyntaxXML {
			if m.last == tag.body {
				x.begin(InnerXMLText, tag.body)
				x.xmlEnd, x.leaves, x.recoveries = 0, s.out.Markup.LeafCount, s.out.Markup.Recoveries
				x.codeText(t)
			}
		} else if tag.key == wordKey("code") || tag.key == wordKey("pre") || tag.key == wordKey("samp") {
			x.begin(InnerCodeText, max(m.last, tag.body))
			x.codeText(t)
		}
	}
}

// Defer the claim to the host's matching end tag. LeafCount also counts
// spans beyond the bounded LeafBody sample. No name stack is duplicated.
func (x *innerState) closeXML(s *SyntaxState) {
	v := &s.out.Markup
	x.close(x.xmlEnd, v.LeafCount > x.leaves && v.Recoveries == x.recoveries && s.markup.from == x.xmlEnd)
}

// Hold the two possible terminator brackets. Any earlier bracket belongs
// to the child, even at a lexer or input chunk boundary.
func (x *innerState) cdata(t syntaxToken) {
	if x.brackets == 2 && t.from == x.bracketEnd && t.key == '>' {
		x.close(t.from-2, true)
		return
	}
	for x.brackets > 0 {
		if t.key == ']' && t.from == x.bracketEnd && x.brackets < 2 {
			break
		}
		from := x.bracketEnd - uint32(x.brackets)
		x.push(syntaxToken{key: ']', from: from, to: from + 1})
		x.brackets--
	}
	if t.key == ']' {
		x.brackets++
		x.bracketEnd = t.to
		return
	}
	x.push(t)
}

// A short word directly after a line escape shares the same lexical
// token. Its exact six-bit letters are recoverable without a byte scan.
// Discard opaque suffixes instead of guessing a keyword or number.
func innerWordSuffix(t syntaxToken, n uint32) (syntaxToken, bool) {
	if t.key&lexNumber != 0 || t.to-t.from > 10 || n >= t.to-t.from {
		return syntaxToken{}, false
	}
	t.from += n
	size := t.to - t.from
	m := uint64(1) << (6 * size)
	t.key = lexWord | m | t.key&(m-1)
	first := byte(t.key>>(6*(size-1))) & 63
	t.hint = uint16((first & 31) | 64)
	if first&32 == 0 {
		t.hint |= 32
	}
	if t.key&lexUpper&(m-1) != lexUpper&(m-1) {
		t.hint |= hintLowerCase
	}
	t.unit = 0
	return t, true
}

// Translate only unambiguous local punctuation and whitespace. Do not
// combine a Unicode escape with an adjacent identifier. The parent JSON
// parser and the normalizer keep their own validity and offset decisions.
func (x *innerState) jsonEscape(t syntaxToken, slash uint32) {
	x.escapes++
	if t.from != slash+1 {
		x.lossy = true
		return
	}
	c := byte(t.key)
	if t.key&lexWord != 0 {
		c = byte(t.hint)
	}
	used := uint32(1)
	switch c {
	case '"', '\\', '/':
	case 'r':
		c = '\r'
	case 'n':
		c = '\n'
	case 't':
		c = ' '
	case 'u':
		u, ok := SyntaxToken(t).UnicodeUnit()
		if !ok || u > 126 || u < 32 || u == '_' || u-'0' < 10 || (u|32)-'a' < 26 {
			x.lossy = true
			return
		}
		used, c = 5, byte(u)
	default:
		x.lossy = true
		return
	}
	if c != ' ' {
		x.push(syntaxToken{key: uint64(c), from: slash, to: t.from + used})
	}
	if t.to > t.from+used {
		tail, ok := innerWordSuffix(t, used)
		if !ok && x.active && x.child.json.quoted && !x.child.json.escaped {
			// Digits in a Unicode escape made the following word
			// opaque. Within a JSON string the remainder is ordinary
			// content. It has no keyword, number or escape identity.
			tail = syntaxToken{key: lexWord | lexIdentifier, from: t.from + used, to: t.to, hint: t.hint & hintNonASCII}
			ok = true
		}
		if !ok {
			x.lossy = true
			return
		}
		x.push(tail)
	}
}
