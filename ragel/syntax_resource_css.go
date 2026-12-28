package ragel

// Keep the latest CSS token name and one outer resource call. Nested
// parentheses belong to that call. An independent CSS function can own
// a resource, e.g. a URL inside a fallback in a custom property.
type resourceCall struct {
	value     resourceValue
	last      syntaxToken
	depth     byte
	quotedEnd bool
}

func (r *resourceState) styleToken(s *SyntaxState, p *styleParser, t syntaxToken) {
	c := &r.css
	x := &c.value.span
	if c.depth == 0 {
		if !p.hasColon && !p.comment && !p.escaped && p.quote == 0 {
			if !p.first && t.key != '}' && t.key != ';' {
				r.propLen, r.propBad, r.propVocab = 0, false, 0
				r.propEnd = t.from
			}
			if t.key == ':' {
				if p.property && p.end > p.head && r.propLen > 0 && !r.propBad && s.opts.Vocabulary != nil {
					r.propVocab = s.opts.Vocabulary.lookupFold(r.propBuf[:r.propLen])
				} else {
					r.propVocab = 0
				}
			} else if t.key != '}' && t.key != ';' && t.key != '{' && t.key != '\n' && t.key != '\r' {
				if r.propLen > 0 && t.from != r.propEnd {
					r.propBad = true
				} else if !r.propBad {
					tb, ok := s.curTokenBytes(t)
					if !ok || int(r.propLen)+len(tb) > len(r.propBuf) {
						r.propBad = true
					} else {
						r.propLen += uint8(copy(r.propBuf[r.propLen:], tb))
					}
				}
				r.propEnd = t.to
			} else if t.key == ';' || t.key == '}' || t.key == '{' {
				r.propLen, r.propBad, r.propVocab = 0, false, 0
			}
		}
		// startCall needs the name preceding the opening parenthesis.
		if t.key != '(' && !p.comment && !p.escaped && p.quote == 0 {
			c.last = t
		}
		return
	}
	if p.quote == 0 && !p.comment && !p.escaped && t.key == ')' && p.depth == c.depth {
		return
	}
	if p.comment || p.escaped || t.key == '\\' {
		x.Ambiguous = true
	}
	if x.Use == ResourceCSSURL {
		if x.Kind == ResourceEmpty && x.Quote == 0 && p.quote == 0 && (t.key == '\'' || t.key == '"') {
			x.Quote = byte(t.key)
			x.From, x.To = t.to, t.to
			return
		}
		if p.quote != 0 && t.key == uint64(p.quote) && !p.escaped {
			c.quotedEnd = true
			return
		}
		if c.quotedEnd || p.quote == 0 && (t.key == '(' || t.key == '\'' || t.key == '"') {
			x.Ambiguous = true
		}
	}
	c.value.token(s, t, s.opts.Vocabulary)
}

func (r *resourceState) startCall(s *SyntaxState, p *styleParser, from uint32, open syntaxToken) {
	c := &r.css
	if c.depth != 0 || c.last.from != from || c.last.to != open.from {
		return
	}
	use := ResourceCSSURL
	switch {
	case c.last.word("expression"):
		use = ResourceCSSExpression
	case !c.last.word("url"):
		return
	}
	c.depth, c.quotedEnd = p.depth, false
	x := ResourceSpan{
		NameFrom: from, NameTo: open.from, From: open.to, To: open.to, Use: use,
		PropertyFrom: p.head, PropertyTo: p.propEnd, PropertyVocab: r.propVocab, Site: ResourceStandaloneCSS,
	}
	if p.embedded {
		x.TagFrom, x.TagTo = r.tagFrom, r.tagTo
		x.Site = ResourceStyleBody
		if p.attr {
			x.Site = ResourceInlineCSS
		}
	}
	r.out.Seen++
	c.value = resourceValue{span: x}
}

func (r *resourceState) finishCall(s *SyntaxState, p *styleParser, frame styleFrame, end uint32) {
	c := &r.css
	if c.depth != p.depth+1 || c.value.span.NameFrom != frame.from {
		return
	}
	x := c.value.span
	x.CallTo = end
	if c.value.last4Len == 4 && s.opts.Vocabulary != nil {
		x.Suffix4Vocab = s.opts.Vocabulary.lookupFold(c.value.last4[:])
	}
	if x.Site == ResourceInlineCSS {
		if r.pending.Count < MaxResourceSpans {
			r.pendingHost[r.pending.Count] = c.value.hostPos
		}
		r.pending.add(x)
	} else {
		if r.out.Count < MaxResourceSpans {
			r.outHost[r.out.Count] = c.value.hostPos
		}
		r.out.add(x)
	}
	*c = resourceCall{}
}
