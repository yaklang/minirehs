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

func (r *resourceState) styleToken(p *styleParser, t syntaxToken) {
	c := &r.css
	x := &c.value.span
	if c.depth == 0 {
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
	c.value.token(t)
}

func (r *resourceState) startCall(p *styleParser, from uint32, open syntaxToken) {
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
		PropertyFrom: p.head, PropertyTo: p.propEnd, Site: ResourceStandaloneCSS,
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

func (r *resourceState) finishCall(p *styleParser, frame styleFrame, end uint32) {
	c := &r.css
	if c.depth != p.depth+1 || c.value.span.NameFrom != frame.from {
		return
	}
	x := c.value.span
	x.CallTo = end
	if x.Site == ResourceInlineCSS {
		r.pending.add(x)
	} else {
		r.out.add(x)
	}
	*c = resourceCall{}
}
