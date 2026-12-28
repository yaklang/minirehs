package ragel

// CSSSyntax counts local declarations and selector/block relations.
// A style attribute is a declaration list, not a stylesheet. Positions
// are the property names of complete, disjoint declarations.
type CSSSyntax struct {
	Status                                                                           SyntaxStatus
	Depth                                                                            uint8
	Embedded, Attributes, Rules, Selectors, Blocks, Properties, Values, Declarations uint16
	Functions, Strings, Comments, Recoveries, Escapes                                uint16
	ClassSelectors, AtRules, TypedDeclarations                                       uint16
	DeclarationBytes                                                                 uint32
	Positions                                                                        SyntaxPositions
}

type styleFrame struct {
	from, open uint32
	close      byte
}

type styleParser struct {
	headKey                                                                                                                uint64
	head, propEnd, colon, value, end, name, hash, quoteAt, escapeAt, slash, commentAt                                      uint32
	depth, quote                                                                                                           byte
	active, embedded, attr, comment, star, first, property, hasColon, hasValue, escaped, named, terminated, block, partial bool
	startDecls, startCalls                                                                                                 uint16
	hyphen, colour, typed, invalid, continued                                                                              bool
	brackets                                                                                                               uint16
	sigil, atRule                                                                                                          bool
}

// A property hint adds context for isolated declarations. Unknown and
// custom properties still get roles and positions. A single generic
// "name: type;" might instead be a type annotation or a record field.
func propertyHint(key uint64) bool {
	switch key {
	case wordKey("width"), wordKey("height"), wordKey("color"), wordKey("background"),
		wordKey("border"), wordKey("margin"), wordKey("padding"), wordKey("font"),
		wordKey("display"), wordKey("position"), wordKey("overflow"), wordKey("visibility"),
		wordKey("flex"), wordKey("grid"), wordKey("gap"), wordKey("opacity"), wordKey("animation"),
		wordKey("transform"), wordKey("filter"), wordKey("cursor"), wordKey("stroke"), wordKey("fill"):
		return true
	}
	return false
}

func (p *styleParser) emit(s *SyntaxState, r SyntaxRole, a, b uint32) {
	if a < b {
		s.event(SyntaxCSS, r, a, b, p.depth)
	}
}
func (p *styleParser) recover(s *SyntaxState, a, b uint32) {
	v := &s.out.CSS
	v.Recoveries++
	p.emit(s, RoleRecovery, a, b)
	v.Status |= SyntaxError
	p.partial = true
}

func (p *styleParser) push(s *SyntaxState, t syntaxToken, from uint32, close byte) {
	v := &s.out.CSS
	if int(p.depth) >= s.opts.MaxDepth {
		v.Status |= SyntaxPartial | SyntaxDepthLimit
		return
	}
	p.emit(s, RoleDelimiter, t.from, t.to)
	s.styleStack[p.depth] = styleFrame{from, t.from, close}
	p.depth++
	v.Depth = max(v.Depth, p.depth)
}

func (p *styleParser) clear() {
	p.first, p.property, p.hasColon, p.hasValue, p.named = false, false, false, false, false
	p.hash = 0
	p.hyphen, p.colour, p.invalid, p.continued = false, false, false, false
	p.brackets = 0
	p.sigil, p.atRule = false, false
}

func (p *styleParser) declaration(s *SyntaxState, end uint32, terminal bool) {
	v := &s.out.CSS
	if p.hasColon {
		if p.hasValue {
			v.Properties++
			v.Declarations++
			v.DeclarationBytes += end - p.head
			v.Positions.add(p.head, p.propEnd)
			p.emit(s, RoleProperty, p.head, p.propEnd)
			p.emit(s, RoleDelimiter, p.colon, p.colon+1)
			p.emit(s, RoleDeclaration, p.head, end)
			p.terminated = p.terminated || terminal
			if p.colour || p.hyphen || propertyHint(p.headKey) {
				p.typed = true
				v.TypedDeclarations++
			}
		} else {
			p.partial = true
		}
	} else if p.first && (p.attr || p.depth > 0) {
		p.recover(s, p.head, end)
	}
	p.clear()
}

func (p *styleParser) content(s *SyntaxState, t syntaxToken) {
	v := &s.out.CSS
	c := t.key
	if !p.hasValue {
		p.value = t.from
		p.hasValue = true
	}
	if t.name() || t.number() {
		start := t.from
		if p.hash != 0 && t.from == p.hash {
			start--
			p.colour = true
		}
		v.Values++
		p.emit(s, RoleValue, start, t.to)
		p.named = t.name()
		if !p.continued || t.from != p.end {
			p.name = t.from
		}
		p.continued = false
	} else if c == '-' && t.from == p.end && p.named {
		p.continued = true
	} else {
		p.named = false
		if c == '#' {
			p.hash = t.to
		}
	}
}

func (p *styleParser) step(s *SyntaxState, t syntaxToken) {
	v := &s.out.CSS
	if v.Status&SyntaxDepthLimit != 0 {
		return
	}
	if s.opts.ResourceRelations {
		s.resources.styleToken(s, p, t)
	}
	c := t.key
	if !p.active && !p.comment && !p.escaped && p.quote == 0 && p.slash == 0 && !styleAnchor(c) {
		// A plain prefix can still become a selector or property on
		// the next token, including after a chunk or track boundary.
		if !p.first {
			p.first = true
			p.head, p.headKey = t.from, t.folded()
			p.property = t.name()
		}
		if c&lexWord == 0 || t.from > p.head && t.from != p.end {
			p.property = false
		}
		p.end = t.to
		return
	}
	if p.comment {
		if c == '/' && p.star && t.from == p.end {
			p.emit(s, RoleComment, p.commentAt, t.to)
			p.comment = false
		}
		p.star = c == '*'
		p.end = t.to
		return
	}
	if p.escaped {
		p.escaped = false
		if t.from == p.escapeAt+1 {
			p.emit(s, RoleEscape, p.escapeAt, t.from+1)
			p.end = t.to
			return
		}
	}
	if c == '\\' {
		p.escapeAt, p.escaped = t.from, true
		v.Escapes++
		return
	}
	if p.quote != 0 {
		if c == uint64(p.quote) {
			p.quote = 0
			v.Strings++
			if p.hasColon {
				v.Values++
				p.emit(s, RoleValue, p.quoteAt, t.to)
			}
			p.end = t.to
		}
		return
	}
	if p.slash != 0 {
		if p.slash == t.from && c == '*' {
			p.comment, p.commentAt = true, p.slash-1
			p.slash = 0
			p.star = false
			v.Comments++
			return
		}
		p.slash = 0
	}
	if c == '/' {
		p.slash = t.to
		return
	}
	if c == '\n' || c == '\r' {
		return
	}
	if !p.first && c != '}' && c != ';' {
		p.first = true
		p.head = t.from
		p.headKey = t.folded()
		p.property = t.name() || c == '-'
	}
	inFunc := p.depth > 0 && s.styleStack[p.depth-1].close == ')'
	if !inFunc {
		if !p.hasColon {
			if c == '#' || c == '.' {
				p.sigil = true
			}
			if c == '@' && p.head == t.from {
				p.atRule = true
			}
		}
		switch c {
		case '[':
			p.brackets++
		case ']':
			if p.brackets > 0 {
				p.brackets--
			}
		case '=':
			if p.brackets == 0 {
				p.invalid = true
			}
		}
	}
	switch {
	case c == '"' || c == '\'':
		p.quote = byte(c)
		p.quoteAt = t.from
		p.named = false
		if p.hasColon {
			p.hasValue = true
		}
	case c == '(' && p.hasColon:
		from := t.from
		if p.named && t.from == p.end {
			from = p.name
			p.emit(s, RoleIdentifier, from, p.end)
		}
		p.hasValue, p.named = true, false
		p.push(s, t, from, ')')
		if s.opts.ResourceRelations && from < t.from && v.Status&SyntaxDepthLimit == 0 {
			s.resources.startCall(s, p, from, t)
		}
	case c == ')' && inFunc:
		p.depth--
		frame := s.styleStack[p.depth]
		if s.opts.ResourceRelations {
			s.resources.finishCall(s, p, frame, t.to)
		}
		p.emit(s, RoleDelimiter, t.from, t.to)
		if frame.from < frame.open {
			v.Functions++
			if p.embedded {
				s.markup.addCall(s, frame.from, frame.open, t.to, p.depth)
			}
			p.emit(s, RoleArguments, frame.open, t.to)
			p.emit(s, RoleCall, frame.from, t.to)
		}
		p.named = false
	case inFunc:
		p.content(s, t)
	case c == '{':
		p.active = true
		if p.invalid {
			p.head = t.from
		}
		if p.head < t.from && p.end > p.head {
			v.Selectors++
			if p.sigil {
				v.ClassSelectors++
			}
			if p.atRule {
				v.AtRules++
			}
			p.emit(s, RoleSelector, p.head, p.end)
		}
		p.push(s, t, p.head, '}')
		p.clear()
	case c == '}':
		if p.depth == 0 {
			if p.active {
				p.recover(s, t.from, t.to)
			}
			p.clear()
			break
		}
		p.declaration(s, p.end, false)
		p.depth--
		frame := s.styleStack[p.depth]
		p.emit(s, RoleDelimiter, t.from, t.to)
		p.emit(s, RoleBlock, frame.open, t.to)
		v.Blocks++
		if frame.from < frame.open {
			v.Rules++
			p.block = true
			p.emit(s, RoleRule, frame.from, t.to)
		}
	case c == ';':
		p.declaration(s, t.to, true)
		if p.active {
			p.emit(s, RoleDelimiter, t.from, t.to)
		}
	case p.hasColon:
		p.content(s, t)
	case c == ':' && p.property && p.end > p.head:
		p.active = true
		p.hasColon, p.colon, p.propEnd = true, t.from, p.end
	case c == ',':
		p.property = false
		if p.active {
			p.emit(s, RoleDelimiter, t.from, t.to)
		}
	case c == '-' || t.name() || t.number():
		if c == '-' {
			p.hyphen = true
		}
		if t.from > p.head && t.from != p.end {
			p.property = false
		}
	default:
		p.property = false
	}
	p.end = t.to
}

func (p *styleParser) finish(s *SyntaxState, end uint32, complete bool) {
	if !p.active {
		return
	}
	v := &s.out.CSS
	if !complete || p.quote != 0 || p.depth != 0 || p.comment || p.escaped {
		p.partial = true
	} else {
		p.declaration(s, min(p.end, end), false)
	}
	has := v.Declarations > p.startDecls
	if has && (p.block || p.attr || p.terminated || p.typed || v.Functions > p.startCalls) || p.block && (v.AtRules > 0 || v.ClassSelectors > 0) {
		s.out.Languages |= SyntaxCSS
	} else if has || p.embedded || p.block {
		v.Status |= SyntaxAmbiguous
	} else {
		return
	}
	if has {
		v.Status |= SyntaxComplete
	}
	if p.partial {
		v.Status |= SyntaxPartial
	}
}
