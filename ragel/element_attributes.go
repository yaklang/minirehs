package ragel

const (
	eaWait byte = iota
	eaName
	eaSep
	eaAssign
	eaQuote
	eaBrace
	eaWord
)

type elementAttributes struct {
	mode, q, prev                                                      byte
	nameState, valueState                                              uint16
	name                                                               uint64
	n, depth                                                           int
	inline                                                             inlineClauses
	signal, braced, call, label, binding, matched, suppress, triggered bool
	hasCall, hasArrow, body                                            bool
	pairs                                                              uint64
}

func elementGap(b byte) bool { return b == ' ' || b == '\t' || b == '\r' || b == '\n' }
func (s *elementAttributes) step(p *ElementSpec, b byte, i int, m *scopeSymbols) {
	// At most one delimiter can be reclassified as the start of a
	// following attribute. Every other branch consumes the event once.
	switch s.mode {
	case eaBrace:
		if b == '{' {
			s.depth++
		} else if b == '}' {
			s.depth--
			if s.depth == 0 {
				s.endValue(p)
				return
			}
		}
		s.value(p, b, m)
		return
	case eaQuote:
		if b == s.q {
			s.endValue(p)
			return
		}
		s.value(p, b, m)
		return
	case eaWord:
		if elementGap(b) {
			s.endValue(p)
			return
		}
		s.value(p, b, m)
		return
	case eaAssign:
		if b == ' ' || b == '\t' {
			return
		}
		switch b {
		case '"', '\'':
			s.mode, s.q = eaQuote, b
		case '{':
			s.mode, s.depth = eaBrace, 1
		default:
			s.mode = eaWord
			if elementGap(b) {
				s.endValue(p)
				return
			}
			s.value(p, b, m)
		}
		return
	case eaName:
		if b != '=' && !elementGap(b) && b != '/' {
			if d := p.Attributes; d != nil && s.nameState != 0 {
				s.nameState = d.next[s.nameState][b]
			}
			return
		}
		s.endName(p)
		fallthrough
	case eaSep:
		if b == ' ' || b == '\t' {
			return
		}
		if b == '=' {
			s.mode = eaAssign
			return
		}
		s.endValue(p)
	}
	if b == '/' || elementGap(b) {
		return
	}
	if b == '=' {
		s.nameState = 0
		s.endName(p)
		s.mode = eaAssign
		return
	}
	s.mode = eaName
	if p.Attributes != nil {
		s.nameState = p.Attributes.next[1][b]
	}
}

func (s *elementAttributes) endName(p *ElementSpec) {
	s.name = 0
	if p.Attributes != nil {
		s.name = p.Attributes.output[s.nameState]
	}
	s.mode = eaSep
	s.n, s.prev, s.valueState = 0, 0, 1
	s.hasCall, s.hasArrow, s.body = false, false, false
	if s.name&AttributePairs != 0 {
		s.inline = inlineClauses{}
	}
}

func (s *elementAttributes) value(p *ElementSpec, b byte, m *scopeSymbols) {
	s.n++
	if s.name&AttributeSignal != 0 {
		if m != nil && m.width[elementInBody] != 0 && int(m.width[elementInBody]) <= s.n {
			s.body = true
		}
		if b == '(' {
			s.hasCall = true
		}
		if b == '>' && s.prev == '=' {
			s.hasArrow = true
		}
		s.prev = b
	}
	if d := p.Values; d != nil && s.name&AttributeMode != 0 && s.valueState != 0 {
		s.valueState = d.next[s.valueState][b]
	}
	if s.name&AttributePairs != 0 && p.AttributePairs != nil {
		s.inline.push(p.AttributePairs, b)
	}
}
func (s *elementAttributes) endValue(p *ElementSpec) {
	if s.name&AttributeSignal != 0 {
		if s.mode == eaBrace {
			s.braced = true
			s.call = s.call || s.hasCall && !s.hasArrow
		} else {
			s.signal = true
			s.triggered = s.triggered || p.InBody == nil || s.body
		}
	}
	s.label = s.label || s.name&AttributeLabel != 0
	s.binding = s.binding || s.name&AttributeBinding != 0
	if s.name&AttributeMode != 0 && s.n > 0 && p.Values != nil && p.Values.output[s.valueState] != 0 {
		s.suppress = true
	}
	if s.name&AttributePairs != 0 && p.AttributePairs != nil && s.n >= 5 {
		s.pairs |= s.inline.finish(p.AttributePairs)
	}
	s.mode = eaWait
}
func (s *elementAttributes) finish(p *ElementSpec) {
	if s.mode == eaName {
		s.endName(p)
	}
	if s.mode != eaWait {
		s.endValue(p)
	}
}
