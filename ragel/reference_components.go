package ragel

// ReferenceComponents selects additional evidence for exact, absolute
// spellings. Schemes is a mask in the enclosing ReferenceSpec. Terms apply
// to the spelling after the two literal slashes, including the authority.
// Extension classifies the last dotted suffix in the first slash-delimited
// path span, before its next question mark or fragment sign. PercentBytes
// describes permitted decoded octets, without changing outer delimiters.
type ReferenceComponents struct {
	Schemes      uint64
	Terms        *LiteralMask
	Extension    *ASCIIClassifier
	PercentBytes [4]uint64
}

// ComponentFacts are independent of tolerant authority and query evidence.
// Slash is the absolute position of the first literal slash after the
// authority introducer, or -1 when absent. It may be inside a query. Clients
// can compare it with the query offset before selecting a path policy.
type ComponentFacts struct {
	Terms                                      [2]uint64
	Extension                                  uint64
	Slash                                      int
	Escapes                                    GrammarStatus
	Active, HeadSpace, HeadPercent, DotSegment bool
}

type componentCursor struct {
	plan         *ReferenceComponents
	term, suffix uint16
	pending, hi  byte
	dot, closed  bool
}

func (s *ReferenceReader) startComponents() {
	p := s.plan.components
	if p != nil && p.Schemes&s.f.Scheme != 0 {
		s.component.plan = p
		s.f.Components = ComponentFacts{Active: true, Slash: -1}
	}
}

func (s *componentCursor) step(out *ComponentFacts, c byte, i int, inQuery bool) {
	p := s.plan
	if p.Terms != nil {
		next, a, b := p.Terms.Step(s.term, c)
		s.term = next
		out.Terms[0] |= a
		out.Terms[1] |= b
	}
	if c == ' ' && !inQuery {
		out.HeadSpace = true
	}
	if c == '%' || s.pending != 0 {
		if !inQuery {
			out.HeadPercent = true
		}
		s.escape(out, c)
	}
	if s.closed {
		return
	}
	if out.Slash < 0 {
		if c == '/' {
			out.Slash = i
		}
		return
	}
	switch i - out.Slash {
	case 1:
		s.dot = c == '.'
	case 2:
		out.DotSegment = s.dot && c == '/'
	}
	if c == '?' || c == '#' {
		s.closed = true
		return
	}
	if c == '.' {
		s.suffix = 1
	} else if s.suffix != 0 && p.Extension != nil {
		s.suffix = p.Extension.next[s.suffix][c]
	}
}

// An invalid continuation closes just this escape. A new '%' starts
// another observation at its own offset without revisiting prior input.
func (s *componentCursor) escape(out *ComponentFacts, c byte) {
	if s.pending != 0 {
		x := ASCIIHexValue(c)
		if x < 0 {
			s.pending = 0
			out.Escapes |= Invalid | Recovered
		} else if s.pending == 1 {
			s.hi = byte(x) << 4
			s.pending = 2
		} else {
			s.pending = 0
			b := s.hi | byte(x)
			if s.plan.PercentBytes[b>>6]&(1<<(b&63)) == 0 {
				out.Escapes |= Invalid
			}
		}
	}
	if c == '%' {
		s.pending = 1
	}
}

func (s *componentCursor) finish(out *ComponentFacts) {
	if s.pending != 0 {
		out.Escapes |= Invalid
	}
	if s.suffix != 0 && s.plan.Extension != nil {
		out.Extension = s.plan.Extension.output[s.suffix]
	}
}
