package ragel

import "errors"

// WithFragmentPhrases subscribes a compiled phrase graph to later
// unassigned fragments and their optional selected subspan. Key facts
// are provisional until '=' or the pair delimiter resolves the role.
// Phrases neither consume the delimiter nor receive adjacent fields.
func (g *CookieGrammar) WithFragmentPhrases(plan *PhrasePlan) (*CookieGrammar, error) {
	if g == nil || g.compact == nil || plan == nil || len(plan.rows) == 0 || g.compact.phrase != nil {
		return nil, errors.New("ragel: invalid Cookie phrase binding")
	}
	c, h := *g, *g.compact
	h.phrase = plan
	c.compact = &h
	return &c, nil
}

// Checkpoints contain only the active DFA position and committed edge
// mask. The end of an optional interval may refer to the prior mark,
// not the latest byte. No source data or token tape is needed.
type cookiePhrases struct {
	whole, beforeSpace       phraseCursor
	span, previous, selected phraseCursor
	pendingSpace             bool
}

func (s *cookiePhrases) outer(p *PhrasePlan, b byte, space bool) {
	r := &s.whole
	if r.n != 0 && r.q == 0 && r.entered == 0 {
		return
	}
	if space && !s.pendingSpace {
		s.beforeSpace = *r
	}
	s.pendingSpace = space
	r.advance(p, b)
}

func (s *cookiePhrases) inner(p *PhrasePlan, b byte, at int, x CookieSpan, priorEnd uint16, marked bool) {
	if x.Start == 0 || at < int(x.Start) {
		return
	}
	s.span.advance(p, b)
	if x.End != priorEnd {
		if int(x.End) == at+1 {
			s.selected = s.span
		} else {
			s.selected = s.previous
		}
	}
	if marked {
		s.previous = s.span
	}
}

func (s *cookiePhrases) finish(p *PhrasePlan, e *CookieEvent) {
	if e.First || e.Equal >= 0 {
		return
	}
	r := &s.whole
	if s.pendingSpace {
		r = &s.beforeSpace
	}
	if e.End-e.Start > int(p.limit) {
		e.FragmentPhrase.Status = Overflow
	} else if r.n != 0 {
		e.FragmentPhrase = r.facts(p)
	}
	if x := e.FragmentSpan; x.Start > 0 && x.End > x.Start {
		w := x.End - x.Start
		switch {
		case w > p.limit:
			e.SpanPhrase.Status = Overflow
		case s.selected.n != w:
			e.SpanPhrase.Status = Invalid
		default:
			e.SpanPhrase = s.selected.facts(p)
		}
	}
}
