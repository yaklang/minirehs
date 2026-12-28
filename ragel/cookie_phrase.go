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
	var startMask [4]uint64
	for b := 0; b < 256; b++ {
		var probe cookiePhrases
		if probe.outer(plan, byte(b), cookieSpace(byte(b))) || probe.whole.facts(plan) != (PhraseFacts{}) {
			startMask[b>>6] |= uint64(1) << (b & 63)
		}
	}
	h.phraseStart = startMask
	c.compact = &h
	return &c, nil
}

// Only whole and span may advance. The trim point and the two possible
// subspan ends are immutable terminal facts, never a second DFA state.
type cookiePhraseEnd struct {
	facts PhraseFacts
	width uint16
}
type cookiePhrases struct {
	whole, span        phraseCursor
	previous, selected cookiePhraseEnd
	beforeSpace        PhraseFacts
	pendingSpace       bool
}

// A dead DFA may still have a pending shorter endpoint during trailing
// OWS. Commit that endpoint only if the separator ends the fragment.
// Once a non-space byte invalidates it the enclosing grammar may stop
// dispatching the whole phrase. The independent inner span stays live.
func (s *cookiePhrases) outer(p *PhrasePlan, b byte, space bool) bool {
	r := &s.whole
	row := &p.rows[r.row]
	if r.n != 0 && !r.alive(row) {
		s.pendingSpace = s.pendingSpace && space
		return s.pendingSpace
	}
	if space && !s.pendingSpace {
		s.beforeSpace = r.facts(p)
	}
	s.pendingSpace = space
	r.advance(p, b)
	row = &p.rows[r.row]
	return space || r.alive(row)
}

func (s *cookiePhrases) inner(p *PhrasePlan, b byte, at int, x CookieSpan, priorEnd uint16, marked bool) {
	if x.Start == 0 || at < int(x.Start) {
		return
	}
	s.span.advance(p, b)
	current := x.End != priorEnd && int(x.End) == at+1
	if x.End != priorEnd && !current {
		s.selected = s.previous
	}
	if current || marked {
		end := cookiePhraseEnd{facts: s.span.facts(p), width: s.span.n}
		if current {
			s.selected = end
		}
		if marked {
			s.previous = end
		}
	}
}

func (s *cookiePhrases) finish(p *PhrasePlan, e *CookieEvent) {
	if e.First || e.Equal >= 0 {
		return
	}
	r := &s.whole
	if e.End-e.Start > int(p.limit) {
		e.FragmentPhrase.Status = Overflow
	} else if s.pendingSpace {
		e.FragmentPhrase = s.beforeSpace
	} else if r.n != 0 {
		e.FragmentPhrase = r.facts(p)
	}
	if x := e.FragmentSpan; x.Start > 0 && x.End > x.Start {
		w := x.End - x.Start
		switch {
		case w > p.limit:
			e.SpanPhrase.Status = Overflow
		case s.selected.width != w:
			e.SpanPhrase.Status = Invalid
		default:
			e.SpanPhrase = s.selected.facts
		}
	}
}
