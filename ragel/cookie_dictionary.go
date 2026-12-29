package ragel

import "errors"

// WithValueDictionary subscribes to exact, untransformed values under
// ordinary names. Empty names and whole-pair projections are excluded.
// Right-hand separator whitespace is outside the committed spelling.
// A leading object marker selects the independent object production.
func (g *CookieGrammar) WithValueDictionary(words *ExactWords) (*CookieGrammar, error) {
	if g == nil || g.fields == nil || g.fields.forms == nil || g.extra != nil || g.values != nil ||
		words == nil || len(words.out) < 2 || g.fields.objects != nil && words.next[words.width+int(words.class['%'])] != 0 {
		return nil, errors.New("ragel: invalid Cookie value dictionary")
	}
	q := *g
	q.values = words
	q.rebuildNative()
	return &q, nil
}

// A match is speculative until the next non-space byte. Prefix evidence
// survives trailing OWS only. No prior input is kept or fetched at EOF.
func (s *cookieScan) exactValue(d *ExactWords, b byte, space bool) {
	if s.literal != 0 {
		s.literal = d.next[int(s.literal)*d.width+int(d.class[b])]
	}
	if !space {
		s.event.ValueID = d.out[s.literal]
	}
}

// Keep the exact spelling live through pending whitespace. Once an
// ordinary prefix misses, the block reader owns the remaining input.
// The enclosing cursor trims pair padding and commits both quote flags.
func (g *CookieGrammar) dictionaryValue(b []byte, event *CookieEvent, wire *cookieWire) int {
	p, d := g.fields, g.values
	literal, state := uint16(1), uint16(1)
	var lo, hi uint64
	var words cookieWordState
	marks := p.windows.start()
	var prior CookieValue
	end, trim := 0, 0
	forms, ordinary := true, true
	for ; end < len(b); end++ {
		c := b[end]
		if c == ';' || wire != nil && c == '\n' {
			break
		}
		if literal != 0 {
			literal = d.next[int(literal)*d.width+int(d.class[c])]
		}
		if cookieSpace(c) {
			ordinary = false
			if wire != nil && trim == end {
				if forms {
					prior = p.valueFacts(end, state, lo, hi, words, marks.bits)
				} else {
					prior = CookieValue{}
				}
			}
		} else {
			trim = end + 1
			event.ValueID = d.out[literal]
			if c == 0 {
				ordinary = false
				if wire != nil {
					wire.nul = true
				}
			}
		}
		if !forms || c >= 128 || p.limit != 0 && end >= p.limit {
			forms = false
			continue
		}
		if p.formLimit == 0 || end < p.formLimit {
			if state != 0 {
				state = p.steps.one(state, c)
			}
		} else {
			ordinary = false
		}
		lo |= cookieMasks[c][0]
		hi |= cookieMasks[c][1]
		marks.step(p.windows, end, c)
		if terms := p.contains; terms != nil && words.seen&terms.end == 0 {
			words.step(terms, c)
		}
		if ordinary && literal == 0 && event.ValueID == 0 {
			return p.projectValueFrom(b, &event.Value, wire, end+1, state, lo, hi, words, marks)
		}
	}
	if trim == end {
		if forms {
			event.Value = p.valueFacts(end, state, lo, hi, words, marks.bits)
		}
	} else if wire != nil && (end == len(b) || b[end] == '\n') {
		wire.skip = end - trim
		event.Value = prior
		return trim
	}
	return end
}

func (s *cookieScan) projectValue(p *CookiePlan, n int) CookieValue {
	if !s.forms {
		return CookieValue{}
	}
	mask := s.event.Value.Mask
	return p.valueFacts(n, s.formState, mask[0], mask[1], s.words, s.marks.bits)
}

func (p *CookiePlan) valueFacts(n int, state uint16, lo, hi uint64, words cookieWordState, flags uint64) CookieValue {
	v := CookieValue{Known: true, Mask: [2]uint64{lo, hi}}
	if state == 0 || p.formLimit == 0 || n <= p.formLimit {
		v.FormsKnown = true
		v.Forms = p.forms.output[state] | flags
		words.publish(p.contains, &v)
	}
	return v
}
