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

// Use the same value transducer as the chunked reader when the first
// byte activates a declared spelling. Other values retain the compiled
// multi-byte transition table. Physical line padding has a distinct
// commit point from whitespace immediately before a pair separator.
func (g *CookieGrammar) dictionaryValue(b []byte, event *CookieEvent, wire *cookieWire) (end, trim int) {
	s := cookieScan{forms: true, formState: 1, literal: 1, marks: g.fields.windows.start()}
	var prior CookieValue
	for ; end < len(b); end++ {
		c := b[end]
		if c == ';' || wire != nil && c == '\n' {
			break
		}
		gap := cookieSpace(c)
		if wire != nil {
			if c == 0 {
				wire.nul = true
			}
			if gap && trim == end {
				prior = s.projectValue(g.fields, end)
			}
		}
		s.value(g, c, end, gap)
		if !gap {
			trim = end + 1
		}
	}
	event.ValueID = s.event.ValueID
	if trim == end {
		event.Value = s.projectValue(g.fields, end)
	} else if wire != nil && (end == len(b) || b[end] == '\n') {
		event.Value = prior
	}
	event.Quoted = s.left && s.right && trim >= 2
	event.Unbalanced = !event.Quoted && (s.left || s.right)
	return end, trim
}

func (s *cookieScan) projectValue(p *CookiePlan, n int) CookieValue {
	if !s.forms {
		return CookieValue{}
	}
	v := s.event.Value
	v.Known = true
	if s.formState == 0 || p.formLimit == 0 || n <= p.formLimit {
		v.FormsKnown = true
		v.Forms = p.forms.output[s.formState] | s.marks.bits
	}
	s.words.publish(p.contains, &v)
	return v
}
