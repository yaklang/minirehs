package ragel

import "errors"

// WithValueDictionary subscribes to exact, untransformed values under
// ordinary names. Empty names and whole-pair projections are excluded.
// This subscription is independent of value forms and masks.
// Right-hand separator whitespace is outside the committed spelling.
// A leading object marker selects the independent object production.
func (g *ListProgram) WithValueDictionary(words *ExactWords) (*ListProgram, error) {
	if g == nil || g.fields == nil || g.extra != nil || g.values != nil ||
		words == nil || len(words.out) < 2 || g.fields.objects != nil && words.next[words.width+int(words.class['%'])] != 0 {
		return nil, errors.New("ragel: invalid List value dictionary")
	}
	q := *g
	q.values = words
	return &q, nil
}

// A match is speculative until the next non-space byte. Prefix evidence
// survives trailing OWS only. No prior input is kept or fetched at EOF.
func (s *listScan) exactValue(d *ExactWords, b byte, space bool) {
	if s.literal != 0 {
		s.literal = d.next[int(s.literal)*d.width+int(d.class[b])]
	}
	if !space {
		s.event.ValueID = d.out[s.literal]
	}
}

func (s *listScan) projectValue(p *listActions, n int) ListValue {
	if !s.forms {
		return ListValue{}
	}
	mask := s.event.Value.Mask
	return p.valueFacts(n, s.formState, mask[0], mask[1], s.words, s.marks.bits)
}

func (p *listActions) valueFacts(n int, state uint16, lo, hi uint64, words listWordState, flags uint64) ListValue {
	v := ListValue{Known: true, Mask: [2]uint64{lo, hi}}
	if state == 0 || p.formLimit == 0 || n <= p.formLimit {
		v.FormsKnown = true
		v.Forms = p.forms.outOff(state) | flags
		words.publish(p.contains, &v)
	}
	return v
}
