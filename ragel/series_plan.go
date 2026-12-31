package ragel

import "errors"

// SeriesKind selects a reducer for an ordered, delimited, physical
// occurrence. Property terms and their meanings belong to the caller.
type SeriesKind uint8

const (
	SeriesSpelling SeriesKind = iota + 1
	SeriesNumbers
	SeriesWords
	SeriesEndpoints
	SeriesAuthority
	SeriesReference
	SeriesLocator
	SeriesTerms
	SeriesLeading
)

// SeriesRule is selected by a committed property, or unconditionally
// when Property is zero. A zero separator denotes a single atom. Key
// restricts output to named members in a delimited assignment list.
type SeriesRule struct {
	Leading                          *LeadingPlan
	Property                         Role
	Mask, Value                      Class
	ID                               uint16
	Kind                             SeriesKind
	Separators, Trim                 string
	Quote, Assign                    byte
	Key                              string
	Words                            *ExactWords
	Spelling                         *SpellingPlan
	Terms                            *LiteralMask
	Label                            *SeriesLabelPlan
	Path                             *PathPlan
	Locator                          *ReferencePlan
	Percent, WideDigits, Placeholder bool
}

type SeriesPlan struct{ rules []seriesRule }
type seriesRule struct {
	SeriesRule
	table [256]uint8
	key   *ExactWords
}

const (
	seriesDelim uint8 = 1 << iota
	seriesPad
)

func CompileSeries(rules ...SeriesRule) (*SeriesPlan, error) {
	if len(rules) == 0 {
		return nil, errors.New("ragel: missing column productions")
	}
	p := &SeriesPlan{rules: make([]seriesRule, len(rules))}
	for i, r := range rules {
		if r.ID == 0 || r.Kind < SeriesSpelling || r.Kind > SeriesLeading || (r.Kind == SeriesLeading) != (r.Leading != nil) || r.Leading != nil && (r.Leading.token == nil || r.Label != nil || r.Spelling != nil || r.Separators != "" || r.Trim != "" || r.Assign != 0 || r.Words != nil) || (r.Kind == SeriesTerms) != (r.Terms != nil) || r.Terms != nil && len(r.Terms.trans) == 0 || r.Value&^r.Mask != 0 ||
			(r.Assign == 0) != (r.Key == "") || r.Kind == SeriesWords && r.Words == nil ||
			r.Kind == SeriesSpelling && r.Spelling == nil && r.Label == nil ||
			(r.Kind == SeriesLocator) != (r.Locator != nil) || r.Path != nil && r.Kind != SeriesReference ||
			(r.Path != nil || r.Locator != nil) && (r.Separators != "" || r.Key != "") {
			return nil, errors.New("ragel: invalid column production")
		}
		for _, prev := range p.rules[:i] {
			if prev.ID == r.ID || (prev.Property == 0 || r.Property == 0 || prev.Property == r.Property) && (prev.Value^r.Value)&prev.Mask&r.Mask == 0 {
				return nil, errors.New("ragel: overlapping column productions")
			}
		}
		q := &p.rules[i]
		q.SeriesRule = r
		for j := 0; j < len(r.Separators); j++ {
			q.table[r.Separators[j]] |= seriesDelim
		}
		for j := 0; j < len(r.Trim); j++ {
			b := r.Trim[j]
			if q.table[b]&seriesDelim != 0 {
				return nil, errors.New("ragel: ambiguous list padding")
			}
			q.table[b] |= seriesPad
		}
		if r.Key != "" {
			var err error
			q.key, err = CompileExactWords([]string{r.Key})
			if err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}
func (p *SeriesPlan) selectRule(id PropertyIdentity) *seriesRule {
	if p == nil {
		return nil
	}
	for i := range p.rules {
		r := &p.rules[i]
		if (r.Property == 0 || r.Property == id.Role) && id.Class&r.Mask == r.Value {
			return r
		}
	}
	return nil
}

// AtomKey is a bounded, opaque spelling identity. A mismatching key
// proves disagreement. It must not authorize a positive equality claim.
type AtomKey struct {
	mixed uint64
	size  int
}

func (x AtomKey) Different(y AtomKey) bool { return x != y }
func (x AtomKey) Present() bool            { return x.size != 0 }
func (x *AtomKey) add(b byte)              { x.mixed = spellingNext(x.mixed, b); x.size++ }

type SeriesAtom struct {
	Start, End                                                int
	Address                                                   [16]byte
	Number                                                    uint64
	Word                                                      uint16
	V4, V6, Numeric, Placeholder, Alternate, Decoded, Invalid bool
	Port                                                      uint16
}

type SeriesFacts struct {
	ID                 uint16
	Status             GrammarStatus
	Width, Count       int
	Key                SpellingFacts
	Terms              [2]uint64
	Name, Resource     AtomKey
	Service            uint16
	Absolute, Conflict bool
	Atoms              [16]SeriesAtom
}

// Series returns an owned result, never a cursor into the request. The
// reader can also copy selected reductions without retaining the list.
func (o FlowOutput) CopySeries(dst *SeriesFacts) bool {
	if dst == nil {
		return false
	}
	if o.field == nil || o.field.series == nil {
		*dst = SeriesFacts{}
		return false
	}
	*dst = o.field.series.out
	return dst.ID != 0
}
func (o FlowOutput) SeriesSpelling() SpellingFacts {
	if o.field == nil || o.field.series == nil {
		return SpellingFacts{}
	}
	return o.field.series.out.Key
}

type seriesReader struct {
	lead                                    leadingState
	label                                   labelState
	layout                                  *seriesLayout
	rule                                    *seriesRule
	out                                     SeriesFacts
	spell                                   spellingState
	node                                    uint16
	member                                  endpointMember
	key                                     uint16
	inValue, selected, quote, escaped, tail bool
}

func (s *seriesReader) open(p *seriesRule) {
	*s = seriesReader{rule: p}
	s.out.ID = p.ID
	if p.Leading != nil {
		s.lead.reset(p.Leading)
	}
	if p.Label != nil {
		s.label.open(p.Label)
	}
	if p.Spelling != nil {
		s.spell = p.Spelling.start()
	}
	s.resetMember()
}
func (s *seriesReader) resetMember() {
	s.key = 1
	s.inValue = s.rule.key == nil
	s.selected = s.inValue
	s.quote, s.escaped, s.tail = false, false, false
	s.member = endpointMember{node: 1, start: -1}
}

func seriesStep(t *ExactWords, k uint16, b byte) uint16 {
	if k == 0 || t == nil {
		return 0
	}
	if 'A' <= b && b <= 'Z' {
		b += 'a' - 'A'
	}
	return t.next[int(k)*t.width+int(t.class[b])]
}
func (s *seriesReader) next(b byte) {
	p := s.rule
	at := s.out.Width
	s.out.Width++
	if p.Leading != nil {
		s.lead.put(p.Leading, b)
		return
	}
	if p.Label != nil {
		s.label.advance(p.Label, b)
	}
	if p.Locator != nil {
		s.layout.reference.advance(b)
		s.layout.prev, s.layout.last = s.layout.last, b
		return
	}
	if p.Spelling != nil {
		s.spell.push(p.Spelling, b)
	}
	if m := p.Terms; m != nil {
		// Each property activates just its own finite vocabulary. Commit
		// overlapping outputs together, in the same physical byte transition.
		s.node = m.trans[int(s.node)<<(m.rowShift&literalShiftMask)|int(m.alpha[b])]
		v := m.output[s.node>>(m.outputShift&literalShiftMask)]
		s.out.Terms[0] |= v[0]
		s.out.Terms[1] |= v[1]
		return
	}
	if p.Kind == SeriesSpelling {
		return
	}
	m := &s.member
	attrs := p.table[b]
	if !s.quote && attrs&seriesDelim != 0 {
		s.accept()
		s.resetMember()
		return
	}
	if !s.inValue {
		if b == p.Assign {
			s.inValue = true
			s.selected = s.key != 0 && p.key.out[s.key] != 0
		} else if attrs&seriesPad == 0 {
			if s.tail {
				s.key = 0
			}
			s.key = seriesStep(p.key, s.key, b)
		} else if s.key != 1 {
			s.tail = true
		}
		if s.inValue {
			s.tail = false
		}
		return
	}
	if !s.escaped && b != 0 && b == p.Quote {
		if s.quote {
			s.tail = true
		} else if m.start >= 0 {
			m.invalid = true
		}
		s.quote = !s.quote
		return
	}
	if s.quote && b == '\\' && !s.escaped {
		s.escaped = true
		return
	}
	s.escaped = false
	if !s.selected {
		return
	}
	if !s.quote && attrs&seriesPad != 0 {
		s.tail = s.tail || m.start >= 0
		return
	}
	if s.tail {
		m.invalid = true
	}
	if m.start < 0 {
		m.start = at
	}
	m.end = at + 1
	m.push(p, b)
	if p.Path != nil && (m.refState == 5 || m.refState == 6) {
		s.layout.component(b, at)
	}
}
func (s *seriesReader) accept() {
	p, m, out := s.rule, &s.member, &s.out
	if s.quote || s.escaped {
		out.Status |= Invalid | Recovered
	}
	if !s.selected {
		return
	}
	if out.Count >= len(out.Atoms) {
		out.Status |= Overflow
		return
	}
	x := m.finish(p, out)
	if x.Invalid {
		out.Status |= Invalid | Recovered
	}
	if out.Count != 0 && (p.Kind == SeriesNumbers && x.Number != out.Atoms[0].Number || p.Kind == SeriesWords && x.Word != out.Atoms[0].Word) {
		out.Conflict = true
	}
	out.Atoms[out.Count] = x
	out.Count++
}
func (s *seriesReader) finish(expected int) {
	if s.rule.Locator != nil {
		s.out.Status |= s.layout.reference.Feed(nil, true)
	} else if s.rule.Kind != SeriesSpelling && s.rule.Kind != SeriesTerms && s.rule.Kind != SeriesLeading {
		s.accept()
		if s.rule.Path != nil && !s.layout.finish() {
			s.out.Status |= Overflow
		}
	}
	if s.out.Width != expected {
		s.out.Status |= Partial
		return
	}
	if s.rule.Label != nil {
		s.label.close()
	}
	if p := s.rule.Spelling; p != nil && !s.out.Key.Present {
		s.out.Key = s.spell.finish(p)
	}
}

// requiresSymbols guards both the unopened field probe and a subsequent
// self-loop. A byte-copy span cannot advance consumers with side effects.
func (f *flowRuntime) requiresSymbols(r Role, active bool) bool {
	if active && f.port.Role == r {
		return f.field.series != nil || f.port.Resolved != nil || f.field.symbols != nil || f.field.language != nil
	}
	if int(r) >= len(f.source.ports) {
		return false
	}
	port := &f.source.ports[r]
	route := &f.plan.fields[port.Part]
	return port.Series != nil || port.Resolved != nil || route.symbols != nil || route.language != nil
}
