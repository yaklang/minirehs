package ragel

import "errors"

// CookieFragmentSuffix continues a terminal primary prefix at the next
// byte. Count and Reset select internal output positions of Plan. Their
// bits are local to the counter, never published. An over-limit component
// suppresses further outputs until a reset. Opaque substitutes one ASCII
// symbol for high bytes in this suffix only (zero retains strict ASCII).
type CookieFragmentSuffix struct {
	After        FactID
	Plan         CookieFragmentPlan
	Count, Reset uint64
	MaxBytes     int
	Opaque       byte
	Span         CookieSuffixSpan
}

type cookieTail struct {
	comparison  cookieComparison
	next        [][256]uint16
	output      []uint64
	primary     uint16
	ops         []cookieTailOp
	span        *ASCIIClassifier
	spanOutputs uint64
}

type cookieTailOp struct {
	max                         cookieContinuation
	add, reset                  bool
	capture, begin, mark, prior bool
	left, right                 bool
}

// WithFragmentSuffixes replaces dead transitions of disjoint terminal
// prefixes. Call after any prefix limits. Suffixes share the main DFA
// register and reuse the width register only once the primary form is
// finished. No dispatch or extra per-byte observer runs on ordinary keys.
func (g *CookieGrammar) WithFragmentSuffixes(specs ...CookieFragmentSuffix) (*CookieGrammar, error) {
	return g.compileCookieSuffixes(specs, 0)
}

func (g *CookieGrammar) compileCookieSuffixes(specs []CookieFragmentSuffix, compareLimit int) (*CookieGrammar, error) {
	if g == nil || g.compact == nil || g.compact.tail.primary == 0 || g.compact.tail.ops != nil || len(specs) == 0 {
		return nil, errors.New("ragel: invalid Cookie suffix plan")
	}
	c, h := *g, *g.compact
	d := &h.tail
	size := len(d.next)
	for _, spec := range specs {
		if spec.Plan.Forms == nil || len(spec.Plan.Forms.next) < 2 {
			return nil, errors.New("ragel: missing Cookie suffix forms")
		}
		size += len(spec.Plan.Forms.next) - 1
		if size > cookieLaneMask {
			return nil, errors.New("ragel: Cookie continuation state budget exceeded")
		}
	}
	var taken uint64
	for _, o := range d.output {
		taken |= o << h.factShift
	}
	if h.detail != nil {
		for _, o := range h.detail.output {
			taken |= o << h.detailShift
		}
	}
	if g.fragment != nil {
		for _, rule := range g.fragment.rules {
			taken |= rule.bit
		}
	}
	d.next = append(make([][256]uint16, 0, size), d.next...)
	d.output = append(make([]uint64, 0, size), d.output...)
	d.ops = make([]cookieTailOp, 0, size-int(d.primary))
	for index, s := range specs {
		p := s.Plan
		live, err := p.outputs()
		if err != nil {
			return nil, err
		}
		shift := uint8(p.First - 1)
		guard := s.Count | s.Reset | s.Span.Begin | s.Span.Mark
		if s.Span != (CookieSuffixSpan{}) {
			if s.Count|s.Reset != 0 || s.Span.Begin == 0 || s.Span.Mark == 0 || s.Span.Forms == nil ||
				len(s.Span.Forms.next) < 2 || len(s.Span.Forms.next) > cookieSpanMax+1 || p.Prefixes != 0 ||
				(d.span != nil && d.span != s.Span.Forms) {
				return nil, errors.New("ragel: invalid Cookie suffix span")
			}
			for _, o := range s.Span.Forms.output {
				if o > 65535 {
					return nil, errors.New("ragel: Cookie span output budget exceeded")
				}
			}
			d.span = s.Span.Forms
			d.spanOutputs |= live &^ (guard << shift)
		}
		if p.ContinueAfter != "" || shift < h.factShift || s.Opaque > 127 ||
			s.MaxBytes < 0 || s.MaxBytes >= cookieSpanMax || (s.MaxBytes == 0) != (s.Count == 0) ||
			guard&^(live>>shift) != 0 || guard&p.Prefixes != 0 || s.Count&s.Reset != 0 || p.Forms.output[1]&^guard != 0 {
			return nil, errors.New("ragel: invalid Cookie suffix definition")
		}
		live &^= guard << shift
		if live == 0 || taken&live != 0 {
			return nil, errors.New("ragel: duplicate or missing Cookie suffix output")
		}
		taken |= live
		trigger := idBit(uint64(s.After))
		if trigger&g.compact.prefixFacts == 0 {
			return nil, errors.New("ragel: missing Cookie suffix prefix")
		}
		compare := compareLimit != 0 && index == len(specs)-1
		if compare {
			d.comparison = cookieComparison{unknown: 1 << shift, max: compareLimit}
		}
		if err := d.attach(s, trigger>>h.factShift, shift-h.factShift, compare); err != nil {
			return nil, err
		}
		h.prefixFacts |= p.Prefixes << shift
	}
	c.compact = &h
	c.rebuildNative()
	return &c, nil
}

func (d *cookieTail) attach(s CookieFragmentSuffix, trigger uint64, shift uint8, compare bool) error {
	m := s.Plan.Forms
	offset := uint16(len(d.next) - 1)
	for i := 1; i < len(m.next); i++ {
		var row [256]uint16
		for b, q := range m.next[i] {
			if b >= 128 && s.Opaque != 0 {
				q = m.next[i][s.Opaque]
			}
			if q != 0 {
				if compare && cookieSpace(byte(b)) && m.output[q]&6 != 0 {
					return errors.New("ragel: Cookie comparison cannot mark pending whitespace")
				}
				if s.Span.Previous && cookieSpace(byte(b)) && m.output[q]&s.Span.Mark != 0 {
					return errors.New("ragel: previous Cookie mark requires a non-space boundary")
				}
				row[b] = offset + q
			}
		}
		o := m.output[i]
		d.next = append(d.next, row)
		if compare {
			d.output = append(d.output, (o&1)<<shift)
			d.ops = append(d.ops, cookieTailOp{capture: o&6 != 0, left: o&2 != 0, right: o&4 != 0})
			continue
		}
		d.output = append(d.output, (o&^(s.Count|s.Reset|s.Span.Begin|s.Span.Mark))<<shift)
		d.ops = append(d.ops, cookieTailOp{max: cookieContinuation(s.MaxBytes), add: o&s.Count != 0, reset: o&s.Reset != 0,
			capture: s.Span.Forms != nil, begin: o&s.Span.Begin != 0, mark: o&s.Span.Mark != 0, prior: s.Span.Previous})
	}
	found := false
	for i, o := range d.output[:d.primary] {
		if o&trigger == 0 {
			continue
		}
		if d.next[i] != ([256]uint16{}) {
			return errors.New("ragel: Cookie prefix already has a continuation")
		}
		d.next[i] = d.next[offset+1]
		found = true
	}
	if !found {
		return errors.New("ragel: missing primary Cookie prefix")
	}
	return nil
}
