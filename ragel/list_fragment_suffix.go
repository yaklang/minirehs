package ragel

import "errors"

// ListFragmentSuffix continues a terminal primary prefix at the next
// byte. Count and Reset select internal output positions of Plan. Their
// bits are local to the counter, never published. An over-limit component
// suppresses further outputs until a reset. Opaque substitutes one ASCII
// symbol for high bytes in this suffix only (zero retains strict ASCII).
type ListFragmentSuffix struct {
	After        FactID
	Plan         ListFragmentPlan
	Count, Reset uint64
	MaxBytes     int
	Opaque       byte
	Span         ListSuffixSpan
}

type listTail struct {
	comparison  listComparison
	next        [][256]uint16
	output      []uint64
	primary     uint16
	ops         []listTailOp
	span        *ASCIIClassifier
	spanOutputs uint64
}

type listTailOp struct {
	max                         listContinuation
	add, reset                  bool
	capture, begin, mark, prior bool
	left, right                 bool
}

// WithFragmentSuffixes replaces dead transitions of disjoint terminal
// prefixes. Call after any prefix limits. Suffixes share the main DFA
// register and reuse the width register only once the primary form is
// finished. No dispatch or extra per-byte observer runs on ordinary keys.
func (g *ListProgram) WithFragmentSuffixes(specs ...ListFragmentSuffix) (*ListProgram, error) {
	return g.compileListSuffixes(specs, 0)
}

func (g *ListProgram) compileListSuffixes(specs []ListFragmentSuffix, compareLimit int) (*ListProgram, error) {
	if g == nil || g.compact == nil || g.compact.tail.primary == 0 || g.compact.tail.ops != nil || len(specs) == 0 {
		return nil, errors.New("ragel: invalid List suffix plan")
	}
	c, h := *g, *g.compact
	d := &h.tail
	size := len(d.next)
	for _, spec := range specs {
		if spec.Plan.Forms == nil || len(spec.Plan.Forms.next) < 2 {
			return nil, errors.New("ragel: missing List suffix forms")
		}
		size += len(spec.Plan.Forms.next) - 1
		if size > listLaneMask {
			return nil, errors.New("ragel: List continuation state budget exceeded")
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
	d.ops = make([]listTailOp, 0, size-int(d.primary))
	for index, s := range specs {
		p := s.Plan
		live, err := p.outputs()
		if err != nil {
			return nil, err
		}
		shift := uint8(p.First - 1)
		guard := s.Count | s.Reset | s.Span.Begin | s.Span.Mark
		if s.Span != (ListSuffixSpan{}) {
			if s.Count|s.Reset != 0 || s.Span.Begin == 0 || s.Span.Mark == 0 || s.Span.Forms == nil ||
				len(s.Span.Forms.next) < 2 || len(s.Span.Forms.next) > listSpanMax+1 || p.Prefixes != 0 ||
				(d.span != nil && d.span != s.Span.Forms) {
				return nil, errors.New("ragel: invalid List suffix span")
			}
			for _, o := range s.Span.Forms.output {
				if o > 65535 {
					return nil, errors.New("ragel: List span output budget exceeded")
				}
			}
			d.span = s.Span.Forms
			d.spanOutputs |= live &^ (guard << shift)
		}
		if p.ContinueAfter != "" || shift < h.factShift || s.Opaque > 127 ||
			s.MaxBytes < 0 || s.MaxBytes >= listSpanMax || (s.MaxBytes == 0) != (s.Count == 0) ||
			guard&^(live>>shift) != 0 || guard&p.Prefixes != 0 || s.Count&s.Reset != 0 || p.Forms.output[1]&^guard != 0 {
			return nil, errors.New("ragel: invalid List suffix definition")
		}
		live &^= guard << shift
		if live == 0 || taken&live != 0 {
			return nil, errors.New("ragel: duplicate or missing List suffix output")
		}
		taken |= live
		trigger := idBit(uint64(s.After))
		if trigger&g.compact.prefixFacts == 0 {
			return nil, errors.New("ragel: missing List suffix prefix")
		}
		compare := compareLimit != 0 && index == len(specs)-1
		if compare {
			d.comparison = listComparison{unknown: 1 << shift, max: compareLimit}
		}
		if err := d.attach(s, trigger>>h.factShift, shift-h.factShift, compare, &g.fields.table); err != nil {
			return nil, err
		}
		h.prefixFacts |= p.Prefixes << shift
	}
	c.compact = &h
	return &c, nil
}

func (d *listTail) attach(s ListFragmentSuffix, trigger uint64, shift uint8, compare bool, table *[256]uint8) error {
	m := s.Plan.Forms
	offset := uint16(len(d.next) - 1)
	for i := 1; i < len(m.next); i++ {
		var row [256]uint16
		for b, q := range m.next[i] {
			if b >= 128 && s.Opaque != 0 {
				q = m.next[i][s.Opaque]
			}
			if q != 0 {
				if compare && table[b]&listTrim != 0 && m.output[q]&6 != 0 {
					return errors.New("ragel: List comparison cannot mark pending whitespace")
				}
				if s.Span.Previous && table[b]&listTrim != 0 && m.output[q]&s.Span.Mark != 0 {
					return errors.New("ragel: previous List mark requires a non-space boundary")
				}
				row[b] = offset + q
			}
		}
		o := m.output[i]
		d.next = append(d.next, row)
		if compare {
			d.output = append(d.output, (o&1)<<shift)
			d.ops = append(d.ops, listTailOp{capture: o&6 != 0, left: o&2 != 0, right: o&4 != 0})
			continue
		}
		d.output = append(d.output, (o&^(s.Count|s.Reset|s.Span.Begin|s.Span.Mark))<<shift)
		d.ops = append(d.ops, listTailOp{max: listContinuation(s.MaxBytes), add: o&s.Count != 0, reset: o&s.Reset != 0,
			capture: s.Span.Forms != nil, begin: o&s.Span.Begin != 0, mark: o&s.Span.Mark != 0, prior: s.Span.Previous})
	}
	found := false
	for i, o := range d.output[:d.primary] {
		if o&trigger == 0 {
			continue
		}
		if d.next[i] != ([256]uint16{}) {
			return errors.New("ragel: List prefix already has a continuation")
		}
		d.next[i] = d.next[offset+1]
		found = true
	}
	if !found {
		return errors.New("ragel: missing primary List prefix")
	}
	return nil
}
