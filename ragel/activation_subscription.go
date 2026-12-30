package ragel

import "errors"

// ObserveActivation subscribes eligible roles on the physical and
// normalized cursors. No consumer can request a retroactive evaluation.
func (b *Builder) ObserveActivation(p *ActivationPlan, roles uint64) error {
	if p == nil || p.source == nil || roles == 0 {
		return errors.New("ragel: invalid activation subscription")
	}
	q := new(scopeProgram)
	if b.viewTerms.scopes != nil {
		*q = *b.viewTerms.scopes
		if q.activation != nil && q.activation != p {
			return errors.New("ragel: conflicting activation subscriptions")
		}
	}
	q.activation = p
	q.activationRoles |= roles
	b.viewTerms.scopes = q
	return nil
}

type activationColumn struct {
	branches *activationBranches
	gate     *activationGate
	closed   bool
	scan     activationLexer
	marks    []activationCase
	spans    activationSpans
}

func (c *activationColumn) start(p *ActivationPlan) {
	c.scan.reset(p, false, nil, &c.spans)
	c.closed = false
}

// Aligned words may begin inside a physical run. Retain the case bit
// and possible plus substitution of each source position, bounded by
// the decoder's physical input limit. No original spelling is buffered.
type activationCase struct{ upper, plus uint64 }

func (c *activationColumn) reserve(n int) {
	size := (n + 63) >> 6
	if cap(c.marks) < size {
		c.marks = make([]activationCase, max(4, size))
	}
	c.marks = c.marks[:size]
	clear(c.marks)
}
func (c *activationColumn) step(b byte, i int, sc *Scratch) {
	c.admit(b, sc)
	if c.branches != nil {
		c.branches.step(&c.scan, b, i, sc)
	}
	if j := i >> 6; j < len(c.marks) {
		if b-'A' <= 25 {
			c.marks[j].upper |= 1 << uint(i&63)
		} else if b == '+' {
			c.marks[j].plus |= 1 << uint(i&63)
		}
	}
	if c.closed && (c.branches == nil || c.branches.attached == 0) {
		return
	}
	c.scan.push(Symbol{Start: i, End: i + 1, SymbolValue: SymbolValue{Byte: b}})
}
func (c *activationColumn) normalized(b byte, i int, sc *Scratch) {
	x := &c.scan
	x.aligned = true
	if x.plan.source.words.Accepts(b) {
		// Unit-width surviving ASCII is folded by the canonical decoder.
		// Other transformations keep their logical identity only.
		from, to := sc.NormRawRange(i, i+1)
		x.original = 0xff
		if to == from+1 && uint(from>>6) < uint(len(c.marks)) {
			bits := c.marks[from>>6]
			key := uint64(1) << uint(from&63)
			switch {
			case bits.upper&key != 0:
				x.original = b &^ 32
			case bits.plus&key != 0:
				x.original = '+'
			default:
				x.original = b
			}
		}
	}
	x.push(Symbol{Start: i, End: i + 1, SymbolValue: SymbolValue{Byte: b}})
}

// Only an uninterrupted word with equal source and destination widths
// can lend its physical fingerprint to another subscriber.
func (c *activationColumn) join(sc *Scratch) {
	s := &c.spans
	w, last := 0, 0
	for k := 0; k < s.n; k++ {
		t := s.buf.spans[k]
		start, end, ok := sc.TrackRawRange(TrackDecoded, t.start, t.end)
		if !ok || start < last || end-start != t.end-t.start {
			s.logical++
			continue
		}
		t.start, t.end = start, end
		s.buf.spans[w] = t
		w++
		last = end
	}
	s.n = w
}

// Activation returns the completed mask and, when requested, a sealed
// span projection. Only identity is retained, not a reader over the input.
// The projection expires after the current delivery. Optional work
// accounting visits committed spans, never the physical field.
func (p *ActivationPlan) Activation(f RegionFacts, track TrackKind, project bool, work *LexemeWork) (uint32, LexemeField, bool) {
	var view ViewSpec
	switch track {
	case TrackRaw:
		view.Kind = ViewRaw
	case TrackDecoded:
		view.Kind = ViewDecoded
	default:
		return 0, LexemeField{}, false
	}
	x := f.scope(view)
	if x == nil || p == nil || p != x.plan.activation || x.activation == nil || x.activation.closed {
		return 0, LexemeField{}, false
	}
	a := x.activation
	if !project {
		return a.scan.lit, LexemeField{}, true
	}
	field := a.spans.borrow(p, f, track, work)
	return a.scan.lit, field, true
}

func (s *activationSpans) borrow(p *ActivationPlan, f RegionFacts, track TrackKind, work *LexemeWork) LexemeField {
	id := IdentifyField(f.delivery.activeData)
	field := LexemeField{p: p.source, buf: &s.buf, n: s.n, epoch: s.buf.epoch, work: work,
		bound: id, owner: f.delivery, lease: f.delivery.lease}
	if track == TrackDecoded {
		field.units = CommittedForm(f)
	}
	if work == nil {
		return field
	}
	work.LogicalOnly += s.logical
	work.Overflow += s.discarded
	runs := f.lane.TrackRuns(TrackRaw)
	j := 0
	for i := 0; i < s.n; i++ {
		t := &s.buf.spans[i]
		work.ProjectedBytes += t.end - t.start
		switch t.kind {
		case spanWord:
			work.Words++
			if track == TrackDecoded {
				work.MappedWords++
			}
			work.IndexedBytes += countIndexedBytes(runs, &j, t)
		case spanSpaces:
			work.Spaces++
		case spanDecimal:
			work.Decimals++
		case spanForm:
			work.FormUnits++
		}
	}
	return field
}

// Count committed alphanumeric runs contained by this word. No separator
// byte is needed to validate the run's end.
func countIndexedBytes(runs RunIndex, j *int, t *lexemeSpan) int {
	n := 0
	for *j < runs.Len() {
		from, to, _, ok := runs.Run(*j)
		if !ok || from >= t.end {
			break
		}
		(*j)++
		if from >= t.start && to <= t.end {
			n += to - from
		}
	}
	return n
}
