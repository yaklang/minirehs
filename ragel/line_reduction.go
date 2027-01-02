package ragel

// LineReduction folds committed bindings into an application-defined
// summary. Keep T self-contained and reduce only the supplied facts.
// Each registered declaration gets independent state on every track.
type LineReduction[T any] struct {
	plan          *LineBindingPlan
	header, marks *LiteralMask
	add           func(*T, LineBinding)
}

// NewLineReduction specializes a binding plan for the shared stream.
// The outer dictionary supplies markers and aggregate facts. Only the
// header grammar needs its own transitions after a marker has matched.
func NewLineReduction[T any](plan *LineBindingPlan, add func(*T, LineBinding)) *LineReduction[T] {
	if plan == nil || plan.literals == nil || add == nil {
		panic("ragel: invalid line reducer")
	}
	var header, marks []LiteralBit
	for _, term := range plan.literals.terms {
		switch {
		case term.Bit >= 64:
			term.Bit -= 64
			marks = append(marks, term)
		case term.Bit != 0:
			header = append(header, term)
		}
	}
	compile := func(terms []LiteralBit) *LiteralMask {
		if len(terms) == 0 {
			return nil
		}
		m, err := CompileLiteralMask(terms)
		if err != nil {
			panic(err)
		}
		return m
	}
	return &LineReduction[T]{plan: plan, header: compile(header), marks: compile(marks), add: add}
}

type lineReducerSlot struct {
	plan any
	id   SubMachineID
}

// Register subscribes once per builder. A missing marker costs no
// per-byte callback, including on a native scan.
func (d *LineReduction[T]) Register(b *Builder) {
	if d == nil || d.plan == nil {
		panic("ragel: invalid line reducer")
	}
	for _, slot := range b.lineReducers {
		if slot.plan == d {
			return
		}
	}
	if d.marks != nil {
		b.ObserveMasks(d.marks)
	}
	id := b.RegisterTrackState("line bindings", false, func() TrackState {
		return &lineReducerState[T]{decl: d}
	})
	b.lineReducers = append(b.lineReducers, lineReducerSlot{d, id})
	b.OnMatch(b.LitI(d.plan.marker), func(c *ActionCtx) {
		s := c.tr.subs[id].(*lineReducerState[T])
		if c.tr.subEnteredMask&(1<<id) == 0 {
			c.EnterSubMachine(id)
			// The scanner has already consumed the marker. Begin at
			// the next symbol without replaying the matched prefix.
			r := s.reader
			r.f.Next = c.MatchEnd()
			r.accept(c.MatchEnd()-1, c.curByte, bindingMarker, nil)
			return
		}
		s.markerEnd = c.MatchEnd()
	})
}

type lineReducerState[T any] struct {
	decl      *LineReduction[T]
	reader    *LineBindingReader
	result    T
	markerEnd int
}

func (s *lineReducerState[T]) Reset() {
	if s.reader == nil {
		s.reader = new(LineBindingReader)
	}
	_ = s.reader.Reset(s.decl.plan, 0)
	var empty T
	s.result = empty
	s.markerEnd = 0
}

func (s *lineReducerState[T]) Step(c *ActionCtx, b byte) bool {
	r := s.reader
	pos := c.MatchStart()
	if pos < r.f.Next {
		return true
	}
	if r.f.Next != pos {
		r.f.Status |= Truncated
	}
	r.f.Next = pos + 1
	if b == '\n' {
		r.end(pos, func(e LineBinding) { s.reduce(c, e) })
		r.ac = 0
		return true
	}
	var tags uint64
	if r.state == bindingHeader {
		r.ac, tags, _ = s.decl.header.Step(r.ac, b)
	} else if s.markerEnd == pos+1 {
		tags = bindingMarker
	}
	r.accept(pos, b, tags, nil)
	return true
}

func (s *lineReducerState[T]) OnEOF(c *ActionCtx) {
	s.reader.finish(func(e LineBinding) { s.reduce(c, e) })
}

func (s *lineReducerState[T]) reduce(c *ActionCtx, e LineBinding) {
	if c.trackKind != TrackRaw {
		for _, q := range []*GrammarSpan{&e.KeySpan, &e.FirstSpan, &e.ValueSpan} {
			lo, hi, ok := c.sc.TrackRawRange(c.trackKind, q.Start, q.End)
			if ok {
				q.RawStart, q.RawEnd = lo, hi
			} else {
				// An empty field or a synthetic gap has no source byte.
				q.RawStart, q.RawEnd = -1, -1
				if q.End != q.Start {
					s.reader.f.Status |= Ambiguous
				}
			}
		}
	}
	s.decl.add(&s.result, e)
}

// Committed copies the reduced facts. Known identifies a subscription
// for this spelling, including interrupted deliveries. Always inspect
// Status before using absence as evidence. A folded-only spelling cannot
// establish byte-exact key identity.
func (d *LineReduction[T]) Committed(v LiteralProjection) (result T, facts LineBindingFacts, known bool) {
	t := v.track
	if d == nil || t == nil || t.prog == nil || v.foldedOnly || v.width == 0 {
		return
	}
	for _, slot := range t.prog.lineReducers {
		if slot.plan != d {
			continue
		}
		if t.subEnteredMask&(1<<slot.id) != 0 {
			s := t.subs[slot.id].(*lineReducerState[T])
			facts = s.reader.Facts()
			// Once the lane has claimed this spelling, report an
			// interrupted delivery explicitly. Never request another read.
			if !s.reader.done || facts.Next != int(v.width) {
				facts.Status |= Truncated
			}
			result = s.result
		} else {
			facts.Next = int(v.width)
		}
		if d.marks != nil {
			marks, ok := v.Mask(d.marks)
			if !ok {
				return
			}
			facts.Marks = marks[0]
		}
		return result, facts, true
	}
	return
}
