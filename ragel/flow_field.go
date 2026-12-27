package ragel

type flowField struct {
	phrases             [2]flowPhrase
	cookie              *CookieEvent
	rolls               [2]rollupState
	distributions       [2]DistributionReader
	id                  FlowIdentity
	raw, decoded        flowFold
	stream              GrammarStream
	alias               GrammarView
	forkAt, sharedLimit int
}

func (f *flowField) reset(plan *GrammarPlan) {
	s := &f.stream
	s.Reset(plan, nil)
	s.listeners = &f.decoded
}

// The unmodified prefix has one physical lexer. Save only the live state
// at the first transform. No earlier input chunk needs to be available.
func (f *flowField) open(p *FlowPlan, part FlowPart, ordinal, parent, start int) {
	f.cookie = nil
	f.id = FlowIdentity{Part: part, Ordinal: ordinal, Parent: parent}
	rec := &p.fields[part]
	s := &f.stream
	_ = s.Begin(rec.role, start)
	f.raw.reset(rec, &f.rolls[0], &f.distributions[0])
	if rec.phrase != nil {
		f.raw.phrase = f.phrases[0].start(rec.phrase)
	}
	f.forkAt = -1
	f.sharedLimit = s.plan.limits.DerivedBytes - s.stats.DerivedBytes
	f.alias = s.field.Derived.View
	switch f.alias {
	case PercentView, FormView:
		s.field.Derived.View = RawView
	case JSONView:
		// JSON has a distinct source alphabet and invalid-byte recovery.
		f.alias = RawView
		f.forkAt = 0
		f.decoded.reset(rec, &f.rolls[1], &f.distributions[1])
		if rec.phrase != nil {
			f.decoded.phrase = f.phrases[1].start(rec.phrase)
		}
	}
}

func (f *flowField) fork() {
	s := &f.stream
	left, right := &s.raw, &s.derived
	right.wordState = left.wordState
	right.last, right.lastKind = left.last, left.lastKind
	right.haveIdent, right.identStart, right.identRaw = left.haveIdent, left.identStart, left.identRaw
	right.depth, right.quote, right.escape = left.depth, left.quote, left.escape
	if left.depth != 0 {
		copy(right.groups[:left.depth], left.groups[:left.depth])
	}
	if s.plan.lex.ids != 0 && s.observe != nil {
		n := min(s.field.Raw.Bytes, len(left.rawStarts))
		copy(right.rawStarts[:n], left.rawStarts[:n])
	}
	f.forkAt = s.field.Raw.Bytes
	s.stats.DerivedBytes += f.forkAt
	s.field.Derived = s.field.Raw
	s.field.Derived.View = f.alias
	f.alias = RawView
	f.decoded = f.raw
	if x := f.raw.phrase; x != nil {
		f.phrases[1] = *x
		f.decoded.phrase = &f.phrases[1]
	}
	if d := f.raw.dist; d != nil {
		f.distributions[1] = *d
		f.decoded.dist = &f.distributions[1]
	}
	if roll := f.raw.roll; roll != nil {
		f.decoded.roll = &f.rolls[1]
		if roll.plan != nil {
			f.rolls[1] = *roll
		} else {
			f.rolls[1].plan = nil
		}
	}
}

func (f *flowField) put(c byte, pos int) {
	if f.alias != RawView && (c == '%' || c == '+' && f.alias == FormView || f.stream.field.Raw.Bytes >= f.sharedLimit) {
		f.fork()
	}
	s := &f.stream
	if s.field.RawEnd != pos {
		f.id.Discontinuous = true
	}
	s.field.RawEnd = pos
	f.raw.put(c)
	s.acceptByte(c)
}

func (f *flowField) close(sink FlowSink, a *FlowStats) GrammarStatus {
	s := &f.stream
	facts, _ := s.endView(f.alias)
	a.Fields++
	a.FieldBytes += facts.Raw.Bytes
	if f.raw.phrase != nil {
		f.accountPhrases(a)
	}
	if f.alias != RawView {
		a.SharedBytes += facts.Raw.Bytes
		s.stats.DerivedBytes += facts.Raw.Bytes
	} else if f.forkAt >= 0 {
		a.DerivedStarts++
		a.SharedBytes += f.forkAt
		a.DerivedBytes += facts.Derived.Bytes - f.forkAt
	}
	if sink != nil {
		sink.CommitField(FlowOutput{field: f})
	}
	return facts.Status
}
