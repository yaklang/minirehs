package ragel

// TerminalFacts are the independent results of the terminal DFA, the
// whole-word recognizer and the numeric fold on one committed spelling.
// An unavailable dimension is never represented by an all-zero success.
type TerminalFacts struct {
	// StatisticsOnly excludes any proof that relies on absent words,
	// phrases or local structures.
	StatisticsOnly bool
	Forms          uint64
	// RunHits includes all delimited words. Word still describes a whole-field match.
	// FollowedHits counts only prefix triggers of explicitly delimited heads.
	RunHits, FollowedHits uint8
	Word                  FlowWord
	Rollup                Rollup
}

func (f *flowFold) terminal(n int) (TerminalFacts, bool) {
	return f.snapshot(n, f.roll)
}

func (f *flowFold) snapshot(n int, roll *rollupState) (TerminalFacts, bool) {
	return f.endColumn(n, roll, nil)
}
func (f *flowFold) endColumn(n int, roll *rollupState, alphabet *[4]uint64) (TerminalFacts, bool) {
	if f.forms == nil || f.word == nil || roll == nil {
		return TerminalFacts{}, false
	}
	if f.retireDead && (roll.plan == nil || roll.compactDead || roll.histogram) {
		return TerminalFacts{Rollup: Rollup{Width: n}}, true
	}
	out := TerminalFacts{Forms: f.forms.outOff(f.state), RunHits: f.run.span.Hits, FollowedHits: f.followed}
	if f.whole && n != 0 {
		out.Word = FlowWord{Tags: f.run.span.Tags, Hits: f.run.span.Hits, Whole: true}
	}
	if roll.plan != nil {
		if alphabet != nil && n == roll.out.Width && roll.histogram && n > roll.plan.limit {
			out.Rollup = Rollup{Width: n, EntropyKnown: true, Entropy: roll.wide.maskedEntropy(n, alphabet)}
		} else {
			out.Rollup = roll.finish()
		}
	} else {
		out.Rollup.Width = n
	}
	return out, true
}

// Terminal borrows the already-computed projections for one framed view.
// The returned value has no link to a workspace or to input storage.
func (o FlowOutput) Terminal(view GrammarView) (TerminalFacts, bool) {
	f := o.track(view)
	if f == nil {
		return TerminalFacts{}, false
	}
	if o.field.stream.plan.terminal != nil {
		v := &o.field.stream.field.Raw
		if view != RawView {
			v = &o.field.stream.field.Derived
		}
		return v.Terminal, v.HasTerminal
	}
	n := o.field.stream.field.Raw.Bytes
	if view != RawView {
		n = o.field.stream.field.Derived.Bytes
	}
	return f.terminal(n)
}

// ProjectTerminal is the standalone entry for an already-delimited column.
// It applies just the three terminal projections on the supplied spelling.
// Transformations and protocol parsing belong to FlowCursor. Consumers of
// framed messages must obtain Terminal from their FlowOutput instead.
func (p *FlowPlan) ProjectTerminal(part FlowPart, src []byte) (TerminalFacts, bool) {
	return p.ProjectTerminalReduced(part, src, nil, 0)
}

// ProjectTerminalReduced delivers a bounded source reduction in the
// same loop as the terminal DFA. The subscriber can outlive the DFA.
func (p *FlowPlan) ProjectTerminalReduced(part FlowPart, src []byte, sink RegionReducer, variant uint64) (TerminalFacts, bool) {
	if p == nil || part >= flowParts {
		return TerminalFacts{}, false
	}
	b := &p.fields[part]
	if b.rollup == nil || b.forms == nil || b.word == nil {
		return TerminalFacts{}, false
	}
	var state rollupState
	state.reset(b.rollup)
	var f flowFold
	f.resetProjection(b)
	f.roll = &state
	live := sink != nil
	if live {
		sink.BeginRegion(len(src), variant)
	}
	for i, c := range src {
		if live {
			live = sink.ConsumeSymbol(RegionSymbol{Byte: c, Offset: i})
		}
		f.put(c)
		if !live && f.state == 0 && !f.whole && state.plan == nil {
			break
		}
	}
	if sink != nil {
		sink.EndRegion()
	}
	return f.terminal(len(src))
}
