package ragel

// TerminalFacts are the independent results of the terminal DFA, the
// whole-word recognizer and the numeric fold on one committed spelling.
// An unavailable dimension is never represented by an all-zero success.
type TerminalFacts struct {
	Forms  uint64
	Word   FlowWord
	Rollup Rollup
}

func (f *flowFold) terminal(n int) (TerminalFacts, bool) {
	if f.forms == nil || f.word == nil || f.roll == nil {
		return TerminalFacts{}, false
	}
	out := TerminalFacts{Forms: f.forms.output[f.state]}
	if f.whole && n != 0 {
		out.Word = FlowWord{Tags: f.run.span.Tags, Hits: f.run.span.Hits, Whole: true}
	}
	if f.roll.plan != nil {
		out.Rollup = f.roll.finish()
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
	for _, c := range src {
		f.put(c)
		if f.state == 0 && !f.whole && state.plan == nil {
			break
		}
	}
	return f.terminal(len(src))
}
