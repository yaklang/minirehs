package ragel

// EnvelopeSpec describes one optional aggregate over a framed interval.
// It is a numerical observer, with no dictionary, recursive production,
// transform or second copy of any input. Bound/Segment close its extent.
type EnvelopeSpec struct {
	Role   Role
	Rollup *RollupPlan
	// Statistics elects just the surface and shape DFA of an existing
	// column. No label matching, derived view or local grammar is started.
	Statistics *GrammarPlan
}

// BeginEnvelope opens after the edge's symbol. Subsequent segments
// resume the same aggregate and exclude the inter-segment control bytes.
func BeginEnvelope() Op { return action(opEnvelope, 0) }

// RecoverScope explicitly abandons an incomplete local production at
// a synchronization point. A pending prefix is published with its error.
func RecoverScope() Op { return action(opRecover, 0) }

type envelopeCursor struct {
	binding EnvelopeBinding
	column  *aggregateLane
	sink    func(MachineField)
	fold    rollupState
	view    ViewFacts
	surfaceCursor
	forms                  *ASCIIClassifier
	surfacePlan            *surfaceTable
	state                  uint16
	start, end, n, commits int
	open                   bool
}

func (e *envelopeCursor) reset() {
	e.sink = nil
	e.binding = EnvelopeBinding{}
	e.open = false
	e.commits, e.n = 0, 0
}

func (e *envelopeCursor) begin(pos int, p *EnvelopeSpec) {
	if e.sink == nil && e.binding.Actions == nil || e.open || e.commits != 0 {
		return
	}
	e.start, e.end = pos, pos
	e.open = true
	e.n = 0
	if e.binding.Actions != nil {
		if e.column == nil {
			e.column = new(aggregateLane)
		}
		e.column.begin(e.binding)
	}
	if e.sink == nil {
		return
	}
	e.view = ViewFacts{}
	e.surfacePlan, e.forms = nil, nil
	if cfg := p.Statistics; cfg != nil {
		e.surfaceCursor = surfaceCursor{}
		e.surfacePlan, e.forms = cfg.surface, cfg.terminal.forms
		e.state = 1
	}
	e.fold.reset(p.Rollup)
}

func (e *envelopeCursor) put(b byte, pos int) {
	e.end = pos + 1
	if e.binding.Actions != nil {
		e.column.put(e.binding, b, e.n)
	}
	e.n++
	if e.sink == nil {
		return
	}
	e.fold.put(b)
	if e.surfacePlan != nil {
		e.surfaceState.seen = e.view.containsByte(b)
		e.surface(e.surfacePlan, &e.view, b)
		e.last = b
		if e.state != 0 {
			e.state = e.forms.next[e.state][b]
		}
	}
	e.view.Mask[b>>6] |= uint64(1) << (b & 63)
	e.view.Bytes++
}

func (e *envelopeCursor) finish(role Role, st GrammarStatus) {
	if !e.open {
		return
	}
	e.open = false
	e.commits++
	if e.binding.Actions != nil {
		e.column.finish(e.binding, e.n, st)
	}
	if e.sink == nil {
		return
	}
	f := MachineField{Discontinuous: e.n != e.end-e.start, Ordinal: e.commits - 1}
	f.Status = st
	f.Role, f.RawStart, f.RawEnd = role, e.start, e.end
	if e.surfacePlan != nil {
		e.finishSurface(e.surfacePlan, &e.view)
		e.view.Terminal.Forms = e.forms.output[e.state]
	}
	f.Raw = e.view
	f.Raw.Status = st
	f.Raw.Terminal.StatisticsOnly = true
	f.Raw.Terminal.Rollup = e.fold.finish()
	f.Raw.HasTerminal = true
	e.sink(f)
}

// ObserveEnvelope subscribes before the first byte. The envelope has a
// separate ordinal space. Child subscriptions, their budgets, and the
// framing result are unchanged. Reset detaches this observer.
func (c *MachineCursor) ObserveEnvelope(sink func(MachineField)) error {
	if c.plan == nil || c.running || c.pos != c.base || c.done || c.plan.envelope.Role == 0 {
		return errGrammarLifecycle
	}
	c.envelope.sink = sink
	return nil
}
func (r *FlowCursor) ObserveEnvelope(sink func(MachineField)) error {
	return r.machine.ObserveEnvelope(sink)
}
