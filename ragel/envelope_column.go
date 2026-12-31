package ragel

// EnvelopeBinding joins a sampled, ordered action stream and an optional
// line/shape reduction to the same segment boundaries as the framing plan.
// The sample is a prefix of the logical extent. Controls between segments
// are not input and auxiliary results never replace child commitments.
type EnvelopeBinding struct {
	Actions  *FlowActionPlan
	Layout   *ResponsePlan
	KeyLimit int
}

func (b EnvelopeBinding) valid(p *MachinePlan) bool {
	if b.Actions == nil {
		return b.Layout == nil && b.KeyLimit == 0
	}
	a := b.Actions
	return p.envelope.Role != 0 && a.prog != nil && a.max > 0 && a.selection == nil &&
		a.intervals == nil && a.parts == nil && a.window == nil && a.views == 0 &&
		b.KeyLimit >= 0 && b.KeyLimit <= 1024 && (b.Layout == nil && b.KeyLimit == 0 ||
		b.Layout != nil && b.Layout.sample == a.max)
}

type aggregateLane struct {
	actions flowActionReader
	layout  ResponseReader
	keys    []ResponseKey
	status  GrammarStatus
}

func (a *aggregateLane) begin(b EnvelopeBinding) {
	a.actions.reset(b.Actions)
	a.status = 0
	if b.Layout != nil {
		if cap(a.keys) < b.KeyLimit {
			a.keys = make([]ResponseKey, b.KeyLimit)
		}
		a.keys = a.keys[:b.KeyLimit]
		if err := a.layout.Reset(b.Layout, 0, 0, a.keys); err != nil {
			a.status = Invalid
		}
	}
}
func (a *aggregateLane) put(b EnvelopeBinding, symbol byte, i int) {
	if i >= b.Actions.max {
		a.status |= Truncated
		return
	}
	a.actions.put(symbol)
	if b.Layout != nil && a.layout.p != nil {
		a.layout.push(symbol, a.keys)
	}
}
func (a *aggregateLane) finish(b EnvelopeBinding, n int, st GrammarStatus) {
	if n != 0 {
		a.actions.close(false, min(n, b.Actions.max))
	}
	a.status |= st | a.actions.status
	if b.Layout != nil {
		a.layout.finish()
	}
}

// EnvelopeColumn is borrowed until Reset. Actions refers only to the
// sampled prefix [0,Sampled). Start:End encloses the physical segments;
// offsets inside a discontinuous column are logical, not wire offsets.
type EnvelopeColumn struct {
	Actions                    ActionFacts
	Layout                     ResponseFacts
	Start, End, Bytes, Sampled int
	Status                     GrammarStatus
	keys                       []ResponseKey
}

func (e EnvelopeColumn) Key(i int) (ResponseKey, bool) {
	if i < 0 || i >= len(e.keys) {
		return ResponseKey{}, false
	}
	return e.keys[i], true
}
func (r *FlowCursor) EnvelopeColumn() (out EnvelopeColumn, ok bool) {
	e := &r.machine.envelope
	if e.binding.Actions == nil || e.commits == 0 || e.column == nil {
		return
	}
	a := e.column
	out.Start, out.End, out.Bytes = e.start, e.end, e.n
	out.Sampled = min(e.n, e.binding.Actions.max)
	out.Status = a.status
	if e.n > 0 && a.actions.status == 0 {
		out.Actions = FlowActions{&a.actions}.Results()
	}
	if e.binding.Layout != nil {
		out.Layout = a.layout.Facts()
		out.keys = a.keys[:out.Layout.Keys]
	}
	return out, true
}
