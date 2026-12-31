package ragel

// sourceCandidate keeps the physical action subscription alive when a
// transport may diverge. Before a fork, the two inputs have one owner.
// Only an action buffer and bounded selector state are handed off. Neither
// a grammar nor a matcher is started on the already consumed prefix.
type sourceCandidate struct {
	route            *flowRoute
	lane             *flowField
	active, selected bool
	next, delivered  int
	edges            []actionOrigin
}

func (c *sourceCandidate) reset() {
	if c.active {
		x := c.lane
		x.actions.reset(nil)
		if x.selection != nil {
			x.selection.reset(nil)
		}
		x.stream = nil
		x.raw.roll = nil
	}
	c.active, c.selected = false, false
	c.route = nil
	c.edges = c.edges[:0]
}
func (c *sourceCandidate) arm(f *flowField, r *flowRoute) {
	c.route = r
	c.next = f.stream.field.RawStart
	c.delivered = 0
	// Live action machines cannot be cloned. They subscribe from byte zero.
	if f.selActive || !f.actions.deferred || !f.stream.joined {
		c.start(f)
	}
}
func (c *sourceCandidate) start(f *flowField) {
	if c.lane == nil {
		c.lane = new(flowField)
	}
	u := c.lane
	u.stream = f.stream
	u.syntax, u.actions.syntax = f.syntax, f.syntax
	u.actions.reset(c.route.actions)
	u.raw.roll = f.raw.roll
	u.selActive, u.selCount = f.selActive, f.selCount
	u.selLast, u.selRun = f.selLast, f.selRun
	u.selThreshold, u.selToggle = f.selThreshold, f.selToggle
	u.selMarks = append(u.selMarks[:0], f.selMarks...)
	if u.selCount {
		u.rolls[0].wide = f.rolls[0].wide
	}
	if u.selActive {
		if u.selection == nil {
			u.selection = new(actionSelection)
		}
		u.selection.reset(c.route.actions.selection)
	}
	// Only deferred, unselected action buffers may have a shared prefix.
	if n := f.stream.field.Raw.Bytes; n > 0 {
		if !f.actions.deferred || f.selActive || n != len(f.actions.raw) {
			u.actions.status |= Invalid
		} else {
			u.actions.raw = append(u.actions.raw, f.actions.raw...)
		}
	}
	c.active = true
}
func (s *GrammarStream) requiresSourceEdges() bool {
	return s.listeners != nil && s.listeners.effective != nil && s.listeners.effective.source.route != nil
}
func (s *GrammarStream) hasSourceLane() bool {
	return s.requiresSourceEdges() && s.listeners.effective.source.active
}
func (c *sourceCandidate) accept(f *flowField, b byte, pos int) {
	src := &f.stream.field
	if !c.active {
		v := src.Derived.View
		split := b == '%' && v != JSONView || b == '+' && v == FormView || v == JSONView && (b == '\\' || b == '"' || b < 32 || b >= 128)
		// The selector owns mutable pending reductions. Separate the subscribers
		// before activation, even when a trigger is late in the message.
		if p := f.actions.plan.selection; p != nil {
			n := len(f.actions.raw) + 1
			split = split || n >= p.Minimum || p.sample != nil && n >= p.sample.limit || b == f.selLast && f.selRun >= p.Runs.keep && !p.Runs.skip[b]
		}
		if !split && pos == src.RawStart+src.Raw.Bytes {
			return
		}
		c.next = src.RawStart + src.Raw.Bytes
		c.start(f)
	}
	if c.next != pos {
		if len(c.edges) >= f.stream.plan.limits.DerivedBytes {
			c.lane.actions.status |= Overflow
			return
		}
		c.edges = append(c.edges, actionOrigin{src.Raw.Bytes, pos, pos + 1})
	}
	c.next = pos + 1
	c.lane.putActionByte(b)
	c.delivered++
}
func (c *effectiveColumn) selectSource(stats *FlowStats) {
	a := &c.source
	if !a.active {
		return
	}
	f, u := c.owner, a.lane
	src := &f.stream.field
	stats.RecoveryForks++
	stats.RecoverySymbols += a.delivered
	const hard = Overflow | Truncated | Partial | Pending
	if !a.route.retainSource || src.Derived.Transform&(Invalid|Recovered) != (Invalid|Recovered) || src.Derived.Transform&hard != 0 || src.Status&hard != 0 || f.actions.status&hard != 0 {
		return
	}
	// Recovery of a local group is not a hole in the raw spelling.
	// Retain its status on Raw. The independent action column must have
	// consumed the complete source and must itself be valid.
	if src.Raw.Status != 0 && (src.Raw.Status != Invalid|Recovered ||
		f.id.Discontinuous || src.Raw.Bytes != src.RawEnd-src.RawStart ||
		a.next != src.RawEnd || len(a.edges) != 0 || u.actions.status != 0) {
		return
	}
	f.actions, u.actions = u.actions, f.actions
	f.selection, u.selection = u.selection, f.selection
	f.selActive, u.selActive = u.selActive, f.selActive
	c.mapping, a.edges = a.edges, c.mapping
	a.selected = true
	stats.RecoveredFields++
}

// RecoveredSource identifies the selected action track. The transform
// and its recovery status remain visible on the independent derived view.
func (o FlowOutput) RecoveredSource() bool {
	return o.field != nil && o.field.effective != nil && o.field.effective.source.selected
}
