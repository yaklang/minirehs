package ragel

// TerminalActionPlan subscribes fixed-width actions to a selected terminal.
// The existing terminal DFA decides viability. When a prefix goes dead
// there is no end-of-field search and no action result. A spelling map
// affects only the action lane, never the grammar or the source span.
type TerminalActionPlan struct {
	actions *FlowActionPlan
	width   int
	runs    bool
	table   [256]byte
}

func CompileTerminalActions(actions *FlowActionPlan, mapping map[byte]byte) (*TerminalActionPlan, error) {
	if actions == nil || actions.prog == nil || actions.parts != nil || actions.selection != nil || actions.views != 0 {
		return nil, errGrammarLifecycle
	}
	return terminalPlan(actions, actions.max, false, mapping), nil
}

// CompileTerminalRuns augments the selected spelling with exact equality
// to the preceding claimed operand. A nil action plan requests only this
// relation. The comparison and replacement of each byte happen together.
func CompileTerminalRuns(actions *FlowActionPlan, width int, mapping map[byte]byte) (*TerminalActionPlan, error) {
	if width <= 0 || width > 64 {
		return nil, errGrammarLifecycle
	}
	if actions == nil {
		return terminalPlan(nil, width, true, mapping), nil
	}
	p, err := CompileTerminalActions(actions, mapping)
	if err != nil || width > actions.max {
		return nil, errGrammarLifecycle
	}
	p.width, p.runs = width, true
	return p, nil
}

func terminalPlan(actions *FlowActionPlan, width int, runs bool, mapping map[byte]byte) *TerminalActionPlan {
	p := &TerminalActionPlan{actions: actions, width: width, runs: runs}
	for i := range p.table {
		p.table[i] = byte(i)
	}
	for a, b := range mapping {
		p.table[a] = b
	}
	return p
}

type TerminalActionStats struct {
	Started, Symbols, Pruned, Committed, OverLimit int
}

// TerminalActions belongs to one reader at a time. Bind again after
// initializing a fresh projection. Output is valid up to the next Begin.
type TerminalActions struct {
	recent                 [64]byte
	n, last, owner         int
	equal, claimed         bool
	plan                   *TerminalActionPlan
	reader                 *flowActionReader
	active, started, ready bool
	start, end             int
	forms                  uint64
	stats                  TerminalActionStats
}

func (r *FormReader) SubscribeTerminal(plan *TerminalActionPlan, dst *TerminalActions) error {
	if r == nil || r.active || r.done || r.pos != r.origin || r.components.operand != nil {
		return errGrammarLifecycle
	}
	c := &r.components
	return c.stream.bindTerminal(&c.terminal, c.stream.plan, c.valueRole, plan, dst)
}

func (p *FormProjection) SubscribeTerminal(plan *TerminalActionPlan, dst *TerminalActions) error {
	if p == nil || p.components.operand != nil {
		return errGrammarLifecycle
	}
	c := &p.components
	return c.stream.bindTerminal(&c.terminal, c.stream.plan, c.valueRole, plan, dst)
}

func (p *ListProjection) SubscribeTerminal(plan *TerminalActionPlan, dst *TerminalActions) error {
	if p == nil || p.column != nil {
		return errGrammarLifecycle
	}
	return p.stream.bindTerminal(&p.terminal, p.parts.Value.Plan, p.parts.Value.Role, plan, dst)
}

func (s *GrammarStream) bindTerminal(slot **TerminalActions, g *GrammarPlan, role Role, plan *TerminalActionPlan, dst *TerminalActions) error {
	if dst == nil || g == nil || g.selection == nil || g.selection.role != role || s.active || *slot != nil || s.stats.Fields != 0 || plan == nil || plan.width == 0 {
		return errGrammarLifecycle
	}
	if plan.actions != nil && dst.reader == nil {
		dst.reader = new(flowActionReader)
	}
	dst.plan, dst.stats = plan, TerminalActionStats{}
	dst.forms = g.selection.forms
	dst.claimed = false
	dst.begin(false, 0)
	*slot = dst
	return nil
}

func (t *TerminalActions) begin(active bool, origin int) {
	t.active, t.started, t.ready = active, false, false
	t.start = origin
	if active {
		t.n = 0
		t.equal = t.claimed
		t.claimed = false
	}
}

func (t *TerminalActions) step(b byte, live bool) {
	if !t.active {
		return
	}
	if !live {
		t.active = false
		t.stats.Pruned++
		return
	}
	if !t.started {
		if t.plan.actions != nil {
			t.reader.reset(t.plan.actions)
		}
		t.started = true
		t.stats.Started++
	}
	if t.n == t.plan.width {
		t.active = false
		t.stats.OverLimit++
		return
	}
	c := t.plan.table[b]
	if t.plan.runs {
		t.equal = t.equal && t.recent[t.n] == c
		t.recent[t.n] = c
	}
	if t.plan.actions != nil {
		t.reader.put(c)
	}
	t.n++
	t.stats.Symbols++
}

func (t *TerminalActions) close(f *FieldFacts) {
	if !t.active || !t.started {
		return
	}
	t.active = false
	if !f.Raw.HasTerminal || f.Raw.Terminal.Forms&t.forms == 0 {
		t.stats.Pruned++
		return
	}
	if t.plan.actions != nil {
		t.reader.close(false, f.RawEnd-f.RawStart)
	}
	t.equal = t.equal && t.n == t.last
	t.ready, t.end = true, f.RawEnd
	t.stats.Committed++
}

func (t *TerminalActions) Output(start, end int) (FlowActions, bool) {
	if t == nil || !t.ready || t.plan.actions == nil || t.start != start || t.end != end {
		return FlowActions{}, false
	}
	return FlowActions{t.reader}, true
}
func (t *TerminalActions) Stats() TerminalActionStats { return t.stats }

// Claim records a terminal occurrence. The second result is true exactly
// when this spelling is equal to that of the preceding consecutive claim.
// A missing claim, dead prefix, partial spelling or rebind breaks a run.
func (t *TerminalActions) Claim(ordinal, start, end int) (valid, same bool) {
	if t == nil || !t.ready || !t.plan.runs || t.claimed || t.start != start || t.end != end || t.n != end-start || ordinal < 0 {
		return false, false
	}
	same = t.equal && ordinal > 0 && t.owner == ordinal-1
	t.claimed, t.owner, t.last = true, ordinal, t.n
	return true, same
}
