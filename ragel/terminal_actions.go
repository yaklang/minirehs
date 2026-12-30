package ragel

// TerminalActionPlan subscribes fixed-width actions to a selected terminal.
// The existing terminal DFA decides viability. When a prefix goes dead
// there is no end-of-field search and no action result. A spelling map
// affects only the action lane, never the grammar or the source span.
type TerminalActionPlan struct {
	actions *FlowActionPlan
	table   [256]byte
}

func CompileTerminalActions(actions *FlowActionPlan, mapping map[byte]byte) (*TerminalActionPlan, error) {
	if actions == nil || actions.prog == nil || actions.parts != nil || actions.selection != nil || actions.views != 0 {
		return nil, errGrammarLifecycle
	}
	p := &TerminalActionPlan{actions: actions}
	for i := range p.table {
		p.table[i] = byte(i)
	}
	for a, b := range mapping {
		p.table[a] = b
	}
	return p, nil
}

type TerminalActionStats struct {
	Started, Symbols, Pruned, Committed, OverLimit int
}

// TerminalActions belongs to one reader at a time. Bind again after
// initializing a fresh projection. Output is valid up to the next Begin.
type TerminalActions struct {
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
	if p == nil {
		return errGrammarLifecycle
	}
	return p.stream.bindTerminal(&p.terminal, p.parts.Value.Plan, p.parts.Value.Role, plan, dst)
}

func (s *GrammarStream) bindTerminal(slot **TerminalActions, g *GrammarPlan, role Role, plan *TerminalActionPlan, dst *TerminalActions) error {
	if dst == nil || g == nil || g.selection == nil || g.selection.role != role || s.active || *slot != nil || s.stats.Fields != 0 || plan == nil || plan.actions == nil {
		return errGrammarLifecycle
	}
	if dst.reader == nil {
		dst.reader = new(flowActionReader)
	}
	dst.plan, dst.stats = plan, TerminalActionStats{}
	dst.forms = g.selection.forms
	dst.begin(false, 0)
	*slot = dst
	return nil
}

func (t *TerminalActions) begin(active bool, origin int) {
	t.active, t.started, t.ready = active, false, false
	t.start = origin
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
		t.reader.reset(t.plan.actions)
		t.started = true
		t.stats.Started++
	}
	if len(t.reader.raw) == t.plan.actions.max {
		t.active = false
		t.stats.OverLimit++
		return
	}
	t.reader.put(t.plan.table[b])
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
	t.reader.close(false, f.RawEnd-f.RawStart)
	t.ready, t.end = true, f.RawEnd
	t.stats.Committed++
}

func (t *TerminalActions) Output(start, end int) (FlowActions, bool) {
	if t == nil || !t.ready || t.start != start || t.end != end {
		return FlowActions{}, false
	}
	return FlowActions{t.reader}, true
}
func (t *TerminalActions) Stats() TerminalActionStats { return t.stats }
