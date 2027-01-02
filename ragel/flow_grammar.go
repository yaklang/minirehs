package ragel

import "errors"

// Overlay a flow subscription at compilation. Only the dispatch table is
// specialized: the state machine, word tables and immutable child plans
// are shared. In particular a subscriber cannot change the source machine
// seen by concurrent consumers.
func (p *FlowPlan) bindGrammar(base *MachinePlan, ports []FlowPort) (*MachinePlan, error) {
	g := p.grammar
	if g == nil || g.terminal == nil && g.media == nil && g.surface == nil && g.expr == nil && g.islands == nil && g.lex.ids == 0 && len(g.rules) == 0 && len(g.triggers) == 0 && g.start.other == 0 && len(g.start.roles) == 0 {
		return base, nil
	}
	plan := *base
	plan.bindings = append([]*GrammarPlan(nil), base.bindings...)
	if base.fields.lex.ids == 0 && base.fields.surface == nil && base.fields.terminal == nil && len(base.fields.rules) == 0 && len(base.fields.triggers) == 0 && base.fields.start.other == 0 && len(base.fields.start.roles) == 0 {
		plan.fields = g
		return &plan, nil
	}
	// A framing lexicon owns its IDs and must remain active on a subscribed
	// column. Do not shadow it with a second uncoordinated ID space.
	if g.lex.ids != 0 {
		return nil, errors.New("ragel: declare a shared field vocabulary for a framed subscription")
	}
	for _, port := range ports {
		if int(port.Part) >= len(p.fields) {
			return nil, errors.New("ragel: invalid flow part")
		}
		b := p.fields[port.Part]
		if g.start.forRole(port.Role) == 0 && len(g.triggers) == 0 && len(g.rules) == 0 && (b.forms == nil || g.terminal == nil || b.forms != g.terminal.forms) {
			continue
		}
		if int(port.Role) < len(base.bindings) && base.bindings[port.Role] != nil {
			continue
		}
		program := *g
		program.lex, program.framing = base.fields.lex, base.fields.framing
		if int(port.Role) >= len(plan.bindings) {
			plan.bindings = append(plan.bindings, make([]*GrammarPlan, int(port.Role)+1-len(plan.bindings))...)
		}
		plan.bindings[port.Role] = &program
	}
	return &plan, nil
}
