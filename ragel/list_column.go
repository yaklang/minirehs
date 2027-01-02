package ragel

import "errors"

// ListColumnSpec selects the original pair (including the separator) for
// a matched name and the original value otherwise. Both consume physical
// symbols before any view-specific decoding. Bare names produce no row.
type ListColumnSpec struct {
	Kind    FlowKind
	Part    FlowPart
	Role    Role
	Actions *FlowActionPlan
	Pair    *GrammarPlan
}

type ListColumnPlan struct {
	pair  *FormJoinPlan
	value *FormOperandPlan
}

func CompileListColumn(s ListColumnSpec) (*ListColumnPlan, error) {
	if s.Pair == nil || s.Pair.surface == nil || s.Pair.exports != 0 {
		return nil, errors.New("ragel: invalid pair spelling")
	}
	pair, err := CompileFormJoin(FormJoinSpec{Grammar: s.Pair, Kind: s.Kind, Part: s.Part, Role: s.Role, Actions: s.Actions, OnExact: true, OnContains: true})
	if err != nil {
		return nil, err
	}
	value, err := CompileFormOperand(FormOperandSpec{Kind: s.Kind, Part: s.Part, Role: s.Role, Actions: s.Actions})
	if err != nil {
		return nil, err
	}
	return &ListColumnPlan{pair: pair, value: value}, nil
}

// One reusable fold consumes the chosen spelling. It cannot examine or
// retain any prior name, value or list. The pair candidate has the same
// fixed prefix frontier as a joined form column.
type ListColumn struct {
	pair     *FormJoin
	value    *FormOperand
	assigned bool
}

func (p *ListProjection) SubscribeColumn(plan *ListColumnPlan, dst *ListColumn, pair *FormJoin, value *FormOperand, fold ActionFold) error {
	if p == nil || dst == nil || pair == nil || value == nil || plan == nil || plan.pair == nil || plan.value == nil ||
		p.column != nil || p.terminal != nil || p.parts.Value.Plan == nil || p.parts.Value.Plan.surface == nil || p.stream.active || p.stream.stats.Fields != 0 {
		return errGrammarLifecycle
	}
	pair.plan, pair.ordinal, pair.stats = plan.pair, 0, FlowStats{}
	pair.ready, pair.started, pair.chosen = false, false, false
	value.plan, value.ordinal, value.limit, value.stats = plan.value, 0, int(^uint(0)>>1), FormOperandStats{}
	value.open, value.ready, value.mapped = false, false, false
	pair.BindFold(fold)
	value.BindFold(fold)
	*dst = ListColumn{pair: pair, value: value}
	p.column = dst
	return nil
}

func (c *ListColumn) start(pos int) {
	c.assigned = false
	c.pair.begin(pos)
	c.value.begin()
}

func (c *ListColumn) assign(s *GrammarStream, b byte, match bool) {
	c.assigned = true
	if match {
		c.pair.choose(true, b)
	} else {
		c.value.start(s)
	}
}

func (c *ListColumn) advance(s *GrammarStream, b byte) {
	if !c.assigned {
		c.pair.name(b)
		return
	}
	if c.pair.chosen {
		c.pair.stream.acceptByte(b)
		return
	}
	c.value.advance(s, b)
}

func (c *ListColumn) finish(f *FieldFacts) {
	if c.pair.chosen {
		c.pair.finish()
		return
	}
	if f.Raw.Bytes != 0 {
		c.value.close(f)
	}
}

// Output borrows the selected input only until the next member starts.
// An empty value still commits its field identity through Fields.
func (c *ListColumn) Output() (FlowOutput, bool) {
	if c == nil || !c.assigned {
		return FlowOutput{}, false
	}
	if c.pair.chosen {
		return c.pair.Output()
	}
	return c.value.Output()
}
