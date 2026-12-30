package ragel

import "errors"

// FormOperandSpec subscribes actions to one physical value per pair.
// A one-to-one mapping is applied *after* delimiter recognition. It is
// independent of the key, the wire view and the component decoder.
type FormOperandSpec struct {
	Actions       *FlowActionPlan
	Kind          FlowKind
	Part          FlowPart
	Role          Role
	Substitutions map[byte]byte
}

type FormOperandPlan struct {
	exclusive bool
	route     flowRoute
	id        FlowIdentity
	trans     [256]byte
}

func CompileFormOperand(d FormOperandSpec) (*FormOperandPlan, error) {
	if d.Actions == nil || d.Actions.prog == nil || d.Role == 0 || d.Part >= flowParts {
		return nil, errors.New("ragel: incomplete operand declaration")
	}
	p := &FormOperandPlan{route: flowRoute{role: d.Role, actions: d.Actions}, id: FlowIdentity{Input: d.Kind, Part: d.Part}}
	for i := range p.trans {
		p.trans[i] = byte(i)
	}
	for b, out := range d.Substitutions {
		p.trans[b] = out
	}
	return p, nil
}

// UnlessJoined returns a plan whose actions are activated only for
// values not claimed by a joined spelling. The choice is made on the
// delimiter, before the first value symbol. Field ordinals, component
// grammar and quotas are independent of the chosen action stream.
func (p *FormOperandPlan) UnlessJoined() *FormOperandPlan {
	q := *p
	q.exclusive = true
	return &q
}

// FormOperandStats accounts for the mapped spelling only. A prefix
// inherited from the component cursor is not an additional traversal.
type FormOperandStats struct {
	FlowStats
	Shared, Transformed, Substitutions int
}

// FormOperand is message-local. Only a changed suffix needs distinct
// lexical state. Action dispatch is continuous across that boundary.
type FormOperand struct {
	fold                ActionFold
	plan                *FormOperandPlan
	field               flowField
	fork                *GrammarStream
	stats               FormOperandStats
	ordinal, limit      int
	open, ready, mapped bool
}

func (o *FormOperand) Stats() FormOperandStats { return o.stats }

// SubscribeOperand binds a compiled value route before the first pair.
// limit counts physical pairs, including missing or empty values.
func (c *FormCursor) SubscribeOperand(p *FormOperandPlan, o *FormOperand, limit int) error {
	if c == nil || c.pos != 0 || c.projection == nil {
		return errGrammarLifecycle
	}
	return c.projection.subscribeOperand(p, o, limit)
}
func (r *FormReader) SubscribeOperand(p *FormOperandPlan, o *FormOperand, limit int) error {
	if r == nil || r.active || r.done || r.pos != r.origin || r.components.stream.plan == nil {
		return errGrammarLifecycle
	}
	return r.components.subscribeOperand(p, o, limit)
}
func (c *formComponents) subscribeOperand(p *FormOperandPlan, o *FormOperand, limit int) error {
	if p == nil || p.route.actions == nil || o == nil || c.operand != nil || c.terminal != nil || limit <= 0 || c.stream.plan.surface == nil {
		return errGrammarLifecycle
	}
	o.plan, o.ordinal, o.limit, o.stats = p, 0, limit, FormOperandStats{}
	o.open, o.ready, o.mapped = false, false, false
	c.operand = o
	return nil
}

func (o *FormOperand) begin() {
	o.open, o.ready, o.mapped = false, false, false
	o.ordinal++
}
func (o *FormOperand) start(s *GrammarStream) {
	if o.ordinal > o.limit {
		return
	}
	id := o.plan.id
	id.Ordinal, id.Parent = o.ordinal-1, o.ordinal-1
	// Do not retain a pointer to the outer reader. A stack-owned cursor
	// may share this code path even when the feature is disabled.
	if o.fork == nil {
		o.fork = new(GrammarStream)
	}
	o.fork.Reset(s.plan, nil)
	o.fork.field.Derived.View = s.field.Derived.View
	o.field.open(o.fork, &o.plan.route, id)
	o.open = true
}
func (o *FormOperand) advance(s *GrammarStream, b byte) {
	x := o.plan.trans[b]
	f := &o.field
	if x != b {
		o.stats.Substitutions++
		if !o.mapped {
			// Inherit the finite prefix before either spelling advances. The
			// mapped branch owns no message references, decoder or observers.
			g := o.fork
			g.raw = s.raw
			g.field.FieldFacts = FieldFacts{RawStart: s.field.RawStart, RawEnd: s.field.RawEnd, Role: s.field.Role, Raw: s.field.Raw, Active: s.field.Active &^ grammarDecoders}
			f.alias = RawView
			o.mapped = true
		}
	}
	if f.actions.plan.selection != nil {
		src := s
		if o.mapped {
			src = o.fork
		}
		f.selection.submit(f, src, x)
	} else {
		f.actions.put(x)
	}
	if !o.mapped {
		o.stats.Shared++
		return
	}
	g := o.fork
	at := g.field.RawEnd
	g.field.RawEnd++
	g.raw.consume(g, &g.field.Raw, x, at, at+1)
	o.stats.Transformed++
}
func (o *FormOperand) close(source *FieldFacts) {
	if o.mapped {
		g := o.fork
		g.raw.finish(g, &g.field.Raw, g.field.RawEnd)
		g.field.Status = g.field.Raw.Status | g.field.Raw.Delivery
	} else {
		o.fork.field.FieldFacts = *source
	}
	o.field.deliver(nil, &o.stats.FlowStats, o.fold)
	o.ready, o.open = true, false
}

// Output borrows committed facts until the next pair begins. A bare
// name cannot supply the last value. An explicitly empty value can.
func (o *FormOperand) Output() (FlowOutput, bool) {
	if o == nil || !o.ready {
		return FlowOutput{}, false
	}
	return FlowOutput{field: &o.field}, true
}

// BindFold registers the per-reader reducer before feeding the first pair.
// Bind nil to clear a prior subscriber. The plan stores no mutable state.
func (r *FormOperand) BindFold(f ActionFold) { r.fold = f }
