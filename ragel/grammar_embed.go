package ragel

import "fmt"

// FieldProgram binds a closed child program to a framing role. Roles travel
// with observations. Message budgets remain shared across all subscriptions.
type FieldProgram struct {
	Role Role
	Plan *GrammarPlan
	// Validate optionally requires a full raw match before a field is committed.
	Validate *ASCIIClassifier
	// IsolateSyntax confines mismatched local expression delimiters to
	// the spelling they belong to. The enclosing production still
	// inherits decoding errors, framing failures and budget overruns.
	IsolateSyntax bool
}

// WithView specializes all fields in a text program for a single decoder.
// The lexicon, island tables and production graph are shared, never rebuilt.
func (p *GrammarPlan) WithView(view GrammarView) (*GrammarPlan, error) {
	if p == nil || view > JSONView {
		return nil, fmt.Errorf("ragel: invalid child view")
	}
	if len(p.start.roles) > 0 || len(p.triggers) > 0 || p.start.other&grammarDecoders != 0 {
		return nil, fmt.Errorf("ragel: view specialization requires a fixed activation")
	}
	if view == RawView {
		return p, nil
	}
	child := *p
	proj := [...]Projection{0, ProjectPercent, ProjectForm, ProjectJSON}[view]
	child.start.other |= proj
	for i := range child.start.fast {
		child.start.fast[i] |= proj
	}
	return &child, nil
}

func (p *MachinePlan) bind(programs []FieldProgram) error {
	for _, f := range programs {
		if f.Role == 0 || f.Plan == nil || f.Plan.exports != 0 {
			return fmt.Errorf("ragel: invalid child program for role %d", f.Role)
		}
		for _, op := range f.Plan.nodes {
			if op.op == condPrior || op.op == condMedia {
				return fmt.Errorf("ragel: child program requires a local input")
			}
		}
		if int(f.Role) >= len(p.bindings) {
			p.bindings = append(p.bindings, make([]*GrammarPlan, int(f.Role)+1-len(p.bindings))...)
		}
		if p.bindings[f.Role] != nil {
			return fmt.Errorf("ragel: repeated binding for role %d", f.Role)
		}
		p.bindings[f.Role] = f.Plan
		if f.IsolateSyntax {
			if f.Plan.start.other&grammarDecoders == 0 || f.Validate != nil {
				return fmt.Errorf("ragel: need a decoded child without a raw validator")
			}
			if int(f.Role) >= len(p.isolated) {
				p.isolated = append(p.isolated, make([]bool, int(f.Role)+1-len(p.isolated))...)
			}
			p.isolated[f.Role] = true
		}
		if f.Validate != nil {
			if len(f.Validate.next) < 2 {
				return fmt.Errorf("ragel: invalid child validator")
			}
			if int(f.Role) >= len(p.guards) {
				p.guards = append(p.guards, make([]*ASCIIClassifier, int(f.Role)+1-len(p.guards))...)
			}
			p.guards[f.Role] = f.Validate
		}
	}
	return nil
}

func (p *MachinePlan) program(role Role) *GrammarPlan {
	if int(role) < len(p.bindings) && p.bindings[role] != nil {
		return p.bindings[role]
	}
	return p.fields
}
func (c *MachineCursor) begin(role Role) { c.beginAt(role, c.pos) }
func (c *MachineCursor) beginAt(role Role, start int) {
	p := c.plan.program(role)
	c.stream.plan = p
	_ = c.stream.Begin(role, start)
	if int(role) < len(c.plan.guards) {
		c.stream.guard = c.plan.guards[role]
	}
	if c.flow != nil {
		c.flow.open(&c.stream, role, start)
		c.flow.field.id.Scope = c.nesting.scope()
	}
}

func (c *MachineCursor) beginFraming(role Role) {
	s := &c.stream
	s.plan = c.plan.fields
	s.beginFraming(role, c.pos)
	if c.flow != nil {
		c.flow.open(s, role, c.pos)
		c.flow.field.id.Scope = c.nesting.scope()
	}
}

// Observe subscribes to typed grammar events before the first byte. Setting
// an observer never changes the selected programs or starts another scan.
func (c *MachineCursor) Observe(observer func(GrammarEvent)) error {
	if c.plan == nil || c.running || c.pos != c.base || c.done {
		return errGrammarLifecycle
	}
	c.stream.observe = observer
	return nil
}
