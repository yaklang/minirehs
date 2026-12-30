package ragel

import "errors"

// TokenColumnSpec attaches a lexical surface and a single action subscription
// to the physical spelling selected by an enclosing production. The alternate
// role is optional and uses exactly the same source and grammar.
type TokenColumnSpec struct {
	Grammar         *GrammarPlan
	Actions         *FlowActionPlan
	Role, Alternate Role
	Kind            FlowKind
	Part            FlowPart
}

type TokenColumnPlan struct {
	grammar *GrammarPlan
	route   [2]flowRoute
	id      FlowIdentity
}

func CompileTokenColumn(s TokenColumnSpec) (*TokenColumnPlan, error) {
	if s.Grammar == nil || s.Grammar.surface == nil || s.Grammar.exports != 0 || s.Actions == nil || s.Actions.prog == nil || s.Role == 0 || s.Part >= flowParts {
		return nil, errors.New("ragel: invalid token column")
	}
	if s.Alternate == 0 {
		s.Alternate = s.Role
	}
	var route flowRoute
	// With an attached listener the grammar reads the terminal from
	// that listener. Adopt the compiled tuple rather than disabling it
	// or installing another classifier on the same source.
	if s.Grammar.terminal != nil {
		route = *s.Grammar.terminal
	}
	route.actions, route.role = s.Actions, s.Role
	other := route
	other.role = s.Alternate
	return &TokenColumnPlan{grammar: s.Grammar, id: FlowIdentity{Input: s.Kind, Part: s.Part}, route: [2]flowRoute{route, other}}, nil
}

// TokenColumn is a reader-owned subscription. The preview is only for
// productions whose role cannot be known before their closing delimiter.
// A long ambiguous token starts a tentative lane when the preview fills.
// No caller can offer the spelling again at commit.
type TokenColumn struct {
	// Keep the self-referential listeners in a stable, reusable allocation.
	// The enclosing parser and its borrowed input remain stack-eligible.
	*tokenAccumulator
}
type tokenAccumulator struct {
	plan         *TokenColumnPlan
	fold         ActionFold
	stream       GrammarStream
	field        flowField
	stats        FlowStats
	preview      [64]byte
	at, route, n int
	open, ready  bool
}

func (c *TokenColumn) reset(p *TokenColumnPlan, fold ActionFold) {
	if c.tokenAccumulator == nil {
		c.tokenAccumulator = new(tokenAccumulator)
	}
	c.plan, c.fold, c.stats = p, fold, FlowStats{}
	c.stream.Reset(p.grammar, nil)
	c.stream.listeners = &c.field
	c.open, c.ready, c.n = false, false, 0
}

// SubscribeKeys binds the same ordered key policy to both accepted roles.
// It needs only a hard upper bound, not a length prepass.
func (c *TokenColumn) SubscribeKeys(p *GramStridePlan, limit int, dst *GramSequence) error {
	if c == nil || c.tokenAccumulator == nil || c.plan == nil || c.open || c.n != 0 {
		return errGrammarLifecycle
	}
	if err := c.stream.SubscribeOrdered(c.plan.route[0].role, p, limit, dst); err != nil {
		return err
	}
	dst.secondary = c.plan.route[1].role
	return nil
}

func (c *tokenAccumulator) begin(at, route int, tentative bool) {
	c.at, c.route, c.n = at, route, 0
	c.ready, c.open = false, false
	if !tentative {
		c.activate()
	}
}

func (c *tokenAccumulator) activate() {
	route := &c.plan.route[c.route]
	id := c.plan.id
	id.Ordinal, id.Parent = c.stats.Fields, c.stats.Fields
	_ = c.stream.Begin(route.role, c.at)
	c.field.open(&c.stream, route, id)
	for _, b := range c.preview[:c.n] {
		c.stream.acceptByte(b)
	}
	c.n = 0
	c.open = true
}
func (c *tokenAccumulator) put(b byte) {
	if !c.open {
		if c.n < len(c.preview) {
			c.preview[c.n] = b
			c.n++
			return
		}
		c.activate()
	}
	c.stream.acceptByte(b)
}

func (c *tokenAccumulator) close(keep bool) {
	if !c.open && keep {
		c.activate()
	}
	c.n, c.ready = 0, false
	if !c.open {
		return
	}
	c.open = false
	if _, err := c.stream.End(); err != nil || !keep {
		return
	}
	c.field.deliver(nil, &c.stats, c.fold)
	c.ready = true
}

// Output is borrowed until the reader advances. Rejected and incomplete
// tokens cannot reveal an earlier value.
func (c *TokenColumn) Output() (FlowOutput, bool) {
	if c == nil || c.tokenAccumulator == nil || !c.ready {
		return FlowOutput{}, false
	}
	return FlowOutput{field: &c.field}, true
}
func (c *TokenColumn) Stats() FlowStats {
	if c == nil || c.tokenAccumulator == nil {
		return FlowStats{}
	}
	return c.stats
}
