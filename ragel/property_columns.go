package ragel

import "errors"

// PropertySelection declares structural outputs, independent of framing
// controls. Prefix chooses the last accepting prefix, Form the complete
// spelling. Their origin is the first non-padding byte of the value.
type PropertySelection struct {
	Role         Role
	Split        byte
	Reference    *ReferencePlan
	Prefix, Form *ASCIIClassifier
}

// PropertyColumnPlan resolves role dispatch at compile time. The field
// identity comes from this particular direction of the declaration.
type PropertyColumnPlan struct {
	owner   *PropertyProgram
	actions []PropertySelection
}

func (p *PropertyProgram) CompilePropertyColumns(selection ...PropertySelection) (*PropertyColumnPlan, error) {
	if p == nil || len(selection) == 0 {
		return nil, errors.New("ragel: empty property selection")
	}
	plan := &PropertyColumnPlan{owner: p, actions: make([]PropertySelection, len(p.actions))}
	for _, a := range selection {
		if a.Role == 0 ||
			a.Reference == nil && a.Prefix == nil && a.Form == nil ||
			a.Reference != nil && a.Reference.scheme == nil ||
			a.Prefix != nil && len(a.Prefix.next) < 2 || a.Form != nil && len(a.Form.next) < 2 {
			return nil, errors.New("ragel: invalid property selection")
		}
		found := false
		for i, f := range p.plan.fields {
			if f.Role != a.Role {
				continue
			}
			if p.actions[i].List || plan.actions[i].Role != 0 {
				return nil, errors.New("ragel: repeated property selection")
			}
			found = true
			plan.actions[i] = a
		}
		if !found {
			return nil, errors.New("ragel: unknown property selection")
		}
	}
	return plan, nil
}

// PropertyResult contains coordinates in the message (stream reader uses
// its declared base). The reference uses value-relative offsets. The
// observation is borrowed only until the next line starts.
type PropertyResult struct {
	Role              Role
	Start, End        int
	Status            GrammarStatus
	Prefix, Forms     uint64
	Last, BeforeQuery byte
	Reference         Observation[ReferenceFacts]
}

type propertyColumnState struct {
	ref          ReferenceReader
	n            int
	prefix       uint64
	head, form   uint16
	last, before byte
	query        bool
}

// PropertyColumns is per-message state. A whitespace gap speculatively
// extends the same parsers. At the terminator only the last committed
// non-padding boundary is retained, even across arbitrary chunk splits.
type PropertyColumns struct {
	tokens           *PropertyTokens
	plan             *PropertyColumnPlan
	action           *PropertySelection
	live, checkpoint propertyColumnState
	gap, ready       bool
	result           PropertyResult
}

func (c *PropertyColumns) Reset(plan *PropertyColumnPlan) {
	c.plan = plan
	c.tokens = nil
	c.clear()
}

func (c *PropertyColumns) clear() {
	if t := c.tokens; t != nil {
		t.clearMember()
	}
	c.action = nil
	c.ready = false
	c.gap = false
}

func (c *PropertyColumns) begin(p *PropertyProgram, id uint16) bool {
	if c.plan == nil || c.plan.owner != p || int(id) >= len(c.plan.actions) {
		return false
	}
	if t := c.tokens; t != nil {
		t.startMember(id)
	}
	a := &c.plan.actions[id]
	if a.Role == 0 {
		return false
	}
	c.action = a
	s := &c.live
	s.n, s.last, s.before, s.query = 0, 0, 0, false
	s.prefix, s.head, s.form = 0, 0, 0
	if a.Prefix != nil {
		s.head = 1
		s.prefix = a.Prefix.output[1]
	}
	if a.Form != nil {
		s.form = 1
	}
	if a.Reference != nil {
		s.ref = a.Reference.Start()
	}
	return true
}

func (c *PropertyColumns) step(b byte) {
	s := &c.live
	if c.plan.owner.plan.trim[b] {
		if s.n == 0 {
			return
		}
		if !c.gap {
			c.checkpoint = *s
			c.gap = true
		}
	} else {
		c.gap = false
	}
	a := c.action
	if s.head != 0 {
		s.head = a.Prefix.next[s.head][b]
		if v := a.Prefix.output[s.head]; v != 0 {
			s.prefix = v
		}
	}
	if s.form != 0 {
		s.form = a.Form.next[s.form][b]
	}
	if a.Reference != nil {
		s.ref.advance(b)
		if !s.query && a.Split != 0 && b == a.Split {
			s.before = s.last
			s.query = true
		}
	}
	s.last = b
	s.n++
}

func (c *PropertyColumns) finish(start, end int, status GrammarStatus) {
	s := &c.live
	if c.gap {
		s = &c.checkpoint
	}
	if end-start != s.n {
		status |= Invalid | Partial
	}
	r := PropertyResult{Role: c.action.Role, Start: start, End: end, Status: status, Last: s.last, BeforeQuery: s.before, Prefix: s.prefix}
	if c.action.Form != nil {
		r.Forms = c.action.Form.output[s.form]
	}
	if c.action.Reference != nil {
		s.ref.Feed(nil, true)

	}
	c.result, c.ready = r, true
}

func (c *PropertyColumns) Result() (PropertyResult, bool) {
	if !c.ready {
		return PropertyResult{}, false
	}
	r := c.result
	if c.action.Reference != nil {
		if c.gap {
			r.Reference = Observation[ReferenceFacts]{&c.checkpoint.ref.f}
		} else {
			r.Reference = Observation[ReferenceFacts]{&c.live.ref.f}
		}
	}
	return r, true
}

func (c *PropertyColumns) Bind(p *PropertyProgram) error {
	if c == nil || c.plan == nil || c.plan.owner != p {
		return errGrammarLifecycle
	}
	c.clear()
	return nil
}
