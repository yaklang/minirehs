package ragel

import "errors"

// HeaderSelection declares structural outputs, independent of framing
// controls. Prefix chooses the last accepting prefix, Form the complete
// spelling. Their origin is the first non-padding byte of the value.
type HeaderSelection struct {
	Role         Role
	Reference    *ReferencePlan
	Prefix, Form *ASCIIClassifier
}

// HeaderColumnPlan resolves role dispatch at compile time. The field
// identity comes from this particular direction of the HTTP schema.
type HeaderColumnPlan struct {
	owner   *HTTPPlan
	actions []HeaderSelection
}

func (p *HTTPPlan) CompileHeaderColumns(selection ...HeaderSelection) (*HeaderColumnPlan, error) {
	if p == nil || len(selection) == 0 {
		return nil, errors.New("ragel: empty header selection")
	}
	plan := &HeaderColumnPlan{owner: p, actions: make([]HeaderSelection, len(p.actions))}
	for _, a := range selection {
		if a.Role == 0 || a.Role == p.cookie ||
			a.Reference == nil && a.Prefix == nil && a.Form == nil ||
			a.Reference != nil && a.Reference.scheme == nil ||
			a.Prefix != nil && len(a.Prefix.next) < 2 || a.Form != nil && len(a.Form.next) < 2 {
			return nil, errors.New("ragel: invalid header selection")
		}
		found := false
		for i, f := range p.headers.fields {
			if f.Role != a.Role {
				continue
			}
			if plan.actions[i].Role != 0 {
				return nil, errors.New("ragel: repeated header selection")
			}
			found = true
			plan.actions[i] = a
		}
		if !found {
			return nil, errors.New("ragel: unknown header selection")
		}
	}
	return plan, nil
}

// HeaderResult contains coordinates in the message (stream reader uses
// its declared base). The reference uses value-relative offsets. The
// observation is borrowed only until the next line starts.
type HeaderResult struct {
	Role              Role
	Start, End        int
	Status            GrammarStatus
	Prefix, Forms     uint64
	Last, BeforeQuery byte
	Reference         Observation[ReferenceFacts]
}

type headerColumnState struct {
	ref          ReferenceReader
	n            int
	prefix       uint64
	head, form   uint16
	last, before byte
	query        bool
}

// HeaderColumns is per-message state. A whitespace gap speculatively
// extends the same parsers. At the terminator only the last committed
// non-padding boundary is retained, even across arbitrary chunk splits.
type HeaderColumns struct {
	plan             *HeaderColumnPlan
	action           *HeaderSelection
	live, checkpoint headerColumnState
	gap, ready       bool
	result           HeaderResult
}

func (c *HeaderColumns) Reset(plan *HeaderColumnPlan) {
	c.plan = plan
	c.clear()
}

func (c *HeaderColumns) clear() {
	c.action = nil
	c.ready = false
	c.gap = false
}

func (c *HeaderColumns) begin(p *HTTPPlan, id uint16) bool {
	if c.plan == nil || c.plan.owner != p || int(id) >= len(c.plan.actions) {
		return false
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

func (c *HeaderColumns) step(b byte) {
	s := &c.live
	if cookieSpace(b) {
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
		if !s.query && b == '?' {
			s.before = s.last
			s.query = true
		}
	}
	s.last = b
	s.n++
}

func (c *HeaderColumns) finish(start, end int, status GrammarStatus) {
	s := &c.live
	if c.gap {
		s = &c.checkpoint
	}
	if end-start != s.n {
		status |= Invalid | Partial
	}
	r := HeaderResult{Role: c.action.Role, Start: start, End: end, Status: status, Last: s.last, BeforeQuery: s.before, Prefix: s.prefix}
	if c.action.Form != nil {
		r.Forms = c.action.Form.output[s.form]
	}
	if c.action.Reference != nil {
		s.ref.Feed(nil, true)

	}
	c.result, c.ready = r, true
}

func (c *HeaderColumns) Result() (HeaderResult, bool) {
	if !c.ready {
		return HeaderResult{}, false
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

// UseColumns subscribes the current message before its next header.
// SplitStart or SplitStartPath starts a new message without a subscription.
func (h *HTTPHead) UseColumns(c *HeaderColumns) error {
	if h.plan == nil || h.columns != nil || c == nil || c.plan == nil || c.plan.owner != h.plan {
		return errGrammarLifecycle
	}
	c.clear()
	h.columns = c
	return nil
}

func (c *HeaderColumns) commitLine(base int, out *HeaderLine, terminated bool) {
	var st GrammarStatus
	if !out.Valid || out.HasNUL {
		st |= Invalid | Recovered
	}
	if !terminated {
		st |= Partial
	}
	c.finish(base+out.ValueStart, base+out.ValueEnd, st)
}

// UseColumns must be called after Reset and before accepting input.
// A Reset unbinds the subscription.
func (r *HTTPHeaderReader) UseColumns(c *HeaderColumns) error {
	if r.plan == nil || r.line.done || r.line.pos != r.line.field.Start || r.columns != nil ||
		c == nil || c.plan == nil || c.plan.owner != r.plan {
		return errGrammarLifecycle
	}
	c.clear()
	r.columns = c
	return nil
}
