package ragel

import "errors"

// FormJoinSpec declares an independent assignment spelling. Its grammar and
// actions see the original separator and an optional one-to-one byte map.
// The committed key and value remain independent, even when a join is active.
type FormJoinSpec struct {
	Grammar             *GrammarPlan
	Actions             *FlowActionPlan
	Role                Role
	Part                FlowPart
	Kind                FlowKind
	OnExact, OnContains bool
	Substitutions       map[byte]byte
}

type FormJoinPlan struct {
	grammar         *GrammarPlan
	route           flowRoute
	id              FlowIdentity
	exact, contains bool
	trans           [256]byte
}

func CompileFormJoin(s FormJoinSpec) (*FormJoinPlan, error) {
	if s.Grammar == nil || s.Actions == nil || s.Actions.prog == nil || s.Role == 0 || s.Part >= flowParts || !s.OnExact && !s.OnContains {
		return nil, errors.New("ragel: incomplete joined projection")
	}
	p := &FormJoinPlan{grammar: s.Grammar, route: flowRoute{role: s.Role, actions: s.Actions}, id: FlowIdentity{Input: s.Kind, Part: s.Part}, exact: s.OnExact, contains: s.OnContains}
	for i := range p.trans {
		p.trans[i] = byte(i)
	}
	for k, v := range s.Substitutions {
		p.trans[k] = v
	}
	return p, nil
}

// FormJoin is owned by a single message reader. Short names can be rejected
// without starting an action lane. Longer ones start a bounded candidate
// before the prefix fills. No caller ever needs to supply that name again.
type FormJoin struct {
	fold                   ActionFold
	plan                   *FormJoinPlan
	field                  flowField
	stream                 GrammarStream
	stats                  FlowStats
	prefix                 [64]byte
	size, start, ordinal   int
	started, chosen, ready bool
}

// Join activates a subscription before the first assignment.
func (c *FormCursor) Join(p *FormJoinPlan, w *FormJoin) error {
	if c == nil || c.pos != 0 || c.projection == nil {
		return errGrammarLifecycle
	}
	return c.projection.join(p, w)
}

func (r *FormReader) Join(p *FormJoinPlan, w *FormJoin) error {
	if r == nil || r.active || r.done || r.pos != r.origin || r.components.stream.plan == nil {
		return errGrammarLifecycle
	}
	return r.components.join(p, w)
}

func (c *formComponents) join(p *FormJoinPlan, w *FormJoin) error {
	if w == nil || p == nil || p.grammar == nil || c.joined != nil {
		return errGrammarLifecycle
	}
	w.plan, w.ordinal, w.stats = p, 0, FlowStats{}
	w.ready, w.started, w.chosen = false, false, false
	c.joined = w
	return nil
}

// Output borrows the joined field until the next assignment begins.
func (w *FormJoin) Output() (FlowOutput, bool) {
	if w == nil || !w.ready {
		return FlowOutput{}, false
	}
	return FlowOutput{field: &w.field}, true
}
func (w *FormJoin) Stats() FlowStats { return w.stats }

func (w *FormJoin) begin(at int) {
	w.size, w.start = 0, at
	w.ready, w.started, w.chosen = false, false, false
	w.ordinal++
}
func (w *FormJoin) open() {
	p := w.plan
	w.stream.Reset(p.grammar, nil)
	w.stream.listeners = &w.field
	_ = w.stream.Begin(p.route.role, w.start)
	id := p.id
	id.Ordinal, id.Parent = w.ordinal-1, w.ordinal-1
	w.field.open(&w.stream, &p.route, id)
	for _, b := range w.prefix[:w.size] {
		w.stream.acceptByte(b)
	}
	w.started = true
}

func (w *FormJoin) name(b byte) {
	b = w.plan.trans[b]
	if !w.started {
		if w.size < len(w.prefix) {
			w.prefix[w.size] = b
			w.size++
			return
		}
		w.open()
	}
	w.stream.acceptByte(b)
}

func (w *FormJoin) separator(n NameFacts, b byte) {
	p := w.plan
	w.choose(p.exact && n.Exact || p.contains && n.Contains, b)
}
func (w *FormJoin) choose(selected bool, b byte) {
	p := w.plan
	w.chosen = selected
	if !w.chosen {
		return
	}
	if !w.started {
		w.open()
	}
	w.stream.acceptByte(p.trans[b])
}

func (w *FormJoin) finish() {
	if !w.chosen {
		return
	}
	_, err := w.stream.End()
	if err != nil {
		return
	}
	w.field.deliver(nil, &w.stats, w.fold)
	w.ready = true
}

// BindFold registers the per-reader reducer before feeding the first pair.
// Bind nil to clear a prior subscriber. The plan stores no mutable state.
func (r *FormJoin) BindFold(f ActionFold) { r.fold = f }
