package ragel

// ProjectionState distinguishes an unrequested reducer, a dormant one,
// an active miss, a successful reduction and an incomplete observation.
type ProjectionState uint8

const (
	Unsubscribed ProjectionState = iota
	Dormant
	NoMatch
	Committed
	Uncertain
)

// ExpressionFacts describes reductions, independent of the action a
// subscriber might take. Last is the last completed reduction only.
type ExpressionFacts struct {
	// Status belongs to this optional production only. A malformed expression
	// does not invalidate a separately proven lexical or framing property.
	Status                                        GrammarStatus
	Last                                          Constant
	Numbers, MaxWidth, Constants, Operators       int
	Activations, Reductions, Assignments, Members int
	True, False, Unknown                          int
	MaxDepth                                      int
	Gaps                                          GapFlags
	State                                         ProjectionState
}

// OutputMode controls materialization only. The reducers and their budgets
// are identical in all three modes. Tree storage belongs to the caller.
type OutputMode uint8

const (
	SummaryOutput OutputMode = iota
	EvidenceOutput
	TreeOutput
)

// SetTree binds a bounded arena before the first field. Node indexes
// are one-based. Copies retained beyond the next Reset belong to the caller.
func (s *GrammarStream) SetTree(storage []GrammarEvent) error {
	if s.active || s.plan == nil || s.stats.Fields != 0 || len(storage) == 0 {
		return errGrammarLifecycle
	}
	s.tree = storage[:len(storage):len(storage)]
	return nil
}
func (s *GrammarStream) Nodes() []GrammarEvent {
	n := min(s.stats.Events, len(s.tree))
	return s.tree[:n:n]
}
func (s *GrammarStream) Output() OutputMode {
	if s.tree != nil {
		return TreeOutput
	}
	if s.observe != nil {
		return EvidenceOutput
	}
	return SummaryOutput
}
func (s *GrammarStream) emitting() bool { return s.tree != nil || s.observe != nil }

// Events never carry a reference to the original spelling or to a mutable
// scanner. A field ordinal is local to the stream's current message.
func (s *GrammarStream) emit(v *ViewFacts, e GrammarEvent) int {
	if !s.emitting() {
		return 0
	}
	if s.stats.Events >= s.plan.limits.Events || s.tree != nil && s.stats.Events >= len(s.tree) {
		s.stats.Dropped++
		v.Delivery |= Overflow
		if s.tree != nil {
			// In tree mode a missing child prevents a complete tree.
			v.Status |= Overflow
		}
		return 0
	}
	e.Role = s.field.Role
	e.Field = s.stats.Fields
	e.View = v.View
	if s.joined {
		e.Also = s.field.Derived.View
	}
	s.stats.Events++
	e.Node = s.stats.Events
	if s.tree != nil {
		s.tree[e.Node-1] = e
	}
	if s.observe != nil {
		s.observe(e)
	}
	return e.Node
}
