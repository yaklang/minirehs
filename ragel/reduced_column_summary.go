package ragel

// ScanColumn subscribes a bounded reduction to the physical lane that
// already produces actions and language observations. There is no second
// source cursor. The result and actions share the column's borrowing
// lifetime. The subscriber is sealed before either value is published.
func (p *RegionReduction[T]) ScanColumn(c *ColumnSubscription, program *Program, languages *LanguagePlan, src []byte, initial ContextFlag, opts StreamOptions, lane *Scratch, variant uint64) (ContextFlag, FlowActions, T, error) {
	var zero T
	if p == nil || p.spec == nil || lane == nil || c == nil || variant&^p.spec.allowed != 0 || lane.reduction.active {
		return initial, FlowActions{}, zero, errRegionConfig
	}
	r := &lane.reduction
	r.begin(reductionKey{plan: p.spec, variant: variant}, len(src))
	defer func() { r.active = false; r.key = reductionKey{} }()
	next, delivered, err := c.Scan(program, languages, src, initial, opts, lane)
	if err != nil {
		return initial, FlowActions{}, zero, err
	}
	r.end()
	result, ok := r.state.(T)
	if !ok || !r.sealed || r.width != len(src) || r.key.plan != p.spec || r.key.variant != variant {
		return initial, FlowActions{}, zero, errRegionState
	}
	return next, delivered, result, nil
}
