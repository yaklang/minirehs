package ragel

// Effects reads the action table on the lane that produced this delivery.
// A partitioned delivery does not carry a complete parent action set.
func (a FlowActions) Effects(p *EffectPlan) EffectOutput {
	if a.Status() != 0 || a.state.partitioned {
		return EffectOutput{}
	}
	return p.Project(a.state.lane)
}
