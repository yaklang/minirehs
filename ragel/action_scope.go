package ragel

// UnfencedFlag reports an action witnessed outside a fence. The second
// result distinguishes a missing track or declaration from a false flag.
func (a FlowActions) UnfencedFlag(t TrackKind, name string) (bool, bool) {
	x := a.Results()
	if !x.Available(t) {
		return false, false
	}
	id, ok := a.state.owner.actionNames.flags[name]
	if !ok || id < 0 {
		return false, false
	}
	return x.Unfenced(t, FlagID(id)), true
}

// UnfencedSpan returns the half-open interval in the selected track.
// A known chain with no qualifying span returns (-1,-1,true).
func (a FlowActions) UnfencedSpan(t TrackKind, name string) (int32, int32, bool) {
	x := a.Results()
	if !x.Available(t) {
		return -1, -1, false
	}
	id, ok := a.state.owner.actionNames.chains[name]
	if !ok || id < 0 {
		return -1, -1, false
	}
	lo, hi := x.UnfencedSpan(t, ChainID(id))
	return lo, hi, true
}
