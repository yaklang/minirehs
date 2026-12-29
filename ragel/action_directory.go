package ragel

// Keep symbolic declarations attached to the compiled program. Independent
// namespaces can reuse a label. Anonymous, reserved and ambiguous names
// never silently select slot zero. Production projections can use IDs.
type actionDirectory struct {
	flags, slots, regs, chains map[string]int
}

func indexActions(b *Builder, chains []string) actionDirectory {
	index := func(names []string) map[string]int {
		var dst map[string]int
		for i, n := range names {
			if n == "" {
				continue
			}
			if dst == nil {
				dst = make(map[string]int)
			}
			if _, exists := dst[n]; exists {
				dst[n] = -1
				continue
			}
			dst[n] = i
		}
		return dst
	}
	return actionDirectory{index(b.flagNames), index(b.slotNames), index(b.regNames), index(chains)}
}

// Flag, Register, Slot and Chain report availability independently of the
// value. An unavailable track cannot establish absence.
func (a FlowActions) Flag(t TrackKind, name string) (bool, bool) {
	x := a.Results()
	if !x.Available(t) {
		return false, false
	}
	id, ok := a.state.owner.actionNames.flags[name]
	if !ok || id < 0 {
		return false, false
	}
	return x.Flag(t, FlagID(id)), true
}
func (a FlowActions) Register(t TrackKind, name string) (int32, bool) {
	x := a.Results()
	if !x.Available(t) {
		return 0, false
	}
	id, ok := a.state.owner.actionNames.regs[name]
	if !ok || id < 0 {
		return 0, false
	}
	return x.Register(t, RegID(id)), true
}
func (a FlowActions) Slot(t TrackKind, name string) (int32, bool) {
	x := a.Results()
	if !x.Available(t) {
		return 0, false
	}
	id, ok := a.state.owner.actionNames.slots[name]
	if !ok || id < 0 {
		return 0, false
	}
	return x.Slot(t, SlotID(id)), true
}
func (a FlowActions) Chain(t TrackKind, name string) (ChainProgress, bool) {
	x := a.Results()
	if !x.Available(t) {
		return ChainProgress{}, false
	}
	id, ok := a.state.owner.actionNames.chains[name]
	if !ok || id < 0 {
		return ChainProgress{}, false
	}
	return x.Chain(t, ChainID(id)), true
}
