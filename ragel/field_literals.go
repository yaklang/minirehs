package ragel

// ContainsAny stops as soon as any declared literal is complete in this
// field. The cursor starts at the root for every independent call.
func (m *LiteralMask) ContainsAny(data []byte) bool {
	if len(data) < m.minLen {
		return false
	}
	if p := m.packed; p != nil {
		var state uint64
		for _, c := range data {
			state = (state<<1 | p.starts) & p.accept[c]
			if state&p.ends != 0 {
				return true
			}
		}
		return false
	}
	var state uint16
	for _, c := range data {
		next, lo, hi := m.Step(state, c)
		if lo|hi != 0 {
			return true
		}
		state = next
	}
	return false
}
