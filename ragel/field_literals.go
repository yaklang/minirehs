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
	var state int
	for _, c := range data {
		next, lo, hi := m.step(state, c)
		if lo|hi != 0 {
			return true
		}
		state = int(next)
	}
	return false
}

// ContainsWithin checks an interior window using the complete field's
// presence fact for this exact dictionary. Leave complete false for an
// independent spelling, trimmed subspan or incomplete field. A clear bit
// excludes the entire window. A set bit proves presence unless a match
// could be lost at an edge. Only the ambiguous case needs an interior search.
func (m *LiteralMask) ContainsWithin(data []byte, left, right int, complete, present bool) bool {
	if complete && !present || uint(left) > uint(len(data)) || uint(right) > uint(len(data)-left) {
		return false
	}
	end := len(data) - right
	if end-left < m.minLen {
		return false
	}
	if complete {
		// A match starting before left ends by left+maxLen-1.
		// A match ending past end starts at or after end-maxLen+1.
		overlap := m.maxLen - 1
		if (left == 0 || !m.ContainsAny(data[:left+min(overlap, len(data)-left)])) &&
			(right == 0 || !m.ContainsAny(data[max(0, end-overlap):])) {
			return true
		}
	}
	return m.ContainsAny(data[left:end])
}
