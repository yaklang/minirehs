package ragel

// flagsOnly recognizes the commutative subset of a product. A set effect
// is a union on both the ordinary and unfenced flag planes. A reset,
// register write, slot update or an EOF action is an ordering barrier.
func (n *normalizedDFA) flagsOnly() bool {
	for _, set := range n.effSlices {
		for _, e := range set {
			if e.op != dfaEffSetFlag {
				return false
			}
		}
	}
	for _, set := range n.eofMap {
		for _, e := range set {
			if e.op != dfaEffSetFlag {
				return false
			}
		}
	}
	return true
}

// packTwoProducts tries to get all auto-start components onto the
// two-symbol dispatch table. The normal greedy partition is always
// retained if no smaller, equivalent pair can be built. This runs only
// while compiling and never uses a traffic sample.
func packTwoProducts(norms []normalizedDFA, old []compiledProductDFA, limit int) []compiledProductDFA {
	if len(old) != 3 {
		return old
	}
	// Greedy reached the state limit on the first component of group
	// two. Move one earlier independent component across that boundary.
	all := make([]normalizedDFA, 0, len(norms))
	cells := 0
	for _, p := range old {
		cells += len(p.trans)
		for _, id := range p.compIDs {
			if int(id) >= len(norms) || norms[id].spec.id != id {
				return old
			}
			all = append(all, norms[id])
		}
	}
	cut := len(old[0].compIDs) + 1
	if cut >= len(all) || cut > 20 {
		return old
	}
	start := cut
	for start > 0 && all[start-1].flagsOnly() {
		start--
	}
	if start >= cut-1 {
		return old
	}

	a := make([]normalizedDFA, 0, cut-1)
	b := make([]normalizedDFA, 0, len(all)-cut+1)
	for i := start; i < cut-1; i++ {
		a = append(a[:0], all[:i]...)
		a = append(a, all[i+1:cut]...)
		one, ok := tryBuildProductDFA(a, limit)
		if !ok || one.alphaShift > 5 || len(one.trans) >= cells {
			continue
		}
		b = append(b[:0], all[i])
		b = append(b, all[cut:]...)
		two, ok := tryBuildProductDFA(b, limit)
		if ok && two.alphaShift <= 5 && len(one.trans)+len(two.trans) < cells {
			return []compiledProductDFA{one, two}
		}
	}
	return old
}
