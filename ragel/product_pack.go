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

func (n *normalizedDFA) hasDeadState() bool {
	for _, t := range n.targets {
		if t == DeadDFAState {
			return true
		}
	}
	return false
}

func packGreedyProducts(bucket []normalizedDFA, limit int) []compiledProductDFA {
	var out []compiledProductDFA
	var cur []normalizedDFA
	var curProd compiledProductDFA
	hasCur := false
	for _, nd := range bucket {
		cand := append(cur, nd)
		if p, ok := tryBuildProductDFA(cand, limit); ok {
			cur = cand
			curProd = p
			hasCur = true
			continue
		}
		if hasCur {
			out = append(out, curProd)
			cur = cur[:0]
			hasCur = false
		}
		if p, ok := tryBuildProductDFA([]normalizedDFA{nd}, limit); ok {
			cur = append(cur[:0], nd)
			curProd = p
			hasCur = true
		} else {
			return nil
		}
	}
	if hasCur {
		out = append(out, curProd)
	}
	return out
}

// packTwoProducts tries to get all auto-start components onto the
// two-symbol dispatch table, and separates non-dying flags-only DFAs
// into their own compact product so dying products can genuinely retire
// and non-dying products can be pruned from the field byte mask.
// The normal greedy partition is always retained if no better equivalent
// layout can be built. This runs only while compiling and never uses a
// traffic sample.
func packTwoProducts(norms []normalizedDFA, old []compiledProductDFA, limit int) []compiledProductDFA {
	if len(old) == 0 {
		return old
	}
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

	// Only move flags-only non-dying components that appear after the last
	// ordering-barrier (!flagsOnly) component, preserving exact effect order.
	lastBarrier := -1
	for i := range all {
		if !all[i].flagsOnly() {
			lastBarrier = i
		}
	}
	var dying, alive []normalizedDFA
	for i, nd := range all {
		if i > lastBarrier && !nd.hasDeadState() {
			alive = append(alive, nd)
		} else {
			dying = append(dying, nd)
		}
	}
	if len(dying) > 0 && len(alive) > 0 {
		if aliveProd, ok := tryBuildProductDFA(alive, limit); ok && aliveProd.alphaShift <= 5 && aliveProd.numStates <= 1024 {
			dyingProds := packGreedyProducts(dying, limit)
			if len(dyingProds) == 3 {
				dyingProds = shiftTwoProducts(norms, dyingProds, limit)
			}
			if len(dyingProds) >= 1 && len(dyingProds) <= 2 {
				allDying := true
				for _, dp := range dyingProds {
					if dp.deadState == uint16(DeadDFAState) || dp.alphaShift > 5 {
						allDying = false
						break
					}
				}
				if allDying {
					return append(dyingProds, aliveProd)
				}
			}
		}
	}

	return shiftTwoProducts(norms, old, limit)
}

func shiftTwoProducts(norms []normalizedDFA, old []compiledProductDFA, limit int) []compiledProductDFA {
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
