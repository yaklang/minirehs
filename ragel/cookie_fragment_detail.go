package ragel

// Only positions with a declared witness can expose companion detail.
// Keep every predecessor (including cycles) of such a position. Neither
// the source classifier nor its block tables are modified or reused with
// renumbered states. The head and continuation only need byte transitions.
func selectCookieOutputs(src *ASCIIClassifier, anyOf uint64) *ASCIIClassifier {
	ids := cookiePredecessors(src, anyOf)
	if ids == nil {
		return nil
	}
	n := 1
	for i, id := range ids {
		if id != 0 {
			ids[i] = uint16(n)
			n++
		}
	}
	out := &ASCIIClassifier{next: make([][256]uint16, n), output: make([]uint64, n), maxLenLimit: src.maxLenLimit}
	for q, i := range ids {
		if i == 0 {
			continue
		}
		if src.output[q]&anyOf != 0 {
			out.output[i] = src.output[q]
		}
		for b, v := range src.next[q][:128] {
			out.next[i][b] = ids[v]
		}
	}
	return out
}

func cookiePredecessors(src *ASCIIClassifier, anyOf uint64) []uint16 {
	var found uint64
	back := make([][]uint16, len(src.next))
	seen := make([]uint16, len(src.next))
	ids := make([]uint16, len(src.next))
	var live []uint16
	for i := 1; i < len(src.next); i++ {
		if m := src.output[i] & anyOf; m != 0 {
			found |= m
			live = append(live, uint16(i))
			ids[i] = 1
		}
		for _, q := range src.next[i][:128] {
			if q != 0 && seen[q] != uint16(i) {
				seen[q] = uint16(i)
				back[q] = append(back[q], uint16(i))
			}
		}
	}
	if found != anyOf {
		return nil
	}
	for h := 0; h < len(live); h++ {
		for _, q := range back[live[h]] {
			if ids[q] == 0 {
				ids[q] = 1
				live = append(live, q)
			}
		}
	}
	return ids
}
