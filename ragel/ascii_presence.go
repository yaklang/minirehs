package ragel

// ASCIIPresencePlan projects selected whole-field outputs from an existing
// exact byte set. The prefix proof is per initial transition. For example,
// [+-]?[0-9]+ needs its ordinary DFA for a sign, but never for a digit lead.
// The proof is independent of the other outputs carried by that DFA.
type ASCIIPresencePlan struct {
	class   *ASCIIClassifier
	keep    uint64
	ordered [2]uint64
	tests   []presenceTerm
}

type presenceTerm struct {
	allowed [2]uint64
	gives   uint64
}

// CompilePresence specializes a classifier for fields whose framing pass
// already reports ASCII presence. All computations use the minimized graph.
// A state q can be reduced to a bit intersection iff, for every continuation
// byte b, out(next(q,b)) == out(q) & out(next(start,b)), and every successor
// is also reducible. Propagate counterexamples backwards, including through
// cycles. The initial state itself need not be reducible.
func (m *ASCIIClassifier) CompilePresence(keep uint64) *ASCIIPresencePlan {
	p := &ASCIIPresencePlan{class: m, keep: keep}
	if m == nil || len(m.next) < 2 || keep == 0 {
		return p
	}
	var first [128]uint64
	var used uint64
	for b, q := range m.next[1][:128] {
		first[b] = m.output[q] & keep
		used |= first[b]
	}
	// One edge per distinct successor of each row. The sink is known to
	// satisfy the identity and cannot reach a failing transition.
	type pred struct{ state, next int }
	head := make([]int, len(m.next))
	seen := make([]int, len(m.next))
	edges := []pred{{}}
	bad := make([]bool, len(m.next))
	var queue []int
	for q := 1; q < len(m.next); q++ {
		for b, r := range m.next[q][:128] {
			if m.output[r]&keep != m.output[q]&first[b] {
				bad[q] = true
				queue = append(queue, q)
				// A failing row needs no successor proof.
				break
			}
			if r != 0 && seen[r] != q {
				seen[r] = q
				edges = append(edges, pred{q, head[r]})
				head[r] = len(edges) - 1
			}
		}
	}
	for i := 0; i < len(queue); i++ {
		for j := head[queue[i]]; j != 0; j = edges[j].next {
			q := edges[j].state
			if !bad[q] {
				bad[q] = true
				queue = append(queue, q)
			}
		}
	}
	for b, q := range m.next[1][:128] {
		if bad[q] {
			p.ordered[b>>6] |= 1 << uint(b&63)
		}
	}
	for used != 0 {
		bit := used & -used
		used &^= bit
		var allow [2]uint64
		for b, v := range first {
			if v&bit != 0 {
				allow[b>>6] |= 1 << uint(b&63)
			}
		}
		k := 0
		for k < len(p.tests) && p.tests[k].allowed != allow {
			k++
		}
		if k == len(p.tests) {
			p.tests = append(p.tests, presenceTerm{allowed: allow})
		}
		p.tests[k].gives |= bit
	}
	return p
}

// Classify returns Classify(data) & keep. When non-nil, exact must be
// the case-sensitive presence set of this entire ASCII view (for example,
// CookieValue.Mask when Known). Pass nil for a different spelling, a
// partial field or a non-ASCII field. The plan never borrows either input.
func (p *ASCIIPresencePlan) Classify(data []byte, exact *[2]uint64) uint64 {
	if p == nil {
		return 0
	}
	if exact == nil || len(data) == 0 || data[0] >= 128 || p.ordered[data[0]>>6]&(1<<(data[0]&63)) != 0 {
		return p.class.Classify(data) & p.keep
	}
	var out uint64
	for i := range p.tests {
		t := &p.tests[i]
		if exact[0]&^t.allowed[0]|exact[1]&^t.allowed[1] == 0 {
			out |= t.gives
		}
	}
	return out
}
