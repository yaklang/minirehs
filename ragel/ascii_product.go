package ragel

import "errors"

// compileASCIIMachine shares the same bounded construction and output-
// preserving minimizer as the expression compiler. A dead transition has
// no future output. No maps or callbacks survive compilation.
func compileASCIIMachine[S comparable](start S, limit int, output func(S) uint64, advance func(S, byte) (S, bool)) (*ASCIIClassifier, error) {
	if limit < 1 || limit > 1024 {
		return nil, errors.New("ragel: invalid classifier state budget")
	}
	var rows []*asciiSubset
	queue := []S{start}
	ids := map[S]DFAState{start: 0}
	for len(rows) < len(queue) {
		state := queue[len(rows)]
		s := &asciiSubset{output: output(state)}
		for i := range s.next {
			next, ok := advance(state, byte(i))
			if !ok {
				s.next[i] = DeadDFAState
				continue
			}
			id, found := ids[next]
			if !found {
				if len(queue) >= limit {
					return nil, errors.New("ragel: classifier product exceeds state budget")
				}
				id = DFAState(len(queue))
				queue = append(queue, next)
				ids[next] = id
			}
			s.next[i] = id
		}
		rows = append(rows, s)
	}
	return compileClassifier(rows), nil
}

// JoinASCIIClassifiers computes a bounded union of state machines. A
// dead component cannot invalidate a different live component. Outputs
// describe the current boundary only. Use PrefixClasses or FieldWindows
// to retain earlier matches.
func JoinASCIIClassifiers(a, b *ASCIIClassifier, limit int) (*ASCIIClassifier, error) {
	if a == nil || b == nil || len(a.next) < 2 || len(b.next) < 2 {
		return nil, errors.New("ragel: invalid product input")
	}
	type state struct{ a, b uint16 }
	return compileASCIIMachine(state{1, 1}, limit, func(s state) uint64 { return a.output[s.a] | b.output[s.b] }, func(s state, c byte) (state, bool) {
		q := state{a.next[s.a][c], b.next[s.b][c]}
		return q, q.a|q.b != 0
	})
}
