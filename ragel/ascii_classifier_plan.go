package ragel

import "encoding/binary"

// Reduce only after asciiSubsets has enforced the original construction
// budget. Unlike ParallelDFA, a classifier never exposes subset numbers.
// Row 0 remains the distinct absorbing sink, even for an unproductive
// live prefix. Row 1 always represents the initial subset.
func compileClassifier(states []*asciiSubset) *ASCIIClassifier {
	// Intern full columns, including transitions into the sink. The high
	// half of the alphabet already has the all-dead column (class zero).
	var class [256]byte
	buf := make([]byte, 2*len(states))
	columns := map[string]byte{string(buf): 0}
	reps := []byte{128}
	for c := 0; c < 128; c++ {
		for i, s := range states {
			binary.LittleEndian.PutUint16(buf[2*i:], classifierRow(s.next[c]))
		}
		id, ok := columns[string(buf)]
		if !ok {
			id = byte(len(reps))
			columns[string(buf)] = id
			reps = append(reps, byte(c))
		}
		class[c] = id
	}
	group, roots := classifierClasses(states, reps[1:])
	m := &ASCIIClassifier{
		next:     make([][256]uint16, len(roots)),
		output:   make([]uint64, len(roots)),
		selfMask: make([][2]uint64, len(roots)),
	}
	m.selfMask[0] = [2]uint64{^uint64(0), ^uint64(0)}
	for id := 1; id < len(roots); id++ {
		s := states[roots[id]]
		m.output[id] = s.output
		var sm0, sm1 uint64
		for c, dst := range s.next {
			to := group[classifierRow(dst)]
			m.next[id][c] = to
			if to == uint16(id) {
				if c < 64 {
					sm0 |= uint64(1) << uint(c)
				} else {
					sm1 |= uint64(1) << uint(c-64)
				}
			}
		}
		m.selfMask[id] = [2]uint64{sm0, sm1}
	}
	// Re-intern columns on the minimized DFA and build pre-multiplied flat table
	// whenever len(roots)*numClasses fits in uint16.
	minBuf := make([]byte, 2*len(roots))
	minCols := map[string]byte{string(minBuf): 0}
	minReps := []byte{128}
	for c := 0; c < 128; c++ {
		for id := 0; id < len(roots); id++ {
			binary.LittleEndian.PutUint16(minBuf[2*id:], m.next[id][c])
		}
		cid, ok := minCols[string(minBuf)]
		if !ok {
			cid = byte(len(minReps))
			minCols[string(minBuf)] = cid
			minReps = append(minReps, byte(c))
		}
		m.alpha[c] = cid
	}
	w := len(minReps)
	if len(roots) >= 2 && w >= 1 && len(roots)*w <= 65535 {
		m.stride = uint16(w)
		m.startOff = uint16(w)
		m.magic = ((uint64(1) << 32) + uint64(w) - 1) / uint64(w)
		m.flat = make([]uint16, len(roots)*w)
		for id := 1; id < len(roots); id++ {
			base := id * w
			for cid, rep := range minReps {
				if cid == 0 {
					continue
				}
				m.flat[base+cid] = m.next[id][rep] * uint16(w)
			}
		}
	}
	m.blocks = compileClassifierBlocks(m.next, class, reps, len(states)+1-len(roots))
	if ml := classifierMaxAcceptLen(m.next, m.output, reps[1:]); ml >= 0 {
		m.maxLenLimit = ml + 1
	}
	return m
}

// classifierMaxAcceptLen computes the exact maximum length accepted by a minimized
// ASCII DFA when it is acyclic from state 1, or -1 if any cycle is reachable.
func classifierMaxAcceptLen(next [][256]uint16, output []uint64, alphabet []byte) int {
	n := len(next)
	if n < 2 {
		return -1
	}
	color := make([]uint8, n) // 0 unvisited, 1 visiting, 2 done
	memo := make([]int, n)
	cyclic := false
	var dfs func(u uint16) int
	dfs = func(u uint16) int {
		if color[u] == 1 {
			cyclic = true
			return -1
		}
		if color[u] == 2 {
			return memo[u]
		}
		color[u] = 1
		best := -2 // no accepting state reachable
		if output[u] != 0 {
			best = 0
		}
		for _, c := range alphabet {
			v := next[u][c]
			if v == 0 {
				continue
			}
			d := dfs(v)
			if cyclic {
				return -1
			}
			if d >= 0 && d+1 > best {
				best = d + 1
			}
		}
		color[u] = 2
		memo[u] = best
		return best
	}
	best := dfs(1)
	if cyclic {
		return -1
	}
	if best < 0 {
		return 0
	}
	return best
}

// DeadDFAState is 0xffff. The remaining subset IDs are zero-based.
func classifierRow(s DFAState) uint16 { return uint16(s) + 1 }

// Start with the complete output vector, including acceptance at the
// empty prefix. Split off members differing from their representative
// on any input class. Each changing round introduces at least one new
// group. No signatures, pointers or subset lists survive compilation.
func classifierClasses(states []*asciiSubset, alphabet []byte) ([]uint16, []int) {
	group := make([]uint16, len(states)+1)
	roots := make([]int, 1, len(group))
	byOutput := make(map[uint64]uint16)
	for i, s := range states {
		id := byOutput[s.output]
		if id == 0 {
			id = uint16(len(roots))
			roots = append(roots, i)
			byOutput[s.output] = id
		}
		group[i+1] = id
	}
	next := make([]uint16, len(group))
	split := make([]uint16, len(group))
	for len(roots) < len(group) {
		before := len(roots)
		clear(split[:before])
		for i, s := range states {
			id := group[i+1]
			next[i+1] = id
			if roots[id] == i {
				continue
			}
			ref := states[roots[id]]
			for _, c := range alphabet {
				if group[classifierRow(s.next[c])] == group[classifierRow(ref.next[c])] {
					continue
				}
				if split[id] == 0 {
					split[id] = uint16(len(roots))
					roots = append(roots, i)
				}
				next[i+1] = split[id]
				break
			}
		}
		if len(roots) == before {
			break
		}
		group, next = next, group
	}
	return group, roots
}

// Only whole-field classification can omit intermediate outputs. Prefix,
// mask and streaming consumers keep the ordinary single-byte transitions.
// Two or four input classes select an interned column. The row offset in
// each cell is ready to add to the column of the following block.
type classifierBlocks struct {
	class  [256]byte
	code   []byte
	next   []uint16
	base   int
	stride uint16
}

// Upper bound for the plan header and the reference on its classifier.
const classifierBlockHeader = 328

func compileClassifierBlocks(rows [][256]uint16, class [256]byte, reps []byte, removed int) *classifierBlocks {
	// Spend at most a quarter of the dense table, capped at 16 KiB.
	// A larger plan must fit entirely in space freed by minimization.
	// The absolute cap also bounds every encoded offset to 15 bits.
	budget := min(64<<10, max(removed*512, min(16<<10, len(rows)*128)))
	base := len(reps)
	if base > 32 {
		return nil
	}
	size, symbols := base*base, 2
	if base <= 4 {
		size, symbols = size*size, 4
	}
	if classifierBlockHeader+size+2*len(rows) > budget {
		return nil
	}
	code := make([]byte, size)
	index := make(map[string]byte)
	buf := make([]byte, 2*len(rows))
	for key := range code {
		var word [4]byte
		v := key
		for k := symbols - 1; k >= 0; k-- {
			word[k] = reps[v%base]
			v /= base
		}
		for s := range rows {
			dst := uint16(s)
			for _, c := range word[:symbols] {
				dst = rows[dst][c]
			}
			binary.LittleEndian.PutUint16(buf[2*s:], dst)
		}
		id, ok := index[string(buf)]
		if !ok {
			if len(index) == 256 || classifierBlockHeader+size+2*len(rows)*(len(index)+1) > budget {
				return nil
			}
			id = byte(len(index))
			index[string(buf)] = id
		}
		code[key] = id
	}
	stride := len(index)
	steps := make([]uint16, len(rows)*stride)
	for col, id := range index {
		for i := range rows {
			dst := uint16(col[2*i]) | uint16(col[2*i+1])<<8
			steps[i*stride+int(id)] = dst * uint16(stride)
		}
	}
	return &classifierBlocks{class: class, code: code, next: steps, stride: uint16(stride), base: base}
}

// Consume complete four-byte groups only. A zero destination absorbs
// the rest of the group, including in the two-transition implementation.
func (q *classifierBlocks) advance(state uint16, data []byte) uint16 {
	row := state * q.stride
	a := &q.class
	n := q.base
	if n <= 4 {
		pair := n * n
		for len(data) >= 4 {
			x := int(a[data[0]])*n + int(a[data[1]])
			y := int(a[data[2]])*n + int(a[data[3]])
			row = q.next[row+uint16(q.code[x*pair+y])]
			if row == 0 {
				return 0
			}
			data = data[4:]
		}
	} else {
		for len(data) >= 4 {
			x := int(a[data[0]])*n + int(a[data[1]])
			y := int(a[data[2]])*n + int(a[data[3]])
			row = q.next[row+uint16(q.code[x])]
			row = q.next[row+uint16(q.code[y])]
			if row == 0 {
				return 0
			}
			data = data[4:]
		}
	}
	return row / q.stride
}
