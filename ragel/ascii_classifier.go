package ragel

import (
	"errors"
	"fmt"
	"regexp/syntax"
)

// ASCIIClassifier is an immutable, anchored multi-pattern recognizer. It
// shares the ASCII DFA compiler with Builder.DefineASCIIDFA. It is intended
// for framing or choosing a scan plan before allocating a full Scratch.
type ASCIIClassifier struct {
	// State zero absorbs all input. High bytes always transition to zero.
	alpha       [256]byte
	flat        []uint16
	next        [][256]uint16
	output      []uint64
	selfMask    [][2]uint64
	blocks      *classifierBlocks
	magic       uint64
	stride      uint16
	startOff    uint16
	maxLenLimit int // 0 = unbounded/cyclic; >0 = rejects len(input) >= maxLenLimit
}

func (m *ASCIIClassifier) initOff() uint16 {
	if m == nil || len(m.next) < 2 {
		return 0
	}
	if m.flat != nil {
		return m.startOff
	}
	return 1
}

func (m *ASCIIClassifier) stepOff(off uint16, b byte) uint16 {
	if m.flat != nil {
		return m.flat[int(off)+int(m.alpha[b])]
	}
	return m.next[off][b]
}

func (m *ASCIIClassifier) stateID(off uint16) uint16 {
	if m.flat != nil {
		return uint16((uint64(off) * m.magic) >> 32)
	}
	return off
}

func (m *ASCIIClassifier) outOff(off uint16) uint64 {
	if m.flat != nil {
		return m.output[(uint64(off)*m.magic)>>32]
	}
	return m.output[off]
}

// advanceSpanOff advances pre-scaled state offset across an ASCII (<128) slice
// whose exact byte presence bitmap is (mask0, mask1), stopping in O(1) as soon
// as state enters dead state 0 or any state that self-loops on every byte in chunk.
func (m *ASCIIClassifier) advanceSpanOff(off uint16, chunk []byte, mask0, mask1 uint64) uint16 {
	sm := m.selfMask
	id := m.stateID(off)
	if int(id) < len(sm) && (mask0&^sm[id][0])|(mask1&^sm[id][1]) == 0 {
		return off
	}
	if flat := m.flat; flat != nil {
		alpha := &m.alpha
		magic := m.magic
		for _, b := range chunk {
			off = flat[int(off)+int(alpha[b])]
			id = uint16((uint64(off) * magic) >> 32)
			if (mask0&^sm[id][0])|(mask1&^sm[id][1]) == 0 {
				break
			}
		}
		return off
	}
	for _, b := range chunk {
		off = m.next[off][b]
		if (mask0&^sm[off][0])|(mask1&^sm[off][1]) == 0 {
			break
		}
	}
	return off
}

// CompileASCIIClassifier builds one DFA for 1 to 64 whole-field expressions.
// Bit i of Classify's result identifies expression i. Overlapping expressions
// all contribute, in either order. maxStates bounds the combined number of
// reachable non-dead states (1..1024). The set shares a budget of 8192 bytes
// of source and 2048 instructions. The syntax is that of DefineASCIIDFA.
func CompileASCIIClassifier(exprs []string, maxStates int) (*ASCIIClassifier, error) {
	states, err := classifierSubsets(exprs, maxStates)
	if err != nil {
		return nil, err
	}
	return compileClassifier(states), nil
}

func classifierSubsets(exprs []string, maxStates int) ([]*asciiSubset, error) {
	budget := asciiBudget{bytes: 8192, inst: 2048}
	return budget.compile(exprs, ^uint64(0), maxStates)
}

// A split plan shares its source and instruction budgets and retains the
// original bit positions. It never forms a product just to distribute IDs.
type asciiBudget struct{ bytes, inst int }

func (budget *asciiBudget) compile(exprs []string, mask uint64, maxStates int) ([]*asciiSubset, error) {
	if len(exprs) == 0 || len(exprs) > 64 || maxStates < 1 || maxStates > 1024 {
		return nil, errors.New("ragel: invalid ASCII classifier size or state budget")
	}
	var prog syntax.Prog
	started := false
	for i, expr := range exprs {
		if mask&(1<<i) == 0 {
			continue
		}
		if len(expr) > budget.bytes {
			return nil, errors.New("ragel: ASCII classifier source budget exceeded")
		}
		budget.bytes -= len(expr)
		sub, err := parseASCIIExpression(expr)
		if err != nil {
			return nil, fmt.Errorf("ragel: ASCII classifier expression %d: %w", i, err)
		}
		offset := uint32(len(prog.Inst))
		for _, op := range sub.Inst {
			switch op.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				op.Out += offset
				op.Arg += offset
			case syntax.InstMatch:
				// Preserve each accepting instruction in the closure even when
				// two expressions share a suffix or match the empty word.
				op.Arg = uint32(i)
			case syntax.InstFail:
			default:
				op.Out += offset
			}
			prog.Inst = append(prog.Inst, op)
		}
		start := sub.Start + int(offset)
		if !started {
			started = true
			prog.Start = start
		} else {
			alt := syntax.Inst{Op: syntax.InstAlt, Out: uint32(prog.Start), Arg: uint32(start)}
			prog.Start = len(prog.Inst)
			prog.Inst = append(prog.Inst, alt)
		}
		if len(prog.Inst) > budget.inst {
			return nil, errors.New("ragel: ASCII classifier instruction budget exceeded")
		}
	}
	if !started {
		return nil, nil
	}
	budget.inst -= len(prog.Inst)
	return asciiSubsets(&prog, maxStates, false)
}

// Classify scans a complete byte string. A high byte or dead transition
// rejects the entire field. Classify never retains data or allocates.
func (m *ASCIIClassifier) Classify(data []byte) uint64 {
	if m == nil || len(m.next) < 2 {
		return 0
	}
	if m.maxLenLimit > 0 && len(data) >= m.maxLenLimit {
		return 0
	}
	// Index the initial row directly. Most dead prefixes stop within two
	// bytes, before choosing the byte loop or the block plan.
	n := len(data)
	if n == 0 {
		return m.output[1]
	}
	if m.flat != nil && (n < 16 || m.blocks == nil) {
		off := m.flat[int(m.startOff)+int(m.alpha[data[0]])]
		if off == 0 {
			return 0
		}
		for i := 1; i < n; i++ {
			off = m.flat[int(off)+int(m.alpha[data[i]])]
			if off == 0 {
				return 0
			}
		}
		return m.outOff(off)
	}
	state := m.next[1][data[0]]
	if state == 0 {
		return 0
	}
	if n == 1 {
		return m.output[state]
	}
	state = m.next[state][data[1]]
	if state == 0 {
		return 0
	}
	end := n
	if n >= 16 && m.blocks != nil {
		end = 2 + ((n - 2) & 3)
	}
	for _, c := range data[2:end] {
		state = m.next[state][c]
		if state == 0 {
			return 0
		}
	}
	if end < n {
		state = m.blocks.advance(state, data[end:])
	}
	return m.output[state]
}

// ClassifyString scans a complete immutable string without converting to []byte.
func (m *ASCIIClassifier) ClassifyString(text string) uint64 {
	if m == nil || len(m.next) < 2 {
		return 0
	}
	n := len(text)
	if m.maxLenLimit > 0 && n >= m.maxLenLimit {
		return 0
	}
	if n == 0 {
		return m.output[1]
	}
	if m.flat != nil {
		off := m.flat[int(m.startOff)+int(m.alpha[text[0]])]
		if off == 0 {
			return 0
		}
		for i := 1; i < n; i++ {
			off = m.flat[int(off)+int(m.alpha[text[i]])]
			if off == 0 {
				return 0
			}
		}
		return m.outOff(off)
	}
	state := m.next[1][text[0]]
	if state == 0 {
		return 0
	}
	for i := 1; i < n; i++ {
		state = m.next[state][text[i]]
		if state == 0 {
			return 0
		}
	}
	return m.output[state]
}

// ClassifyWithMask returns the same result and the exact byte presence mask
// for the full input, including bytes beyond an early DFA rejection.
func (m *ASCIIClassifier) ClassifyWithMask(data []byte) (uint64, [4]uint64) {
	var mask [4]uint64
	if m == nil || len(m.next) < 2 {
		for _, c := range data {
			mask[c>>6] |= uint64(1) << (c & 63)
		}
		return 0, mask
	}
	if m.flat != nil {
		off := m.startOff
		for _, c := range data {
			if off != 0 {
				off = m.flat[int(off)+int(m.alpha[c])]
			}
			mask[c>>6] |= uint64(1) << (c & 63)
		}
		return m.outOff(off), mask
	}
	state := uint16(1)
	for _, c := range data {
		state = m.next[state][c]
		mask[c>>6] |= uint64(1) << (c & 63)
	}
	return m.output[state], mask
}

// LongestPrefix reports the outputs at the longest accepted prefix and
// its end offset. A dead transition (including a high byte) stops the
// search. A successful empty match has a nonzero output and end 0.
// No byte following a dead transition is visited.
func (m *ASCIIClassifier) LongestPrefix(data []byte) (bits uint64, end int) {
	return m.prefixes(data, 0)
}

// PrefixClasses reports the union of outputs at all accepted prefixes
// and the end of the longest one. It also includes an accepted empty
// prefix. Shorter independent classes survive a later match.
func (m *ASCIIClassifier) PrefixClasses(data []byte) (bits uint64, end int) {
	return m.prefixes(data, ^uint64(0))
}

func (m *ASCIIClassifier) prefixes(data []byte, keep uint64) (bits uint64, end int) {
	if m == nil || len(m.next) < 2 {
		return 0, 0
	}
	if m.flat != nil {
		off := m.startOff
		bits = m.output[1]
		for i, c := range data {
			off = m.flat[int(off)+int(m.alpha[c])]
			if off == 0 {
				break
			}
			if accepted := m.outOff(off); accepted != 0 {
				bits, end = bits&keep|accepted, i+1
			}
		}
		return bits, end
	}
	state := uint16(1)
	bits = m.output[state]
	for i, c := range data {
		state = m.next[state][c]
		if state == 0 {
			break
		}
		if accepted := m.output[state]; accepted != 0 {
			bits, end = bits&keep|accepted, i+1
		}
	}
	return bits, end
}

// ClassifyWithOpaque runs an independent grammar in the same pass without
// multiplying the two state spaces. The main result is exactly Classify.
// The companion receives one 'other' byte per high octet. This is useful
// for ASCII delimiters embedded in opaque data, not UTF-8 validation.
// A missing companion or a non-ASCII replacement disables that result.
func (m *ASCIIClassifier) ClassifyWithOpaque(data []byte, aux *ASCIIClassifier, other byte) (primary, secondary uint64) {
	if aux == nil || len(aux.next) < 2 || other >= 128 {
		return m.Classify(data), 0
	}
	a, z := uint16(1), uint16(1)
	if m == nil || len(m.next) < 2 {
		for _, c := range data {
			if c >= 128 {
				c = other
			}
			z = aux.next[z][c]
		}
		return 0, aux.output[z]
	}
	for _, c := range data {
		a = m.next[a][c]
		if c >= 128 {
			c = other
		}
		z = aux.next[z][c]
	}
	return m.output[a], aux.output[z]
}
