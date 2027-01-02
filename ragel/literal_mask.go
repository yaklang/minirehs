package ragel

import (
	"bytes"
	"errors"
	"math/bits"
	"strings"
)

// LiteralBit assigns a fact to an ASCII-case-insensitive literal. Multiple
// literals may set the same bit and a literal may have multiple outputs.
type LiteralBit struct {
	Bit  int
	Text string
}

// LiteralMask is a read-only projection of the stream compiler's AC machine.
// It can be shared by lexers. Only the state belongs to the current field.
type LiteralMask struct {
	// Keep the bounded vocabulary, not the caller's slice or its backing
	// strings. A stream compiler can bind these same symbols to its AC.
	terms                 []LiteralBit
	packed                *literalPositions
	alpha                 [256]uint8
	rowShift, outputShift uint8
	trans                 []uint16
	fastTrans             []uint16 // when non-nil, pre-shifted compact table with bit 15 = hasOutput
	output                [][2]uint64
	single                int
	minLen, maxLen        int
	required              [4]uint64
	needs                 [][4]uint64
}

// CompileLiteralMask compiles a nonempty set of at most 4096 declarations
// and 16384 literal bytes into a single matcher. Bits 0..63 are in the
// first result word and bits 64..127 in the second. Only ASCII letters
// fold. NUL and non-ASCII bytes are ordinary, distinct symbols.
func CompileLiteralMask(spec []LiteralBit) (*LiteralMask, error) {
	if len(spec) == 0 || len(spec) > 4096 {
		return nil, errors.New("ragel: invalid literal mask declaration count")
	}
	left := 16384
	m := &LiteralMask{single: -1, minLen: left, terms: make([]LiteralBit, len(spec))}
	items := make([]acItem, 0, len(spec))
	seen := make(map[[4]uint64]bool)
	for i, lit := range spec {
		n := len(lit.Text)
		if n == 0 || n > left || uint(lit.Bit) > 127 {
			return nil, errors.New("ragel: invalid literal mask bit, empty literal or excessive source length")
		}
		left -= n
		m.terms[i] = LiteralBit{lit.Bit, strings.Clone(lit.Text)}
		m.minLen = min(m.minLen, n)
		m.maxLen = max(m.maxLen, n)
		b := lit.Text[0]
		if i == 0 {
			m.single = int(b)
		}
		if int(b) != m.single || (b|32) >= 'a' && (b|32) <= 'z' {
			m.single = -1
		}
		key := []byte(lit.Text)
		var need [4]uint64
		for _, c := range key {
			c = asciiLowerLUT[c]
			need[c>>6] |= uint64(1) << (c & 63)
		}
		if i == 0 {
			m.required = need
		} else {
			for j := range need {
				m.required[j] &= need[j]
			}
		}
		if !seen[need] {
			m.needs = append(m.needs, need)
			seen[need] = true
		}
		items = append(items, acItem{keyBytes: key, entry: acOutEntry{targetIdx: uint16(lit.Bit)}})
	}
	if 16384-left <= 64 && m.single < 0 {
		m.packed = compileLiteralPositions(spec)
	}
	alpha, width, n := acAlphabet(items)
	m.buildTransitions(items, alpha, width, n)
	return m, nil
}

// buildTransitions is shared by LiteralMask and grammar lexicons. The
// alphabet controls folding. The transition sequence itself is identical.
func (m *LiteralMask) buildTransitions(items []acItem, alpha [256]byte, width, n int) {
	nodes := acBuildTrie(items, &alpha, n+1)
	m.alpha = alpha
	shift := uint8(bits.Len(uint(width - 1)))
	width = 1 << shift
	m.trans = make([]uint16, len(nodes)*width)
	m.output = make([][2]uint64, len(nodes))
	acFillRowsWithOutput(nodes, m.trans, width, 0, func(id, node, fail int) bool {
		out := m.output[fail]
		for _, o := range nodes[node].outs {
			out[o.targetIdx>>6] |= uint64(1) << (o.targetIdx & 63)
		}
		m.output[id] = out
		return false // Every state has a (possibly empty) pair of outputs.
	})
	// Narrow tables carry their pre-shifted row offset between bytes.
	// The dependent transition then only needs the alphabet lookup and
	// an OR. A larger table must carry a state ID instead. Neither
	// representation steals the high bit for a terminal marker.
	if len(m.trans) <= 1<<16 {
		m.outputShift = shift
		for i, x := range m.trans {
			m.trans[i] = x << shift
		}
		if len(m.trans) <= 1<<15 {
			ft := make([]uint16, len(m.trans))
			for i, x := range m.trans {
				st := x >> shift
				if m.output[st][0]|m.output[st][1] != 0 {
					ft[i] = x | 0x8000
				} else {
					ft[i] = x
				}
			}
			m.fastTrans = ft
		}
	} else {
		m.rowShift = shift
		if len(m.output) < 1<<15 {
			ft := make([]uint16, len(m.trans))
			for i, st := range m.trans {
				if m.output[st][0]|m.output[st][1] != 0 {
					ft[i] = st | 0x8000
				} else {
					ft[i] = st
				}
			}
			m.fastTrans = ft
		}
	}
}

// A byte alphabet has at most 256 classes, so both row shifts are
// in [0, 8]. Bound the shift operands to avoid variable-shift guards.
const literalShiftMask = 15

// Keep the cursor at index width inside a scan. A uint16 loop variable
// can require a redundant zero extension before every dependent table
// lookup. The transition table and the externally carried state stay uint16.
func (m *LiteralMask) next(row int, b byte) uint16 {
	// The compact state is already a row offset. Only a wide table
	// needs a shift on the dependency chain between transitions.
	if m.rowShift != 0 {
		row <<= m.rowShift & literalShiftMask
	}
	return m.trans[row|int(m.alpha[b])]
}

// Step consumes one byte. Start with zero, carry the returned state across
// chunks, and reset to zero at each field boundary. The output contains all
// literals ending at this byte, including suffix and overlapping matches.
func (m *LiteralMask) Step(state uint16, b byte) (uint16, uint64, uint64) {
	return m.step(int(state), b)
}

func (m *LiteralMask) step(state int, b byte) (uint16, uint64, uint64) {
	x := m.next(state, b)
	v := &m.output[x>>(m.outputShift&literalShiftMask)]
	return x, v[0], v[1]
}

func coversLiteral(have, need *[4]uint64) bool {
	return (need[0]&^have[0])|(need[1]&^have[1])|(need[2]&^have[2])|(need[3]&^have[3]) == 0
}

// Possible is a necessary, not sufficient, check on a byte-presence
// mask from the same view or a superset. A nil mask never rejects.
func (m *LiteralMask) Possible(mask *[4]uint64) bool {
	if mask == nil {
		return true
	}
	have := *mask
	have[1] |= (have[1] & 0x07fffffe) << 32
	if !coversLiteral(&have, &m.required) {
		return false
	}
	for i := range m.needs {
		if coversLiteral(&have, &m.needs[i]) {
			return true
		}
	}
	return false
}

// Matches returns the union of all outputs on this independent field.
func (m *LiteralMask) Matches(data []byte) (lo, hi uint64) {
	if m.single >= 0 {
		var state int
		// Only the root can skip a span. A suffix may start in the
		// middle of an earlier match, so follow failure transitions first.
		for len(data) > 0 {
			if state == 0 {
				if len(data) < m.minLen {
					break
				}
				i := bytes.IndexByte(data, byte(m.single))
				if i < 0 {
					break
				}
				data = data[i:]
			}
			next, a, b := m.step(state, data[0])
			state = int(next)
			lo |= a
			hi |= b
			data = data[1:]
		}
		return
	}
	return matchLiterals(m, data)
}

// MatchesString projects an immutable field name without a length-dependent
// byte copy. Both spellings keep byte offsets and identical suffix behavior.
func (m *LiteralMask) MatchesString(text string) (lo, hi uint64) {
	return matchLiterals(m, text)
}

func matchLiterals[T []byte | string](m *LiteralMask, data T) (lo, hi uint64) {
	if len(data) < m.minLen {
		return 0, 0
	}
	if p := m.packed; p != nil {
		var state, seen uint64
		for i := 0; i < len(data); i++ {
			c := data[i]
			state = (state<<1 | p.starts) & p.accept[c]
			seen |= state
		}
		return p.outputs(seen)
	}
	if ft := m.fastTrans; len(ft) > 0 {
		alpha := &m.alpha
		output := m.output
		if m.rowShift == 0 {
			outShift := m.outputShift & literalShiftMask
			state := 0
			for i := 0; i < len(data); i++ {
				x := ft[state|int(alpha[data[i]])]
				state = int(x & 0x7fff)
				if x >= 0x8000 {
					v := &output[state>>outShift]
					lo |= v[0]
					hi |= v[1]
				}
			}
			return
		}
		rowShift := m.rowShift & literalShiftMask
		state := 0
		for i := 0; i < len(data); i++ {
			x := ft[(state<<rowShift)|int(alpha[data[i]])]
			state = int(x & 0x7fff)
			if x >= 0x8000 {
				v := &output[state]
				lo |= v[0]
				hi |= v[1]
			}
		}
		return
	}
	if m.rowShift == 0 {
		trans := m.trans
		alpha := &m.alpha
		output := m.output
		outShift := m.outputShift & literalShiftMask
		state := 0
		for i := 0; i < len(data); i++ {
			state = int(trans[state|int(alpha[data[i]])])
			v := &output[state>>outShift]
			lo |= v[0]
			hi |= v[1]
		}
		return
	}
	var state int
	for i := 0; i < len(data); i++ {
		c := data[i]
		next, a, b := m.step(state, c)
		state = int(next)
		lo |= a
		hi |= b
	}
	return
}

// MatchesMasked accepts either an exact or ASCII-folded presence mask.
func (m *LiteralMask) MatchesMasked(data []byte, mask *[4]uint64) (uint64, uint64) {
	if len(data) < m.minLen || !m.Possible(mask) {
		return 0, 0
	}
	return m.Matches(data)
}

// literalPositions is the Shift-And form of a small literal set. One bit
// represents one byte position. Each word's first position is seeded every
// step, independent of the last position of the preceding word. The public
// Step cursor continues to use the AC state, including across chunk splits.
type literalPositions struct {
	accept       [256]uint64
	starts, ends uint64
	result       [64]uint8
}

func compileLiteralPositions(spec []LiteralBit) *literalPositions {
	p := new(literalPositions)
	for _, word := range spec {
		p.appendWord(word.Text, word.Bit, true)
	}
	return p
}

// The caller has already bounded the total length by the register width.
// Case folding belongs to the individual term, not to the input view.
func (p *literalPositions) appendWord(text string, bit int, fold bool) {
	k := bits.Len64(p.ends)
	p.starts |= uint64(1) << k
	for i := 0; i < len(text); i++ {
		c := text[i]
		pos := uint64(1) << k
		p.accept[c] |= pos
		if fold && c|32 >= 'a' && c|32 <= 'z' {
			p.accept[c^32] |= pos
		}
		k++
	}
	p.ends |= uint64(1) << (k - 1)
	p.result[k-1] = uint8(bit)
}

func (p *literalPositions) outputs(seen uint64) (uint64, uint64) {
	var out [2]uint64
	for hit := seen & p.ends; hit != 0; hit &= hit - 1 {
		i := p.result[bits.TrailingZeros64(hit)]
		out[i>>6] |= uint64(1) << (i & 63)
	}
	return out[0], out[1]
}

// LiteralView accumulates the exact alphabet and folded dictionary facts
// of a single view. The zero value starts a new field. Use the same plan
// for all chunks of a field. No source bytes or output buffers are retained.
type LiteralView struct {
	Bits  [2]uint64
	Mask  [4]uint64
	state uint16
}

// Observe advances only over the supplied chunk. Substring matches may
// cross physical chunk boundaries. A delimiter has no special meaning
// unless the caller ends this view and starts another.
func (m *LiteralMask) Observe(a *LiteralView, chunk []byte) {
	state := int(a.state)
	lo, hi := a.Bits[0], a.Bits[1]
	// Adjacent bytes often set bits in the same mask word. Split the
	// independent presence updates across two accumulators, but carry the
	// AC state in byte order and keep both outputs. For short chunks avoid
	// the four-word merge and use the same loop as the odd trailing byte.
	if len(chunk) >= 8 {
		var second [4]uint64
		for len(chunk) >= 2 {
			c, d := chunk[0], chunk[1]
			a.Mask[c>>6] |= 1 << (c & 63)
			second[d>>6] |= 1 << (d & 63)
			next, lo1, hi1 := m.step(state, c)
			last, lo2, hi2 := m.step(int(next), d)
			state = int(last)
			lo |= lo1 | lo2
			hi |= hi1 | hi2
			chunk = chunk[2:]
		}
		a.Mask[0] |= second[0]
		a.Mask[1] |= second[1]
		a.Mask[2] |= second[2]
		a.Mask[3] |= second[3]
	}
	for _, c := range chunk {
		a.Mask[c>>6] |= 1 << (c & 63)
		next, x, y := m.step(state, c)
		state = int(next)
		lo |= x
		hi |= y
	}
	a.Bits, a.state = [2]uint64{lo, hi}, uint16(state)
}

// Terminal returns only literals that end at the field boundary. No
// earlier position can contribute, so inspect at most the longest declared
// spelling. For an active stream the final Step already holds this result.
func (m *LiteralMask) Terminal(data []byte) (lo, hi uint64) {
	if m == nil || len(data) < m.minLen || m.maxLen == 0 {
		return
	}
	if len(data) > m.maxLen {
		data = data[len(data)-m.maxLen:]
	}
	var state int
	for _, b := range data {
		state = int(m.next(state, b))
	}
	v := &m.output[state>>(m.outputShift&literalShiftMask)]
	return v[0], v[1]
}
