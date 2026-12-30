package ragel

import (
	"math"
	"math/bits"
)

// A field width fits in int. Counts never outgrow that width. A
// deterministic sum in alphabet order preserves the narrow spelling's
// rounding across arbitrary cuts and independent forks.
type frequencyTable [256]int

func (t *frequencyTable) entropy(n int) float64 {
	if n < 2 {
		return 0
	}
	var sum float64
	// The two first weights are exactly +0. Include them without
	// branching around every empty or singleton bin.
	for _, count := range t {
		if uint(count) < uint(len(rollupWeight)) {
			sum += rollupWeight[count]
		} else {
			sum += float64(count) * math.Log2(float64(count))
		}
	}
	return max(0, math.Log2(float64(n))-sum/float64(n))
}

// Promote the first occurrence table, including singleton bins. This
// requires neither the original bytes nor a second prefix traversal.
func (r *rollupState) promote() {
	if !r.compactInit {
		clear(r.wide[:])
		return
	}
	gen := uint16(r.gen)
	for i, v := range r.index {
		if v>>8 != gen {
			r.wide[i] = 0
		} else if uint8(v)&rollupMultiple == 0 {
			r.wide[i] = 1
		} else {
			r.wide[i] = bits.OnesCount64(r.positions[v&31])
		}
	}
}

// Only a complete, identically bounded lane can supply this alphabet.
// Short sparse alphabets avoid paying for all empty bins. Iterate the
// set in ascending order so the floating-point result is unchanged.
func (t *frequencyTable) maskedEntropy(n int, alphabet *[4]uint64) float64 {
	if n < 2 {
		return 0
	}
	if alphabet[2]|alphabet[3] != 0 || bits.OnesCount64(alphabet[0])+bits.OnesCount64(alphabet[1]) > 84 {
		return t.entropy(n)
	}
	var sum float64
	for i, mask := range alphabet[:2] {
		for mask != 0 {
			count := t[i*64+(bits.TrailingZeros64(mask)&63)]
			if uint(count) < uint(len(rollupWeight)) {
				sum += rollupWeight[count]
			} else {
				sum += float64(count) * math.Log2(float64(count))
			}
			mask &= mask - 1
		}
	}
	return max(0, math.Log2(float64(n))-sum/float64(n))
}
