package ragel

import "math"

// A field width fits in int. Counts never outgrow that width. A
// deterministic sum in alphabet order preserves the narrow spelling's
// rounding across arbitrary cuts and independent forks.
type frequencyTable [256]int

func (t *frequencyTable) entropy(n int) float64 {
	if n < 2 {
		return 0
	}
	var sum float64
	for _, count := range t {
		if count < 2 {
			continue
		}
		if count < len(rollupWeight) {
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
	for i, k := range r.index {
		if k == 0 {
			r.wide[i] = 0
		} else if k&rollupMultiple == 0 {
			r.wide[i] = 1
		} else {
			r.wide[i] = int(r.bins[k&31].frequency)
		}
	}
}
