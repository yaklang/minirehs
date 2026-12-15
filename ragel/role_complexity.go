package ragel

import "math"

// RoleComplexity describes adjacent pairs of the caller's six syntax roles.
// Entropies use bits. Prediction is the empirical fraction of transitions
// explained by the most common successor of each role. For very short
// samples that value can be high even for random input.
type RoleComplexity struct {
	Pairs                                                      int
	Entropy, Bigram, Conditional, Prediction, HeadTailDistance float64
}

var roleXLogX = func() (x [1025]float64) {
	for i := 1; i < len(x); i++ {
		x[i] = float64(i) * math.Log2(float64(i))
	}
	return
}()

func roleCost(n int) float64 {
	if uint(n) < uint(len(roleXLogX)) {
		return roleXLogX[n]
	}
	return float64(n) * math.Log2(float64(n))
}

// RoleComplexity evaluates only counters. Call it after selection to avoid
// computing derived features on discarded regions. No RoleLUT or fewer than
// two bytes yields zero results. HeadTailDistance is total variation.
func (s *StreamStats) RoleComplexity() (out RoleComplexity) {
	if s.BytesTotal < 2 {
		return
	}
	var joint, prior, marginal, dist float64
	var peak, total int
	half := s.BytesTotal / 2
	h, t := 1/float64(half), 1/float64(s.BytesTotal-half)
	for i, x := range s.HeadRoles {
		y := s.TailRoles[i]
		total += x + y
		marginal += roleCost(x + y)
		dist += math.Abs(float64(x)*h - float64(y)*t)
		var row, best int
		for _, a := range s.Trans[6*i : 6*i+6] {
			row += a
			best = max(a, best)
			joint += roleCost(a)
		}
		prior += roleCost(row)
		peak += best
		out.Pairs += row
	}
	if total != s.BytesTotal || out.Pairs != total-1 {
		return RoleComplexity{}
	}
	n := float64(out.Pairs)
	out.Entropy = max(0, (roleCost(total)-marginal)/float64(total))
	out.Bigram = max(0, (roleCost(out.Pairs)-joint)/n)
	out.Conditional = max(0, (prior-joint)/n)
	out.Prediction = float64(peak) / n
	out.HeadTailDistance = dist * .5
	return
}
