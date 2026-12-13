package ragel

import "math/bits"

// SyntaxRelations measures consecutive structural completions within
// each language and scope. Relations do not join a recognized HTTP head
// to its body. A parent contains the previous interval strictly. A
// sibling follows it without overlap. These are local measurements,
// independent of a particular full parser's choice of intermediate nodes.
// Gap moments use only sibling pairs, including touching intervals.
type SyntaxRelations struct {
	Nodes, Parents, Siblings, RoleChanges                    uint32
	MaxSpan, MaxGap                                          uint32
	SpanBytes, ParentLead, ParentTrail, GapBytes, GapSquares uint64
}

func (s *SyntaxState) relate(e SyntaxEvent) {
	i := bits.TrailingZeros8(uint8(e.Language))
	a := s.previous[i]
	r := &s.out.Relations
	width := e.To - e.From
	r.Nodes++
	r.SpanBytes += uint64(width)
	r.MaxSpan = max(r.MaxSpan, width)
	if a.To != 0 {
		if e.Role != a.Role {
			r.RoleChanges++
		}
		if e.From <= a.From && a.To <= e.To && (a.From != e.From || e.To != a.To) {
			r.Parents++
			r.ParentLead += uint64(a.From - e.From)
			r.ParentTrail += uint64(e.To - a.To)
		} else if e.From >= a.To {
			gap := e.From - a.To
			r.Siblings++
			r.GapBytes += uint64(gap)
			r.GapSquares += uint64(gap) * uint64(gap)
			r.MaxGap = max(r.MaxGap, gap)
		}
	}
	s.previous[i] = e
}

// GapVariance returns the population variance of distances between
// neighboring disjoint structures, in squared bytes.
func (r *SyntaxRelations) GapVariance() float64 {
	if r.Siblings < 2 {
		return 0
	}
	n := float64(r.Siblings)
	mean := float64(r.GapBytes) / n
	return max(0, float64(r.GapSquares)/n-mean*mean)
}
