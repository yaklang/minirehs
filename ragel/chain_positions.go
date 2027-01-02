package ragel

import "math"

// ChainPositions summarizes full, unfenced chain matches in one track.
// Intervals are half open, in that track's byte coordinates. Use TrackRawRange
// before comparing evidence across tracks. A partial chain contributes
// nothing, even when TrackUnfencedSpan reports progress.
//
// All chains completing at the same byte are one observation, with the
// earliest start. Disjoint counts a maximum set of non-overlapping intervals
// after this merge. Disjoint matches need not be semantically independent.
type ChainPositions struct {
	Count, Disjoint                      uint32
	FirstFrom, FirstTo, LastFrom, LastTo int32
	// DistanceSum sums end-to-end distances over unordered pairs.
	// GapSquares sums squared distances between consecutive ends.
	DistanceSum, GapSquares uint64
	// Incomplete marks an out-of-order/invalid event or more than 65535
	// distinct ends. Do not infer absence from this partial result.
	Incomplete bool
}

// MeanDistance returns the mean absolute pair distance in bytes. The
// second result distinguishes too few positions from a measured distance.
func (s ChainPositions) MeanDistance() (float64, bool) {
	if s.Incomplete || s.Count < 2 {
		return 0, false
	}
	n := uint64(s.Count)
	return float64(s.DistanceSum) / float64(n*(n-1)/2), true
}

// GapVariance returns the population variance of adjacent end gaps in
// squared bytes. At least two gaps are needed to measure dispersion.
func (s ChainPositions) GapVariance() (float64, bool) {
	if s.Incomplete || s.Count < 3 {
		return 0, false
	}
	n := float64(s.Count - 1)
	mean := (float64(s.LastTo) - float64(s.FirstTo)) / n
	return math.Max(0, float64(s.GapSquares)/n-mean*mean), true
}

// Position collection is opt-in. This pointer-free layout is shared with
// ragel_c_positions. Reset touches the count and mode alone. A first hit
// initializes every other member, even after a scratch or lane is reused.
type chainPositions struct {
	sum, distance, squares                     uint64
	firstFrom, firstTo, lastFrom, lastTo, free int32
	count, chosen, state                       uint32
}

const (
	positionsOff = iota
	positionsOn
	positionsPartial
)

func (p *chainPositions) reset(enabled bool) {
	p.count = 0
	p.state = positionsOff
	if enabled {
		p.state = positionsOn
	}
}

func (p *chainPositions) add(from, to int32) {
	if p.state != positionsOn {
		return
	}
	if from < 0 || to <= from || p.count != 0 && to < p.lastTo {
		p.state = positionsPartial
		return
	}
	if p.count == 0 {
		*p = chainPositions{sum: uint64(to), firstFrom: from, firstTo: to, lastFrom: from, lastTo: to, count: 1, state: positionsOn}
		return
	}
	if to == p.lastTo {
		if from < p.lastFrom {
			p.lastFrom = from
			if p.count == 1 {
				p.firstFrom = from
			}
		}
		return
	}
	if p.count == math.MaxUint16 {
		p.state = positionsPartial
		return
	}
	// Earliest finish first. Delay commitment until every alias at the
	// previous end has had a chance to widen that interval.
	if p.lastFrom >= p.free {
		p.free = p.lastTo
		p.chosen++
	}
	// Ends are ordered, positive int32. Both C(65535,2)*MaxInt32
	// and the square of the sum of all gaps fit in uint64.
	gap := uint64(to - p.lastTo)
	p.distance += uint64(p.count)*uint64(to) - p.sum
	p.sum += uint64(to)
	p.squares += gap * gap
	p.count++
	p.lastFrom, p.lastTo = from, to
}

// TrackChainPositions returns an independent snapshot, or false for a
// missing track or disabled collection. A present track with no complete
// match has Count zero. It does not report decoder or input truncation.
func (sc *Scratch) TrackChainPositions(tr TrackKind) (ChainPositions, bool) {
	if sc == nil || tr > TrackBase64 {
		return ChainPositions{}, false
	}
	return chainPositionSnapshot(sc.trackPtr(tr))
}

// ChainPositions returns the same immutable span summary as
// Scratch.TrackChainPositions without granting access to track contents.
// An absent track or a disabled collector is distinct from zero matches.
func (a *ActionFacts) ChainPositions(tr TrackKind) (ChainPositions, bool) {
	return chainPositionSnapshot(a.track(tr))
}

func chainPositionSnapshot(t *trackRuntime) (ChainPositions, bool) {
	if t == nil || t.positions.state == positionsOff {
		return ChainPositions{}, false
	}
	p := &t.positions
	out := ChainPositions{Count: p.count, Incomplete: p.state == positionsPartial}
	if p.count != 0 {
		out.FirstFrom, out.FirstTo = p.firstFrom, p.firstTo
		out.LastFrom, out.LastTo = p.lastFrom, p.lastTo
		out.DistanceSum, out.GapSquares = p.distance, p.squares
		out.Disjoint = p.chosen
		if p.lastFrom >= p.free {
			out.Disjoint++
		}
	}
	return out, true
}
