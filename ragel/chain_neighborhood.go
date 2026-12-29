package ragel

import "errors"

// NeighborhoodClass is a bounded ASCII production at an endpoint. Each
// class occupies the bit at its declaration index. Whole requires the
// actual end of the interval, never just the end of the lookaround budget.
type NeighborhoodClass struct {
	Expression string
	Limit      int
	Whole      bool
}

// NeighborhoodSpec observes a single ordered chain completion. Before and
// Trailing run backwards from its start and end. Leading and After run
// forwards from those same positions. First and Last start at the field
// edges and face inward. Leading and Trailing stay inside the match.
type NeighborhoodSpec struct {
	Tracks                                        TrackMask
	MinWidth, MinBefore                           int
	Before, After, Leading, Trailing, First, Last []NeighborhoodClass
}

type neighborhoodProbe struct {
	classifier *ASCIIClassifier
	masks      []uint64
	whole      uint64
}
type NeighborhoodPlan struct {
	tracks                                        TrackMask
	minWidth, minBefore                           int
	before, after, leading, trailing, first, last neighborhoodProbe
}

func (p *neighborhoodProbe) compile(spec []NeighborhoodClass, maximum int) error {
	if len(spec) == 0 {
		return nil
	}
	if len(spec) > 64 {
		return errors.New("ragel: too many neighborhood classes")
	}
	expr := make([]string, len(spec))
	limit := 0
	for i, v := range spec {
		if v.Limit < 1 || v.Limit > maximum || v.Expression == "" {
			return errors.New("ragel: invalid neighborhood width")
		}
		limit = max(limit, v.Limit)
		expr[i] = v.Expression
		if v.Whole {
			p.whole |= 1 << i
		}
	}
	c, e := CompileASCIIClassifier(expr, 512)
	if e != nil {
		return e
	}
	p.classifier = c
	p.masks = make([]uint64, limit)
	for i, v := range spec {
		for j := 0; j < v.Limit; j++ {
			p.masks[j] |= 1 << i
		}
	}
	return nil
}

func CompileNeighborhood(s NeighborhoodSpec) (*NeighborhoodPlan, error) {
	if s.Tracks == 0 || s.Tracks&^TrackMaskAll != 0 || s.MinWidth < 0 || s.MinBefore < 0 {
		return nil, errors.New("ragel: invalid neighborhood scope")
	}
	p := &NeighborhoodPlan{tracks: s.Tracks, minWidth: s.MinWidth, minBefore: s.MinBefore}
	for _, q := range []struct {
		p    *neighborhoodProbe
		spec []NeighborhoodClass
		max  int
	}{
		{&p.before, s.Before, 96}, {&p.after, s.After, 96}, {&p.leading, s.Leading, 8}, {&p.trailing, s.Trailing, 8}, {&p.first, s.First, 8}, {&p.last, s.Last, 8},
	} {
		if e := q.p.compile(q.spec, q.max); e != nil {
			return nil, e
		}
	}
	return p, nil
}

// inspect is used only for a committed left context or a fixed endpoint.
// A right context instead subscribes to the next events of the same cursor.
func (p *neighborhoodProbe) inspect(src []byte, reverse bool) uint64 {
	state := uint16(1)
	var seen uint64
	for i := 0; i < min(len(src), len(p.masks)); i++ {
		j := i
		if reverse {
			j = len(src) - 1 - i
		}
		state = p.classifier.next[state][src[j]]
		if state == 0 {
			break
		}
		mask := p.masks[i]
		if i+1 < len(src) {
			mask &^= p.whole
		}
		seen |= p.classifier.output[state] & mask
	}
	return seen
}

type neighborhoodBinding struct {
	p     *NeighborhoodPlan
	chain ChainID
	sub   SubMachineID
}

// ObserveNeighborhood is inactive without CollectChainPositions. A second
// independent completion invalidates the proof even if both have the same
// classes. Equal-end ties follow the earliest start of the chain frontier.
func (b *Builder) ObserveNeighborhood(c ChainID, p *NeighborhoodPlan) error {
	if int(c) >= len(b.chains) || p == nil || p.tracks == 0 {
		return errors.New("ragel: invalid neighborhood binding")
	}
	for _, v := range b.neighborhoods {
		if v.chain == c {
			if v.p == p {
				return nil
			}
			return errors.New("ragel: conflicting chain neighborhoods")
		}
	}
	if len(b.trackStateSpecs) >= MaxSubMachines {
		return errors.New("ragel: insufficient neighborhood slots")
	}
	id := b.RegisterTrackState("neighborhood_"+b.chains[c].name, false, func() TrackState { return &neighborhoodCursor{p: p} })
	b.neighborhoods = append(b.neighborhoods, neighborhoodBinding{p, c, id})
	return nil
}

// NeighborhoodFacts contains no aliases to a field or scanner.
type NeighborhoodFacts struct{ Before, After, Leading, Trailing, First, Last uint64 }

type neighborhoodCursor struct {
	p                *NeighborhoodPlan
	facts            NeighborhoodFacts
	state            uint16
	start, end, next int
	ready, gap       bool
}

func (q *neighborhoodCursor) Reset() { *q = neighborhoodCursor{p: q.p, state: 1} }

func (b *neighborhoodBinding) activate(t *trackRuntime, view []byte, a, z int) {
	if b == nil || t.positions.state != positionsOn || b.p.tracks&(1<<t.trackKind) == 0 {
		return
	}
	bit := uint64(1) << b.sub
	if t.skipSubMask&bit != 0 || int(b.sub) >= len(t.subs) {
		return
	}
	q, ok := t.subs[b.sub].(*neighborhoodCursor)
	if !ok {
		return
	}
	if t.subEnteredMask&bit != 0 && q.end != z {
		t.activeSubMask &^= bit
		q.ready = false
		return
	}
	if a < b.p.minBefore || z <= a || z > len(view) || z-a < b.p.minWidth {
		return
	}
	q.Reset()
	q.start, q.end, q.next = a, z, z
	q.facts.Before = b.p.before.inspect(view[:a], true)
	q.facts.Leading = b.p.leading.inspect(view[a:z], false)
	q.facts.Trailing = b.p.trailing.inspect(view[a:z], true)
	t.subEnteredMask |= bit
	t.freshSubs &^= bit
	if len(b.p.after.masks) > 0 {
		t.activeSubMask |= bit
	}
}

func (s *neighborhoodCursor) Step(c *ActionCtx, b byte) bool {
	if c.mFrom != s.next {
		// A preceding completion with delayed dispatch cannot publish a
		// right window with a gap. Do not fetch the missing bytes at EOF.
		s.gap = true
		return false
	}
	q := &s.p.after
	i := s.next - s.end
	s.next++
	s.state = q.classifier.next[s.state][b]
	if s.state == 0 {
		return false
	}
	s.facts.After |= q.classifier.output[s.state] & q.masks[i] &^ q.whole
	return i+1 < len(q.masks)
}
func (s *neighborhoodCursor) OnEOF(c *ActionCtx) {
	if s.gap || s.end > len(c.trackBuf) || s.end <= s.start {
		return
	}
	q := &s.p.after
	if len(q.masks) != 0 && s.next < c.TrackLen() && s.state != 0 && s.next-s.end < len(q.masks) {
		return
	}
	if n := s.next - s.end; n > 0 && s.state != 0 && s.next == c.TrackLen() {
		s.facts.After |= q.classifier.output[s.state] & q.masks[n-1] & q.whole
	}
	s.facts.First = s.p.first.inspect(c.trackBuf, false)
	s.facts.Last = s.p.last.inspect(c.trackBuf, true)
	s.ready = true
}

func (a *ActionFacts) Neighborhood(t TrackKind, c ChainID, p *NeighborhoodPlan) (NeighborhoodFacts, bool) {
	r := a.track(t)
	if r == nil || r.prog == nil || p == nil || int(c) >= len(r.prog.nearByChain) || r.unfencedHits[c] != 1 || r.positions.state != positionsOn {
		return NeighborhoodFacts{}, false
	}
	b := r.prog.nearByChain[c]
	if b == nil || b.p != p || r.subEnteredMask&(1<<b.sub) == 0 {
		return NeighborhoodFacts{}, false
	}
	q := r.subs[b.sub].(*neighborhoodCursor)
	if !q.ready || q.start != int(r.unfencedSpanFrom[c]) || q.end != int(r.unfencedSpanTo[c]) {
		return NeighborhoodFacts{}, false
	}
	return q.facts, true
}
