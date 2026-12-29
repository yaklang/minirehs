package ragel

// scopeSymbols attaches length-sensitive events to the existing field AC.
// The shortest match of each kind at a given position is sufficient for
// containment in an open interval. Longer outputs still reach their other
// subscribers. These events never dispatch a machine action.
type scopeSymbols [24]uint8

func (s *scopeSymbols) add(k int, n uint8) {
	if s[k] == 0 || n < s[k] {
		s[k] = n
	}
}
func (s *scopeSymbols) inherit(src *scopeSymbols) {
	for k, n := range src {
		if n != 0 {
			s.add(k, n)
		}
	}
}
func scopeTerm(a []acItem, k int, text string) []acItem {
	return append(a, acItem{keyBytes: []byte(text), entry: acOutEntry{scopedOnly: true, targetIdx: uint16(k)}})
}

// A fork inherits only bounded reducer state and already committed
// symbols. No prefix of the source or derived spelling is fed twice.
type scopeProgram struct {
	elements *ElementPlan
}
type scopeViews struct {
	raw, norm, escaped, percent scopeLane
}
type scopeLane struct {
	plan     *scopeProgram
	ac       *acDFA
	width    int
	done     bool
	elements elementStream
}

func (p *scopeProgram) augment(a []acItem) []acItem {
	if p.elements != nil {
		a = p.elements.augment(a)
	}
	return a
}
func newScopeViews(p *scopeProgram, ac *acDFA) *scopeViews {
	set := new(scopeViews)
	for _, x := range []*scopeLane{&set.raw, &set.norm, &set.escaped, &set.percent} {
		x.ac = ac
		x.plan = p
		if p.elements != nil {
			x.elements.init(p.elements)
		}
	}
	return set
}
func (v *scopeViews) reset() {
	v.raw.start()
	v.norm.start()
}
func (x *scopeLane) start() {
	x.width, x.done = 0, false
	x.elements.reset()
}
func (x *scopeLane) fork(prev *scopeLane) {
	x.width, x.done = prev.width, false
	x.elements.fork(&prev.elements)
}
func (x *scopeLane) push(b byte, state int) {
	i := x.width
	x.width++
	var m *scopeSymbols
	if x.ac.scopes != nil {
		m = x.ac.scopes[state]
	}
	if p := x.plan.elements; p != nil && i < p.spec.Limit {
		x.elements.accept(p, b, i, m)
	}
}
func (x *scopeLane) finish() {
	x.done = true
	if p := x.plan.elements; p != nil && x.width <= p.spec.Limit {
		x.elements.finish(p)
	}
}
func (f RegionFacts) scope(v ViewSpec) *scopeLane {
	sc := f.lane
	if sc == nil || sc.scopes == nil || f.delivery == nil || f.delivery.activeLane != sc ||
		sc.rawTrack.prog == nil || f.width != sc.Stats.BytesTotal || f.length(TrackRaw) == 0 {
		return nil
	}
	p := &sc.rawTrack.prog.viewTerms
	x := &sc.scopes.raw
	n := f.width
	if v.Kind == ViewDecoded {
		if !sc.Stats.HasDecoded || sc.Stats.NormLen == 0 {
			return nil
		}
		x, n = &sc.scopes.norm, sc.Stats.NormLen
	}
	if v.MaxBytes > 0 && n > v.MaxBytes {
		return nil
	}
	switch v.Kind {
	case ViewRaw, ViewDecoded:
	case ViewJSON, ViewPercent:
		if v.Kind == ViewJSON {
			if p.jsonLimit < n {
				return nil
			}
		} else if p.pctLimit < n || !p.samePercent(v.Percent, sc) {
			return nil
		}
		lane, _, ok := p.materialized(sc, v, n)
		if lane != nil {
			if !ok || lane.scope == nil {
				return nil
			}
			x, n = lane.scope, lane.prefix+lane.emitted
		} else if v.Kind == ViewJSON {
			if sc.Stats.Backslashes != 0 || v.JSONStrict && !sc.Stats.ValidUTF8 {
				return nil
			}
		} else if sc.Stats.RawByteMask[0]&(1<<'%') != 0 ||
			v.Percent.options.PlusAsSpace && sc.Stats.RawByteMask[0]&(1<<'+') != 0 ||
			v.Percent.options.RequireUTF8 && !sc.Stats.ValidUTF8 {
			return nil
		}
	default:
		return nil
	}
	if !x.done || x.width != n {
		return nil
	}
	return x
}
