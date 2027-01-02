package ragel

import "errors"

// ObserveKVList subscribes to physical and normalized spellings and to
// each unquoted spelling already requested by the surrounding grammar.
// Activation is by field role. A view limit applies to that view alone.
func (b *Builder) ObserveKVList(p *KVListPlan, roles uint64) error {
	if p == nil || roles == 0 {
		return errors.New("ragel: invalid assignment subscription")
	}
	var q scopeProgram
	if old := b.viewTerms.scopes; old != nil {
		if old.list != nil && old.list != p {
			return errors.New("ragel: conflicting assignment plans")
		}
		q = *old
	}
	q.list = p
	q.listRoles |= roles
	b.viewTerms.scopes = &q
	return nil
}

// Capture is a value copy of a previously committed reduction. It never
// resolves a spelling, advances a decoder or constructs a late cursor.
func (p *KVListPlan) Capture(f RegionFacts, v ViewSpec) (KVListObservation, bool) {
	if p == nil || v.Kind != ViewRaw && v.Kind != ViewDecoded && v.Kind != ViewJSON {
		return KVListObservation{}, false
	}
	x := f.scope(v)
	if x == nil || x.list == nil || x.list.plan != p || !x.list.sealed || x.list.result.Width != x.width {
		return KVListObservation{}, false
	}
	return x.list.result, true
}

// Supplying a continuation here transfers ownership of the unit stream.
// An inactive continuation aliases its parent until its first change.
// Deeper layers always consume the parent's event before a child event.
func (r *KVListReader) samePolicy(p *PercentPlan) bool {
	return r != nil && r.plan != nil && p != nil && r.plan.percent != nil && r.plan.percent.options == p.options
}
func (r *KVListReader) attachPrimary(s *percentMaskState, z *percentFollowers) {
	if !r.samePolicy(z.plan) {
		return
	}
	s.list = r
	r.shared[0], r.shared[1] = true, true
	z.strict.list, z.strict.level = r, 1
}
func (r *KVListReader) bindVariants(c *variantStream) {
	c.list = nil
	if r.samePolicy(c.p.Form) && r.plan.limit <= c.p.Tail {
		c.list = r
	}
}

func (r *KVListReader) fork(src *KVListReader) {
	r.Reset(src.plan)
	if src.plan == nil {
		return
	}
	r.cur = src.cur
	if r.cur.blocked || r.cur.width > r.plan.limit {
		return
	}
	if src.cur.last < src.cur.length {
		r.trail = src.trail
	}
	n := src.cur.value.used
	copy(r.bank.fold[:n], src.bank.fold[:n])
	copy(r.bank.exact[:n], src.bank.exact[:n])
	copy(r.bank.slots[:r.cur.facts.Count], src.bank.slots[:r.cur.facts.Count])
	copy(r.commaKeys[0][:r.cur.comma.decoded.i], src.commaKeys[0][:r.cur.comma.decoded.i])
	copy(r.commaKeys[1][:r.cur.comma.raw.i], src.commaKeys[1][:r.cur.comma.raw.i])
	for i := range r.next {
		copy(r.left[i][:src.cur.depths[i].state.n], src.left[i][:src.cur.depths[i].state.n])
		r.inherit(i, &src.next[i])
	}
}
func (r *KVListReader) inherit(i int, t *percentTail) {
	r.next[i].first, r.next[i].next = t.first, t.next
}

// Preserve at most two pending source bytes per layer when an unquoted
// view first diverges. Later events go to its own continuation.
func (s *Scratch) attachEscapedList(z *percentFollowers) {
	z.escaped.list = nil
	if s.scopes == nil {
		return
	}
	r := s.scopes.escaped.list
	if !r.samePolicy(z.plan) {
		return
	}
	z.escaped.list, z.escaped.level = r, 0
	r.shared[0] = z.escaped.active
	if z.alternate.active {
		r.inherit(1, &z.second)
	} else {
		r.inherit(1, &z.strict)
	}
	if s.variants != nil {
		if v := &s.variants.raw.tree[0][2]; v.enabled && v.cursor.list != nil {
			r.inherit(2, &v.cursor)
		}
	}
}
