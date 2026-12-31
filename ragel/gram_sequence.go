package ragel

// GramSequence subscribes to one raw role whose length is not known until
// its boundary. Only candidate keys are kept. At close we retain the same
// starts as GramStridePlan.Start, without replaying a prefix or a decoder.
// The caller supplies the maximum source width before starting the stream.
// Use the fixed-size reader instead whenever the source width is known.
//
// The active window holds at most seven normalized symbols. Workspace
// beyond that is bounded by limit * 2 * (Max-Min+1) unsigned 16-bit keys.
// Storage is reused across fields. Ownership ends at the next field start.
type GramSequence struct {
	p                         *GramStridePlan
	keys                      []uint16
	role, secondary, selected Role
	limit                     int
	start, n                  int
	window                    uint64
	status                    GrammarStatus
	active, ready, all        bool
}

func (s *GrammarStream) SubscribeOrdered(role Role, p *GramStridePlan, limit int, dst *GramSequence) error {
	if s == nil || s.plan == nil || s.active || s.stats.Fields != 0 || s.sequence != nil || role == 0 || dst == nil || p == nil || p.min == 0 || limit < 0 || limit > int(^uint(0)>>1)/(4*(p.max-p.min+1)) {
		return errGrammarLifecycle
	}
	*dst = GramSequence{p: p, role: role, limit: limit, keys: dst.keys[:0]}
	s.sequence = dst
	return nil
}

// SubscribeValueKeys attaches the same ordered subscription to a value
// component. Call after Project and before reading the first item.
func (p *FormProjection) SubscribeValueKeys(plan *GramStridePlan, limit int, dst *GramSequence) error {
	if p == nil || p.components.keyRole == p.components.valueRole {
		return errGrammarLifecycle
	}
	return p.components.stream.SubscribeOrdered(p.components.valueRole, plan, limit, dst)
}

// SubscribeLastComponentKeys observes the raw suffix after the first
// separator, or the entire component when no separator was present.
// Beginning the suffix discards the pending key column without mixing
// the two identities. Call before reading the first component.
func (p *FormProjection) SubscribeLastComponentKeys(plan *GramStridePlan, limit int, dst *GramSequence) error {
	if err := p.SubscribeValueKeys(plan, limit, dst); err != nil {
		return err
	}
	dst.secondary = p.components.keyRole
	return nil
}

// SubscribeValueKeys excludes framing and any padding excluded by the
// projection itself. A bare item cannot inherit the prior value.
func (p *ListProjection) SubscribeValueKeys(plan *GramStridePlan, limit int, dst *GramSequence) error {
	if p == nil || p.parts.Key.Role == p.parts.Value.Role {
		return errGrammarLifecycle
	}
	return p.stream.SubscribeOrdered(p.parts.Value.Role, plan, limit, dst)
}

func (s *GramSequence) begin(role Role, start int) {
	s.selected = role
	s.active, s.ready = role != 0 && (s.all || role == s.role || role == s.secondary), false
	s.keys = s.keys[:0]
	s.status, s.window, s.start, s.n = 0, 0, start, 0
}

func (s *GramSequence) put(b byte) {
	s.n++
	if s.n > s.limit {
		s.status = Overflow
		return
	}
	p := s.p
	s.window = s.window<<8 | uint64(p.normalize[b])
	if s.n < p.min {
		return
	}
	stride := 2 * (p.max - p.min + 1)
	total := (s.n - p.min + 1) * stride
	if cap(s.keys) < total {
		k := make([]uint16, total, min(max(64, cap(s.keys)*2), s.limit*stride))
		copy(k, s.keys)
		s.keys = k
	} else {
		s.keys = s.keys[:total]
	}
	// The key of width w finishing here belongs to the row starting w
	// positions back. No unfilled cell is ever read, including short tails.
	for w := p.min; w <= min(p.max, s.n); w++ {
		marker := uint64(1) << (w * 8)
		pair := marker | s.window&(marker-1)
		at := (s.n-w)*stride + 2*(w-p.min)
		p.pair(pair, s.keys[at:at+2])
	}
}

func (s *GramSequence) close() {
	s.active, s.ready, s.window = false, true, 0
	if s.status != 0 {
		s.keys = s.keys[:0]
		return
	}
	p := s.p
	r := p.Start(s.n, nil)
	width := 2 * (p.max - p.min + 1)
	used := 0
	for r.next <= s.n-p.min {
		start := r.next * width
		count := 2 * (min(s.n-r.next, p.max) - p.min + 1)
		copy(s.keys[used:used+count], s.keys[start:start+count])
		used += count
		r.advanceStart()
	}
	s.keys = s.keys[:used]
}

// Read returns the committed count and status only for the requested
// role and half-open wire interval. A failed or pending subscription
// publishes no keys. An explicit empty field is a valid empty sequence.
func (s *GramSequence) Read(role Role, start, end int, dst []uint16) (int, GrammarStatus, bool) {
	if s == nil || s.p == nil || s.selected != role || s.start != start || end < start || end-start != s.n {
		return 0, 0, false
	}
	if s.active {
		return 0, Partial, true
	}
	if !s.ready {
		return 0, 0, false
	}
	if s.status != 0 {
		return 0, s.status, true
	}
	if len(dst) < len(s.keys) {
		return 0, Overflow, true
	}
	return copy(dst, s.keys), 0, true
}

// SubscribeOrdered attaches an existing stride declaration to each text
// field of a framed source before any bytes arrive. The reader retains
// only bounded keys, never the source, and reuses the storage at Open.
// The sink must copy the committed keys before returning from CommitField.
func (r *FlowCursor) SubscribeOrdered(p *GramStridePlan, limit int, dst *GramSequence) error {
	if r == nil || r.projection.plan == nil || r.Done() || r.Work().Consumed != 0 || r.projection.stats.Fields != 0 || r.projection.plan.maxFields == 1 {
		return errGrammarLifecycle
	}
	if err := r.machine.stream.SubscribeOrdered(1, p, limit, dst); err != nil {
		return err
	}
	dst.all = true
	return nil
}
