package ragel

import "errors"

// PartitionActionsSpec selects per-interval action ownership. Prefixes
// are anchored at the first non-trim byte. Limits are independent EOF
// views, never arbitrary read access to the input.
type PartitionActionsSpec struct {
	Trim, EscapeSet       string
	Prefixes              []string
	ShortLimit, LongLimit int
	// ShortEscapeScale applies an optional density test over the short
	// prefix. With scale k, at least ceil(ShortLimit/k) escape symbols
	// select the short decoding budget on a constrained interval.
	ShortEscapeScale int
	Continuation     byte
	EncodingWidth    int
	TrimUTF8         bool
}

type partitionActionsPlan struct {
	trim, escapes           [256]bool
	literals                []string
	prefix, extended, scale int
	continued               byte
	width                   int
	utf8                    bool
	segment                 *FlowActionPlan
}

func compilePartitionActions(p *Program, s FlowActionSpec) (*partitionActionsPlan, error) {
	d := s.Intervals
	if d.ShortEscapeScale < 0 || d.ShortEscapeScale > d.ShortLimit || s.Partitions == nil || d.ShortLimit <= 0 || d.LongLimit < d.ShortLimit || d.LongLimit > s.MaxBytes || d.EncodingWidth < 0 || d.EncodingWidth > 8 || len(d.Prefixes) > 64 {
		return nil, errors.New("ragel: invalid interval subscription")
	}
	v := &partitionActionsPlan{scale: d.ShortEscapeScale, prefix: d.ShortLimit, extended: d.LongLimit, continued: d.Continuation, width: d.EncodingWidth, utf8: d.TrimUTF8}
	for i := range d.Trim {
		v.trim[d.Trim[i]] = true
	}
	for i := range d.EscapeSet {
		v.escapes[d.EscapeSet[i]] = true
	}
	for _, lit := range d.Prefixes {
		if len(lit) == 0 || len(lit) > 32 {
			return nil, errors.New("ragel: invalid leading literal")
		}
		v.literals = append(v.literals, lit)
	}
	s.Partitions, s.Intervals = nil, nil
	seg, err := CompileFlowActions(p, s)
	if err != nil {
		return nil, err
	}
	v.segment = seg
	return v, nil
}

// Envelope is a reduction over the unbroken parent spelling. Second is
// the next non-trim symbol, irrespective of the intervening padding.
type PartitionEnvelope struct {
	First, Second, Last byte
	Width, Trimmed      int
	Starts              uint64
}
type intervalReader struct {
	limits                           *partitionActionsPlan
	envelope                         PartitionEnvelope
	lead, significant, index         int
	pending                          uint64
	segment, short, long, tail       *flowActionReader
	count, bytes, locals, localBytes int
	bound                            *FlowStats
}

func (v *intervalReader) reset(p *partitionActionsPlan) {
	if v.segment != nil {
		v.segment.reset(nil)
	}
	if v.short != nil {
		v.short.reset(nil)
	}
	if v.tail != nil {
		v.tail.reset(nil)
	}
	if v.long != nil {
		v.long.reset(nil)
	}
	*v = intervalReader{limits: p, segment: v.segment, short: v.short, long: v.long, tail: v.tail}
}
func (v *intervalReader) put(b byte, n int) {
	p, e := v.limits, &v.envelope
	e.Width = n
	if !p.trim[b] {
		if v.significant == 0 {
			e.First = b
			v.lead = n
			v.pending = uint64(1)<<uint(len(p.literals)) - 1
		} else if v.significant == 1 {
			e.Second = b
		}
		v.significant++
		e.Last = b
		e.Trimmed = n - v.lead + 1
	}
	if v.pending != 0 {
		i := n - v.lead
		for k, lit := range p.literals {
			bit := uint64(1) << k
			if v.pending&bit == 0 {
				continue
			}
			if !partEqual(b, lit[i]) {
				v.pending &^= bit
			} else if i+1 == len(lit) {
				e.Starts |= bit
				v.pending &^= bit
			}
		}
	}
}
func partEqual(a, b byte) bool { return a == b || a|32 == b|32 && partAlpha(a) }
func (a FlowActions) Envelope() (PartitionEnvelope, bool) {
	if a.Status() != 0 || a.state.plan.intervals == nil {
		return PartitionEnvelope{}, false
	}
	return a.state.intervals.envelope, true
}

// NextPartition is a forward-only delivery. Its result is borrowed until
// the next interval. A repeated request for the same ordinal is rejected.
// Context is the selected predecessor state, never a borrowed input.
func (a FlowActions) NextPartition(i int, ctx ContextFlag) (FlowActions, bool) {
	return a.NextPartitionWithLimit(i, ctx, false)
}

// NextPartitionWithLimit allows a predecessor to request the compiled
// prefix density check. It never changes the physical interval.
func (a FlowActions) NextPartitionWithLimit(i int, ctx ContextFlag, constrained bool) (FlowActions, bool) {
	if a.Status() != 0 || a.state.plan.intervals == nil {
		return FlowActions{}, false
	}
	x := a.state
	r := x.intervals
	f := x.parts.facts
	if f.Status != 0 || i != r.index || len(f.parts) < 2 || i >= len(f.parts) {
		return FlowActions{}, false
	}
	part := f.parts[i]
	r.index++
	if r.segment == nil {
		r.segment = new(flowActionReader)
	}
	seg := r.segment
	seg.resetContext(r.limits.segment, ctx)
	seg.local = r
	if constrained && r.limits.scale > 0 && part.End-part.Start > r.limits.prefix && r.limits.prefix < seg.plan.loop.decodeCap {
		seg.decode.probe = r.limits.prefix
		seg.decode.target = 1 + (r.limits.prefix-1)/r.limits.scale
	}
	if r.tail != nil {
		r.tail.reset(nil)
	}
	if r.short != nil {
		r.short.reset(nil)
	}
	if r.long != nil {
		r.long.reset(nil)
	}
	for _, b := range x.raw[part.Start:part.End] {
		seg.put(b)
	}
	seg.close(false, part.End-part.Start)
	r.count++
	r.bytes += seg.cursor
	return FlowActions{seg}, true
}
func (a FlowActions) FinalContext() ContextFlag {
	if a.Status() != 0 || a.state.partitioned {
		return 0
	}
	return a.state.lane.rawTrack.ctx
}

// PartitionPrefix is memoized for the two declared cut policies. A prefix
// equal to the original interval aliases it, including its decoder state.
func (a FlowActions) PartitionPrefix(short bool) (FlowActions, bool) {
	if a.Status() != 0 || a.state.local == nil {
		return FlowActions{}, false
	}
	x := a.state
	r := x.local
	p := r.limits
	child, n := &r.long, p.extended
	if short {
		child, n = &r.short, p.prefix
	}
	if n >= len(x.raw) {
		return a, true
	}
	if *child != nil && (*child).plan != nil {
		return FlowActions{*child}, true
	}
	if p.utf8 {
		for n > 0 && x.raw[n]&0xc0 == 0x80 {
			n--
		}
	}
	if n >= p.width-1 {
		for k := 1; k < p.width; k++ {
			if x.raw[n-k] == p.continued {
				n -= k
				break
			}
		}
	}
	if n <= 0 {
		return a, true
	}
	if *child == nil {
		*child = new(flowActionReader)
	}
	q := *child
	q.reset(p.segment)
	for _, b := range x.raw[:n] {
		q.put(b)
	}
	q.close(false, n)
	r.locals++
	r.localBytes += q.cursor
	return FlowActions{q}, true
}

// PartitionTail selects the declared short suffix with independent
// boundaries. The same request within an ordinal shares the reduction.
// The offset is relative to the interval, including when it aliases it.
func (a FlowActions) PartitionTail() (FlowActions, int, bool) {
	if a.Status() != 0 || a.state.local == nil {
		return FlowActions{}, 0, false
	}
	x := a.state
	r := x.local
	start := len(x.raw) - r.limits.prefix
	if start <= 0 {
		return a, 0, true
	}
	if r.tail == nil {
		r.tail = new(flowActionReader)
	}
	q := r.tail
	if q.plan == nil {
		q.resetContext(r.limits.segment, x.init)
		for _, b := range x.raw[start:] {
			q.put(b)
		}
		q.close(false, len(x.raw)-start)
		r.locals++
		r.localBytes += q.cursor
	}
	return FlowActions{q}, start, true
}
