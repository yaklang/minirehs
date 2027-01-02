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
	v, err := compileIntervalIndex(d)
	if err != nil {
		return nil, err
	}
	s.Partitions, s.Intervals = nil, nil
	seg, err := CompileFlowActions(p, s)
	if err != nil {
		return nil, err
	}
	v.segment = seg.boundVariant()
	return v, nil
}

func compileIntervalIndex(d *PartitionActionsSpec) (*partitionActionsPlan, error) {
	if len(d.Prefixes) > 64 {
		return nil, errors.New("ragel: too many leading literals")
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
}

func (v *intervalReader) reset(p *partitionActionsPlan) {
	// Retired children hold capacity only. Reset a live binding exactly
	// once, including after an invalid or overflowing interval.
	if v.segment != nil && v.segment.plan != nil {
		v.segment.reset(nil)
	}
	if v.short != nil && v.short.plan != nil {
		v.short.reset(nil)
	}
	if v.tail != nil && v.tail.plan != nil {
		v.tail.reset(nil)
	}
	if v.long != nil && v.long.plan != nil {
		v.long.reset(nil)
	}
	*v = intervalReader{limits: p, segment: v.segment, short: v.short, long: v.long, tail: v.tail}
}

// Once both significant leading bytes and all anchored prefixes have
// settled only the trailing boundary can change.
func (v *intervalReader) capture(b byte, n int) {
	if v.significant < 2 || v.pending != 0 {
		v.put(b, n)
		return
	}
	v.envelope.Width = n
	if !v.limits.trim[b] {
		v.envelope.Last = b
		v.envelope.Trimmed = n - v.lead + 1
	}
}

// captureClosed advances the interval envelope across src[from:] in O(1)
// trailing time once leading bytes and anchored prefix candidates settle.
func (v *intervalReader) captureClosed(src []byte, from int) {
	j := from
	for j < len(src) && (v.significant < 2 || v.pending != 0) {
		v.put(src[j], j+1)
		j++
	}
	if j >= len(src) {
		return
	}
	v.envelope.Width = len(src)
	trim := &v.limits.trim
	for k := len(src) - 1; k >= j; k-- {
		b := src[k]
		if !trim[b] {
			v.envelope.Last = b
			v.envelope.Trimmed = (k + 1) - v.lead + 1
			return
		}
	}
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
	a.state.ensureIntervals()
	return a.state.intervals.envelope, true
}

// A predecessor can activate the prefix budget on the next interval.
// A repeated ordinal is rejected before any work is dispatched.
func (a FlowActions) interval(i int, ctx ContextFlag, constrained bool) (FlowActions, bool) {
	if a.Status() != 0 || a.state.plan.intervals == nil {
		return FlowActions{}, false
	}
	x := a.state
	x.ensureIntervals()
	r := x.intervals
	if r == nil {
		return FlowActions{}, false
	}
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
	if r.tail != nil && r.tail.plan != nil {
		r.tail.reset(nil)
	}
	if r.short != nil && r.short.plan != nil {
		r.short.reset(nil)
	}
	if r.long != nil && r.long.plan != nil {
		r.long.reset(nil)
	}
	seg.commitRange(x, r.limits.segment, r, ctx, part.Start, part.End, constrained)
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

// prefixView is memoized for the two declared cut policies. A prefix
// equal to the original interval aliases it, including its decoder state.
func (a FlowActions) prefixView(short bool) (FlowActions, bool) {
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
	if x.dirDeferred || x.directory == nil || len(x.directory.pages) == 0 {
		n = prefixLengthDirect(p, x.raw, n)
	} else {
		n = x.directory.prefixLength(p, x.origin, n)
	}
	if n <= 0 {
		return a, true
	}
	// Two clipped declarations may converge on the same origin and
	// independent EOF. They have the same program and initial context.
	other := r.short
	if short {
		other = r.long
	}
	if other != nil && other.plan != nil && len(other.raw) == n {
		return FlowActions{other}, true
	}
	if *child == nil {
		*child = new(flowActionReader)
	}
	q := *child
	q.commitRange(x, p.segment, nil, 0, 0, n, false)
	r.locals++
	r.localBytes += q.cursor
	return FlowActions{q}, true
}

// tailView selects the declared short suffix with independent
// boundaries. The same request within an ordinal shares the reduction.
// The offset is relative to the interval, including when it aliases it.
func (a FlowActions) tailView() (FlowActions, int, bool) {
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
		q.commitRange(x, r.limits.segment, nil, x.init, start, len(x.raw), false)
		r.locals++
		r.localBytes += q.cursor
	}
	return FlowActions{q}, start, true
}
