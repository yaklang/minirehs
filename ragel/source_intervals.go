package ragel

import "errors"

// WithSourceIntervals requests the primary spacing policy on the physical
// spelling when runs are reduced. Unreduced sampled spellings use
// the regular action column. No alternate document lexical pass is scheduled.
func (p *FlowActionPlan) WithSourceIntervals() (*FlowActionPlan, error) {
	if p == nil || p.views == 0 || p.parts == nil || p.intervals == nil || p.selection == nil || p.selection.source != nil || p.selection.originalAtMinimum || p.options.ContentMinBytes != 0 || p.selection.Minimum <= p.parts.Short {
		return nil, errors.New("ragel: incompatible source interval subscription")
	}
	q, sel, cuts := *p, *p.selection, *p.parts
	// Keep the primary automaton live across the wider cut threshold, in
	// case a later reduction needs its frontier. Do not replay its prefix.
	cuts.retainPrimary = true
	q.parts = &cuts
	physical := cuts
	physical.WideTarget = physical.Target
	source := &FlowActionPlan{prog: p.prog, parts: &physical, intervals: p.intervals, max: sel.MaxPending}
	if sel.sample != nil {
		source.max = sel.sample.MaxSource
	}
	sel.source = source
	q.selection = &sel
	return &q, nil
}

// SourceIntervalSubscriber is separate from the model fold. Its ordered
// events are issued only for a different spelling. A failed lane terminates
// with a nonzero status, without replay or replacement of the selected row.
type SourceIntervalSubscriber interface {
	BeginSourceIntervals(FlowOutput)
	SourceIntervalContext(Partition) (ContextFlag, bool)
	ObserveSourceInterval(Partition, FlowActions)
	EndSourceIntervals(GrammarStatus)
}

// The physical branch forks at the unconsumed prefix. All committed cuts,
// pending quotes and coordinate markers are value states inherited once.
func (r *flowActionReader) openIntervals(a *flowActionReader) {
	if a.cursor != 0 || a.parts == nil || a.directory == nil || len(a.raw) > r.plan.max {
		r.status = Invalid
		return
	}
	if r.parts == nil {
		r.parts = new(partitionCursor)
	}
	if r.intervals == nil {
		r.intervals = new(intervalReader)
	}
	if r.directory == nil {
		r.directory = new(rangeDirectory)
	}
	r.intervals.reset(r.plan.intervals)
	r.directory.inherit(a.directory)
	r.parts.reset(r.plan.parts)
	r.parts.at = a.parts.at
	r.parts.primary.inherit(&a.parts.primary)
	r.parts.primary.plan = r.plan.parts
	r.raw = append(r.raw[:0], a.raw...)
}

// The child directory and primary spacing advance together. The source
// spelling has no whole-field consumer, decoder, or redundant lexer.
func (r *flowActionReader) intervalByte(b byte, n int) {
	r.directory.put(r.plan.intervals, b, n-1)
	if n > r.plan.parts.Short && n&15 == 0 {
		r.parts.advance(r.raw, false)
	}
}

func (r *flowActionReader) deliverIntervals(s SourceIntervalSubscriber, stats *FlowStats, o FlowOutput) {
	if r.status != 0 {
		s.EndSourceIntervals(r.status)
		return
	}
	r.parts.finish(r.raw, SurfaceFacts{})
	cuts := r.parts.facts
	if cuts.Status != 0 || cuts.Count() == 0 {
		s.EndSourceIntervals(cuts.Status | Invalid)
		return
	}
	s.BeginSourceIntervals(o)
	x := r.intervals
	if x.segment == nil {
		x.segment = new(flowActionReader)
	}
	seg := x.segment
	for _, part := range cuts.parts {
		ctx, active := s.SourceIntervalContext(part)
		if !active {
			continue
		}
		seg.commitRange(r, x.limits.segment, x, ctx, part.Start, part.End, false)
		stats.SourceStarts++
		stats.SourceBytes += seg.cursor
		if seg.status != 0 {
			s.EndSourceIntervals(seg.status)
			return
		}
		s.ObserveSourceInterval(part, FlowActions{seg})
	}
	s.EndSourceIntervals(0)
}
