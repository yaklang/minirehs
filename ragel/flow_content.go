package ragel

import "errors"

// WithContent compiles a detailed statistics subscriber on the field lane.
// Windows consume the same entropy measurements as the scalar subscriber.
// Derived partitions and local windows do not inherit this subscription.
func (p *FlowActionPlan) WithContent() (*FlowActionPlan, error) {
	if p == nil || p.prog == nil || (p.selection != nil && p.selection.source != nil && p.selection.source.parts != nil) || !p.options.CollectMorphology || p.options.RoleLUT == nil {
		return nil, errors.New("ragel: detailed content requires a classified field")
	}
	if p.options.ContentMinBytes == 1 {
		return p, nil
	}
	q := *p
	q.options.ContentMinBytes = 1
	q.loop = p.prog.laneKernel(&q.options)
	q.loop.native = false
	if p.long != nil {
		variant, err := p.long.WithContent()
		if err != nil {
			return nil, err
		}
		q.long = variant
	}
	if p.selection != nil {
		sel := *p.selection
		// A distinct source needs no syntax partitions, samples or child
		// windows. The raw entropy subscriber lives on its action cursor.
		full := FlowActionPlan{prog: p.prog, options: q.options, max: sel.MaxPending, limit: p.limit}
		if sel.sample != nil {
			full.max = sel.sample.MaxSource
		}
		full.options.EnableWindowEntropy = p.windows != nil
		full.loop = p.prog.laneKernel(&full.options)
		full.loop.native = false
		if q.long != nil {
			long := full
			long.options.SkipSubMachines = q.long.options.SkipSubMachines
			long.loop = p.prog.laneKernel(&long.options)
			long.loop.native = false
			full.long = &long
		}
		sel.source = &full
		q.selection = &sel
	}
	return &q, nil
}

// SourceActions returns the independent, unreduced spelling requested by
// WithContent. Equal spellings borrow the very same action lane. There is
// no access to the wire and no deferred evaluation behind this method.
func (o FlowOutput) SourceActions() (FlowActions, bool) {
	a, ok := o.Actions()
	if !ok || a.state.plan.options.ContentMinBytes == 0 {
		return FlowActions{}, false
	}
	if !o.field.selActive {
		if a.state.partitioned {
			return FlowActions{}, false
		}
		return a, true
	}
	v := o.field.selection
	if v != nil && v.minimumSource {
		return FlowActions{v.minimum}, true
	}
	if v != nil && v.sourceActive {
		return FlowActions{v.source}, true
	}
	if a.state.partitioned || v != nil && (v.report.Sampled || v.report.Reduced) {
		return FlowActions{}, false
	}
	return a, true
}

// forkSource is entered only once the two views actually diverge. The
// prefix is still pending (the partition program has not consumed it).
// The bounded decoder inherits the progress of that prefix. A sampler may
// own the rest of the undecided prefix, but has not dispatched any of it.
func (v *actionSelection) forkSource(a *flowActionReader) {
	if v.sourceActive {
		return
	}
	a.materializeFull()
	v.sourceActive = true
	if v.source == nil {
		v.source = new(flowActionReader)
	}
	r := v.source
	r.plan, r.init = v.plan.source, a.init
	if r.plan.parts != nil {
		r.openIntervals(a)
	} else {
		if r.owner != r.plan.prog {
			r.owner = r.plan.prog
			r.lane, _ = r.owner.newScratch(false)
		}
		if r.lane == nil || a.cursor != 0 || len(a.raw) > r.plan.max {
			r.status = Invalid
			return
		}
		r.raw = append(r.raw[:0], a.raw...)
		r.short, r.decode = a.short, a.decode
	}
	for _, b := range v.sampler.suffix {
		r.sourceByte(b)
	}
	for _, b := range v.pending {
		r.sourceByte(b)
	}
}
func (r *flowActionReader) sourceByte(b byte) {
	n := len(r.raw) + 1
	if r.status != 0 || n > r.plan.max {
		r.status |= Overflow
		r.dropped++
		return
	}
	r.raw = append(r.raw, b)
	if r.plan.parts != nil {
		r.intervalByte(b, n)
		return
	}
	if r.plan.options.EnableInlineDecode && n <= r.plan.loop.decodeCap {
		r.short.push(b, n)
		r.decode.put(nil, b, n)
	}
}
func (r *flowActionReader) sealSource(gap bool, width int) {
	if r.status != 0 {
		return
	}
	if gap || len(r.raw) != width || width == 0 {
		r.status = Invalid
		return
	}
	p := r.plan
	if p.long != nil && width > p.limit {
		p = p.long
		r.plan = p
	}
	r.state = scanLoopVars{}
	p.prog.prepareLane(r.raw, r.init, &p.options, r.lane, &r.state, false, regionAuto, &p.loop)
	r.advance(width)
	r.seal()
}

// CopySourceViews detaches only already-materialized derived bytes of the
// unreduced spelling during delivery. This is for explicit offline exports.
// Neither an inactive subscription nor an expired delivery is evaluated.
func (o FlowOutput) CopySourceViews(dst *DerivedViews) bool {
	if dst == nil {
		return false
	}
	*dst = DerivedViews{}
	a, ok := o.SourceActions()
	if !ok || a.state.lane == nil {
		return false
	}
	dst.Normalized = append([]byte(nil), a.state.lane.NormBytes()...)
	dst.Base64 = append([]byte(nil), a.state.lane.B64Bytes()...)
	return true
}
