package ragel

// A range knows both boundaries at dispatch. Its raw lane can run from
// origin to EOF without the streaming lookahead buffers, without a second
// unescape probe and without a materialized copy of its parent's symbols.
func (p *FlowActionPlan) boundVariant() *FlowActionPlan {
	x := *p
	x.options.EnableWindowEntropy = p.windows != nil
	x.windows = nil
	x.loop = x.prog.laneKernel(&x.options)
	x.loop.native = false
	if p.long != nil {
		x.long = p.long.boundVariant()
	}
	return &x
}

// commitRange performs the first action dispatch for a distinct interval.
// Its guard, decoder extent and short spelling decisions come exclusively
// from the committed parent directory. No byte enters flowActionReader.put.
func (a *flowActionReader) commitRange(parent *flowActionReader, plan *FlowActionPlan, local *intervalReader, ctx ContextFlag, lo, hi int, limited bool) {
	width := hi - lo
	if plan.long != nil && width > plan.limit {
		plan = plan.long
	}
	a.start(plan, ctx, parent, lo, hi)
	if a.status != 0 {
		return
	}
	a.local = local
	if plan.options.EnableInlineDecode {
		var p *partitionActionsPlan
		if local != nil {
			p = local.limits
		}
		if parent.dirDeferred || a.directory == nil || len(a.directory.pages) == 0 {
			decisionsDirect(a, p, limited)
		} else {
			a.directory.decisions(a, p, a.origin, width, limited)
		}
	}
	a.advance(width)
	a.seal()
}

// The language and boundary observers use the symbol already held by the
// action loop. Standalone observers never activate on this closed route.
func (a *flowActionReader) observeBound(b byte) {
	if a.stride != nil {
		a.stride.accept(b)
	}
	p := a.plan
	if p.languages != nil && a.langRawState == langStateFull {
		a.lang[TrackRaw].push(b)
	}
	if z := p.runs; z != nil && (!a.runHit || p.window != nil) {
		if a.previous != b {
			a.run = 0
		}
		a.previous = b
		a.run++
		long := a.run >= z.threshold && !z.skip[b]
		a.runHit = a.runHit || long
		if p.window != nil {
			a.index.put(b, a.run, long)
		}
	}
}
