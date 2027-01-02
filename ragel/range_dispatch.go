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
	decCap := plan.loop.decodeCap
	shortLimited := false
	if limited && local != nil && local.limits != nil && parent != nil && lo >= 0 && hi > lo && hi <= len(parent.raw) {
		if p := local.limits; p.scale > 0 && width > p.prefix && p.prefix < decCap {
			sub := parent.raw[lo:hi]
			need := 1 + (p.prefix-1)/p.scale
			esc := &p.escapes
			for i := 0; i < p.prefix; i++ {
				if esc[sub[i]] {
					need--
					if need <= 0 {
						decCap = p.prefix
						shortLimited = true
						break
					}
				}
			}
		}
	}
	a.startRangeCap(plan, ctx, parent, lo, hi, true, decCap)
	if a.status != 0 {
		return
	}
	if shortLimited {
		a.decode.probe, a.decode.short = decCap, true
	}
	a.local = local
	if plan.options.EnableInlineDecode && !a.state.closedNative && !a.state.noDecode {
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
	if a.lane != nil && a.state.collectMorph {
		a.parentMask = a.lane.Stats.RawByteMask
		a.parentMaskValid = true
	}
}

func (a *flowActionReader) startRange(plan *FlowActionPlan, ctx ContextFlag, parent *flowActionReader, lo, hi int, canClosed bool) {
	decCap := 0
	if plan != nil {
		decCap = plan.loop.decodeCap
	}
	a.startRangeCap(plan, ctx, parent, lo, hi, canClosed, decCap)
}

func (a *flowActionReader) startRangeCap(plan *FlowActionPlan, ctx ContextFlag, parent *flowActionReader, lo, hi int, canClosed bool, decCap int) {
	if z := a.lang[TrackRaw]; z != nil {
		z.closed = false
	}
	if z := a.lang[TrackDecoded]; z != nil {
		z.closed = false
	}
	a.init, a.local, a.partitioned, a.sized = ctx, nil, false, false
	if a.borrowed {
		a.raw = nil
		a.directory = nil
	}
	a.borrowed = parent != nil
	a.origin = 0
	a.previous = 0
	a.decode = flowDecodePolicy{}
	if a.deferred {
		a.raw = a.raw[:0]
		a.cursor, a.dropped, a.status = 0, 0, 0
		a.deferred = false
	} else if a.plan != nil {
		clear(a.raw)
		a.raw = a.raw[:0]
		a.roles = a.roles[:0]
		a.cursor, a.dropped, a.status = 0, 0, 0
	} else if len(a.raw) != 0 {
		a.raw = a.raw[:0]
		a.cursor, a.dropped, a.status = 0, 0, 0
	}
	a.indexDeferred, a.dirDeferred, a.intervalsDeferred, a.partsReady, a.plainPartReady, a.parentMaskValid, a.langRawState, a.langDecState = false, false, false, false, false, false, 0, 0
	a.langAllow = [2]uint16{}
	closedLen := 0
	if canClosed {
		closedLen = hi - lo
	}
	a.initEager(plan, parent, lo, hi, closedLen, nil, false, decCap)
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
