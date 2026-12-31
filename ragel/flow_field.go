package ragel

type flowField struct {
	language  *languageRuntime
	symbols   *columnReductionSlot
	piece     *PathSegment
	series    *seriesReader
	valueTags uint16
	syntax    *SyntaxOptions
	physical  *flowField
	original  bool
	workStart fieldWork

	scopedSpelling        SpellingFacts
	keyStart, keyEnd      int
	effective             *effectiveColumn
	stride                GramStrideReader
	selection             *actionSelection
	actions               flowActionReader
	grams                 gramReader
	phrases               [2]flowPhrase
	item                  *ListEvent
	formKey, formSelected ListFormEvidence
	role                  Role
	rolls                 [2]rollupState
	distributions         [2]DistributionReader
	id                    FlowIdentity
	raw, decoded          flowFold
	stream                *GrammarStream
	alias                 GrammarView
	forkAt                int
	rawDirty              bool
	subDirty              bool
	selActive             bool
	selLast               byte
	selRun                int
	selCount              bool
	selToggle             byte
	selThreshold          int
	selMarks              []int
}

func (f *flowField) activateSelection() {
	if f.selActive || f.actions.plan == nil || f.actions.plan.selection == nil {
		return
	}
	f.selActive = true
	if f.selection == nil {
		f.selection = new(actionSelection)
	}
	f.selection.reset(f.actions.plan.selection)
	n := len(f.actions.raw)
	if n == 0 {
		return
	}
	// Only complete wide distributions may defer. An incompatible
	// handoff cannot be repaired by replaying the action spelling.
	if !f.selection.adoptPrefix(f, n) {
		f.actions.status |= Invalid
	}
}

func (f *flowField) putActionByte(b byte) {
	if sel := f.actions.plan.selection; sel != nil {
		if !f.selActive {
			if f.actions.deferred {
				n := len(f.actions.raw)
				limit := sel.Minimum
				if sel.sample != nil && sel.sample.limit < limit {
					limit = sel.sample.limit
				}
				run := 1
				if n > 0 && b == f.selLast {
					run = f.selRun + 1
				}
				if n+1 < limit && (run <= sel.Runs.keep || sel.Runs.skip[b]) {
					if f.selCount {
						f.rolls[0].wide[b]++
					}
					f.selLast, f.selRun = b, run
					if run == f.selThreshold && b == f.selToggle {
						f.selMarks = append(f.selMarks, n+1-run)
					}
					f.actions.put(b)
					return
				}
			}
			f.activateSelection()
		}
		f.selection.put(f, b)
		return
	}
	f.actions.put(b)
}

// fastActionPrefix returns the maximum prefix length of chunk that can safely
// bypass per-byte putActionByte when deferred action buffering is active.
// It returns 0 if actions are non-deferred, selection is active, effective
// physical offsets are discontinuous, or the first byte would trigger selection.
func (f *flowField) fastActionPrefix(chunk []byte, pos int, rawAllowed bool) int {
	// A bulk copy cannot replace an activated per-symbol transition.
	if f.symbols != nil || f.language != nil {
		return 0
	}
	if f.actions.plan == nil {
		return len(chunk)
	}
	if !rawAllowed {
		return len(chunk)
	}
	if f.effective != nil && f.effective.nextPhysical != pos {
		return 0
	}
	a := &f.actions
	if !a.deferred || f.selActive || a.status != 0 {
		return 0
	}
	capN := a.plan.max - len(a.raw)
	if capN <= 0 {
		return 0
	}
	if capN > len(chunk) {
		capN = len(chunk)
	}
	sel := a.plan.selection
	if sel == nil {
		return capN
	}
	limit := sel.Minimum
	if sel.sample != nil && sel.sample.limit < limit {
		limit = sel.sample.limit
	}
	rem := limit - 1 - len(a.raw)
	if rem <= 0 {
		return 0
	}
	if rem < capN {
		capN = rem
	}
	keep := sel.Runs.keep
	if len(a.raw) == 0 {
		if capN <= keep {
			return capN
		}
	} else if f.selRun+capN <= keep {
		return capN
	}
	skip := &sel.Runs.skip
	lead := 0
	if len(a.raw) > 0 {
		last := f.selLast
		for lead < capN && chunk[lead] == last {
			lead++
		}
		if !skip[last] && f.selRun+lead > keep {
			if keep <= f.selRun {
				return 0
			}
			return keep - f.selRun
		}
	}
	t := keep + 1
	for p := lead + t - 1; p < capN; {
		b := chunk[p]
		if b != chunk[p-1] {
			if p+1 >= capN || chunk[p+1] != b {
				p += t
				continue
			}
		}
		r := p + 1
		for r < capN && chunk[r] == b {
			r++
		}
		if !skip[b] {
			l := p - 1
			for l >= lead && chunk[l] == b {
				l--
			}
			if r-(l+1) >= t {
				return (l + 1) + keep
			}
		}
		p = r + t - 1
	}
	return capN
}

// commitFastActionSlice appends a previously validated fastActionPrefix chunk
// directly into deferred action storage and updates selection run state and
// effective physical offset in O(1) amortized time.
func (f *flowField) commitFastActionSlice(chunk []byte, pos int, rawAllowed bool) {
	if f.actions.plan == nil || !rawAllowed || len(chunk) == 0 {
		return
	}
	if f.effective != nil {
		f.effective.nextPhysical = pos + len(chunk)
	}
	a := &f.actions
	if a.plan.selection != nil {
		// In the uncommon case of a sampler switch, commit the marker
		// and its spelling together. The source mask is already final
		// for this span. No marker lives solely in the action buffer.
		if f.selCount {
			f.commitTracked(chunk)
			return
		}
		if f.selThreshold > 0 {
			v := f.actionSource()
			if v.Bytes != len(a.raw)+len(chunk) || v.containsByte(f.selToggle) {
				f.commitTracked(chunk)
				return
			}
		}
		// Reconstruct tail run length (bounded by Runs.keep).
		n := len(chunk)
		last := chunk[n-1]
		run := 1
		for i := n - 2; i >= 0 && chunk[i] == last; i-- {
			run++
		}
		if run == n && len(a.raw) > 0 && f.selLast == last {
			run += f.selRun
		}
		f.selLast = last
		f.selRun = run
	}
	a.raw = append(a.raw, chunk...)
}

// commitTracked records the unfinished run and sampling markers at the
// same time as copying the spelling. With no terminal distribution it
// also supplies the histogram required by a later selection.
func (f *flowField) commitTracked(chunk []byte) {
	a := &f.actions
	last, run := f.selLast, f.selRun
	off := len(a.raw)
	a.raw = a.raw[:off+len(chunk)]
	dst := a.raw[off:]
	count, hist := f.selCount, &f.rolls[0].wide
	for j, b := range chunk {
		dst[j] = b
		if count {
			hist[b]++
		}
		if b == last {
			run++
		} else {
			last, run = b, 1
		}
		if b == f.selToggle && run == f.selThreshold {
			f.selMarks = append(f.selMarks, off+j+1-run)
		}
	}
	f.selLast, f.selRun = last, run
}

func (f *flowField) commitFastActionByte(b byte, pos int, rawAllowed bool) {
	if f.actions.plan == nil || !rawAllowed {
		return
	}
	if f.effective != nil {
		f.effective.nextPhysical = pos + 1
	}
	a := &f.actions
	if a.plan.selection != nil {
		if len(a.raw) == 0 || b != f.selLast {
			f.selLast = b
			f.selRun = 1
		} else {
			f.selRun++
		}
		if f.selCount {
			f.rolls[0].wide[b]++
		}
		if f.selRun == f.selThreshold && b == f.selToggle {
			f.selMarks = append(f.selMarks, len(a.raw)+1-f.selRun)
		}
	}
	a.raw = append(a.raw, b)
}

func (f *flowField) open(s *GrammarStream, rec *flowRoute, id FlowIdentity) {
	f.series = nil
	f.symbols = nil
	f.language = nil
	f.stream, f.id, f.role, f.item = s, id, rec.role, nil
	f.workStart = fieldWorkAt(&s.stats)
	f.valueTags = 0
	f.physical = nil
	f.original = rec.original
	f.syntax, f.actions.syntax = rec.syntax, rec.syntax
	if rec.plain && !f.rawDirty && !f.subDirty {
		f.effective = nil
		f.forkAt = -1
		f.alias = s.field.Derived.View
		return
	}
	if rec.actions != nil || f.actions.plan != nil || f.actions.borrowed || f.actions.status != 0 {
		f.actions.reset(rec.actions)
	}
	f.effective = nil
	f.selActive = false
	f.selRun = 0
	if rec.actions != nil && rec.actions.selection != nil {
		// The shortest possible handoff must have a complete histogram.
		// Other bindings subscribe from the first symbol, including bindings
		// with no terminal fold. There is no deferred source spelling replay.
		f.selThreshold = 0
		f.selMarks = f.selMarks[:0]
		sel := rec.actions.selection
		// A binding without a distribution can use its inactive roll slot.
		// Bindings with a smaller sampled window must start online.
		surfaceOnly := rec.emptyFold && rec.grams == nil && rec.stride == nil && s.plan != nil && s.plan.surface != nil && s.plan.lex.ids == 0
		ready := !surfaceOnly && f.actions.deferred && sel.Minimum > 1 && sel.Runs.keep > 1 && (sel.sample == nil || (sel.Minimum-1 <= sel.sample.first && sel.Minimum-1 <= sel.sample.MaxSource))
		f.selCount = ready && rec.rollup == nil
		if f.selCount {
			clear(f.rolls[0].wide[:])
		}
		if !ready || rec.rollup != nil && (!rec.rollup.wideEntropy || sel.Minimum-1 <= rec.rollup.limit || sel.Runs.keep <= rec.rollup.limit) {
			f.selActive = true
			if f.selection == nil {
				f.selection = new(actionSelection)
			}
			f.selection.reset(rec.actions.selection)
		} else if z := sel.sample; z != nil && z.Run > 0 {
			f.selToggle, f.selThreshold = z.Toggle, z.Run
		}
	} else if f.selection != nil && f.selection.plan != nil {
		f.selection.reset(nil)
	}
	if rec.grams != nil || f.grams.plan != nil || f.grams.status != 0 || f.grams.indexStatus != 0 || len(f.grams.units) != 0 {
		f.grams.reset(rec.grams)
	}
	if !rec.effective && rec.grams != nil && rec.grams.percent && s.field.Derived.View != PercentView {
		f.grams.status = Invalid
		f.grams.indexStatus = Invalid
	}
	f.subDirty = rec.actions != nil || rec.grams != nil || rec.stride != nil || rec.effective
	if !rec.emptyFold || f.rawDirty {
		f.raw.reset(rec, &f.rolls[0], &f.distributions[0])
		if rec.phrase != nil {
			f.raw.phrase = f.phrases[0].start(rec.phrase)
		}
		f.rawDirty = !rec.emptyFold
	}
	f.forkAt = -1
	f.alias = s.field.Derived.View
}

func (f *flowField) fork() {
	f.forkAt = f.stream.field.Raw.Bytes
	f.alias = RawView
	f.decoded = f.raw
	if x := f.raw.phrase; x != nil {
		if x.stopped && !x.cursor.usedCall {
			f.phrases[1].plan = x.plan
			f.phrases[1].done = x.done
			f.phrases[1].stopped = true
			f.phrases[1].cursor.reset(x.cursor.row)
			f.phrases[1].cursor.entered = x.cursor.entered
			f.phrases[1].cursor.over = x.cursor.over
			f.phrases[1].cursor.n = x.cursor.n
		} else {
			f.phrases[1] = *x
		}
		f.decoded.phrase = &f.phrases[1]
	}
	if d := f.raw.dist; d != nil {
		f.distributions[1] = *d
		f.decoded.dist = &f.distributions[1]
	}
	if roll := f.raw.roll; roll != nil {
		f.decoded.roll = &f.rolls[1]
		if roll.plan != nil {
			roll.forkTo(&f.rolls[1])
		} else {
			f.rolls[1].plan = nil
			f.rolls[1].histogram = false
		}
	}
}

// ActionGate is an optional interface implemented by a FlowSink.
// When SkipFieldActions returns true at field close using only the
// already-committed Rollup/Forms/Word/Exact/Property facts from the
// same single pass, the FlowActionPlan is skipped without materializing
// or scanning the field.
type ActionGate interface {
	SkipFieldActions(FlowOutput) bool
}

func (f *flowField) close(sink FlowSink, a *FlowStats) {
	selDone := false
	var selWidth int
	var selSurface SurfaceFacts
	if f.actions.plan != nil {
		if gate, ok := sink.(ActionGate); ok {
			if f.selActive && f.actions.plan.selection != nil {
				source := f.actionSource()
				selWidth, selSurface = f.selection.finish(f, source.Surface)
				selDone = true
			}
			if f.syntax == nil && !(f.original && f.actionSource().View != RawView) && gate.SkipFieldActions(FlowOutput{field: f}) {
				f.actions.plan = nil
				f.actions.deferred = false
			}
		}
	}
	var fold ActionFold
	if f.actions.plan != nil && f.actions.plan.views != 0 {
		if s, ok := sink.(ActionSubscriber); ok {
			fold = s.ColumnFold()
		}
	}
	f.deliverWithSel(sink, a, fold, selDone, selWidth, selSurface)
}
func (f *flowField) deliver(sink FlowSink, a *FlowStats, fold ActionFold) {
	f.deliverWithSel(sink, a, fold, false, 0, SurfaceFacts{})
}
func (f *flowField) deliverWithSel(sink FlowSink, a *FlowStats, fold ActionFold, selDone bool, selWidth int, selSurface SurfaceFacts) {
	facts := &f.stream.field.FieldFacts
	if f.syntax != nil || f.original {
		// A declared syntax production always describes the physical track.
		// A differing effective spelling is a distinct input for the action fold.
		f.physical = f
		if f.actionSource().View != RawView && f.effective != nil {
			f.physical = nil
			if c := &f.effective.source; c.active && !c.selected {
				u := c.lane
				u.id = f.id
				u.original = f.original
				u.id.Discontinuous = false // already framed into one logical spelling
				u.sealActions(nil, a, false, 0, SurfaceFacts{})
				f.physical = u
			}
		}
	}
	if f.symbols != nil {
		f.symbols.end(f)
	}
	if f.language != nil {
		f.language.finish(f)
	}
	f.sealActions(sink, a, selDone, selWidth, selSurface)
	a.Fields++
	a.FieldBytes += facts.Raw.Bytes
	if f.raw.phrase != nil {
		f.accountPhrases(a)
	}
	if f.alias != RawView {
		a.SharedBytes += facts.Raw.Bytes

	} else if f.forkAt >= 0 {
		a.DerivedStarts++
		a.SharedBytes += f.forkAt
		a.DerivedBytes += facts.Derived.Bytes - f.forkAt
	}
	if fold != nil {
		f.dispatch(fold, a)
		if f.selActive {
			if v := f.selection; v != nil && v.sourceActive && v.source.plan.parts != nil && v.report.Reduced {
				if dst, ok := sink.(SourceIntervalSubscriber); ok {
					v.source.deliverIntervals(dst, a, FlowOutput{field: f})
				}
			}
		}
	}
	if sink != nil {
		sink.CommitField(FlowOutput{field: f})
	}
	if f.actions.plan != nil && f.actions.plan.intervals != nil {
		q := f.actions.intervals
		a.IntervalStarts += q.count
		a.IntervalBytes += q.bytes
		a.LocalStarts += q.locals
		a.LocalBytes += q.localBytes
	}

}

// liveSelector binds the existing run and sample subscriber to a
// contiguous span. After the short partition has closed no new shadow
// can need a copy of the in-progress lexical state. For shorter inputs
// fork must still see the exact pre-transition state.
func (f *flowField) liveSelector(pos int) *effectiveColumn {
	c := f.effective
	if !f.selActive || f.selection == nil || f.selection.plan == nil || !f.actions.deferred || f.actions.status != 0 ||
		c == nil || c.owner != f || c.nextPhysical != pos ||
		f.actions.plan.parts == nil || f.actionSource().Bytes < f.actions.plan.parts.Short {
		return nil
	}
	return c
}

// selectSymbol is valid only for identity edges of an already bound
// effective column. These never add an entry to the origin map.
func (c *effectiveColumn) selectSymbol(b byte) {
	f := c.owner
	f.selection.put(f, b)
	c.nextPhysical++
}

func (f *flowField) sealActions(sink FlowSink, a *FlowStats, selDone bool, selWidth int, selSurface SurfaceFacts) {
	if f.actions.plan != nil {
		// Effective actions own the logical sequence of the production. A
		// framing gap is an origin edge, not a symbol or a field terminator.
		gap := f.id.Discontinuous && f.effective == nil
		source := f.actionSource()
		width, surface := source.Bytes, source.Surface
		if f.selActive && f.actions.plan.selection != nil {
			if selDone {
				width, surface = selWidth, selSurface
			} else {
				width, surface = f.selection.finish(f, surface)
			}
			if f.selection.report.Reduced {
				a.ReducedFields++
				a.ReducedBytes += width
			}
		}
		if f.actions.plan.parts != nil && f.actions.status == 0 {
			f.actions.finishParts(surface)
		}
		// A column with multiple committed intervals has no implicit
		// whole-field action consumer. Diagnostic subscriptions are explicit.
		wantWhole := f.syntax != nil || f.original || f.actions.plan.options.ContentMinBytes != 0 && (!f.selActive || f.selection == nil || !f.selection.sourceActive && !f.selection.minimumSource)
		// A failed first transform can close before finishParts creates its cursor.
		if f.actions.status == 0 && f.actions.plan.intervals != nil && f.actions.parts.facts.Count() > 1 && !gap && width == len(f.actions.raw) {
			if s, ok := sink.(interface{ ObserveWholeActions() bool }); ok {
				wantWhole = wantWhole || s.ObserveWholeActions()
			}
			f.actions.partitioned = !wantWhole
		}
		if f.actions.partitioned {
			f.actions.materializePartitioned()
		} else {
			f.actions.materialize(source)
			f.actions.close(gap, width)
			a.ActionStarts++
		}
		a.ActionBytes += f.actions.cursor
		a.ActionDropped += f.actions.dropped
		if f.selActive {
			if v := f.selection; v != nil && v.sourceActive {
				if v.source.plan.parts == nil {
					v.source.sealSource(gap, source.Bytes)
					a.SourceStarts++
					a.SourceBytes += v.source.cursor
				} else if gap || len(v.source.raw) != source.Bytes {
					v.source.status |= Invalid
				}
				a.ActionDropped += v.source.dropped
			}
			if v := f.selection; v != nil && (v.minimumAvailable || v.minimumSource) {
				a.ActionStarts++
				a.ActionBytes += v.minimum.cursor
				a.ActionDropped += v.minimum.dropped
			}
		}
	}
}
