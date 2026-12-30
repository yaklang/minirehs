package ragel

type flowField struct {
	effective     *effectiveColumn
	stride        GramStrideReader
	selection     *actionSelection
	actions       flowActionReader
	grams         gramReader
	phrases       [2]flowPhrase
	item          *ListEvent
	role          Role
	rolls         [2]rollupState
	distributions [2]DistributionReader
	id            FlowIdentity
	raw, decoded  flowFold
	stream        *GrammarStream
	alias         GrammarView
	forkAt        int
	rawDirty      bool
	subDirty      bool
}

func (f *flowField) open(s *GrammarStream, rec *flowRoute, id FlowIdentity) {
	f.stream, f.id, f.role, f.item = s, id, rec.role, nil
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
	if rec.actions != nil && rec.actions.selection != nil {
		if f.selection == nil {
			f.selection = new(actionSelection)
		}
		f.selection.reset(rec.actions.selection)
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

func (f *flowField) close(sink FlowSink, a *FlowStats) {
	var fold ActionFold
	if f.actions.plan != nil && f.actions.plan.views != 0 {
		if s, ok := sink.(ActionSubscriber); ok {
			fold = s.ColumnFold()
		}
	}
	f.deliver(sink, a, fold)
}
func (f *flowField) deliver(sink FlowSink, a *FlowStats, fold ActionFold) {
	facts := &f.stream.field.FieldFacts
	if f.actions.plan != nil {
		// Effective actions own the logical sequence of the production. A
		// framing gap is an origin edge, not a symbol or a field terminator.
		gap := f.id.Discontinuous && f.effective == nil
		source := f.actionSource()
		width, surface := source.Bytes, source.Surface
		if f.actions.plan.selection != nil {
			width, surface = f.selection.finish(f, surface)
			if f.selection.report.Reduced {
				a.ReducedFields++
				a.ReducedBytes += width
			}
		}
		if f.actions.plan.parts != nil && f.actions.status == 0 {
			f.actions.parts.finish(f.actions.raw, surface)
		}
		// A column with multiple committed intervals has no implicit
		// whole-field action consumer. Diagnostic subscriptions are explicit.
		wantWhole := f.actions.plan.options.ContentMinBytes != 0 && (f.selection == nil || !f.selection.sourceActive && !f.selection.minimumSource)
		if f.actions.plan.intervals != nil && f.actions.parts.facts.Count() > 1 && f.actions.status == 0 && !gap && width == len(f.actions.raw) {
			if s, ok := sink.(interface{ ObserveWholeActions() bool }); ok {
				wantWhole = wantWhole || s.ObserveWholeActions()
			}
			f.actions.partitioned = !wantWhole
		}
		if !f.actions.partitioned {
			f.actions.close(gap, width)
			a.ActionStarts++
		}
		a.ActionBytes += f.actions.cursor
		a.ActionDropped += f.actions.dropped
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
		if v := f.selection; v != nil && v.sourceActive && v.source.plan.parts != nil && v.report.Reduced {
			if dst, ok := sink.(SourceIntervalSubscriber); ok {
				v.source.deliverIntervals(dst, a, FlowOutput{field: f})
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
