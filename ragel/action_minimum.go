package ragel

import "errors"

// WithMinimumSource subscribes to both choices at the lower selection
// boundary. The ordinary result is the reduced spelling. A one-part source
// is also delivered if the partition-sensitive policy would choose it.
// Equal spellings and multi-part sources do not start a second action lane.
func (p *FlowActionPlan) WithMinimumSource() (*FlowActionPlan, error) {
	if p == nil || p.selection == nil || p.intervals == nil || p.parts == nil || (p.selection.source != nil && p.selection.source.parts != nil) {
		return nil, errors.New("ragel: no selection boundary")
	}
	variant, selection := *p, *p.selection
	selection.SplitAtMinimum = false
	selection.originalAtMinimum = true
	variant.selection = &selection
	return &variant, nil
}

// MinimumSource returns only the additional committed operand. It shares
// the lifetime of the primary results. It never invokes a recognizer.
func (o FlowOutput) MinimumSource() (FlowActions, bool) {
	if o.field == nil || !o.field.selActive || o.field.selection == nil || !o.field.selection.minimumAvailable {
		return FlowActions{}, false
	}
	return FlowActions{o.field.selection.minimum}, true
}

// Fork a not-yet-dispatched action lane. The reader has consumed the common
// prefix's events, but the first matcher transition is still pending. A
// branch inherits the summary and cursor positions, not a replay of bytes.
func (dst *flowActionReader) forkPending(src *flowActionReader) bool {
	if src != nil {
		src.materializeFull()
	}
	if src == nil || src.plan == nil || src.cursor != 0 || src.status != 0 || src.intervals == nil || src.parts == nil {
		return false
	}
	dst.resetContext(src.plan, src.init)
	dst.materializeFull()
	if dst.status != 0 {
		return false
	}
	dst.raw = append(dst.raw[:0], src.raw...)
	if src.directory != nil && dst.directory != nil {
		dst.directory.inherit(src.directory)
	}
	dst.roles = append(dst.roles[:0], src.roles...)
	if src.plan.windows != nil {
		copy(dst.windows[:len(src.raw)], src.windows[:len(src.raw)])
	}
	dst.lane.Stats.HeadRoles = src.lane.Stats.HeadRoles
	dst.run, dst.runHit, dst.short, dst.decode = src.run, src.runHit, src.short, src.decode
	a, b := dst.intervals, src.intervals
	a.envelope, a.lead, a.significant, a.pending = b.envelope, b.lead, b.significant, b.pending
	dst.parts.at, dst.parts.forked = src.parts.at, src.parts.forked
	dst.parts.primary.inherit(&src.parts.primary)
	if src.parts.forked {
		dst.parts.wide.inherit(&src.parts.wide)
	}
	if src.plan.window != nil {
		index := dst.index
		words, child := index.words, index.child
		*index = *src.index
		index.child = child
		index.words = append(words[:0], src.index.words...)
	}
	if src.plan.languages != nil {
		dst.langDecState = src.langDecState
		dst.langAllow = [2]uint16{}
		if src.langRawState != langStateFull {
			dst.langRawState = langStateDeferred
		} else {
			dst.langRawState = langStateFull
			a, b := dst.lang[TrackRaw], src.lang[TrackRaw]
			a.active = b.active
			copy(a.cells, b.cells)
			for k := range a.cells {
				if a.active&(1<<k) != 0 {
					a.bindFork(k, &a.cells[k])
				}
			}
		}
	}
	return true
}
func (dst *boundaryState) inherit(src *boundaryState) {
	storage := dst.cuts.parts[:0]
	*dst = *src
	dst.cuts.parts = append(storage, src.cuts.parts...)
	if src.closing {
		dst.checkpoint.parts = dst.cuts.parts[:len(src.checkpoint.parts)]
	} else {
		dst.checkpoint.parts = nil
	}
}
