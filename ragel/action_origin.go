package ragel

// ActionSourceOffset maps a field-relative, half-open action boundary
// while the delivery is live. Inserted joins map to the next band's
// start, except that an exact shared end belongs to the previous band.
// Run reduction is applied before sampling, so it is undone last.
func (o FlowOutput) ActionSourceOffset(offset int) (int, bool) {
	f := o.field
	if f == nil || f.actions.plan == nil || f.actions.status != 0 {
		return 0, false
	}
	state := o.ActionSpelling()
	if offset < 0 || offset > state.Width {
		return 0, false
	}
	if !state.Sampled && !state.Reduced {
		return offset, true
	}
	v := f.selection
	if v == nil {
		return 0, false
	}
	width := state.Width
	if state.Sampled {
		z := &v.sampler
		if v.fixed != nil && v.fixed.width != 0 && !state.Reduced {
			z = &v.fixed.index
		}
		if z.count == 0 {
			return 0, false
		}
		width = z.n
		last := z.bands[z.count-1]
		mapped := last.source + (last.to - last.from)
		for _, b := range z.bands[:z.count] {
			if offset <= b.to {
				mapped = b.source + max(0, offset-b.from)
				break
			}
		}
		offset = mapped
	}
	if state.Reduced {
		source := RunResult{ViewWidth: width, Width: state.SourceWidth, gaps: v.runs.gaps}
		offset = source.SourceOffset(offset)
	}
	return offset, offset >= 0 && offset <= state.SourceWidth
}

// GroupBounds selects the interval around [from,to) bounded by completed
// delimiter pairs. A pair overlapping the anchor is not a boundary.
func (a FlowActions) GroupBounds(from, to int) (int, int, bool) {
	if a.Status() != 0 || a.state.plan.window == nil || a.state.plan.window.windowEdges == nil || a.state.plan.window.windowEdges.GroupGap == "" {
		return 0, 0, false
	}
	a.state.ensureIndex()
	r := a.state.index
	if r == nil || r.p == nil || r.p.GroupGap == "" {
		return 0, 0, false
	}
	if from < 0 || to < from || to > r.n {
		return 0, 0, false
	}
	lo, hi := 0, r.n
	if i := r.nearest(edgeGroup, 0, from, true); i >= 0 {
		lo = i + 1
	}
	if i := r.nearest(edgeGroup, to+1, r.n, false); i >= 0 {
		hi = i - 1
	}
	return lo, hi, true
}

// SpellingWidth returns the width after run selection and before
// sampling. Only a committed field can distinguish it from source width.
func (o FlowOutput) SpellingWidth() (int, bool) {
	f := o.field
	if f == nil || f.actions.plan == nil || f.actions.status != 0 {
		return 0, false
	}
	state := o.ActionSpelling()
	if !state.Reduced {
		return state.SourceWidth, true
	}
	return state.SourceWidth - f.selection.runs.deleted, true
}
