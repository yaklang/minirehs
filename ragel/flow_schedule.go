package ragel

// ActionViews enumerates independent EOF and context policies, not freely
// addressable subranges. Only a committed anchor can activate a local span.
type ActionViews uint8

const (
	ShortPrefix ActionViews = 1 << iota
	LongPrefix
	ShortTail
	LocalAnchor
	LocalPrefix
)
const actionViews = ShortPrefix | LongPrefix | ShortTail | LocalAnchor | LocalPrefix

// ActionColumn supplies the parent once. Alternate columns use the source
// spelling at a declared choice boundary. The physical field is shared.
type ActionColumn struct {
	Field     FlowOutput
	Parent    FlowActions
	Spelling  ActionSpelling
	Alternate bool
}

// IntervalMode depends only on facts committed before this interval.
type IntervalMode struct {
	Context     ContextFlag
	Constrained bool
}

// ActionDemand activates a subset of the declared child lanes. Prefix
// and suffix widths are fixed at compile time. The optional local anchor
// is bounded and aligned by the compiled window index.
type ActionDemand struct {
	Cuts   ActionViews
	Window WindowRequest
}

// IntervalFacts borrows completed actions until the fold advances. An
// inactive view has an invalid status, never fabricated zero statistics.
type IntervalFacts struct {
	Parent, Short, Long, Tail FlowActions
	Offset                    int
	Window                    LocalWindow
}

// ActionFold is a bounded push reducer. It cannot read input, advance the
// parser or retain a cursor. The optional tail gate can fire once per
// interval. Its result can select prefixes and a single local window.
type ActionFold interface {
	OpenColumn(ActionColumn) bool
	EnterInterval(int, Partition) IntervalMode
	ObserveInterval(IntervalFacts) ActionDemand
	CommitInterval(IntervalFacts) bool
	CloseColumn(GrammarStatus)
}

// ActionSubscriber supplies one exclusive reducer for this occurrence.
// No subscription means no scope work. Programs may be shared concurrently.
type ActionSubscriber interface{ ColumnFold() ActionFold }

func (f *flowField) dispatch(sink ActionFold, stats *FlowStats) {
	root := &f.actions
	if sink == nil || root.plan == nil || root.plan.views == 0 {
		return
	}
	o := FlowOutput{field: f}
	f.dispatchColumn(sink, stats, ActionColumn{Field: o, Parent: FlowActions{root}, Spelling: o.ActionSpelling()})
	if alt, yes := o.MinimumSource(); yes {
		n := o.ActionSpelling().SourceWidth
		f.dispatchColumn(sink, stats, ActionColumn{Field: o, Parent: alt, Spelling: ActionSpelling{SourceWidth: n, Width: n}, Alternate: true})
	}
}

// The scheduler runs before CommitField. An early stop is final. A failed
// delivery does not retry, replay the prefix or manufacture missing views.
func (f *flowField) dispatchColumn(dst ActionFold, stats *FlowStats, h ActionColumn) {
	a := h.Parent
	stats.Columns++
	if !dst.OpenColumn(h) {
		dst.CloseColumn(a.Status())
		return
	}
	status, parts := a.Status(), a.Partitions()
	status |= parts.Status
	if parts.Count() == 0 && status == 0 {
		status = Invalid
	}
	if status == 0 {
		for i := 0; i < parts.Count(); i++ {
			part, _ := parts.At(i)
			view := a
			if parts.Count() > 1 {
				mode := dst.EnterInterval(i, part)
				var ok bool
				view, ok = a.interval(i, mode.Context, mode.Constrained)
				if !ok {
					status = Invalid
					break
				}
			}
			status = view.Status()
			if status != 0 {
				break
			}
			stop, state := view.commitViews(dst, a.state.plan.views, stats)
			status |= state
			if status != 0 || stop {
				break
			}
		}
	}
	dst.CloseColumn(status)
}

func (a FlowActions) commitViews(dst ActionFold, mask ActionViews, stats *FlowStats) (stop bool, state GrammarStatus) {
	current := IntervalFacts{Parent: a}
	demand := dst.ObserveInterval(current)
	if demand.Cuts == ShortTail && mask&ShortTail != 0 {
		var ok bool
		current.Tail, current.Offset, ok = a.tailView()
		if !ok {
			return true, Invalid
		}
		if current.Tail.Status() != 0 {
			return true, current.Tail.Status()
		}
		stats.TailDeliveries++
		demand = dst.ObserveInterval(current)
	}
	if demand.Cuts & ^(mask&(ShortPrefix|LongPrefix)) != 0 || demand.Window.Anchor && mask&LocalAnchor == 0 || demand.Window.Prefix && mask&LocalPrefix == 0 {
		return true, Invalid
	}
	if demand.Cuts&ShortPrefix != 0 {
		v, ok := a.prefixView(true)
		if !ok {
			return true, Invalid
		}
		current.Short = v
		stats.PrefixDeliveries++
	}
	if demand.Cuts&LongPrefix != 0 {
		v, ok := a.prefixView(false)
		if !ok {
			return true, Invalid
		}
		current.Long = v
		stats.PrefixDeliveries++
	}
	if demand.Window.Anchor || demand.Window.Prefix {
		w, ok := a.resolveWindow(demand.Window)
		if !ok {
			return true, Invalid
		}
		current.Window = w
		stats.WindowDeliveries++
		if w.Selected && a.state.local == nil {
			stats.LocalStarts++
			stats.LocalBytes += w.End - w.Start
		}
	}
	return !dst.CommitInterval(current), 0
}
