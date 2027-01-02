package ragel

// WorkKind separates source consumption from delivery, demand, and
// counters with no known traversal. A region, lookup or completed view
// is never by itself evidence of a physical read.
type WorkKind uint8

const (
	WorkCursor WorkKind = iota + 1
	WorkNativeStart
	WorkNativeResume
	WorkNativeEmpty
	WorkDerived
	WorkLazyMorpheme
	WorkFieldReduction
	WorkCommitted
	WorkResolved
	WorkRejected
	WorkRescan
	WorkViewBuilt
	WorkViewShared
	WorkAlias
	WorkFocus
	WorkLegacyCallback
	// Region symbols are committed by the same cursor as WorkCursor.
	// They are a subscription count, never a second physical visit.
	WorkRegionSymbols
	WorkRegionReuse
	WorkRegionMissing
	// Availability of a numeric summary does not imply a byte visit.
	WorkSketchAvailable
	WorkWindowPublished
)

// WorkEvent contains identities and lengths only. Lo and Hi are offsets
// within one spelling. For a request without a known interval, Hi is an
// upper bound, not a measured byte count.
type WorkEvent struct {
	Kind           WorkKind
	Index          int
	View           ViewKind
	Lo, Hi, Budget int
	Policy         uint32
}

type regionWork struct {
	visit func(WorkEvent)
	index int
	plans map[*PercentPlan]uint32
}

// ObserveWork is available in builds with the minirehs_observe tag.
// Attach between messages. The listener is synchronous and must not
// call the scanner. Passing nil disconnects and releases the listener.
func (s *RegionScanner) ObserveWork(visit func(WorkEvent)) bool {
	if !WorkEnabled || s == nil || s.pending != 0 {
		return false
	}
	if s.outputs == nil {
		s.outputs = new(regionDelivery)
		s.outputs.program = s.program
	}
	d := s.outputs
	if visit == nil {
		if d.work != nil {
			d.work.visit = nil
			d.work.plans = nil
			d.work = nil
		}
		return true
	}
	if d.work == nil {
		d.work = new(regionWork)
	}
	d.work.visit = visit
	return true
}

func (s *RegionScanner) workLane(sc *Scratch, index int) {
	var w *regionWork
	if s.outputs != nil {
		w = s.outputs.work
	}
	sc.work.bind(w, index)
}

func (d *regionDelivery) record(k WorkKind, v ViewSpec, n int) {
	if d == nil || d.work == nil || d.work.visit == nil {
		return
	}
	w := d.work
	var policy uint32
	if v.Kind == ViewPercent && v.Percent != nil {
		if w.plans == nil {
			w.plans = map[*PercentPlan]uint32{}
		}
		policy = w.plans[v.Percent]
		if policy == 0 {
			policy = uint32(len(w.plans) + 1)
			w.plans[v.Percent] = policy
		}
	} else if v.Kind == ViewJSON && v.JSONStrict {
		policy = 1
	}
	w.visit(WorkEvent{Kind: k, Index: w.index, View: v.Kind, Hi: n, Budget: v.MaxBytes, Policy: policy})
}
