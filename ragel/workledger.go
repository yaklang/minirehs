package ragel

import (
	"cmp"
	"slices"
)

// WorkOrigin identifies one occurrence in the current message. Spans are
// half-open in source coordinates. Mapped=false means that a physical
// origin is not known (e.g. a discontinuous envelope). Field is a local
// occurrence ID, never a hash of its content.
type WorkOrigin struct {
	Field, Start, End int
	Role              uint16
	Mapped            bool
}

// WorkView distinguishes a source spelling from every independently
// transformed spelling. Equal decoded lengths alone do not imply identity.
// Native and portable continuations of the same cursor use the same view.
type WorkView struct {
	WorkOrigin
	Transform, Policy uint32
}

// WorkOperation describes a single physical traversal. A fused loop reports
// one operation however many subscribers consume its transitions.
type WorkOperation struct {
	Kind          uint16
	Plan, Options uint32
	Budget        int
}

type WorkCount struct{ Calls, Bytes uint64 }

func (c *WorkCount) Add(n int) {
	c.Calls++
	if n > 0 {
		c.Bytes += uint64(n)
	}
}

// WorkSummary contains logical visits, not hardware memory accesses.
// A visit without a known interval never contributes to a measured union.
// A source overlap ignores local field identity and is distinct from a
// per-field duplicate (a containing frame can also visit a child byte).
type WorkSummary struct {
	Messages                                   uint64
	Known, Unknown, Unmapped, Dropped          WorkCount
	Visits, SameOperation, DifferentOperations uint64
	SourceVisits, SourceUnion                  uint64
	ViewUnion, OperationUnion                  uint64
}

// Verified returns an error-free result only for a complete measurement.
// Callers must also establish that all relevant operations were instrumented.
func (s WorkSummary) Verified() bool {
	return s.Messages > 0 && s.Known.Calls != 0 && s.Unknown.Calls == 0 && s.Unmapped.Calls == 0 && s.Dropped.Calls == 0 && s.SameOperation == 0
}

type workSegment struct{ lo, hi int }
type workTrack struct {
	view WorkView
	op   WorkOperation
}
type workEntry struct {
	workTrack
	workSegment
}

// WorkLedger is a bounded, per-worker diagnostic. It keeps no input data.
// Close commits the current message and discards its identities. Summary
// is cumulative across messages until Reset. Do not share across workers.
type WorkLedger struct {
	Total  WorkSummary
	Limit  int
	active bool
	spans  []workEntry
	source []workSegment
}

func (l *WorkLedger) Begin() {
	if l.active {
		l.Close()
	}
	l.active = true
	l.Total.Messages++
}

func (l *WorkLedger) Reset() {
	clear(l.spans)
	clear(l.source)
	l.spans = l.spans[:0]
	l.source = l.source[:0]
	l.Total = WorkSummary{}
	l.active = false
}

// Visit records a proven traversal, not a submitted slice length. Use
// Unknown if only a commitment, an upper bound or a lookup is known.
func (l *WorkLedger) Visit(v WorkView, op WorkOperation, lo, hi int) {
	if !l.active || lo < 0 || hi < lo || v.Mapped && (v.Start < 0 || v.End < v.Start || v.Transform == 0 && hi > v.End-v.Start) {
		l.Unknown(hi - lo)
		return
	}
	if hi == lo {
		return
	}
	limit := l.Limit
	if limit <= 0 {
		limit = 1 << 16
	}
	if len(l.spans) >= limit {
		l.Total.Dropped.Add(hi - lo)
		return
	}
	if !v.Mapped {
		l.Total.Unmapped.Add(hi - lo)
	}
	l.Total.Known.Add(hi - lo)
	l.spans = append(l.spans, workEntry{workTrack{v, op}, workSegment{lo, hi}})
	if v.Mapped && v.Transform == 0 {
		l.source = append(l.source, workSegment{v.Start + lo, v.Start + hi})
	}
}

func (l *WorkLedger) Unknown(upper int) { l.Total.Unknown.Add(upper) }

func compareWorkView(a, b WorkView) int {
	if x := cmp.Compare(a.Field, b.Field); x != 0 {
		return x
	}
	if x := cmp.Compare(a.Start, b.Start); x != 0 {
		return x
	}
	if x := cmp.Compare(a.End, b.End); x != 0 {
		return x
	}
	if x := cmp.Compare(a.Role, b.Role); x != 0 {
		return x
	}
	if a.Mapped != b.Mapped {
		if a.Mapped {
			return 1
		}
		return -1
	}
	if x := cmp.Compare(a.Transform, b.Transform); x != 0 {
		return x
	}
	return cmp.Compare(a.Policy, b.Policy)
}
func compareWorkOp(a, b WorkOperation) int {
	if x := cmp.Compare(a.Kind, b.Kind); x != 0 {
		return x
	}
	if x := cmp.Compare(a.Plan, b.Plan); x != 0 {
		return x
	}
	if x := cmp.Compare(a.Options, b.Options); x != 0 {
		return x
	}
	return cmp.Compare(a.Budget, b.Budget)
}

func addWorkInterval(end *int, s workSegment) uint64 {
	if s.hi <= *end {
		return 0
	}
	fresh := s.hi - max(*end, s.lo)
	*end = s.hi
	return uint64(fresh)
}

func (l *WorkLedger) Close() {
	if !l.active {
		return
	}
	l.active = false
	slices.SortFunc(l.spans, func(a, b workEntry) int {
		if x := compareWorkView(a.view, b.view); x != 0 {
			return x
		}
		return cmp.Compare(a.lo, b.lo)
	})
	var last WorkView
	var end int
	var views, ops, bytes uint64
	for _, s := range l.spans {
		if s.view != last {
			last = s.view
			end = 0
		}
		views += addWorkInterval(&end, s.workSegment)
		bytes += uint64(s.hi - s.lo)
	}
	slices.SortFunc(l.spans, func(a, b workEntry) int {
		if x := compareWorkView(a.view, b.view); x != 0 {
			return x
		}
		if x := compareWorkOp(a.op, b.op); x != 0 {
			return x
		}
		return cmp.Compare(a.lo, b.lo)
	})
	var track workTrack
	end = 0
	for _, s := range l.spans {
		if s.workTrack != track {
			track = s.workTrack
			end = 0
		}
		ops += addWorkInterval(&end, s.workSegment)
	}
	t := &l.Total
	t.Visits += bytes
	t.ViewUnion += views
	t.OperationUnion += ops
	t.SameOperation += bytes - ops
	t.DifferentOperations += ops - views
	slices.SortFunc(l.source, func(a, b workSegment) int { return cmp.Compare(a.lo, b.lo) })
	end = 0
	for _, s := range l.source {
		t.SourceVisits += uint64(s.hi - s.lo)
		t.SourceUnion += addWorkInterval(&end, s)
	}
	clear(l.spans)
	clear(l.source)
	l.spans = l.spans[:0]
	l.source = l.source[:0]
}
