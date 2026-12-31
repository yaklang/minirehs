//go:build minirehs_observe

package ragel

import "sync/atomic"

var evalEntries atomic.Uint64

func countRegionEval() { evalEntries.Add(1) }

// RegionEvalEntries is an aggregate entry counter for diagnostic builds.
// It includes an attempted use of an expired or empty borrowed result.
// Take deltas only in an isolated process, not as per-request attribution.
func RegionEvalEntries() uint64 { return evalEntries.Load() }

const WorkEnabled = true

type workLane struct {
	owner *regionWork
	index int
}

func (l *workLane) bind(w *regionWork, i int) { l.owner = w; l.index = i }
func (l workLane) record(k WorkKind, v ViewKind, lo, hi, budget int) {
	if l.owner != nil && l.owner.visit != nil {
		l.owner.visit(WorkEvent{Kind: k, Index: l.index, View: v, Lo: lo, Hi: hi, Budget: budget})
	}
}
