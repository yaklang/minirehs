//go:build !minirehs_observe

package ragel

// WorkEnabled is a compile-time switch. Disabled builds have no observer
// storage in a scratch lane or calls in the byte loop.
const WorkEnabled = false

type workLane struct{}

func (l *workLane) bind(*regionWork, int)                   {}
func (l workLane) record(WorkKind, ViewKind, int, int, int) {}

func countRegionEval() {}

// RegionEvalEntries has no process counters without minirehs_observe.
func RegionEvalEntries() uint64 { return 0 }
