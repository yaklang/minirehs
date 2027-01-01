//go:build minirehs_observe

package ragel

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
