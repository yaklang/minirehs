//go:build cgo

package ragel

/*
#include "surface_fast.h"
*/
import "C"

import "slices"

// A short excess run can defer a spelling decision until a later run or
// EOF. During this interval the selection's only output is pending, not
// the action sample. Advance that destination and the physical surface in
// the same native pass. The kernel stops before the first new gap.
func (s *GrammarStream) pendingSurface(row *machineRow, id uint16, universal bool, src []byte, v *actionSelection) int {
	c, p := &v.runs, v.plan
	if p == nil || v.reduced || v.sourceActive || v.fixed != nil && v.fixed.width != 0 ||
		c.hit || c.closed || c.at-c.start > p.Runs.keep && !p.Runs.skip[c.last] {
		return 0
	}
	// A mandatory source fork and pending overflow have observable effects
	// on their first byte. Leave the crossing symbol to the normal edge.
	at := len(v.pending)
	budget := min(len(src), p.MaxPending-at, 65536)
	if p.source != nil && p.sample != nil {
		budget = min(budget, p.sample.limit-c.at)
	}
	if budget < 24 || p.Runs.keep > 1<<31-1 || c.at > 1<<31-1-budget {
		return 0
	}
	sn := s.getSurfaceNativeState()
	rc := &sn.rc
	*rc = C.ragel_c_surface_run{
		keep:     C.uint32_t(p.Runs.keep),
		cur_run:  C.uint32_t(c.at - c.start),
		cur_last: C.uint8_t(c.last),
	}
	v.pending = slices.Grow(v.pending, budget)
	dst := v.pending[at : at+budget]
	n := s.runSurfaceOnlyNativeCore(row, id, universal, src[:budget], rc, &dst[0], &p.Runs.skip[0], &c.counts[0], nil, nil)
	if n != 0 {
		v.pending = v.pending[:at+n]
		// The native histogram includes this interval. RunCursor counts
		// closed runs only, so transfer the opening and closing tails.
		c.counts[c.last] += c.at - c.start
		c.at += n
		c.last = byte(rc.cur_last)
		c.start = c.at - int(rc.cur_run)
		c.counts[c.last] -= int(rc.cur_run)
	}
	return n
}
