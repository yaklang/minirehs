package ragel

import "slices"

// Bind the same raw, non-forking transitions after selection starts.
// A reduction, explicit source capture, spelling divergence or pending
// gap requires the general selection transitions instead.
func bindLiveActions(f *flowField, row *wideProgram, n int) (d wideActionWindow) {
	v, a := f.selection, &f.actions
	c, r := &v.runs, &v.sampler
	p := r.plan
	if p == nil || v.reduced || v.holding || v.sourceActive || c.closed || c.hit || c.deleted != 0 ||
		f.actionSource() != &f.stream.field.Raw || c.at != f.stream.field.Raw.Bytes || c.at != r.n || c.at != f.raw.roll.out.Width ||
		p.Run != 0 && row.dense[p.Toggle] != 0 {
		return
	}
	n = v.plainSliceBudget(a, n)
	if n < 96 {
		return
	}
	if r.n < p.first {
		n = min(n, p.first-r.n)
		if n < 96 || cap(a.raw)-len(a.raw) < n || len(a.raw) != r.n {
			return
		}
		d.dst = a.raw[len(a.raw) : len(a.raw)+n]
	} else {
		// Dense symbols commit in pairs without emitting separator events.
		// Admit only alphabets with no such separator in the pair step.
		for i := 0; i < len(p.Separators); i++ {
			if row.dense[p.Separators[i]] != 0 {
				return
			}
		}
		n = min(n, 4096)
		k := len(r.suffix)
		r.suffix = slices.Grow(r.suffix, n)
		d.dst = r.suffix[k : k+n]
		need := (k + n + 63) >> 6
		r.edges = slices.Grow(r.edges, need-len(r.edges))
		old := len(r.edges)
		r.edges = r.edges[:need]
		clear(r.edges[old:])
		d.suffix = true
	}
	d.live, d.field = v, f
	d.threshold, d.toggle = p.Run, p.Toggle
	d.last, d.run = c.last, c.at-c.start
	d.keep, d.skip = c.plan.keep, &c.plan.skip
	return
}

// This rollup and the selector describe the identical committed source.
// Only the open run is absent from the selector's histogram. A later
// source fork must observe the exact histogram of the closed runs.
func (d *wideActionWindow) finishLive(n int, last byte, run int) {
	v, f := d.live, d.field
	c, r := &v.runs, &v.sampler
	c.counts = f.raw.roll.wide
	c.counts[last] -= run
	c.at += n
	c.last = last
	c.start = c.at - run
	r.n += n
	if r.plan.Run != 0 {
		r.run = 0
		if last == r.plan.Toggle {
			r.run = run
		}
	}
	if d.suffix {
		r.suffix = r.suffix[:len(r.suffix)+n]
		r.edges = r.edges[:(len(r.suffix)+63)>>6]
	} else {
		f.actions.raw = f.actions.raw[:len(f.actions.raw)+n]
	}
}
