package ragel

import (
	"errors"
	"math/bits"
	"sort"
)

// ActionSampleSpec bounds the number of action symbols independently of
// the transport. Each window is centred on a uniformly spaced anchor.
// Cuts prefer the closest boundary in the requested direction, then the
// opposite direction. Separators are ordered by priority. A repeated
// toggle can suspend and resume a context around skipped intervals.
type ActionSampleSpec struct {
	Windows, Width, Radius int
	Separators, Join       string
	UTF8                   bool
	Toggle                 byte
	Run                    int
	Suspend, Resume        string
	MaxSource              int
}
type actionSamplePlan struct {
	ActionSampleSpec
	first, limit, extra int
	classes             [256]uint8
}

func compileActionSample(d *ActionSampleSpec, s FlowActionSpec) (*actionSamplePlan, error) {
	if d == nil {
		return nil, nil
	}
	if d.Windows < 2 || d.Windows > 16 || d.Width < 1 || d.Width > 65536 || d.Width*d.Windows != s.MaxBytes || d.Radius < 0 || d.Radius >= d.Width || d.Radius > 512 || d.Width-d.Radius < max(s.Selection.Minimum, s.Partitions.Short) || d.MaxSource < s.MaxBytes || d.MaxSource > 16<<20 || len(d.Separators) > 4 || d.Run < 0 || d.Run > 32 || len(d.Join)+len(d.Suspend)+len(d.Resume) > 128 {
		return nil, errors.New("ragel: invalid sample bounds")
	}
	extra := 2*(d.Windows-1)*d.Radius + d.Windows*(len(d.Join)+len(d.Suspend)+len(d.Resume))
	if extra > 4096 {
		return nil, errors.New("ragel: excess sampling alignment budget")
	}
	a := &actionSamplePlan{ActionSampleSpec: *d, first: d.Width - d.Radius, limit: s.MaxBytes, extra: extra}
	for i := 0; i < len(d.Separators); i++ {
		a.classes[d.Separators[i]] = uint8(i + 1)
	}
	return a, nil
}

// Only the adjustable suffix is pending. Position indexes are populated
// during ingestion. At commit, bounded rank/select queries replace scans
// of the unselected gaps. Each accepted symbol is dispatched once.
type sampleBand struct{ from, to, source int }
type actionSample struct {
	bands   [16]sampleBand
	count   int
	plan    *actionSamplePlan
	suffix  []byte
	markers []int
	edges   [][4]uint64
	run, n  int
}

func (r *actionSample) reset(p *actionSamplePlan) {
	if r.n == 0 && r.count == 0 && r.run == 0 && len(r.suffix) == 0 && len(r.markers) == 0 && len(r.edges) == 0 {
		r.plan = p
		return
	}
	clear(r.suffix)
	*r = actionSample{plan: p, suffix: r.suffix[:0], markers: r.markers[:0], edges: r.edges[:0]}
}
func (r *actionSample) put(a *flowActionReader, b byte) {
	p, i := r.plan, r.n
	r.n++
	if i >= p.MaxSource {
		a.status = Overflow
		a.dropped++
		return
	}
	if p.Run != 0 {
		if b == p.Toggle {
			r.run++
			if r.run == p.Run {
				r.markers = append(r.markers, i+1-p.Run)
			}
		} else {
			r.run = 0
		}
	}
	if i < p.first {
		a.put(b)
		return
	}
	r.index(b)
}

func (r *actionSample) index(b byte) {
	p := r.plan
	off := len(r.suffix)
	if off&63 == 0 {
		r.edges = append(r.edges, [4]uint64{})
	}
	if c := p.classes[b]; c != 0 {
		r.edges[off>>6][c-1] |= uint64(1) << (off & 63)
	}
	r.suffix = append(r.suffix, b)
}
func (r *actionSample) boundary(k, lo, hi int, forward bool) int {
	if lo >= hi {
		return -1
	}
	a, b := lo>>6, (hi-1)>>6
	for i := a; i <= b; i++ {
		idx := i
		if !forward {
			idx = b - (i - a)
		}
		m := r.edges[idx][k]
		if idx == a {
			m &= ^uint64(0) << (lo & 63)
		}
		if idx == b {
			m &= ^uint64(0) >> (63 - ((hi - 1) & 63))
		}
		if m != 0 {
			if forward {
				return idx*64 + bits.TrailingZeros64(m)
			}
			return idx*64 + 63 - bits.LeadingZeros64(m)
		}
	}
	return -1
}
func (r *actionSample) cut(at int, forward bool) int {
	p := r.plan
	i := at - p.first
	lo, hi := max(0, i-p.Radius), min(len(r.suffix), i+p.Radius)
	for k := 0; k < len(p.Separators); k++ {
		var j int
		if forward {
			j = r.boundary(k, i, hi, true)
			if j < 0 {
				j = r.boundary(k, lo, i, false)
			}
		} else {
			j = r.boundary(k, lo, i+1, false)
			if j < 0 {
				j = r.boundary(k, i+1, hi, true)
			}
		}
		if j >= 0 {
			i = j + 1
			break
		}
	}
	if p.UTF8 {
		for i > 0 && i < len(r.suffix) && r.suffix[i]&0xc0 == 0x80 {
			if forward {
				i++
			} else {
				i--
			}
		}
	}
	return i + p.first
}
func (r *actionSample) toggle(lo, hi int) bool {
	p := r.plan
	if p.Run == 0 || hi-lo < p.Run {
		return false
	}
	n := sort.SearchInts(r.markers, hi-p.Run+1) - sort.SearchInts(r.markers, lo)
	// A run spanning a new boundary starts again in that window.
	x := lo - p.first
	if x > 0 && r.suffix[x-1] == p.Toggle {
		k := 0
		for k < p.Run && r.suffix[x+k] == p.Toggle {
			k++
		}
		if k == p.Run {
			n++
		}
	}
	return n&1 != 0
}

// A deferred subscriber already owns the storage. Transfer only the
// chosen interval without a second symbol dispatch over the sample.
func (r *actionSample) commitBand(a *flowActionReader, from, to int) {
	span := r.suffix[from:to]
	if a.deferred && a.status == 0 && len(span) <= a.plan.max-len(a.raw) {
		a.raw = append(a.raw, span...)
		return
	}
	for _, b := range span {
		a.put(b)
	}
}
func (r *actionSample) finish(a *flowActionReader) bool {
	p := r.plan
	if r.n <= p.limit {
		r.commitBand(a, 0, len(r.suffix))
		return false
	}
	put := func(text string) {
		for k := 0; k < len(text); k++ {
			a.put(text[k])
		}
	}
	prev, open := 0, false
	for j := 0; j < p.Windows; j++ {
		from := j * (r.n - p.Width) / (p.Windows - 1)
		to := from + p.Width
		if j > 0 {
			from = max(prev, r.cut(from, false))
		}
		if j < p.Windows-1 {
			to = r.cut(to, true)
		}
		if to <= from {
			continue
		}
		if r.toggle(prev, from) {
			open = !open
		}
		if prev > 0 {
			put(p.Join)
		}
		if open {
			put(p.Resume)
		}
		start := len(a.raw)
		if j == 0 {
			start = 0
		}
		r.bands[r.count] = sampleBand{start, start + to - from, from}
		r.count++
		r.commitBand(a, max(from-p.first, 0), to-p.first)
		if r.toggle(from, to) {
			open = !open
		}
		if open {
			put(p.Suspend)
		}
		prev = to
	}
	return true
}
