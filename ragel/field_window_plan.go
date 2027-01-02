package ragel

import (
	"errors"
	"math/bits"
	"slices"
)

// FieldWindow requests all nonempty prefix classes in a bounded interval
// [Start,Start+Width). A short field can commit a shorter prefix. The
// classifier's low bit maps to bit Shift of the result.
type FieldWindow struct {
	Start, Width int
	Classifier   *ASCIIClassifier
	Shift        uint8
}

// FieldWindows schedules disjoint windows. No active DFA, byte storage
// or callback is needed between them. The same immutable schedule serves
// contiguous, segmented and already-loaded packed input.
type FieldWindows struct {
	jobs []FieldWindow
	bits uint64
}

func CompileFieldWindows(spec ...FieldWindow) (*FieldWindows, error) {
	if len(spec) == 0 || len(spec) > 64 {
		return nil, errors.New("ragel: missing or oversized field windows")
	}
	p := &FieldWindows{jobs: slices.Clone(spec)}
	slices.SortFunc(p.jobs, func(a, b FieldWindow) int {
		if a.Start < b.Start {
			return -1
		}
		if a.Start > b.Start {
			return 1
		}
		return 0
	})
	p.jobs = slices.Compact(p.jobs)
	end := 0
	for _, w := range p.jobs {
		q := w.Classifier
		if q == nil || len(q.next) < 2 || w.Start < end || w.Start > 65535 || w.Width < 1 || w.Width > 64 || w.Shift >= 64 || q.output[1] != 0 {
			return nil, errors.New("ragel: invalid or overlapping field window")
		}
		end = w.Start + w.Width
		var used uint64
		for _, bits := range q.output {
			used |= bits
		}
		if bits.Len64(used) > 64-int(w.Shift) {
			return nil, errors.New("ragel: field window output overflow")
		}
		p.bits |= used << w.Shift
	}
	return p, nil
}

type windowCursor struct {
	next       int
	bits       uint64
	job, state uint16
}

const noWindow = int(^uint(0) >> 1)

func (p *FieldWindows) start() windowCursor {
	if p == nil || len(p.jobs) == 0 {
		return windowCursor{next: noWindow}
	}
	return windowCursor{next: p.jobs[0].Start, state: 1}
}

func (x *windowCursor) step(p *FieldWindows, i int, c byte) {
	if i == x.next {
		x.consume(p, c)
	}
}
func (x *windowCursor) consume(p *FieldWindows, c byte) {
	t := &p.jobs[x.job]
	q := t.Classifier
	state := q.next[x.state][c]
	x.next++
	if state != 0 {
		x.bits |= q.output[state] << t.Shift
		if x.next < t.Start+t.Width {
			x.state = state
			return
		}
	}
	x.job++
	if int(x.job) >= len(p.jobs) {
		x.next = noWindow
		return
	}
	x.next = p.jobs[x.job].Start
	x.state = 1
}

func (x *windowCursor) packed(p *FieldWindows, start, n int, v uint64) {
	for x.next < start+n {
		x.consume(p, byte(v>>(uint(x.next-start)*8)))
	}
}

// Classify is the standalone entry for a field with no enclosing cursor.
// It reads only requested positions and stops dead prefixes immediately.
func (p *FieldWindows) Classify(data []byte) uint64 {
	x := p.start()
	for x.next < len(data) {
		x.consume(p, data[x.next])
	}
	return x.bits
}
