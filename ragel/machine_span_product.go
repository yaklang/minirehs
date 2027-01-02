package ragel

// The word component is the residual of the trigram language. A pair with no
// outgoing hits has exactly the future of its last code. A last code
// that never begins a trigram, in turn, is equivalent to the empty word.
// Build only reachable residuals of the AC and this quotient. The original
// word positions and AC states are preserved at every exit.
type spanProduct struct {
	alphabet [256]byte
	tail     []uint16
	entry    []uint16
	steps    []uint32
	ac       []uint16
	heads    int
	width    int
	shift    uint
}

// A bounded optimization. Plans with a larger cross product keep their
// independent transducers. There is no change to either alphabet or to
// the amount of input accepted.
func compileSpanProduct(j *jointLex, w *WordPlan) *spanProduct {
	if j == nil || w == nil || w.stride == 0 {
		return nil
	}
	n := w.stride
	p := &spanProduct{shift: j.shift, tail: make([]uint16, n*n)}
	var starts [64]bool
	roots := []int{0}
	for pair := 0; pair < n*n; pair++ {
		row := w.out[pair*n : (pair+1)*n]
		for _, hit := range row {
			if hit != 0 {
				p.tail[pair] = uint16(len(roots))
				roots = append(roots, pair)
				starts[pair/n] = true
				break
			}
		}
	}
	for b := 1; b < n; b++ {
		if starts[b] {
			p.tail[b] = uint16(len(roots))
			roots = append(roots, b)
		}
	}
	for pair := n; pair < n*n; pair++ {
		if p.tail[pair] == 0 {
			p.tail[pair] = p.tail[pair%n]
		}
	}
	p.heads = len(roots)
	if p.heads*len(j.hits) > 16384 {
		return nil
	}
	p.entry = make([]uint16, p.heads*len(j.hits))
	type letter struct{ code, ac byte }
	var letters []letter
	classes := map[letter]byte{}
	for i := 0; i < 256; i++ {
		b := byte(i)
		code := w.fast[b].code
		v := letter{code, j.alpha[b]}
		cls, ok := classes[v]
		if !ok {
			cls = byte(len(letters))
			classes[v] = cls
			letters = append(letters, v)
		}
		p.alphabet[b] = cls
	}
	p.width = len(letters)
	if p.width == 0 {
		return nil
	}
	// Use one-based row offsets. A missing entry is an input context
	// outside this reachable subgraph and never a rejecting transition.
	type state struct{ ac, word uint16 }
	queue := []state{{}}
	p.entry[0] = 1
	p.steps = append(p.steps, 0)
	for id := 0; id < len(queue); id++ {
		q := queue[id]
		base := roots[q.word]
		p.ac = append(p.ac, q.ac)
		for _, z := range letters {
			tr := j.next[int(q.ac)+int(z.ac)]
			ac := tr & 32767
			v := p.tail[(base%n)*n+int(z.code)]
			key := int(ac>>p.shift)*p.heads + int(v)
			off := p.entry[key]
			if off == 0 {
				if (len(queue)+1)*p.width > 16384 {
					return nil
				}
				off = uint16(1 + len(queue)*p.width)
				queue = append(queue, state{ac, v})
				p.entry[key] = off
			}
			cell := uint32(off) | uint32(w.out[base*n+int(z.code)])<<16 | uint32(tr&32768)<<16
			p.steps = append(p.steps, cell)
		}
	}
	return p
}

func (p *spanProduct) start(state uint16, base, stride int) uint16 {
	return p.entry[int(state>>p.shift)*p.heads+int(p.tail[base/stride])]
}
func (p *spanProduct) restore(off uint16) uint16 { return p.ac[(int(off)-1)/p.width] }

// The grammar cursor already carries the final two committed bytes.
// Restore the exact word-state encoding once when a product is left.
func restoreWordTail(r *flowFold, l *grammarLane) {
	r.run.base, r.run.prev = 0, 0
	if r.at != 0 {
		last := r.word.fast[l.last]
		r.run.base, r.run.prev = int(last.s1), int(last.s2)
		if r.at > 1 {
			r.run.base += int(r.word.fast[l.surfaceState.previous].s2)
		}
	}
}
