package ragel

// fixedSample retains only the neighbourhood of each possible cut when
// the producer can declare the exact field width. Distant intervals are
// mapped to equal strides. The prefix outside the first adjustable cut
// is deferred until the alternate run spelling has been adjudicated.
// A skipped interval contributes only parity of completed toggles.
type fixedSample struct {
	index                       actionSample
	prefix                      []byte
	width, stride, band, margin int
	next, start, limit, shift   int
	run                         int
	odd                         bool
}

func (s *actionSelection) expect(n int) {
	p := s.plan
	if p == nil || p.sample == nil || n <= min(p.sample.MaxSource, p.Runs.maxView) || p.Runs.maxView > p.MaxPending || p.Runs.maxView > p.sample.MaxSource {
		return
	}
	q := p.sample
	if n <= q.Windows*(q.Width+2*(q.Radius+q.Run+12)) {
		return
	}
	if s.fixed == nil {
		s.fixed = new(fixedSample)
	}
	s.fixed.reset(q, n)
}

func (z *fixedSample) reset(p *actionSamplePlan, n int) {
	z.index.reset(p)
	clear(z.prefix)
	*z = fixedSample{width: n, index: z.index, prefix: z.prefix[:0]}
	if p == nil {
		return
	}
	z.margin = p.Radius + p.Run + 4
	z.stride = p.Width + 2*z.margin + 2*p.Run + 8
	z.index.n = (p.Windows-1)*z.stride + p.Width
	z.advance(0)
}

func sampleAnchor(j, distance, steps int) int {
	return j*(distance/steps) + j*(distance%steps)/steps
}

func (z *fixedSample) advance(j int) {
	p := z.index.plan
	pos := sampleAnchor(j, z.width-p.Width, p.Windows-1)
	z.band = j
	z.start = max(0, pos-z.margin)
	z.limit = pos + p.Width + min(z.margin, z.width-p.Width-pos)
	z.shift = j*z.stride - pos
	z.next = z.start + z.shift
}

func (z *fixedSample) put(i int, b byte) {
	p := z.index.plan
	if i >= z.width {
		return
	}
	if i >= z.limit {
		z.advance(z.band + 1)
	}
	if z.band > 0 && z.odd && i == z.start+max(0, p.Run-1) {
		z.index.markers = append(z.index.markers, z.next-p.Run-2)
		z.odd = false
	}
	if p.Run > 0 {
		if b == p.Toggle {
			z.run++
			if z.run == p.Run {
				at := i - p.Run + 1
				if at < z.start {
					z.odd = !z.odd
				} else {
					z.index.markers = append(z.index.markers, at+z.shift)
				}
			}
		} else {
			z.run = 0
		}
	}
	if i < z.start {
		return
	}
	if i == z.start && z.band != 0 {
		// A marker crossing the erased interval cannot touch either cut.
		// Put its parity strictly inside that interval, away from both edges.
		for len(z.index.suffix)+p.first < z.next {
			z.index.index(0)
		}
	}
	if i < p.first {
		z.prefix = append(z.prefix, b)
	} else {
		z.index.index(b)
	}
}

func (z *fixedSample) finish(a *flowActionReader) {
	for _, b := range z.prefix {
		a.put(b)
	}
	z.index.finish(a)
	p := z.index.plan
	for j := 0; j < z.index.count; j++ {
		z.index.bands[j].source += sampleAnchor(j, z.width-p.Width, p.Windows-1) - j*z.stride
	}
}
