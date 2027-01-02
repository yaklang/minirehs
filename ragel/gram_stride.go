package ragel

import "errors"

// GramStrideSpec describes signed, ordered n-gram keys for inputs whose
// length is known when the field starts. Prefix starts are at multiples
// of PrefixStep before PrefixBytes. The adaptive stride covers the tail
// in at most TailStarts positions. If all starts fit the combined budget,
// sampling is dense. Min and Max are inclusive byte widths from 1 to 7.
type GramStrideSpec struct {
	Min, Max                            int
	PrefixBytes, PrefixStep, TailStarts int
	BucketBits                          uint8
	Salts                               [2]uint64
	FoldASCII                           bool
	Space                               []byte
}

// GramStridePlan is immutable. Unlike GramSamplePlan it retains the
// sign and order of each key, including duplicates and short final grams.
type GramStridePlan struct {
	normalize                            [256]byte
	salts                                [2]uint64
	mask                                 uint64
	min, max, prefix, step, tail, starts int
}

func CompileGramStride(s GramStrideSpec) (*GramStridePlan, error) {
	if s.Min < 1 || s.Max < s.Min || s.Max > 7 || s.BucketBits == 0 || s.BucketBits > 15 ||
		s.PrefixBytes < 0 || s.PrefixBytes > 4096 || s.PrefixStep < 1 || s.PrefixStep > 4096 ||
		s.PrefixBytes%s.PrefixStep != 0 || s.TailStarts < 1 || s.TailStarts > 4096 || s.PrefixBytes/s.PrefixStep+s.TailStarts > 4096 {
		return nil, errors.New("ragel: invalid gram stride or budget")
	}
	p := &GramStridePlan{salts: s.Salts, mask: 1<<s.BucketBits - 1, min: s.Min, max: s.Max, prefix: s.PrefixBytes, step: s.PrefixStep, tail: s.TailStarts, starts: s.PrefixBytes/s.PrefixStep + s.TailStarts}
	for i := range p.normalize {
		p.normalize[i] = byte(i)
		if s.FoldASCII {
			p.normalize[i] = asciiLowerLUT[i]
		}
	}
	for _, b := range s.Space {
		p.normalize[b] = ' '
	}
	return p, nil
}

// Capacity is the maximum number of emitted keys for any input size.
func (p *GramStridePlan) Capacity() int {
	if p == nil {
		return 0
	}
	return p.starts * (p.max - p.min + 1) * 2
}

// GramStrideReader owns only the rolling window and a caller-supplied
// destination. The input is never retained. A failed reader publishes no
// keys. Only a successful final Feed commits the destination prefix.
type GramStrideReader struct {
	p                                             *GramStridePlan
	keys                                          []uint16
	size, consumed, next, stride, written, visits int
	window                                        uint64
	status                                        GrammarStatus
	done                                          bool
}

// Start binds a known byte length and an output buffer. Data beyond the
// committed count is unspecified. A negative size signals Invalid.
func (p *GramStridePlan) Start(size int, dst []uint16) GramStrideReader {
	r := GramStrideReader{p: p, size: size, keys: dst}
	if p == nil || p.min == 0 || size < 0 {
		r.status = Invalid
		return r
	}
	if size-p.min >= p.starts {
		// Prefix starts can exhaust a short input even at the first sparse
		// length. The step below matters only after the prefix.
		r.stride = 1 + max(0, size-p.min-p.prefix)/p.tail
	}
	return r
}

func strideKey(x, mask uint64) uint16 {
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	x ^= x >> 31
	return uint16(x&mask) | uint16(x>>63)<<15
}

// Feed continues at the exact previous cursor. Overlapping grams use the
// retained low bytes. Wide steps skip gaps, including across chunk edges.
func (r *GramStrideReader) Feed(chunk []byte, final bool) (int, GrammarStatus) {
	if r == nil || r.p == nil || r.done {
		return 0, Invalid
	}
	if r.status != 0 {
		return 0, r.status
	}
	if len(chunk) > r.size-r.consumed || final && len(chunk) != r.size-r.consumed {
		r.status = Invalid
		return 0, r.status
	}
	p := r.p
	base := r.consumed
	limit := base + len(chunk)
	pos := base
	for r.next <= r.size-p.min {
		width := min(p.max, r.size-r.next)
		end := r.next + width
		from, to := max(pos, r.next), min(limit, end)
		if from < to {
			w := r.window
			for _, b := range chunk[from-base : to-base] {
				w = w<<8 | uint64(p.normalize[b])
			}
			r.visits += to - from
			r.window = w
			pos = to
		}
		if end > limit {
			break
		}
		r.emitWindow(width)
		if r.status != 0 {
			return 0, r.status
		}
	}
	r.consumed = limit
	if !final {
		return 0, Partial
	}
	r.done = true
	return r.written, 0
}

// emitWindow commits one sample and advances the next start. The chunk
// and in-loop readers use the same signed keys, order and tail schedule.
func (r *GramStrideReader) emitWindow(width int) {
	p := r.p
	n := 2 * (width - p.min + 1)
	if len(r.keys)-r.written < n {
		r.status = Overflow
		return
	}
	marker := uint64(1) << (width * 8)
	g := marker | r.window&(marker-1)
	for shift := (width - p.min) * 8; shift >= 0; shift -= 8 {
		x := g >> shift
		r.keys[r.written] = strideKey(x+p.salts[0], p.mask)
		r.keys[r.written+1] = strideKey(x+p.salts[1], p.mask)
		r.written += 2
	}
	r.advanceStart()
}

func (r *GramStrideReader) advanceStart() {
	p := r.p
	step := 1
	if r.stride != 0 {
		step = r.stride
		if r.next < p.prefix {
			step = p.step
		}
	}
	if step > r.size-p.min-r.next {
		r.next = r.size
		return
	}
	r.next += step
}

// accept advances with the symbol in the caller's action loop. Multiple
// short tail windows can end on the last input symbol.
func (r *GramStrideReader) accept(b byte) {
	p := r.p
	at := r.consumed
	r.consumed++
	if at < r.next || r.next > r.size-p.min || r.status != 0 {
		return
	}
	r.window = r.window<<8 | uint64(p.normalize[b])
	r.visits++
	for r.next <= r.size-p.min {
		width := min(p.max, r.size-r.next)
		if r.next+width > r.consumed {
			return
		}
		r.emitWindow(width)
		if r.status != 0 {
			return
		}
	}
}

// Visits counts source positions consumed by the rolling window, excluding
// skipped gaps. It never exceeds the declared byte length.
func (r *GramStrideReader) Visits() int { return r.visits }

// Project is the complete-input form of Start followed by one final Feed.
func (p *GramStridePlan) Project(input []byte, dst []uint16) (int, GrammarStatus) {
	if p != nil && p.min == 3 && p.max == 5 && p.step == 2 && len(dst) >= p.Capacity() && (len(input)-3 < p.starts || len(input) >= p.prefix+3) {
		return p.denseTriples(input, dst), 0
	}
	r := p.Start(len(input), dst)
	return r.Feed(input, true)
}

// Closed triples specialize consecutive widths 3,4,5 for full-sized
// output buffers. They use the same normalized alphabet and ordered
// salts. Shifting the marker with a window yields all three lengths.
func (p *GramStridePlan) triplet(w uint64, dst []uint16) {
	x := uint64(1)<<40 | w&((1<<40)-1)
	a, b, mask := p.salts[0], p.salts[1], p.mask
	_ = dst[5]
	dst[0], dst[1] = strideKey((x>>16)+a, mask), strideKey((x>>16)+b, mask)
	dst[2], dst[3] = strideKey((x>>8)+a, mask), strideKey((x>>8)+b, mask)
	dst[4], dst[5] = strideKey(x+a, mask), strideKey(x+b, mask)
}
func (p *GramStridePlan) pair(x uint64, dst []uint16) {
	_ = dst[1]
	dst[0], dst[1] = strideKey(x+p.salts[0], p.mask), strideKey(x+p.salts[1], p.mask)
}

func (p *GramStridePlan) first3(b []byte) uint64 {
	_ = b[2]
	return uint64(p.normalize[b[0]])<<16 | uint64(p.normalize[b[1]])<<8 | uint64(p.normalize[b[2]])
}

func (p *GramStridePlan) denseTriples(data []byte, dst []uint16) int {
	if len(data) < 3 {
		return 0
	}
	w := p.first3(data)
	n := 0
	if len(data)-3 >= p.starts {
		// The two-byte step carries three already observed bytes across
		// the boundary between the prefix and the adaptive tail.
		for i := 3; i < p.prefix+3; i += 2 {
			w = w<<16 | uint64(p.normalize[data[i]])<<8 | uint64(p.normalize[data[i+1]])
			p.triplet(w, dst[n:])
			n += 6
		}
		data = data[p.prefix:]
		if step := 1 + (len(data)-3)/p.tail; step > 1 {
			if step >= 5 {
				// Disjoint samples skip the entire unobserved gap. The first three
				// bytes have already been read by the prefix, including prefix zero.
				for {
					if len(data) < 5 {
						return p.finishShort(data, dst, n, w)
					}
					w = w<<16 | uint64(p.normalize[data[3]])<<8 | uint64(p.normalize[data[4]])
					p.triplet(w, dst[n:])
					n += 6
					if step > len(data)-3 {
						return n
					}
					data = data[step:]
					w = p.first3(data)
				}
			}
			// A hop of two, three or four carries only the new symbols.
			pos := 3
			for i := 0; i <= len(data)-3; {
				end := i + min(5, len(data)-i)
				for _, c := range data[pos:end] {
					w = w<<8 | uint64(p.normalize[c])
				}
				if len(data)-i < 5 {
					if len(data)-i == 4 {
						x := uint64(1)<<32 | w&0xffffffff
						p.pair(x>>8, dst[n:])
						p.pair(x, dst[n+2:])
						return n + 4
					}
					p.pair(1<<24|w&0xffffff, dst[n:])
					return n + 2
				}
				pos = end
				p.triplet(w, dst[n:])
				n += 6
				if step > len(data)-3-i {
					break
				}
				i += step
			}
			return n
		}
	}
	if len(data) > 3 {
		w = w<<8 | uint64(p.normalize[data[3]])
		for _, b := range data[4:] {
			w = w<<8 | uint64(p.normalize[b])
			p.triplet(w, dst[n:])
			n += 6
		}
		x := uint64(1)<<32 | w&0xffffffff
		p.pair(x>>8, dst[n:])
		p.pair(x, dst[n+2:])
		n += 4
	}
	p.pair(1<<24|w&0xffffff, dst[n:])
	return n + 2
}

func (p *GramStridePlan) finishShort(data []byte, dst []uint16, n int, w uint64) int {
	x := uint64(1)<<24 | w&0xffffff
	p.pair(x, dst[n:])
	if len(data) == 4 {
		p.pair(x<<8|uint64(p.normalize[data[3]]), dst[n+2:])
		return n + 4
	}
	return n + 2
}

// OrderedKeys copies a committed product, never an input view. No partial
// prefix is exposed on failure. A missing subscription is distinguishable
// from a valid empty sequence or a destination that is too small.
func (o FlowOutput) OrderedKeys(dst []uint16) (int, GrammarStatus, bool) {
	if o.field == nil {
		return 0, 0, false
	}
	// A framed column may learn its width only at commit. A matching
	// ordered sequence has already seen the same physical symbols.
	if o.field.stride.p == nil {
		s := o.field.stream
		if s == nil || s.sequence == nil {
			return 0, 0, false
		}
		f := &s.field.FieldFacts
		return s.sequence.Read(f.Role, f.RawStart, f.RawEnd, dst)
	}
	q := &o.field.stride
	if q.status != 0 {
		return 0, q.status, true
	}
	if !q.done {
		return 0, Pending, true
	}
	if len(dst) < q.written {
		return 0, Overflow, true
	}
	return copy(dst, q.keys[:q.written]), 0, true
}

// WithSubstitutions specializes an ordered vocabulary for a one-to-one
// input transform. Substitutions are simultaneous and precede normalization.
// Changing the supplied map later cannot change either plan.
func (p *GramStridePlan) WithSubstitutions(substitutions map[byte]byte) *GramStridePlan {
	if p == nil || p.min == 0 {
		return nil
	}
	q := *p
	for from, to := range substitutions {
		q.normalize[from] = p.normalize[to]
	}
	return &q
}
