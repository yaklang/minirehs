package ragel

import (
	"errors"
	"math"
	"math/bits"
)

// GramTap selects positions in an eight-symbol window, oldest first.
// Offsets 0b101 therefore selects the first and third symbols. Taps fire
// in declaration order, so floating point accumulation is deterministic.
type GramTap struct {
	Positions uint8
	Salt      uint64
	Weight    float32
}

// GramSampleSpec is a bounded, source-aligned sequence of normalized grams.
// For short inputs the full view is used. For long inputs the first,
// center and last windows start in source space and consume a budget in
// output symbols. No two windows consume the same source symbol.
type GramSampleSpec struct {
	Head, Center, Tail int
	MaxSource          int
	// IndexLimit is optional. It extends only the source-aligned sample,
	// not the advertised budget of the complete grammar observation.
	IndexLimit         int
	FoldASCII, Percent bool
	Taps               []GramTap
}

type gramTap struct {
	at           [8]uint8
	count, width uint8
	salt         uint64
	weight       float32
	weightBits   uint32
}

type GramSamplePlan struct {
	head, center, tail, limit, indexLimit int
	normalized                            [256]uint16
	percent                               bool
	taps                                  []gramTap
}

func CompileGramSample(s GramSampleSpec) (*GramSamplePlan, error) {
	if s.IndexLimit == 0 {
		s.IndexLimit = s.MaxSource
	}
	if s.IndexLimit < s.MaxSource || s.IndexLimit > 1<<24 || s.Head < 1 || s.Center < 1 || s.Tail < 1 || s.Head > 4096 || s.Center > 4096 || s.Tail > 4096 || s.Head+s.Center+s.Tail > 4096 || s.MaxSource < s.Head+s.Center+s.Tail || s.MaxSource > 1<<24 || len(s.Taps) == 0 || len(s.Taps) > 64 {
		return nil, errors.New("ragel: invalid gram sample budget")
	}
	p := &GramSamplePlan{head: s.Head, center: s.Center, tail: s.Tail, limit: s.MaxSource, indexLimit: s.IndexLimit, percent: s.Percent}
	for i := range p.normalized {
		p.normalized[i] = uint16(i)
		if s.FoldASCII {
			p.normalized[i] = uint16(asciiLowerLUT[i])
		}
	}
	for _, tap := range s.Taps {
		if tap.Positions == 0 || math.IsNaN(float64(tap.Weight)) || math.IsInf(float64(tap.Weight), 0) || math.Abs(float64(tap.Weight)) > math.MaxFloat32/(4096*64) {
			return nil, errors.New("ragel: invalid gram projection")
		}
		op := gramTap{salt: tap.Salt, weight: tap.Weight, weightBits: math.Float32bits(tap.Weight), width: uint8(bits.Len8(tap.Positions))}
		for b := tap.Positions; b != 0; b &= b - 1 {
			op.at[op.count] = uint8(bits.TrailingZeros8(b))
			op.count++
		}
		p.taps = append(p.taps, op)
	}
	return p, nil
}

// GramSample carries signed bins only. No lexical storage is exported.
type GramSample struct {
	Bins            [64]float32
	Source, Symbols int
	Status          GrammarStatus
}

// The final center is unknown for a chunked source. Retain normalized
// symbol classes and transition widths, never input chunks. Limit the
// storage independently of message length. At EOF only the selected
// symbols (at most Head + Center + Tail) are reduced, without decoding.
type gramReader struct {
	escape, high byte
	// Fixed source coordinates let us skip unobservable positions even on
	// very wide fields. A percent triplet consumes at most three positions.
	extent int

	plan        *GramSamplePlan
	units       []uint16
	local       [1024]uint16
	n           int
	status      GrammarStatus
	indexStatus GrammarStatus
}

func (r *gramReader) reset(p *GramSamplePlan) {
	if len(r.units) > 0 {
		clear(r.units)
	}
	r.extent, r.escape, r.high = 0, 0, 0
	r.plan, r.n, r.status, r.indexStatus = p, 0, 0, 0
	r.units = r.units[:0]
	if p != nil && r.units == nil {
		r.units = r.local[:0]
	}
}

func (r *gramReader) expect(n int) {
	p := r.plan
	if p != nil && n > 6*(p.head+p.center+p.tail) {
		r.extent = n
	}
}

// slot maps only the three nonoverlapping source windows. Independent
// offsets still count bytes, including starts in the middle of an escape.
func (r *gramReader) slot(i int) int {
	if r.extent == 0 {
		return i
	}
	p := r.plan
	center, tail := (r.extent-p.center)/2, r.extent-p.tail
	switch {
	case i < 3*p.head:
		return i
	case i >= center && i-center < 3*p.center:
		return 3*p.head + i - center
	case i >= tail && i < r.extent:
		return 3*(p.head+p.center) + i - tail
	default:
		return -1
	}
}
func (r *gramReader) push(b byte) {
	p := r.plan
	r.n++
	if r.n > p.limit {
		r.status |= Overflow
		if r.extent == 0 && r.n > p.indexLimit {
			r.indexStatus |= Overflow
			return
		}
	}
	if r.extent != 0 && r.slot(r.n-1) < 0 {
		return
	}
	if len(r.units) == cap(r.units) {
		budget := p.indexLimit
		if r.extent != 0 {
			budget = 3*(p.head+p.center) + p.tail
		}
		buf := make([]uint16, len(r.units), min(budget, cap(r.units)*2))
		copy(buf, r.units)
		clear(r.units)
		r.units = buf
	}
	r.units = append(r.units, p.normalized[b])
}

func (r *gramReader) pushSpan(src []byte) {
	p := r.plan
	if p == nil || len(src) == 0 {
		return
	}
	if r.extent != 0 {
		for _, b := range src {
			r.push(b)
		}
		return
	}
	if r.indexStatus != 0 {
		r.n += len(src)
		return
	}
	rem := p.indexLimit - r.n
	take := len(src)
	if take > rem {
		r.status |= Overflow
		r.indexStatus |= Overflow
		r.n += take
		take = rem
		if take <= 0 {
			return
		}
	} else {
		r.n += take
		if r.n > p.limit {
			r.status |= Overflow
		}
	}
	need := len(r.units) + take
	if need > cap(r.units) {
		newCap := cap(r.units)
		if newCap == 0 {
			newCap = 64
		}
		for newCap < need {
			newCap *= 2
		}
		if newCap > p.indexLimit {
			newCap = p.indexLimit
		}
		buf := make([]uint16, len(r.units), newCap)
		copy(buf, r.units)
		clear(r.units)
		r.units = buf
	}
	base := len(r.units)
	dst := r.units[:base+take]
	norm := &p.normalized
	for i := 0; i < take; i++ {
		dst[base+i] = norm[src[i]]
	}
	r.units = dst
}

// The only writer of substitutions is the active view decoder. Indexing
// every source boundary also preserves an interior window which starts
// midway through an escape.
func (r *gramReader) encoded(b byte) {
	if r.plan.percent && r.n >= 3 && r.indexStatus == 0 {
		if j := r.slot(r.n - 3); j >= 0 {
			r.units[j] = r.plan.normalized[b] | 2<<8
		}
	}
}

func (r *gramReader) result() GramSample {
	return r.sample(r.status)
}

type gramSampleState struct {
	out    GramSample
	win    uint64
	used   int
	offset int
}

func (st *gramSampleState) next(taps []gramTap) {
	used := st.used
	win := st.win
	for ti := range taps {
		op := &taps[ti]
		if used < int(op.width) {
			continue
		}
		var h uint64
		switch op.count {
		case 2:
			h = ((win>>(op.at[0]*8))&0xff)<<8 | ((win >> (op.at[1] * 8)) & 0xff)
		case 3:
			h = ((win>>(op.at[0]*8))&0xff)<<16 | ((win>>(op.at[1]*8))&0xff)<<8 | ((win >> (op.at[2] * 8)) & 0xff)
		case 5:
			h = ((win>>(op.at[0]*8))&0xff)<<32 | ((win>>(op.at[1]*8))&0xff)<<24 | ((win>>(op.at[2]*8))&0xff)<<16 | ((win>>(op.at[3]*8))&0xff)<<8 | ((win >> (op.at[4] * 8)) & 0xff)
		default:
			for j := uint8(0); j < op.count; j++ {
				h = h<<8 | ((win >> (op.at[j] * 8)) & 0xff)
			}
		}
		h ^= op.salt
		h ^= h >> 30
		h *= 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		st.out.Bins[h&63] += math.Float32frombits(op.weightBits ^ ((uint32(h>>9) & 1) << 31))
	}
	st.win = win >> 8
}

func (st *gramSampleState) take(r *gramReader, taps []gramTap, i, n int) {
	units := r.units
	if r.extent == 0 {
		for i = max(i, st.offset); i < r.n && n > 0; n-- {
			u := units[i]
			i += int(u>>8) + 1
			st.win |= uint64(byte(u)) << (uint(st.used) * 8)
			st.used++
			st.out.Symbols++
			if st.used == 8 {
				st.next(taps)
				st.used = 7
			}
		}
	} else {
		for i = max(i, st.offset); i < r.n && n > 0; n-- {
			u := units[r.slot(i)]
			i += int(u>>8) + 1
			st.win |= uint64(byte(u)) << (uint(st.used) * 8)
			st.used++
			st.out.Symbols++
			if st.used == 8 {
				st.next(taps)
				st.used = 7
			}
		}
	}
	st.offset = i
}

func (r *gramReader) sample(status GrammarStatus) GramSample {
	p := r.plan
	if r.extent != 0 && r.n != r.extent {
		status |= Invalid
	}
	if status != 0 || p == nil {
		return GramSample{Source: r.n, Status: status}
	}
	st := gramSampleState{
		out: GramSample{Source: r.n, Status: status},
	}
	taps := p.taps
	if r.n <= p.head+p.center+p.tail {
		st.take(r, taps, 0, r.n)
	} else {
		st.take(r, taps, 0, p.head)
		st.take(r, taps, (r.n-p.center)/2, p.center)
		st.take(r, taps, r.n-p.tail, p.tail)
	}
	for st.used > 0 {
		st.next(taps)
		st.used--
	}
	return st.out
}

func (o FlowOutput) GramSample() (GramSample, bool) {
	if o.field == nil || o.field.grams.plan == nil {
		return GramSample{}, false
	}
	r := &o.field.grams
	return r.result(), true
}

// IndexedGrams is the independently bounded head/centre/tail reduction.
// It shares the decoder and symbol index with GramSample. The second
// return value is the full-view status, which may report exhaustion even
// when all requested windows were observed.
func (o FlowOutput) IndexedGrams() (GramSample, GrammarStatus, bool) {
	if o.field == nil || o.field.grams.plan == nil {
		return GramSample{}, 0, false
	}
	r := &o.field.grams
	if r.extent == 0 && r.plan.indexLimit == r.plan.limit {
		return r.result(), r.status, true
	}
	return r.sample(r.indexStatus), r.status, true
}
