package ragel

import (
	"errors"
	"math"
	"math/bits"
)

// RollupSymbol assigns an input octet to a class (1..7, zero is outside
// the alphabet). Each Counts bit increments one of eight counters, Tags
// are ORed, and the low two Split bits select two half-field counters.
type RollupSymbol struct {
	Class, Counts, Tags, Split uint8
}

// RollupEdge contributes to the shared counters and an independent bank
// of eight transition counters. Class zero is reserved for the start.
type RollupEdge struct {
	Counts, Channels uint8
}

// RollupSpec declares statistics for one view of a bounded field. Window
// is zero or an even entropy window width up to 32, with half-width stride.
// FoldedSketch requests the signed ASCII-folded 3/4-gram projection.
type RollupSpec struct {
	MaxWidth     int
	Window       int
	FoldedSketch bool
	Symbols      [256]RollupSymbol
	Edges        [8][8]RollupEdge
	// ExtendedEdges replaces Edges for alphabets of up to 15 classes.
	// It is snapshotted at compile time. Supplying both tables is invalid.
	ExtendedEdges *[16][16]RollupEdge
	// Partition optionally assigns each symbol to a group in [0,5].
	// Like Split this is independent of the transition classes.
	Partition *[256]uint8
	// AlternativeLag2 selects symbols for the lag-2 alternative to lag-3.
	// One symbol contributes at most once even if both predicates match.
	AlternativeLag2 [256]bool
	// Observations are shared with any subscribed surface in the same
	// column. They have no runtime cost for a bare numeric reader.
	Observations *Population
	// WideEntropy continues the histogram after the compact counter lanes
	// reach MaxWidth. Requires a total alphabet. Compact counts never wrap.
	WideEntropy bool
	// RetireToHistogram promotes directly to the wide histogram (marking
	// the compact scalar summary incomplete) upon encountering any byte
	// outside the compact symbol alphabet, preserving online histogram
	// handoffs without paying compact/sketch costs on non-scalar fields.
	RetireToHistogram bool
}

// RollupSplit counts one declared group before the midpoint and overall.
type RollupSplit struct {
	Head, Total uint8
}

// Rollup is a detached numeric result. Counts and Channels each contain
// eight unsigned byte lanes, least significant lane first. Sketch uses
// signed quarters. Head counts the first floor(Width/2) positions. Entropy
// and Spread are in bits, before any application-specific normalization.
// An incomplete result publishes only the observed width.
type Rollup struct {
	Width                          int
	Counts, Channels               uint64
	Entropy, Spread                float64
	Sketch                         [12]int16
	Split                          [2]RollupSplit
	Groups                         [6]RollupSplit
	Partitioned                    bool
	Adjacent, Lag3, Lag2Only, Tags uint8
	Complete                       bool
	// EntropyKnown includes a histogram-only result beyond MaxWidth.
	EntropyKnown bool
}

type rollupOp struct {
	counts                                     uint64
	class, tags, splitA, splitB, folded, group uint8
	alternate                                  bool
}

type rollupEdge struct {
	counts, channels uint64
}

// Each window is a mask over at most 64 committed positions.
// No window work is needed if the final width cannot expose Spread.
type RollupPlan struct {
	population   *Population
	symbols      [256]rollupOp
	edges        [16][16]rollupEdge
	windows      [64]uint64
	counts       [65]uint8
	limit        int
	invWindow    float64
	window       uint8
	sketch       bool
	partitioned  bool
	wideEntropy  bool
	retireToHist bool
}

// CompileRollup snapshots the declaration. At width 64 even a lane
// incremented by every symbol and every edge is at most 127.
func CompileRollup(spec RollupSpec) (*RollupPlan, error) {
	if spec.MaxWidth < 1 || spec.MaxWidth > 64 || spec.Window < 0 || spec.Window > 32 || spec.Window&1 != 0 {
		return nil, errors.New("ragel: invalid rollup width or window")
	}
	lanes := func(mask uint8) (x uint64) {
		for mask != 0 {
			x |= 1 << (bits.TrailingZeros8(mask) * 8)
			mask &= mask - 1
		}
		return x
	}
	p := &RollupPlan{limit: spec.MaxWidth, window: uint8(spec.Window), sketch: spec.FoldedSketch}
	if spec.WideEntropy {
		if !spec.RetireToHistogram {
			for _, symbol := range spec.Symbols {
				if symbol.Class == 0 {
					return nil, errors.New("ragel: incomplete wide histogram alphabet")
				}
			}
		}
		p.wideEntropy = true
		p.retireToHist = spec.RetireToHistogram
	}
	if spec.Partition != nil {
		for b, g := range spec.Partition {
			if g >= 6 {
				return nil, errors.New("ragel: invalid rollup group")
			}
			p.symbols[b].group = g
		}
		p.partitioned = true
	}
	if x := spec.Observations; x != nil {
		v := *x
		p.population = &v
	}
	var transitions [16][16]RollupEdge
	classes := len(spec.Edges)
	if spec.ExtendedEdges != nil {
		if spec.Edges != ([8][8]RollupEdge{}) {
			return nil, errors.New("ragel: conflicting rollup edges")
		}
		transitions = *spec.ExtendedEdges
		classes = len(transitions)
	} else {
		for i := range spec.Edges {
			copy(transitions[i][:], spec.Edges[i][:])
		}
	}
	anyClass := false
	for b, s := range spec.Symbols {
		if s.Class == 0 {
			if s != (RollupSymbol{}) {
				return nil, errors.New("ragel: rollup counters on excluded symbol")
			}
			continue
		}
		if int(s.Class) >= classes || s.Split > 3 {
			return nil, errors.New("ragel: invalid rollup class or split")
		}
		anyClass = true
		folded := uint8(b)
		if 'A' <= folded && folded <= 'Z' {
			folded += 'a' - 'A'
		}
		p.symbols[b] = rollupOp{lanes(s.Counts), s.Class, s.Tags, s.Split & 1, s.Split >> 1, folded, p.symbols[b].group, spec.AlternativeLag2[b]}
	}
	if !anyClass {
		return nil, errors.New("ragel: empty rollup alphabet")
	}
	for i, row := range transitions {
		for j, e := range row {
			if (i == 0 || j == 0) && e != (RollupEdge{}) {
				return nil, errors.New("ragel: rollup edge uses reserved class")
			}
			p.edges[i][j] = rollupEdge{lanes(e.Counts), lanes(e.Channels)}
		}
	}
	if w := spec.Window; w != 0 && 2*w <= p.limit {
		p.invWindow = 1 / float64(w)
		for i, base := 0, 0; base+w <= p.limit; i, base = i+1, base+w/2 {
			p.windows[i] = (uint64(1)<<uint(w) - 1) << uint(base)
			for n := max(base+w, 2*w); n <= p.limit; n++ {
				p.counts[n] = uint8(i + 1)
			}
		}
	} else {
		p.window = 0
	}
	return p, nil
}

// A singleton has zero entropy weight. Its histogram entry is a
// one-based first occurrence (1..64). Only the second hit allocates a
// counter, so at most 32 counters can be live. The high bit tags a
// counter index. No symbol sequence or window contents are buffered.
const rollupMultiple = 1 << 7

type rollupState struct {
	compactRollup
	gen   uint8
	index [256]uint16
	wide  frequencyTable
	// Initialized on second occurrence. Singletons use just the index.
	positions [32]uint64
}
type compactRollup struct {
	histogram     bool
	compactDead   bool
	frequencyOnly bool
	compactInit   bool
	plan          *RollupPlan
	out           Rollup
	halves        [2]uint64
	groups        [6]uint64
	repeated      [4]uint64

	history, gram  uint32
	previous, used uint8
}

func (r *rollupState) reset(p *RollupPlan) {
	// Never carry the width specialization across field boundaries.
	r.histogram = false
	r.compactDead = false
	r.frequencyOnly = false
	r.compactInit = false
	r.plan = p
	r.out.Width = 0
	r.out.Complete = false
}

func (r *rollupState) initCompact(p *RollupPlan) {
	r.compactInit = true
	r.out.Counts, r.out.Channels = 0, 0
	r.out.Entropy, r.out.Spread = 0, 0
	r.out.Split = [2]RollupSplit{}
	if p.partitioned {
		r.out.Groups = [6]RollupSplit{}
	}
	r.out.Partitioned = false
	r.out.Adjacent, r.out.Lag3, r.out.Lag2Only, r.out.Tags = 0, 0, 0, 0
	r.out.Complete, r.out.EntropyKnown = false, false
	if p.sketch {
		r.out.Sketch = [12]int16{}
	}
	r.halves = [2]uint64{}
	if p.partitioned {
		r.groups = [6]uint64{}
	}
	r.repeated = [4]uint64{}
	r.history, r.gram = 0, 0
	r.previous, r.used = 0, 0
	r.gen++
	if r.gen == 0 {
		clear(r.index[:])
		r.gen = 1
	}
}

func (r *rollupState) forkTo(dst *rollupState) {
	dst.compactRollup = r.compactRollup
	if r.plan == nil {
		return
	}
	if r.histogram {
		dst.wide = r.wide
		return
	}
	if r.out.Width == 0 {
		return
	}
	dst.gen = r.gen
	dst.index = r.index
	if r.used > 0 {
		copy(dst.positions[:r.used], r.positions[:r.used])
	}
}

// bindWidth specializes a fresh accumulator for a proven terminal span.
// A compact field with no entropy windows needs multiplicities, not offsets.
// Open spans, including chunk boundaries, keep the general representation.
func (r *rollupState) bindWidth(n int) {
	r.frequencyOnly = r.plan != nil && n <= r.plan.limit && r.plan.counts[n] == 0
}

func (r *rollupState) put(b byte) {
	p, i := r.plan, r.out.Width
	if i < math.MaxInt {
		r.out.Width++
	}
	if p == nil {
		return
	}
	// Promotion commits the compact prefix once. The rest of the
	// field only extends the full-width histogram.
	if r.histogram {
		r.wide[b]++
		return
	}
	r.compactByte(p, i, b)
}

func (r *rollupState) compactByte(p *RollupPlan, i int, b byte) {
	if i == p.limit {
		if !p.wideEntropy {
			r.plan = nil
			return
		}
		r.promote()
		r.histogram = true
		r.wide[b]++
		return
	}
	op := p.symbols[b]
	if op.class == 0 {
		if p.retireToHist {
			r.promote()
			r.histogram = true
			r.compactDead = true
			r.wide[b]++
			return
		}
		r.plan = nil
		return
	}
	if !r.compactInit {
		r.initCompact(p)
	}
	edge := p.edges[r.previous&15][op.class&15]
	r.previous = op.class
	r.out.Counts += op.counts + edge.counts
	r.out.Channels += edge.channels
	r.out.Tags |= op.tags
	r.halves[0] |= uint64(op.splitA) << (i & 63)
	r.halves[1] |= uint64(op.splitB) << (i & 63)
	if p.partitioned {
		r.groups[op.group] |= uint64(1) << (i & 63)
	}

	if i > 0 && byte(r.history) == b {
		r.out.Adjacent++
	}
	if i >= 3 && byte(r.history>>16) == b {
		r.out.Lag3++
	} else if i >= 2 && op.alternate && byte(r.history>>8) == b {
		r.out.Lag2Only++
	}
	r.history = (r.history<<8 | uint32(b)) & 0xffffff
	if p.sketch {
		pushFoldedGram(&r.out.Sketch, &r.gram, i, op.folded)
	}
	v := r.index[b]
	tag := uint16(r.gen) << 8
	if r.frequencyOnly {
		if v>>8 != uint16(r.gen) {
			r.index[b] = tag | 1
		} else {
			r.index[b] = v + 1
			r.repeated[b>>6] |= 1 << (b & 63)
		}
		return
	}
	if v>>8 != uint16(r.gen) {
		r.index[b] = tag | uint16(i+1)
	} else if uint8(v)&rollupMultiple == 0 {
		k := r.used & 31
		r.used++
		r.positions[k] = uint64(1)<<((uint8(v)-1)&63) | uint64(1)<<(i&63)
		r.index[b] = tag | uint16(rollupMultiple|k)
		r.repeated[b>>6] |= 1 << (b & 63)
	} else {
		r.positions[v&31] |= 1 << (i & 63)
	}
}

var rollupWeight = func() (a [len(fieldLog2)]float64) {
	for i := 2; i < len(a); i++ {
		a[i] = float64(i) * fieldLog2[i]
	}
	return
}()

// The local sum has a defined order: first occurrence in that
// particular window. Only repeated symbols contribute nonzero terms.
func (r *rollupState) spread(p *RollupPlan, count uint8) float64 {
	var scores [64]uint8
	low, high := 8., 0.
	for _, mask := range p.windows[:count] {
		live := uint64(0)
		for _, occ := range r.positions[:r.used] {
			m := occ & mask
			if m&(m-1) != 0 {
				scores[bits.TrailingZeros64(m)&63] = uint8(bits.OnesCount64(m))
				live |= m & -m
			}
		}
		var sum float64
		for live != 0 {
			sum += rollupWeight[scores[bits.TrailingZeros64(live)&63]]
			live &= live - 1
		}
		h := max(0., fieldLog2[p.window]-float64(sum*p.invWindow))
		low = min(low, h)
		high = max(high, h)
	}
	return high - low
}

// At most 4096 bytes contribute to a declared distribution. Even if
// every signed quarter weight shares a bucket, 4094*4+4093*3 fits int16.
func pushFoldedGram(dst *[12]int16, gram *uint32, i int, folded byte) {
	g := *gram<<8 | uint32(folded)
	*gram = g & 0xffffff
	if i >= 3 {
		h := sketchHash4(uint64(g))
		dst[h%12] += 3 - int16(h>>6&1)*6
	}
	if i >= 2 {
		h := sketchHash3(uint64(*gram))
		dst[h%12] += 4 - int16(h>>5&1)*8
	}
}

func endShortGram(dst *[12]int16, n int, gram uint32) {
	h := uint64(0x9e3779b97f4a7c15)
	if n == 2 {
		h = (h ^ uint64(gram>>8)) * 0xbf58476d1ce4e5b9
	}
	h = (h ^ uint64(byte(gram))) * 0xbf58476d1ce4e5b9
	dst[h%12] = 4 - int16(h>>4&1)*8
}

func (r *rollupState) finish() Rollup {
	n, p := r.out.Width, r.plan
	// A terminal column may have reduced its final split and histogram
	// while consuming the symbols. Open accumulators never set Complete.
	if r.out.Complete {
		return r.out
	}
	if p == nil || n == 0 || r.compactDead {
		return Rollup{Width: n}
	}
	if n > p.limit {
		return Rollup{Width: n, EntropyKnown: true, Entropy: r.wide.entropy(n)}
	}
	out := r.out
	out.EntropyKnown = true
	out.Complete = true
	head := uint64(1)<<(n/2) - 1
	if p.partitioned {
		out.Partitioned = true
		for i, m := range r.groups {
			out.Groups[i] = RollupSplit{Head: uint8(bits.OnesCount64(m & head)), Total: uint8(bits.OnesCount64(m))}
		}
	}
	for i, m := range r.halves {
		out.Split[i].Head = uint8(bits.OnesCount64(m & head))
		out.Split[i].Total = uint8(bits.OnesCount64(m))
	}
	// The full histogram has deterministic ascending symbol order.
	var sum float64
	for j, mask := range r.repeated {
		for mask != 0 {
			k := j*64 + bits.TrailingZeros64(mask)
			count := int(uint8(r.index[k]))
			if !r.frequencyOnly {
				count = bits.OnesCount64(r.positions[count&31])
			}
			sum += rollupWeight[count]
			mask &= mask - 1
		}
	}
	out.Entropy = max(0., fieldLog2[n]-sum/float64(n))
	if count := p.counts[n]; count != 0 && r.used != 0 {
		out.Spread = r.spread(p, count)
	}
	if p.sketch && n < 3 {
		endShortGram(&out.Sketch, n, r.gram)
	}
	return out
}

// RollupReader exposes the same single-symbol operations to standalone
// producers. Reset starts one new field or view. Finish is non-destructive.
// An empty, disabled, excluded or over-budget view is never complete.
type RollupReader struct{ state rollupState }

func (r *RollupReader) Reset(p *RollupPlan) { r.state.reset(p) }
func (r *RollupReader) Put(b byte)          { r.state.put(b) }
func (r *RollupReader) Finish() Rollup      { return r.state.finish() }
