package ragel

import (
	"errors"
	"math"
	"math/bits"
)

// DistributionSpec uses the rollup alphabet, counters and transitions
// with a larger (1..4096 byte) budget. ExtraTags supplies bits 8..15 of
// the symbol tags. AlternativeLag2 admits an additional lag-2 equality for
// selected symbols. Periodic counts the union of these and lag-3 hits.
//
// Entropy windows normally advance by half their width. With a nonzero
// AdaptiveAfter, longer views use floor(width/Divisor) as the stride.
// All reachable strides must fit 1..64. A streaming reader does not need
// to know the length up front.
type DistributionSpec struct {
	RollupSpec
	// Syntax tracks the strongest punctuation window even across chunks.
	Syntax bool
	// Groups requests a six-way partition instead of the two independent
	// split sets. Codes are in [0, 5]. The plan copies the table.
	Groups                 *[256]uint8
	ExtraTags              [256]uint8
	AlternativeLag2        [256]bool
	AdaptiveAfter, Divisor int
}

type distributionOp struct {
	rollupOp
	flags     uint16
	alternate bool
	group     uint8
}

// DistributionPlan contains only immutable tables. Its close schedule
// names the strides interested in each complete window. Windows shared
// by any number of candidate strides are reduced once.
type DistributionPlan struct {
	ops                           [256]distributionOp
	edges                         [16][16]rollupEdge
	closes                        []uint64
	limit, window, after, divisor int
	sketch, syntax, groups        bool
}

func CompileDistribution(spec DistributionSpec) (*DistributionPlan, error) {
	n, w := spec.MaxWidth, spec.Window
	if n <= 0 || n > 4096 || spec.AdaptiveAfter < 0 || (spec.AdaptiveAfter == 0) != (spec.Divisor == 0) ||
		spec.Divisor < 0 || spec.Divisor > 0 && (w == 0 || spec.AdaptiveAfter+1 < spec.Divisor || spec.AdaptiveAfter >= n || n/spec.Divisor > 64) {
		return nil, errors.New("ragel: invalid distribution budget or window schedule")
	}
	cfg := spec.RollupSpec
	if cfg.Partition != nil {
		if spec.Groups != nil && *spec.Groups != *cfg.Partition {
			return nil, errors.New("ragel: inconsistent partition")
		}
		spec.Groups = cfg.Partition
	}
	cfg.MaxWidth = 64
	basis, err := CompileRollup(cfg)
	if err != nil {
		return nil, err
	}
	p := &DistributionPlan{limit: n, window: w, after: spec.AdaptiveAfter, divisor: spec.Divisor, sketch: cfg.FoldedSketch, syntax: spec.Syntax, groups: spec.Groups != nil, edges: basis.edges}
	for b, op := range basis.symbols {
		if op.class == 0 && (spec.ExtraTags[b] != 0 || spec.AlternativeLag2[b] || op.alternate) {
			return nil, errors.New("ragel: optional output on excluded symbol")
		}
		var group uint8
		if spec.Groups != nil {
			group = spec.Groups[b]
			if group >= 6 || cfg.Symbols[b].Split != 0 {
				return nil, errors.New("ragel: invalid distribution group or conflicting split")
			}
		}
		p.ops[b] = distributionOp{op, uint16(op.tags) | uint16(spec.ExtraTags[b])<<8, spec.AlternativeLag2[b] || op.alternate, group}
	}
	if w == 0 || n < 2*w {
		p.window = 0
		return p, nil
	}
	p.closes = make([]uint64, n)
	schedule := func(step, through int) {
		for i := w - 1; i < through; i += step {
			p.closes[i] |= uint64(1) << (step - 1)
		}
	}
	if p.after == 0 {
		schedule(w/2, n)
	} else {
		schedule(w/2, p.after)
		for k := (p.after + 1) / p.divisor; k <= n/p.divisor; k++ {
			schedule(k, min(n, (k+1)*p.divisor-1))
		}
	}
	return p, nil
}

func (p *DistributionPlan) stride(n int) int {
	if p.after != 0 && n > p.after {
		return n / p.divisor
	}
	return p.window / 2
}

type DistributionSplit struct{ Head, Total uint16 }

// Distribution is a detached value. A failed or incomplete view
// publishes its width only. Fields above the budget are distinguishable
// from fields that leave the declared alphabet.
type Distribution struct {
	// Groups, Alphabet and Syntax are populated only for complete views
	// that subscribed to the corresponding projection.
	Groups                    [6]DistributionSplit
	Alphabet                  [4]uint64
	Syntax                    SyntaxWindow
	Width                     int
	Counts, Channels          [8]uint16
	Split                     [2]DistributionSplit
	Adjacent, Lag3, Periodic  uint16
	Tags, FirstTags, LastTags uint16
	Sketch                    [12]int16
	Entropy, Spread           float64
	Complete, OverLimit       bool
}

// Each group represents an equivalence class of live positions. Entries
// are position masks, not retained spelling. The oldest position of each
// repeated symbol determines accumulation order.
type distributionWindow struct {
	last           [256]uint16
	groups         [32]uint32
	owners         [32]uint8
	used, repeated uint32
}

func (w *distributionWindow) put(i, width int, b byte) {
	start := i - width
	if start >= 0 {
		pos := start & 31
		group := w.owners[pos] & 31
		w.repeated &^= uint32(1) << pos
		m := w.groups[group] &^ (uint32(1) << pos)
		w.groups[group] = m
		if m == 0 {
			w.used &^= uint32(1) << group
		} else if m&(m-1) != 0 {
			oldest := bits.TrailingZeros32(bits.RotateLeft32(m, -(start + 1)))
			w.repeated |= uint32(1) << ((start + 1 + oldest) & 31)
		}
	}
	prev := int(w.last[b]) - 1
	var group int
	if prev >= 0 && prev > start {
		group = int(w.owners[prev&31] & 31)
		prior := w.groups[group]
		if prior&(prior-1) == 0 {
			w.repeated |= prior
		}
	} else {
		group = bits.TrailingZeros32(^w.used) & 31
		w.used |= uint32(1) << group
	}
	w.last[b] = uint16(i + 1)
	w.owners[i&31] = uint8(group)
	w.groups[group] |= uint32(1) << (i & 31)
}

func (w *distributionWindow) entropy(end, width int) float64 {
	start := end + 1 - width
	var sum float64
	for m := bits.RotateLeft32(w.repeated, -start); m != 0; m &= m - 1 {
		at := (start + bits.TrailingZeros32(m)) & 31
		sum += rollupWeight[bits.OnesCount32(w.groups[w.owners[at]&31])]
	}
	inv := 1 / float64(width)
	return max(0., fieldLog2[width]-float64(sum*inv))
}

type distributionRange struct{ min, max float64 }

// DistributionReader consumes a single view. It can be copied at a
// transform boundary. All mutable data is bounded independently of the
// actual stream length. A read after Finish continues the same view.
type DistributionReader struct {
	plan             *DistributionPlan
	out              Distribution
	gram, history    uint32
	counts, channels uint64
	previous         uint8
	hist             [256]uint16
	repeated         [4]uint64
	halves           [3][64]uint64
	syntax           syntaxWindowAccum
	sliding          distributionWindow
	limits           [64]distributionRange
	strides          uint64
	expected, limit  int
}

// Reset starts a streaming view with unknown final width.
func (r *DistributionReader) Reset(p *DistributionPlan) {
	*r = DistributionReader{plan: p, strides: ^uint64(0)}
	if p != nil {
		r.limit = p.limit
	}
}

// ResetSized selects just the required window schedule. A different
// final width cannot produce a complete result.
func (r *DistributionReader) ResetSized(p *DistributionPlan, n int) {
	r.Reset(p)
	if n < 1 || p == nil || n > p.limit {
		r.plan = nil
		return
	}
	r.expected = n
	if p.window != 0 {
		r.strides = uint64(1) << (p.stride(n) - 1)
	}
}

func (r *DistributionReader) Put(b byte) {
	p, i := r.plan, r.out.Width
	if i < math.MaxInt {
		r.out.Width++
	}
	if p == nil {
		return
	}
	if i >= p.limit {
		r.plan = nil
		return
	}
	op := p.ops[b]
	if op.class == 0 {
		r.plan = nil
		return
	}
	edge := p.edges[r.previous&15][op.class&15]
	r.previous = op.class
	r.counts += op.counts + edge.counts
	r.channels += edge.channels
	// Each lane can receive one symbol and one transition per byte.
	if (i+1)%127 == 0 {
		r.flush()
	}
	r.out.Tags |= op.flags
	if i == 0 {
		r.out.FirstTags = op.flags
	}
	r.out.LastTags = op.flags
	j := (i >> 6) & 63
	if p.groups {
		// Three bit planes retain positions, never input spellings. For a
		// known width the midpoint is fixed and no position state is needed.
		r.out.Alphabet[b>>6] |= 1 << (b & 63)
		g := &r.out.Groups[op.group]
		g.Total++
		if r.expected != 0 {
			if i < r.expected/2 {
				g.Head++
			}
		} else {
			r.halves[0][j] |= uint64(op.group&1) << (i & 63)
			r.halves[1][j] |= uint64(op.group>>1&1) << (i & 63)
			r.halves[2][j] |= uint64(op.group>>2) << (i & 63)
		}
	} else {
		r.halves[0][j] |= uint64(op.splitA) << (i & 63)
		r.halves[1][j] |= uint64(op.splitB) << (i & 63)
	}
	if p.syntax {
		r.syntax.push(i, b)
	}
	if i > 0 && byte(r.history) == b {
		r.out.Adjacent++
	}
	if i >= 3 && byte(r.history>>16) == b {
		r.out.Lag3++
		r.out.Periodic++
	} else if i >= 2 && op.alternate && byte(r.history>>8) == b {
		r.out.Periodic++
	}
	r.history = (r.history<<8 | uint32(b)) & 0xffffff
	if p.sketch {
		pushFoldedGram(&r.out.Sketch, &r.gram, i, op.folded)
	}
	r.hist[b]++
	if r.hist[b] == 2 {
		r.repeated[b>>6] |= uint64(1) << (b & 63)
	}
	if p.window != 0 {
		r.sliding.put(i, p.window, b)
		if active := p.closes[i] & r.strides; active != 0 {
			h := r.sliding.entropy(i, p.window)
			for m := active; m != 0; m &= m - 1 {
				v := &r.limits[bits.TrailingZeros64(m)]
				if i+1 == p.window {
					v.min = h
					v.max = h
				} else {
					v.min = min(v.min, h)
					v.max = max(v.max, h)
				}
			}
		}
	}
}

func (r *DistributionReader) Feed(chunk []byte) {
	for _, c := range chunk {
		r.Put(c)
	}
}

func collectDistribution(v *Distribution, c, e uint64) {
	for i := range v.Counts {
		v.Counts[i] += uint16(byte(c))
		v.Channels[i] += uint16(byte(e))
		c >>= 8
		e >>= 8
	}
}
func (r *DistributionReader) flush() {
	collectDistribution(&r.out, r.counts, r.channels)
	r.counts, r.channels = 0, 0
}

func (r *DistributionReader) Finish() Distribution {
	n, p := r.out.Width, r.plan
	if n == 0 || p == nil || r.expected != 0 && n != r.expected {
		return Distribution{Width: n, OverLimit: r.limit != 0 && n > r.limit}
	}
	v := r.out
	collectDistribution(&v, r.counts, r.channels)
	if p.syntax {
		a := r.syntax
		v.Syntax = a.finish(n)
	}
	if p.groups {
		if r.expected == 0 {
			for offset := 0; offset < n/2; offset += 64 {
				k := offset >> 6
				valid := uint64(1)<<(n/2-offset) - 1
				low, mid, hi := r.halves[0][k], r.halves[1][k], r.halves[2][k]
				masks := [6]uint64{^(hi | mid | low), low &^ (hi | mid), mid &^ (hi | low), mid & low, hi &^ low, hi & low}
				for group, positions := range masks {
					v.Groups[group].Head += uint16(bits.OnesCount64(positions & valid))
				}
			}
		}
	} else {
		for lane := range v.Split {
			x := &v.Split[lane]
			for k := 0; k < (n+63)>>6; k++ {
				block := r.halves[lane][k]
				x.Total += uint16(bits.OnesCount64(block))
				left := n/2 - k*64
				if left > 0 {
					x.Head += uint16(bits.OnesCount64(block & (uint64(1)<<left - 1)))
				}
			}
		}
	}
	var sum float64
	for j, mask := range r.repeated {
		for m := mask; m != 0; m &= m - 1 {
			sum += rollupWeight[r.hist[j*64+bits.TrailingZeros64(m)]]
		}
	}
	v.Entropy = max(0., fieldLog2[n]-sum/float64(n))
	if p.window != 0 && n >= 2*p.window {
		bounds := r.limits[p.stride(n)-1]
		v.Spread = bounds.max - bounds.min
	}
	if p.sketch && n < 3 {
		endShortGram(&v.Sketch, n, r.gram)
	}
	v.Complete = true
	return v
}

// Project handles a standalone field with a known width.
func (p *DistributionPlan) Project(src []byte) Distribution {
	if p == nil || len(src) > p.limit {
		return Distribution{Width: len(src), OverLimit: p != nil}
	}
	var r DistributionReader
	r.ResetSized(p, len(src))
	r.Feed(src)
	return r.Finish()
}
