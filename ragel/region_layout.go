package ragel

import "math/bits"

// ShortLayoutPlan compiles up to eight simultaneous byte classifications
// into one table for complete fields no wider than a machine word. It is
// intended for bounded binary protocol columns. Longer fields, absent tracks
// and partial inputs cannot be certified by a prefix.
type ShortLayoutPlan struct {
	class   [256]uint8
	control bool
}

func CompileShortLayout(groups [8][4]uint64, controlOnly bool) *ShortLayoutPlan {
	p := &ShortLayoutPlan{control: controlOnly}
	for c := range p.class {
		for k := range groups {
			if groups[k][c>>6]&(1<<(c&63)) != 0 {
				p.class[c] |= 1 << k
			}
		}
	}
	return p
}

// ShortLayout reports position masks, never the octets. Bit zero denotes
// the first position. Equal compares corresponding bytes only on aligned
// complete views. DirectTail requires source mapping of the final column.
type ShortLayout struct {
	Raw, Decoded        [8]uint8
	Equal, Width        uint8
	Aligned, DirectTail bool
}

type shortDelivery struct {
	plan  *ShortLayoutPlan
	facts ShortLayout
}

func (s *RegionScanner) SelectShortLayout(p *ShortLayoutPlan) error {
	if s == nil || !s.outputs.listening() || s.stats.Seen != 0 || s.outputs.short.plan != nil {
		return errRegionState
	}
	if p == nil {
		return errRegionConfig
	}
	s.outputs.short.plan = p
	return nil
}

// EvalOn evaluates a committed ShortLayoutPlan over an active RegionOutput (bounded <=8B).
func (p *ShortLayoutPlan) EvalOn(o RegionOutput) (ShortLayout, bool) {
	d := o.delivery
	if p == nil || d == nil || o.lane == nil || d.activeLane != o.lane || d.short.plan != p {
		return ShortLayout{}, false
	}
	if d.shortState == 0 {
		if d.short.bind(d.activeData, d.activeLane) == nil {
			d.shortState = 1
		} else {
			d.shortState = 2
		}
	}
	if d.shortState != 2 || d.short.facts.Width == 0 {
		return ShortLayout{}, false
	}
	return d.short.facts, true
}

func (d *shortDelivery) bind(raw []byte, sc *Scratch) *shortDelivery {
	n := len(raw)
	t := &sc.Stats
	if n == 0 || n > 8 || n != t.BytesTotal || t.ZeroSignalCertified ||
		d.plan.control && t.Ctrls == 0 && t.NullBytes == 0 && (!t.HasDecoded || t.NormByteMask[0]&0xffffffff == 0 && t.NormByteMask[1]>>63 == 0) {
		return nil
	}
	d.facts = ShortLayout{Width: uint8(n)}
	x := &d.facts
	var view []byte
	if t.HasDecoded && t.NormLen == n {
		view = sc.NormBytes()
		x.Aligned = true
		a, b := sc.NormRawRange(n-1, n)
		x.DirectTail = a == n-1 && b == n
	}
	// All classifications use the same bounded positions. No column is
	// retained beyond delivery and no probe is scheduled for a long field.
	for i, c := range raw {
		d.mark(&x.Raw, c, i)
		if view != nil {
			d.mark(&x.Decoded, view[i], i)
			if view[i] == c {
				x.Equal |= 1 << i
			}
		}
	}
	return d
}

func (d *shortDelivery) mark(out *[8]uint8, c byte, i int) {
	b := d.plan.class[c]
	for b != 0 {
		k := bits.TrailingZeros8(b)
		out[k] |= 1 << i
		b &= b - 1
	}
}

// ChainFree observes pending prefixes as well as completed chains. An
// absent track never proves that there are no chains.
func (o RegionOutput) ChainFree(k TrackKind) bool {
	if o.Length(k) == 0 {
		return false
	}
	return o.lane.TrackActiveChainWords(k) == [DirtyChainWords]uint64{}
}
