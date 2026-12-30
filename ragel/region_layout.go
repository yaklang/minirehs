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

func (s *RegionScanner) SelectShortLayout(p *ShortLayoutPlan) error {
	if s == nil || !s.outputs.listening() || s.stats.Seen != 0 || s.outputs.positions.short != nil {
		return errRegionState
	}
	if p == nil {
		return errRegionConfig
	}
	s.outputs.positions.short = p
	return nil
}

// Capture reads subscribed positional masks. No source or decoded
// storage is needed after the last decoder event.
func (p *ShortLayoutPlan) Capture(f RegionFacts) (ShortLayout, bool) {
	sc := f.lane
	if p == nil || f.delivery == nil || sc == nil || f.delivery.activeLane != sc ||
		f.delivery.positions.short != p || sc.positions.spec.short != p || sc.positions.width != f.width {
		return ShortLayout{}, false
	}
	n, t := f.width, &sc.Stats
	if n == 0 || n > 8 || n != t.BytesTotal || t.ZeroSignalCertified || t.FastScalarCertified ||
		p.control && t.Ctrls == 0 && t.NullBytes == 0 && (!t.HasDecoded || t.NormByteMask[0]&0xffffffff == 0 && t.NormByteMask[1]>>63 == 0) {
		return ShortLayout{}, false
	}
	x := sc.positions.layout
	if t.HasDecoded && t.NormLen == n {
		x.Aligned = true
		a, b := sc.NormRawRange(n-1, n)
		x.DirectTail = a == n-1 && b == n
	} else {
		x.Decoded = [8]uint8{}
		x.Equal = 0
	}
	return x, true
}

func (p *ShortLayoutPlan) mark(out *[8]uint8, c byte, i int) {
	b := p.class[c]
	for b != 0 {
		k := bits.TrailingZeros8(b)
		out[k] |= 1 << i
		b &= b - 1
	}
}
