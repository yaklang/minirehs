package ragel

import (
	"errors"
	"math/bits"
)

// RecordInterior distinguishes a short signature inside an enclosing
// run from the start of a record. Heads selects equal-width head outputs.
// A run must end immediately before the head, cover Window symbols of
// Alphabet, end in End, have at most one member of Unique, and satisfy
// every nonempty Require set. Other head outputs remain independent.
type RecordInterior struct {
	Heads                 uint64
	Window                int
	Alphabet, End, Unique [4]uint64
	Require               [3][4]uint64
}

type interiorPlan struct {
	classes            [256]uint8
	heads, window, end uint64
}
type interiorState struct {
	allowed, ends, unique uint64
	required              [3]uint64
}

func compileInterior(s *RecordInterior, widths [64]uint8, heads uint64) (*interiorPlan, error) {
	if s == nil {
		return nil, nil
	}
	if s.Window < 1 || s.Window > 63 || s.Heads == 0 || s.Heads&^heads != 0 || s.End == [4]uint64{} || s.Alphabet == [4]uint64{} {
		return nil, errors.New("ragel: invalid interior window")
	}
	width := widths[bits.TrailingZeros64(s.Heads)]
	if width == 0 || s.Window+int(width) > 64 {
		return nil, errors.New("ragel: interior lookbehind budget exceeded")
	}
	for m := s.Heads; m != 0; m &= m - 1 {
		if widths[bits.TrailingZeros64(m)] != width {
			return nil, errors.New("ragel: inconsistent head widths")
		}
	}
	p := &interiorPlan{heads: s.Heads, window: ((uint64(1) << s.Window) - 1) << width, end: 1 << width}
	for i := range p.classes {
		flag := uint64(1) << (i & 63)
		if s.Alphabet[i>>6]&flag != 0 {
			p.classes[i] |= 1
		}
		if s.End[i>>6]&flag != 0 {
			p.classes[i] |= 2
		}
		if s.Unique[i>>6]&flag != 0 {
			p.classes[i] |= 4
		}
		for k, m := range s.Require {
			if m == [4]uint64{} || m[i>>6]&flag != 0 {
				p.classes[i] |= 8 << k
			}
		}
	}
	return p, nil
}

// The oldest bit starts outside the alphabet. Shift class planes as
// symbols arrive. Neither a late head nor an overlapping one reopens
// the preceding text. A fork copies these six fixed registers.
func (s *interiorState) filter(p *interiorPlan, b byte, hits uint64) uint64 {
	x := uint64(p.classes[b])
	s.allowed = s.allowed<<1 | x&1
	s.ends = s.ends<<1 | x>>1&1
	s.unique = s.unique<<1 | x>>2&1
	s.required[0] = s.required[0]<<1 | x>>3&1
	s.required[1] = s.required[1]<<1 | x>>4&1
	s.required[2] = s.required[2]<<1 | x>>5&1
	if hits&p.heads == 0 || s.ends&p.end == 0 || s.allowed&p.window != p.window {
		return hits
	}
	u := s.unique & p.window
	if u&(u-1) != 0 || s.required[0]&p.window == 0 || s.required[1]&p.window == 0 || s.required[2]&p.window == 0 {
		return hits
	}
	return hits &^ p.heads
}
