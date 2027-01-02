package ragel

import (
	"errors"
	"math/bits"
)

// FlagOutput assigns one committed flag to zero or more output bits.
// Multiple declarations for an input or output are combined by OR.
type FlagOutput struct {
	Flag FlagID
	Bits uint64
}

// FlagProjection is a read-only gather over the flag cells of a single
// track. No program or workspace is retained. Empty groups take no space.
type FlagProjection struct {
	groups   []flagByte
	wordMask uint32
}

type flagByte struct {
	word   uint8
	shift  uint8
	values *[256]uint64
}

// CompileFlagProjection folds all outputs sharing a source byte into one
// lookup. The mapping does not depend on declaration or allocation order.
func CompileFlagProjection(bindings []FlagOutput) (*FlagProjection, error) {
	var cells [MaxFlags]uint64
	for _, b := range bindings {
		if b.Flag >= MaxFlags {
			return nil, errors.New("ragel: flag projection index out of range")
		}
		cells[b.Flag] |= b.Bits
	}
	var out FlagProjection
	for base := 0; base < MaxFlags; base += 8 {
		block := (*[8]uint64)(cells[base:])
		if *block == [8]uint64{} {
			continue
		}
		tab := new([256]uint64)
		for i := 1; i < len(tab); i++ {
			tab[i] = tab[i&(i-1)] | block[bits.TrailingZeros8(uint8(i))]
		}
		w := uint8(base / 64)
		out.wordMask |= uint32(1) << w
		out.groups = append(out.groups, flagByte{w, uint8(base & 63), tab})
	}
	return &out, nil
}

// Project reads only committed flags. Missing tracks yield zero as for
// Flag. Call Available when absence and a zero output must be distinguished.
func (p *FlagProjection) Project(a *ActionScalars, tr TrackKind) uint64 {
	if p == nil || a == nil {
		return 0
	}
	t := a.track(tr)
	if t == nil {
		return 0
	}
	var v uint64
	for _, g := range p.groups {
		v |= g.values[uint8(t.flags[g.word]>>g.shift)]
	}
	return v
}

// ProjectFlags reads only dirty words from a borrowed raw-track flag array.
func (p *FlagProjection) ProjectFlags(flags *[FlagWords]uint64, dirtyWords uint32) uint64 {
	if p == nil || flags == nil || dirtyWords&p.wordMask == 0 {
		return 0
	}
	var v uint64
	for _, g := range p.groups {
		if dirtyWords&(uint32(1)<<g.word) != 0 {
			v |= g.values[uint8(flags[g.word]>>g.shift)]
		}
	}
	return v
}
