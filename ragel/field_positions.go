package ragel

import "math/bits"

// MaxFieldPositions bounds the optional compact-field index. A bit marks
// the position of a classified byte or the LAST byte of a verified term.
// Queries combine classes in blocks of 64 positions without borrowing or
// traversing the text again.
const MaxFieldPositions = 512

type FieldPositions struct {
	active [MaxFieldPositions / 64]uint32
	rows   [MaxFieldPositions / 64][32]uint64
}

func (f *FieldPositions) add(i int, mask uint32) {
	k := i >> 6
	for mask != 0 {
		n := bits.TrailingZeros32(mask)
		bit := uint32(1) << n
		if f.active[k]&bit == 0 {
			f.active[k] |= bit
			f.rows[k][n] = 0
		}
		f.rows[k][n] |= 1 << (i & 63)
		mask &= mask - 1
	}
}

func (f *FieldPositions) block(k int, mask uint32) uint64 {
	var x uint64
	for m := f.active[k] & mask; m != 0; m &= m - 1 {
		x |= f.rows[k][bits.TrailingZeros32(m)]
	}
	return x
}

// First locates any requested mark in [lo,hi), or returns hi on a miss.
// Use only the committed range [0,Facts.End) of this field.
func (f *FieldPositions) First(lo, hi int, mask uint32) int { return f.first(lo, hi, mask, false) }

// Skip returns the first position carrying none of the requested marks in
// [lo,hi), or hi if the entire span is marked.
func (f *FieldPositions) Skip(lo, hi int, mask uint32) int { return f.first(lo, hi, mask, true) }

func (f *FieldPositions) first(lo, hi int, mask uint32, invert bool) int {
	if lo < 0 || hi > MaxFieldPositions {
		return hi
	}
	for lo < hi {
		x := f.block(lo>>6, mask)
		if invert {
			x = ^x
		}
		x &= ^uint64(0) << (lo & 63)
		if x != 0 {
			return min(hi, lo&^63+bits.TrailingZeros64(x))
		}
		lo = lo&^63 + 64
	}
	return hi
}

// Last locates the last marked byte in [lo,hi), or returns lo-1.
func (f *FieldPositions) Last(lo, hi int, mask uint32) int {
	if lo < 0 || hi > MaxFieldPositions {
		return lo - 1
	}
	for hi > lo {
		k := (hi - 1) >> 6
		x := f.block(k, mask) & (^uint64(0) >> ((-uint(hi)) & 63))
		if x != 0 {
			return max(lo-1, k*64+63-bits.LeadingZeros64(x))
		}
		hi = k * 64
	}
	return lo - 1
}

// At tests a committed position. No bits from the previous field survive
// a call to StartIndexed, including gaps between marked bytes.
func (f *FieldPositions) At(i int, mask uint32) bool {
	return uint(i) < MaxFieldPositions && f.block(i>>6, mask)&(1<<(i&63)) != 0
}
