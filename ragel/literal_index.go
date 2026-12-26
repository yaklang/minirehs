package ragel

import (
	"bytes"
	"encoding/binary"
	"math/bits"
)

// FoldedLiteral is a fixed ASCII-folded position query on an independent
// byte span. Use LiteralMask for multiple terms or when only the presence
// of a class is needed. The zero value and the empty pattern never match.
type FoldedLiteral struct {
	text        string
	anchor      int
	first, last byte
	mixed       bool
}

// CompileFoldedLiteral selects a case-invariant anchor, preferring a
// delimiter over a digit. Without one, both ends can be compared in
// parallel. No Unicode folding or byte normalization takes place.
func CompileFoldedLiteral(text string) FoldedLiteral {
	p := FoldedLiteral{text: text, anchor: -1}
	if len(text) == 0 {
		return p
	}
	p.first, p.last = asciiLowerLUT[text[0]], asciiLowerLUT[text[len(text)-1]]
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 'A' && c <= 'Z' {
			p.mixed = true
			continue
		}
		if c >= 'a' && c <= 'z' {
			continue
		}
		if p.anchor < 0 || c < '0' || c > '9' {
			p.anchor = i
		}
	}
	return p
}

// Canonical reports whether the declaration already has lowercase ASCII
// spelling. A compiler expecting folded keys can reject mixed declarations.
func (p FoldedLiteral) Canonical() bool { return !p.mixed }

// Index returns the leftmost byte offset, or -1. Candidate generation
// never reads past the right edge of the supplied span.
func (p FoldedLiteral) Index(b []byte) int {
	n := len(p.text)
	end := len(b) - n + 1
	if n == 0 || end <= 0 {
		return -1
	}
	pos := 0
	if k := p.anchor; k >= 0 {
		for pos < end {
			next := bytes.IndexByte(b[pos+k:end+k], p.text[k])
			if next < 0 {
				return -1
			}
			pos += next
			if p.matches(b[pos : pos+n]) {
				return pos
			}
			pos++
		}
		return -1
	}
	if end >= 8 {
		const lanes uint64 = 0x0101010101010101
		first, last := lanes*uint64(p.first), lanes*uint64(p.last)
		for ; pos <= end-8; pos += 8 {
			a := binary.LittleEndian.Uint64(b[pos:]) | (lanes * 32)
			z := binary.LittleEndian.Uint64(b[pos+n-1:]) | (lanes * 32)
			d := (a ^ first) | (z ^ last)
			// A subtraction borrow can set extra bits. Validate both
			// endpoints as well as the interior before committing.
			for lanesHit := (d - lanes) &^ d & (lanes * 128); lanesHit != 0; lanesHit &= lanesHit - 1 {
				i := pos + bits.TrailingZeros64(lanesHit)/8
				if p.matches(b[i : i+n]) {
					return i
				}
			}
		}
	}
	for ; pos < end; pos++ {
		if p.matches(b[pos : pos+n]) {
			return pos
		}
	}
	return -1
}

func (p FoldedLiteral) matches(b []byte) bool {
	if asciiLowerLUT[b[0]] != p.first || asciiLowerLUT[b[len(b)-1]] != p.last {
		return false
	}
	for i := 1; i < len(b)-1; i++ {
		if asciiLowerLUT[b[i]] != asciiLowerLUT[p.text[i]] {
			return false
		}
	}
	return true
}

// MatchesString projects an immutable key without copying it, including
// keys longer than a stack conversion buffer. Indexing stays byte based.
func (m *LiteralMask) MatchesString(text string) (lo, hi uint64) {
	if len(text) < m.minLen {
		return 0, 0
	}
	if p := m.packed; p != nil {
		var state, seen uint64
		for i := 0; i < len(text); i++ {
			state = (state<<1 | p.starts) & p.accept[text[i]]
			seen |= state
		}
		return p.outputs(seen)
	}
	var state uint16
	for i := 0; i < len(text); i++ {
		var a, b uint64
		state, a, b = m.Step(state, text[i])
		lo |= a
		hi |= b
	}
	return
}
