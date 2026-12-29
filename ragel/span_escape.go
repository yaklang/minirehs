package ragel

import "math/bits"

// A layer can own at most a marker and the high nibble. An emitted
// marker activates the following layer, never the current layer.
// Unchanged symbols jump directly to the first waiting continuation.
type componentEscapes struct {
	pending uint64
	high    [48]byte
}

func (s *componentEscapes) put(b byte, f *SpanComponent, limit int) (byte, bool) {
	depth := 0
	for {
		if b == '%' {
			if depth >= limit {
				f.Status |= Overflow
				return 0, false
			}
			bit := uint64(1) << depth
			if s.pending&bit != 0 {
				f.Status |= Invalid
				return 0, false
			}
			s.pending |= bit
			f.Layers = max(f.Layers, uint8(depth+1))
			return 0, false
		}
		if s.pending == 0 {
			return b, true
		}
		digit := syntaxBytes[b].hex
		if digit >= 16 {
			f.Status |= Invalid
			return 0, false
		}
		k := bits.TrailingZeros64(s.pending)
		if s.high[k] == 0 {
			s.high[k] = digit | 0x80
			return 0, false
		}
		b = s.high[k]<<4 | digit
		s.high[k] = 0
		s.pending &= s.pending - 1
		depth = k + 1
	}
}
