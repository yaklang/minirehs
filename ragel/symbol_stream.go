package ragel

import (
	"math/bits"
	"unicode/utf16"
	"unicode/utf8"
)

// One transport unit ending at the current input event. Width zero
// means that no such unit was committed on this spelling.
type symbolUnitValue struct {
	value uint16
	width byte
}

// symbolStream owns at most one uncommitted spelling, one incomplete
// UTF-8 scalar and a UTF-16 lead surrogate. Each raw event enters once.
// Ambiguous prefixes are resolved from this bounded lookahead only.
type symbolStream struct {
	p                     *SymbolPlan
	pending               [128]byte
	n, advanced, accepted int
	node                  uint16
	matched               byte

	high   uint16
	offset int
	source SymbolSource
	octets [utf8.UTFMax]byte
	count  int
}

func (s *symbolStream) begin(p *SymbolPlan) {
	s.p = p
	s.n, s.advanced, s.accepted, s.count = 0, 0, 0, 0
	s.node = 1
	s.high = 0
}

// step is called after the shared transport lanes publish their units.
// If their syntax was invalidated, the tolerant branch can recover at
// the next introducer. Only the unfinished prefix is retained.
func (s *symbolStream) step(b byte, i int, sc *Scratch, emit func(Symbol)) {
	if s.n == 0 && s.p.action[b] == symByte && s.count == 0 && s.high == 0 {
		emit(Symbol{SymbolValue: SymbolValue{Byte: b}, Start: i, End: i + 1})
		return
	}
	s.pending[s.n] = b
	s.n++
	s.drain(i+1, sc, false, emit)
}

func (s *symbolStream) finish(n int, emit func(Symbol)) {
	s.drain(n, nil, true, emit)
	s.flush(emit)
}

// drain resolves the longest completed name and standard escape units.
// If an introducer fails, commit it as a literal, leaving the bounded
// suffix eligible to start another unit. No recursive decoding.
func (s *symbolStream) drain(end int, sc *Scratch, final bool, emit func(Symbol)) {
	for s.n > 0 {
		prefix := s.pending[:s.n]
		pos := end - s.n
		b := prefix[0]
		n := 1
		kind := SymbolRaw
		code := uint16(b)
		switch s.p.action[b] {
		case symPlus:
			code, kind = ' ', SymbolPlus
		case symName:
			t := s.p.named
			for s.advanced < s.n && s.node != 0 && s.advanced < s.p.longest {
				s.node = t.next[s.node][prefix[s.advanced]]
				s.advanced++
				if m := t.output[s.node]; m != 0 {
					s.accepted = s.advanced
					s.matched = s.p.values[bits.TrailingZeros64(m)]
				}
			}
			if !final && s.node != 0 && s.advanced < s.p.longest {
				return
			}
			if s.accepted != 0 {
				n, code, kind = s.accepted, uint16(s.matched), SymbolNamed
			}
			s.advanced, s.accepted, s.node = 0, 0, 1
		case symPercent:
			if s.n < 3 && !final {
				return
			}
			if s.n == 3 && sc != nil && sc.percentTerms.active && sc.percentTerms.unit.width == 3 {
				n, code, kind = 3, sc.percentTerms.unit.value, SymbolPercent
			} else if x, ok := escapeOctet(prefix[1:]); ok {
				n, code, kind = 3, uint16(x), SymbolPercent
			}
		case symJSON:
			width := 2
			if s.n >= 2 && prefix[1] == 'u' {
				width = 6
			}
			if s.n < width && !final {
				return
			}
			if s.n == width && sc != nil && sc.escaped.active && int(sc.escaped.unit.width) == width {
				n, code, kind = width, sc.escaped.unit.value, SymbolBackslash
			} else if s.n >= width {
				// A truncated or malformed unit consumes no following introducer.
				if r, w := symbolEscape(prefix[:width]); w > 0 {
					n, code, kind = w, uint16(r), SymbolBackslash
				}
			}
		}
		s.unit(code, kind, pos, n, emit)
		s.n -= n
		if s.n > 0 {
			copy(s.pending[:s.n], prefix[n:])
		}
	}
}

func (s *symbolStream) unit(code uint16, source SymbolSource, pos, width int, emit func(Symbol)) {
	if s.high != 0 {
		if source == SymbolBackslash && code >= 0xdc00 && code <= 0xdfff {
			r := utf16.DecodeRune(rune(s.high), rune(code))
			emit(s.p.scalar(Symbol{Source: source, Start: s.offset, End: pos + width}, r, 12))
			s.high = 0
			return
		}
		s.flush(emit)
	}
	if source == SymbolBackslash {
		if s.count != 0 {
			s.flush(emit)
		}
		if code >= 0xd800 && code <= 0xdbff {
			s.high = code
			s.offset = pos
			return
		}
		sym := Symbol{Source: source, Start: pos, End: pos + width}
		if code < utf8.RuneSelf {
			sym.Byte = byte(code)
		} else {
			sym = s.p.scalar(sym, rune(code), width)
		}
		emit(sym)
		return
	}
	if s.count != 0 && (source != s.source || code&0xc0 != 0x80) {
		s.flush(emit)
	}
	if code < utf8.RuneSelf {
		emit(Symbol{SymbolValue: SymbolValue{Byte: byte(code)}, Source: source, Start: pos, End: pos + width})
		return
	}
	if s.count == 0 {
		s.source = source
		s.offset = pos
	}
	s.octets[s.count] = byte(code)
	s.count++
	if utf8.FullRune(s.octets[:s.count]) {
		s.flush(emit)
	}
}

func (s *symbolStream) flush(emit func(Symbol)) {
	if s.high != 0 {
		emit(s.p.scalar(Symbol{Source: SymbolBackslash, Start: s.offset, End: s.offset + 6}, rune(s.high), 6))
		s.high = 0
	}
	width := 1
	if s.source == SymbolPercent {
		width = 3
	}
	for i := 0; i < s.count; {
		r, n := utf8.DecodeRune(s.octets[i:s.count])
		sym := Symbol{Start: s.offset + i*width, End: s.offset + (i+n)*width, Source: s.source}
		emit(s.p.scalar(sym, r, n))
		i += n
	}
	s.count = 0
}
