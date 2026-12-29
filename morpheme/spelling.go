package morpheme

// ShortSpelling observes one decoded rune at a time. A spelling with
// both Latin letters and visually similar letters in another script
// has only a comparison form. It never supplies a symbol identity.
type ShortSpelling struct {
	data         [MaxVerifySpanBytes]byte
	n            uint8
	latin, other bool
}

// SpellingClass is the per-symbol contribution to a comparison form.
// These flags may be accumulated over an already decoded sequence.
type SpellingClass uint8

const (
	SpellingLatin SpellingClass = 1 << iota
	SpellingOther
	SpellingInvalid
)

// ComparisonSymbol is shared by the incremental consumer and by
// grammars that compile this projection into their decoder tables.
func ComparisonSymbol(r rune) (byte, SpellingClass) {
	switch {
	case isASCIIAlpha(r):
		return byte(r), SpellingLatin
	case isASCIIDigit(r) || r == '_' || r == '-':
		return byte(r), 0
	case r >= 128:
		if b, ok := foldConfusableASCII(r); ok {
			return b, SpellingOther
		}
	}
	return byte(r), SpellingInvalid
}

func (s *ShortSpelling) Add(r rune) {
	b, class := ComparisonSymbol(r)
	if class == SpellingInvalid || int(s.n) >= len(s.data) {
		s.n = MaxVerifySpanBytes + 1
		return
	}
	s.latin = s.latin || class == SpellingLatin
	s.other = s.other || class == SpellingOther
	s.data[s.n] = b
	s.n++
}

// Mixed returns an ASCII comparison form only for a complete
// mixed-script spelling. A single script never qualifies.
func (s *ShortSpelling) Mixed() []byte {
	if !s.latin || !s.other || int(s.n) > len(s.data) {
		return nil
	}
	return s.data[:s.n]
}

// quotedSpelling consumes the same quote events as the lexer. Track
// common backslash escapes and four-digit Unicode units without
// changing any token boundary, identifier or inferred decoding lane.
type quotedSpelling struct {
	ShortSpelling
	code    uint16
	left    uint8
	unknown bool
}

func (s *quotedSpelling) observe(r rune, escaped bool, quote rune) {
	if s.unknown {
		return
	}
	if s.left != 0 {
		if r >= 128 || hexVal(byte(r)) < 0 {
			s.unknown = true
			return
		}
		s.code = s.code<<4 | uint16(hexVal(byte(r)))
		s.left--
		if s.left == 0 {
			if s.code >= 0xd800 && s.code <= 0xdfff {
				s.unknown = true
				return
			}
			s.Add(rune(s.code))
		}
		return
	}
	if escaped {
		switch r {
		case 'u':
			s.left, s.code = 4, 0
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			s.Add(0) // a valid escape, not a simple spelling
		default:
			s.unknown = true
		}
	} else if r != '\\' && r != quote {
		s.Add(r)
	}
}
