package ragel

import "unicode"

// ShortSpellingBytes bounds an exact comparison with a retained symbol.
// It is a comparison budget, not a limit on token length.
const ShortSpellingBytes = 32

// LetterUnit is the Unicode letter predicate for fixed-width grammar tables.
// JSONStringSpec.MatchUnit evaluates this at compilation, not while reading.
func LetterUnit(u uint16) bool { return unicode.IsLetter(rune(u)) }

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
	case r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z':
		return byte(r), SpellingLatin
	case r >= '0' && r <= '9' || r == '_' || r == '-':
		return byte(r), 0
	case r >= 128:
		if b, ok := FoldConfusableASCII(r); ok {
			return b, SpellingOther
		}
	}
	return byte(r), SpellingInvalid
}

// FoldConfusableASCII maps visually confusable Cyrillic/Greek single-character runes
// ONLY when normalizing mixed-script identifier tokens (never applied to pure non-Latin words).
func FoldConfusableASCII(r rune) (byte, bool) {
	switch r {
	case 0x0430, 0x03B1: // Cyrillic/Greek 'a'
		return 'a', true
	case 0x0441, 0x03F2: // Cyrillic/Greek 'c'
		return 'c', true
	case 0x0435, 0x03B5: // Cyrillic/Greek 'e'
		return 'e', true
	case 0x0456, 0x03B9: // Cyrillic/Greek 'i'
		return 'i', true
	case 0x043E, 0x03BF: // Cyrillic/Greek 'o'
		return 'o', true
	case 0x0440, 0x03C1: // Cyrillic/Greek 'p'
		return 'p', true
	case 0x0455: // Cyrillic 's'
		return 's', true
	case 0x0445, 0x03C7: // Cyrillic/Greek 'x'
		return 'x', true
	case 0x0443: // Cyrillic 'y'
		return 'y', true
	case 0x0410, 0x0391:
		return 'A', true
	case 0x0412, 0x0392:
		return 'B', true
	case 0x0421:
		return 'C', true
	case 0x0415, 0x0395:
		return 'E', true
	case 0x041D, 0x0397:
		return 'H', true
	case 0x0406, 0x0399:
		return 'I', true
	case 0x041A, 0x039A:
		return 'K', true
	case 0x041C, 0x039C:
		return 'M', true
	case 0x041E, 0x039F:
		return 'O', true
	case 0x0420, 0x03A1:
		return 'P', true
	case 0x0405:
		return 'S', true
	case 0x0422, 0x03A4:
		return 'T', true
	case 0x0425, 0x03A7:
		return 'X', true
	}
	return 0, false
}
