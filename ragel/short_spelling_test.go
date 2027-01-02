package ragel

import (
	"testing"
	"unicode"
)

func TestComparisonAlphabet(t *testing.T) {
	for i := 0; i <= 65535; i++ {
		if LetterUnit(uint16(i)) != unicode.IsLetter(rune(i)) {
			t.Fatal(i)
		}
	}
	for _, tt := range []struct {
		in    rune
		out   byte
		class SpellingClass
	}{
		{'a', 'a', SpellingLatin}, {'Z', 'Z', SpellingLatin}, {'0', '0', 0}, {'-', '-', 0}, {'_', '_', 0}, {'α', 'a', SpellingOther}, {'О', 'O', SpellingOther}, {'π', 0xc0, SpellingInvalid}, {'!', '!', SpellingInvalid},
	} {
		if b, c := ComparisonSymbol(tt.in); b != tt.out || c != tt.class {
			t.Fatalf("%U got %02x, %d", tt.in, b, c)
		}
	}
}
