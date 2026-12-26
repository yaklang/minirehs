package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestFieldLiteralAny(t *testing.T) {
	r := rand.New(rand.NewSource(915))
	for _, spec := range [][]LiteralBit{
		{{Bit: 0, Text: "abc"}, {Bit: 85, Text: "cd"}, {Bit: 5, Text: "cde"}},
		{{Bit: 86, Text: "%3a"}, {Bit: 123, Text: "%3B"}},
		{{Bit: 63, Text: strings.Repeat("z", 70)}, {Bit: 64, Text: "aBc"}},
		{{Bit: 127, Text: "\x00\xfe"}},
	} {
		m, err := CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		check := func(b []byte) {
			lo, hi := m.Matches(b)
			if m.ContainsAny(b) != (lo|hi != 0) {
				t.Fatalf("inconsistent lookup at length %d", len(b))
			}
		}
		check(nil)
		for i := 0; i < 400; i++ {
			b := make([]byte, i%87)
			r.Read(b)
			check(b)
			lit := spec[i%len(spec)].Text
			for j := 0; j <= len(lit); j++ {
				check(append(b, lit[:j]...))
				check([]byte(lit[j:]))
			}
		}
	}
}
