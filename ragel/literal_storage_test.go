package ragel_test

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Callee-only allocation counts miss a caller's local array escaping
// through a generic type conversion. Keep the buffer inside the closure.
func TestLiteralMaskCallerStorage(t *testing.T) {
	for _, spec := range [][]ragel.LiteralBit{
		{{Bit: 0, Text: "name"}},
		{{Bit: 1, Text: ":value"}},
		{{Bit: 2, Text: "name"}, {Bit: 80, Text: "field.complete.with.enough.characters.to.require.the.wide.table.for.matching"}},
	} {
		m, err := ragel.CompileLiteralMask(spec)
		if err != nil {
			t.Fatal(err)
		}
		raw := string(bytes.Repeat([]byte("Name:Value"), 200))
		if n := testing.AllocsPerRun(100, func() {
			var scratch [2048]byte
			copy(scratch[:], "Name:Value")
			if lo, _ := m.Matches(scratch[:]); lo == 0 {
				t.Fatal("missing match")
			}
			if lo, _ := m.MatchesString(raw); lo == 0 {
				t.Fatal("missing key")
			}
		}); n != 0 {
			t.Fatalf("caller escaped %.0f times", n)
		}
	}
}
