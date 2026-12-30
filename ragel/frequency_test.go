package ragel

import (
	"math"
	"testing"
)

func TestFieldCountLog2Width(t *testing.T) {
	// Wire counts use int. Decoded profiles use uint32. Neither may
	// truncate a wide count into a different table entry.
	for n := 1; n <= len(fieldLog2)+1; n++ {
		want := math.Float64bits(math.Log2(float64(n)))
		if math.Float64bits(fieldCountLog2(n)) != want || math.Float64bits(fieldCountLog2(uint32(n))) != want {
			t.Fatalf("changed log2 at count %d", n)
		}
	}
	wide := uint64(1)<<32 + 3
	if uint64(int(wide)) == wide && math.Float64bits(fieldCountLog2(int(wide))) != math.Float64bits(math.Log2(float64(wide))) {
		t.Fatal("wire count narrowed before lookup")
	}
	if fieldCountLog2(0) != 0 || fieldCountLog2(uint32(0)) != 0 {
		t.Fatal("empty bin must have zero weight")
	}
}
