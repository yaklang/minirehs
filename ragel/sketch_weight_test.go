package ragel

import "testing"

func TestSignedGram(t *testing.T) {
	for _, weight := range []float32{1, 0.75} {
		for _, hash := range []uint64{0, 1, 2, 3, 1 << 63, ^uint64(0)} {
			want := weight
			if hash&1 != 0 {
				want = -want
			}
			if got := signedGram(weight, hash); got != want {
				t.Fatalf("weight=%g hash=%x got %g want %g", weight, hash, got, want)
			}
		}
	}
	var total float32
	var hash uint64
	allocs := testing.AllocsPerRun(100, func() {
		total += signedGram(1, hash) + signedGram(0.75, hash>>1)
		hash++
	})
	// The warmup call and 100 measured calls cover 25 full periods
	// plus the first pair of positive weights.
	if total != 1.75 || allocs != 0 {
		t.Fatalf("sum=%g allocations per pair=%g", total, allocs)
	}
}
