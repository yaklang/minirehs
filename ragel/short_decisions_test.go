package ragel

import (
	"math/rand"
	"testing"
)

func TestShortDecisionBoundaries(t *testing.T) {
	rng := rand.New(rand.NewSource(346))
	set := []byte("$\\{::\\\",\\\"'';[a&|")
	for i := 0; i < 8192; i++ {
		n := i % 517
		b := make([]byte, n)
		var p shortDecisions
		for j := range b {
			b[j] = set[rng.Intn(len(set))]
			p.push(b[j], j+1)
		}
		d, u, e, z := computeShortStripFlags(b)
		if a, x, y, f := p.flags(n); a != d || x != u || e != y || z != f {
			t.Fatalf("case %d width %d", i, n)
		}
	}
}
