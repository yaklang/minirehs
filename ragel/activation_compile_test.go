package ragel

import (
	"math/bits"
	"math/rand"
	"testing"
)

// Explore all reachable pairs, not just sampled input strings. This also
// catches an incorrect merge reached only after several silent symbols.
func compareActivationMachine(t *testing.T, spec *ActivationSpec, alphabet uint32) activationDFA {
	t.Helper()
	d := compileActivationDFA(spec)
	if len(d.next) == 0 || len(d.next) > 64 {
		t.Fatal(len(d.next))
	}
	var seen [64]uint64
	type pair struct{ source, target uint8 }
	queue := []pair{{0, 0}}
	for len(queue) > 0 {
		q := queue[0]
		queue = queue[1:]
		i, j := q.source, q.target
		if seen[i]&(1<<j) != 0 {
			continue
		}
		seen[i] |= 1 << j
		if (i == spec.QualifiedState) != (j == d.qualified) || (i == spec.DoubleDotState) != (j == d.doubleDot) || spec.CallStates>>i&1 != d.calls>>j&1 {
			t.Fatalf("lost role from %d in row %d", i, j)
		}
		for a := alphabet; a != 0; a &= a - 1 {
			k := bits.TrailingZeros32(a)
			n, edge := spec.Next[i][k], d.next[j][k]
			if got := d.emit[edge>>8]; got != spec.Emit[n] {
				t.Fatalf("row %d, class %d: output %x, want %x", i, k, got, spec.Emit[n])
			}
			queue = append(queue, pair{n, uint8(edge)})
		}
	}
	return d
}

func TestActivationEdgeMinimization(t *testing.T) {
	spec := teaActivation()
	// Distinct outputs on the edges to 1 and 2, but identical futures.
	d := compareActivationMachine(t, &spec, 255)
	if len(d.next) != 1 || d.doubleDot == 0 || d.qualified == 0 {
		t.Fatalf("unused or duplicate states retained: %d", len(d.next))
	}
	spec.CallStates = 1 << 2
	spec.DoubleDotState = 1
	spec.QualifiedState = 0
	if n := len(compareActivationMachine(t, &spec, 255).next); n != 3 {
		t.Fatalf("role rows %d", n)
	}
	random := rand.New(rand.NewSource(9851))
	for trial := 0; trial < 64; trial++ {
		spec.CallStates = random.Uint64()
		spec.QualifiedState = uint8(random.Intn(64))
		spec.DoubleDotState = uint8(random.Intn(64))
		for i := range spec.ByteClass {
			spec.ByteClass[i] = uint8(i % 32)
		}
		for i := range spec.Next {
			spec.Emit[i] = random.Uint32()
			if trial%3 == 0 {
				spec.Emit[i] &= 3
			}
			for j := range spec.Next[i] {
				spec.Next[i][j] = uint8(random.Intn(64))
			}
			if trial%2 == 0 && i > 0 && i%3 == 0 {
				spec.Next[i] = spec.Next[i-1]
			}
		}
		compareActivationMachine(t, &spec, ^uint32(0))
	}
}

func TestActivationPairColumns(t *testing.T) {
	check := func(spec []ActivationPair) {
		p := compileActivationPairs(spec)
		var want [256][256]uint32
		for _, v := range spec {
			want[v.First][v.Second] |= v.Emit
		}
		for i, row := range want {
			for j, m := range row {
				var got uint32
				if offset := p.base[i]; offset != 0 {
					got = p.masks[offset+uint32(p.col[j])]
				}
				if got != m {
					t.Fatalf("operator %d %d: %x vs %x", i, j, got, m)
				}
			}
		}
	}
	spec := []ActivationPair{{0, 0, 2}, {0, 0, 8}, {22, 5, 0}, {255, 81, 1 << 31}}
	check(spec)
	for i := 0; i < 256; i++ {
		spec = append(spec, ActivationPair{byte(i), byte(255 - i), uint32(i + 1)})
	}
	check(spec)
}
