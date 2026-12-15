package ragel

import (
	"cmp"
	"math"
	"math/rand"
	"slices"
	"testing"
)

// Compare mixed calls against an unbounded reference sort. Check the
// slot payload, not just the set of IDs, after every eviction sequence.
func TestRegionPriorityReference(t *testing.T) {
	rng := rand.New(rand.NewSource(223))
	var top RegionTopK
	for trial := 0; trial < 500; trial++ {
		n := rng.Intn(512)
		limit := rng.Intn(24)
		cfg := RegionSelection{MaxK: limit, MinK: rng.Intn(limit + 1), ExpandAt: float32(rng.Intn(6)) / 4}
		if err := top.Reset(cfg); err != nil {
			t.Fatal(err)
		}
		ids := rng.Perm(n)
		priority := make([]uint32, n)
		scores := make([]float32, n)
		slots := make([]int, n)
		for i, id := range ids {
			value := float32(rng.Intn(5)) / 4
			if i%17 == 2 {
				value = float32(math.NaN())
			}
			if i%19 == 1 {
				value = math.Nextafter32(.5, 1)
			}
			var slot int
			var kept bool
			if trial%3 == 0 || i < trial%17 || rng.Intn(2) == 0 {
				slot, kept = top.Offer(id, value)
			} else {
				priority[id] = rng.Uint32() % 5
				if i%4 == 0 {
					priority[id] = math.MaxUint32
				}
				slot, kept = top.OfferWithPriority(id, value, priority[id])
			}
			if kept {
				slots[slot] = id
			}
			if math.IsNaN(float64(value)) {
				value = math.MaxFloat32
			}
			scores[id] = value
		}
		if len(top.priority) > len(top.heap)+1 || trial%3 == 0 && len(top.priority) > 0 {
			t.Fatal("priority storage escaped the observed K")
		}
		slices.SortFunc(ids, func(i, j int) int {
			if d := cmp.Compare(scores[j], scores[i]); d != 0 {
				return d
			}
			if d := cmp.Compare(priority[j], priority[i]); d != 0 {
				return d
			}
			return cmp.Compare(i, j)
		})
		k := 0
		for k < n && (cfg.MaxK == 0 || k < cfg.MaxK) && (k < cfg.MinK || scores[ids[k]] >= cfg.ExpandAt) {
			k++
		}
		got := top.Finish()
		if len(got) != k {
			t.Fatal("selection size", cfg, len(got), k)
		}
		slices.SortFunc(ids[:k], func(i, j int) int {
			if d := cmp.Compare(scores[j], scores[i]); d != 0 {
				return d
			}
			return cmp.Compare(i, j)
		})
		for i, v := range got {
			if v.Index != ids[i] || v.Score != scores[ids[i]] || slots[v.Slot] != v.Index {
				t.Fatalf("trial %d pos %d got %+v want %d", trial, i, v, ids[i])
			}
		}
		count, peak := top.Discarded()
		if count != n-k || count > 0 && peak != scores[ids[k]] {
			t.Fatal("changed coverage", count, peak, n, k)
		}
	}
}

func TestRegionPriorityReuse(t *testing.T) {
	var top RegionTopK
	run := func() {
		if err := top.Reset(RegionSelection{MinK: 2, MaxK: 3, ExpandAt: .5}); err != nil {
			t.Fatal(err)
		}
		top.Offer(0, .25)
		top.Offer(1, .25)
		for i := 2; i < 1024; i++ {
			top.OfferWithPriority(i, .25, uint32(i))
		}
		top.Offer(1024, .5)
		k := top.Finish()
		if len(k) != 2 || k[0].Index != 1024 || k[1].Index != 1023 {
			t.Fatal(k)
		}
	}
	run()
	if alloc := testing.AllocsPerRun(10, run); alloc != 0 {
		t.Fatalf("allocated on reuse: %v", alloc)
	}
}

func BenchmarkRegionPriority(b *testing.B) {
	for _, on := range []bool{false, true} {
		b.Run(map[bool]string{true: "secondary", false: "wire"}[on], func(b *testing.B) {
			var top RegionTopK
			var keys [128]uint32
			if on {
				for i := range keys {
					keys[i] = uint32(i * 7 % 11)
				}
			}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				top.Reset(RegionSelection{MinK: 2, MaxK: 16, ExpandAt: .5})
				for j, p := range keys {
					top.OfferWithPriority(j, float32(j%5)/8, p)
				}
				if len(top.Finish()) != 16 {
					b.Fatal("unexpected K")
				}
			}
		})
	}
}
