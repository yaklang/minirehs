package ragel_test

import (
	"fmt"
	"math"
	"math/rand"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func regionProgram(t testing.TB) (*ragel.Program, ragel.FlagID) {
	t.Helper()
	b := ragel.NewBuilder()
	id := b.Flag("color")
	b.RuleFlag(id, b.LitI("blue"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p, id
}

func TestRegionScanner(t *testing.T) {
	p, flag := regionProgram(t)
	stream, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	ref, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer ref.Close()
	inputs := [][]byte{[]byte("bl"), []byte("ue"), []byte("blue"), []byte("bl%75e"), nil, []byte("a+b"), []byte("green"), []byte("BLUE"), []byte("red"), nil, []byte("a long label blue in the middle of a region"), []byte("black")}
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, EnableWindowEntropy: true, EnableSketch12: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}
	var calls int
	visit := func(index int, raw []byte, sc *ragel.Scratch) {
		if index != calls || !slices.Equal(raw, inputs[calls%len(inputs)]) {
			t.Fatalf("out of order %d, expected %d", index, calls)
		}
		calls++
		if _, err := p.ScanStream(raw, 0, opts, ref); err != nil {
			t.Fatal(err)
		}
		if sc.Stats != ref.Stats || sc.HasFlag(flag) != ref.HasFlag(flag) || sc.TrackHasFlag(ragel.TrackDecoded, flag) != ref.TrackHasFlag(ragel.TrackDecoded, flag) {
			t.Fatalf("region %d differed from scalar", index)
		}
		if index < 2 && sc.HasFlag(flag) {
			t.Fatal("match crossed a region boundary")
		}
	}
	for _, n := range []int{0, 1, 7, 8, 9, 33, 4097, 2} {
		calls = 0
		if err := stream.Begin(0, opts, ragel.RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		total := 0
		for i := 0; i < n; i++ {
			input := inputs[i%len(inputs)]
			total += len(input)
			if ok, err := stream.Push(i, input); !ok || err != nil {
				t.Fatal(i, err)
			}
		}
		st, err := stream.Finish()
		if err != nil || calls != n || st != (ragel.RegionStats{Seen: n, Scanned: n, Bytes: total, Batches: (n + 7) / 8}) {
			t.Fatalf("%d: %+v %v calls=%d", n, st, err, calls)
		}
	}
}

func TestRegionLifecycleAndBudgets(t *testing.T) {
	p, _ := regionProgram(t)
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	var ids []int
	visit := func(i int, _ []byte, _ *ragel.Scratch) { ids = append(ids, i) }
	if _, err = r.Push(0, nil); err == nil {
		t.Fatal("accepted before Begin")
	}
	if r.Begin(0, ragel.StreamOptions{}, ragel.RegionLimits{MaxRegions: -1}, visit) == nil {
		t.Fatal("negative limit")
	}
	if err = r.Begin(0, ragel.StreamOptions{}, ragel.RegionLimits{MaxRegions: 3, MaxBytes: 6}, visit); err != nil {
		t.Fatal(err)
	}
	if r.Begin(0, ragel.StreamOptions{}, ragel.RegionLimits{}, visit) == nil {
		t.Fatal("second begin")
	}
	for i, s := range []string{"blue", "too-long", "", "xy", ""} {
		ok, err := r.Push(i, []byte(s))
		if err != nil || ok != (i != 1 && i != 4) {
			t.Fatal(i, ok, err)
		}
		if i == 1 {
			if err := r.Flush(); err != nil || len(ids) != 1 {
				t.Fatal(err, ids)
			}
		}
	}
	st, err := r.Finish()
	if err != nil || st != (ragel.RegionStats{Seen: 5, Scanned: 3, Bytes: 6, Batches: 2, Skipped: 2}) || !slices.Equal(ids, []int{0, 2, 3}) {
		t.Fatal(st, ids, err)
	}
	if _, err = r.Finish(); err == nil {
		t.Fatal("duplicate Finish")
	}
	if err = r.Begin(0, ragel.StreamOptions{}, ragel.RegionLimits{}, visit); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Push(99, nil); err != nil {
		t.Fatal(err)
	}
	if r.Close() != nil || r.Close() != nil || len(ids) != 3 || r.Begin(0, ragel.StreamOptions{}, ragel.RegionLimits{}, visit) == nil {
		t.Fatal("Close failed")
	}
}

func TestRegionTopKReference(t *testing.T) {
	var top ragel.RegionTopK
	rng := rand.New(rand.NewSource(68))
	for _, cfg := range []ragel.RegionSelection{{}, {MaxK: 1}, {MaxK: 3}, {MaxK: 1 << 30}, {MinK: 1, MaxK: 9, ExpandAt: .5}, {MinK: 2, ExpandAt: 1}, {ExpandAt: .5}, {MinK: 7, MaxK: 7, ExpandAt: 12}} {
		for _, n := range []int{0, 1, 5, 11, 127, 1024} {
			if err := top.Reset(cfg); err != nil {
				t.Fatal(err)
			}
			slots := make([]int, n)
			scores := make([]float32, n)
			ids := rng.Perm(n)
			for _, id := range ids {
				scores[id] = float32(rng.Intn(5)) / 4
				if j, ok := top.Offer(id, scores[id]); ok {
					slots[j] = id
				}
			}
			slices.SortFunc(ids, func(i, j int) int {
				if scores[i] == scores[j] {
					return i - j
				}
				if scores[i] > scores[j] {
					return -1
				}
				return 1
			})
			count := 0
			for i, id := range ids {
				if (cfg.MaxK > 0 && i >= cfg.MaxK) || (i >= cfg.MinK && scores[id] < cfg.ExpandAt) {
					break
				}
				count++
			}
			got := top.Finish()
			if len(got) != count || len(top.Finish()) != count {
				t.Fatal(cfg, n, len(got), count)
			}
			for i, v := range got {
				if v.Index != ids[i] || v.Score != scores[ids[i]] || slots[v.Slot] != v.Index {
					t.Fatal(cfg, n, i, v)
				}
			}
			dropped, peak := top.Discarded()
			if dropped != n-count || dropped > 0 && peak != scores[ids[count]] {
				t.Fatal(cfg, dropped, peak)
			}
		}
	}
	for _, bad := range []ragel.RegionSelection{{MaxK: -1}, {MinK: 3, MaxK: 1}, {ExpandAt: float32(math.NaN())}} {
		if top.Reset(bad) == nil {
			t.Fatal("bad selection accepted")
		}
	}
}

func runRegionScan(b testing.TB, count int) func() {
	p, _ := regionProgram(b)
	r, err := p.NewRegionScanner()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { r.Close() })
	var top ragel.RegionTopK
	var vectors [4][12]float32
	input := []byte("blue-1230%20green")
	visit := func(id int, _ []byte, sc *ragel.Scratch) {
		if slot, ok := top.Offer(id, float32(sc.Stats.Digits)); ok {
			vectors[slot] = sc.Stats.RawSketch12
		}
	}
	return func() {
		if err := top.Reset(ragel.RegionSelection{MaxK: 4}); err != nil {
			b.Fatal(err)
		}
		if err := r.Begin(0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true, EnableSketch12: true}, ragel.RegionLimits{}, visit); err != nil {
			b.Fatal(err)
		}
		for i := 0; i < count; i++ {
			if _, err := r.Push(i, input); err != nil {
				b.Fatal(err)
			}
		}
		if _, err := r.Finish(); err != nil {
			b.Fatal(err)
		}
		if len(top.Finish()) != 4 {
			b.Fatal("missing candidates")
		}
	}
}

func TestRegionReuseAllocs(t *testing.T) {
	run := runRegionScan(t, 33)
	run()
	if a := testing.AllocsPerRun(30, run); a != 0 {
		t.Fatalf("got %.2f allocations per message", a)
	}
}

func BenchmarkRegionScanner64K4(b *testing.B) {
	run := runRegionScan(b, 64)
	run()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		run()
	}
}

// With a fixed budget, even the last value can replace a previous candidate.
// The same callback can append a vector for every region if desired.
func ExampleRegionScanner() {
	b := ragel.NewBuilder()
	b.RuleFlag(b.Flag("blue"), b.LitI("blue"))
	p, err := b.Compile()
	if err != nil {
		panic(err)
	}
	defer p.Close()
	scanner, err := p.NewRegionScanner()
	if err != nil {
		panic(err)
	}
	defer scanner.Close()
	var top ragel.RegionTopK
	if err = top.Reset(ragel.RegionSelection{MinK: 1, MaxK: 4, ExpandAt: 3}); err != nil {
		panic(err)
	}
	var vectors [4][12]float32
	err = scanner.Begin(0, ragel.StreamOptions{CollectMorphology: true, EnableSketch12: true}, ragel.RegionLimits{}, func(id int, _ []byte, sc *ragel.Scratch) {
		if slot, keep := top.Offer(id, float32(sc.Stats.Digits)); keep {
			vectors[slot] = sc.Stats.RawSketch12
		}
	})
	if err != nil {
		panic(err)
	}
	for id, field := range []string{"blue", "item-123", "en", "page-1", "item-4331"} {
		if _, err = scanner.Push(id, []byte(field)); err != nil {
			panic(err)
		}
	}
	stats, err := scanner.Finish()
	if err != nil {
		panic(err)
	}
	winners := top.Finish()
	fmt.Println(stats.Scanned, len(winners), winners[0].Index, winners[1].Index)
	// Output: 5 2 4 1
}
