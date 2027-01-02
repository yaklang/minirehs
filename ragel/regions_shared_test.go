package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func TestSharedRegions(t *testing.T) {
	b := NewBuilder()
	blue := b.Flag("blue")
	b.RuleFlag(blue, b.LitI("blue"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// Same size, first, middle and last byte, different flag.
	if regionBucket([]byte("blue")) != regionBucket([]byte("brue")) {
		t.Fatal("collision fixture no longer collides")
	}
	type item struct {
		text string
		mode regionMode
	}
	repeated := item{"bl%75e", regionAuto}
	quoted := item{`{\"pair\":\"r+g%2Bb\"}`, regionJSONString}
	other := item{quoted.text, regionLiteralPlus}
	all := [...]item{
		repeated, repeated, repeated, repeated, repeated, repeated, repeated, repeated,
		{"new", regionAuto}, {"blue", regionAuto}, {"brue", regionAuto}, quoted, other, other, quoted, repeated,
		quoted, {"a=b+c&d=e", regionLiteralPlus}, {"a=b+c&d=e", regionAuto}, repeated,
		{"AA%00", regionAuto}, {"AA%00", regionAuto}, {"YWJjZGVmZ2hpamtsbW5vcCByZWQ=", regionAuto}, other,
		{strings.Repeat("a", regionDecodeMin+1), regionAuto}, {}, repeated, repeated,
	}
	opts := StreamOptions{CollectMorphology: true, EnableSketch12: true, EnableInlineDecode: true,
		EnableWindowEntropy: true, EnableSyntaxWindow: true, EnableBase64Peek: true}
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		var want [len(all)]StreamStats
		var view [len(all)]string
		var flags [len(all)][3]bool
		var stats RegionStats
		for _, share := range []bool{false, true} {
			next := 0
			data := make([][]byte, len(all))
			visit := func(i int, d []byte, sc *Scratch) {
				if i != next || len(d) != 0 && &data[i][0] != &d[0] {
					t.Fatalf("visitor received a different region at %d", i)
				}
				next++
				got := [3]bool{sc.TrackHasFlag(TrackRaw, blue), sc.TrackHasFlag(TrackDecoded, blue), sc.TrackHasFlag(TrackBase64, blue)}
				if !share {
					want[i], view[i], flags[i] = sc.Stats, string(sc.NormBytes()), got
				} else if want[i] != sc.Stats || got != flags[i] || string(sc.NormBytes()) != view[i] {
					t.Fatalf("different result at %d", i)
				} else if (i < 8 || i == 15) && sc != s.lanes[0] {
					t.Fatalf("lost the reserved first lane at %d", i)
				}
			}
			if err := s.Begin(0, opts, RegionLimits{MaxRegions: len(all)}, visit); err != nil {
				t.Fatal(err)
			}
			if share && !s.ReuseEqualRegions() {
				t.Fatal("sharing unavailable")
			}
			for i, v := range all {
				data[i] = []byte(v.text)
				if ok, err := s.push(i, data[i], v.mode); !ok || err != nil {
					t.Fatal(i, err)
				}
			}
			if ok, err := s.Push(100, data[0]); ok || err != nil {
				t.Fatal("shared input bypassed the region limit", err)
			}
			got, err := s.Finish()
			if err != nil || next != len(all) || share && got != stats {
				t.Fatal(next, got, err)
			}
			stats = got
			if s.shared.enabled {
				t.Fatal("retained a message")
			}
		}
	}
}

func TestSharedRegionsSyntaxBoundary(t *testing.T) {
	b := NewBuilder()
	blue := b.Flag("blue")
	b.RuleFlag(blue, b.Lit("blue"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		plans, visits := 0, 0
		plan := func(i int) (SyntaxOptions, TokenReducer) {
			if i != plans {
				t.Fatalf("plan %d at position %d", i, plans)
			}
			plans++
			if i == 15 {
				return SyntaxOptions{Languages: SyntaxTokens, Field: FieldPercent}, testReduce
			}
			return SyntaxOptions{}, nil
		}
		if err := s.SetLocalFieldTokenPlan(plan); err != nil {
			t.Fatal(err)
		}
		visit := func(i int, d []byte, sc *Scratch) {
			if i != visits || sc.TrackHasFlag(TrackRaw, blue) != (i != 8) {
				t.Fatalf("stale scan at %d, visit %d", i, visits)
			}
			visits++
			if r := sc.FieldReduction(); (r != nil) != (i == 15) || r != nil && r[0] == 0 {
				t.Fatalf("wrong field reduction at %d", i)
			}
			if (i < 8 || i >= 16) && sc != s.lanes[0] {
				t.Fatalf("unobserved batch lost sharing at %d", i)
			}
		}
		if err := s.Begin(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, visit); err != nil ||
			s.ReuseEqualRegions() || !s.ReuseUnobservedRegions() {
			t.Fatal("invalid reuse setup", err)
		}
		for i := 0; i < 24; i++ {
			d := []byte("blue%20sky")
			if i == 8 {
				// The last lane in this batch needs its own grammar. Its
				// first lane overwrites a previously shared result.
				d = []byte("red%20sky")
			}
			if ok, err := s.Push(i, d); err != nil || !ok {
				t.Fatal(i, err)
			}
		}
		if st, err := s.Finish(); err != nil || st.Scanned != 24 || st.Batches != 3 || plans != 24 || visits != 24 {
			t.Fatal(st, plans, visits, err)
		}
	}
}

func TestSharedRegionsLifetime(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("blue"), b.Lit("blue"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	visit := func(_ int, _ []byte, _ *Scratch) {}
	input := bytes.Repeat([]byte("blue"), 10)
	run := func() {
		if err := s.Begin(0, StreamOptions{}, RegionLimits{MaxBytes: 2 * len(input)}, visit); err != nil || !s.ReuseEqualRegions() {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if ok, err := s.Push(i, input); err != nil || ok != (i < 2) {
				t.Fatal(i, err)
			}
		}
		if err := s.Flush(); err != nil || s.ReuseEqualRegions() {
			t.Fatal("invalid setup after first submission", err)
		}
		if stats, err := s.Finish(); err != nil || stats.Scanned != 2 || stats.Skipped != 1 || stats.Bytes != 2*len(input) {
			t.Fatal(stats, err)
		}
		for _, d := range s.shared.data {
			if d != nil {
				t.Fatal("retained input after Finish")
			}
		}
	}
	run()
	if n := testing.AllocsPerRun(10, run); n != 0 {
		t.Fatalf("%.2f allocations per message", n)
	}
	if err := s.SetSyntax(SyntaxOptions{Languages: SyntaxTokens}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Begin(0, StreamOptions{}, RegionLimits{}, visit); err != nil || s.ReuseEqualRegions() {
		t.Fatal("syntax observer should require independent lanes", err)
	}
}

func TestSharedRegionsLateCollection(t *testing.T) {
	b := NewBuilder()
	flag := b.Flag("blue")
	b.RuleFlag(flag, b.Lit("blue"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		var repeated *Scratch
		next := 0
		visit := func(i int, data []byte, sc *Scratch) {
			if i != next || sc.TrackHasFlag(TrackRaw, flag) != bytes.Equal(data, []byte("blue")) {
				t.Fatalf("stale visit %d, expected %d", i, next)
			}
			switch i {
			case 32:
				repeated = sc
			case 33, 34:
				if repeated == sc {
					t.Fatal("shared a collision or different view")
				}
			case 35:
				repeated = sc
			case 37:
				if sc != repeated {
					t.Fatal("late equal field required a new lane")
				}
			}
			next++
		}
		if err := s.Begin(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		if !s.ReuseUnobservedRegions() {
			t.Fatal("sharing not enabled")
		}
		for i := 0; i < 32; i++ {
			if ok, err := s.Push(i, []byte{byte(65 + i), byte(65 + i)}); !ok || err != nil {
				t.Fatal(i, err)
			}
		}
		for j, v := range []string{"blue", "brue", "blue", "blue", "navy", "blue"} {
			mode := regionAuto
			if j == 2 {
				mode = regionLiteralPlus
			}
			if ok, err := s.push(32+j, []byte(v), mode); !ok || err != nil {
				t.Fatal(j, err)
			}
		}
		if stats, err := s.Finish(); err != nil || stats.Scanned != 38 || next != 38 {
			t.Fatal(stats, err, next)
		}
		for _, d := range s.shared.data {
			if d != nil {
				t.Fatal("message retained after finish")
			}
		}
		s.Close()
	}
}
