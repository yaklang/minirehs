package ragel

import "testing"

func TestChainLayoutProjection(t *testing.T) {
	p, _ := positionProgram(t)
	var classes [256]uint8
	classes['('], classes['a'], classes['b'], classes[')'] = 3, 1, 2, 4
	layout := CompileChainLayout(classes)
	clear(classes[:])
	opts := StreamOptions{CollectChainPositions: true, EnableInlineDecode: true, CollectMorphology: true, SkipLegacyMaterialize: true}
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc := positionScratch(t, prog)
		raw := []byte("(%61b)")
		if _, err := prog.ScanStream(raw, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		a, ok := layout.FromScratch(sc, raw, TrackDecoded)
		if !ok || a.Width != 4 || a.Positions.FirstFrom != 1 || a.Positions.FirstTo != 3 || !a.Mapped || a.RawStart != 1 || a.RawEnd != 5 || a.SameEnds || a.Before != 3 || a.First != 1 || a.Last != 2 || a.After != 4 || a.Active == 0 {
			t.Fatalf("decoded %+v, %t", a, ok)
		}
		b, ok := layout.FromScratch(sc, raw, TrackRaw)
		if !ok || b.Width != 6 || b.Positions.FirstFrom != 4 || b.RawEnd != 5 || b.First != 2 || b.After != 4 || !b.SameEnds {
			t.Fatalf("raw %+v %t", b, ok)
		}
		if _, ok := layout.FromScratch(sc, raw[:3], TrackRaw); ok {
			t.Fatal("wrong field length accepted")
		}
		if _, ok := layout.FromScratch(sc, raw, TrackBase64); ok {
			t.Fatal("unsupported track accepted")
		}
		if n := testing.AllocsPerRun(100, func() {
			if x, ok := layout.FromScratch(sc, raw, TrackDecoded); !ok || x != a {
				t.Fatal("unstable projection")
			}
		}); n != 0 {
			t.Fatalf("%g allocations", n)
		}
		plan, err := prog.CompileRegionPlan(opts)
		if err != nil {
			t.Fatal(err)
		}
		scanner, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		var borrowed RegionFacts
		seen := 0
		if err := scanner.BeginOutputs(0, plan, RegionLimits{}, func(o RegionOutput) {
			borrowed = o.Facts()
			x, ox := layout.FromRegion(borrowed, TrackRaw)
			y, oy := layout.FromRegion(borrowed, TrackDecoded)
			if !ox || !oy || x != b || y != a {
				t.Errorf("region parity raw=%+v decoded=%+v", x, y)
			}
			seen++
		}); err != nil {
			t.Fatal(err)
		}
		if ok, err := scanner.Push(0, raw); !ok || err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.Finish(); err != nil || seen != 1 {
			t.Fatalf("delivery %d %v", seen, err)
		}
		if _, ok := layout.FromRegion(borrowed, TrackRaw); ok {
			t.Fatal("read after delivery")
		}
		if err := scanner.Close(); err != nil {
			t.Fatal(err)
		}
		for _, x := range []string{"ab", "aaa"} {
			buf := []byte(x)
			if _, err := prog.ScanStream(buf, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			got, ok := layout.FromScratch(sc, buf, TrackRaw)
			if !ok || got.Before != 0 || got.After != 0 || got.Mapped != (x == "ab") || (got.Positions.Count > 0) != (x == "ab") {
				t.Fatalf("absent neighbor or empty track: %+v", got)
			}
		}
		if _, err := prog.ScanStream(raw, 0, StreamOptions{}, sc); err != nil {
			t.Fatal(err)
		}
		if _, ok := layout.FromScratch(sc, raw, TrackRaw); ok {
			t.Fatal("disabled collector returned a measurement")
		}
	}
}
