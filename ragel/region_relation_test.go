package ragel

import "testing"

func TestRegionViewRelation(t *testing.T) {
	var empty RegionOutput
	if _, ok := empty.Facts().Relation(); ok {
		t.Fatal("unbound relation")
	}
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{0, "shade"})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	fields := []string{"season", "%53hade+04", "trip%20day", "fall%2520day", "half%", "u%23p", "r+u", "%2B", "next", "next", "word%2F4", "fr%75it"}
	for _, pr := range []*Program{p, p.PureGoView()} {
		r, e := pr.NewRegionScanner()
		if e != nil {
			t.Fatal(e)
		}
		defer r.Close()
		for _, reuse := range []bool{false, true} {
			var got, want []ViewRelation
			err = r.Begin(0, StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, RegionLimits{}, func(i int, _ []byte, sc *Scratch) {
				s := &sc.Stats
				v := ViewRelation{PercentSigns: int(s.Freq['%']), URLBytes: s.URLEncBytes, Active: s.HasDecoded}
				if v.Active {
					v.Raw = LayoutCounts{s.BytesTotal, s.Digits, s.Alphas, s.Slashes, s.Spaces}
					v.Decoded = LayoutCounts{s.NormLen, s.NormDigits, s.NormAlphas, s.NormSlashes, s.NormSpaces}
					v.Depth = s.NestedLayers
					v.Residual = s.NormByteMask[0]&(1<<'%') != 0
					d := sc.TrackCatHits(TrackDecoded)
					for j, x := range sc.TrackCatHits(TrackRaw) {
						if x|d[j] != 0 {
							v.Union++
						}
						if x != 0 && d[j] != 0 {
							v.Shared++
						}
					}
				}
				want = append(want, v)
			})
			if err != nil {
				t.Fatal(err)
			}
			if err = r.ResolveOutputs(func(o RegionOutput) RegionDemand {
				v, ok := o.Facts().Relation()
				if !ok {
					t.Fatal("missing relation")
				}
				got = append(got, v)
				return RegionPending
			}); err != nil {
				t.Fatal(err)
			}
			if reuse && !r.ReuseEqualRegions() {
				t.Fatal("sharing disabled")
			}
			for i, s := range fields {
				if err = r.OutputNext(RegionIdentity{RawStart: 50 * i}, false); err != nil {
					t.Fatal(err)
				}
				if ok, e := r.Push(i, []byte(s)); e != nil || !ok {
					t.Fatal(i, e)
				}
			}
			if _, err = r.Finish(); err != nil || len(got) != len(fields) || len(want) != len(fields) {
				t.Fatal("delivery", len(got), len(want), err)
			}
			active := 0
			for i, v := range got {
				if v.Active {
					active++
				}
				if v != want[i] {
					t.Fatal("view drift", i)
				}
			}
			if active < 4 || got[0].Active || got[4].PercentSigns != 1 {
				t.Fatal("coverage")
			}
		}
	}
}
