package ragel

import "testing"

func TestRegionReceipt(t *testing.T) {
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{0, "paper"})
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	var zero RegionOutput
	if zm := zero.Meta(); zm.HasHealth || zero.Facts().Activity() != (RegionActivity{}) || zm.Origin.Owns(nil) {
		t.Fatal("absent")
	}
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		args := [][]byte{[]byte("ab%20cd"), []byte("ab%20cd"), []byte("ab%0Acd"), []byte("alpha"), []byte{1, 0, 3}}
		var prev FieldOrigin
		n := 0
		var h RegionHealth
		if err := s.Begin(0, StreamOptions{EnableInlineDecode: true, EnableMorpheme: true, LazyMorpheme: true}, RegionLimits{}, func(i int, b []byte, sc *Scratch) {
			st := &sc.Stats
			if i != n || h.Width != len(b) || h.Control != (st.Ctrls != 0 || st.NullBytes != 0) || h.InvalidRaw == st.ValidUTF8 || h.Decoded != st.HasDecoded || h.Percent != (st.Freq['%'] != 0) || h.URLBytes != st.URLEncBytes || h.InvalidDecoded != (st.HasDecoded && !st.NormValidUTF8) {
				t.Fatalf("health %d", i)
			}
			if i == 2 && h.DecodedControl&(1<<10) == 0 {
				t.Fatal("derived C0 mask")
			}
			n++
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.ResolveFields(func(o RegionOutput) RegionDemand {
			i := o.Index()
			meta := o.Meta()
			id := meta.Origin
			if !id.Owns(args[i]) || id.Owns(args[i][1:]) || id.Owns(args[i][:len(args[i])-1]) || prev.Owns(args[i]) {
				t.Fatal("bad binding", i)
			}
			prev = id
			h = meta.Health
			if !meta.HasHealth || o.Facts().Activity().Decoded != h.Decoded {
				t.Fatal("missing status")
			}
			return RegionPending
		}); err != nil {
			t.Fatal(err)
		}
		for i, v := range args {
			if ok, err := s.Push(i, v); !ok || err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.Finish(); err != nil || n != len(args) {
			t.Fatal(err, n)
		}
		s.Close()
	}
}
