package ragel

import "testing"

func TestShortLayoutDelivery(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	var groups [8][4]uint64
	groups[0] = BuildByteSetMask("\x00")
	groups[1] = BuildByteSetMask(" ")
	groups[2] = BuildByteSetMask("abA")
	justControl := CompileShortLayout(groups, true)
	full := CompileShortLayout(groups, false)
	inputs := [][]byte{{0, 0, 0, 'A'}, {'a', 0}, []byte("a b"), []byte("ab%20"), []byte("a\x00bcdefgh"), nil, []byte("blue\x00"), []byte("A\x00\x00ab\x00\x00\x00"), []byte("A\x00\x00ab\x00\x00\x00a")}
	for _, engine := range []*Program{p, p.PureGoView()} {
		s, e := engine.NewRegionScanner()
		if e != nil {
			t.Fatal(e)
		}
		for _, plan := range []*ShortLayoutPlan{justControl, full, nil} {
			var last ShortLayout
			var have bool
			n := 0
			visit := func(i int, b []byte, sc *Scratch) {
				st := &sc.Stats
				n++
				if have != (plan != nil && len(b) > 0 && len(b) <= 8 && (plan == full || st.NullBytes > 0 || st.Ctrls > 0)) {
					t.Fatal("coverage", i)
				}
				if !have {
					return
				}
				if last.Width != uint8(len(b)) {
					t.Fatal("width", i)
				}
				for j, c := range b {
					bit := uint8(1) << j
					if (c == 0) != (last.Raw[0]&bit != 0) || (c == 'a' || c == 'A' || c == 'b') != (last.Raw[2]&bit != 0) {
						t.Fatal("raw", i)
					}
					if last.Aligned {
						if st.NormLen != len(b) {
							t.Fatal("size", i)
						}
						x := sc.NormBytes()[j]
						if (x == c) != (last.Equal&bit != 0) || (x == ' ') != (last.Decoded[1]&bit != 0) {
							t.Fatal("compare", i)
						}
					}
				}
			}
			if err := s.Begin(0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, RegionLimits{}, visit); err != nil {
				t.Fatal(err)
			}
			if err := s.ResolveFields(func(o RegionOutput) RegionDemand {
				saved := o.delivery.activeData
				o.delivery.activeData = nil
				last, have = plan.Capture(o.Facts())
				o.delivery.activeData = saved
				if _, ok := CompileShortLayout(groups, false).Capture(o.Facts()); ok {
					t.Fatal("foreign binding")
				}
				return RegionPending
			}); err != nil {
				t.Fatal(err)
			}
			if plan != nil {
				if s.SelectShortLayout(plan) != nil || s.SelectShortLayout(plan) == nil {
					t.Fatal("selection")
				}
			}
			for i, data := range inputs {
				if _, err := s.Push(i, data); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.Finish(); err != nil || n != len(inputs) {
				t.Fatal(n, err)
			}
		}
		s.Close()
	}
}
