package ragel

import "testing"

func TestRegionSourceOwnership(t *testing.T) {
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{0, "paper"})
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
		var got []RegionSource
		need := 0
		f := func(o RegionOutput) RegionDemand {
			if o.Index() != len(got) || o.Width() == 0 {
				t.Fatal("bad binding", o.Index(), o.Width())
			}
			got = append(got, o.Meta().Source)
			if o.Index() == 3 {
				return RegionPending
			}
			return RegionResolved
		}
		more := func(i int, _ []byte, _ *Scratch) {
			if i != 3 {
				t.Fatal("resolved output fell through")
			}
			need++
		}
		for _, share := range []bool{false, true, false} {
			got = got[:0]
			need = 0
			if s.Begin(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, more) != nil || s.ResolveFields(f) != nil {
				t.Fatal("begin")
			}
			if share && !s.ReuseUnobservedRegions() {
				t.Fatal("sharing declined")
			}
			for i := 0; i < 32; i++ {
				b := []byte("paper+blue")
				var err error
				switch {
				case i == 17:
					_, err = s.PushLiteralPlus(i, b)
				case i >= 24:
					_, err = s.Push(i, []byte("paper green"))
				default:
					_, err = s.Push(i, b)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.Finish(); err != nil || need != 1 || len(got) != 32 {
				t.Fatal(err, need, len(got))
			}
			if share {
				if got[0].Slot() == 0 || got[0] != got[16] || got[17] == got[16] || got[0] == got[24] || got[24] != got[31] {
					t.Fatal("view or generation mismatch", got)
				}
			} else {
				for _, u := range got {
					if u.Slot() != 0 {
						t.Fatal("leaked prior message binding")
					}
				}
			}
			if s.shared.dirty || s.outputs.all {
				t.Fatal("source survived Finish")
			}
		}
		s.Close()
	}
}
