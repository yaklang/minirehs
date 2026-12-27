package ragel

import "testing"

func TestLiteralContext(t *testing.T) {
	words := []string{"zz"}
	p, err := CompileLiteralContext(LiteralContext{
		Triggers: words, FoldASCII: true,
		Required: []RelativeClass{{2, BuildByteSetMask("12"), false}},
		Except: [][]RelativeClass{
			{{-1, BuildByteSetMask("("), false}, {3, BuildByteSetMask(")"), true}},
			{{-2, BuildByteSetMask("."), false}, {-1, BuildByteSetMask("!"), false}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	words[0] = "aa"
	b := NewBuilder()
	if b.ObserveContext(p, TrackMaskDecoded) == nil || b.ObserveContext(p, TrackMaskRaw) != nil || b.ObserveContext(p, TrackMaskRaw) != nil {
		t.Fatal("subscription")
	}
	a, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	for _, engine := range []*Program{a, a.PureGoView()} {
		r, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			val  string
			want bool
		}{
			{"xZz1", true}, {"(zz1)", false}, {"zz0", false}, {"(zz2", false}, {"zz1", true}, {"aa1", false}, {"zz", false}, {"", false}, {"(zz1) zz2", true}, {".!zz1", false}, {"!ZZ2", true}, {"%7A%7A2", false},
		}
		seen := 0
		if err = r.Begin(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, func(i int, buf []byte, sc *Scratch) {
			v, known := sc.ProjectLiterals(TrackRaw, len(buf)).Context(p)
			if v != cases[i].want || known != (len(buf) > 0) {
				t.Errorf("%d: got %v known %v", i, v, known)
			}
			if _, ok := sc.ProjectLiterals(TrackDecoded, sc.Stats.NormLen).Context(p); ok {
				t.Error("cross-track result")
			}
			if !sc.ZeroDecisionEffects() {
				t.Fatal("changed decision")
			}
			seen++
		}); err != nil {
			t.Fatal(err)
		}
		for i, c := range cases {
			if _, err = r.Push(i, []byte(c.val)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = r.Finish(); err != nil || seen != len(cases) {
			t.Fatal(err, seen)
		}
		r.Close()
	}
}
