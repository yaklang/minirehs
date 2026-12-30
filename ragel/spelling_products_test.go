package ragel_test

import (
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

func TestSpellingProducts(t *testing.T) {
	p, _ := regionProgram(t)
	rs, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	builds := 0
	plan, err := ragel.CompileRegionReduction(7, func() *cursorSum { return &cursorSum{passes: &builds} })
	if err != nil {
		t.Fatal(err)
	}
	before := []string{"𝑎𝑏", "𝒂𝒃", "ab", "𝑎𝑏"}
	var previous ragel.RegionProducts
	for _, flush := range []bool{false, true} {
		for _, arena := range []bool{false, true} {
			err = rs.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
				i := o.Index()
				actual := ragel.ProductsOf(o)
				if _, ok := plan.Lookup(previous); ok {
					t.Fatal("expired origin")
				}
				r, ok := plan.Lookup(actual)
				if !ok || r.seals != 1 || r.sum != 97*131+98 {
					t.Fatalf("primary %d %+v", i, r)
				}
				previous = actual.Source()
				x, ok := plan.Lookup(previous)
				if i == 2 {
					if ok {
						t.Fatal("previous spelling leaked")
					}
					return
				}
				var sum uint64
				for _, b := range []byte(before[i]) {
					sum = sum*131 + uint64(b)
				}
				if !ok || x.seals != 1 || x.sum != sum || x.width != len(before[i]) || x.position != x.width || previous.Width() != x.width || previous.Index() != i {
					t.Fatalf("invalid source %d %+v", i, x)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if arena && !rs.EnableArena() {
				t.Fatal("enable arena")
			}
			if !rs.ReuseEqualRegions() {
				t.Fatal("sharing")
			}
			for i, in := range before {
				if err := plan.SubscribeNext(rs, 3); err != nil {
					t.Fatal(err)
				}
				raw := []byte("prefix " + in + " end")
				field, offs, n, tape := ragel.FoldMathSpelling(raw, nil, nil, true, nil)
				if i != 2 {
					clear(raw)
					if n != 2 || string(field) != "prefix ab end" || offs[9]-offs[7] != 8 || tape == nil {
						t.Fatal("bad origin")
					}
					if err := tape.SubscribeNext(rs, 7, 15, nil); err != nil {
						t.Fatal(err)
					}
					if err := tape.SubscribeNext(rs, 7, 15, nil); err == nil {
						t.Fatal("duplicate origin")
					}
				}
				if ok, err := rs.Push(i, field[7:9]); err != nil || !ok {
					t.Fatalf("push %d %v", i, err)
				}
				if flush {
					if err := rs.Flush(); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := rs.Finish(); err != nil {
				t.Fatal(err)
			}
			if _, ok := plan.Lookup(previous); ok {
				t.Fatal("stale source")
			}
		}
	}
}
