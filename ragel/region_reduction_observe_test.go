//go:build minirehs_observe

package ragel_test

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// The source cursor contributes one interval regardless of the number
// of consumers. A shared result has its own delivery but no second walk.
func TestRegionReductionObservations(t *testing.T) {
	p, _ := regionProgram(t)
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	starts := 0
	r, err := ragel.CompileRegionReduction(3, func() *cursorSum { return &cursorSum{passes: &starts} })
	if err != nil {
		t.Fatal(err)
	}
	var visits, subscribed, reuse int
	if !s.ObserveWork(func(ev ragel.WorkEvent) {
		switch ev.Kind {
		case ragel.WorkCursor:
			visits += ev.Hi - ev.Lo
		case ragel.WorkRegionSymbols:
			subscribed += ev.Hi - ev.Lo
		case ragel.WorkRegionReuse:
			reuse += ev.Hi - ev.Lo
		case ragel.WorkRescan, ragel.WorkLazyMorpheme, ragel.WorkLegacyCallback, ragel.WorkViewBuilt:
			t.Errorf("unexpected read %d", ev.Kind)
		}
	}) {
		t.Fatal("missing listener")
	}
	src := []byte("catalog(title)")
	captures := 0
	if err = s.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
		facts := ragel.ProductsOf(o)
		for range 3 {
			x, ok := r.Lookup(facts)
			if !ok || x.position != len(src) || x.seals != 1 {
				t.Fatalf("missing terminal index=%d ok=%t starts=%d visits=%d subscribed=%d reused=%d", o.Index(), ok, starts, visits, subscribed, reuse)
			}
			captures++
		}
	}); err != nil {
		t.Fatal(err)
	}
	if !s.EnableArena() || !s.ReuseEqualRegions() {
		t.Fatal("arena")
	}
	for i, k := range []uint64{1, 1, 2, 2, 1} {
		if err = r.SubscribeNext(s, k); err != nil {
			t.Fatal(err)
		}
		if ok, e := s.Push(i, src); !ok || e != nil {
			t.Fatal(e)
		}
	}
	if _, e := s.Finish(); e != nil {
		t.Fatal(e)
	}
	if captures != 15 || starts != 2 || visits != 2*len(src) || subscribed != visits || reuse != 3*len(src) {
		t.Fatalf("captures %d starts %d visits %d subscription %d reuse %d", captures, starts, visits, subscribed, reuse)
	}
}
