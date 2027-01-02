package ragel_test

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRegionCancelDoesNotCommitTail(t *testing.T) {
	p, _ := regionProgram(t)
	s, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	seen := 0
	begin := func(arena bool) {
		if err := s.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			if out.Index() != 8 || out.Width() != 3 {
				t.Fatal("received an abandoned field")
			}
			seen++
		}); err != nil {
			t.Fatal(err)
		}
		if arena && !s.EnableArena() {
			t.Fatal("cannot start arena")
		}
	}
	for _, arena := range []bool{false, true} {
		begin(arena)
		if ok, e := s.Push(7, []byte("blue")); !ok || e != nil {
			t.Fatal(e)
		}
		if err := s.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(ragel.RegionOutput) {}); err == nil {
			t.Fatal("active receiver was replaced")
		}
		s.Cancel()
		s.Cancel()
		begin(arena)
		if ok, e := s.Push(8, []byte("red")); !ok || e != nil {
			t.Fatal(e)
		}
		if st, e := s.Finish(); e != nil || st.Seen != 1 || st.Scanned != 1 || st.Bytes != 3 {
			t.Fatalf("reused scanner %+v %v", st, e)
		}
		s.Cancel()
	}
	if seen != 2 {
		t.Fatalf("received %d fields", seen)
	}
}
