package ragel

import (
	"bytes"
	"testing"
)

// A lane can move between request positions. Its grammar must follow the
// current plan even when an earlier batch used unconditional selection.
func TestRegionSyntaxPlanTransitions(t *testing.T) {
	b := NewBuilder()
	b.RuleFlag(b.Flag("color"), b.LitI("blue"))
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

	calls := 0
	plan := func(int) (SyntaxOptions, TokenReducer) {
		calls++
		return SyntaxOptions{Languages: SyntaxJSON}, func(r *TokenRegisters, _ SyntaxToken) { r[0]++ }
	}
	sample := []byte("{\"color\":\"blue\"}")
	long := append(bytes.Repeat([]byte(" "), regionDecodeMin+1), sample...)
	run := func(n int, perSlot bool, selected int) {
		t.Helper()
		calls = 0
		s.SetPerSlotSyntax(perSlot)
		visited := 0
		if err := s.Begin(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, func(i int, raw []byte, sc *Scratch) {
			visited++
			want := !perSlot || i == selected
			red := sc.TrackReduction(TrackRaw)
			if (sc.TrackSyntax(TrackRaw) != nil) != want || (red != nil && red[0] != 0) != want {
				t.Errorf("n=%d selection=%d index=%d: grammar=%t reduction=%v, want enabled=%t", n, selected, i, sc.TrackSyntax(TrackRaw) != nil, red, want)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if n > 8 && !s.EnableArena() {
			t.Fatal("arena unavailable")
		}
		for i := 0; i < n; i++ {
			if i == selected {
				s.SetNextNeedSyntax()
			}
			v := sample
			if i == n-1 && n > 1 {
				v = long
			}
			if _, err := s.Push(i, v); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.Finish(); err != nil {
			t.Fatal(err)
		}
		wantCalls := n
		if perSlot {
			wantCalls = 0
			if selected >= 0 {
				wantCalls = 1
			}
		}
		if visited != n || calls != wantCalls {
			t.Fatalf("visited %d/%d, plan calls %d/%d", visited, n, calls, wantCalls)
		}
	}
	for _, n := range []int{1, 8, 24} {
		if err := s.SetLocalFieldTokenPlan(plan); err != nil {
			t.Fatal(err)
		}
		run(n, false, -1)
		run(n, true, -1)
		run(n, true, n-1)
		run(n, true, 0)
		run(n, true, -1)
		run(n, false, -1)
		s.SetPerSlotSyntax(true)
		if err := s.SetSyntaxPlan(nil); err != nil {
			t.Fatal(err)
		}
		run(n, true, -1)
	}
}
