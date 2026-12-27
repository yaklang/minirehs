package ragel

import (
	"slices"
	"testing"
)

func TestRegionCommitHasNoVisitor(t *testing.T) {
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{0, "mint"})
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
		defer s.Close()
		seen := make([]int, 0, 32)
		record := func(i int) { seen = append(seen, i) }
		action := func(i int, data []byte, _ *Scratch) {
			if len(data) == 0 {
				t.Fatal("commit entered the byte path")
			}
			record(-i)
		}
		output := func(o RegionOutput) { record(-o.Index()) }
		bytes := []byte("mint")
		if s.SetCommit(record) == nil {
			t.Fatal("commit outside sequence")
		}
		for _, mode := range []string{"raw", "mixed", "arena", "share", "outputs"} {
			seen = seen[:0]
			limits := RegionLimits{MaxRegions: 26, MaxBytes: 13 * len(bytes)}
			if mode == "outputs" {
				plan, err := prog.CompileRegionPlan(StreamOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if err = s.BeginOutputs(0, plan, limits, output); err != nil {
					t.Fatal(err)
				}
			} else if err = s.Begin(0, StreamOptions{}, limits, action); err != nil {
				t.Fatal(err)
			}
			if ok, err := s.PushCommitted(0); ok || err == nil {
				t.Fatal("missing listener")
			}
			if s.SetCommit(nil) == nil || s.SetCommit(record) != nil || s.SetCommit(record) == nil {
				t.Fatal("subscription")
			}
			if mode == "mixed" && s.SelectOutputs(output) != nil {
				t.Fatal(mode)
			}
			if mode == "arena" && !s.EnableArena() {
				t.Fatal(mode)
			}
			if mode == "share" && !s.ReuseEqualRegions() {
				t.Fatal(mode)
			}
			want := make([]int, 0, 26)
			for i := 1; i <= 27; i++ {
				var ok bool
				if i%2 == 1 {
					ok, err = s.PushCommitted(i)
					if i <= 26 {
						want = append(want, i)
					}
				} else {
					if mode == "mixed" {
						if s.OutputNext(RegionIdentity{RawStart: i}, true) != nil {
							t.Fatal("binding")
						}
						if _, err = s.PushCommitted(35); err == nil {
							t.Fatal("overwrote pending output")
						}
					}
					ok, err = s.Push(i, bytes)
					want = append(want, -i)
				}
				if (i <= 26) != ok || err != nil {
					t.Fatalf("%s submission %d: %v", mode, i, err)
				}
			}
			stats, err := s.Finish()
			if err != nil || stats.Bytes != 13*len(bytes) || stats.Skipped != 1 || !slices.Equal(seen, want) || s.outputs.commit != nil {
				t.Fatalf("%s: %v %+v %v", mode, seen, stats, err)
			}
		}
	}
}
