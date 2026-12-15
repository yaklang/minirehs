package ragel

import (
	"fmt"
	"strings"
	"testing"
)

func TestRunnerStorageLimits(t *testing.T) {
	var tr trackRuntime
	for j := 0; j < maxRunners; j++ {
		spawnGlushkovRunner(&tr, uint16(j), 2, int32(j), [8]uint64{1, uint64(j)})
	}
	if len(tr.runners) != 128 {
		t.Fatalf("retained %d runners", len(tr.runners))
	}
	for j, r := range tr.runners {
		if r.gIdx != uint16(j) || r.state[1] != uint64(j) {
			t.Fatalf("runner %d lost after growth", j)
		}
	}
	spawnGlushkovRunner(&tr, 7, 2, 7, [8]uint64{4, 8})
	if tr.runners[7].state[0] != 5 || tr.runners[7].state[1] != 15 || len(tr.runners) != 128 {
		t.Fatal("same-start merge changed")
	}
	spawnGlushkovRunner(&tr, 131, 1, 140, [8]uint64{2})
	if tr.runners[0].gIdx != 131 || len(tr.runners) != 128 {
		t.Fatal("full bank replacement changed")
	}
}

func TestRegionRunnerActionHandoff(t *testing.T) {
	b := NewBuilder()
	var flags [32]FlagID
	for i := range flags {
		flags[i] = b.Flag(fmt.Sprint("variant", i))
		b.RuleFlag(flags[i], b.Re(fmt.Sprintf("begin[ab]{2,82}![xy]{2,12}end%02d", i), 0))
	}
	var live [3]int
	b.OnMatch(b.Lit("!"), func(ctx *ActionCtx) { live[ctx.Track()] = max(live[ctx.Track()], len(ctx.tr.runners)) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if len(p.machines) != 1 || len(p.machines[0].glushkovs) < len(flags) {
		t.Fatal("expected distinct runner programs")
	}
	for _, prog := range []*Program{p, p.PureGoView()} {
		scanner, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		live = [3]int{}
		for round := 0; round < 3; round++ {
			opts := StreamOptions{EnableInlineDecode: true, EnableSketch12: true, CollectMorphology: true}
			if err := scanner.Begin(0, opts, RegionLimits{}, func(id int, data []byte, sc *Scratch) {
				for i, f := range flags {
					if sc.TrackHasFlag(TrackRaw, f) != (round == 0 && id == i) || sc.TrackHasFlag(TrackDecoded, f) != (round == 2 && id == i) {
						t.Fatalf("round %d lane %d variant %d", round, id, i)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			for i := range flags {
				raw := "begin" + strings.Repeat("a", 72) + "!" + strings.Repeat("x", 10) + fmt.Sprintf("end%02d", i)
				if round == 1 {
					raw = "plain"
				}
				if round == 2 {
					raw = strings.Replace(raw, "!", "%21", 1)
				}
				if ok, err := scanner.Push(i, []byte(raw)); err != nil || !ok {
					t.Fatal(ok, err)
				}
			}
			if st, err := scanner.Finish(); err != nil || st.Scanned != len(flags) {
				t.Fatal(st, err)
			}
		}
		if live[TrackRaw] != len(flags) || live[TrackDecoded] != len(flags) {
			t.Fatalf("live runners at callback %v", live)
		}
		if err := scanner.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
