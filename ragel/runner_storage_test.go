package ragel

import (
	"fmt"
	"slices"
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

// An unbounded loop can converge from several starts. A bounded repeat
// may occupy different positions even when all starts use the same rule.
func TestOverlappingRunnerEvidence(t *testing.T) {
	type hit struct{ start, end, rawStart, rawEnd int }
	for _, repeat := range []string{"*", "{76,80}"} {
		b := NewBuilder()
		var got [3][]hit
		b.OnMatch(b.Re("mark[a-z: ]"+repeat+"!q{66}#", 0), func(c *ActionCtx) {
			k := c.Track()
			got[k] = append(got[k], hit{c.MatchStart(), c.MatchEnd(), c.RawStart(), c.RawEnd()})
		})
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if len(p.machines) != 1 || len(p.machines[0].glushkovs) != 1 || p.machines[0].glushkovs[0].nword < 2 {
			t.Fatal("expected a multi-word runner")
		}
		var roles [256]uint8
		opts := StreamOptions{RoleLUT: &roles, CollectMorphology: true, EnableSketch12: true, EnableInlineDecode: true}
		for _, prog := range []*Program{p, p.PureGoView()} {
			sc, err := prog.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			defer sc.Close()
			for _, n := range []int{64, 70, 76, 96, 65} {
				prefix := strings.Repeat("mark: ", 3) + strings.Repeat("a", n)
				for _, bang := range []string{"!", "%21"} {
					for _, count := range []int{66, 65} {
						got = [3][]hit{}
						text := prefix + bang + strings.Repeat("q", count) + "#"
						if _, err := prog.ScanStream([]byte(text), 0, opts, sc); err != nil {
							t.Fatal(err)
						}
						var want [3][]hit
						k := TrackRaw
						if bang == "%21" {
							k = TrackDecoded
						}
						for _, start := range []int{0, 6, 12} {
							if count == 66 && (repeat == "*" || len(prefix)-start-4 >= 76 && len(prefix)-start-4 <= 80) {
								want[k] = append(want[k], hit{start, len(text) - len(bang) + 1, start, len(text)})
							}
						}
						for track := range want {
							if !slices.Equal(got[track], want[track]) {
								t.Fatalf("repeat %s n=%d %s q=%d track %d: got %v, want %v", repeat, n, bang, count, track, got[track], want[track])
							}
						}
					}
				}
			}
		}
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

// A prefix match and an independent starter can make runners live on
// the same byte. Cross the native bank boundary by one and finish each
// pattern in turn on both raw and decoded tracks.
func TestConcurrentRunnerStarts(t *testing.T) {
	for _, count := range []int{16, 17, 24} {
		b := NewBuilder()
		flags := make([]FlagID, count)
		for i := range flags {
			name := fmt.Sprintf("fork%02d", i)
			flags[i] = b.Flag(name)
			prefix := "begin"
			if i%2 != 0 {
				prefix = "[nN]"
			}
			b.RuleFlag(flags[i], b.Re(fmt.Sprintf("%s[ab]{2,82}![xy]{2,12}end%02d", prefix, i), 0))
		}
		var live [3]int
		b.OnMatch(b.Lit("!"), func(ctx *ActionCtx) {
			live[ctx.Track()] = max(live[ctx.Track()], len(ctx.tr.runners))
		})
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		for _, prog := range []*Program{p, p.PureGoView()} {
			sc, err := prog.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			opts := StreamOptions{EnableInlineDecode: true, EnableSketch12: true, CollectMorphology: true}
			live = [3]int{}
			for _, bang := range []string{"!", "%21"} {
				for i := range flags {
					data := []byte("begin" + strings.Repeat("a", 72) + bang + strings.Repeat("x", 10) + fmt.Sprintf("end%02d", i))
					if _, err := prog.ScanStream(data, 0, opts, sc); err != nil {
						t.Fatal(err)
					}
					for j, id := range flags {
						if sc.TrackHasFlag(TrackRaw, id) != (i == j && bang == "!") ||
							sc.TrackHasFlag(TrackDecoded, id) != (i == j && bang == "%21") {
							t.Fatalf("count %d, separator %q, case %d, flag %d", count, bang, i, j)
						}
					}
				}
			}
			if live[TrackRaw] != count || live[TrackDecoded] != count {
				t.Fatalf("want %d live runners per track, got %v", count, live)
			}
			sc.Close()
		}
		p.Close()
	}
}
