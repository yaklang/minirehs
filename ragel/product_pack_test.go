package ragel

import (
	"bytes"
	"fmt"
	"testing"
)

// Two saturating counters on each of two alphabets. Declaration-order
// packing reaches the budget after AB and after C. AC and BD can both be
// represented exactly with many fewer reachable states.
func TestProductPackingPreservesEffects(t *testing.T) {
	for _, barrier := range []string{"", "edge", "eof"} {
		t.Run("barrier-"+barrier, func(t *testing.T) {
			b := NewBuilder()
			var step, final [4]FlagID
			var ids [4]DFAID
			widths := [4]int{21, 19, 31, 19}
			for i, width := range widths {
				step[i] = b.Flag(fmt.Sprintf("step%d", i))
				final[i] = b.Flag(fmt.Sprintf("final%d", i))
				ids[i] = b.DefineParallelDFA(fmt.Sprintf("count%d", i), true, func(d *ParallelDFABuilder) {
					var states []DFAState
					states = append(states, d.Start())
					for len(states) < width {
						states = append(states, d.NewState(""))
					}
					for j, state := range states {
						d.OnAny(state, state)
						to := states[min(j+1, width-1)]
						if j == width-2 {
							e := EffectSetFlag(step[i])
							if barrier == "edge" && i == 1 {
								e = EffectClearFlag(step[i])
							}
							d.OnByte(state, 'a'+byte(i%2), to, e)
						} else {
							d.OnByte(state, 'a'+byte(i%2), to)
						}
					}
					e := EffectSetFlag(final[i])
					if barrier == "eof" && i == 1 {
						e = EffectClearFlag(final[i])
					}
					d.OnEOFState(states[width-1], e)
				})
			}
			p, err := b.Compile()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { p.Close() })
			if barrier != "" {
				if len(p.prodDFAs) != 3 {
					t.Fatalf("%s effect crossed product boundary", barrier)
				}
				return
			}
			if len(p.prodDFAs) != 2 || p.prodOfDFA[ids[0]] != p.prodOfDFA[ids[2]] || p.prodOfDFA[ids[1]] != p.prodOfDFA[ids[3]] {
				t.Fatalf("expected correlated pairs, got %d products", len(p.prodDFAs))
			}
			for _, backend := range []*Program{p, p.PureGoView()} {
				sc, err := backend.NewScratch()
				if err != nil {
					t.Fatal(err)
				}
				defer sc.Close()
				for _, n := range []int{1, 18, 19, 20, 29, 30, 31, 45, 300, 19, 0} {
					buf := append(bytes.Repeat([]byte("ab"), n), bytes.Repeat([]byte("."), 73)...)
					if _, e := backend.ScanStream(buf, 0, StreamOptions{}, sc); e != nil {
						t.Fatal(e)
					}
					flags := sc.Actions()
					for i, id := range ids {
						want := min(n, widths[i]-1)
						if v := sc.rawTrack.dfaStateOf(id); int(v) != want {
							t.Fatalf("n=%d id=%d state %d want %d", n, id, v, want)
						}
						for _, f := range []FlagID{step[i], final[i]} {
							if flags.Flag(TrackRaw, f) != (n >= widths[i]-1) {
								t.Fatalf("n=%d id=%d missing or stale flag %d", n, id, f)
							}
						}
					}
				}
			}
		})
	}
}
