package ragel_test

import (
	"bytes"
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Compare native effects, guarded callbacks and unguarded bindings sharing
// a literal. Match coordinates and available suffix bytes belong to the
// current track, even when its bytes came from a longer escaped region.
func offsetGuardProbe(t testing.TB) func(testing.TB, []byte) {
	t.Helper()
	b := ragel.NewBuilder()
	all, early, room, joined, called := b.Slot("all"), b.Slot("early"), b.Slot("room"), b.Slot("joined"), b.Slot("called")
	never := b.Flag("never")
	key := b.Lit("key")
	gated := b.GuardOffsetBelow(4, b.GuardMinRemaining(3, key))
	b.RuleCount(all, 1, b.GuardMinRemaining(-1, key))
	b.RuleCount(early, 1, b.GuardOffsetBelow(4, key))
	b.RuleCount(room, 1, b.GuardMinRemaining(3, key))
	b.RuleCount(joined, 1, gated)
	b.OnMatch(gated, func(c *ragel.ActionCtx) { c.AddSlot(called, 1) })
	b.RuleFlag(never, b.GuardOffsetBelow(0, key))
	b.RuleFlag(never, b.GuardMinRemaining(math.MaxInt32, key))
	// Exercise the native path with no associated Go callback.
	native := b.Slot("native")
	b.RuleCount(native, 1, b.GuardMinRemaining(3, b.Lit("row")))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	backends := [...]*ragel.Program{p, p.PureGoView()}
	var lanes [2][2]*ragel.Scratch
	for k, v := range backends {
		for j := range lanes[k] {
			s, e := v.NewScratch()
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { s.Close() })
			lanes[k][j] = s
		}
	}
	return func(t testing.TB, input []byte) {
		t.Helper()
		if len(input) > 8192 {
			return
		}
		cases := [][]byte{input, []byte("rowkey")}
		for k, v := range backends {
			if err := v.ScanStreamBatch(cases, 0, ragel.StreamOptions{EnableInlineDecode: true}, lanes[k][:]); err != nil {
				t.Fatal(err)
			}
			for j, s := range lanes[k] {
				for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
					data := cases[j]
					if tr == ragel.TrackDecoded {
						if !s.Stats.HasDecoded {
							continue
						}
						data = s.NormBytes()
					}
					var want [6]int32
					for i := 0; i+3 <= len(data); i++ {
						tail := len(data)-i-3 >= 3
						if bytes.Equal(data[i:i+3], []byte("row")) && tail {
							want[5]++
						}
						if !bytes.Equal(data[i:i+3], []byte("key")) {
							continue
						}
						want[0]++
						if i < 4 {
							want[1]++
						}
						if tail {
							want[2]++
						}
						if i < 4 && tail {
							want[3]++
							want[4]++
						}
					}
					var got [6]int32
					for i, id := range [...]ragel.SlotID{all, early, room, joined, called, native} {
						got[i] = s.TrackSlot(tr, id)
					}
					if got != want || s.TrackHasFlag(tr, never) {
						t.Fatalf("backend %d lane %d track %d: got %v want %v impossible=%t", k, j, tr, got, want, s.TrackHasFlag(tr, never))
					}
				}
			}
		}
	}
}

func FuzzOffsetGuards(f *testing.F) {
	for _, s := range []string{"", "key", "key12", "key123", "rowkeykey", "0123key123", "%41%42%43key123", "key%30%31", "rowabcrowxy", "%6bey123"} {
		f.Add([]byte(s))
	}
	probe := offsetGuardProbe(f)
	f.Fuzz(func(t *testing.T, raw []byte) { probe(t, raw) })
}
