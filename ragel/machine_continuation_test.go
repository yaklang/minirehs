package ragel

import (
	"math/rand"
	"reflect"
	"testing"
)

func TestMachineContinuationDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(112))
	for _, view := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
		sc := grammarExample()
		sc.Grammar.Triggers[0].Enable = view | ProjectGroups
		sc.Surface = &SurfaceSpec{Syntax: true, CheckUTF8: true, Pairs: "()[]", Quotes: "'\"", Escape: 92, LineOpen: "//", LineEnd: 10, BlockOpen: "/*", BlockClose: "*/", Infix: 39, Interior: 2}
		sc.Surface.Counted['a'] = true
		sc.Surface.Trim['t'] = true
		sc.Surface.Totals['X'] = 4
		p := MustCompileMachine(MachineSpec{Start: "start", States: States{"start": {On("|", "", Emit(1)), Otherwise("", Take(1)), AtEnd(Flush())}}, Schema: sc})
		var a, b MachineCursor
		var out, ref []MachineField
		for i := 0; i < 500; i++ {
			raw := []byte("Tag0123456789aaaaaX_Tag|tagbbbb%20efghabcdefghij|")
			chars := []byte("abcdefg123456789TAG._aAa+x|%*[]'\"\\")
			for j := 0; j < i%145; j++ {
				x := chars[rng.Intn(len(chars))]
				if j%19 == 7 {
					x = byte(rng.Intn(256))
				}
				raw = append(raw, x)
			}
			out = out[:0]
			ref = ref[:0]
			if a.Reset(p, 112, func(x MachineField) { out = append(out, x) }) != nil || b.Reset(p, 112, func(x MachineField) { ref = append(ref, x) }) != nil {
				t.Fatal("reset")
			}
			for j := 0; j < len(raw); {
				k := min(j+1+rng.Intn(53), len(raw))
				if n, err := a.Feed(raw[j:k], k == len(raw)); err != nil || n != k-j {
					t.Fatal(i, j, n, err)
				}
				for h := j; h < k; h++ {
					if n, err := b.Feed(raw[h:h+1], h+1 == len(raw)); err != nil || n != 1 {
						t.Fatal(i, h, n, err)
					}
				}
				if a.Stats() != b.Stats() || a.Status() != b.Status() || a.Offset() != b.Offset() {
					t.Fatal("state", view, i, k)
				}
				j = k
			}
			if !reflect.DeepEqual(out, ref) {
				t.Fatal("results", view, i)
			}
		}
	}
}
