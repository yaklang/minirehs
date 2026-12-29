package ragel

import (
	"reflect"
	"testing"
)

// A changed row, the end of a counted segment and the first unread
// byte can all be adjacent to a long self-loop in the same chunk.
func TestMachineSelfLoopCommitOrder(t *testing.T) {
	for _, view := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
		schema := grammarExample()
		schema.Grammar.Triggers[0] = Trigger{Always(), view | ProjectGroups}
		schema.Surface = &SurfaceSpec{Syntax: true, CheckUTF8: true, Quotes: "'", Escape: 'e', Pairs: "()"}
		p := MustCompileMachine(MachineSpec{Schema: schema, Start: "width", States: States{
			"width": {On("0123456789", "", Digit(10)), Otherwise("value", Bound())},
			"value": {On("|", "", Emit(1)), On("!", "rest", Take(1)), Otherwise("", Take(1)), AtEnd(Emit(1))},
			"rest":  {On("|", "value", Emit(1)), Otherwise("", Take(1)), AtEnd(Emit(1))},
		}})
		type result struct {
			fields  []MachineField
			offsets []int
			stats   []MachineStats
			status  GrammarStatus
			used    int
		}
		for _, src := range []string{"20:abcde!qwe|tag1234567suffix", "16:'qweretag'|12345tail", "10:abc%41|a+b", "10:incomplete", "22:short!value|tail", "6:12345|tail", "4:abcdnext"} {
			read := func(step int) (w result) {
				var c MachineCursor
				if err := c.Reset(p, 73, func(x MachineField) {
					w.fields = append(w.fields, x)
					w.offsets = append(w.offsets, c.Offset())
					w.stats = append(w.stats, c.Stats())
				}); err != nil {
					t.Fatal(err)
				}
				for w.used < len(src) && !c.Done() {
					n := min(w.used+step, len(src))
					k, err := c.Feed([]byte(src[w.used:n]), n == len(src))
					if err != nil || k == 0 {
						t.Fatalf("step=%d progress=%d err=%v", step, k, err)
					}
					w.used += k
				}
				w.status = c.Status()
				w.stats = append(w.stats, c.Stats())
				return
			}
			run := read(len(src))
			for step := 1; step < len(src); step++ {
				if !reflect.DeepEqual(run, read(step)) {
					t.Fatalf("view %d step %d on %q", view, step, src)
				}
			}
		}
	}
}
