package ragel

import "testing"

// A notification observes only the actions before that notification.
// The compiled edge must not hoist later effects across the sink.
func TestMachineCommitObservesOrderedActions(t *testing.T) {
	for name, commit := range map[string]Op{"emit": Emit(1), "link": Link(1), "flush": Flush()} {
		t.Run(name, func(t *testing.T) {
			p := MustCompileMachine(MachineSpec{Start: "field", States: States{
				"field": {On("|", "", Mark(1), Report(Recovered), commit, Forget(1), Mark(2), Report(Invalid)), Otherwise("", Take(1))},
			}})
			var c MachineCursor
			src := []byte("abc|")
			for cut := 0; cut <= len(src); cut++ {
				calls := 0
				if err := c.Reset(p, 7, func(m MachineField) {
					calls++
					if c.Flags() != 1 || c.Status()&(Invalid|Recovered) != Recovered || c.Offset() != 10 || m.RawStart != 7 || m.RawEnd != 10 {
						t.Errorf("cut %d: flags=%d status=%d offset=%d range=[%d,%d)", cut, c.Flags(), c.Status(), c.Offset(), m.RawStart, m.RawEnd)
					}
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Feed(src[:cut], false); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Feed(src[cut:], true); err != nil {
					t.Fatal(err)
				}
				if calls != 1 || c.Flags() != 2 || c.Status()&(Invalid|Recovered) != Invalid|Recovered {
					t.Fatalf("cut %d: calls=%d flags=%d status=%d", cut, calls, c.Flags(), c.Status())
				}
			}
		})
	}
}
