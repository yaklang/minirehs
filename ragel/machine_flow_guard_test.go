package ragel

import "testing"

func TestMachineReboundDispatch(t *testing.T) {
	base := MustCompileMachine(MachineSpec{Start: "t", States: States{"t": {Otherwise("", Take(1)), AtEnd(Flush())}},
		Schema: Schema{Words: []Word{{ID: 1, Text: "go", Match: WordExact, FoldASCII: true}}}})
	g := testGrammar(t, Schema{Grammar: Grammar{Triggers: []Trigger{{Always(), ProjectPercent}}}})
	flow := &FlowPlan{grammar: g}
	bound, err := flow.bindGrammar(base, []FlowPort{{Part: 1, Role: 1}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*MachinePlan{bound, base, bound} {
		var c MachineCursor
		var out MachineField
		if err := c.Reset(p, 0, func(x MachineField) { out = x }); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Feed([]byte("g%4f"), true); err != nil || n != 4 || !c.Done() {
			t.Fatal(n, err)
		}
		if out.Raw.Words != 0 {
			t.Fatal("cross-view word")
		}
		if p == bound {
			if out.Derived.Bytes != 2 || out.Derived.Words != 1 {
				t.Fatalf("lost subscribed view: bytes=%d words=%d", out.Derived.Bytes, out.Derived.Words)
			}
		} else if out.Derived.View != RawView {
			t.Fatal("modified the source plan")
		}
	}
}
