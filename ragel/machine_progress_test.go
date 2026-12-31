package ragel

import (
	"strings"
	"testing"
)

func TestMachineProgressScopedEvents(t *testing.T) {
	spec := MachineSpec{
		Start: "open", OptionMask: 4, MaxDepth: 64, SpillDepth: 64,
		States: States{
			"open": {On("[", "", Enter(1, "open", "lost"), CountEvent(1).If(4)), On("]", "", Leave(1, "lost")), Otherwise("", Take(1)), AtEnd(Flush(), CountEvent(3))},
			"lost": {Otherwise(""), AtEnd()},
		}}
	for _, bad := range []int{-1, 65} {
		q := spec
		q.SpillDepth = bad
		if _, e := CompileMachine(q); e == nil {
			t.Fatal("invalid spill accepted")
		}
	}
	if _, e := CompileMachine(MachineSpec{Start: "a", States: States{"a": {Otherwise("", CountEvent(eventSlots))}}}); e == nil {
		t.Fatal("out of range event accepted")
	}
	p, e := CompileMachine(spec)
	if e != nil {
		t.Fatal(e)
	}
	var c MachineCursor
	for _, n := range []int{1, 64, 65, 128, 129, 2} {
		for _, opts := range []uint64{4, 0} {
			if e := c.Reset(p, 8, nil); e != nil {
				t.Fatal(e)
			}
			if c.ConfigureOptions(1) == nil {
				t.Fatal("undeclared bit accepted")
			}
			if e := c.ConfigureOptions(opts); e != nil {
				t.Fatal(e)
			}
			if _, e := c.Feed([]byte(strings.Repeat("[", n)), false); e != nil {
				t.Fatal(e)
			}
			if n <= 128 && int(c.nesting.scope().Depth) != n {
				t.Fatal("continuation lost")
			}
			if c.ConfigureOptions(4) == nil {
				t.Fatal("late inputs accepted")
			}
			if _, e := c.Feed([]byte(strings.Repeat("]", n)), true); e != nil {
				t.Fatal(e)
			}
			got := c.Progress()
			events := n
			if opts == 0 {
				events = 0
			}
			if got.Count(1) != events || (got.Count(3) == 1) != (n <= 128) || (got.Continuation&Overflow != 0) != (n > 128) || n <= 128 && c.Status() != 0 {
				t.Fatalf("n=%d opts=%d progress=%+v status=%d", n, opts, got, c.Status())
			}
		}
	}
}

func TestMachineCountingRestoresOneParent(t *testing.T) {
	p := MustCompileMachine(MachineSpec{Start: "out", MaxDepth: 1, States: States{
		"out":  {On("(", "in", EnterCounting(1, "out", "deep")), Otherwise("", Take(3)), AtEnd(Flush())},
		"in":   {On("(", "", EnterCounting(1, "next", "deep")), On(")", "", Flush(), Leave(1, "out")), Otherwise("", Take(1))},
		"next": {On(")", "", Flush(), Leave(1, "out")), Otherwise("", Take(2))},
		"deep": {On("(", "", EnterCounting(1, "out", "deep")), On(")", "", Leave(1, "out")), Otherwise("")},
	}})
	var c MachineCursor
	const raw = "((((ab)))xy)z"
	for cut := 0; cut <= len(raw); cut++ {
		var found []MachineField
		if err := c.Reset(p, 0, func(field MachineField) { found = append(found, field) }); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Feed([]byte(raw[:cut]), false); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Feed([]byte(raw[cut:]), true); err != nil {
			t.Fatal(err)
		}
		if c.Progress().Continuation&Overflow == 0 || c.Status()&Partial != 0 || len(found) != 2 || found[0].Scope.Depth != 1 || found[0].Role != 2 || found[0].RawStart != 9 || found[0].RawEnd != 11 || found[1].Role != 3 || found[1].Scope.Depth != 0 {
			t.Fatalf("cut=%d fault=%d fields=%d", cut, c.Status(), len(found))
		}
	}
}

func TestAlternateScopeDefinition(t *testing.T) {
	plan := MustCompileMachine(MachineSpec{Start: "list", States: States{
		"list":  {On("[", "", Enter(1, "list", "gap")), On("]", "", Leave(1, "gap")), On("@", "name"), Otherwise("value", Take(2)), AtEnd()},
		"name":  {On(":", "list", Emit(3)), Otherwise("", Take(3))},
		"value": {On("]", "", Emit(2), Leave(1, "list")), Otherwise("", Take(2))},
		"gap":   {Otherwise(""), AtEnd()},
	}})
	ports := []FlowPort{{Role: 1, Part: 1, ScopedBy: 1}, {Role: 2, Part: 2, ScopedBy: 1}, {Role: 3, Part: 1, ScopedBy: 1, KeyAlias: true}}
	schema := FlowSchema{Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2}}, Sources: []FlowSource{{Plan: plan, Bindings: ports}}}
	flow, e := CompileFlow(schema)
	if e != nil {
		t.Fatal(e)
	}
	ports[2].Part = 2
	if _, err := CompileFlow(schema); err == nil {
		t.Fatal("accepted a value as a key alias")
	}
	var c FlowCursor
	d := scopedKeySeen{t: t, raw: []byte("[@blue:one]"), base: 7, want: []int{0, 0}}
	if err := c.Reset(flow, 0, d.base, &d); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Feed(d.raw, true); err != nil || d.calls != 2 {
		t.Fatal(err, d.calls)
	}
}
