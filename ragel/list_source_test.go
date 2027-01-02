package ragel

import "testing"

func TestFlowListProjection(t *testing.T) {
	// Arbitrary punctuation and a case-sensitive physical ledger.
	syntax := ListSyntax{Assign: '~', Separator: '|', Prefix: '!', Trim: " ", NameBytes: "abcABC"}
	f, err := CompileASCIIClassifier([]string{"[a-z]+"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileListSchema(ListSchema{Fields: ListSpec{Syntax: syntax, Forms: f, NameContains: []string{"abc"}, MaxValueBytes: 16}})
	if err != nil {
		t.Fatal(err)
	}
	words, err := CompileExactIDs([]string{"one", "two"}, []uint16{11, 12})
	if err != nil {
		t.Fatal(err)
	}
	g, err = g.WithValueDictionary(words)
	if err != nil {
		t.Fatal(err)
	}
	m := MustCompileMachine(MachineSpec{Start: "a", States: States{
		"a": {On("~", "b", Link(1)), On("|", "", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"b": {On("|", "a", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}})
	src := FlowSource{Kind: 7, Plan: m, Bindings: []FlowPort{{Role: 1, Part: 4, Next: 2, List: g}, {Role: 2, Part: 5}}}
	s := FlowSchema{Bindings: []FlowBinding{{Part: 4}, {Part: 5, Exact: words}}, Sources: []FlowSource{src}}
	if _, err := CompileFlow(s); err == nil {
		t.Fatal("duplicated exact matcher")
	}
	s.Bindings[1].Exact = nil
	plan, err := CompileFlow(s)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("a~one|B~one|a~two|a")
	var c FlowCursor
	var sink itemRecorder
	run := func() {
		sink.n = 0
		if err := c.Reset(plan, 7, 3, &sink); err != nil {
			t.Fatal(err)
		}
		for i := range data {
			if _, err := c.Feed(data[i:i+1], i == len(data)-1); err != nil {
				t.Fatal(err)
			}
		}
		if sink.n != 4 || sink.events[0].Start != 3 || sink.events[1].Duplicate || !sink.events[2].Duplicate || sink.events[2].ValueID != 12 || sink.events[3].Equal != -1 || sink.events[3].End != 3+len(data) {
			t.Fatal("wrong group identity or dictionary output", sink.n)
		}
	}
	run()
	if n := testing.AllocsPerRun(20, run); n != 0 {
		t.Fatal(n)
	}
}

type itemRecorder struct {
	events [8]ListEvent
	n      int
}

func (s *itemRecorder) CommitField(f FlowOutput) {
	if v, ok := f.Item(); ok {
		s.events[s.n] = v
		s.n++
	}
}
