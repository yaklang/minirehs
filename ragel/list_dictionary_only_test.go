package ragel

import "testing"

// Value dictionaries are also useful when no classifier needs a value
// mask. Their name exclusions, spelling, duplicate state and trimming
// must agree with the corresponding subscription that includes forms.
func TestListDictionaryWithoutForms(t *testing.T) {
	spec := contractListSchema()
	spec.Fields.NameExact = []string{"ignore"}
	words, err := CompileExactIDs([]string{"zero", "two words", "Z"}, []uint16{4, 5, 6})
	if err != nil {
		t.Fatal(err)
	}
	small, err := contractList(t, spec).WithValueDictionary(words)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields.Forms = contractForms(t, "[A-Za-z]+")
	full, err := contractList(t, spec).WithValueDictionary(words)
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("a@zero|a@two words  |b@ZERO|ignore@zero|@zero|c@Z|d@|f")
	want := contractBatch(full, input)
	if len(want) != 8 || want[0].ValueID != 4 || want[1].ValueID != 5 || want[2].ValueID != 0 || want[3].ValueIndexed || want[4].ValueIndexed || want[5].ValueID != 6 || !want[1].Duplicate || !want[0].Value.Known {
		t.Fatal("invalid dictionary reference")
	}
	for i := range want {
		want[i].Value = ListValue{}
	}
	got := contractBatch(small, input)
	if len(got) != len(want) {
		t.Fatal("lost item")
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d changed outside the classifier", i)
		}
	}
	contractCuts(t, small, input, want)
}

type dictionaryOnlySink struct {
	itemRecorder
	ids   [8]uint16
	ready [8]bool
}

func (s *dictionaryOnlySink) CommitField(o FlowOutput) {
	if _, ok := o.Item(); ok {
		s.ids[s.n], s.ready[s.n] = o.Exact(RawView)
		s.itemRecorder.CommitField(o)
	}
}

func TestFlowLinkedDictionaryWithoutForms(t *testing.T) {
	words, err := CompileExactIDs([]string{"one", "two"}, []uint16{11, 12})
	if err != nil {
		t.Fatal(err)
	}
	g, err := contractList(t, contractListSchema()).WithValueDictionary(words)
	if err != nil {
		t.Fatal(err)
	}
	m := MustCompileMachine(MachineSpec{Start: "a", States: States{
		"a": {On("@", "b", Link(1)), On("|", "", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"b": {On("|", "a", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}})
	src := FlowSource{Kind: 7, Plan: m, Bindings: []FlowPort{{Role: 1, Part: 4, Next: 2, List: g}, {Role: 2, Part: 5}}}
	p, err := CompileFlow(FlowSchema{Bindings: []FlowBinding{{Part: 4}, {Part: 5}}, Sources: []FlowSource{src}})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("a@one|b@TWO|a@two|c@one1234|d@one")
	var c FlowCursor
	for k := 0; k <= len(input); k++ {
		var sink dictionaryOnlySink
		if err := c.Reset(p, 7, 0, &sink); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Feed(input[:k], false); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Feed(input[k:], true); err != nil {
			t.Fatal(err)
		}
		if sink.n != 5 || !sink.events[2].Duplicate {
			t.Fatal(k, sink.n)
		}
		for i, id := range [...]uint16{11, 0, 12, 0, 11} {
			e := sink.events[i]
			if !sink.ready[i] || sink.ids[i] != id || e.ValueID != id || !e.ValueIndexed || e.Value.Known {
				t.Fatalf("split %d entry %d produced id %d ready %v", k, i, sink.ids[i], sink.ready[i])
			}
		}
	}
}
