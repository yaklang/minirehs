package ragel

import (
	"reflect"
	"testing"
)

// The same machine reads a counted binary value with a decimal prefix.
// Bytes after the value are the next record, even in the same input chunk.
func TestMachineCountedRecords(t *testing.T) {
	const data Role = 7
	p := MustCompileMachine(MachineSpec{Start: "size", States: States{
		"size":  {On("0123456789", "", Digit(10)), On("#", "value", Bound()), Otherwise("", Report(Invalid), Stop())},
		"value": {Otherwise("", Take(data)), AtEnd(Emit(data))},
	}})
	var r MachineCursor
	src := []byte("4#a\x00#b0#")
	var fields []MachineField
	save := func(f MachineField) { fields = append(fields, f) }
	for cut := 0; cut <= 6; cut++ {
		fields = fields[:0]
		if err := r.Reset(p, 19, save); err != nil {
			t.Fatal(err)
		}
		n, err := r.Feed(src[:cut], false)
		if n != cut || err != nil {
			t.Fatal(cut, n, err)
		}
		if !r.Done() {
			if r.Status()&Partial == 0 {
				t.Fatal("missing partial state")
			}
			m, err := r.Feed(src[n:], true)
			if err != nil {
				t.Fatal(err)
			}
			n += m
		}
		if !r.Done() || n != 6 || r.Status() != 0 || len(fields) != 1 || fields[0].RawStart != 21 || fields[0].RawEnd != 25 || !fields[0].Raw.ContainsByte(0) {
			t.Fatal(cut, n, fields)
		}
		if err := r.Reset(p, 25, save); err != nil {
			t.Fatal(err)
		}
		if m, err := r.Feed(src[n:], true); err != nil || m != 2 || len(fields) != 2 || fields[1].RawStart != 27 || fields[1].RawEnd != 27 {
			t.Fatal(m, err)
		}
	}
	for _, tc := range []struct {
		src  string
		want GrammarStatus
	}{{"99#a", Partial}, {"4", Partial}, {"x", Invalid}, {"9999999999999999999999999999#a", Overflow | Invalid}} {
		if err := r.Reset(p, 0, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Feed([]byte(tc.src), true); err != nil || r.Status()&tc.want != tc.want {
			t.Fatal(tc.src, r.Status(), err)
		}
	}
}

func TestMachineSchemaAndIsolation(t *testing.T) {
	// A named control changes the role of the following value.
	s := MachineSpec{Start: "tag", States: States{
		"tag":   {On("|", "plain", Emit(1), Jump("coded").ForClass(1)), Otherwise("", Take(1))},
		"plain": {Otherwise("", Take(2)), AtEnd(Flush())},
		"coded": {Otherwise("", Take(3)), AtEnd(Flush())},
	}, Schema: Schema{Words: []Word{{ID: 1, Text: "esc", Class: 1}}, Grammar: Grammar{Triggers: []Trigger{{When: InRole(3), Enable: ProjectPercent}}}}}
	p := MustCompileMachine(s)
	delete(s.States, "tag")
	s.Schema.Words[0].Text = "changed"
	var c MachineCursor
	var actual []MachineField
	record := func(f MachineField) { actual = append(actual, f) }
	check := func(text string, role Role) {
		if err := c.Reset(p, 0, record); err != nil {
			t.Fatal(err)
		}
		actual = actual[:0]
		for i := range len(text) {
			if n, err := c.Feed([]byte{text[i]}, false); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		}
		if _, err := c.Feed(nil, true); err != nil {
			t.Fatal(err)
		}
		if len(actual) != 2 || actual[1].Role != role || c.Status() != 0 {
			t.Fatal(actual)
		}
	}
	check("esc|%61", 3)
	if !actual[1].Derived.ContainsByte('a') {
		t.Fatal("missing projection")
	}
	saved := actual[1]
	check("raw|%61", 2)
	if actual[1].Derived.Bytes != 0 {
		t.Fatal("projection crossed records")
	}
	check("esc|%61", 3)
	if !reflect.DeepEqual(saved, actual[1]) {
		t.Fatal("state not reset")
	}
}

func TestMachineRejectsAmbiguousPrograms(t *testing.T) {
	for _, rules := range [][]Edge{
		{On("xy", ""), On("x", ""), Otherwise("")},
		{On("x", "missing"), Otherwise("")},
		{Otherwise("", Jump("missing"))},
		{Otherwise("", Take(0))},
		{Otherwise("", Take(1), Take(2))},
		{Otherwise("", Digit(17))},
		{Otherwise(""), AtEnd(Take(1))},
		{Otherwise("", Mark(1).If(2).Unless(2))},
		{On("x", "")},
	} {
		if _, err := CompileMachine(MachineSpec{Start: "a", States: States{"a": rules}}); err == nil {
			t.Fatal("invalid program accepted", rules)
		}
	}
}
