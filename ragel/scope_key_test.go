package ragel

import "testing"

type scopedKeySeen struct {
	want  []int
	calls int
	raw   []byte
	base  int
	t     *testing.T
}

func (d *scopedKeySeen) CommitField(o FlowOutput) {
	id := o.Identity()
	i := d.calls
	d.calls++
	if i >= len(d.want) || id.Parent != d.want[i] {
		d.t.Fatalf("field %d unexpected parent %d", i, id.Parent)
	}
	l, r, ok := o.ScopedKey()
	if ok != (i != id.Parent) {
		d.t.Fatalf("field %d unexpected link state", i)
	}
	if !ok {
		return
	}
	if l < d.base || r < l || r > d.base+len(d.raw) {
		d.t.Fatalf("field %d invalid span", i)
	}
	want := "blue"
	if id.Parent == 2 {
		want = "x"
	}
	if string(d.raw[l-d.base:r-d.base]) != want {
		d.t.Fatalf("field %d selected a sibling", i)
	}
}

func TestScopedKeyShadowing(t *testing.T) {
	root := MustCompileMachine(MachineSpec{Start: "list", States: States{
		"list":   {On("[", "", Enter(1, "list", "broken")), On("]", "", Leave(1, "list")), On("@", "name"), On(",", ""), Otherwise("value", Take(2)), AtEnd()},
		"name":   {On(":", "list", Emit(1)), Otherwise("", Take(1))},
		"value":  {On(",", "list", Emit(2)), On("]", "", Emit(2), Leave(1, "list")), Otherwise("", Take(2)), AtEnd(Emit(2))},
		"broken": {Otherwise(""), AtEnd()},
	}})
	spec := FlowSchema{Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2}}, Sources: []FlowSource{{Plan: root, Bindings: []FlowPort{{Role: 1, Part: 1, ScopedBy: 1}, {Role: 2, Part: 2, ScopedBy: 1}}}}}
	plan, err := CompileFlow(spec)
	if err != nil {
		t.Fatal(err)
	}
	var c FlowCursor
	d := scopedKeySeen{t: t, base: 17, raw: []byte("[@blue:one,[@x:two],three,[four]],five"), want: []int{0, 0, 2, 2, 0, 0, 6}}
	for cut := range d.raw {
		d.calls = 0
		if err = c.Reset(plan, 0, d.base, &d); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Feed(d.raw[:cut], false); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Feed(d.raw[cut:], true); err != nil || d.calls != len(d.want) {
			t.Fatalf("split %d fields %d err %v", cut, d.calls, err)
		}
	}
	spec.Sources[0].Bindings[1].ScopedBy = 3
	if _, err = CompileFlow(spec); err == nil {
		t.Fatal("missing key producer accepted")
	}
}
