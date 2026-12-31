package ragel

import (
	"reflect"
	"testing"
)

func TestJoinedMemberProduction(t *testing.T) {
	schema := contractListSchema()
	schema.Fields.NameContains = []string{"solo"}
	list := contractList(t, schema)
	machine := MustCompileMachine(MachineSpec{Start: "key", States: States{
		"key": {On("@", "v", Link(1)), On("|", "key", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"v":   {On("|", "key", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}})
	spec := FlowSchema{Sources: []FlowSource{{Kind: 1, Plan: machine, Bindings: []FlowPort{{Role: 1, Part: 1, Next: 2, List: list, JoinMatched: true}, {Role: 2, Part: 2}}}}, Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2}}}
	p, err := CompileFlow(spec)
	if err != nil {
		t.Fatal(err)
	}
	var c FlowCursor
	input := []byte("a@1|solo@b@c|d@z|solo@")
	var ref tailProofTrace
	for _, stride := range []int{1, 2, 5, 32, 1} {
		var out tailProofTrace
		if err := c.Reset(p, 1, 11, &out); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(input); {
			e := min(i+stride, len(input))
			n, err := c.Feed(input[i:e], e == len(input))
			if err != nil || n != e-i {
				t.Fatal(i, n, err)
			}
			i = e
		}
		widths := []int{1, 1, 8, 1, 1, 5}
		if len(out.ids) != len(widths) || len(out.items) != 4 {
			t.Fatal(stride, len(out.ids), len(out.items))
		}
		for i, n := range widths {
			f := out.facts[i]
			if out.ids[i].Joined != (i == 2 || i == 5) || out.ids[i].Bare || f.Raw.Bytes != n || f.RawEnd-f.RawStart != n {
				t.Fatalf("stride=%d field=%d joined=%t bytes=%d", stride, i, out.ids[i].Joined, f.Raw.Bytes)
			}
		}
		if it := out.items[1]; it.Start != 15 || it.Equal != 19 || it.End != 23 || !it.NameMatch || !out.items[3].Duplicate {
			t.Fatal("identity or boundary")
		}
		if ref.ids != nil && !reflect.DeepEqual(ref, out) {
			t.Fatalf("segmentation %d", stride)
		}
		ref = out
	}
	spec.Sources[0].Bindings[0].List = nil
	if _, err = CompileFlow(spec); err == nil {
		t.Fatal("unbound selector")
	}
}

func TestFlowListAuxiliaryViews(t *testing.T) {
	spec := contractListSchema()
	var err error
	spec.ExtraForms, err = CompileASCIIClassifier([]string{"[a-z]+", "z+"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	spec.MaxExtraBytes = 4
	list := contractList(t, spec)
	machine := MustCompileMachine(MachineSpec{Start: "k", States: States{
		"k": {On("@", "v", Link(1)), On("|", "k", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"v": {On("|", "k", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}})
	plan, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Kind: 1, Plan: machine, Bindings: []FlowPort{{Role: 1, Part: 1, Next: 2, List: list}, {Role: 2, Part: 2}}}}, Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	in := []byte("a@zzzz|a@zzzzz|m@4|a@y|b@zz")
	var c FlowCursor
	for step := 1; step <= len(in); step++ {
		var d tailProofTrace
		if err := c.Reset(plan, 1, 10, &d); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(in); i += step {
			end := min(i+step, len(in))
			if n, e := c.Feed(in[i:end], end == len(in)); n != end-i || e != nil {
				t.Fatal(n, e)
			}
		}
		if len(d.items) != 5 {
			t.Fatalf("%d items", len(d.items))
		}
		for i, want := range []uint64{3, 0, 0, 1, 3} {
			e := d.items[i]
			if e.ExtraKnown != (i != 1) || e.ExtraForms != want {
				t.Fatalf("stride %d member %d known=%v forms=%d", step, i, e.ExtraKnown, e.ExtraForms)
			}
		}
	}
}
