package ragel

import (
	"reflect"
	"testing"
)

func TestListReferenceStableAcrossCutsAndBudget(t *testing.T) {
	list := contractList(t, contractListSchema())
	machine := MustCompileMachine(MachineSpec{Start: "k", States: States{
		"k": {On("@", "v", Link(1)), On("|", "k", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"v": {On("|", "k", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}})
	src := FlowSource{Kind: 1, Plan: machine, MaxNameBytes: 5, Bindings: []FlowPort{{Role: 1, Part: 1, Next: 2, List: list, ReferenceNames: true}, {Role: 2, Part: 2}}}
	schema := FlowSchema{Sources: []FlowSource{src}, Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2}}}
	p, err := CompileFlow(schema)
	if err != nil {
		t.Fatal(err)
	}
	var c FlowCursor
	input := []byte("aa@a|bb@b|aa@d|x@|xx@e|bb@f|aa@g|AA@h")
	var ref tailProofTrace
	for _, step := range []int{len(input), 1, 2, 4, 3, 5, len(input)} {
		var out tailProofTrace
		if err := c.Reset(p, 1, 7, &out); err != nil {
			t.Fatal(err)
		}
		for l := 0; l < len(input); {
			end := min(l+step, len(input))
			n, e := c.Feed(input[l:end], end == len(input))
			if n != end-l || e != nil {
				t.Fatal(n, e)
			}
			l = end
		}
		if len(out.ids) != 16 || len(out.items) != 8 {
			t.Fatal(len(out.ids), len(out.items))
		}
		keys := [8]uint8{}
		for i, v := range out.ids {
			if i%2 == 0 && v.ListKey != 0 {
				t.Fatal("premature reference")
			}
			if i%2 != 0 {
				keys[i/2] = v.ListKey
			}
		}
		if keys[0] == 0 || keys[1] == 0 || keys[3] == 0 || keys[0] == keys[1] || keys[0] != keys[2] || keys[1] != keys[5] || keys[0] != keys[6] ||
			keys[4] != 0 || keys[7] != 0 || !out.items[4].DuplicateUnknown || !out.items[7].DuplicateUnknown ||
			!out.items[2].Duplicate || out.items[0].Duplicate || out.items[1].Duplicate {
			t.Fatalf("bad references step %d: %v", step, keys)
		}
		if ref.ids != nil && !reflect.DeepEqual(ref, out) {
			t.Fatalf("differing committed facts, step %d", step)
		}
		ref = out
	}
	schema.Sources[0].Bindings[0].JoinMatched = true
	if _, err := CompileFlow(schema); err == nil {
		t.Fatal("reference cannot be attached to joined projection")
	}
}
