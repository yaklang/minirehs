package ragel

import "testing"

func TestFlowOutputCopyItemRetained(t *testing.T) {
	sentinel := ListEvent{ValueID: 9}
	dst := sentinel
	var f flowField
	out := FlowOutput{field: &f}
	if (FlowOutput{}).CopyItem(&dst) || out.CopyItem(&dst) || dst != sentinel {
		t.Fatal("empty fields must not write")
	}
	e := ListEvent{ValueID: 4, ValueIndexed: true, ListPair: ListPair{Start: 7, End: 23, Equal: 8}}
	f.item = &e
	want, ok := out.Item()
	if !ok || out.CopyItem(nil) || !out.CopyItem(&dst) || want != dst {
		t.Fatal("copy differs from the item")
	}
	e.ValueID = 10
	f.item = nil
	if out.CopyItem(&dst) || dst != want {
		t.Fatal("copy did not outlive callback")
	}
}
