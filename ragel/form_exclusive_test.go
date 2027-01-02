package ragel

import "testing"

func TestFormExclusiveSpelling(t *testing.T) {
	_, program, opts, _ := newActionProbe(t, 256)
	p, err := CompileSchema(Schema{Surface: &SurfaceSpec{CheckUTF8: true}})
	if err != nil {
		t.Fatal(err)
	}
	components := FormComponents{Plan: p, Key: 41, Value: 42}
	action, err := CompileFlowActions(program, FlowActionSpec{MaxBytes: 256, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileFormOperand(FormOperandSpec{Actions: action, Role: 42, Kind: 1, Part: FlowContent})
	if err != nil {
		t.Fatal(err)
	}
	join, err := CompileFormJoin(FormJoinSpec{Grammar: components.Plan, Actions: action, Role: 31, Part: 3, Kind: 1, OnContains: true, OnExact: true})
	if err != nil {
		t.Fatal(err)
	}
	names, err := CompileNamePlan(NameSpec{Exact: []string{"meta"}, Contains: []string{"view"}})
	if err != nil {
		t.Fatal(err)
	}
	form, err := CompileFormPlan(FormSpec{Names: names})
	if err != nil {
		t.Fatal(err)
	}
	raw := "a=one&meta=two&b=three&view=&plain&preview=4&last=5"
	for _, split := range []int{1, 4, 10, len(raw)} {
		for _, exclusive := range []bool{true, false} {
			var r FormReader
			var a FormOperand
			var b FormJoin
			op := plan
			if exclusive {
				op = op.UnlessJoined()
			}
			if r.Reset(form, 51, components, nil) != nil || r.Join(join, &b) != nil || r.SubscribeOperand(op, &a, 6) != nil {
				t.Fatal("setup")
			}
			at, n := 0, 0
			for at < len(raw) {
				end := min(len(raw), at+split)
				src := []byte(raw[at:end])
				var e FormEvent
				used, ok, err := r.Next(src, end == len(raw), &e)
				if err != nil || used <= 0 {
					t.Fatal(err)
				}
				clear(src)
				at += used
				if !ok {
					continue
				}
				wantPair := n == 1 || n == 3 || n == 5
				wantValue := n < 6 && n != 4 && !(exclusive && wantPair)
				_, pair := b.Output()
				value, active := a.Output()
				if pair != wantPair || active != wantValue || active && value.Identity().Ordinal != n {
					t.Fatalf("row %d exclusive %t pair %t value %t", n, exclusive, pair, active)
				}
				n++
			}
			width := len("onethreetwo4")
			if exclusive {
				width = len("onethree")
			}
			if n != 7 || a.Stats().Shared != width {
				t.Fatalf("count=%d stats=%+v", n, a.Stats())
			}
		}
	}
}
