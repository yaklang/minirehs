package ragel

import "testing"

func TestFlowCursorCoreStatusVsStatusOnListLedgerOverflow(t *testing.T) {
	const (
		rKey Role = iota + 1
		rVal
	)
	const (
		pKey FlowPart = iota + 1
		pVal
	)
	listProg, err := CompileListSchema(ListSchema{
		Fields: ListSpec{
			Syntax: ListSyntax{
				Separator: ';', Assign: '=', Quote: '"', Trim: " \t",
				NameBytes: "abcdefghijklmnopqrstuvwxyz0123456789_-",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mp := MustCompileMachine(MachineSpec{
		Start: "key",
		States: States{
			"key": {
				On("=", "val", Link(rKey)),
				On(";", "key", Emit(rKey)),
				AtEnd(Emit(rKey)),
				Otherwise("", Take(rKey)),
			},
			"val": {
				On(";", "key", Emit(rVal)),
				AtEnd(Emit(rVal)),
				Otherwise("", Take(rVal)),
			},
		},
		MaxFields: 256,
	})
	fp, err := CompileFlow(FlowSchema{
		Sources: []FlowSource{{
			Kind: 0, Plan: mp, MaxNameBytes: 12,
			Bindings: []FlowPort{
				{Role: rKey, Next: rVal, Part: pKey, List: listProg},
				{Role: rVal, Part: pVal},
			},
		}},
		Bindings:  []FlowBinding{{Part: pKey, Role: rKey}, {Part: pVal, Role: rVal}},
		MaxFields: 256,
	})
	if err != nil {
		t.Fatal(err)
	}

	var cur FlowCursor
	var dupUnk int
	sink := flowSinkFunc(func(o FlowOutput) {
		if it, ok := o.Item(); ok && it.DuplicateUnknown {
			dupUnk++
		}
	})
	// Exceeds MaxNameBytes=12 without exceeding MaxFields=256.
	input := []byte("alpha1=1;beta22=2;gamma33=3")
	if err := cur.Reset(fp, 0, 0, sink); err != nil {
		t.Fatal(err)
	}
	if _, err := cur.Feed(input, true); err != nil {
		t.Fatal(err)
	}
	if dupUnk == 0 {
		t.Fatalf("expected DuplicateUnknown on ledger overflow")
	}
	if cur.Status()&Overflow == 0 {
		t.Fatalf("Status() must retain Overflow for ledger saturation, got %v", cur.Status())
	}
	if cur.CoreStatus()&Overflow != 0 {
		t.Fatalf("CoreStatus() must exclude ledger-only Overflow, got %v", cur.CoreStatus())
	}

	// Verify real field-limit overflow still surfaces on BOTH Status() and CoreStatus().
	fpTight, err := CompileFlow(FlowSchema{
		Sources: []FlowSource{{
			Kind: 0, Plan: mp, MaxNameBytes: 12,
			Bindings: []FlowPort{
				{Role: rKey, Next: rVal, Part: pKey, List: listProg},
				{Role: rVal, Part: pVal},
			},
		}},
		Bindings:  []FlowBinding{{Part: pKey, Role: rKey}, {Part: pVal, Role: rVal}},
		MaxFields: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cur.Reset(fpTight, 0, 0, sink); err != nil {
		t.Fatal(err)
	}
	if _, err := cur.Feed(input, true); err != nil {
		t.Fatal(err)
	}
	if cur.Status()&Overflow == 0 || cur.CoreStatus()&Overflow == 0 {
		t.Fatalf("real MaxFields overflow must surface on both Status(%v) and CoreStatus(%v)", cur.Status(), cur.CoreStatus())
	}
}
