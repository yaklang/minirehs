package ragel

import "testing"

func TestMachineContinuation(t *testing.T) {
	spec := MachineSpec{Start: "top", MaxDepth: 2, States: States{
		"top":    {On("(", "child", Enter(1, "done", "failed")), Otherwise("failed", Report(Invalid))},
		"child":  {On("(", "", Enter(1, "child", "failed")), On(")", "", Flush(), Leave(1, "failed")), Otherwise("", Take(1))},
		"failed": {Otherwise(""), AtEnd()}, "done": {Otherwise("failed", Report(Invalid)), AtEnd()},
	}}
	p, err := CompileMachine(spec)
	if err != nil {
		t.Fatal(err)
	}
	var c MachineCursor
	for _, tc := range []struct {
		msg    string
		status GrammarStatus
	}{{"((x)y)", 0}, {"((x)", Partial}, {"(((x)))", Overflow}, {"(q)", 0}} {
		count := 0
		err = c.Reset(p, 123, func(f MachineField) {
			count++
			if f.Scope.Depth < 1 || f.Scope.ID == 0 || f.Scope.Depth == 2 && f.Scope.Parent == 0 {
				t.Error("lost scope")
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		n, err := c.Feed([]byte(tc.msg), true)
		if err != nil || n != len(tc.msg) || tc.status == 0 && (c.Status() != 0 || count < 1) || tc.status != 0 && c.Status()&tc.status == 0 {
			t.Fatalf("%s status=%d n=%d err=%v", tc.msg, c.Status(), n, err)
		}
	}
	spec.MaxDepth = 65
	if _, err = CompileMachine(spec); err == nil {
		t.Fatal("unbounded continuation accepted")
	}
}
