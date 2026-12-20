package ragel

import (
	"strings"
	"testing"
)

func TestCaptureEndOrCall(t *testing.T) {
	b := NewBuilder()
	var r RegID
	for i := 0; i < MaxRegs; i++ {
		r = b.Reg("capture")
	}
	calls, prev, guard := b.Slot("calls"), b.Slot("prev"), b.Slot("guard")
	onRepeat := func(c *ActionCtx) {
		c.AddSlot(calls, 1)
		c.SetSlot(prev, c.Reg(r))
		c.SetReg(r, 0)
	}
	b.CaptureEndOrCall(r, b.GuardPrevInSet(BuildByteSetMask("a"), b.Lit("=>")), onRepeat)
	b.CaptureEndOrCall(r, b.Lit("x!"), onRepeat)
	// A second action may read the just-committed register through a guard.
	b.OnMatch(b.GuardOffsetBelowReg(r, 0, b.Lit("x!")), func(c *ActionCtx) { c.AddSlot(guard, 1) })
	// Two captures at one position must not both see an empty register.
	b.CaptureEndOrCall(r, b.Lit("zz"), onRepeat)
	b.CaptureEndOrCall(r, b.Lit("zz"), onRepeat)
	// Other effects on a decorated expression and general automata
	// continue through the ordinary callback path.
	b.CaptureEndOrCall(r, b.Count(guard, 2, b.Lit("box")), onRepeat)
	b.CaptureEndOrCall(r, b.Re("xy[0-9]", 0), onRepeat)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pad := strings.Repeat(".", 36)
	for _, q := range []*Program{p, p.PureGoView()} {
		sc, err := q.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			text                    string
			end, calls, prev, guard int32
		}{
			{"a=>", 3, 0, 0, 0},
			{"b=>", 0, 0, 0, 0},
			{"a=>a=>a=>", 9, 1, 3, 0},
			{"x!", 2, 0, 0, 1},
			{"a=>x!", 0, 1, 3, 0},
			{"zz", 0, 1, 2, 0},
			{"a=>zz", 5, 1, 3, 0},
			{"box", 3, 0, 0, 2},
			{"a=>box", 0, 1, 3, 2},
			{"xy1xy2", 0, 1, 3, 0},
			{"", 0, 0, 0, 0},
		} {
			if _, err := q.ScanStream([]byte(tc.text+pad), 0, StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, sc); err != nil {
				t.Fatal(err)
			}
			got := [4]int32{sc.Reg(r), sc.Slot(calls), sc.Slot(prev), sc.Slot(guard)}
			if want := [4]int32{tc.end, tc.calls, tc.prev, tc.guard}; got != want {
				t.Fatalf("%q got %v want %v", tc.text, got, want)
			}
		}
		sc.Close()
	}
}
