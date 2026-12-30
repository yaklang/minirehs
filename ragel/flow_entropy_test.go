package ragel

import (
	"math"
	"testing"
)

type entropySink struct {
	calls int
	h     float64
	ok    bool
}

func (s *entropySink) CommitField(o FlowOutput) {
	x, _ := o.Actions()
	s.h, s.ok = x.HistogramEntropy()
	s.calls++
}

func TestFlowHistogramEntropy(t *testing.T) {
	_, p, opts, _ := newActionProbe(t, 4096)
	machine := MustCompileMachine(MachineSpec{Start: "a", States: States{"a": {Otherwise("", Take(1)), AtEnd(Emit(1))}}})
	var c FlowCursor
	for _, on := range []bool{true, false, true} {
		actions, err := CompileFlowActions(p, FlowActionSpec{Options: opts, MaxBytes: 4096, Lookahead: 8, HistogramEntropy: on})
		if err != nil {
			t.Fatal(err)
		}
		plan, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Plan: machine, Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}}, Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Actions: actions}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []int{1, 5, 99, regionLogLimit - 1, regionLogLimit, 3, 4096, 173, 4097, 9} {
			buf := make([]byte, n)
			var counts [256]int
			for i := range buf {
				buf[i] = byte(i*17 + i/7)
				counts[buf[i]]++
			}
			var sum float64
			for _, m := range counts {
				if m > 1 {
					sum += float64(m) * math.Log2(float64(m))
				}
			}
			want := max(0, math.Log2(float64(n))-sum/float64(n))
			for _, step := range []int{1, n} {
				var sink entropySink
				if err := c.Reset(plan, 0, 0, &sink); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < n; i += step {
					end := min(i+step, n)
					if _, err := c.Feed(buf[i:end], end == n); err != nil {
						t.Fatal(err)
					}
				}
				if sink.calls != 1 || sink.ok != (on && n < regionLogLimit) || sink.ok && math.Float64bits(sink.h) != math.Float64bits(want) || !sink.ok && sink.h != 0 {
					t.Fatalf("n=%d step=%d subscribed=%v got=%+v want=%v", n, step, on, sink, want)
				}
			}
		}
	}
}
