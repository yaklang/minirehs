package ragel

import (
	"bytes"
	"testing"
)

func TestActionGroupBounds(t *testing.T) {
	_, p, o, _ := newActionProbe(t, 1024)
	w := exampleWindow()
	runs, err := CompileRuns(RunSpec{Trigger: 6})
	if err != nil {
		t.Fatal(err)
	}
	spec := FlowActionSpec{Options: o, MaxBytes: 1024, Lookahead: 8, Runs: runs, Window: &w}
	for _, gap := range []string{"a", "abc"} {
		w.GroupGap = gap
		if _, err := CompileFlowActions(p, spec); err == nil {
			t.Fatalf("accepted delimiter of width %d", len(gap))
		}
	}
	var r flowActionReader
	for _, gap := range []string{"\n\n", "ab", ""} {
		w.GroupGap = gap
		a, err := CompileFlowActions(p, spec)
		if err != nil {
			t.Fatal(err)
		}
		for _, pad := range []int{0, 1, 63, 127, 62, 64, 65, 129} {
			r.reset(a)
			in := append(bytes.Repeat([]byte("z"), pad), []byte(gap+gap+"green"+gap+"leaf"+gap)...)
			for _, x := range in {
				r.put(x)
			}
			r.close(false, len(in))
			whole := FlowActions{&r}
			for _, q := range [][2]int{{-1, 0}, {len(in), len(in) + 1}, {1, 0}} {
				if _, _, ok := whole.GroupBounds(q[0], q[1]); ok {
					t.Fatal("invalid span accepted")
				}
			}
			before := whole.WindowWork()
			for start := 0; start <= len(in); start++ {
				for end := start; end <= len(in); end++ {
					lo, hi, ok := whole.GroupBounds(start, end)
					if gap == "" {
						if ok {
							t.Fatal("undeclared grouping")
						}
						continue
					}
					l := bytes.LastIndex(in[:start], []byte(gap))
					if l < 0 {
						l = 0
					} else {
						l += len(gap)
					}
					h := bytes.Index(in[end:], []byte(gap))
					if h < 0 {
						h = len(in)
					} else {
						h += end
					}
					if !ok || lo != l || hi != h {
						t.Fatalf("pad %d gap %q [%d,%d) mapped to %d..%d (%v), want %d..%d", pad, gap, start, end, lo, hi, ok, l, h)
					}
				}
			}
			if whole.WindowWork() != before {
				t.Fatal("boundary query constructed additional views")
			}
		}
	}
}
