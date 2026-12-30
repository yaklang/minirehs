package ragel

import (
	"bytes"
	"testing"
)

type runReport struct {
	hit, known, sized bool
	calls             int
}

func (s *runReport) CommitField(o FlowOutput) {
	a, ok := o.Actions()
	if !ok {
		return
	}
	s.calls++
	s.hit, s.known = a.Repetition()
	s.sized = a.state.sized
}
func TestClosedRunEvidence(t *testing.T) {
	_, prog, opt, _ := newActionProbe(t, 512)
	parts, err := CompilePartitions(PartitionSpec{Short: 205, Target: 216, WideTarget: 240, WideAfter: 220, MaxParts: 32, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	var c FlowCursor
	for _, morph := range []bool{true, false} {
		opt.CollectMorphology = morph
		for _, k := range []int{2, 5, 48} {
			rp, err := CompileRuns(RunSpec{Trigger: k, Exclude: "_"})
			if err != nil {
				t.Fatal(err)
			}
			a, err := CompileFlowActions(prog, FlowActionSpec{Options: opt, MaxBytes: 512, Lookahead: 8, Runs: rp, Partitions: parts, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}})
			if err != nil {
				t.Fatal(err)
			}
			p := columnTestPlan(t, a)
			for _, x := range []struct {
				b   []byte
				hit bool
			}{
				{bytes.Repeat([]byte("a"), k), true},
				{bytes.Repeat([]byte("a"), k-1), false},
				{bytes.Repeat([]byte("_"), k+3), false},
				{bytes.Repeat([]byte("aabb"), k+1), k == 2},
				{append([]byte("t%20X"), bytes.Repeat([]byte("b"), k)...), true},
				{[]byte("ab"), false},
			} {
				for _, step := range []int{1, 8, len(x.b)} {
					var dst runReport
					if err := c.Reset(p, 0, 0, &dst); err != nil {
						t.Fatal(err)
					}
					for i := 0; i < len(x.b); i += step {
						frag := bytes.Clone(x.b[i:min(i+step, len(x.b))])
						if n, err := c.Feed(frag, false); err != nil || n != len(frag) {
							t.Fatal(n, err)
						}
						clear(frag)
					}
					if _, err := c.Feed(nil, true); err != nil {
						t.Fatal(err)
					}
					if !dst.known || dst.calls != 1 || !dst.sized || dst.hit != x.hit {
						t.Fatalf("morph=%t k=%d width=%d step=%d want=%t got=%+v", morph, k, len(x.b), step, x.hit, dst)
					}
				}
			}
		}
	}
}
