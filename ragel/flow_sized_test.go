package ragel

import (
	"bytes"
	"math"
	"testing"
)

type sizedWitness struct {
	actionWitness
	spentRoles, spentWindows int
}

func (r *sizedWitness) CommitField(o FlowOutput) {
	r.actionWitness.CommitField(o)
	a, ok := o.Actions()
	if ok {
		r.spentRoles = cap(a.state.roles)
		r.spentWindows = len(a.state.windows)
	}
}

// A selected interval arrives with a final width. Its two half histograms
// and sampled windows must equal the incrementally grown column on both
// sides of the stride changes, including a split inside an escape.
func TestSizedColumnSubscriptions(t *testing.T) {
	const max = 4096
	stream, prog, opts, flag := newActionProbe(t, max)
	part, err := CompilePartitions(PartitionSpec{Short: 1024, Target: 1024, WideTarget: 2048, WideAfter: 2048, MaxParts: 32, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	a, err := CompileFlowActions(prog, FlowActionSpec{Partitions: part, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Options: opts, MaxBytes: max, Lookahead: 8})
	if err != nil {
		t.Fatal(err)
	}
	sized := columnTestPlan(t, a)
	var r [2]FlowCursor
	for _, n := range []int{1, 12, 15, 16, 23, 24, 47, 48, 49, 63, 64, 65, 127, 256, 511, 512, 513, 1024, 2053, 4096, 48, 7} {
		data := bytes.Repeat([]byte("green%20p+q LAVENDER 123/xyZ"), n/20+1)[:n]
		for _, step := range []int{1, 6, 65, n + 1} {
			var rows [2]sizedWitness
			for i, p := range [...]*FlowPlan{stream, sized} {
				rows[i].green = flag
				if err := r[i].Reset(p, 0, 0, &rows[i]); err != nil {
					t.Fatal(err)
				}
				for j := 0; j < n; j += step {
					chunk := bytes.Clone(data[j:min(j+step, n)])
					if k, e := r[i].Feed(chunk, j+step >= n); e != nil || k != len(chunk) {
						t.Fatal(k, e)
					}
					clear(chunk)
				}
				if rows[i].at != 1 || rows[i].status != 0 {
					t.Fatal(n, step, i, rows[i].at, rows[i].status)
				}
			}
			x, y := rows[0].statistic, rows[1].statistic
			if x.HeadRoles != y.HeadRoles || x.TailRoles != y.TailRoles || x.Trans != y.Trans || x.Freq != y.Freq || x.NormLen != y.NormLen || x.HasWinEntropy != y.HasWinEntropy ||
				math.Float64bits(x.MinWinEntropy) != math.Float64bits(y.MinWinEntropy) || math.Float64bits(x.MaxWinEntropy) != math.Float64bits(y.MaxWinEntropy) ||
				rows[0].raw != rows[1].raw || rows[0].decoded != rows[1].decoded {
				t.Fatalf("n=%d step=%d heads=%v tails=%v transition=%v frequency=%v windows=%v/%v vs %v/%v", n, step, x.HeadRoles == y.HeadRoles, x.TailRoles == y.TailRoles, x.Trans == y.Trans, x.Freq == y.Freq, x.MinWinEntropy, x.MaxWinEntropy, y.MinWinEntropy, y.MaxWinEntropy)
			}
			if rows[1].spentRoles != 0 || rows[1].spentWindows != 0 {
				t.Fatal("unnecessary speculative column buffers")
			}
		}
	}
}
