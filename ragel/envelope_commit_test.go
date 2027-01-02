package ragel

import (
	"bytes"
	"testing"
)

type envelopeCommitWitness struct {
	whole       bool
	seen, count int
	ok          bool
	got         PartitionEnvelope
}

func (s *envelopeCommitWitness) ObserveWholeActions() bool { return s.whole }
func (s *envelopeCommitWitness) CommitField(o FlowOutput) {
	a, ok := o.Actions()
	if !ok || a.Status() != 0 {
		return
	}
	s.seen++
	s.count = a.Partitions().Count()
	// Revoke the input before the first subscriber asks for an envelope.
	saved := a.state.raw
	a.state.raw = nil
	s.got, s.ok = a.Envelope()
	again, ok := a.Envelope()
	s.ok = s.ok && ok && s.got == again
	a.state.raw = saved
}

func TestPartitionCommittedParentEnvelope(t *testing.T) {
	_, prog, opt, _ := newActionProbe(t, 8192)
	var cur FlowCursor
	for _, plain := range []uint16{0, 1} {
		spec := PartitionSpec{Target: 32, WideTarget: 64, WideAfter: 128, MaxParts: 512, ParagraphMin: 8, MinRun: 2, Statement: ';', PlainStop: plain, Surface: SurfaceSpec{Syntax: true}}
		spec.Surface.Flags[';'] = 1
		cuts, err := CompilePartitions(spec)
		if err != nil {
			t.Fatal(err)
		}
		a, err := CompileFlowActions(prog, FlowActionSpec{Partitions: cuts, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32, Trim: " \t", Prefixes: []string{"a", "A\tb", "a\tbX", "ab", "X"}}, Options: opt, MaxBytes: 8192, Lookahead: 8})
		if err != nil {
			t.Fatal(err)
		}
		p := columnTestPlan(t, a)
		for _, n := range []int{129, 4096, 127, 128, 63, 4, 12, 1, 8181} {
			in := bytes.Repeat([]byte{'x'}, n)
			copy(in, "  A\tB")
			for i := 17; i < n-3; i += 19 {
				in[i] = ';'
			}
			if n > 7 {
				copy(in[n-3:], "Z\t ")
			}
			want := PartitionEnvelope{Width: n}
			if n == 4 {
				want.First = 'A'
				want.Last = 'A'
				want.Trimmed = 1
				want.Starts = 1
			}
			if n > 7 {
				want.First = 'A'
				want.Second = 'B'
				want.Last = 'Z'
				want.Trimmed = n - 4
				want.Starts = 7
			}
			for _, whole := range []bool{false, true} {
				for _, step := range []int{1, 31, n} {
					w := envelopeCommitWitness{whole: whole}
					if err := cur.Reset(p, 0, 5, &w); err != nil {
						t.Fatal(err)
					}
					for i := 0; i < n; i += step {
						hi := min(n, i+step)
						chunk := bytes.Clone(in[i:hi])
						if used, e := cur.Feed(chunk, hi == n); e != nil || used != len(chunk) {
							t.Fatalf("feed n=%d at=%d got=%d err=%v", n, i, used, e)
						}
						clear(chunk)
					}
					if w.seen != 1 || !w.ok || w.got != want || n > 128 && w.count < 2 {
						t.Fatalf("width=%d step=%d whole=%t plain=%d got=%+v want=%+v", n, step, whole, plain, w, want)
					}
				}
			}
		}
	}
}
