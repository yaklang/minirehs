package ragel

import (
	"bytes"
	"testing"
)

type sourceFoldRecorder struct {
	spans  []Partition
	state  GrammarStatus
	ended  int
	widths []int
}

func (s *sourceFoldRecorder) ColumnFold() ActionFold     { return s }
func (*sourceFoldRecorder) OpenColumn(ActionColumn) bool { return false }
func (*sourceFoldRecorder) EnterInterval(int, Partition) IntervalMode {
	panic("primary intervals not requested")
}
func (*sourceFoldRecorder) ObserveInterval(IntervalFacts) ActionDemand {
	panic("primary actions not requested")
}
func (*sourceFoldRecorder) CommitInterval(IntervalFacts) bool                   { panic("primary actions not requested") }
func (s *sourceFoldRecorder) CloseColumn(state GrammarStatus)                   { s.state |= state }
func (*sourceFoldRecorder) CommitField(FlowOutput)                              {}
func (*sourceFoldRecorder) BeginSourceIntervals(FlowOutput)                     {}
func (*sourceFoldRecorder) SourceIntervalContext(Partition) (ContextFlag, bool) { return 0, true }
func (s *sourceFoldRecorder) ObserveSourceInterval(part Partition, a FlowActions) {
	s.spans = append(s.spans, part)
	s.widths = append(s.widths, a.Statistics().BytesTotal)
	if a.Status() != 0 {
		s.state |= a.Status()
	}
}
func (s *sourceFoldRecorder) EndSourceIntervals(status GrammarStatus) { s.ended++; s.state |= status }

func TestSourceIntervals(t *testing.T) {
	_, prog, opts, _ := newActionProbe(t, 256)
	runs, err := CompileRuns(RunSpec{Trigger: 12, Keep: 3, MaxGaps: 128, MaxView: 4096})
	if err != nil {
		t.Fatal(err)
	}
	parts, err := CompilePartitions(PartitionSpec{Short: 12, Target: 32, WideTarget: 48, WideAfter: 64, MaxParts: 12, MinRun: 3, ParagraphMin: 16, Surface: SurfaceSpec{Syntax: true}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileFlowActions(prog, FlowActionSpec{Views: ShortPrefix, Options: opts, MaxBytes: 256, Lookahead: 8, Partitions: parts, Intervals: &PartitionActionsSpec{ShortLimit: 8, LongLimit: 16}, Selection: &ActionSelectionSpec{Runs: runs, Minimum: 128, MaxPending: 4096}})
	if err != nil {
		t.Fatal(err)
	}
	orig := columnTestPlan(t, p)
	q, err := p.WithSourceIntervals()
	if err != nil || p.selection.source != nil || p.parts.retainPrimary {
		t.Fatalf("plan mutation or error %v", err)
	}
	if _, err = q.WithContent(); err == nil {
		t.Fatal("conflicting source contracts")
	}
	if _, err = q.WithMinimumSource(); err == nil {
		t.Fatal("conflicting minimum contract")
	}
	plan := columnTestPlan(t, q)
	var cursor FlowCursor
	feed := func(plan *FlowPlan, input []byte, step int) (sourceFoldRecorder, FlowStats) {
		var dst sourceFoldRecorder

		if err := cursor.Reset(plan, 0, 0, &dst); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(input); i += step {
			part := bytes.Clone(input[i:min(len(input), i+step)])
			if n, e := cursor.Feed(part, false); e != nil || n != len(part) {
				t.Fatal(n, e)
			}
			clear(part)
		}
		if _, e := cursor.Feed(nil, true); e != nil {
			t.Fatal(e)
		}
		return dst, cursor.Stats()
	}
	data := bytes.Repeat([]byte("abcdefg"), 32)
	copy(data[160:], bytes.Repeat([]byte("z"), 60))
	for _, step := range []int{1, 2, 7, 31, 64, 257} {
		for _, tc := range []struct {
			plan    *FlowPlan
			n       int
			changed bool
		}{{orig, 224, false}, {plan, 224, true}, {plan, 124, false}, {plan, 178, true}} {
			dst, stats := feed(tc.plan, data[:tc.n], step)
			if !tc.changed {
				if dst.ended != 0 || stats.SourceStarts != 0 || stats.SourceBytes != 0 {
					t.Fatal("inactive source", tc.n, stats)
				}
				continue
			}
			count := (tc.n + 63) / 64
			if dst.ended != 1 || dst.state != 0 || len(dst.spans) != count || stats.SourceStarts != count || stats.SourceBytes != tc.n {
				t.Fatal(step, tc.n, dst.ended, dst.state, dst.spans, stats)
			}
			for i, p := range dst.spans {
				if p.Start != i*64 || p.End != min(tc.n, (i+1)*64) || dst.widths[i] != p.End-p.Start {
					t.Fatal("width", step, i, dst.spans, dst.widths)
				}
			}
		}
	}
	dst, stats := feed(plan, bytes.Repeat([]byte("z"), 850), 17)
	if dst.ended != 1 || dst.state&Overflow == 0 || stats.SourceStarts != 0 {
		t.Fatal("overflow", dst.ended, dst.state, stats)
	}
}
