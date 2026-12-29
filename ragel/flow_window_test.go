package ragel

import (
	"bytes"
	"testing"
)

func exampleWindow() FlowWindowSpec {
	return FlowWindowSpec{
		MinOutput: 3, MaxOutput: 64, DefaultBefore: 2, DefaultAfter: 3, LookBack: 6, LookAhead: 8,
		MaxSpan: 16, RepeatedSpan: 8, Keep: 9, BoundaryRun: 4,
		Stops: "\r\n", PairLead: ':', PairTail: " \"", RightQuote: '"', Escape: '\\', RightFollowers: ",}]",
		UTF8: true,
	}
}

func TestFlowWindowEdges(t *testing.T) {
	s := exampleWindow()
	for i, tc := range []struct {
		input            string
		from, to, lo, hi int
	}{
		{"ab: \"mint tea\",cup", 5, 9, 4, 13},
		{"aaaagreen leaves.\n", 4, 9, 4, 12},
		{"aaaaTea\rbreak", 4, 7, 4, 7},
		{"a123\nwater and tea", 6, 8, 5, 11},
		{"a123\nwater and tea", 5, 10, 5, 13},
		{"茶LIME绿", 3, 7, 0, 10},
		{"12\nabcdef\nAB\nCD\nEFghijklmn", 1, 18, 16, 21},
	} {
		p, err := compileWindowEdges(s)
		if err != nil {
			t.Fatal(err)
		}
		var r flowWindowIndex
		r.reset(p)
		run := 0
		var prior byte
		for j, b := range []byte(tc.input) {
			if j == 0 || prior != b {
				run = 0
			}
			run++
			r.put(b, run, run >= 6)
			prior = b
		}
		lo, hi := r.bounds(tc.from, tc.to)
		if lo != tc.lo || hi != tc.hi {
			t.Errorf("case %d %d..%d, expected %d..%d", i, lo, hi, tc.lo, tc.hi)
		}
	}
}

func TestFlowWindowOneCommit(t *testing.T) {
	_, p, o, flag := newActionProbe(t, 1024)
	w := exampleWindow()
	runs, _ := CompileRuns(RunSpec{Trigger: 6})
	a, err := CompileFlowActions(p, FlowActionSpec{Options: o, MaxBytes: 1024, Lookahead: 8, Runs: runs, Window: &w})
	if err != nil {
		t.Fatal(err)
	}
	var r flowActionReader
	for _, pad := range []int{63, 64, 65, 2, 128, 500, 7} {
		r.reset(a)
		in := append(bytes.Repeat([]byte{'='}, pad), []byte("\ngreen leaves\na")...)
		for _, x := range in {
			r.put(x)
		}
		r.close(false, len(in))
		whole := FlowActions{&r}
		ask := WindowRequest{Anchor: true, Start: pad + 1, End: pad + 6}
		part, ok := whole.resolveWindow(ask)
		if !ok || part.Status != 0 || part.Start != pad+1 || part.End != pad+13 || !part.Selected || part.Actions.Statistics().BytesTotal != 12 {
			t.Fatalf("window [%d,%d) status=%d", part.Start, part.End, part.Status)
		}
		flags := part.Actions.Results()
		if !flags.Flag(TrackRaw, flag) {
			t.Fatal("independent word missing")
		}
		if again, yes := whole.resolveWindow(ask); !yes || again != part || whole.WindowWork() != (WindowWork{Indexed: len(in), Selected: 12, Views: 1}) {
			t.Fatal("view recomputed", whole.WindowWork())
		}
		ask.End++
		if _, ok := whole.resolveWindow(ask); ok {
			t.Fatal("second view committed on same subscription")
		}
		if whole.Statistics().BytesTotal != len(in) {
			t.Fatal("whole view changed")
		}
	}
}
