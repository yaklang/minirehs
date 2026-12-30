package ragel

import "testing"

// Build the handoff from facts only. There is no prefix slice to feed.
func TestSelectionAdoptsMatchingView(t *testing.T) {
	p, err := CompileRuns(RunSpec{Trigger: 8, Keep: 4, MaxView: 256, MaxGaps: 10})
	if err != nil {
		t.Fatal(err)
	}
	plan := &actionSelectionPlan{ActionSelectionSpec: ActionSelectionSpec{Runs: p, Minimum: 8}, sample: &actionSamplePlan{ActionSampleSpec: ActionSampleSpec{MaxSource: 32, Toggle: '!', Run: 3}, first: 16}}
	for _, derived := range []bool{false, true} {
		var g GrammarStream
		f := flowField{stream: &g, selLast: 'z', selRun: 3}
		h := new(rollupState)
		h.histogram = true
		h.out.Width = 10
		h.wide['x'] = 6
		h.wide['z'] = 4
		f.raw.roll = h
		if derived {
			f.effective = &effectiveColumn{}
			g.field.Derived.View = PercentView
			f.raw.roll = new(rollupState)
			f.decoded.roll = h
		}
		src := f.actionSource()
		src.Bytes = 10
		src.Mask['x'/64] = 1<<('x'%64) | 1<<('z'%64)
		var v actionSelection
		v.reset(plan)
		if !v.adoptPrefix(&f, 10) || v.sampler.n != 10 || v.runs.start != 7 || v.runs.last != 'z' || v.runs.at != 10 || v.runs.counts['z'] != 1 || v.runs.counts['x'] != 6 {
			t.Fatalf("bad handoff derived=%v", derived)
		}
		v.runs.Feed([]byte("zzzzz"))
		closed := v.runs.Finish()
		if !closed.Matched || closed.Width != 15 || closed.ViewWidth != 11 || v.runs.counts['z'] != 9 || h.wide['z'] != 4 {
			t.Fatalf("bad continued run derived=%v", derived)
		}
		v.reset(plan)
		h.out.Width++
		if v.adoptPrefix(&f, 10) {
			t.Fatal("different histogram width")
		}
		h.out.Width--
		src.Mask['!'/64] |= 1 << ('!' % 64)
		if v.adoptPrefix(&f, 10) {
			t.Fatal("an unobserved sampler transition cannot be assumed absent")
		}
	}
}
