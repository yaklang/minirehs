package ragel

import (
	"bytes"
	"slices"
	"testing"
)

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

func TestSelectionPrefixAcrossMarksAndViews(t *testing.T) {
	g, actions := surfaceFixture(t, true, 197, 80, 384)
	spec := testRollupSpec(16)
	spec.WideEntropy = true
	dist, err := CompileRollup(spec)
	if err != nil {
		t.Fatal(err)
	}
	f := flowRoute{actions: actions, role: 1, rollup: dist, effective: true}
	var one, inc surfaceHarness
	for _, view := range []GrammarView{RawView, PercentView, FormView, JSONView} {
		grammar, err := g.WithView(view)
		if err != nil {
			t.Fatal(err)
		}
		for trial := 0; trial < 75; trial++ {
			f.rollup = dist
			if trial%2 == 0 {
				f.rollup = nil
			}
			src := surfaceSynthetic(2010+trial*2, trial&1 != 0)
			if trial%3 == 0 {
				copy(src[67:], bytes.Repeat([]byte{'z'}, 166))
			}
			if trial%3 == 1 {
				copy(src[132:], bytes.Repeat([]byte{'z'}, 166))
			}
			if trial%5 != 0 {
				copy(src[trial+3:], []byte("a\x60\x60\x60x"))
			}
			if trial%7 != 0 {
				copy(src[195:], []byte("\x60\x60\x60\x60X"))
			}
			if trial%2 == 0 {
				copy(src[100:], []byte("%60%60%60%20+\\n"))
			}
			for _, h := range []*surfaceHarness{&one, &inc} {
				h.stream.Reset(grammar, nil)
				h.stream.listeners = &h.field
				if err = h.stream.Begin(1, 19); err != nil {
					t.Fatal(err)
				}
				h.field.open(&h.stream, &f, FlowIdentity{})
				h.col.open(&h.field, 19)
				h.field.effective = &h.col
				if h == &one {
					h.field.activateSelection()
				}
				l := trial%11 + 1
				for off := 0; off < len(src); {
					count := min(l, len(src)-off)
					if err := h.stream.Feed(src[off : off+count]); err != nil {
						t.Fatal(err)
					}
					off += count
				}
				if !h.field.selActive || h.field.actions.status != 0 {
					t.Fatalf("handoff view=%d trial=%d status=%v", view, trial, h.field.actions.status)
				}
			}
			a, b := one.finish(), inc.finish()
			if a != b || one.field.actions.status != inc.field.actions.status || !bytes.Equal(one.field.actions.raw, inc.field.actions.raw) || !slices.Equal(one.field.selection.sampler.markers, inc.field.selection.sampler.markers) || one.field.selection.runs.counts != inc.field.selection.runs.counts {
				t.Fatalf("different view=%d trial=%d results=%+v / %+v", view, trial, a, b)
			}
		}
	}
}
