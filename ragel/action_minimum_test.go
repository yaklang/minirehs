package ragel

import (
	"bytes"
	"testing"
)

type pairedWitness struct {
	main, other   StreamStats
	at            int
	both, invalid bool
}

func (z *pairedWitness) CommitField(o FlowOutput) {
	z.at++
	a, ok := o.Actions()
	if !ok || a.Status() != 0 {
		z.invalid = true
		return
	}
	z.main = a.Statistics()
	if b, yes := o.MinimumSource(); yes {
		z.both = true
		z.other = b.Statistics()
		// Both spellings have the same escape and plus in their
		// common prefix, before the run that forks the lane.
		if b.state.decode.hasHex != a.state.decode.hasHex || b.state.decode.plus != a.state.decode.plus {
			z.invalid = true
		}
		if b.Status() != 0 || a.Statistics().BytesTotal != z.main.BytesTotal {
			z.invalid = true
		}
	}
}

func columnTestPlan(t *testing.T, a *FlowActionPlan) *FlowPlan {
	t.Helper()
	src := MustCompileMachine(MachineSpec{Start: "x", States: States{"x": {Otherwise("", Take(1)), AtEnd(Emit(1))}}})
	p, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Plan: src, Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}}, Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Actions: a}}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestActionMinimumSubscription(t *testing.T) {
	_, prog, opts, _ := newActionProbe(t, 256)
	runs, e := CompileRuns(RunSpec{Trigger: 11, Keep: 4, Exclude: "\n", MaxGaps: 512, MaxView: 4096})
	if e != nil {
		t.Fatal(e)
	}
	// A single partition is eligible for two distinct spellings only
	// at the exact threshold. The cursor is deliberately reused.
	var cursor FlowCursor
	for _, limit := range []int{192, 48} {
		part, e := CompilePartitions(PartitionSpec{Short: limit, Target: limit, WideTarget: 256, WideAfter: 256, MaxParts: 32, MinRun: 3, ParagraphMin: 16})
		if e != nil {
			t.Fatal(e)
		}
		plan, e := CompileFlowActions(prog, FlowActionSpec{Partitions: part, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Selection: &ActionSelectionSpec{Runs: runs, Minimum: 128, MaxPending: 4096}, MaxBytes: 256, Lookahead: 8, Options: opts})
		if e != nil {
			t.Fatal(e)
		}
		paired, e := plan.WithMinimumSource()
		if e != nil {
			t.Fatal(e)
		}
		for _, a := range []*FlowActionPlan{paired, plan} {
			p := columnTestPlan(t, a)
			for _, width := range []int{128, 129, 128, 127, 128} {
				for _, offset := range []int{0, 74, -1} {
					input := bytes.Repeat([]byte("abcde"), 26)[:width]
					if offset > 0 {
						copy(input, "%30+a")
					}
					if offset >= 0 {
						copy(input[offset:], "zzzzzzzzzzzz")
					}
					first := width
					if width >= 128 && offset >= 0 {
						first -= 8
					}
					both := a == paired && width == 128 && first != width && limit > width
					for _, step := range []int{1, 11, 65, 129} {
						var sink pairedWitness
						if err := cursor.Reset(p, 0, 17, &sink); err != nil {
							t.Fatal(err)
						}
						for k := 0; k < width; k += step {
							data := bytes.Clone(input[k:min(k+step, width)])
							if used, e := cursor.Feed(data, false); e != nil || used != len(data) {
								t.Fatal(used, e)
							}
							clear(data)
						}
						if _, e := cursor.Feed(nil, true); e != nil {
							t.Fatal(e)
						}
						if sink.invalid || sink.at != 1 || sink.both != both {
							t.Fatalf("limit=%d width=%d offset=%d step=%d both=%t invalid=%t", limit, width, offset, step, sink.both, sink.invalid)
						}
						if limit > width {
							bytes, starts := first, 1
							if both {
								bytes += width
								starts++
							}
							st := cursor.Stats()
							if sink.main.BytesTotal != first || both && sink.other.BytesTotal != width || st.ActionStarts != starts || st.ActionBytes != bytes || st.ActionDropped != 0 {
								t.Fatalf("width %d first %d second %d starts %d bytes %d want %d", width, sink.main.BytesTotal, sink.other.BytesTotal, st.ActionStarts, st.ActionBytes, bytes)
							}
						}
					}
				}
			}
		}
	}
}

type widthWitness struct{ steps *int }

func (*widthWitness) Reset()                           {}
func (s *widthWitness) Step(_ *ActionCtx, _ byte) bool { *s.steps++; return true }
func (*widthWitness) OnEOF(*ActionCtx)                 {}
func TestActionWidthLimit(t *testing.T) {
	b := NewBuilder()
	steps := 0
	id := b.RegisterTrackState("measure", true, func() TrackState { return &widthWitness{&steps} })
	b.RuleFlag(b.Flag("hit"), b.Lit("green"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	spec := FlowActionSpec{Through: ActionLimit{Width: 96, Mask: 1 << id}, MaxBytes: 4096, Lookahead: 8, Options: StreamOptions{SkipLegacyMaterialize: true}}
	a, err := CompileFlowActions(prog, spec)
	if err != nil {
		t.Fatal(err)
	}
	p := columnTestPlan(t, a)
	var cursor FlowCursor
	for _, width := range []int{95, 96, 97, 4096, 96, 1, 99} {
		var s pairedWitness
		if e := cursor.Reset(p, 0, 0, &s); e != nil {
			t.Fatal(e)
		}
		steps = 0
		for i := 0; i < width; i++ {
			if _, e := cursor.Feed([]byte{'z'}, false); e != nil {
				t.Fatal(e)
			}
		}
		if _, e := cursor.Feed(nil, true); e != nil {
			t.Fatal(e)
		}
		want := width
		if width > 96 {
			want = 0
		}
		if steps != want || s.invalid || s.at != 1 || s.main.BytesTotal != width || cursor.Stats().ActionBytes != width {
			t.Fatalf("width %d steps %d want %d total %d", width, steps, want, s.main.BytesTotal)
		}
	}
	for _, d := range []ActionLimit{{Width: 0, Mask: 1 << id}, {Width: 1, Mask: 1 << (id + 1)}, {Width: 4097, Mask: 1 << id}} {
		spec.Through = d
		if _, e := CompileFlowActions(prog, spec); e == nil {
			t.Fatal("invalid condition accepted", d)
		}
	}
}

// Each declared prefix must agree with EOF on the corresponding view,
// including a fork that happens only after the virtual end of the prefix.
func TestSpanPrefixIndependentEOF(t *testing.T) {
	terms := languageWords(t)
	token, e := CompileASCIIClassifier([]string{"node", "nodez", "no"}, 32)
	if e != nil {
		t.Fatal(e)
	}
	values := &SpanValues{Prefix: 10, Classes: token, Max: 2, Views: 3, Widths: [64]uint8{4: 6}}
	span := &LanguageSpan{After: 1 << 4, Values: values}
	span.Stops[0] = 1<<' ' | 1<<'/'
	spec := LanguageSpec{Terms: terms, Span: span, Views: []LanguageView{{Percent: CompilePercentPlan(PercentOptions{AllowMalformed: true})}}}
	p, e := CompileLanguages(spec)
	if e != nil {
		t.Fatal(e)
	}
	values.Prefix = 0
	whole, e := CompileLanguages(spec)
	if e != nil {
		t.Fatal(e)
	}
	var a, b languageCursor
	run := func(r *languageCursor, plan *LanguagePlan, text string) FlowActions {
		r.reset(plan)
		st := &flowActionReader{plan: &FlowActionPlan{languages: plan}}
		st.lang[0] = r
		obs := FlowActions{state: st}
		for i := 0; i < len(text); i++ {
			r.push(text[i])
		}
		if _, _, ok := obs.PrefixSpanValue(0, 0, 0); ok {
			t.Fatal("uncommitted evidence")
		}
		r.finish()
		return obs
	}
	for _, z := range [][2]string{
		{"start:nod", "start:nod"}, {"start:node", "start:node"}, {"start:nodez", "start:nodez"},
		{"start:nodez%20start:no", "start:nodez start:no"},
		{"sta%72t:nodez%20start:no", "start:nodez start:no"},
		{"start:%6eode", "start:node"},
		{"start:no/ start:node", "start:no/ start:node"},
		{"___________start:node", "___________start:node"},
		{"", ""},
	} {
		obs := run(&a, p, z[0])
		for view, s := range z {
			for _, prefix := range []bool{true, false} {
				src := s
				if prefix {
					src = s[:min(10, len(s))]
				}
				ref := run(&b, whole, src)
				if _, _, ok := ref.PrefixSpanValue(0, 0, 0); ok {
					t.Fatal("inactive subscription")
				}
				for i := 0; i < 3; i++ {
					want, n, ok := ref.SpanValue(0, 0, i)
					lookup := obs.SpanValue
					if prefix {
						lookup = obs.PrefixSpanValue
					}
					got, m, yes := lookup(0, view, i)
					if !ok || !yes || n != m || want != got {
						t.Fatalf("view=%d input=%q prefix=%t item=%d n=%d/%d got=%v expected=%v", view, z[0], prefix, i, m, n, got, want)
					}
				}
			}
		}
	}
}
