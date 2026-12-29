package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

type selectionObservation struct {
	input     []byte
	at        int
	status    GrammarStatus
	spelling  ActionSpelling
	origins   []int
	preWidth  int
	badOrigin bool
}

func (w *selectionObservation) CommitField(o FlowOutput) {
	a, ok := o.Actions()
	if !ok {
		return
	}
	w.at++
	w.status = a.Status()
	w.spelling = o.ActionSpelling()
	w.preWidth, ok = o.SpellingWidth()
	w.badOrigin = !ok
	w.origins = w.origins[:0]
	for offset := -1; offset <= w.spelling.Width+1; offset++ {
		at, valid := o.ActionSourceOffset(offset)
		if offset < 0 || offset > w.spelling.Width {
			w.badOrigin = w.badOrigin || valid
			continue
		}
		if !valid || at < 0 || at > w.spelling.SourceWidth || offset > 0 && w.origins[offset-1] > at {
			w.badOrigin = true
		}
		w.origins = append(w.origins, at)
	}
	// White-box check inside the SDK only. A subscriber cannot read this.
	w.input = append(w.input[:0], a.state.raw...)
}
func TestActionSelectionMembership(t *testing.T) {
	_, p, opts, _ := newActionProbe(t, 256)
	part, err := CompilePartitions(PartitionSpec{Short: 16, Target: 32, WideTarget: 64, WideAfter: 160, MaxParts: 256, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	runs, err := CompileRuns(RunSpec{Trigger: 11, Keep: 4, Exclude: "\n", MaxGaps: 512, MaxView: 4096})
	if err != nil {
		t.Fatal(err)
	}
	sample := &ActionSampleSpec{Windows: 4, Width: 64, Radius: 0, MaxSource: 4096, Join: "|"}
	spec := FlowActionSpec{Partitions: part, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Selection: &ActionSelectionSpec{Runs: runs, Minimum: 17, MaxPending: 4096, Sample: sample}, MaxBytes: 256, Lookahead: 8, Options: opts}
	actions, err := CompileFlowActions(p, spec)
	if err != nil {
		t.Fatal(err)
	}
	sample.Width = 0 // no mutable declarations may survive compilation
	source := MustCompileMachine(MachineSpec{Start: "x", States: States{"x": {Otherwise("", Take(1)), AtEnd(Emit(1))}}})
	plan, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Plan: source, Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}}, Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Actions: actions}}})
	if err != nil {
		t.Fatal(err)
	}
	var r FlowCursor
	rng := rand.New(rand.NewSource(721))
	for trial := 0; trial < 180; trial++ {
		var src []byte
		for j := 0; j <= trial%53; j++ {
			x := rng.Intn(11) + 1
			if trial%2 == 0 {
				x = min(x, 8)
			}
			src = append(src, bytes.Repeat([]byte{byte('A' + j%24)}, x)...)
		}
		if trial%5 == 0 {
			src = append(src, bytes.Repeat([]byte{'\n'}, 268)...)
		}
		var c RunCursor
		c.Reset(runs)
		c.Feed(src)
		run := c.Finish()
		want := src
		if len(src) >= 17 {
			want = run.View(src)
		}
		width := len(want)
		reduced := len(want) != len(src)
		sampled := len(want) > 256
		if sampled {
			var v []byte
			for k := 0; k < 4; k++ {
				at := k * (len(want) - 64) / 3
				if k > 0 {
					v = append(v, '|')
				}
				v = append(v, want[at:at+64]...)
			}
			want = v
		}
		for _, step := range []int{1, 7, len(src)} {
			var got selectionObservation
			if err := r.Reset(plan, 0, 13, &got); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < len(src); i += step {
				chunk := bytes.Clone(src[i:min(i+step, len(src))])
				if n, e := r.Feed(chunk, false); n != len(chunk) || e != nil {
					t.Fatal(n, e)
				}
				clear(chunk)
			}
			if _, e := r.Feed(nil, true); e != nil {
				t.Fatal(e)
			}
			if got.badOrigin || got.preWidth != width {
				t.Fatalf("trial %d origin invalid or width %d instead of %d", trial, got.preWidth, width)
			}
			for offset, gotAt := range got.origins {
				expected := offset
				if sampled {
					window := offset / 65
					expected = window*(width-64)/3 + offset%65
				}
				if reduced {
					expected = run.SourceOffset(expected)
				}
				if gotAt != expected {
					t.Fatalf("trial %d step %d relative %d mapped to %d, want %d", trial, step, offset, gotAt, expected)
				}
			}
			if got.at != 1 || got.status != 0 || got.spelling.Width != len(want) || got.spelling.SourceWidth != len(src) || got.spelling.Reduced != reduced || got.spelling.Sampled != sampled || !bytes.Equal(got.input, want) {
				t.Fatalf("case %d step %d source=%d spelling=%+v got=%d want=%d status=%v", trial, step, len(src), got.spelling, len(got.input), len(want), got.status)
			}
		}
	}
}
func TestDecodeLookaheadIsIndependentOfChunk(t *testing.T) {
	f, p, opts, green := newActionProbe(t, 4096)
	sc, e := p.NewScratch()
	if e != nil {
		t.Fatal(e)
	}
	defer sc.Close()
	var r FlowCursor
	for _, n := range []int{380, 385, 679, 1021, 1022, 1023} {
		raw := append([]byte("east /*"), bytes.Repeat([]byte("a"), n)...)
		raw = append(raw, []byte("*/ green ")...)
		raw = append(raw, bytes.Repeat([]byte(" "), 1100)...)
		if _, e := p.ScanStream(raw, 0, opts, sc); e != nil {
			t.Fatal(e)
		}
		for _, step := range []int{1, 17, 512, 4096} {
			got := actionWitness{green: green}
			if e := r.Reset(f, 0, 0, &got); e != nil {
				t.Fatal(e)
			}
			for at := 0; at < len(raw); at += step {
				end := min(len(raw), at+step)
				if _, e := r.Feed(raw[at:end], end == len(raw)); e != nil {
					t.Fatal(e)
				}
			}
			if got.at != 1 || got.status != 0 || got.statistic.CommentHits != sc.Stats.CommentHits || got.statistic.NormLen != sc.Stats.NormLen {
				t.Fatalf("n=%d step=%d hits=%d/%d length=%d/%d", n, step, got.statistic.CommentHits, sc.Stats.CommentHits, got.statistic.NormLen, sc.Stats.NormLen)
			}
		}
	}
}
