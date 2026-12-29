package ragel

import (
	"bytes"
	"math/rand"
	"slices"
	"testing"
)

func TestFixedSampleExtent(t *testing.T) {
	_, prog, opts, _ := newActionProbe(t, 256)
	part, e := CompilePartitions(PartitionSpec{Short: 16, Target: 32, WideTarget: 64, WideAfter: 160, MaxParts: 256, MinRun: 3, ParagraphMin: 16})
	if e != nil {
		t.Fatal(e)
	}
	source := MustCompileMachine(MachineSpec{Start: "text", States: States{"text": {Otherwise("", Take(1)), AtEnd(Emit(1))}}})
	plan := func(limit int) *FlowPlan {
		runs, err := CompileRuns(RunSpec{Trigger: 99, Keep: 50, Exclude: "\n", MaxGaps: 4096, MaxView: limit})
		if err != nil {
			t.Fatal(err)
		}
		sample := &ActionSampleSpec{Windows: 4, Width: 64, Radius: 6, MaxSource: limit, Join: "|", Toggle: '~', Run: 3, Separators: ";\n", UTF8: true, Suspend: "-", Resume: "+"}
		selection := &ActionSelectionSpec{Runs: runs, Minimum: 17, MaxPending: limit, Sample: sample, SplitAtMinimum: true}
		a, err := CompileFlowActions(prog, FlowActionSpec{Partitions: part, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Selection: selection, MaxBytes: 256, Lookahead: 8, Options: opts})
		if err != nil {
			t.Fatal(err)
		}
		b, err := a.WithSplitAtMinimum(false)
		if err != nil || !a.selection.SplitAtMinimum || b.selection.SplitAtMinimum || a.prog != b.prog || a.parts != b.parts {
			t.Fatal("plan not safely specialized")
		}
		p, err := CompileFlow(FlowSchema{MaxFields: 1, Sources: []FlowSource{{Plan: source, Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}}, Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Actions: b}}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	all, small := plan(65536), plan(768)
	var r FlowCursor
	rng := rand.New(rand.NewSource(135))
	measure := func(p *FlowPlan, b []byte, extent, step int) selectionObservation {
		var out selectionObservation
		if err := r.Reset(p, 0, 21, &out); err != nil {
			t.Fatal(err)
		}
		if extent > 0 {
			if err := r.ExpectSingleField(extent); err != nil {
				t.Fatal(err)
			}
			if r.ExpectSingleField(extent) == nil {
				t.Fatal("accepted a second extent")
			}
		}
		for i := 0; i < len(b); i += step {
			k := min(len(b), i+step)
			if n, e := r.Feed(b[i:k], k == len(b)); n != k-i || e != nil {
				t.Fatalf("feed: n=%d err=%v", n, e)
			}
		}
		return out
	}
	for i := 0; i < 108; i++ {
		var b []byte
		for n := 1200 + rng.Intn(3500); len(b) < n; {
			words := []string{"a", ";", "  ", "\n", "123", "~~~", "~", "~~~", "_", "hello", "青", "σ", "🫐"}
			b = append(b, words[rng.Intn(len(words))]...)
		}
		if i%6 == 0 {
			b = append(append(bytes.Clone(b[:i]), bytes.Repeat([]byte{'Z'}, len(b))...), b[125:340]...)
		}
		want := measure(all, b, 0, len(b))
		got := measure(small, b, len(b), 1+rng.Intn(57))
		if got.at != 1 || want.at != 1 || got.status != 0 || want.status != 0 || got.spelling != want.spelling || !bytes.Equal(got.input, want.input) {
			t.Fatalf("trial %d, width %d: %d %v %+v vs %d %v %+v", i, len(b), len(got.input), got.status, got.spelling, len(want.input), want.status, want.spelling)
		}
		if got.badOrigin || want.badOrigin || got.preWidth != want.preWidth || !slices.Equal(got.origins, want.origins) {
			t.Fatalf("trial %d mismatched origins on fixed and open input", i)
		}
		if z := r.projection.field.selection.fixed; z == nil || cap(z.index.suffix) > 1024 {
			t.Fatalf("logical gaps retained")
		}
	}
	b := bytes.Repeat([]byte("blue"), 1000)
	for _, n := range []int{len(b) + 1, len(b) - 1} {
		if out := measure(small, b, n, 41); out.at != 0 || r.Status()&Invalid == 0 {
			t.Fatalf("width %d, invalid extent committed: %d / %v", n, out.at, r.Status())
		}
	}
	if out := measure(small, b, 0, 17); out.status&Overflow == 0 {
		t.Fatal("unsized budget bypassed")
	}
}

func TestFixedGramsAtEscapeBoundaries(t *testing.T) {
	specs := GramSampleSpec{Head: 38, Center: 11, Tail: 12, MaxSource: 10000, Percent: true, FoldASCII: true, Taps: []GramTap{{Positions: 3, Weight: 1}, {Positions: 5, Weight: .7}}}
	all, e := CompileGramSample(specs)
	if e != nil {
		t.Fatal(e)
	}
	specs.MaxSource = 128
	narrow, e := CompileGramSample(specs)
	if e != nil {
		t.Fatal(e)
	}
	var r gramReader
	for j := 0; j < 65; j++ {
		b := []byte("%41%63%66a_%64%65B")
		b = bytes.Repeat(b, 320)[:4600+j]
		observe := func(p *GramSamplePlan, extent int) GramSample {
			r.reset(p)
			r.expect(extent)
			for i, c := range b {
				r.push(c)
				if i >= 2 && b[i-2] == '%' {
					x, _ := escapeOctet(b[i-1:])
					r.encoded(byte(x))
				}
			}
			return r.sample(r.indexStatus)
		}
		want := observe(all, 0)
		got := observe(narrow, len(b))
		if got != want || r.result().Status&Overflow == 0 || len(r.units) > 3*(38+11)+12 {
			t.Fatalf("width %d: sample or budget", len(b))
		}
		if observe(narrow, len(b)+1).Status&Invalid == 0 {
			t.Fatal("invalid extent treated as complete")
		}
	}
}
