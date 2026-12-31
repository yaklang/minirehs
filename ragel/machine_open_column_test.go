package ragel

import (
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Compare identity spans against individual machine transitions. Exercise
// both kinds of action spelling, a late decoder fork, and continued runs
// straddling the compact width, selection, and hard budget boundaries.
func TestOpenTrackTransitions(t *testing.T) {
	_, prog, opts, green := newActionProbe(t, 512)
	parts, err := CompilePartitions(PartitionSpec{Short: 16, Target: 32, WideTarget: 64, WideAfter: 160, MaxParts: 256, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	runs, err := CompileRuns(RunSpec{Trigger: 150, Keep: 75, Exclude: "\n", MaxGaps: 512, MaxView: 4096})
	if err != nil {
		t.Fatal(err)
	}
	sample := &ActionSampleSpec{Windows: 2, Width: 256, Radius: 13, Separators: "\n;", Join: "\n", UTF8: true, Toggle: 96, Run: 3, Suspend: "\n+", Resume: "-\n", MaxSource: 4096}
	ap, err := CompileFlowActions(prog, FlowActionSpec{Options: opts, MaxBytes: 512, Lookahead: 8, Partitions: parts,
		Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32},
		Selection: &ActionSelectionSpec{Runs: runs, Minimum: 168, MaxPending: 4096, Sample: sample}})
	if err != nil {
		t.Fatal(err)
	}
	sentences := []string{
		"a.b7|G|green|tag(2)|",
		strings.Repeat("ABc9", 16) + "x%20%4ag" + strings.Repeat("ag7", 31) + "|",
		strings.Repeat("g", 75) + "|" + strings.Repeat("h", 76) + "|" + strings.Repeat("h", 149) + "|",
		strings.Repeat("a", 64) + strings.Repeat("e", 160) + " b|" + strings.Repeat("\n", 169) + "|",
		strings.Repeat("AZ4", 39) + "\x60\x60\x60\x60 " + strings.Repeat("b./.", 111) + "\x60\x60\x60\n\x00|",
		strings.Repeat("green_7(TAg)\t", 8) + "\xf0\x90\x80\x80" + strings.Repeat("xx==9 ", 5) + "|",
		strings.Repeat("s03ab", 15) + "D'G\\''\"x\" /*tag*/ 991.3e7==3)\n|",
		strings.Repeat("z", 64) + "\\u00e9%41+\xff%\n| a |",
		strings.Repeat("a1bCd", 30) + "a//tag\n" + strings.Repeat("A0b", 8) + "\\uD800|",
	}
	for _, n := range []int{63, 64, 65, 66, 75, 76, 127, 128, 167, 168, 169, 511, 512, 513} {
		sentences = append(sentences, strings.Repeat("TA.g4", n/5+1)[:n]+"|a|")
	}
	rnd := rand.New(rand.NewSource(185))
	letters := []byte("abcGDEFtag0412_+ .//(tag)\tA999.444'x' -=*/\\\xFF\x60\n\r")
	for i := 0; i < 24; i++ {
		b := make([]byte, 25+rnd.Intn(220))
		for j := range b {
			b[j] = letters[rnd.Intn(len(letters))]
		}
		sentences = append(sentences, string(b)+"|")
	}
	// A later code point can be a marker, a cut, or an escape. Open
	// numeric state must survive a split before every exponent and dot.
	for _, tail := range []string{"1234567890123456789012345.345e+13==1", "0x1f==42.0", "1.23e-42)", "tag(x)TA.g(9)", "```x```", "tag%67reen+", "._16.5", "123x", "x0001x0"} {
		sentences = append(sentences, strings.Repeat("aB5", 24)+" "+tail+"|")
	}
	pattern := strings.Repeat("aB0y5/'_7;\n./tag()x\x60", 27)
	for _, post := range []string{"", "tag(1)", "á", "%41+" + pattern, strings.Repeat("y", 75), strings.Repeat("y", 76), strings.Repeat("y", 150), strings.Repeat("\n", 160)} {
		sentences = append(sentences, pattern+"\x60\x60"+post+pattern+"|a|")
	}
	sentences = append(sentences, strings.Repeat("ab.4", 1100)+"|")
	for _, dec := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
		for _, budget := range []int{86, 4096} {
			g := makeFusedColumn(t, dec, budget, 64).program(1)
			m := MustCompileMachine(MachineSpec{Start: "a", States: States{"a": {On("|", "", Emit(1)), Otherwise("", Take(1)), AtEnd(Flush())}}, Programs: []FieldProgram{{Role: 1, Plan: g}}})
			p, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Plan: m, Bindings: []FlowPort{{Role: 1, Part: 1}}}}, Bindings: []FlowBinding{{Part: 1, Role: 1, Actions: ap, Effective: budget > 100}}})
			if err != nil {
				t.Fatal(err)
			}
			ref := unspecializedFlowPlan(p)
			plan := p.sources[0].plan
			e := &plan.edges[plan.rows[plan.start].table['a']]
			if e.span == nil || e.span.product == nil || e.span.word != p.fields[1].word || e.probe == nil {
				t.Fatal("missing product entry")
			}
			var a, b FlowCursor
			if budget == 4096 {
				var sink countFlow
				prefix := []byte(strings.Repeat("aB9", 25) + "=496.24 ``")
				suffix := []byte("`" + strings.Repeat("ag4", 18) + "|")
				if n := testing.AllocsPerRun(16, func() {
					sink.count = 0
					if a.Reset(p, 0, 27, &sink) != nil {
						t.Fatal("reset")
					}
					if n, err := a.Feed(prefix, false); err != nil || n != len(prefix) {
						t.Fatal("first feed", n, err)
					}
					x := &a.projection.field
					if x.selActive || x.selRun != 2 || x.selLast != 96 || len(x.actions.raw) != len(prefix) || !x.raw.roll.histogram || len(x.selMarks) != 0 {
						t.Fatal("uncommitted action tail", x.selActive, x.selRun, len(x.actions.raw))
					}
					if n, err := a.Feed(suffix[:1], false); err != nil || n != 1 || len(x.selMarks) != 1 || x.selMarks[0] != len(prefix)-2 {
						t.Fatal("split marker did not commit exactly once", n, err, len(x.selMarks))
					}
					if n, err := a.Feed(suffix[1:], true); err != nil || n != len(suffix)-1 || sink.count != 1 {
						t.Fatal("last feed", n, err)
					}
				}); n != 0 {
					t.Fatalf("product allocations per field %v", n)
				}
			}
			run := func(c *FlowCursor, plan *FlowPlan, data []byte, cut int) probeColumnWitness {
				t.Helper()
				capture := probeColumnWitness{flag: green}
				if err := c.Reset(plan, 0, 27, &capture); err != nil {
					t.Fatal(err)
				}
				for i, part := range [][]byte{data[:cut], data[cut:]} {
					if n, e := c.Feed(part, i == 1); n != len(part) || e != nil {
						t.Fatal(n, e)
					}
				}
				return capture
			}
			for row, txt := range sentences {
				data := []byte(txt)
				want := run(&b, ref, data, len(data))
				for _, cut := range []int{0, 1, 2, 63, 64, 65, 66, 75, 76, 78, 80, 84, 85, 86, 87, 89, 127, 167, 168, 243, 244, 319, 353, 539, 540, 541, 542, 617, len(data) / 2, len(data) - 1, len(data)} {
					if cut > len(data) {
						continue
					}
					got := run(&a, p, data, cut)
					if a.Stats() != b.Stats() || a.Work() != b.Work() || a.Status() != b.Status() || !reflect.DeepEqual(got, want) {
						t.Fatalf("view=%d budget=%d row=%d cut=%d work=%t stats=%t facts=%t actions=%t selection=%t", dec, budget, row, cut, a.Work() == b.Work(), a.Stats() == b.Stats(), reflect.DeepEqual(got.capture, want.capture), reflect.DeepEqual(got.actions, want.actions), reflect.DeepEqual(got.selection, want.selection))
					}
				}
			}
		}
	}
}

// The product uses a quotient of the trigram language, but cannot
// quotient away different lexical outputs or defer the first word hit.
// Enter it at every boundary and also keep a continuous trajectory.
func TestOpenTrackProduct(t *testing.T) {
	g := makeFusedColumn(t, 0, 4096, 64).program(1)
	j, w := g.lex.combined, g.terminal.word
	p := compileSpanProduct(j, w)
	if p == nil {
		t.Fatal("product missing")
	}
	var ac uint16
	prev, base := 0, 0
	off := p.start(0, 0, w.stride)
	for i := 0; i < 256; i++ {
		for k := 0; k < 256; k++ {
			for _, b := range [6]byte{byte(i), byte(k), 't', 'a', 'g', '('} {
				f := w.fast[b]
				tr := j.next[int(ac)+int(j.alpha[b])]
				ac = tr & 32767
				want := w.out[base+int(f.code)]
				if f.code == 0 {
					prev, base = 0, 0
				} else {
					base, prev = prev+int(f.s1), int(f.s2)
				}
				q := p.steps[int(off)+int(p.alphabet[b])]
				off = uint16(q)
				if p.restore(off) != ac || off != p.start(ac, base, w.stride) || byte(q>>16) != want || (q >= 1<<31) != (tr >= 1<<15) {
					t.Fatalf("pair %d,%d symbol %d: AC or word residual disagrees", i, k, b)
				}
			}
		}
	}
}

// After a selector is live, a physical symbol can simultaneously supply
// the rollup and run histogram, a sampling edge and a lexical event.
// Check the continuation state before and after a run crosses a block.
func TestOpenTrackLiveSelection(t *testing.T) {
	_, prog, opts, green := newActionProbe(t, 2048)
	parts, err := CompilePartitions(PartitionSpec{Short: 16, Target: 32, WideTarget: 64, WideAfter: 160, MaxParts: 256, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	runs, err := CompileRuns(RunSpec{Trigger: 150, Keep: 75, Exclude: "\n", MaxGaps: 512, MaxView: 8192})
	if err != nil {
		t.Fatal(err)
	}
	sample := &ActionSampleSpec{Windows: 2, Width: 1024, Radius: 17, Separators: "; \n", Join: "\n", Toggle: 96, Run: 3, UTF8: true, Suspend: "+", Resume: "-", MaxSource: 8192}
	ap, err := CompileFlowActions(prog, FlowActionSpec{Options: opts, MaxBytes: 2048, Lookahead: 8, Partitions: parts, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Selection: &ActionSelectionSpec{Runs: runs, Minimum: 168, MaxPending: 4096, Sample: sample}})
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range []Projection{0, ProjectPercent, ProjectJSON} {
		g := makeFusedColumn(t, view, 8192, 64).program(1)
		m := MustCompileMachine(MachineSpec{Start: "a", States: States{"a": {On("|", "", Emit(1)), Otherwise("", Take(1)), AtEnd(Flush())}}, Programs: []FieldProgram{{Role: 1, Plan: g}}})
		p, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Plan: m, Bindings: []FlowPort{{Role: 1, Part: 1}}}}, Bindings: []FlowBinding{{Part: 1, Role: 1, Actions: ap, Effective: true}}})
		if err != nil {
			t.Fatal(err)
		}
		ref := unspecializedFlowPlan(p)
		var a, b FlowCursor
		var sink countFlow
		warm := []byte(strings.Repeat("ag70.Q;5", 310) + "|")
		if n := testing.AllocsPerRun(16, func() {
			sink.count = 0
			if err := a.Reset(p, 0, 17, &sink); err != nil {
				t.Fatal(err)
			}
			if n, e := a.Feed(warm[:216], false); e != nil || n != 216 {
				t.Fatal(n, e)
			}
			if n, e := a.Feed(warm[216:], true); e != nil || n != len(warm)-216 || sink.count != 1 {
				t.Fatal(n, e)
			}
		}); n != 0 {
			t.Fatalf("view=%d live allocations %v", view, n)
		}
		// Start the independent comparison with equivalent cursor histories.
		a = FlowCursor{}
		for _, withControl := range []bool{false, true} {
			for _, reps := range []int{0, 75, 76, 149, 150, 175} {
				ca, cb := probeColumnWitness{flag: green}, probeColumnWitness{flag: green}
				if a.Reset(p, 0, 17, &ca) != nil || b.Reset(ref, 0, 17, &cb) != nil {
					t.Fatal("reset")
				}
				chunks := []string{strings.Repeat("AbYZ01", 36), strings.Repeat("agT870.; ", 87) + "AB", strings.Repeat("R/48;5", 21) + "\x60\x60", "\x60" + strings.Repeat("98abc;\n", 31) + strings.Repeat("G", min(reps, 75)), strings.Repeat("G", max(0, reps-75)) + strings.Repeat("Q9ZZ\n", 40), "tag(x) %41 + z \\u0043|"}
				// Exercise valid JSON first, then malformed control characters
				// on the same cursor. Malformed controls must not change how
				// much of the physical input has been committed.
				if !withControl {
					for i := range chunks {
						chunks[i] = strings.ReplaceAll(chunks[i], "\n", ";")
					}
				}
				for k, raw := range chunks {
					end := k == len(chunks)-1
					data := []byte(raw)
					for _, c := range []*FlowCursor{&a, &b} {
						if n, e := c.Feed(data, end); n != len(data) || e != nil {
							t.Fatal(n, e)
						}
					}
					if end {
						break
					}
					x, y := a.projection.field.selection, b.projection.field.selection
					if x == nil || y == nil || !a.projection.field.selActive || !b.projection.field.selActive || x.runs.at != y.runs.at || x.runs.start != y.runs.start || x.runs.last != y.runs.last ||
						x.runs.counts != y.runs.counts || !slices.Equal(x.runs.gaps, y.runs.gaps) || !slices.Equal(x.pending, y.pending) ||
						x.sampler.run != y.sampler.run || x.sampler.n != y.sampler.n || !slices.Equal(x.sampler.markers, y.sampler.markers) || !slices.Equal(x.sampler.edges, y.sampler.edges) || !slices.Equal(x.sampler.suffix, y.sampler.suffix) ||
						!slices.Equal(a.projection.field.actions.raw, b.projection.field.actions.raw) {
						t.Fatalf("view=%d controls=%v run=%d chunk=%d state", view, withControl, reps, k)
					}
				}
				if a.Work() != b.Work() || a.Status() != b.Status() || a.Stats() != b.Stats() || !reflect.DeepEqual(ca, cb) {
					t.Fatalf("view=%d controls=%v run=%d output", view, withControl, reps)
				}
			}
		}
	}
}
