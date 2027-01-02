package ragel

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// The field consumer and the action consumer must agree with unbatched
// transitions, including input positions after a sampling or decoder fork.
type probeColumnWitness struct {
	capture   fullFlowCapture
	actions   []effectiveReceipt
	selection []selectionObservation
	flag      FlagID
}

func (w *probeColumnWitness) CommitField(o FlowOutput) {
	w.capture.CommitField(o)
	a := effectiveReceipt{actionWitness: actionWitness{green: w.flag}}
	a.CommitField(o)
	w.actions = append(w.actions, a)
	var s selectionObservation
	s.CommitField(o)
	w.selection = append(w.selection, s)
}

func TestProbeColumnActions(t *testing.T) {
	_, prog, opts, green := newActionProbe(t, 256)
	parts, err := CompilePartitions(PartitionSpec{Short: 16, Target: 32, WideTarget: 64, WideAfter: 160, MaxParts: 256, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	runs, err := CompileRuns(RunSpec{Trigger: 21, Keep: 10, Exclude: "\n", MaxGaps: 512, MaxView: 4096})
	if err != nil {
		t.Fatal(err)
	}
	exact, err := CompileExactWords([]string{"tag", "green", "blue", "a_B", "a/b(c)", "a b"})
	if err != nil {
		t.Fatal(err)
	}
	surface, _ := surfaceFixture(t, true, 48, 9, 64)
	spec := surface.surface.SurfaceSpec
	spec.Interior, spec.Minimum, spec.Markers = 2, 3, 4
	g := testGrammar(t, Schema{Words: grammarExample().Words, Surface: &spec})
	plain := MustCompileMachine(MachineSpec{Start: "a", States: States{
		"a": {On("|", "", Emit(1)), Otherwise("", Take(1)), AtEnd(Flush())},
	}, Programs: []FieldProgram{{Role: 1, Plan: g}}})
	if e := plain.edges[plain.rows[plain.start].table['a']]; e.probe == nil || e.probe.surface == nil {
		t.Fatal("missing surface entry")
	}
	samples := []string{
		"tag|TaG|green|GR33N|a_b|a b|a/b(c)|tag+tag|tag11|",
		"é/界|a\xffb|\x00 |\x00\x00\x00|\xcf|\t.| (a[b]) |//q\n{r}|",
		"q'x|q'y'z|r'f|r'\"(a)b'|/****/|tag/*aq*/tag |{[}|'x\\'y|",
		"g%72een|ta\\u0067|\u03bb%78|%7|a+b|blue|",
		strings.Repeat("TaG4_/", 12) + "|" + strings.Repeat("A0_b", 16) + "|" + strings.Repeat("x", 68) + "|",
		"green|" + strings.Repeat("Z9", 37) + strings.Repeat("y", 26) + "|tag|",
	}
	rng := rand.New(rand.NewSource(171))
	for i := 0; i < 14; i++ {
		b := make([]byte, 9+rng.Intn(122))
		for j := range b {
			b[j] = byte(rng.Intn(256))
		}
		samples = append(samples, string(b)+"|a|")
	}
	for _, m := range []*MachinePlan{plain, identifierMachine(t, ProjectPercent, 96, 16)} {
		for _, sel := range []*ActionSelectionSpec{nil, {Runs: runs, Minimum: 112, MaxPending: 4096}} {
			ap, err := CompileFlowActions(prog, FlowActionSpec{Options: opts, MaxBytes: 256, Lookahead: 8, Partitions: parts, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Selection: sel})
			if err != nil {
				t.Fatal(err)
			}
			binding := FlowBinding{Part: FlowContent, Role: 1, Actions: ap, Effective: true}
			if m == plain {
				binding.Exact = exact
			}
			compiled, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Plan: m, Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}}, Bindings: []FlowBinding{binding}})
			if err != nil {
				t.Fatal(err)
			}
			ref := unspecializedFlowPlan(compiled)
			var a, b FlowCursor
			run := func(c *FlowCursor, p *FlowPlan, src []byte, cut int) probeColumnWitness {
				w := probeColumnWitness{flag: green}
				if err := c.Reset(p, 0, 23, &w); err != nil {
					t.Fatal(err)
				}
				for _, part := range [][]byte{src[:cut], src[cut:]} {
					if n, err := c.Feed(part, false); n != len(part) || err != nil {
						t.Fatal(n, err)
					}
				}
				if _, err := c.Feed(nil, true); err != nil {
					t.Fatal(err)
				}
				return w
			}
			// Observer callbacks are intentionally disabled. These inputs
			// exercise the actual compiled entry, with the action sink open.
			warm := []byte("a_b|green|Tag|q\"x\"|tagX|A%32|")
			var sink countFlow
			if n := testing.AllocsPerRun(32, func() {
				sink.count = 0
				if err := a.Reset(compiled, 0, 23, &sink); err != nil {
					t.Fatal(err)
				}
				if n, err := a.Feed(warm[:8], false); err != nil || n != 8 {
					t.Fatal(n, err)
				}
				if n, err := a.Feed(warm[8:], true); err != nil || n != len(warm)-8 || sink.count != 6 {
					t.Fatal(n, err, sink.count)
				}
			}); n != 0 {
				t.Fatalf("plain=%t select=%t allocations=%v", m == plain, sel != nil, n)
			}
			for i, input := range samples {
				data := []byte(input)
				want := run(&b, ref, data, len(data))
				for _, cut := range []int{0, 1, len(data) / 2, len(data) - 1, min(31, len(data)), min(64, len(data)), len(data)} {
					got := run(&a, compiled, data, cut)
					if a.Work() != b.Work() || a.Status() != b.Status() || a.Stats() != b.Stats() || !reflect.DeepEqual(got, want) {
						t.Fatalf("plain=%t select=%t row=%d cut=%d cursor=%t stats=%t fields=%t actions=%t origins=%t", m == plain, sel != nil, i, cut, a.Work() == b.Work(), a.Stats() == b.Stats(), reflect.DeepEqual(got.capture, want.capture), reflect.DeepEqual(got.actions, want.actions), reflect.DeepEqual(got.selection, want.selection))
					}
				}
			}
		}
	}
}

// Key admission and value lookahead must preserve live assignments,
// exact matches before trailing padding, and duplicate-name evidence.
func TestProbeClosedAssignment(t *testing.T) {
	keys, err := CompileTextPlan(TextSpec{Words: []Word{
		{ID: 1, Match: WordContains, Text: strings.Repeat("a", 38), Class: 1},
		{ID: 2, Match: WordSuffix, Text: "end", Class: 2},
	}, Forms: contractForms(t, "[a-z]{1,68}", "z*", "(?i:end)")})
	if err != nil {
		t.Fatal(err)
	}
	schema := contractListSchema()
	schema.Fields.Syntax.NameBytes = strings.ReplaceAll(schema.Fields.Syntax.NameBytes, "_", "")
	list, err := CompileListNames(schema, keys)
	if err != nil {
		t.Fatal(err)
	}
	list, err = list.WithAdditionalNameForms(contractForms(t, "[AZ0-9]+", "[a-z]+_Q", "[a-z]+[0123]+"))
	if err != nil {
		t.Fatal(err)
	}
	dict, err := CompileExactWords([]string{"tag", "green", "Yes", "A b", "Green", "taG", "green key"})
	if err != nil {
		t.Fatal(err)
	}
	list, err = list.WithValueDictionary(dict)
	if err != nil {
		t.Fatal(err)
	}
	list = list.WithNameSketch("probe")
	g := identifierMachine(t, ProjectForm, 2048, 0).program(1)
	m := MustCompileMachine(MachineSpec{Start: "k", States: States{
		"k": {On("@", "v", Link(1)), On("|", "k", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"v": {On("|", "k", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}, Programs: []FieldProgram{{Role: 1, Plan: g}, {Role: 2, Plan: g}}})
	src := FlowSource{Kind: 1, Plan: m, Bindings: []FlowPort{{Role: 1, Part: 1, Next: 2, List: list}, {Role: 2, Part: 2}}, MaxNameBytes: 74}
	phrase, err := CompilePhrase(PhraseSpec{MaxBytes: 68, Separators: " \t", States: []PhraseState{{Name: "entry", Rules: []PhraseRule{{Pattern: "(?:green|tag)", Output: 1}}}}})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileFlow(FlowSchema{Sources: []FlowSource{src}, Bindings: []FlowBinding{{Part: 1, Role: 1}, {Part: 2, Role: 2, Phrase: phrase}}})
	if err != nil {
		t.Fatal(err)
	}
	plain := unspecializedFlowPlan(plan)
	mp := plan.sources[1].plan
	p := mp.edges[mp.rows[mp.start].table['A']].probe
	if p == nil || p.identifier == nil || !plan.sources[1].plainKey {
		t.Fatal("missing closed assignment column")
	}
	vp := mp.edges[mp.rows[mp.edges[mp.rows[mp.start].table['@']].next].table['x']].probe
	if vp == nil || vp.value == nil || plan.sources[1].linkedTail != list {
		t.Fatal("missing compiled value edge")
	}
	var c, d FlowCursor
	var sink countFlow
	data := []byte("alpha_7@green|tag@taG|tag@green   |A0@A b|x@az%30|")
	if n := testing.AllocsPerRun(32, func() {
		sink.count = 0
		if err := c.Reset(plan, 1, 17, &sink); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Feed(data, true); err != nil || n != len(data) || sink.count != 10 {
			t.Fatal(n, err, sink.count)
		}
	}); n != 0 {
		t.Fatalf("assigned column allocations=%v", n)
	}
	test := func(row int, str string, step int) {
		t.Helper()
		data := []byte(str)
		var a, b fullFlowCapture
		if d.Reset(plain, 1, 17, &b) != nil {
			t.Fatal("reset")
		}
		if n, err := d.Feed(data, true); n != len(data) || err != nil {
			t.Fatal(n, err)
		}
		for cut := 0; cut <= len(data); cut += step {
			a.fields = a.fields[:0]
			if c.Reset(plan, 1, 17, &a) != nil {
				t.Fatal("reset")
			}
			if n, err := c.Feed(data[:cut], false); n != cut || err != nil {
				t.Fatal(n, err)
			}
			if n, err := c.Feed(data[cut:], true); n != len(data)-cut || err != nil {
				t.Fatal(n, err)
			}
			if c.Work() != d.Work() || c.Stats() != d.Stats() || c.Status() != d.Status() || len(a.fields) != len(b.fields) {
				t.Fatalf("row=%d cut=%d cursor=%t stats=%t", row, cut, c.Work() == d.Work(), c.Stats() == d.Stats())
			}
			for i, x := range a.fields {
				if y := b.fields[i]; !reflect.DeepEqual(x, y) {
					t.Fatalf("row=%d cut=%d field=%d facts=%t item=%t terminal=%t forms=%t phrase=%t", row, cut, i, x.facts == y.facts, x.item == y.item, x.rawTerm == y.rawTerm, x.rawForms == y.rawForms, reflect.DeepEqual(x.rawPhrase, y.rawPhrase))
				}
			}
		}
	}
	for i, s := range []string{
		"key@green    |green@green key|tag@A b|z@green    z|x@   |",
		"e@\"a\" |q@taG  |q@tag+|f@green%20key|yes@a@x|k@g%72een|",
		"tag@green|tag@taG|a_end@tag|abc_Q@tag|A0@tag|A0@other|end@|z@z|",
		"aa@tag|" + strings.Repeat("a", 38) + "@x|" + strings.Repeat("a", 34) + "@x|aa@x|",
		"END@Tag|eNd@tag|E%4Ed@+|l@g%72een|bare|a1@a|_@a|z@a|X@3|X@tag",
		strings.Repeat("a", 61) + "end@green|x@green|" + strings.Repeat("a", 61) + "end@green|",
	} {
		test(i, s, 1)
	}
	rng := rand.New(rand.NewSource(892))
	const alpha = "AazZ_123_789etaGnd"
	for i := 0; i < 64; i++ {
		var b strings.Builder
		for n := 0; n < 7; n++ {
			for k := rng.Intn(25) + 1; k > 0; k-- {
				b.WriteByte(alpha[rng.Intn(len(alpha))])
			}
			b.WriteString("@green|")
		}
		test(i+4, b.String(), 19)
	}
}

// A direct surface starts at the opening edge with no length observation.
// Exercise all eight simultaneous count lanes at the batch carry boundary,
// then continue through a multibyte symbol, pending quote or word.
func TestProbeSurfaceDirect(t *testing.T) {
	g, _ := surfaceFixture(t, true, 48, 9, 64)
	spec := g.surface.SurfaceSpec
	spec.Interior, spec.Minimum, spec.Markers = 2, 3, 4
	spec.Totals['a'] = 255
	p := testGrammar(t, Schema{Words: grammarExample().Words, Surface: &spec})
	m := MustCompileMachine(MachineSpec{Start: "a", States: States{
		"a": {On("|", "", Emit(1)), Otherwise("", Take(1)), AtEnd(Flush())},
	}, Programs: []FieldProgram{{Role: 1, Plan: p}}})
	ref := *m
	ref.edges = append([]machineEdge(nil), m.edges...)
	for i := range ref.edges {
		ref.edges[i].probe = nil
	}
	var a, b MachineCursor
	for _, size := range []int{1, 31, 32, 63, 64, 65, 66, 127, 128, 129, 254, 255, 256, 257, 511} {
		for ix, tail := range []string{"", "/*co*/", "://ab\n", "'x\\'y'", "É界", " tag ", "green", "A\x00\xff\t"} {
			data := []byte(strings.Repeat("a", size) + tail + "|green|")
			var got, want []MachineField
			if err := b.Reset(&ref, 7, func(x MachineField) { want = append(want, x) }); err != nil {
				t.Fatal(err)
			}
			for i := range data {
				if n, err := b.Feed(data[i:i+1], i == len(data)-1); err != nil || n != 1 {
					t.Fatal(n, err)
				}
			}
			for _, cut := range []int{1, min(len(data), size+1), len(data)} {
				got = got[:0]
				if err := a.Reset(m, 7, func(x MachineField) { got = append(got, x) }); err != nil {
					t.Fatal(err)
				}
				edge := &m.edges[m.rows[m.start].table[data[0]]]
				if edge.probe == nil || edge.probe.surface == nil {
					t.Fatal("no direct surface")
				}
				k := a.tryProbeEntry(edge, data[:cut], data[0], false)
				if k != min(size+len(tail), 255, cut) || a.Offset() != k+7 {
					t.Fatalf("size=%d tail=%d cut=%d consumed=%d", size, ix, cut, k)
				}
				if n, err := a.Feed(data[k:], true); err != nil || n != len(data)-k {
					t.Fatal(n, err)
				}
				if !reflect.DeepEqual(got, want) || a.Status() != b.Status() || a.Stats() != b.Stats() {
					t.Fatalf("size=%d tail=%d cut=%d k=%d fields=%t stats=%t status=%t", size, ix, cut, k, reflect.DeepEqual(got, want), a.Stats() == b.Stats(), a.Status() == b.Status())
				}
			}
		}
	}
}

// A part's terminal fold can be declared by a later source. Earlier
// columns sharing the part must see the final set of subscriptions.
func TestProbeSharedPartBinding(t *testing.T) {
	g, _ := surfaceFixture(t, true, 48, 9, 64)
	spec := g.surface.SurfaceSpec
	h := testGrammar(t, Schema{Words: grammarExample().Words, Surface: &spec})
	a := MustCompileMachine(MachineSpec{Start: "a", States: States{
		"a": {On("|", "", Emit(1)), Otherwise("", Take(1)), AtEnd(Flush())},
	}, Programs: []FieldProgram{{Role: 1, Plan: h}}})
	b := identifierMachine(t, 0, 2048, 0)
	makeSource := func(kind FlowKind, plan *MachinePlan) FlowSource {
		return FlowSource{Kind: kind, Plan: plan, Bindings: []FlowPort{{Role: 1, Part: 1}}}
	}
	for _, sources := range [][]FlowSource{
		{makeSource(1, a), makeSource(2, b)}, {makeSource(2, b), makeSource(1, a)},
	} {
		p, err := CompileFlow(FlowSchema{Sources: sources, Bindings: []FlowBinding{{Role: 1, Part: 1}}})
		if err != nil {
			t.Fatal(err)
		}
		want := unspecializedFlowPlan(p)
		data := []byte("gReEn|a0_q|x-y|a b|9|A1B2|")
		run := func(plan *FlowPlan) fullFlowCapture {
			var c FlowCursor
			var w fullFlowCapture
			if err := c.Reset(plan, 1, 19, &w); err != nil {
				t.Fatal(err)
			}
			if n, err := c.Feed(data, true); err != nil || n != len(data) {
				t.Fatal(n, err)
			}
			return w
		}
		x, y := run(p), run(want)
		if len(x.fields) != len(y.fields) || len(y.fields) != 6 {
			t.Fatal("incomplete fields")
		}
		for i, f := range y.fields {
			if !f.hasRawRoll || !f.hasRawWord || !f.hasRawForms || !reflect.DeepEqual(x.fields[i], f) {
				t.Fatalf("first=%d field=%d roll=%t forms=%t words=%t", sources[0].Kind, i, x.fields[i].rawRoll == f.rawRoll, x.fields[i].rawForms == f.rawForms, x.fields[i].rawWord == f.rawWord)
			}
		}
	}
}
