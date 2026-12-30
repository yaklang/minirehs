package ragel

import (
	"bytes"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// Exercise the paired take loop with both a linked member and an effective
// action column. The terminal, list and action reducers all see different
// projections of the same transition.
func pairedTestPlan(t testing.TB, view Projection, budget, keep, minimum int) *FlowPlan {
	t.Helper()
	g := grammarExample()
	g.Grammar.Triggers = []Trigger{{Always(), view | ProjectIslands}}
	g.Limits.DerivedBytes = budget
	g.Surface = &SurfaceSpec{Syntax: true, CheckUTF8: true, Quotes: "'\"", Pairs: "()[]{}", Escape: 92, LineOpen: "//", LineEnd: 10, BlockOpen: "/*", BlockClose: "*/", Interior: 2, Minimum: 4}
	g.Islands = &IslandSpec{Sequences: []GroupSequence{{ID: 1, Open: '(', Gap: " \t", MaxGap: 18}}}
	g.Expression = &ExpressionSpec{Group: "()", Argument: ',', Decimal: '.', Exponent: "Ee", HexPrefix: "Xx", Gaps: GapSpace | GapLine | GapComment, Infix: []Operator{{Text: "%", Operation: Remainder, Precedence: 80}, {Text: "==", Operation: Equal, Precedence: 30}}}
	words := WordSpec{Stride: 4, Trigrams: [][]uint64{make([]uint64, 16), make([]uint64, 16)}}
	words.Trigrams[0][5], words.Trigrams[1][9] = 14, 2
	words.FollowedBy[0] = 1 << '('
	for i := range words.Code {
		b := byte(i)
		if grammarIdent(b) && b < 128 {
			words.Code[i], words.Tags[i] = 1+b%3, b%8
			g.Surface.Totals[i] = 6
		} else {
			g.Surface.Counted[i], g.Surface.Totals[i] = true, b
		}
		g.Surface.Flags[i] = uint16(i) * 137
	}
	word, err := CompileWordPlan(words)
	if err != nil {
		t.Fatal(err)
	}
	roll := testRollupSpec(8)
	roll.WideEntropy = true
	agg, err := CompileRollup(roll)
	if err != nil {
		t.Fatal(err)
	}
	forms := contractForms(t, "[A-Za-z0-9]+", "[A-Z]+", "a[0-9]*", "[%]2[A-Za-z0-9]+")
	g.Terminal = &TerminalSpec{Forms: forms, Word: word, Rollup: agg}
	m := MustCompileMachine(MachineSpec{Start: "k", States: States{
		"k": {On("@", "v", Link(1)), On("|", "k", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"v": {On("|", "k", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}, Programs: []FieldProgram{{Role: 2, Plan: testGrammar(t, g)}}})
	if a := m.edges[m.rows[m.edges[m.rows[m.start].table['@']].next].table['j']].span; a == nil || a.word == nil {
		t.Fatal("paired span missing")
	}
	spec := contractListSchema()
	spec.Fields.Forms, spec.Fields.MaxValueBytes = forms, 192
	list, err := contractList(t, spec).WithValueContains(1<<32, "klm", "xyz", "4A")
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	b.RuleFlag(b.Flag("color"), b.LitI("green"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { prog.Close() })
	runs, err := CompileRuns(RunSpec{Trigger: keep + 4, Keep: keep, Exclude: "Z\n", MaxGaps: 1024, MaxView: 8192})
	if err != nil {
		t.Fatal(err)
	}
	parts, err := CompilePartitions(PartitionSpec{Short: 16, Target: 32, WideTarget: 64, WideAfter: 160, MaxParts: 256, MinRun: 3, ParagraphMin: 16})
	if err != nil {
		t.Fatal(err)
	}
	act, err := CompileFlowActions(prog, FlowActionSpec{Options: StreamOptions{SkipLegacyMaterialize: true}, MaxBytes: 4096, Lookahead: 8, Partitions: parts, Intervals: &PartitionActionsSpec{ShortLimit: 16, LongLimit: 32}, Selection: &ActionSelectionSpec{Runs: runs, Minimum: minimum, MaxPending: 8192}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Kind: 1, Plan: m, Bindings: []FlowPort{{Role: 1, Part: 1, Next: 2, List: list}, {Role: 2, Part: 2}}}}, Bindings: []FlowBinding{{Role: 1, Part: 1}, {Role: 2, Part: 2, Effective: true, Actions: act}}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type pairedTrace struct {
	fields  []shortFieldOutput
	action  []ActionSpelling
	spans   [][2]int
	decoded []byte
}

func (r *pairedTrace) CommitField(o FlowOutput) {
	x := shortFieldOutput{fact: o.Facts(), id: o.Identity()}
	x.item, x.listed = o.Item()
	r.fields = append(r.fields, x)
	if _, ok := o.Actions(); !ok {
		return
	}
	a := o.ActionSpelling()
	r.action = append(r.action, a)
	if actions, ok := o.Actions(); ok && actions.Status() == 0 && actions.state.dropped == 0 {
		r.decoded = append(r.decoded, actions.state.raw...)
	}
	for k := 0; k < a.Width; k++ {
		lo, hi, ok := o.ActionRawSpan(k, k+1)
		if !ok {
			lo, hi = -1, -1
		}
		r.spans = append(r.spans, [2]int{lo, hi})
	}
}

func TestPairedSpanSubscriberParity(t *testing.T) {
	rng := rand.New(rand.NewSource(7027))
	for _, view := range []Projection{ProjectPercent, ProjectForm, ProjectJSON} {
		for _, b := range []int{9, 65, 4096} {
			p := pairedTestPlan(t, view, b, 4, 193)
			var a, z FlowCursor
			for trial := 0; trial < 70; trial++ {
				start := "%2B"
				if view == ProjectJSON {
					start = "\\u002B"
				}
				tokens := []string{"AbCd7", "x", "TAg(", "1.26", "///\n", "%", "zzz", "klm", "7ax", "9", "%32", "xxXYZ", "%2A", "+", "ZZZZZZZZ", "\\t", "\\u0054", "3e4", "a%Q", "N\xff", "/*x*/", "%41", "a_Aa", "'xy'", "%4", " ", "==", "tag(4)"}
				var s strings.Builder
				s.WriteString("n@r" + start)
				s.WriteString(strings.Repeat("hJ7uvw14", trial%29))
				for k := 0; k < trial%26; k++ {
					s.WriteString(tokens[rng.Intn(len(tokens))])
				}
				s.WriteString("|j@" + start + "Tag1234abcdefXYZ|k@q" + start + "Zzz")
				data := []byte(s.String())
				var got, want pairedTrace
				if a.Reset(p, 1, 43, &got) != nil || z.Reset(p, 1, 43, &want) != nil {
					t.Fatal("reset")
				}
				for n := 0; n < len(data); {
					end := len(data)
					if trial%2 == 1 {
						end = min(len(data), n+1+rng.Intn(67))
					}
					chunk := bytes.Clone(data[n:end])
					if m, e := a.Feed(chunk, end == len(data)); m != len(chunk) || e != nil {
						t.Fatal("chunk")
					}
					clear(chunk)
					for j := n; j < end; j++ {
						if m, e := z.Feed(data[j:j+1], j+1 == len(data)); m != 1 || e != nil {
							t.Fatal("reference")
						}
					}
					if a.Stats() != z.Stats() || a.Status() != z.Status() || a.Work() != z.Work() || !reflect.DeepEqual(got, want) {
						t.Fatalf("view=%d budget=%d case=%d cut=%d fields=%t spelling=%t origins=%t buffered=%t stats=%t", view, b, trial, end, reflect.DeepEqual(got.fields, want.fields), reflect.DeepEqual(got.action, want.action), reflect.DeepEqual(got.spans, want.spans), bytes.Equal(got.decoded, want.decoded), a.Stats() == z.Stats())
					}
					n = end
				}
			}
		}
	}
}

type pairedBenchSink struct{ n int }

func (s *pairedBenchSink) CommitField(o FlowOutput) { s.n += o.SharedPrefix() }

func BenchmarkPairedSpan(b *testing.B) {
	p := pairedTestPlan(b, ProjectPercent, 8192, 128, 2048)
	for _, tc := range []struct {
		k, unit string
		repeat  int
	}{
		{"short", "%20notes%2Cgroup%3Avalue", 1},
		{"words", "%20notes%2Cgroup%3Avalue", 42},
		{"digits", "%2B123457%2F112277%3D", 46},
		{"escaped", "%28%41%21%29%20", 64},
		{"wide", "%20" + strings.Repeat("xY82pQ1", 25), 6},
		{"mixed", "%20mid%3A178.23%2Fexc%23id=value+note%20", 28},
	} {
		b.Run(tc.k, func(b *testing.B) {
			buf := []byte("field@head" + strings.Repeat(tc.unit, tc.repeat))
			var c FlowCursor
			var x pairedBenchSink
			b.SetBytes(int64(len(buf)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if c.Reset(p, 1, 0, &x) != nil {
					b.Fatal("reset")
				}
				if n, e := c.Feed(buf, true); n != len(buf) || e != nil {
					b.Fatal("feed")
				}
			}
		})
	}
}

// Sweep every octet in both hex cases, crossing all 32 window offsets.
// A one-byte Feed cannot take the span path. It also forces a suspension
// in the middle of every decoder and number transition.
func TestPairedHexWindows(t *testing.T) {
	plan := makeFusedColumn(t, ProjectPercent, 4096, 64)
	var x, y MachineCursor
	for _, hex := range []string{"0123456789abcdef", "0123456789ABCDEF"} {
		for b := 0; b < 256; b++ {
			var a, z MachineField
			if x.Reset(plan, 13, func(v MachineField) { a = v }) != nil || y.Reset(plan, 13, func(v MachineField) { z = v }) != nil {
				t.Fatal("reset")
			}
			lead := strings.Repeat("v", 32+b%32)
			data := append([]byte(lead), '%', hex[b>>4], hex[b&15])
			data = append(data, "230e17bTag(1)%200x4a%30X3fQ2%2B9.071e8G|Z%ft%"...)
			if n, e := x.Feed(data, true); n != len(data) || e != nil {
				t.Fatal("bulk feed")
			}
			for i := range data {
				if n, e := y.Feed(data[i:i+1], i+1 == len(data)); n != 1 || e != nil {
					t.Fatal("single feed")
				}
			}
			if a != z || x.Stats() != y.Stats() || x.Status() != y.Status() || a.RawEnd != 13+len(data) {
				t.Fatalf("case=%d offset=%d raw=%t derived=%t work=%t", b, len(lead)&31, a.Raw == z.Raw, a.Derived == z.Derived, x.Stats() == y.Stats())
			}
		}
	}
}

func TestPairedRunSelectionAndOffsets(t *testing.T) {
	p := pairedTestPlan(t, ProjectPercent, 4096, 4, 17)
	var c FlowCursor
	for _, width := range []int{16, 17, 18, 31, 128} {
		// The first symbol is an escape. The next three are still
		// admissible as an identity span, and the fifth activates the
		// selector. Z is excluded even when its run crosses Keep.
		data := []byte("k@%41" + strings.Repeat("A", 8) + strings.Repeat("Z", width-9))
		for cut := 0; cut <= len(data); cut++ {
			var got pairedTrace
			if c.Reset(p, 1, 7, &got) != nil {
				t.Fatal("reset")
			}
			for j, chunk := range [][]byte{data[:cut], data[cut:]} {
				if n, e := c.Feed(chunk, j == 1); n != len(chunk) || e != nil {
					t.Fatal("chunk")
				}
			}
			kept := 9
			if width >= 17 {
				kept = 4
			}
			want := strings.Repeat("A", kept) + strings.Repeat("Z", width-9)
			if string(got.decoded) != want || len(got.action) != 1 || got.action[0].Reduced != (width >= 17) || len(got.spans) != len(want) {
				t.Fatalf("selection width=%d cut=%d", width, cut)
			}
			for k, span := range got.spans {
				start, end := 11+k, 12+k
				if k == 0 {
					start = 9
				}
				if k == kept-1 {
					end += 9 - kept
				}
				if k >= kept {
					start += 9 - kept
					end += 9 - kept
				}
				if span != [2]int{start, end} {
					t.Fatalf("origin width=%d cut=%d index=%d range=%v", width, cut, k, span)
				}
			}
		}
	}
}

// Independent raw and decoded starts, then every binary sequence of
// digit/letter transitions through the two history symbols and the common
// suffix. A scalar feed also supplies the reference for number reduction.
func TestPairedInternalTransitions(t *testing.T) {
	p := makeFusedColumn(t, ProjectPercent, 4096, 7)
	a := p.edges[p.rows[p.start].table['z']].span
	if a == nil || a.word == nil || a.sym['z'] == 0 || a.sym['2'] == 0 {
		t.Fatal("missing paired alphabet")
	}
	for i, op := range a.sym {
		if op != 0 && (!isAlphaASCII(byte(i)) && (i < '0' || i > '9') || morphASCIIKind[i] != morphKindDigit+byte(i>>6) || morphASCIIBound[i] != 0) {
			t.Fatalf("invalid paired class at index %d", i)
		}
	}
	var x, y MachineCursor
	var out, ref MachineField
	left := func(v MachineField) { out = v }
	right := func(v MachineField) { ref = v }
	for seed, esc := range []string{"%41", "%4a", "%32", "%3f"} {
		for width := 1; width <= 8; width++ {
			for pattern := 0; pattern < 1<<width; pattern++ {
				data := []byte("zzz000zzz" + esc)
				for k := 0; k < width; k++ {
					data = append(data, "2z"[(pattern>>k)&1])
				}
				data = append(data, "==10;zTag("...)
				out, ref = MachineField{}, MachineField{}
				if x.Reset(p, 19, left) != nil || y.Reset(p, 19, right) != nil {
					t.Fatal("reset")
				}
				if n, e := x.Feed(data, true); n != len(data) || e != nil {
					t.Fatal("bulk")
				}
				for k := range data {
					if n, e := y.Feed(data[k:k+1], k == len(data)-1); n != 1 || e != nil {
						t.Fatal("scalar")
					}
				}
				if out != ref || x.Stats() != y.Stats() || x.Status() != y.Status() || out.RawEnd != 19+len(data) {
					t.Fatalf("seed=%d width=%d pattern=%d raw=%t derived=%t", seed, width, pattern, out.Raw == ref.Raw, out.Derived == ref.Derived)
				}
			}
		}
	}
}

// A long identity span after activation still belongs to the live
// selector. Exercise both an omitted run and a gap in its physical map.
func TestPairedLiveSelectorAcrossShortBoundary(t *testing.T) {
	p := pairedTestPlan(t, ProjectPercent, 4096, 4, 17)
	var a, b FlowCursor
	for _, esc := range []string{"", "%41"} {
		for _, width := range []int{14, 15, 16, 17, 18, 63, 64, 65, 192, 1025} {
			data := []byte("k@" + esc + strings.Repeat("vK7", (width+2)/3)[:width] + strings.Repeat("y", 17) + "%2A" + strings.Repeat("Ax8", 41) + strings.Repeat("Z", 37) + "|i@ok")
			for _, cut := range []int{0, width - 1, width + 2, width + 9, width + 32, len(data)} {
				var bulk, one pairedTrace
				if a.Reset(p, 1, 43, &bulk) != nil || b.Reset(p, 1, 43, &one) != nil {
					t.Fatal("reset")
				}
				for _, x := range [][2]int{{0, cut}, {cut, len(data)}} {
					if x[1] == x[0] {
						continue
					}
					buf := bytes.Clone(data[x[0]:x[1]])
					if n, e := a.Feed(buf, x[1] == len(data)); n != len(buf) || e != nil {
						t.Fatalf("block: %d %v", n, e)
					}
					clear(buf)
				}
				for i := range data {
					if n, e := b.Feed(data[i:i+1], i+1 == len(data)); n != 1 || e != nil {
						t.Fatalf("symbol: %d %v", n, e)
					}
				}
				if !reflect.DeepEqual(bulk, one) || len(bulk.action) != 2 || !bulk.action[0].Reduced || a.Stats() != b.Stats() {
					t.Fatalf("escape=%q width=%d cut=%d fields=%v spans=%v actions=%v counts=%v", esc, width, cut, reflect.DeepEqual(bulk.fields, one.fields), reflect.DeepEqual(bulk.spans, one.spans), reflect.DeepEqual(bulk.action, one.action), a.Stats() == b.Stats())
				}
			}
		}
	}
}
