package ragel

import (
	"math"
	"strings"
	"testing"
)

// The generic wide fixture counts high bytes separately, which rules
// out the uniform-span specialization. Exercise both sides of its guard
// on otherwise identical plans.
func TestWideSurfaceRunBoundaries(t *testing.T) {
	for _, check := range []bool{false, true} {
		for _, view := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
			for _, distinct := range []bool{false, true} {
				plan := makeFusedColumnSurface(t, view, 117, 32, func(s *SurfaceSpec) {
					s.CheckUTF8 = check
					for i := 128; i < 256; i++ {
						s.Counted[i] = false
						s.Flags[i], s.Totals[i] = 0x4400, 9
					}
					if distinct {
						s.Totals[0xe4] = 3
					}
				})
				edge := &plan.edges[plan.rows[plan.start].table['a']]
				w := edge.span.wide
				if view != 0 {
					w = edge.span.joinedWide
				}
				if view != ProjectJSON && (w == nil || w.fastNonASCIIRaw == distinct) {
					t.Fatalf("wrong uniform-byte guard view=%d, distinct=%t", view, distinct)
				}
				slow := *plan
				slow.edges = append([]machineEdge(nil), plan.edges...)
				for i := range slow.edges {
					e := &slow.edges[i]
					e.span, e.probe, e.width, e.lexical = nil, nil, 0, false
				}
				var a, b MachineCursor
				var got, want MachineField
				prefix := strings.Repeat("a", 37)
				for j, s := range []string{
					"中文😀tag(3,4),a,G",
					"ag中/*é中*/a=12,tag(7,1)",
					"'😀,中文' 1.0,\\\"ab\\\"",
					"1e2,tag(4,tag(3,1)),,,中",
					"// éä中\n_TAG中%2BTag+中",
					"t\xff\x89ag()中\\u0054Tag",
					"tag(e,1,,😀) */g\xe4\xb8",
					strings.Repeat("é", 46) + "\x80中tag(1)",
				} {
					data := []byte(prefix + s)
					for cut := 0; cut <= len(data); cut++ {
						left, right := 0, 0
						if a.Reset(plan, 51, func(f MachineField) { got = f; left++ }) != nil || b.Reset(&slow, 51, func(f MachineField) { want = f; right++ }) != nil {
							t.Fatal("reset")
						}
						for stage, part := range [][]byte{data[:cut], data[cut:]} {
							n, err := a.Feed(part, stage == 1)
							m, ref := b.Feed(part, stage == 1)
							if n != len(part) || n != m || err != nil || ref != nil || a.Stats() != b.Stats() || a.Status() != b.Status() || a.Offset() != b.Offset() || a.Done() != b.Done() || left != right {
								t.Fatalf("cursor at view %d, fixture %d, cut %d, stage %d", view, j, cut, stage)
							}
						}
						if left != 1 || got != want {
							t.Fatalf("view %d, check %t, distinct %t, fixture %d, cut %d: fields %d raw equal=%t derived equal=%t", view, check, distinct, j, cut, left, got.Raw == want.Raw, got.Derived == want.Derived)
						}
					}
				}
			}
		}
	}
}

// Repeated symbols in each half of the alphabet exercise entropy reduction
// in ascending byte order. The reference uses an independent histogram.
func TestRollupShortSliceEntropy(t *testing.T) {
	p, err := CompileRollup(testRollupSpec(0))
	if err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	var closed, step rollupState
	for _, letters := range []string{"A", "Aab", "!zw~!0aAz", "Zzz11zYyA", "Y0aA0123456", "\x7f\x00\x01?@A"} {
		var mask [2]uint64
		for i := range buf {
			b := letters[(i+i/7)%len(letters)]
			buf[i] = b
			mask[b>>6] |= 1 << (b & 63)
			in := buf[:i+1]
			closed.reset(p)
			closed.bindWidth(len(in))
			step.reset(p)
			for _, v := range in {
				step.put(v)
				closed.put(v)
			}
			var observed [2]uint64
			for j, ticket := range closed.index {
				if byte(ticket>>8) == closed.gen {
					observed[j>>6] |= 1 << (j & 63)
				}
			}
			got := closed.finish()
			if !closed.compactInit || observed != mask || got != step.finish() || math.Float64bits(got.Entropy) != math.Float64bits(testRollupBits(in, false)) {
				t.Fatalf("closed slice mismatch at %d bytes, alphabet %q", len(in), letters)
			}
		}
	}
}

// At a complete escape the two hex symbols in the raw spelling are
// still distinct from the one emitted octet. Compare the actual flow
// listener with symbol delivery as well as independent expected facts.
func TestPairedPercentAlphabet(t *testing.T) {
	for _, view := range []Projection{ProjectForm, ProjectPercent} {
		g := grammarExample()
		g.Surface = &SurfaceSpec{Syntax: true, CheckUTF8: true, Quotes: "'\"", Pairs: "()[]{}", Escape: 92}
		g.Islands = &IslandSpec{Sequences: []GroupSequence{{ID: 1, Open: '(', Gap: " \t", MaxGap: 18}}}
		g.Expression = &ExpressionSpec{Group: "()", Argument: ',', Decimal: '.', Exponent: "Dd", HexPrefix: "Bb", Gaps: GapSpace,
			Infix: []Operator{{Text: "%", Operation: Remainder, Precedence: 80}, {Text: "==", Operation: Equal, Precedence: 30}}}
		g.Grammar.Triggers = []Trigger{{Always(), view | ProjectIslands}}
		fold := makeFusedColumn(t, view, 4096, 64).program(1).terminal
		g.Terminal = &TerminalSpec{Forms: fold.forms, Word: fold.word, Rollup: fold.rollup}
		m := MustCompileMachine(MachineSpec{Start: "field", States: States{"field": {Otherwise("", Take(1)), AtEnd(Emit(1))}},
			Programs: []FieldProgram{{Role: 1, Plan: testGrammar(t, g)}}})
		p, err := CompileFlow(FlowSchema{Sources: []FlowSource{{Kind: 1, Plan: m, Bindings: []FlowPort{{Role: 1, Part: 1}}}},
			Bindings: []FlowBinding{{Role: 1, Part: 1}}})
		if err != nil {
			t.Fatal(err)
		}
		if m.edges[m.rows[m.start].table['x']].span == nil {
			t.Fatal("missing paired span")
		}
		var a, b FlowCursor
		left, right := shortFieldTrace{c: &a}, shortFieldTrace{c: &b}
		for _, text := range []string{"a%2D2==7", "1%0b0", "1%0B1a", "4%30,xyz(2%34,4)", "(x%2A%2b%00)", "abc%3D%3Dtag", "%00%00%3d", "1%2D+2,tag(4,5)"} {
			data := []byte(text)
			for cut := 0; cut <= len(data); cut++ {
				left.rows, right.rows = left.rows[:0], right.rows[:0]
				if a.Reset(p, 1, 3, &left) != nil || b.Reset(p, 1, 3, &right) != nil {
					t.Fatal("reset")
				}
				for stage, chunk := range [][]byte{data[:cut], data[cut:]} {
					if n, err := a.Feed(chunk, stage == 1); n != len(chunk) || err != nil {
						t.Fatal(n, err)
					}
					for i := range chunk {
						if n, err := b.Feed(chunk[i:i+1], false); n != 1 || err != nil {
							t.Fatal(n, err)
						}
					}
					if stage == 1 {
						if _, err := b.Feed(nil, true); err != nil {
							t.Fatal(err)
						}
					}
					if a.Stats() != b.Stats() || a.Status() != b.Status() || a.Work() != b.Work() {
						t.Fatalf("flow accounting view=%d field=%q cut=%d", view, text, cut)
					}
				}
				if len(left.rows) != 1 || len(right.rows) != 1 || left.rows[0] != right.rows[0] {
					t.Fatalf("inconsistent field view=%d field=%q cut=%d", view, text, cut)
				}
				raw := left.rows[0].fact.Raw
				switch text {
				case "a%2D2==7", "1%0b0":
					if raw.Expr.MaxWidth != 3 {
						t.Fatalf("declared number width %d for %q", raw.Expr.MaxWidth, text)
					}
				case "(x%2A%2b%00)":
					if !raw.HasTerminal || raw.Terminal.RunHits != 0 {
						t.Fatal("a two-symbol run cannot match a trigram")
					}
				}
			}
		}
	}
}

// A custom alphabet can include '%' or treat a hex digit as a
// separator. Both paths must advance the forms automaton exactly once.
func TestPercentFoldFormsOnce(t *testing.T) {
	forms := contractForms(t, "[%]A2", "[%]A22", "[%]A2[%]A2")
	for _, custom := range []byte{'%', '2'} {
		spec := WordSpec{Stride: 2}
		spec.Code['A'] = 1
		if custom == '%' {
			spec.Code['%'] = 1
			spec.Code['2'] = 1
		}
		w, err := CompileWordPlan(spec)
		if err != nil {
			t.Fatal(err)
		}
		x := flowFold{state: forms.initOff(), forms: forms, word: w}
		stepPostForkFoldPct(&x, 'A', '2')
		if forms.outOff(x.state) != 1 {
			t.Fatalf("custom=%q form mask=%d", custom, forms.outOff(x.state))
		}
	}
}

// Exercise both index encodings across generation wrap, skewed and full
// alphabets, and widths on both sides of the first entropy window.
func TestRollupBoundWidthReusesSingleCursor(t *testing.T) {
	var closed, streamed rollupState
	var groups [256]uint8
	var seed uint32 = 5
	for _, window := range []int{0, 8, 32} {
		spec := testRollupSpec(window)
		for i := range groups {
			groups[i] = uint8(i % 6)
			spec.AlternativeLag2[i] = i%5 == 0
		}
		spec.Partition = &groups
		spec.WideEntropy = true
		plan, err := CompileRollup(spec)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4096; i++ {
			n := 1 + i%67
			closed.reset(plan)
			closed.bindWidth(n)
			streamed.reset(plan)
			for j := 0; j < n; j++ {
				seed = 1664525*seed + 1013904223
				b := byte(seed >> 24)
				if i%3 == 0 {
					b = 0xff
				} else if i%3 == 1 {
					b &= 0xc3
				}
				closed.put(b)
				streamed.put(b)
			}
			if closed.finish() != streamed.finish() || closed.frequencyOnly && closed.used != 0 {
				t.Fatalf("iteration %d window %d width %d", i, window, n)
			}
		}
	}
}
