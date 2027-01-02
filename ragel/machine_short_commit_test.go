package ragel

import (
	"strings"
	"testing"
)

// Commit publishes the consumed field at the separator's position. Its
// observer sees preceding edge actions and the same facts at every cut.
func TestShortFieldCommitBoundary(t *testing.T) {
	for _, view := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
		child := makeFusedColumn(t, view, 120, 64).program(1)
		for _, op := range []Op{Emit(1), Link(1), Flush()} {
			p := MustCompileMachine(MachineSpec{Start: "s", States: States{
				"s": {On("|", "", Mark(1), Report(Recovered), op), Otherwise("", Take(1)), AtEnd(Flush())},
			}, Programs: []FieldProgram{{Role: 1, Plan: child}}})
			e := &p.edges[p.rows[p.start].table['a']]
			if e.probe == nil || e.probe.attr['|'] != probeFinalExit {
				t.Fatalf("view=%d missing entry probe", view)
			}
			var c MachineCursor
			data := []byte("abc|d|")
			for cut := 0; cut <= len(data); cut++ {
				n := 0
				err := c.Reset(p, 13, func(m MachineField) {
					n++
					if c.Offset() != m.RawEnd || c.Flags() != 1 || c.Status()&Recovered == 0 || c.Stats().Consumed != m.RawEnd-13 || c.Stats().Fields != n {
						t.Fatalf("view=%d cut=%d field=%d offset=%d end=%d flags=%d status=%d consumed=%d", view, cut, n, c.Offset(), m.RawEnd, c.Flags(), c.Status(), c.Stats().Consumed)
					}
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.Feed(data[:cut], false); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Feed(data[cut:], true); err != nil {
					t.Fatal(err)
				}
				if n != 2 || c.Offset() != 13+len(data) {
					t.Fatalf("cut=%d fields=%d end=%d", cut, n, c.Offset())
				}
			}
		}
	}
}

// Pair a compiled self-loop with single-symbol delivery. Keep the
// same cursor across messages to exercise the lifetime of derived facts.
func TestShortFieldFactParity(t *testing.T) {
	for _, view := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
		for _, budget := range []int{9, 128} {
			child := makeFusedColumn(t, view, budget, 64).program(1)
			p := MustCompileMachine(MachineSpec{Start: "s", MaxFields: 9, States: States{
				"s": {On("|", "", Emit(1)), Otherwise("", Take(1)), AtEnd(Flush())},
			}, Programs: []FieldProgram{{Role: 1, Plan: child}}})
			var a, b MachineCursor
			var want, got [9]MachineField
			for row, str := range []string{
				"Tag|TAG|taG|tag|ab7|Q1|a|3|3X|4|",
				"ta%47|AbCd|a\\u0067|g|+|tag(abc)|AG|tag|",
				"1|12|007|9abc|12345|6e3|206|0007|",
				"tag(12)|a|0|7ag|,|abc|def||",
				"ttttttttttttttttttt|Test.G|Ta_G|x-y|a-b_c|1+|tag",
				"é|Ab12|%f|%2D|\\uD800|a|tag|",
				"[]| a |9==9|b|a|0|a@b|x|",
				strings.Repeat("Ab7", 21) + "|" + strings.Repeat("x", 64) + "|" + strings.Repeat("Q", 65) + "|tag|",
				strings.Repeat("A7", 24) + "|" + strings.Repeat("z", 23) + "|" + strings.Repeat("0", 24) + "|",
				"x_9|A-B|g%32|tag/AbC|tag%30Z|a+B||tag|",
			} {
				data := []byte(str)
				for cut := 0; cut <= len(data); cut++ {
					ni, nj := 0, 0
					if err := a.Reset(p, 11, func(f MachineField) { got[ni] = f; ni++ }); err != nil {
						t.Fatal(err)
					}
					if err := b.Reset(p, 11, func(f MachineField) { want[nj] = f; nj++ }); err != nil {
						t.Fatal(err)
					}
					for index, chunk := range [][]byte{data[:cut], data[cut:]} {
						end := index == 1
						if n, err := a.Feed(chunk, end); err != nil || n != len(chunk) {
							t.Fatalf("span %d %v", n, err)
						}
						for j := range chunk {
							if n, err := b.Feed(chunk[j:j+1], false); err != nil || n != 1 {
								t.Fatalf("symbol %d %v", n, err)
							}
						}
						if end {
							if _, err := b.Feed(nil, true); err != nil {
								t.Fatal(err)
							}
						}
						if ni != nj || a.Status() != b.Status() || a.Stats() != b.Stats() || a.Flags() != b.Flags() || a.Offset() != b.Offset() || a.Done() != b.Done() {
							t.Fatalf("view=%d budget=%d row=%d cut=%d stage=%d counts=%d/%d status=%d/%d stats=%+v/%+v", view, budget, row, cut, index, ni, nj, a.Status(), b.Status(), a.Stats(), b.Stats())
						}
						for j := 0; j < ni; j++ {
							if got[j] != want[j] {
								t.Fatalf("view=%d budget=%d row=%d cut=%d stage=%d field=%d raw=%t derived=%t", view, budget, row, cut, index, j, got[j].Raw == want[j].Raw, got[j].Derived == want[j].Derived)
							}
						}
					}
				}
			}
		}
	}
}

type shortFieldOutput struct {
	fact                   FieldFacts
	id                     FlowIdentity
	item                   ListEvent
	work                   MachineStats
	forms                  uint64
	roll                   Rollup
	listed, formed, rolled bool
}
type shortFieldTrace struct {
	c    *FlowCursor
	rows []shortFieldOutput
}

func (x *shortFieldTrace) CommitField(o FlowOutput) {
	f := shortFieldOutput{fact: o.Facts(), id: o.Identity(), work: x.c.Work()}
	f.item, f.listed = o.Item()
	f.forms, f.formed = o.Forms(RawView)
	f.roll, f.rolled = o.Rollup(RawView)
	x.rows = append(x.rows, f)
}
func TestShortFieldLinkedFacts(t *testing.T) {
	forms := contractForms(t, "[a-zA-Z]+", "Blue", "[0-9]+")
	tx, err := CompileTextPlan(TextSpec{Forms: forms})
	if err != nil {
		t.Fatal(err)
	}
	list, err := CompileListNames(contractListSchema(), tx)
	if err != nil {
		t.Fatal(err)
	}
	list = list.WithNameSketch("test")
	g := grammarExample()
	g.Surface = &SurfaceSpec{Syntax: true, CheckUTF8: true, Quotes: "'\"", Pairs: "()[]{}", Escape: 92}
	g.Islands = &IslandSpec{Sequences: []GroupSequence{{ID: 1, Open: '(', Gap: " \t", MaxGap: 18}}}
	g.Grammar.Triggers = []Trigger{{Always(), ProjectForm | ProjectIslands}}
	roll, err := CompileRollup(testRollupSpec(8))
	if err != nil {
		t.Fatal(err)
	}
	m := MustCompileMachine(MachineSpec{Start: "k", States: States{
		"k": {On("@", "v", Link(1)), On("|", "k", Flush()), Otherwise("", Take(1)), AtEnd(Flush())},
		"v": {On("|", "k", Emit(2)), Otherwise("", Take(2)), AtEnd(Emit(2))},
	}})
	bindings := []FlowBinding{{Part: 1, Role: 1, Forms: forms, Rollup: roll}, {Part: 2, Role: 2, Forms: forms, Rollup: roll}}
	src := FlowSource{Kind: 1, Plan: m, Bindings: []FlowPort{{Role: 1, Part: 1, Next: 2, List: list}, {Role: 2, Part: 2}}, MaxNameBytes: 16}
	p, err := CompileFlow(FlowSchema{Grammar: g, Sources: []FlowSource{src}, Bindings: bindings})
	if err != nil {
		t.Fatal(err)
	}
	plan := p.sources[1].plan
	if !p.sources[1].plainKey || plan.edges[plan.rows[plan.start].table['a']].probe == nil {
		t.Fatal("missing key probe")
	}
	var a, b FlowCursor
	l, r := shortFieldTrace{c: &a}, shortFieldTrace{c: &b}
	for i, txt := range []string{"Blue@Tag|Blue@other|blue@tag|K@abc|bare|x@1|", "A@a+b|B@%41|x@|X@a@b|@Empty|x@2", "aa@T|bbb@983|ccc@d|dddd@3|eeeee@E|ffffff@9|bbb@33", "a@aaaa|a@aaaa|aa@AAAA|ZZ@%|A@é|z@ab12|a", "A@b|C@a|tag@G|x@%78|t@Z|", "zz@7|z@t|Blue@K|a@b",
		// At, below and past the retained-name limit. A duplicate may be
		// identified even after a different key exhausted the arena.
		"abcdefghijklmnop@a|Q@R|abcdefghijklmnop@b|Z@x|",
		"abcdefghij@x|abcdef@Y|abcdefghij@q|NoRoom@z|",
		"A@a|" + strings.Repeat("X", 15) + "@2|A@b|B@c|",
		"a@" + strings.Repeat("Ab4", 21) + "|z@" + strings.Repeat("R", 64) + "|x@" + strings.Repeat("7", 65) + "|",
		"a@x+y|A@%2B|i@p.q@123|b@|Blue@Tag|Blue@again|"} {
		data := []byte(txt)
		for cut := 0; cut <= len(data); cut++ {
			l.rows, r.rows = l.rows[:0], r.rows[:0]
			if a.Reset(p, 1, 7, &l) != nil || b.Reset(p, 1, 7, &r) != nil {
				t.Fatal("reset")
			}
			for j, ch := range [][]byte{data[:cut], data[cut:]} {
				end := j == 1
				if n, err := a.Feed(ch, end); n != len(ch) || err != nil {
					t.Fatal(n, err)
				}
				for k := range ch {
					if n, err := b.Feed(ch[k:k+1], false); n != 1 || err != nil {
						t.Fatal(n, err)
					}
				}
				if end {
					if _, err := b.Feed(nil, true); err != nil {
						t.Fatal(err)
					}
				}
				if a.Stats() != b.Stats() || a.Status() != b.Status() || a.Work() != b.Work() || len(l.rows) != len(r.rows) {
					t.Fatalf("row=%d cut=%d stage=%d stream", i, cut, j)
				}
				for k, x := range l.rows {
					if y := r.rows[k]; x != y {
						t.Fatalf("row=%d cut=%d stage=%d field=%d equal identity=%t facts=%t item=%t work=%t roll=%t forms=%t", i, cut, j, k, x.id == y.id, x.fact == y.fact, x.item == y.item, x.work == y.work, x.roll == y.roll, x.forms == y.forms)
					}
				}
			}
		}
	}
}

// The dictionary reports a match inside the first run following a fork.
// A hit ends the fused span but does not prove its lookbehind converged.
// Use the independently spelled words as the oracle for each track.
func TestPairedWordHistoryAtMatch(t *testing.T) {
	for _, tc := range []struct {
		view                  Projection
		encoded, raw, derived string
		hitsRaw, hitsDerived  byte
	}{
		{ProjectPercent, "%2BTag", "2BTag", "Tag", 1, 0},
		{ProjectForm, "%2BTag", "2BTag", "Tag", 1, 0},
		{ProjectJSON, "\\u0054Tag", "u0054Tag", "TTag", 1, 1},
		{ProjectJSON, "\\u002BTag", "u002BTag", "Tag", 1, 0},
	} {
		p := makeFusedColumn(t, tc.view, 128, 64)
		word := p.program(1).terminal.word
		_, wantRaw, rOK := word.MatchWord([]byte(tc.raw))
		_, wantDecoded, dOK := word.MatchWord([]byte(tc.derived))
		if !rOK || !dOK || wantRaw != tc.hitsRaw || wantDecoded != tc.hitsDerived {
			t.Fatalf("view %d, check independent words, got %d (%t) and %d (%t)", tc.view, wantRaw, rOK, wantDecoded, dOK)
		}
		buf := []byte(tc.encoded)
		var c MachineCursor
		for cut := 0; cut <= len(buf); cut++ {
			n := 0
			if err := c.Reset(p, 7, func(g MachineField) {
				n++
				if !g.Raw.HasTerminal || !g.Derived.HasTerminal || g.Raw.Terminal.RunHits != wantRaw || g.Derived.Terminal.RunHits != wantDecoded {
					t.Errorf("view %d cut %d runs raw=%d/%d decoded=%d/%d", tc.view, cut, g.Raw.Terminal.RunHits, wantRaw, g.Derived.Terminal.RunHits, wantDecoded)
				}
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Feed(buf[:cut], false); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Feed(buf[cut:], true); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Fatalf("commits %d", n)
			}
		}
	}
}
