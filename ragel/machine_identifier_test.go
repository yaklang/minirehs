package ragel

import (
	"strings"
	"testing"
)

// Keep a deliberately overlapping alphabet: case-sensitive words, a
// punctuation-bearing identifier symbol, repeated symbols and split groups.
func identifierMachine(t *testing.T, view Projection, limit, window int) *MachinePlan {
	t.Helper()
	orig := makeFusedColumn(t, view, limit, 64).program(1)
	s := testRollupSpec(window)
	var groups [256]uint8
	for i := range s.Symbols {
		b := byte(i)
		groups[i] = b % 6
		s.Symbols[i].Class = 1 + (b & 1)
		if b >= '0' && b <= '9' {
			s.Symbols[i].Class = 3
		}
		if b == '_' {
			s.Symbols[i].Class = 4
		}
	}
	s.Partition = &groups
	s.WideEntropy = true
	rp, err := CompileRollup(s)
	if err != nil {
		t.Fatal(err)
	}
	g := grammarExample()
	g.Terminal = &TerminalSpec{Word: orig.terminal.word, Forms: orig.terminal.forms, Rollup: rp}
	surface := orig.surface.SurfaceSpec
	surface.Counted['G'] = false
	surface.Counted['_'] = true
	g.Surface = &surface
	g.Islands = &IslandSpec{Sequences: []GroupSequence{{ID: 1, Open: '(', Gap: " \t", MaxGap: 18}}}
	g.Grammar.Triggers = []Trigger{{Always(), view | ProjectIslands}}
	g.Limits.DerivedBytes = limit
	m := MustCompileMachine(MachineSpec{Start: "id", States: States{
		"id": {On("|", "", Emit(1)), Otherwise("", Take(1)), AtEnd(Flush())},
	}, Programs: []FieldProgram{{Role: 1, Plan: testGrammar(t, g)}}})
	e := &m.edges[m.rows[m.start].table['a']]
	if e.probe == nil || e.probe.identifier == nil {
		t.Fatal("missing compiled identifier reducer")
	}
	return m
}

func TestIdentifierColumnCommit(t *testing.T) {
	for _, mode := range []Projection{0, ProjectPercent, ProjectForm, ProjectJSON} {
		for _, window := range []int{0, 8, 24} {
			for _, limit := range []int{7, 2048} {
				m := identifierMachine(t, mode, limit, window)
				var a, b MachineCursor
				for ix, txt := range []string{
					"a|3|gg|tAG|_a_X|A09b_0|tagA1_1|AG|Tag|aaaa|",
					"green|g%72een|g\\u0072een|+|A__!|x||tag|",
					strings.Repeat("Aa1_", 16) + "|" + strings.Repeat("z", 65) + "|A0_1|",
					strings.Repeat("Aa_7", 11) + "a_b|" + strings.Repeat("B", 48) + "|",
				} {
					data := []byte(txt)
					var got, want []MachineField
					if err := b.Reset(m, 23, func(x MachineField) { want = append(want, x) }); err != nil {
						t.Fatal(err)
					}
					for i := range data {
						if _, err := b.Feed(data[i:i+1], i+1 == len(data)); err != nil {
							t.Fatal(err)
						}
					}
					for cut := 0; cut <= len(data); cut++ {
						got = got[:0]
						if err := a.Reset(m, 23, func(x MachineField) { got = append(got, x) }); err != nil {
							t.Fatal(err)
						}
						if _, err := a.Feed(data[:cut], false); err != nil {
							t.Fatal(err)
						}
						if _, err := a.Feed(data[cut:], true); err != nil {
							t.Fatal(err)
						}
						if len(got) != len(want) || a.Status() != b.Status() || a.Stats() != b.Stats() {
							t.Fatalf("mode=%d row=%d cut=%d cursor", mode, ix, cut)
						}
						for i, x := range got {
							if y := want[i]; x != y {
								t.Fatalf("mode=%d window=%d limit=%d row=%d cut=%d field=%d shape=%t roll=%t forms=%t words=%t", mode, window, limit, ix, cut, i, x.Raw.Surface == y.Raw.Surface, x.Raw.Terminal.Rollup == y.Raw.Terminal.Rollup, x.Raw.Terminal.Forms == y.Raw.Terminal.Forms, x.Raw.Words == y.Raw.Words)
							}
						}
					}
				}
			}
		}
	}
}
