package ragel

import (
	"strings"
	"testing"
)

func TestFoldedTermSubscription(t *testing.T) {
	escape, err := CompileEscapePlan(EscapeOptions{Hex8: "x", Hex16: "u", ByteOnly: true, KeepUnknown: true, Codes: []EscapeCode{{Code: '_', Value: '_'}}})
	if err != nil {
		t.Fatal(err)
	}
	fold := TermFold{Escape: escape, Quotes: "'\"", Operators: "+", Leaders: 4, OctalDigits: 3, OctalMin: 32, OctalMax: 126, OutputLimit: 24}
	terms, err := CompileLiteralMask([]LiteralBit{{Text: "abc", Bit: 0}, {Text: "def", Bit: 1}, {Text: "ab_", Bit: 2}, {Text: "ab", Bit: 69}})
	if err != nil {
		t.Fatal(err)
	}
	pct := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	spec := LanguageSpec{Terms: terms, Views: []LanguageView{{Percent: pct}, {Fold: &fold}, {Fold: &fold, Parent: 1}}}
	plan, err := CompileLanguages(spec)
	if err != nil {
		t.Fatal(err)
	}
	fold.Operators = "'" // no alias to the compiled plan
	if _, err = CompileLanguages(spec); err == nil {
		t.Fatal("ambiguous operator")
	}
	fold.Operators = "+"
	spec.Views = append(spec.Views, LanguageView{Percent: pct, Parent: 2})
	if _, err = CompileLanguages(spec); err == nil {
		t.Fatal("accepted non-leaf fold")
	}
	var r languageCursor
	st := flowActionReader{plan: &FlowActionPlan{languages: plan}}
	st.lang[0] = &r
	a := FlowActions{state: &st}
	run := func(in string, view int) FoldedTerms {
		r.reset(plan)
		for i := range in {
			r.push(in[i])
		}
		st.cursor = len(in)
		if _, ok := a.FoldedTerms(0, view); ok {
			t.Fatal("published pending terms")
		}
		r.finish()
		if _, ok := a.Language(0, view); ok {
			t.Fatal("fold published complete grammar")
		}
		f, ok := a.FoldedTerms(0, view)
		if !ok {
			t.Fatal("missing fold")
		}
		return f
	}
	for _, tc := range []struct {
		in      string
		view    int
		word    uint64
		changed bool
		status  GrammarStatus
	}{
		{"abc", 2, 0, false, 0}, {"ab'  +  'c", 2, 1, true, 0}, {"ab' + \"c", 2, 0, false, 0},
		{"ab' +c", 2, 0, false, 0}, {"ab' + ", 2, 0, false, 0}, {"ab c", 2, 0, false, 0},
		{"ab\\x63", 2, 1, true, 0}, {"ab\\u0063", 2, 1, true, 0}, {"ab\\\\\\143", 2, 1, true, 0},
		{"ab\\x6", 2, 0, false, 0}, {"ab\\xzz", 2, 0, false, 0}, {"ab\\_", 2, 4, true, 0},
		{"ab\\x63de'+'f", 2, 3, true, 0}, {"abc d\\145f", 2, 3, true, 0},
		{"ab%5cx63", 2, 0, false, 0}, {"ab%5cx63", 3, 1, true, 0}, {"a\\x62%63", 3, 1, true, 0},
		{"a\\x62%63", 2, 0, true, 0}, {"ab'" + strings.Repeat(" ", 150) + "+'c", 2, 1, true, 0},
		{"ab'" + strings.Repeat(" ", 150) + "'c", 2, 0, false, Truncated},
		{strings.Repeat("a", 25) + "\\x62", 2, 0, false, Truncated},
		{"ab\\x63" + strings.Repeat("d", 33), 2, 1, true, Truncated},
	} {
		got := run(tc.in, tc.view)
		if got.Changed != tc.changed || got.Terms[0] != tc.word || got.Status != tc.status || tc.changed && got.Terms[1] != (1<<5) {
			t.Errorf("in=%q view=%d got %+v", tc.in, tc.view, got)
		}
	}
	if alloc := testing.AllocsPerRun(100, func() { run("ab%5cx63", 3) }); alloc != 0 {
		t.Errorf("fold allocations: %g", alloc)
	}
}
