package ragel

import "testing"

func TestContinuationReference(t *testing.T) {
	terms, err := CompileLiteralMask([]LiteralBit{{Text: "@"}, {Bit: 66, Text: "//"}})
	if err != nil {
		t.Fatal(err)
	}
	form, err := CompileASCIIClassifier([]string{"[a-z]+[ :;]"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	spec := LanguageSpec{
		Terms: terms, After: []AfterTerm{{Trigger: 1, Offset: 2, Form: form}},
		Binding: &ContinuationReference{Accept: 4, Following: [2]uint64{0, 4}, Quotes: BuildByteSetMask("'\""), Terminal: ';', Self: ':', MaxWidth: 6, MaxOpen: 2},
		Views:   []LanguageView{{Percent: CompilePercentPlan(PercentOptions{AllowMalformed: true})}},
	}
	p, e := CompileLanguages(spec)
	if e != nil {
		t.Fatal(e)
	}
	spec.Binding.MaxWidth = 0
	if _, e = CompileLanguages(spec); e == nil {
		t.Fatal("accepted unbounded label")
	}
	spec.Binding.MaxWidth = 6
	spec.Binding.Accept = 2
	if _, e = CompileLanguages(spec); e == nil {
		t.Fatal("missing acceptance output")
	}
	var r languageCursor
	for _, tc := range []struct {
		input      string
		view, n, c int
		status     GrammarStatus
	}{
		{"@;", 0, 0, 0, 0},
		{"@ab; // AB", 0, 1, 0, 0},
		{"@ab; // ba", 0, 1, 0, 0},
		{"@ab; // ab", 0, 1, 1, 0},
		{"@ab; ab", 0, 1, 0, 0},
		{"@ab; //", 0, 1, 0, 0},
		{"@ab:;", 0, 1, 1, 0},
		{"@ab : ;", 0, 1, 0, 0},
		{"@ab ':;';", 0, 1, 0, 0},
		{"@ab \";\";// ab", 0, 1, 1, 0},
		{"@ab \"// ab;", 0, 1, 0, 0},
		{"@ab; // @bc; ab", 0, 2, 1, 0},
		{"@ab; @bc; // bc // ab", 0, 2, 2, 0},
		{"@ab; @bc; @cd; // abc", 0, 3, 2, Overflow},
		{"@abcdefg;// abcdefg", 0, 1, 0, Truncated},
		{"@ababac; // ababababac", 0, 1, 1, 0},
		{"@ababac; // ababa%63", 0, 1, 0, 0},
		{"@ababac; // ababa%63", 1, 1, 1, 0},
		{"@a%62; // ab", 0, 0, 0, 0},
		{"@a%62; // ab", 1, 1, 1, 0},
		{"@abcdef; @a; // a", 0, 2, 1, 0},
		{"@a; // a @b; // b @c; // c", 0, 3, 3, 0},
		{"", 0, 0, 0, 0},
	} {
		r.reset(p)
		for j := 0; j < len(tc.input); j++ {
			r.push(tc.input[j])
		}
		r.finish()
		f, ok := r.facts(tc.view, len(tc.input))
		if !ok || f.Binding != (BindingFacts{Accepted: tc.n, Closed: tc.c, Status: tc.status}) {
			t.Errorf("%q view %d: %+v", tc.input, tc.view, f.Binding)
		}
	}
}

func TestFormOrderReset(t *testing.T) {
	s := LanguageSpec{Forms: []string{"aa", "bb"}, Orders: []FormOrder{
		{First: 1, Last: 2, Reset: BuildByteSetMask("|")},
		{First: 1, Last: 2, FirstThrough: 4, Reset: BuildByteSetMask("|")},
		{First: 1, Last: 2},
	}, MaxStates: 32}
	p, err := CompileLanguages(s)
	if err != nil {
		t.Fatal(err)
	}
	var r languageCursor
	for _, tc := range []struct {
		in   string
		want uint64
	}{
		{"aabb|", 7}, {"aa|bb", 4}, {"aa|aabb", 5}, {"aa|a", 0}, {"bb", 0}, {"|aabb", 7}, {"aabb|bb", 7},
	} {
		r.reset(p)
		for j := range tc.in {
			r.push(tc.in[j])
		}
		r.finish()
		f, ok := r.facts(0, len(tc.in))
		if !ok || f.Ordered != tc.want {
			t.Errorf("%q got %d want %d", tc.in, f.Ordered, tc.want)
		}
	}
}
