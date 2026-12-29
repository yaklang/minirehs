package ragel

import "testing"

func TestInlineOperandIdentity(t *testing.T) {
	lex, e := CompileBinaryLexicon(BinarySpec{Prefixes: [][]string{{"!"}}, Operands: &OperandSpec{
		Alphabet: "abcd", Prefix: 1, CaptureUnbound: true, Pairs: [][2]string{{"ab", "cd"}}, Codes: []OperandCode{
			{Bytes: "\x8c", Kind: OperandString, Width: 1}, {Bytes: "?", Kind: OperandPair}, {Bytes: ".", Kind: OperandStop},
		},
	}})
	if e != nil {
		t.Fatal(e)
	}
	pct := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	inline := &InlineOperands{Lexicon: lex, Views: 3, Start: BuildByteSetMask("\x8c"), Limit: 12}
	spec := LanguageSpec{Terms: languageWords(t), Views: []LanguageView{{Percent: pct}}, Inline: inline}
	p, e := CompileLanguages(spec)
	if e != nil {
		t.Fatal(e)
	}
	inline.Limit = 0
	if _, e = CompileLanguages(spec); e == nil {
		t.Fatal("accepted missing bound")
	}
	var r languageCursor
	for _, tc := range []struct {
		data         string
		view         int
		start, end   int
		match, other bool
		status       GrammarStatus
	}{
		{"hi\x8c\x02ab\x8c\x02cd?.", 0, 2, 12, true, false, 0},
		{"\xe2\x8c\x80", 0, 0, 0, false, false, 0},
		{"\xe2\x8c", 0, 1, 2, false, false, 0},
		{"\xc2\x8c!\x8c\x01a\x8c\x01d?.", 0, 3, 11, false, true, 0},
		{"hi\x8c\x02ab\x8c\x02%63d?.", 0, 2, 14, false, false, 0},
		{"hi\x8c\x02ab\x8c\x02%63d?.", 1, 2, 12, true, false, 0},
		{"%8c%02ab%8c%02cd?.", 1, 0, 10, true, false, 0},
		{"hi\x8c\x02ab\x8c\x02cd?      ", 0, 2, 14, true, false, Truncated},
		{"hi", 1, 0, 0, false, false, 0},
	} {
		r.reset(p)
		for j := 0; j < len(tc.data); j++ {
			r.push(tc.data[j])
		}
		r.finish()
		f, ok := r.facts(tc.view, len(tc.data))
		x := f.Inline
		if x.Operands.Unbound != (tc.end == 14 && !tc.match) {
			t.Errorf("view %d unbound %+v", tc.view, x)
		}
		if !ok || x.Start != tc.start || x.End != tc.end || x.Operands.Matched != tc.match || x.Operands.Other != tc.other || x.Status != tc.status {
			t.Errorf("%q view %d got %+v", tc.data, tc.view, x)
		}
	}
}
