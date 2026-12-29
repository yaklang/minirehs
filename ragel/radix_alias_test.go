package ragel

import "testing"

func TestRadixAliasOnDemand(t *testing.T) {
	terms := languageWords(t)
	lex, err := CompileBinaryLexicon(BinarySpec{Terms: terms, Prefixes: [][]string{{"a", "b", "c"}}})
	if err != nil {
		t.Fatal(err)
	}
	heads, err := CompileASCIIClassifier([]string{"(?s:.*)YWJj"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	records := RadixRecords{Widths: [64]uint8{4}, Views: 3, Records: 3, MaxEncoded: 128, Decode: lex, AliasFrom: ' ', AliasTo: '+', StopPair: '-'}
	records.Ignore[0] = 1 << ' '
	decl := LanguageSpec{Terms: terms, Prefix: &LanguageHead{Starts: heads}, Records: &records, Views: []LanguageView{{Percent: CompilePercentPlan(PercentOptions{AllowMalformed: true})}}}
	plan, err := CompileLanguages(decl)
	if err != nil {
		t.Fatal(err)
	}
	var c languageCursor
	s := &flowActionReader{plan: &FlowActionPlan{languages: plan}}
	s.lang[0] = &c
	a := FlowActions{state: s}
	run := func(src string) {
		c.reset(plan)
		for i := range src {
			c.push(src[i])
		}
		if _, yes := a.AlternateRecord(0, 0, 0); yes {
			t.Fatal("uncommitted fork")
		}
		c.finish()
	}
	run("YWJjQXY=")
	if _, yes := a.AlternateRecord(0, 0, 0); yes || a.RecordStats().Alternates != 0 {
		t.Fatal("alias activated without a trigger")
	}
	run("YWJj QXY=")
	first, _, ok := a.RecordEvidence(0, 0, 0)
	other, yes := a.AlternateRecord(0, 0, 0)
	if !ok || !yes || first.Symbols != 7 || other.Symbols != 8 || first.Decoded.Bytes != 5 || other.Decoded.Bytes != 6 {
		t.Fatal(first.Symbols, other.Symbols)
	}
	if st := a.RecordStats(); st.Records != 1 || st.Alternates != 1 || st.Symbols != 11 || st.Decoded != 8 {
		t.Fatalf("shared prefix charged twice: %+v", st)
	}
	run("YWJj+QXY=")
	match, _, _ := a.RecordEvidence(0, 0, 0)
	if match != other {
		t.Fatal("alternative differs from an explicit digit")
	}
	run("YWJj QXY%55")
	a0, _ := a.AlternateRecord(0, 0, 0)
	a1, ok := a.AlternateRecord(0, 1, 0)
	if !ok || a0.Symbols != 8 || a1.Symbols != 9 || a1.End != 9 {
		t.Fatal("late view binding lost the fork", a0.Symbols, a1.Symbols, a1.End)
	}
	run("YWJjA--BC!YWJj XYY!YWJj-")
	for i, n := range []int{5, 7, 5} {
		entry, count, committed := a.RecordEvidence(0, 0, i)
		if !committed || count != 3 || entry.Symbols != n {
			t.Fatalf("record %d count %d symbols %d", i, count, entry.Symbols)
		}
		_, active := a.AlternateRecord(0, 0, i)
		if active != (i == 1) {
			t.Fatalf("leaked candidate at %d", i)
		}
	}
	run("YWJjXY-A")
	v, n, ok := a.RecordEvidence(0, 0, 0)
	if !ok || n != 1 || v.Symbols != 8 || v.End != 8 || a.RecordStats().Alternates != 0 {
		t.Fatal("lone digit or reused lane")
	}
	for _, bad := range []RadixRecords{
		{Views: 1, Widths: records.Widths, Records: 1, MaxEncoded: 32, Decode: lex, StopPair: '.'},
		{Views: 1, Widths: records.Widths, Records: 1, MaxEncoded: 32, Decode: lex, AliasFrom: ' ', AliasTo: '+'},
	} {
		decl.Records = &bad
		if _, err := CompileLanguages(decl); err == nil {
			t.Fatal("accepted contradictory syntax")
		}
	}
}
