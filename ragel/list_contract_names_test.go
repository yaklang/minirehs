package ragel

import (
	"strings"
	"testing"
)

func contractNamedSchema() ListSchema {
	s := contractListSchema()
	s.Fields.NameContains = []string{"cat", "bird"}
	s.Fields.NameExact = []string{"Key", "Nine"}
	s.Fields.NameSpecial = "/"
	s.Fields.BarePrefixes = []string{"label"}
	return s
}

func TestListContractNamePatterns(t *testing.T) {
	p := contractList(t, contractNamedSchema())
	for _, tc := range []struct {
		name  string
		match bool
	}{
		{"aCatx", true}, {"ca", false}, {"BIrD", true}, {"a/b", true}, {"Key", true}, {"key", false}, {"catKey", true},
		{"Nine", true}, {"nine", false}, {"Key2", false}, {"PreKey", false}, {"PreNine", false}, {"cKey", false}, {"x.Y2_a", false},
	} {
		b := []byte(tc.name + "@123")
		es := contractBatch(p, b)
		if len(es) != 1 || es[0].NameMatch != tc.match {
			t.Fatalf("name %q: %+v", tc.name, es)
		}
		if tc.name == "x.Y2_a" && es[0].NameShape != 0x02020101 {
			t.Fatalf("shape %x", es[0].NameShape)
		}
		contractCuts(t, p, b, es)
	}
	raw := []byte("label: first| | LABEL \t: second| label : | label x: value|label::value|label: x@y")
	es := contractBatch(p, raw)
	if len(es) != 6 {
		t.Fatal("labels", len(es))
	}
	for i, prefix := range []bool{false, true, false, false, true, false} {
		if es[i].BarePrefix != prefix {
			t.Fatal("prefix", i, es[i].ListPair)
		}
	}
	contractCuts(t, p, raw, es)
}

func TestListContractDeclarations(t *testing.T) {
	for i, bad := range []ListSpec{
		{NameExact: []string{""}}, {NameSpecial: "ü"}, {NameContains: []string{"@"}}, {NameExact: []string{"a|b"}},
		{NameContains: []string{strings.Repeat("a", 64)}, NameSpecial: "_"},
		{NameExact: []string{strings.Repeat("b", 65)}}, {BarePrefixes: []string{"f:a"}},
	} {
		bad.Syntax = contractListSchema().Fields.Syntax
		if _, err := CompileListSchema(ListSchema{Fields: bad}); err == nil {
			t.Fatalf("invalid key declaration %d", i)
		}
	}
	for i, edit := range []func(*ListSchema){
		func(s *ListSchema) { s.ExtraForms = &ASCIIClassifier{} },
		func(s *ListSchema) { s.MaxExtraBytes = -1 },
		func(s *ListSchema) { s.Fragment.Grammar.Rules = []Production{{ID: 1, Test: Always(), Export: true}} },
		func(s *ListSchema) { s.Fragment.Grammar.Triggers = []Trigger{{Always(), ProjectGroups}} },
		func(s *ListSchema) { s.Fields.Syntax.NameBytes = "" },
		func(s *ListSchema) { s.Fields.Syntax.Assign = '|' },
		func(s *ListSchema) { s.Fields.Syntax.Separator = 'a' },
		func(s *ListSchema) { s.Fields.Syntax.Trim += "@" },
		func(s *ListSchema) { s.Fields.Syntax.Prefix = '|' },
		func(s *ListSchema) { s.Fields.Syntax.Quote = '\t' },
	} {
		s := contractListSchema()
		edit(&s)
		if _, err := CompileListSchema(s); err == nil {
			t.Fatal("accepted declaration", i)
		}
	}
	if _, err := CompileListNames(contractListSchema(), nil); err == nil {
		t.Fatal("accepted missing name projection")
	}
}

func TestListContractNameProjection(t *testing.T) {
	keys, err := CompileTextPlan(TextSpec{Forms: contractForms(t, "(?i:one|word|twins)", "w.*", "two", "x*"), Words: []Word{
		{ID: 1, Match: WordPrefix, Text: "w", Class: 1}, {ID: 2, Match: WordExact, Text: "Word", Class: 2},
		{ID: 3, Match: WordContains, Text: "Or", Class: 4, FoldASCII: true}, {ID: 4, Match: WordSuffix, Text: "rd", Class: 8},
		{ID: 5, Match: WordContains, Text: strings.Repeat("a", 53), Class: 16}, {ID: 6, Match: WordContains, Text: "OrD", Class: 32},
		{ID: 7, Match: WordSuffix, Text: "tail", Class: 64}, {ID: 64, Match: WordExact, Text: "twins", Class: 128},
	}})
	if err != nil {
		t.Fatal(err)
	}
	s := contractNamedSchema()
	for _, fragment := range []Schema{{}, {Words: []Word{{ID: 1, Text: "frag", Match: WordPrefix, Class: 1}, {ID: 2, Text: "end", Match: WordSuffix, Class: 2}},
		Grammar: Grammar{Rules: []Production{When(1, HasClass(1)), When(2, HasClass(2))}}}} {
		s.Fragment = fragment
		base := contractList(t, s)
		p, err := CompileListNames(s, keys)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{
			"one@1|Word@2|Word@3|two@3|frAg|word@4| wOrD@5|frag end | label: a|twins@v",
			"Word @1|@empty|w@|ord@4|wOrd|cat@2| word@x|@|a\x00word@y|ord\xff@x|ordtail@1",
			strings.Repeat("a", 54) + "tail@ok|Word|two|label  : test|Order@1| orphan| end",
		} {
			raw := []byte(text)
			want := contractBatch(base, raw)
			for i, e := range want {
				if e.Equal >= 0 {
					_, cl, forms := keys.ClassifyString(text[e.Start:e.Equal])
					want[i].NameKnown, want[i].NameClasses, want[i].NameForms = true, cl, forms
				}
			}
			contractCuts(t, p, raw, want)
		}
	}
}

func TestListContractFactoredNameForms(t *testing.T) {
	keys, err := CompileTextPlan(TextSpec{Words: []Word{
		{ID: 1, Match: WordContains, Text: strings.Repeat("a", 38), Class: 1}, {ID: 2, Match: WordSuffix, Text: "end", Class: 2},
	}})
	if err != nil {
		t.Fatal(err)
	}
	f := contractForms(t, "[a-z]{1,68}", "z*", "(?i:end)")
	for _, bad := range []*ASCIIClassifier{nil, {}} {
		if _, err := keys.WithForms(bad); err == nil {
			t.Fatal("accepted invalid forms")
		}
	}
	if _, err := (*TextPlan)(nil).WithForms(f); err == nil {
		t.Fatal("accepted nil plan")
	}
	with, err := keys.WithForms(f)
	if err != nil || keys.forms != nil || with.contains != keys.contains || with.fields != keys.fields {
		t.Fatal("immutable lexicon", err)
	}
	base, err := CompileListNames(contractListSchema(), keys)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileListNames(contractListSchema(), with)
	if err != nil {
		t.Fatal(err)
	}
	if p.compact == nil || base.compact == nil || p.compact.nameSide != f || base.compact.nameSide != nil ||
		len(p.compact.out) != len(base.compact.out) || len(p.compact.out) > 1024 {
		t.Fatal("unbounded name product")
	}
	for _, text := range []string{
		"z@1| @empty| z@2| zz @a| aZ| eNd@z| end@1| z界@z| a@\tz| end",
		strings.Repeat("a", 38) + "@v|" + strings.Repeat("a", 65) + "end@x| " + strings.Repeat("a", 69) + "@n|",
	} {
		raw := []byte(text)
		want := contractBatch(base, raw)
		for i, e := range want {
			if e.Equal >= 0 {
				want[i].NameForms = f.Classify(raw[e.Start:e.Equal])
			}
		}
		contractCuts(t, p, raw, want)
	}
}
