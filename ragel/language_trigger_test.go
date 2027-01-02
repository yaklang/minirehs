package ragel

import "testing"

func TestContinuationTriggerUnion(t *testing.T) {
	words := languageWords(t)
	long, err := CompileASCIIClassifier([]string{"cdabx"}, 24)
	if err != nil {
		t.Fatal(err)
	}
	short, err := CompileASCIIClassifier([]string{"x"}, 8)
	if err != nil {
		t.Fatal(err)
	}
	after := make([]AfterTerm, 16)
	for i := range after {
		after[i] = AfterTerm{Trigger: 3, Offset: uint8(i), Form: short}
	}
	after[1] = AfterTerm{Trigger: 1, Form: long, Offset: 1, NonOverlapping: true}
	after[2] = AfterTerm{Trigger: 1, Form: long, Offset: 2}
	after[3] = AfterTerm{Trigger: 2, Form: short, Offset: 3}
	after[4] = AfterTerm{Trigger: 1, Form: short, Offset: 4, First: true}
	p, err := CompileLanguages(LanguageSpec{Terms: words, After: after})
	if err != nil {
		t.Fatal(err)
	}
	after[0].Trigger = 0
	var r languageCursor
	for _, tc := range []struct {
		text string
		want uint64
	}{
		{"abcdabx", 0xffff &^ 0x1c},
		{"abx", 0xffff &^ 0x0e},
		{"cdx", 0xffff &^ 0x16},
		{"abxx", 0xffff &^ 0x0e},
		{"bcd", 0},
	} {
		r.reset(p)
		for i := range tc.text {
			r.push(tc.text[i])
		}
		r.finish()
		f, ok := r.facts(0, len(tc.text))
		if !ok || f.After != tc.want {
			t.Errorf("%q: got %#x, expected %#x", tc.text, f.After, tc.want)
		}
	}
	if _, err = CompileLanguages(LanguageSpec{Terms: words, After: append(after[1:], after[1], after[1])}); err == nil {
		t.Fatal("accepted too many independent continuations")
	}
}

func TestContinuationOrderedAcceptances(t *testing.T) {
	a, err := CompileASCIIClassifier([]string{"x", "x|y", "x|z"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	sub := AfterTerm{Trigger: 1, Form: a}
	p, err := CompileLanguages(LanguageSpec{Terms: languageWords(t), After: []AfterTerm{sub, sub}, FirstAfter: 6})
	if err != nil {
		t.Fatal(err)
	}
	var c languageCursor
	for _, test := range []struct {
		text                 string
		all, first, repeated uint64
	}{
		{"abx", 7, 6, 0}, {"abyabxabx", 7, 2, 7}, {"abzaby", 6, 4, 0}, {"abzabz", 4, 4, 4}, {"ab", 0, 0, 0},
	} {
		c.reset(p)
		for i := range test.text {
			c.push(test.text[i])
		}
		c.finish()
		f, ok := c.facts(0, len(test.text))
		if !ok || f.After != test.all || f.FirstAfter != test.first || f.RepeatedAfter != test.repeated {
			t.Errorf("%q: outputs %d first %d repeated %d", test.text, f.After, f.FirstAfter, f.RepeatedAfter)
		}
	}
}
