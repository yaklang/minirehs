package ragel

import (
	"strings"
	"testing"
)

func TestCookiePhrasesAndMarkedTails(t *testing.T) {
	plan, err := CompilePhrase(phraseFixture())
	if err != nil {
		t.Fatal(err)
	}
	g, _ := cookieCompareFixture(t)
	forms, err := CompileASCIIClassifier([]string{"[a-zA-Z0-9! ]+!", "[a-zA-Z0-9! ]+", "[a-zA-Z0-9! ]*[a-zA-Z0-9!]"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	slice, err := CompileASCIIClassifier([]string{".+"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	g, err = g.WithFragmentSuffixes(CookieFragmentSuffix{After: 3, Plan: CookieFragmentPlan{First: 7, Forms: forms}, Span: CookieSuffixSpan{Begin: 2, Mark: 4, Previous: true, Forms: slice}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := g.WithFragmentPhrases(plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.WithFragmentPhrases(plan); err == nil || g.compact.phrase != nil {
		t.Fatal("bad attachment lifecycle")
	}
	raw := []byte("paper label;album old Sky  ;note paper Red !;note paper old with 42 Blue!!!;note paper leaf!=value;album old blue=red;note album item  !   ;paper green 19;note blue 234!;paper " + strings.Repeat("x", 61) + ";paper end")
	var expected []CookieEvent
	q := g.Read(raw)
	var e CookieEvent
	oracle := func(data []byte) PhraseFacts { r := plan.Start(); return r.Feed(data, true) }
	for q.Next(&e, nil, false) {
		if !e.First && e.Equal < 0 {
			v := raw[e.Start:e.End]
			e.FragmentPhrase = oracle(v)
			if x := e.FragmentSpan; x.Start > 0 {
				e.SpanPhrase = oracle(v[x.Start:x.End])
			}
		}
		expected = append(expected, e)
	}
	if len(expected) != 11 || expected[2].SpanPhrase.Entered != 1 || expected[6].SpanPhrase.Output != 1 || expected[9].FragmentPhrase.Status != Overflow {
		t.Fatal("bad fixture", len(expected))
	}
	q = p.Read(raw)
	for i, want := range expected {
		if !q.Next(&e, nil, false) || e != want {
			t.Fatalf("case %d whole %+v/%+v tail %+v/%+v", i, e.FragmentPhrase, want.FragmentPhrase, e.SpanPhrase, want.SpanPhrase)
		}
	}
	checkCookieDetailCuts(t, p, raw, expected)
	if a := testing.AllocsPerRun(100, func() {
		c := p.Read(raw)
		for c.Next(&e, nil, false) {
		}
	}); a != 0 {
		t.Fatal("allocations", a)
	}
}

func TestCookiePhraseDeadAfterSpace(t *testing.T) {
	p, err := CompilePhrase(PhraseSpec{MaxBytes: 12, Separators: " ", States: []PhraseState{
		{Name: "colour", Rules: []PhraseRule{{Pattern: "blue", Output: 1}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	g, _ := cookieCompareFixture(t)
	g, err = g.WithFragmentPhrases(p)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("paper label;blue   ;blue  note;blue x  ;blue with notes;blue=x;blue")
	r := g.Read(raw)
	var expected []CookieEvent
	var e CookieEvent
	for r.Next(&e, nil, false) {
		if !e.First && e.Equal < 0 {
			f := p.Start()
			if v := f.Feed(raw[e.Start:e.End], true); v != e.FragmentPhrase {
				t.Fatalf("item %d: got %+v, want %+v", len(expected), e.FragmentPhrase, v)
			}
		}
		expected = append(expected, e)
	}
	if len(expected) != 7 || expected[1].FragmentPhrase.Output != 1 || expected[4].FragmentPhrase.Status != Overflow {
		t.Fatal("bad fixture")
	}
	checkCookieDetailCuts(t, g, raw, expected)
}
