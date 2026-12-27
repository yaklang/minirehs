package ragel

import (
	"strings"
	"testing"
)

func TestPhraseWindowEvidence(t *testing.T) {
	words := &PhraseWords{Quotes: "'\""}
	spec := PhraseSpec{MaxBytes: 512, Separators: " ", States: []PhraseState{
		{Name: "item", Words: words, SkipSeparators: true,
			Windows: []PhraseWindow{
				{After: "(?i:page://)", Before: "/?", Qualified: true},
				{After: "[^?]+[?]", Min: 2, Max: 5, Pattern: "v-[0-9]+"},
				{Before: ":", Pattern: "(?i:page)"},
			}, Rules: []PhraseRule{
				{Pattern: "(?s:.+)", Windows: 7, Output: 1},
				{Pattern: "(?s:.+)", Windows: 1, Next: "item", Entered: 4},
			}},
	}}
	p, err := CompilePhrase(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.States[0].Windows[0].After = "("
	for i, tc := range []struct{ v, host, tail string }{
		{"page://a.b?v-7", "a.b", "v-7"},
		{" 'Page://a.b/file name?v-8'", "a.b", "v-8"},
		{"page://first.example/p?v-8  page://b.c.d?v-345", "b.c.d", "v-345"},
		{"page://a.b/f?v-7 page://a.b/f", "", ""},
		{"page://a..b?v-7", "", ""}, {"page://?v-7", "", ""}, {"page://a.b?", "", ""},
		{"page://a.b?x?v-12", "", ""}, {"page://a.b?v-7890", "", ""},
		{"page://" + strings.Repeat("e", 64) + ".example?v-7", "", ""},
		{"page://" + strings.Repeat("x.", 127) + "a?v-5", "", ""},
	} {
		b := []byte(tc.v)
		for j := 0; j <= len(b); j++ {
			r := p.Start()
			r.Feed(b[:j], false)
			f := r.Feed(b[j:], true)
			left, right, ok := r.Window(0)
			lo, hi, tail := r.Window(1)
			if ok != (tc.host != "") || ok != tail || (f.Output == 1) != ok || string(b[left:right]) != tc.host || string(b[lo:hi]) != tc.tail {
				t.Fatalf("case %d split %d facts %+v spans [%d,%d) [%d,%d)", i, j, f, left, right, lo, hi)
			}
		}
	}
}

func TestPhraseWindowCompilerRejectsInvalid(t *testing.T) {
	for _, w := range []PhraseWindow{
		{After: "x*"}, {Pattern: "["}, {After: "["}, {Before: "\xff"}, {Min: 2, Max: 1}, {Max: 80},
	} {
		spec := phraseFixture()
		spec.States[0].Windows = []PhraseWindow{w}
		if _, err := CompilePhrase(spec); err == nil {
			t.Fatalf("accepted %+v", w)
		}
	}
	spec := phraseFixture()
	spec.States[0].Rules[0].Windows = 2
	if _, err := CompilePhrase(spec); err == nil {
		t.Fatal("missing window")
	}
}

func TestPhraseImmediateBoundedTransition(t *testing.T) {
	spec := PhraseSpec{Separators: " ", Reject: "\n", MaxBytes: 64, States: []PhraseState{
		{Name: "entry", Rules: []PhraseRule{
			{Pattern: "leaf=", Immediate: true, Next: "tail", Entered: 2},
			{Pattern: "leaf=x", Immediate: true, Next: "tail", Entered: 4},
		}},
		{Name: "tail", Windows: []PhraseWindow{{Before: ")", Trim: true, Min: 1, Max: 3}}, Rules: []PhraseRule{{Pattern: "(?s:.*)[)]", Output: 1, Windows: 1}}},
	}}
	p, err := CompilePhrase(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ v, w string }{
		{"leaf=x)", "x"}, {"leaf= oak   )", "oak"}, {"leaf= \t )", ""}, {"leaf=  moss )", ""}, {"leaf=x\n)", ""},
		{"leaf=  a b\t)", "a b"}, {"leaf= a  b )", ""},
	} {
		b := []byte(tc.v)
		for i := 0; i <= len(b); i++ {
			r := p.Start()
			r.Feed(b[:i], false)
			f := r.Feed(b[i:], true)
			lo, hi, ok := r.Window(0)
			if (f.Output != 0) != (tc.w != "") || f.Entered != 2 || ok != (tc.w != "") || string(b[lo:hi]) != tc.w {
				t.Fatal(i, tc, f, lo, hi)
			}
		}
	}
	spec.States[0].Rules[0].Pattern = "a*"
	if _, err = CompilePhrase(spec); err == nil {
		t.Fatal("accepted zero-width branch")
	}
}
