package ragel

import (
	"testing"
)

func TestPhraseWordPartition(t *testing.T) {
	words := &PhraseWords{Quotes: "'\"", EmbeddedAfter: ":", Reject: "#", Max: 3}
	spec := PhraseSpec{
		MaxBytes: 160, Separators: " \t",
		States: []PhraseState{
			{Name: "a", Words: words, SkipSeparators: true, Rules: []PhraseRule{
				{Pattern: "next", Next: "a", Entered: 1},
				{Pattern: "note", Output: 1, Quoting: WordBare},
				{Pattern: "note", Output: 2, Quoting: WordQuoted},
				{Pattern: "note", Output: 4, Quoting: WordSingleQuoted},
				{Pattern: " +a[ #]+b *", Output: 8},
				{Pattern: "word:\"a b\"", Output: 16, Quoting: WordBare},
				{Pattern: ".*", Output: 32},
			}},
		},
	}
	p, err := CompilePhrase(spec)
	if err != nil {
		t.Fatal(err)
	}
	words.Max = 1
	for _, tt := range []struct {
		raw    string
		result uint64
	}{
		{"note", 33}, {"\t\t'note'", 38}, {"next   \"note\"", 34}, {"'next' next note", 33},
		{"next next next note", 0}, {"next ' a b  '", 40}, {"' a#b'", 40}, {"   a#b ", 0},
		{"word:\"a b\"", 48}, {"word:\"a b\"c", 0}, {"next ''", 0}, {"\"\"x", 0},
		{"note'quoted'", 0}, {"'note", 0}, {"'note' x", 0}, {"'note' ", 0},
		{"", 0}, {"next note note", 0}, {"next '\t  '", 32},
	} {
		data := []byte(tt.raw)
		for j := 0; j <= len(data); j++ {
			r := p.Start()
			r.Feed(data[:j], false)
			f := r.Feed(data[j:], true)
			if f.Output != tt.result || f.Status != 0 {
				t.Fatalf("%q at %d: %+v expected %d", tt.raw, j, f, tt.result)
			}
		}
	}
	for _, bad := range []PhraseWords{{Quotes: ";"}, {Max: -1}, {Reject: " "}, {Quotes: "'", EmbeddedAfter: "'"}} {
		spec.States[0].Words = &bad
		if _, err := CompilePhrase(spec); err == nil {
			t.Fatal("bad words grammar", bad)
		}
	}
}

func TestPhraseEntryHasIndependentCursor(t *testing.T) {
	p, err := CompilePhrase(phraseFixture())
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := p.Entry("item")
	if !ok {
		t.Fatal("entry")
	}
	bad, ok := p.Entry("none")
	invalid := bad.Start()
	if ok || invalid.Put('a') || invalid.Facts().Status != Invalid {
		t.Fatal("invalid entry")
	}
	a, b := entry.Start(), entry.Start()
	for _, c := range []byte("old ") {
		if !a.Put(c) {
			t.Fatal("left entry early")
		}
	}
	a.Put('x')
	b.Put('Y')
	b.Put('e')
	b.Put('a')
	if b.Facts().Output != 1 {
		t.Fatal("short word crossed minimum width")
	}
	b.Put('r')
	if a.Facts() != (PhraseFacts{Entered: 2, Output: 1}) || b.Facts() != (PhraseFacts{Output: 3}) {
		t.Fatal("source state crossed entries", a.Facts(), b.Facts())
	}
	if v := a.Feed(nil, true); v != (PhraseFacts{Entered: 2, Output: 1}) || a.Put('X') || a.Active() {
		t.Fatal("sealed reader", v)
	}
}
