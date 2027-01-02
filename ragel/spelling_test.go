package ragel

import (
	"hash/fnv"
	"strings"
	"testing"
)

func spellingRef(p *TextPlan, key string) SpellingFacts {
	h := fnv.New64a()
	h.Write([]byte("x:"))
	h.Write([]byte(key))
	_, classes, forms := p.ClassifyString(key)
	return SpellingFacts{Hash: h.Sum64(), Classes: classes, Forms: forms, Present: true}
}

func TestKeySpelling(t *testing.T) {
	vocab, err := CompileTextPlan(TextSpec{Forms: contractForms(t, "(?i:alpha|v)", "[a-z]+", "x\\+y"), Words: []Word{
		{ID: 1, Text: "P", Class: 1, Match: WordContains, FoldASCII: true},
		{ID: 2, Text: "v", Class: 2, Match: WordExact},
		{ID: 3, Text: "x", Class: 4, Match: WordPrefix},
		{ID: 4, Text: "ha", Class: 8, Match: WordSuffix},
	}})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := CompileSpelling("x:", vocab)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := CompileFormPlan(FormSpec{})
	if err != nil {
		t.Fatal(err)
	}
	p := plain.WithKeySpelling(sub)
	raw := []byte("x+y=v&ALPHA=1&&alphaz=&v=x=y&V=v&x%2By=x&=a&alpha&" + strings.Repeat("p", 512) + "ha=a&tail")
	var pairs []FormPair
	var f FormPair
	c := p.Read(raw)
	for c.Next(&f, nil) {
		end := f.Equal
		if end < 0 {
			end = f.End
		}
		key := string(raw[f.Start:end])
		want := spellingRef(vocab, key)
		if got := sub.ReadString(key); got != want || f.Spelling != want {
			t.Fatalf("key %d want %+v got %+v joined %+v", f.Start, want, got, f.Spelling)
		}
		pairs = append(pairs, f)
	}
	if len(pairs) != 11 {
		t.Fatal(len(pairs))
	}
	c = plain.Read(raw)
	if !c.Next(&f, nil) || f.Spelling.Present {
		t.Fatal("subscription mutated original")
	}
	for _, width := range []int{1, 2, 3, 8, 17, 128, len(raw)} {
		var r FormReader
		if err := r.Reset(p, 0, FormComponents{}, nil); err != nil {
			t.Fatal(err)
		}
		n := 0
		for at := 0; at < len(raw); {
			end := min(at+width, len(raw))
			var e FormEvent
			used, ok, err := r.Next(raw[at:end], end == len(raw), &e)
			if err != nil || used <= 0 {
				t.Fatal(width, at, err)
			}
			if ok {
				if n >= len(pairs) || e.FormPair != pairs[n] {
					t.Fatalf("form split %d event %d", width, n)
				}
				n++
			}
			at += used
		}
		if n != len(pairs) {
			t.Fatal(width, n)
		}
	}
	list, err := CompileListNames(contractListSchema(), vocab)
	if err != nil {
		t.Fatal(err)
	}
	src := []byte("x+y@q| ALPHA@d|alpha |v@1|V@2|@empty|xp@a|alpha @t|v")
	l := list.WithNameSketch("x:")
	for _, width := range []int{1, 2, 5, 8, len(src)} {
		reader := l.Reader(nil)
		n := 0
		for at := 0; at < len(src); {
			end := min(at+width, len(src))
			var e ListEvent
			used, ok := reader.Next(src[at:end], end == len(src), false, &e)
			if used <= 0 {
				t.Fatal(width, at)
			}
			at += used
			if !ok {
				continue
			}
			n++
			if e.Equal < 0 {
				if e.SketchKnown || e.NameSketch != 0 {
					t.Fatal("fragment inherited sketch")
				}
				continue
			}
			want := spellingRef(vocab, string(src[e.Start:e.Equal]))
			if !e.SketchKnown || !e.NameKnown || want.Hash != e.NameSketch || want.Classes != e.NameClasses || want.Forms != e.NameForms {
				t.Fatalf("list split %d event %d %+v vs %d %d %d", width, n, want, e.NameSketch, e.NameClasses, e.NameForms)
			}
		}
		if n != 9 {
			t.Fatal(width, n)
		}
	}
	if n := testing.AllocsPerRun(100, func() {
		cur := p.Read(raw)
		for cur.Next(&f, nil) {
		}
	}); n != 0 {
		t.Fatal(n)
	}
}
func TestSpellingCompileLimits(t *testing.T) {
	p, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "x", Match: WordBoundary}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = CompileSpelling("", p); err == nil {
		t.Fatal("accepted an unsupported boundary")
	}
	noWords, err := CompileSpelling("x:", nil)
	if err != nil || !noWords.ReadString("").Present {
		t.Fatal("empty key must commit")
	}
}
