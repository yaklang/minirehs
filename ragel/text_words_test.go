package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestWordClassesExactEnds(t *testing.T) {
	forms, err := CompileASCIIClassifier([]string{"(?i:ab|b|abbb)", "ab", "[aAbB]*", "a[bB].*"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(741))
	for pass := 0; pass < 64; pass++ {
		spec := []Word{
			{ID: 1, Class: 1, Match: WordPrefix, Text: "aB", FoldASCII: true},
			{ID: 2, Class: 2, Match: WordContains, Text: "BB"},
			{ID: 3, Class: 4, Match: WordExact, Text: "ab"},
			{ID: 4, Class: 8, Match: WordSuffix, Text: "B", FoldASCII: true},
			{ID: 64, Class: 16, Match: WordSuffix, Text: "\xffb"},
		}
		if pass%3 == 0 {
			spec = append(spec, Word{ID: 63, Class: 32, Match: WordBoundary, Text: "b"})
		}
		alphabet := "aAbB0.\xff\x00"
		random := func(n int) string {
			raw := make([]byte, n)
			for i := range raw {
				raw[i] = alphabet[r.Intn(len(alphabet))]
			}
			return string(raw)
		}
		for i := 0; i < pass%12; i++ {
			spec = append(spec, Word{ID: WordID(5 + i), Class: 1 << uint(i+6), Text: random(1 + r.Intn(19)), FoldASCII: r.Intn(2) > 0, Match: WordMatch(r.Intn(4))})
		}
		if pass%7 == 0 {
			spec = append(spec, Word{ID: 62, Text: strings.Repeat("x", 64), Match: WordExact, FoldASCII: true})
		}
		if pass == 1 {
			spec = nil
		} else if pass == 2 {
			spec = spec[1:2]
		}
		p, err := CompileTextPlan(TextSpec{Words: spec, Forms: forms})
		if err != nil {
			t.Fatal(err)
		}
		// Force the ordinary streaming AC path as the independent oracle.
		ref := new(TextPlan)
		if err := ref.lex.compile(spec); err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"", "a", "ab", "Ab", "abBB", "Bab", "aab", "ab.", "bb.\xffb", strings.Repeat("X", 64), random(127), random(43), random(9)} {
			b := []byte(s)
			want := ref.Start(nil)
			want.Feed(b, true, nil)
			ids, cl := p.WordClasses(s)
			id2, cl2, whole := p.ClassifyString(s)
			if id2 != ids || cl2 != cl || whole != forms.Classify(b) {
				t.Fatalf("pass %d %q joint %x, %x, %x", pass, s, id2, cl2, whole)
			}
			if ids != want.Words || cl != want.Classes {
				t.Fatalf("pass %d %q got %x,%x want %x,%x", pass, s, ids, cl, want.Words, want.Classes)
			}
			for cut := 0; cut <= len(b); cut++ {
				got := p.Start(nil)
				got.Feed(b[:cut], false, nil)
				if st := got.Feed(b[cut:], true, nil); st != 0 || got.Words != ids || got.Classes != cl || got.Forms != whole || got.Mask != want.Mask {
					t.Fatalf("pass %d cut %d %q %x,%x", pass, cut, s, got.Words, got.Classes)
				}
			}
		}
	}
}
