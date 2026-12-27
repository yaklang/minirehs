package ragel

import (
	"strings"
	"testing"
)

func referenceSpec() PhraseSpec {
	word := &PhraseWords{Quotes: "'\"", RejectQuoted: "\t"}
	return PhraseSpec{MaxBytes: 512, Separators: " \t", States: []PhraseState{
		{Name: "label", Words: word, Reference: RememberWord, Rules: []PhraseRule{
			{Pattern: "[a-zA-Z, ]+", On: ",", Next: "same"},
			{Pattern: "[a-zA-Z, ]+", On: ":", Next: "another"},
		}},
		{Name: "another", Words: word, Reference: RememberWord, SkipSeparators: true, Rules: []PhraseRule{
			{Pattern: "[a-zA-Z, ]+", Next: "same"},
		}},
		{Name: "same", Words: word, Reference: RequireSameWord, SkipSeparators: true, Rules: []PhraseRule{
			{Pattern: "[a-zA-Z, ]+", On: ",", Next: "same", Output: 1},
		}},
	}}
}
func TestPhraseBoundReference(t *testing.T) {
	p, err := CompilePhrase(referenceSpec())
	if err != nil {
		t.Fatal(err)
	}
	x := strings.Repeat("a", 255)
	for i, tc := range []struct {
		input  string
		accept bool
	}{
		{"Label,Label", true}, {"Label, Label", true}, {"Label, label", false},
		{"Label,Label,Label", true}, {"Label,Lab,Label", false},
		{"Lab,Label", false}, {"Label,Lab", false}, {"Label,Label ", false},
		{"'Leaf, blue',\"Leaf, blue\"", true}, {"a: b b", true}, {"a: b a", false},
		{"'a\tb','a\tb'", false}, {"a,,a", false}, {",", false},
		{x + "," + x, true}, {x + "a," + x, false}, {x + "," + x + "a", false},
	} {
		b := []byte(tc.input)
		for k := 0; k <= len(b); k++ {
			r := p.Start()
			r.Feed(b[:k], false)
			r.Facts()
			f := r.Feed(b[k:], true)
			if f.Status != 0 || (f.Output == 1) != tc.accept {
				t.Fatalf("case %d at %d got %+v", i, k, f)
			}
		}
	}
	r := p.Start()
	if f := r.Feed([]byte(x+"x,"+x+"x"), true); f.Status != Overflow {
		t.Fatalf("expected overflow, got %+v", f)
	}
	e, _ := p.Entry("same")
	r = e.Start()
	if f := r.Feed([]byte("Leaf"), true); f.Output != 0 {
		t.Fatal("unbound comparison")
	}
	b := []byte("green,green")
	if testing.AllocsPerRun(500, func() { r := p.Start(); r.Feed(b, true) }) != 0 {
		t.Fatal("allocated")
	}
}

func TestPhraseInvalidReference(t *testing.T) {
	for i, fn := range []func(*PhraseSpec){
		func(s *PhraseSpec) { s.MaxBytes = 513 },
		func(s *PhraseSpec) { s.States[2].Reference = 0 },
		func(s *PhraseSpec) { s.States[2].Reference = 3 },
		func(s *PhraseSpec) { s.States[2].Words = nil },
		func(s *PhraseSpec) { s.States[2].Rules[0].On = " " },
		func(s *PhraseSpec) { s.States[2].Rules[0].On = "'" },
		func(s *PhraseSpec) { s.States[2].Rules[0].Next = "" },
		func(s *PhraseSpec) { s.States[2].Words.RejectQuoted = "\"" },
		func(s *PhraseSpec) { s.States[0].Rules[0].Immediate = true; s.States[0].Rules[0].Quoting = WordBare },
	} {
		s := referenceSpec()
		fn(&s)
		if _, err := CompilePhrase(s); err == nil {
			t.Fatalf("invalid reference %d accepted", i)
		}
	}
}
