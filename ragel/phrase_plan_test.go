package ragel

import (
	"strings"
	"testing"
)

func phraseFixture() PhraseSpec {
	return PhraseSpec{Separators: " \t", MaxBytes: 64, States: []PhraseState{
		{Name: "begin", Rules: []PhraseRule{
			{Pattern: "album|paper", Next: "item", Entered: 1},
			{Pattern: "paper", Next: "option", Entered: 8},
			{Pattern: "paper.*", Output: 16},
			{Pattern: "blue", Next: "same", Entered: 4},
		}},
		{Name: "item", SkipSeparators: true, Rules: []PhraseRule{
			{Pattern: "old", Next: "item", Entered: 2},
			{Pattern: "with", Next: "option"},
			{Pattern: "[A-Za-z]+", Output: 1, Max: 8},
			{Pattern: "[A-Z][a-z]+", Output: 2, Min: 4},
			{Pattern: "green [0-9]+", Output: 4},
		}},
		{Name: "option", SkipSeparators: true, Rules: []PhraseRule{{Pattern: "[0-9]+", Output: 8, Next: "item"}}},
		{Name: "same", SkipSeparators: true, Rules: []PhraseRule{{Pattern: "[0-9]+", Output: 32, Next: "item"}}},
	}}
}
func TestPhraseSharedAndSplit(t *testing.T) {
	spec := phraseFixture()
	p, err := CompilePhrase(spec)
	if err != nil {
		t.Fatal(err)
	}
	if p.States() == 0 || p.rows[2].forms != p.rows[3].forms {
		t.Fatal("identical lexical table not shared")
	}
	spec.States[1].Rules[0].Next = "deleted"
	for _, tt := range []struct {
		input           string
		entered, output uint64
	}{
		{"", 0, 0}, {"paperback", 0, 16}, {"paper one", 1, 1}, {"paper  x\t", 1, 0},
		{"album old old  Arch", 3, 3}, {"paper\twith 256", 1, 8}, {"paper  green 18", 1, 4},
		{"paper old with 3 old leaf", 3, 1}, {"blue 7", 4, 32}, {"blue 7 old   Leaf", 6, 3},
		{"paper SkY", 1, 1}, {"album Fe", 1, 1}, {"paper Fieldnotes", 1, 2},
		{"album x\xff", 1, 0}, {"paper oldish item", 1, 0}, {"album ", 1, 0},
		{"paper " + strings.Repeat("a", 58), 1, 0},
	} {
		data := []byte(tt.input)
		for i := 0; i <= len(data); i++ {
			r := p.Start()
			if st := r.Feed(data[:i], false); st != (PhraseFacts{Status: Partial | Pending}) {
				t.Fatal("partial leak", st)
			}
			if st := r.Feed(data[i:], true); st != (PhraseFacts{Entered: tt.entered, Output: tt.output}) {
				t.Fatalf("case %q cut %d got %+v", tt.input, i, st)
			}
			if st := r.Feed(nil, true); st.Status != Invalid {
				t.Fatal("second commit")
			}
		}
	}
	r := p.Start()
	r.Feed([]byte("paper old"), false)
	if f := r.Feed([]byte(strings.Repeat("a", 60)), true); f != (PhraseFacts{Status: Overflow}) {
		t.Fatal("prefix escaped overflow", f)
	}
	data := []byte("album old with 256 item")
	if n := testing.AllocsPerRun(100, func() {
		r := p.Start()
		for i := 0; i < len(data); i++ {
			r.Feed(data[i:i+1], false)
		}
		if r.Feed(nil, true).Output != 1 {
			panic("projection")
		}
	}); n != 0 {
		t.Fatal("allocations", n)
	}
}
func TestPhraseRejectInvalid(t *testing.T) {
	for i, mutate := range []func(*PhraseSpec){
		func(s *PhraseSpec) { s.MaxBytes = 0 }, func(s *PhraseSpec) { s.MaxBytes = 65536 },
		func(s *PhraseSpec) { s.States[0].Rules[0].Next = "missing" }, func(s *PhraseSpec) { s.States[0].Rules[1].Pattern = "[" },
		func(s *PhraseSpec) { s.States[1].Name = "begin" }, func(s *PhraseSpec) { s.States[0].Rules[1].Max = 100 },
		func(s *PhraseSpec) { s.Separators = "\xff" }, func(s *PhraseSpec) { s.States[2].Rules = nil },
		func(s *PhraseSpec) { s.States[0].Rules[2].Output = 0 },
	} {
		s := phraseFixture()
		mutate(&s)
		if _, err := CompilePhrase(s); err == nil {
			t.Fatal("accepted invalid plan", i)
		}
	}
}

func TestPhraseQualifiedReferences(t *testing.T) {
	// Same production, two meanings. A guard is tested on the state
	// before an edge, never on bits added by that edge.
	rules := []PhraseRule{
		{Pattern: "album", Next: "shared", Exclude: 1, Entered: 1},
		{Pattern: "page", Next: "shared", Require: 1, Exclude: 2, Entered: 2, Output: 4},
		{Pattern: "page", Next: "shared", Exclude: 1, Entered: 4, Output: 8},
		{Pattern: "oak", Require: 3, Output: 16},
		{Pattern: "oak", Require: 4, Exclude: 1, Output: 32},
	}
	spec := PhraseSpec{Separators: " ", MaxBytes: 60, States: []PhraseState{
		{Name: "begin", Rules: rules}, {Name: "shared", Rules: rules, SkipSeparators: true},
	}}
	p, err := CompilePhrase(spec)
	if err != nil {
		t.Fatal(err)
	}
	if p.rows[0].forms != p.rows[1].forms {
		t.Fatal("guard duplicated the lexical table")
	}
	for _, tc := range []struct {
		input        string
		entered, out uint64
	}{
		{"album page oak", 3, 16}, {"page oak", 4, 32}, {"album page", 1, 4}, {"page", 0, 8},
		{"album album page oak", 1, 0}, {"album page page oak", 3, 0}, {"oak", 0, 0},
	} {
		for i := 0; i <= len(tc.input); i++ {
			r := p.Start()
			r.Feed([]byte(tc.input[:i]), false)
			if got := r.Feed([]byte(tc.input[i:]), true); got != (PhraseFacts{Entered: tc.entered, Output: tc.out}) {
				t.Fatalf("%q split %d: %+v", tc.input, i, got)
			}
		}
	}
	for _, mask := range []uint64{1, 8} {
		rules[0].Require = mask
		if _, err := CompilePhrase(spec); err == nil {
			t.Fatal("invalid guard compiled")
		}
	}
}
