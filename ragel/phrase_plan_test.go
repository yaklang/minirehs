package ragel

import (
	"fmt"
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

func TestPhraseMultiBankAndWords(t *testing.T) {
	// Populate 80 rules across banks 0 (0..63) and 1 (64..79) on the entry state
	// and on a SkipSeparators+PhraseWords target state.
	rootRules := make([]PhraseRule, 0, 80)
	wordRules := make([]PhraseRule, 0, 80)
	for i := 0; i < 78; i++ {
		tok := fmt.Sprintf("k%02d", i)
		if i < 64 {
			rootRules = append(rootRules, PhraseRule{
				Pattern: tok,
				Next:    "args",
				Entered: uint64(1 << (uint(i) % 8)),
				Exclude: 1 << 7,
			})
			wordRules = append(wordRules, PhraseRule{
				Pattern: fmt.Sprintf("w%02d", i),
				Output:  uint64(1 << (uint(i) % 8)),
				Min:     3,
				Max:     6,
			})
		} else {
			rootRules = append(rootRules, PhraseRule{
				Pattern: tok,
				Next:    "wordbank",
				Entered: uint64(1 << (uint(i-64) % 8)),
			})
			wordRules = append(wordRules, PhraseRule{
				Pattern: fmt.Sprintf("w%02d", i),
				Require: 1 << 1,
				Output:  uint64(1<<(uint(i-64)%8)) << 8,
			})
		}
	}
	// Extra bank-1 direct complete rule and guarded bank-1 rule.
	rootRules = append(rootRules,
		PhraseRule{Pattern: "z78 [0-9]+", Output: 1 << 16},
		PhraseRule{Pattern: "z79", Entered: 1 << 17, Output: 1 << 17, Next: "args"},
	)
	wordRules = append(wordRules,
		PhraseRule{Pattern: "[a-z]+", Output: 1 << 20, Quoting: WordBare, Max: 8},
		PhraseRule{Pattern: "item [a-z]+", Output: 1 << 21, Quoting: WordQuoted},
	)
	if len(rootRules) != 80 || len(wordRules) != 80 {
		t.Fatalf("unexpected rule counts %d/%d", len(rootRules), len(wordRules))
	}

	spec := PhraseSpec{
		Separators: " \t",
		MaxBytes:   64,
		States: []PhraseState{
			{Name: "begin", Rules: rootRules},
			{
				Name:           "args",
				SkipSeparators: true,
				Words:          &PhraseWords{Quotes: "'\"", Reject: "#\x60|;&", Max: 12},
				Rules: []PhraseRule{
					{Pattern: "[a-z]+", Output: 1 << 22, Quoting: WordBare},
					{Pattern: "quoted [0-9]+", Output: 1 << 23, Quoting: WordQuoted},
				},
			},
			{
				Name:           "wordbank",
				SkipSeparators: true,
				Words:          &PhraseWords{Quotes: "'\"", Reject: "#\x60|;&", Max: 12},
				Rules:          wordRules,
			},
		},
	}
	p, err := CompilePhrase(spec)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		input   string
		entered uint64
		output  uint64
		status  GrammarStatus
	}{
		{"k00 alpha", 1, 1 << 22, 0},                       // bank 0 -> args bare
		{"k00 \"quoted 7\"", 1, 1 << 23, 0},                // bank 0 -> args quoted
		{"k07 alpha", 1 << 7, 0, 0},                        // bank 0 Excluded by self-guard on k07? k07 enters 1<<7 with Exclude 1<<7 (ok at entry), outputs nothing on wrong state? Wait: k07 -> args -> alpha outputs 1<<22
		{"k65 w05", 1 << 1, 1 << 5, 0},                     // bank 1 -> wordbank bank 0
		{"k65 w70", 1 << 1, 1 << (8 + 6), 0},               // bank 1 -> wordbank bank 1 (Require 1<<1 satisfied by k65)
		{"k64 w70", 1, 0, 0},                               // bank 1 -> wordbank bank 1 (Require 1<<1 NOT satisfied by k64)
		{"k65 alpha", 1 << 1, 1 << 20, 0},                  // bank 1 -> wordbank WordBare
		{"k65 'item oak'", 1 << 1, 1 << 21, 0},             // bank 1 -> wordbank WordQuoted
		{"k65 bad#cmd", 1 << 1, 0, 0},                      // PhraseWords Reject stops cleanly
		{"z78 42", 0, 1 << 16, 0},                          // bank 1 direct rule
		{"k65\t\t  w79", 1 << 1, 0, 0},                     // non-matching
		{"z79", 0, 1 << 17, 0},                             // bank 1 leaf output without transition
		{"z79 alpha", 1 << 17, 1 << 22, 0},                 // bank 1 transition -> args
		{"k65 " + strings.Repeat("a", 61), 0, 0, Overflow}, // overflow across bank 1
	}
	// Fix expected for k07: Entry from begin has Entered == 0 before matching k07, so Exclude 1<<7 passes!
	cases[2].output = 1 << 22

	for _, tc := range cases {
		data := []byte(tc.input)
		want := PhraseFacts{Entered: tc.entered, Output: tc.output, Status: tc.status}
		// Put byte-by-byte from Start()
		r := p.Start()
		ok := true
		for i := 0; i < len(data); i++ {
			if !r.Put(data[i]) {
				ok = false
			}
		}
		gotPut := r.Feed(nil, true)
		_ = ok
		if gotPut != want {
			t.Fatalf("Put %q got %+v want %+v", tc.input, gotPut, want)
		}
		// Arbitrary Feed split
		for cut := 0; cut <= len(data); cut++ {
			r2 := p.Start()
			r2.Feed(data[:cut], false)
			gotFeed := r2.Feed(data[cut:], true)
			if gotFeed != want {
				t.Fatalf("Feed %q split %d got %+v want %+v", tc.input, cut, gotFeed, want)
			}
		}
	}

	// Attach to List grammar via WithFragmentPhrases and check cuts + 0 allocs.
	names, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "note", Match: WordExact}}})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := CompileASCIIClassifier([]string{"note ", "card ", "card [a-z]+", "[a-z]+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileListNamesWithFragmentPlan(ListSchema{Fields: ListSpec{Syntax: fixtureList}}, names, ListFragmentPlan{Forms: primary, First: 3, Prefixes: 3, ContinueAfter: "n "})
	if err != nil {
		t.Fatal(err)
	}
	g, err = g.WithFragmentPhrases(p)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("paper label;k00 alpha;k65 w70  ;k64 w70;k65 'item oak';z78 42;z79;k65 " + strings.Repeat("x", 61) + ";k00=v")
	cr := g.Read(raw)
	var expected []ListEvent
	var e ListEvent
	for cr.Next(&e, nil, false) {
		if !e.First && e.Equal < 0 {
			oracle := p.Start()
			if v := oracle.Feed(raw[e.Start:e.End], true); v != e.FragmentPhrase {
				t.Fatalf("list fragment %q got %+v want %+v", string(raw[e.Start:e.End]), e.FragmentPhrase, v)
			}
		}
		expected = append(expected, e)
	}
	if len(expected) != 9 || expected[2].FragmentPhrase.Output != (1<<(8+6)) || expected[7].FragmentPhrase.Status != Overflow {
		t.Fatalf("unexpected list multi-bank fixture events: %d %+v %+v", len(expected), expected[2].FragmentPhrase, expected[7].FragmentPhrase)
	}
	checkListDetailCuts(t, g, raw, expected)
	if a := testing.AllocsPerRun(100, func() {
		c := g.Read(raw)
		for c.Next(&e, nil, false) {
		}
	}); a != 0 {
		t.Fatalf("allocations %v", a)
	}

	// Reject > 256 rules and > 64 rules with Windows.
	tooMany := make([]PhraseRule, 257)
	for i := range tooMany {
		tooMany[i] = PhraseRule{Pattern: fmt.Sprintf("r%03d", i), Output: 1}
	}
	if _, err := CompilePhrase(PhraseSpec{Separators: " ", MaxBytes: 16, States: []PhraseState{{Name: "b", Rules: tooMany}}}); err == nil {
		t.Fatal("accepted >256 rules")
	}
	winRules := make([]PhraseRule, 65)
	for i := range winRules {
		winRules[i] = PhraseRule{Pattern: fmt.Sprintf("r%03d", i), Output: 1}
	}
	if _, err := CompilePhrase(PhraseSpec{Separators: " ", MaxBytes: 32, States: []PhraseState{{Name: "b", Rules: winRules, Windows: []PhraseWindow{{After: "r", Max: 8}}}}}); err == nil {
		t.Fatal("accepted >64 rules with Windows")
	}
}

func checkListDetailCuts(t *testing.T, g *ListProgram, raw []byte, want []ListEvent) {
	t.Helper()
	for cut := -2; cut <= len(raw); cut++ {
		var e ListEvent
		n := 0
		check := func() {
			if n >= len(want) || want[n] != e {
				t.Fatalf("cut %d event %d: projection drift", cut, n)
			}
			n++
		}
		if cut == -2 {
			c := g.Read(raw)
			for c.Next(&e, nil, false) {
				check()
			}
		} else {
			r := g.Reader(nil)
			feed := func(chunk []byte, final bool) {
				for {
					used, ok := r.Next(chunk, final, false, &e)
					chunk = chunk[used:]
					if !ok {
						break
					}
					check()
				}
			}
			if cut < 0 {
				for i := range raw {
					feed(raw[i:i+1], false)
				}
				feed(nil, true)
			} else {
				feed(raw[:cut], false)
				feed(raw[cut:], true)
			}
		}
		if n != len(want) {
			t.Fatalf("cut %d: missing event", cut)
		}
	}
}
