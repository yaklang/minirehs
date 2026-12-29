package ragel

import "testing"

func TestCountedLanguageWord(t *testing.T) {
	percent := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	label := &LengthWord{Trigger: 1 << 4, Width: 6, Digits: 3, Min: 2, Max: 12, Plus: true,
		Open: "[", Close: "]!", Boundary: BuildByteSetMask("x"), Start: BuildByteSetMask("ab"), Continue: BuildByteSetMask("ab12")}
	spec := LanguageSpec{Terms: languageWords(t), Counted: label, Forms: []string{"[a-z]+!"}, MaxStates: 32, Views: []LanguageView{{Percent: percent}}}
	p, err := CompileLanguages(spec)
	if err != nil {
		t.Fatal(err)
	}
	label.Max = 1
	if _, err = CompileLanguages(spec); err == nil {
		t.Error("accepted inverted counter interval")
	}
	var r languageCursor
	for _, tt := range []struct {
		text        string
		first, last int
		decoded     int
		final       uint64
	}{
		{"start:2[ab]!", 12, 0, 12, 0}, {"start:+002[a2]!", 15, 0, 15, 0},
		{"start:2[ab]! start:2[ab]!", 12, 13, 12, 0}, {"xstart:2[ab]!", 0, 0, 0, 0},
		{"start:3[ab]!", 0, 0, 0, 0}, {"start:2[ab]", 0, 0, 0, 0}, {"start:02[1b]!", 0, 0, 0, 0},
		{"start:0002[a2]!", 0, 0, 0, 0}, {"start:2[%61b]!", 0, 0, 12, 0},
		{"start:3[aBstart:2[aa]!", 22, 10, 22, 0}, {"apple!", 0, 0, 0, 1}, {"apple!?", 0, 0, 0, 0},
	} {
		r.reset(p)
		for i := 0; i < len(tt.text); i++ {
			r.push(tt.text[i])
		}
		if _, ok := r.facts(0, len(tt.text)); ok {
			t.Fatal("published uncommitted count")
		}
		r.finish()
		raw, ok := r.facts(0, len(tt.text))
		dec, ready := r.facts(1, len(tt.text))
		if !ok || !ready || raw.Counted.FirstEnd != tt.first || raw.Counted.LastStart != tt.last || dec.Counted.FirstEnd != tt.decoded || raw.FinalForms != tt.final {
			t.Errorf("%q: source %v child %v end %d", tt.text, raw.Counted, dec.Counted, raw.FinalForms)
		}
	}
}

func TestContinuationTermClassesArePrivate(t *testing.T) {
	words, err := CompileLiteralMask([]LiteralBit{{Text: "here:", Bit: 0}, {Text: "end.", Bit: 1}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := CompileASCIIClassifier([]string{"end[ ]", "end[.]", "[a-z]x"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileLanguages(LanguageSpec{Terms: words, After: []AfterTerm{
		{Trigger: 1, Form: m, EndClass: 2, Terminal: ' ', NonASCII: 'x'},
		{Trigger: 1, Form: m, Offset: 4},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var r languageCursor
	for _, q := range []struct {
		s    string
		want uint64
	}{
		{"here:end.", 1 | 2<<4}, {"here:end", 0}, {"here:a\xff", 4}, {"here:ax", 4 | 4<<4}, {"here:end. here:a\xff", 1 | 2<<4 | 4},
	} {
		r.reset(p)
		for i := 0; i < len(q.s); i++ {
			r.push(q.s[i])
		}
		r.finish()
		got, ok := r.facts(0, len(q.s))
		if !ok || got.After != q.want {
			t.Fatalf("%q got %x want %x", q.s, got.After, q.want)
		}
	}
}

func TestBoundedLengthSequence(t *testing.T) {
	body := LengthSequence{Begin: "{", Item: "k:", Open: "[", Close: "]", Digits: 2, End: '}', SkipOther: true}
	spec := LengthWord{Body: &body, Trigger: 1 << 4, Width: 6, Digits: 1, Min: 1, Max: 2, Start: BuildByteSetMask("a"), Continue: BuildByteSetMask("a"), Open: "(", Close: ")"}
	p, err := CompileLanguages(LanguageSpec{Terms: languageWords(t), Counted: &spec})
	if err != nil {
		t.Fatal(err)
	}
	body.Digits = 0
	if _, err = CompileLanguages(LanguageSpec{Terms: languageWords(t), Counted: &spec}); err == nil {
		t.Fatal("accepted missing digit budget")
	}
	var r languageCursor
	for _, tt := range []struct {
		input  string
		status GrammarStatus
	}{
		{"0{}", 0}, {"2{k:2[}]k:0[]}", Invalid}, {"2{k:2[}]]k:0[]}", 0},
		{"2{k:2[ab]k:0[]}", 0}, {"2{k:3[ab]}", Invalid}, {"1{k:2[x", Partial},
		{"1{k:100[x]}", Invalid}, {"1{k:[x]}", Invalid}, {"0", Partial}, {"1{u:23}", 0},
		{"1{k:1[x]} start:1(a)0{}", 0}, {"1{k:1[x] start:1(a)0{}", Truncated},
		{"0{k:1[xx]} start:1(a)0{}", Invalid},
	} {
		r.reset(p)
		for _, b := range []byte("start:1(a)" + tt.input) {
			r.push(b)
		}
		r.finish()
		f, ok := r.facts(0, 10+len(tt.input))
		if !ok || f.Counted.FirstEnd == 0 || f.Counted.BodyStatus != tt.status {
			t.Errorf("%q got %d, expected %d ok=%t", tt.input, f.Counted.BodyStatus, tt.status, ok)
		}
	}
}

func TestLengthSequenceSharedTerminal(t *testing.T) {
	for _, share := range []bool{false, true} {
		body := LengthSequence{Begin: "{", Item: "k:", Open: "[", Close: "]", Digits: 2, End: '}', SkipOther: true, ShareOpaqueEnd: share}
		spec := LengthWord{Body: &body, Trigger: 1 << 4, Width: 6, Digits: 1, Min: 1, Max: 2, Start: BuildByteSetMask("a"), Continue: BuildByteSetMask("a"), Open: "(", Close: ")"}
		p, e := CompileLanguages(LanguageSpec{Terms: languageWords(t), Counted: &spec})
		if e != nil {
			t.Fatal(e)
		}
		var r languageCursor
		for _, q := range []struct {
			text   string
			status GrammarStatus
		}{
			{"start:1(a)1{start:1(a)0{}", 0},
			{"start:1(a)1{start:1(a)0{", Partial},
			{"start:1(a)1{k:99[start:1(a)0{}", Truncated},
		} {
			r.reset(p)
			for j := range q.text {
				r.push(q.text[j])
			}
			r.finish()
			f, ok := r.facts(0, len(q.text))
			want := q.status
			if !share {
				want |= Truncated
			}
			if !ok || f.Counted.BodyStatus != want {
				t.Errorf("%q share=%v got %d want %d", q.text, share, f.Counted.BodyStatus, want)
			}
		}
	}
}
