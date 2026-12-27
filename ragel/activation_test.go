package ragel

import "testing"

func teaActivation() ActivationSpec {
	s := ActivationSpec{
		Word: 1, Space: 2, Number: 3, WordClasses: []byte{4, 5, 6, 7},
		AttributeWords: 1, DepthLimit: 2, QualifiedState: 8, DoubleDotState: 9,
		Pairs:   []ActivationPair{{':', ':', 4}},
		Effects: ActivationEffects{Attribute: 8, Depth: 16},
	}
	for i := range s.ByteClass {
		b := byte(i)
		switch {
		case b >= '0' && b <= '9':
			s.ByteClass[b] = s.Number
		case b == ' ' || b == '\t':
			s.ByteClass[b] = s.Space
		case b == '_' || (b|32) >= 'a' && (b|32) <= 'z':
			s.ByteClass[b] = s.Word
		}
	}
	for i := range s.Next {
		s.Next[i][4] = 1
		s.Next[i][7] = 2
	}
	s.Emit[1], s.Emit[2] = 1, 2
	return s
}

func TestActivationProjection(t *testing.T) {
	p, _ := CompileLexemeProjection(labelPlan(t), 3)
	s := teaActivation()
	plan, err := p.CompileActivation(s)
	if err != nil {
		t.Fatal(err)
	}
	s.WordClasses[0] = 0
	s.Pairs[0].Emit = 0
	if c, ok := plan.WordClass(3); c != 4 || !ok {
		t.Fatal(c, ok)
	}
	classes, _ := CompileSymbolMap(SymbolValue{Class: ActivationNatural}, SymbolValue{Class: ActivationInvalid}, nil)
	symbols, _ := CompileSymbolPlan(classes, SymbolOptions{PercentUTF8: true, PlusAsSpace: true})
	var buf LexemeBuffer
	for _, tc := range []struct {
		raw        string
		d          *SymbolPlan
		word, look int
	}{
		{"Tea=Book::((12)) Book", nil, 3, 4},
		{"Tea=Book::((12)) Book", symbols, 3, 4},
		{"T%65a%3dBook::((12))+Book", symbols, 5, 8},
	} {
		b := []byte(tc.raw)
		const base = 41
		f := p.Begin(b, base, RunIndex{}, &buf, nil)
		var hits []ActivationHit
		got, ok := f.Activate(plan, tc.d, &hits)
		if !ok || got != 31 || len(hits) != 5 ||
			hits[0] != (ActivationHit{Bits: 8, Start: 0, End: tc.look, Logical: "Tea="}) ||
			hits[1] != (ActivationHit{Bits: 1, Start: 0, End: tc.word, Logical: "Tea"}) ||
			hits[3].Bits != 4 || hits[4].Logical != "depth>=2" {
			t.Fatal(tc.raw, got, hits)
		}
		tail := base + len(b) - 4
		c := f.Cursor(b, base)
		var facts LexemeFacts
		if c.Word(&facts, tail, tail, 4) != 4 || facts.Match.Classes() != 8 {
			t.Fatal("missing shared terminal", tc.raw)
		}
		if alloc := testing.AllocsPerRun(500, func() {
			f := p.Begin(b, base, RunIndex{}, &buf, nil)
			if m, ok := f.Activate(plan, tc.d, nil); !ok || m != 31 {
				panic("activation differs without witnesses")
			}
		}); alloc != 0 {
			t.Fatalf("%v allocations", alloc)
		}
	}
}

func TestActivationRejectsInvalidBindings(t *testing.T) {
	p, _ := CompileLexemeProjection(labelPlan(t), 3)
	for _, breakSpec := range []func(*ActivationSpec){
		func(s *ActivationSpec) { s.Word = s.Space },
		func(s *ActivationSpec) { s.WordShift = 61 },
		func(s *ActivationSpec) { s.ByteClass[0] = '!' },
		func(s *ActivationSpec) { s.ByteClass[':'] = s.Word },
		func(s *ActivationSpec) { s.ByteClass[':'] = s.Space },
		func(s *ActivationSpec) { s.ByteClass[':'] = s.Number },
		func(s *ActivationSpec) { s.Next[0][0] = 64 },
		func(s *ActivationSpec) { s.WordClasses[0] = 32 },
	} {
		spec := teaActivation()
		breakSpec(&spec)
		if _, err := p.CompileActivation(spec); err == nil {
			t.Fatal("invalid activation compiled")
		}
	}
	plan, _ := p.CompileActivation(teaActivation())
	alt, _ := CompileLexemeProjection(labelPlan(t), 3)
	var buf LexemeBuffer
	b := []byte("Tea")
	stale := p.Begin(b, 0, RunIndex{}, &buf, nil)
	mismatch := alt.Begin(b, 0, RunIndex{}, &buf, nil)
	used := p.Begin(b, 0, RunIndex{}, new(LexemeBuffer), nil)
	used.Word(0)
	for _, f := range []*LexemeField{nil, &stale, &mismatch, &used} {
		if _, ok := f.Activate(plan, nil, nil); ok {
			t.Fatal("foreign or advanced projection used")
		}
	}
}

func TestActivationSymbolWordBoundaries(t *testing.T) {
	p, err := CompileLexemeProjection(labelPlan(t), 3)
	if err != nil {
		t.Fatal(err)
	}
	spec := teaActivation()
	spec.Pairs = append(spec.Pairs, ActivationPair{'a', ':', 32}, ActivationPair{'b', ':', 64})
	plan, err := p.CompileActivation(spec)
	if err != nil {
		t.Fatal(err)
	}
	classes, err := CompileSymbolMap(SymbolValue{Class: ActivationNatural}, SymbolValue{Class: ActivationInvalid},
		[]SymbolRange{{First: 'μ', Last: 'μ', Class: ActivationElide}})
	if err != nil {
		t.Fatal(err)
	}
	decoder, err := CompileSymbolPlan(classes, SymbolOptions{PercentUTF8: true, Names: []SymbolName{{"e!", 'e'}}})
	if err != nil {
		t.Fatal(err)
	}
	const base = 37
	var buf LexemeBuffer
	for _, tc := range []struct {
		word string
		raw  int
	}{
		{"Tea", 3}, // The name introducer is literal when its suffix is absent.
		{"Te!a", 0},
		{"Te%61", 0},
		{"Tμea", 0},
		{"Teaμ", 0},
	} {
		src := []byte(tc.word + "%3dBook")
		f := p.Begin(src, base, RunIndex{}, &buf, nil)
		var hits []ActivationHit
		got, ok := f.Activate(plan, decoder, &hits)
		end := len(tc.word)
		if !ok || got != 11 || len(hits) != 3 ||
			hits[0] != (ActivationHit{Bits: 8, Start: 0, End: end + 3, Logical: "Tea="}) ||
			hits[1] != (ActivationHit{Bits: 1, Start: 0, End: end, Logical: "Tea"}) ||
			hits[2] != (ActivationHit{Bits: 2, Start: end + 3, End: len(src), Logical: "Book"}) {
			t.Fatal(tc.word, got, hits)
		}
		c := f.Cursor(src, base)
		var facts LexemeFacts
		if c.Word(&facts, base, base, end) != tc.raw || c.Word(&facts, base+end+3, base+end+3, 4) != 4 || facts.Match.Classes() != 8 {
			t.Fatal("incorrect physical word projection", tc.word)
		}
	}
	// The pair trigger uses the 24th logical byte. Its evidence still
	// ends at the physical separator, after the 25th byte.
	src := []byte("ABCDEFGHIJKLMNOPQRSTUVW%61b:")
	for _, diag := range []bool{false, true} {
		f := p.Begin(src, base, RunIndex{}, &buf, nil)
		var hits []ActivationHit
		var dst *[]ActivationHit
		if diag {
			dst = &hits
		}
		got, ok := f.Activate(plan, decoder, dst)
		if !ok || got != 32 || diag && (len(hits) != 1 || hits[0] != (ActivationHit{Bits: 32, Start: len(src) - 2, End: len(src), Logical: "a:"})) {
			t.Fatal(got, hits)
		}
	}
}
