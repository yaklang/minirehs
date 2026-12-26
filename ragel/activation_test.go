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
