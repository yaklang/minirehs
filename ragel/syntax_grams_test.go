package ragel

import (
	"slices"
	"testing"
)

func TestFieldGramsLayout(t *testing.T) {
	if FieldGramsVersion != "ragel.field-grams.v1" {
		t.Fatal("update the model schema and golden vector together")
	}
	s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens, FieldGrams: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	read := func(text string) FieldGrams {
		s.Reset()
		for i := 0; i < len(text); i++ {
			s.Push([]byte{text[i]})
		}
		s.Finish()
		v, ok := s.FieldView(FieldIdentity)
		if !ok || v.Grams == nil || v.Profile == nil || !v.Profile.Complete {
			t.Fatal("missing sketch or profile")
		}
		return *v.Grams
	}
	var want FieldGrams
	for _, index := range []int{12, 505, 515, 1642, 1687, 2474, 2838, 2202, 4025, 3246} {
		want[index/64] |= 1 << (index % 64)
	}
	if read("A7+c") != want || read("a7+C") != want || read("") != (FieldGrams{}) {
		t.Fatal("unexpected bit order, fold or stale observation")
	}
	if next := read("a8+c"); next == want || !slices.Equal(next[32:], want[32:]) {
		t.Fatal("digit normalization belongs to word banks only")
	}
	if next := read("A7\t+  c"); !slices.Equal(next[32:], want[32:]) {
		t.Fatal("separators")
	}
	if next := read("A7\n+c"); slices.Equal(next[32:], want[32:]) {
		t.Fatal("line boundary")
	}
}

func TestFieldGramPrefixFork(t *testing.T) {
	o := alternateTestOptions()
	o.Field, o.FieldGrams = FieldForm, true
	s, err := NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	reference := func(text string) FieldGrams {
		t.Helper()
		v := alternateReference(t, []byte(text), o, FieldIdentity)
		return *v.Grams
	}
	raw := []byte("ord%65r+id&amp;ref")
	expected := map[FieldEncoding]FieldGrams{
		FieldIdentity:       reference(string(raw)),
		FieldPercent:        reference("order+id&amp;ref"),
		FieldForm:           reference("order id&amp;ref"),
		FieldHTMLReferences: reference("ord%65r+id&ref"),
	}
	check := func() {
		t.Helper()
		seen := make(map[*FieldGrams]bool)
		for mode, want := range expected {
			v, ok := s.FieldView(mode)
			if !ok || v.Grams == nil || *v.Grams != want || seen[v.Grams] {
				t.Fatal("fork, boundary or alias", mode)
			}
			seen[v.Grams] = true
		}
	}
	for i := 0; i <= len(raw); i++ {
		s.Reset()
		s.Push(raw[:i])
		s.Push(raw[i:])
		s.Finish()
		check()
	}
	plain := []byte("OrderID")
	scan := func() {
		s.Reset()
		s.Push(plain)
		s.Finish()
		s.Reset()
		s.Push(raw)
		s.Finish()
	}
	scan()
	if n := testing.AllocsPerRun(50, scan); n != 0 {
		t.Fatal("warm allocations", n)
	}
	check()
}

func TestFieldGramsReconfigure(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, eng := range []*Program{p, p.PureGoView()} {
		sc, err := eng.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, enabled := range []bool{false, true, false, true} {
			o := SyntaxOptions{Languages: SyntaxAll, FieldGrams: enabled, FieldProfile: true, MaxBytes: 4}
			if err := sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if _, err := eng.ScanStream([]byte("ABCd987"), 0, StreamOptions{EnableInlineDecode: true}, sc); err != nil {
				t.Fatal(err)
			}
			v, ok := sc.FieldView(FieldIdentity)
			if !ok || v.Profile.Complete || v.Profile.Bytes != 4 || (v.Grams != nil) != enabled {
				t.Fatal("budget or configuration", enabled)
			}
			if enabled && *v.Grams != *alternateReference(t, []byte("abcd"), o, FieldIdentity).Grams {
				t.Fatal("unobserved bytes leaked or prefix not flushed")
			}
		}
	}
}
