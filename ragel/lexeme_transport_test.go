package ragel

import "testing"

func TestLexemeProjectedFormUnits(t *testing.T) {
	classes, err := CompileSymbolMap(SymbolValue{Class: 1, Byte: 'x'}, SymbolValue{Class: 2, Byte: 'y'}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileSymbolPlan(classes, SymbolOptions{PercentUTF8: true, PlusAsSpace: true})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := CompileLexemeProjection(labelPlan(t), 14)
	raw := []byte("%42+%20%2b%ef%bc%a1%FF%4")
	var work LexemeWork
	var store LexemeBuffer
	const base = 90
	f := p.Begin(raw, base, RunIndex{}, &store, &work)
	s := f.Symbols(plan)
	s.Peek()
	s.Peek()
	if work.FormUnits != 0 {
		t.Fatal("published lookahead")
	}
	for s.Next().Start < len(raw) {
	}
	if work.FormUnits != 4 {
		t.Fatalf("invalid projected count %+v", work)
	}
	c := f.Cursor(raw, base)
	for _, tc := range []struct {
		start, length int
		out           byte
	}{
		{0, 3, 'B'}, {3, 1, ' '}, {4, 3, ' '}, {7, 3, '+'},
	} {
		value, width := c.FormByte(raw[tc.start:], base+tc.start, 0)
		if width != tc.length || value != tc.out {
			t.Fatalf("offset %d got %q/%d", tc.start, value, width)
		}
	}
	if work.UsedFormUnits != 4 || work.UsedBytes != 10 {
		t.Fatalf("counters %+v", work)
	}
	for cut := 1; cut < 3; cut++ {
		part := f.Cursor(raw[:cut], base)
		if _, n := part.FormByte(raw[:cut], base, 0); n != 0 {
			t.Fatal("partial octet")
		}
		if _, n := part.FormByte(raw, base, 0); n != 0 {
			t.Fatal("crossed physical boundary")
		}
	}
	for _, b := range []string{"", "A", "%", "%x1", "%1Z", "%1"} {
		if _, n := (*LexemeCursor)(nil).FormByte([]byte(b), 0, 0); n != 0 {
			t.Fatal(b)
		}
	}
}

func TestLexemeHexAlphabet(t *testing.T) {
	for i := 0; i < 256; i++ {
		want := -1
		switch {
		case '0' <= i && i <= '9':
			want = i - '0'
		case 'a' <= i && i <= 'f':
			want = 10 + i - 'a'
		case 'A' <= i && i <= 'F':
			want = 10 + i - 'A'
		}
		if got := ASCIIHexValue(byte(i)); got != want {
			t.Fatalf("digit %d: %d", i, got)
		}
	}
}
