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

func TestLexemeAlignedFormUnits(t *testing.T) {
	program := buildMorphemeParityProgram(t, false)
	words, _ := CompileLexemeProjection(labelPlan(t), 14)
	const hex = "0123456789ABCDEF"
	const base = 93
	for _, prog := range []*Program{program, program.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		var buf LexemeBuffer
		opts := StreamOptions{EnableInlineDecode: true, CollectMorphology: true}
		var upper, lower, other int
		for n := 0; n < 128; n++ {
			raw := []byte("MixedCaseExample/%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20%20")
			at := len(raw)
			raw = append(raw, '%', hex[n>>4], hex[n&15])
			raw = append(raw, "LongTextAtEnd"...)
			if _, err := prog.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			var stats LexemeWork
			f, ok := words.BeginNormalized(raw, base, sc, &buf, &stats)
			if !ok || !f.BindFormUnits() {
				continue
			}
			if _, ok := lexemeForm.Borrow(sc); ok {
				t.Fatal("folded field borrowed as a whole")
			}
			ix := at - 2*16
			c := f.Cursor(raw, base)
			b, width := c.FormByte(raw[at:], base+at, ix)
			if b != byte(n) || width != 3 || stats.BorrowedFormUnits != 1 {
				t.Fatalf("octet %d yielded %d/%d, borrowed %d", n, b, width, stats.BorrowedFormUnits)
			}
			switch {
			case b >= 'A' && b <= 'Z':
				upper++
			case b >= 'a' && b <= 'z':
				lower++
			default:
				other++
			}
			if c2 := f.Cursor(raw[at:at+2], base+at); c2.field != nil {
				if _, n := c2.FormByte(raw[at:], base+at, ix); n != 0 {
					t.Fatal("crossed chunk")
				}
			}
			b, width = c.FormByte(raw[at:], base+at, ix-1)
			if b != byte(n) || width != 3 || stats.BorrowedFormUnits != 1 {
				t.Fatal("borrowed incorrect position")
			}
			words.Begin(raw, 0, RunIndex{}, &buf, nil)
			if b, n2 := c.FormByte(raw[at:], base+at, ix); b != byte(n) || n2 != 3 || stats.BorrowedFormUnits != 1 {
				t.Fatal("stale cursor")
			}
		}
		if upper != 26 || lower != 26 || other == 0 {
			t.Fatalf("insufficient eligible units: %d %d %d", upper, lower, other)
		}
	}
}
