package ragel

import (
	"slices"
	"testing"
)

func TestCompiledSegmentProjection(t *testing.T) {
	lit, err := CompileLiteralMask([]LiteralBit{{Bit: 2, Text: "b/c"}, {Bit: 99, Text: "bc"}})
	if err != nil {
		t.Fatal(err)
	}
	spec := SegmentSpec{Alphabet: "abc./", Separators: "|", Escaped: "|/", EscapedOnly: "/", NotFirst: "./", NotLast: ".", NoRepeat: "./", MinItems: 2, MaxItems: 3, MaxWidth: 6, Literals: lit}
	plan, err := CompileSegmentPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	w := WordSpec{Stride: 2, Trigrams: [][]uint64{{0, 0, 0, 2}}}
	w.Code['a'], w.Code['b'], w.Code['c'] = 1, 1, 1
	w.Tags['b'] = 7
	words, err := CompileWordPlan(w)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("ab%2fc%7Cabc.b|c")
	expected := []byte("ab/c|abc.b|c")
	c := words.Words(expected)
	var want []WordSpan
	for s, ok := c.Next(); ok; s, ok = c.Next() {
		want = append(want, s)
	}
	for cut := 0; cut <= len(raw); cut++ {
		r := plan.Start(words)
		var got []WordSpan
		add := func(s WordSpan) { got = append(got, s) }
		dst := make([]byte, len(expected))
		status := r.Feed(raw[:cut], dst, false, add)
		if status&Partial == 0 || status&Pending != 0 && cut != 3 && cut != 4 && cut != 7 && cut != 8 {
			t.Fatalf("partial cut %d status=%v", cut, status)
		}
		if status = r.Feed(raw[cut:], dst, true, add); status != 0 || r.RawBytes != len(raw) || r.Bytes != len(expected) || r.Items != 3 ||
			string(dst) != string(expected) || r.Mask != c.Mask || r.Bits != [2]uint64{4, 1 << 35} || !slices.Equal(got, want) {
			t.Fatalf("cut %d status=%v view=%q words=%v (want %v) bits=%v", cut, status, dst, got, want, r.Bits)
		}
		if r.Feed(nil, nil, true, nil) != Invalid {
			t.Fatal("accepted a second field")
		}
	}
	for _, s := range []string{"", ".|b", "a", "a.", "a|", "|c", "a%2", "a%2F%2F|b", "a%2G|c", "a%61|b", "a|b|a|b", "a|b..a", "a/b|a", "a|ab.", "aaaaaaa|a"} {
		r := plan.Start(words)
		for i := range s {
			r.Feed([]byte{s[i]}, nil, false, nil)
		}
		if r.Feed(nil, nil, true, nil) != Invalid {
			t.Errorf("accepted %q", s)
		}
	}
	r := plan.Start(words)
	if r.Feed(raw, make([]byte, 3), false, nil) != Overflow || r.Feed(nil, nil, true, nil) != Overflow {
		t.Fatal("overflow forgotten")
	}
	if n := testing.AllocsPerRun(100, func() {
		r := plan.Start(nil)
		if r.Feed(raw, nil, true, nil) != 0 {
			t.Fatal("facts-only failed")
		}
	}); n != 0 {
		t.Fatal(n)
	}
}

func TestBadSegmentDeclarations(t *testing.T) {
	s := SegmentSpec{Alphabet: "abc", Separators: "|", MinItems: 1, MaxItems: 3, MaxWidth: 4}
	for _, change := range []func(*SegmentSpec){
		func(p *SegmentSpec) { p.MaxItems = 0 }, func(p *SegmentSpec) { p.MaxWidth = 0 }, func(p *SegmentSpec) { p.NotFirst = "|" },
		func(p *SegmentSpec) { p.Separators = "ca" }, func(p *SegmentSpec) { p.EscapedOnly = "a" }, func(p *SegmentSpec) { p.Escaped = "z" },
		func(p *SegmentSpec) { p.Escaped = "a"; p.Alphabet += "%" },
	} {
		q := s
		change(&q)
		if _, err := CompileSegmentPlan(q); err == nil {
			t.Fatal("accepted ambiguous segment specification")
		}
	}
}
