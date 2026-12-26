package ragel

import (
	"testing"
	"unicode/utf8"
)

func TestSymbolPlan(t *testing.T) {
	m, err := CompileSymbolMap(SymbolValue{Class: 1}, SymbolValue{Class: 2}, []SymbolRange{
		{First: 0xff10, Last: 0xff19, Bytes: "0123456789", Tags: 1},
		{First: 0x1f600, Last: 0x1f605, Class: 3, Bytes: "ab"},
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := SymbolOptions{PercentUTF8: true, PlusAsSpace: true, JSONEscapes: true,
		Names: []SymbolName{{"&a", 'a'}, {"&amp;", '&'}, {"Bee", 'B'}}}
	p, err := CompileSymbolPlan(m, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Names[1].Value = 'x'
	// Each row must consume exactly one symbol. Lookahead must not eat
	// a second escape, merge across fields, or recursively decode output.
	type row struct {
		s              string
		b, class, tags byte
		src            SymbolSource
	}
	seq := []row{
		{"x", 'x', 0, 0, SymbolRaw}, {"+", ' ', 0, 0, SymbolPlus},
		{"９", '9', 0, 1, SymbolRaw}, {"%EF%BC%92", '2', 0, 1, SymbolPercent},
		{"%2b", '+', 0, 0, SymbolPercent}, {"%E0", 0, 2, 0, SymbolPercent},
		{"%A0", 0, 2, 0, SymbolPercent}, {"%41", 'A', 0, 0, SymbolPercent},
		{"%F0%9F%98%81", 'b', 3, 0, SymbolPercent},
		{"&aMp;", '&', 0, 0, SymbolNamed}, {"&A", 'a', 0, 0, SymbolNamed},
		{"bee", 'B', 0, 0, SymbolNamed}, {"\\uFF16", '6', 0, 1, SymbolBackslash},
		{"\\ud83d\\uDe03", 'b', 3, 0, SymbolBackslash}, {"\\uD83D", 0, 1, 0, SymbolBackslash},
		{"\\u005c", '\\', 0, 0, SymbolBackslash}, {"\\n", '\n', 0, 0, SymbolBackslash},
		{"\xff", 0, 2, 0, SymbolRaw}, {"\uFFFD", 0, 1, 0, SymbolRaw},
		{"%", '%', 0, 0, SymbolRaw}, {"\\", '\\', 0, 0, SymbolRaw},
	}
	var raw []byte
	for _, v := range seq {
		raw = append(raw, v.s...)
	}
	cursor := p.Read(raw)
	i := 0
	for j, v := range seq {
		want := Symbol{SymbolValue: SymbolValue{Class: v.class, Byte: v.b, Tags: v.tags}, Source: v.src, Start: i, End: i + len(v.s)}
		if j%2 == 0 && (cursor.Peek() != want || cursor.Peek() != want) {
			t.Fatalf("lookahead %q: %+v want %+v", v.s, cursor.Peek(), want)
		}
		if got := cursor.Next(); got != want {
			t.Fatalf("%q: %+v want %+v", v.s, got, want)
		}
		i = want.End
	}
	eof := Symbol{Start: i, End: i}
	if cursor.Peek() != eof || cursor.Next() != eof || cursor.Next() != eof {
		t.Fatal("unstable EOF")
	}
	plain, err := CompileSymbolPlan(m, SymbolOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		p    *SymbolPlan
		text string
	}{
		{plain, "%41+\\n&amp;"}, {p, "%a"}, {p, "\\u1"}, {p, "\\u0g00"}, {p, "\\y"}, {p, "&"}, {p, ""}, {p, "%"}, {p, "41"},
	} {
		c := tc.p.Read([]byte(tc.text))
		for i := 0; i < len(tc.text); i++ {
			if got := c.Next(); got.Byte != tc.text[i] || got.Source != SymbolRaw || got.End != i+1 {
				t.Fatalf("%q, %d: %+v", tc.text, i, got)
			}
		}
	}
	if n := testing.AllocsPerRun(100, func() {
		c := p.Read(raw)
		for c.Peek().End > c.pos {
			c.Next()
		}
	}); n != 0 {
		t.Fatalf("field cursor allocated %v times", n)
	}
}

func TestSymbolPlanBounds(t *testing.T) {
	for _, ranges := range [][]SymbolRange{
		{{First: 0x7f, Last: 0x80}}, {{First: 0x100, Last: 0xff}}, {{First: 128, Last: utf8.MaxRune + 1}},
		{{First: 0x80, Last: 0x92}, {First: 0x92, Last: 0x98}},
	} {
		if _, err := CompileSymbolMap(SymbolValue{}, SymbolValue{}, ranges); err == nil {
			t.Fatalf("accepted %+v", ranges)
		}
	}
	m, err := CompileSymbolMap(SymbolValue{}, SymbolValue{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, names := range [][]SymbolName{
		{{"invalid", 128}}, {{"", 0}}, {{"é", 0}}, {{"%X", 1}}, {{"x", 1}, {"X", 2}}, make([]SymbolName, 65),
	} {
		if _, err := CompileSymbolPlan(m, SymbolOptions{PercentUTF8: true, Names: names}); err == nil {
			t.Fatal("accepted invalid names")
		}
	}
}
