package ragel

import (
	"math/rand"
	"slices"
	"testing"
)

func TestSymbolStreamMatchesCursor(t *testing.T) {
	mapping, err := CompileSymbolMap(SymbolValue{Class: 3, Byte: '?'}, SymbolValue{Class: 9}, []SymbolRange{
		{First: 0x00e9, Last: 0x00e9, Bytes: "e", Tags: 4},
		{First: 0x200d, Last: 0x200d, Class: 7},
		{First: 0xd800, Last: 0xdfff, Class: 8, Bytes: "!"},
	})
	if err != nil {
		t.Fatal(err)
	}
	names := []SymbolName{{Text: "&t", Value: 'T'}, {Text: "&Tea;", Value: 't'}, {Text: "&TeaTime;", Value: 'X'}, {Text: "z9", Value: 'Z'}, {Text: "&&&", Value: '!'}}
	terms := []string{"%", "%0", "%c3%A9", "%F1%80%80%91", "%ff", "%D0", "%c0%a0", "%B0", "%Z", "\\", "\\n", "\\t", "\\x", "\\u002F", "\\u999", "\\uD800", "\\uD834\\uDD1E", "\\uDC00", "&T", "&tea;", "&TeaTIME;", "&&", "z9", "z", "+", "中", "é", "💡", "\xe2", "\xce\xce", "\x93", "plain", ".", "%%65"}
	random := rand.New(rand.NewSource(772))
	for i := 0; i < 8; i++ {
		p, err := CompileSymbolPlan(mapping, SymbolOptions{PercentUTF8: i&1 != 0, PlusAsSpace: i&2 != 0, JSONEscapes: i&4 != 0, Names: names})
		if err != nil {
			t.Fatal(err)
		}
		var s symbolStream
		var want, got []Symbol
		emit := func(x Symbol) { got = append(got, x) }
		for k := 0; k < 1000; k++ {
			var src []byte
			for j := random.Intn(20) + 1; j > 0; j-- {
				src = append(src, terms[random.Intn(len(terms))]...)
			}
			src = src[:random.Intn(len(src)+1)]
			r := p.Read(src)
			want = want[:0]
			for r.pos < len(src) {
				want = append(want, r.Next())
			}
			got = got[:0]
			s.begin(p)
			for j, b := range src {
				s.step(b, j, nil, emit)
			}
			s.finish(len(src), emit)
			if !slices.Equal(want, got) {
				t.Fatalf("options=%d sample=%d length=%d got=%v want=%v", i, k, len(src), got, want)
			}
		}
	}
}
