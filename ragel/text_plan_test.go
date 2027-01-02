package ragel

import (
	"bytes"
	"slices"
	"testing"
)

func TestTextPlanEveryCut(t *testing.T) {
	terms := []Word{
		{ID: 1, Text: "ab", Match: WordPrefix, FoldASCII: true, Class: 1},
		{ID: 2, Text: "bc", Match: WordSuffix, Class: 2},
		{ID: 3, Text: "bc", Match: WordBoundary, FoldASCII: true, Class: 4},
		{ID: 4, Text: "%", Match: WordContains, Class: 8},
		{ID: 5, Text: "abc", Match: WordExact, Class: 16},
	}
	dfa, err := CompileASCIIClassifier([]string{"[a-zA-Z]+", "[a-z]+[-+ ][a-z%]+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	termsPlan := testGrammar(t, Schema{Words: terms})
	p, err := CompileTextPlan(TextSpec{Words: terms, Forms: dfa})
	if err != nil {
		t.Fatal(err)
	}
	ws := WordSpec{Stride: 2, Trigrams: [][]uint64{{0, 0, 0, 2}}}
	ws.Code['a'], ws.Code['b'], ws.Code['c'] = 1, 1, 1
	ws.Tags['c'] = 7
	w, err := CompileWordPlan(ws)
	if err != nil {
		t.Fatal(err)
	}
	modes := []*PercentPlan{nil}
	for i := 0; i < 4; i++ {
		modes = append(modes, CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: i&1 != 0, EscapedPlusAsSpace: i&2 != 0}))
	}
	for _, wire := range modes {
		for _, raw := range []string{"", "abc", "a%62c", "AB%20bc", "abc+BC", "ab%2Bbc", "%a%62c%zz", "%", "%1", "%%2", "%00\x00", "%ff%7a", "ccBc,bc,abc", "ab%2B%41%20bc", "a%20%2b%00c"} {
			src := []byte(raw)
			var view []byte
			if wire != nil {
				view, _ = wire.Decode(make([]byte, 0, len(src)), src, nil)
			} else {
				view = src
			}
			var scan GrammarStream
			scan.Reset(termsPlan, nil)
			if err := scan.Begin(1, 0); err != nil {
				t.Fatal(err)
			}
			if err := scan.Feed(view); err != nil {
				t.Fatal(err)
			}
			f, err := scan.End()
			if err != nil {
				t.Fatal(err)
			}
			it := w.Words(view)
			var spans []WordSpan
			for v, ok := it.Next(); ok; v, ok = it.Next() {
				spans = append(spans, v)
			}
			for cut := 0; cut <= len(src); cut++ {
				var dst [64]byte
				var origin [64]uint16
				r := p.Start(w)
				if wire != nil {
					r = p.StartPercent(w, wire, dst[:], origin[:])
				}
				var got []WordSpan
				add := func(span WordSpan) { got = append(got, span) }
				if s := r.Feed(src[:cut], false, add); s&Partial == 0 {
					t.Fatal("premature completion")
				}
				if _, ok := r.Span(0, 0); ok {
					t.Fatal("committed before final")
				}
				if s := r.Feed(src[cut:], true, add); s != 0 && s != Invalid|Recovered {
					t.Fatal(s)
				}
				if r.Words != f.Raw.Words || r.Classes != f.Raw.Classes || r.Mask != it.Mask || r.Forms != dfa.Classify(view) || r.RawBytes != len(src) || r.Bytes != len(view) || !slices.Equal(got, spans) {
					t.Fatalf("mode=%v cut=%d raw=%q got=%v want=%v words=%b/%b", wire != nil, cut, raw, got, spans, r.Words, f.Raw.Words)
				}
				if wire != nil {
					layer := r.Projection()
					b, m, ok, known := layer.Read(wire)
					if !ok || !known || !bytes.Equal(b, view) || m != it.Mask {
						t.Fatalf("layer mismatch %q", raw)
					}
					for i := 0; i < len(view); i++ {
						srcSpan, ok := r.Span(i, i+1)
						if !ok {
							t.Fatal("missing origin")
						}
						local, success := wire.Decode(make([]byte, 0, 3), src[srcSpan.RawStart:srcSpan.RawEnd], nil)
						if !success || !bytes.Equal(local, view[i:i+1]) {
							t.Fatalf("bad span %v", srcSpan)
						}
					}
				}
				if s := r.Feed(nil, true, nil); s != Invalid {
					t.Fatal("reopened committed input")
				}
			}
		}
	}
}

func TestTextPlanBounds(t *testing.T) {
	if _, err := CompileTextPlan(TextSpec{Forms: new(ASCIIClassifier)}); err == nil {
		t.Fatal("accepted missing classifier")
	}
	if _, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 0, Text: "x"}}}); err == nil {
		t.Fatal("accepted invalid id")
	}
	p, _ := CompileTextPlan(TextSpec{Words: []Word{{ID: 1, Text: "c", Match: WordSuffix}}})
	layer := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	var dst [8]byte
	src := []byte("ab%63")
	r := p.StartPercent(nil, layer, dst[:2], nil)
	if s := r.Feed(src, true, nil); s&Overflow == 0 {
		t.Fatal("accepted truncated view")
	}
	v := r.Projection()
	if _, _, _, known := v.Read(layer); known {
		t.Fatal("shared truncated view")
	}
	r = p.StartPercent(nil, CompilePercentPlan(PercentOptions{}), dst[:], nil)
	if r.Feed(src, true, nil) != Invalid {
		t.Fatal("expected invalid strict input plan")
	}
	if n := testing.AllocsPerRun(100, func() {
		a := p.StartPercent(nil, layer, dst[:], nil)
		if a.Feed(src[:3], false, nil) != Partial|Pending || a.Feed(src[3:], true, nil) != 0 || a.Words != 1 {
			t.Fatal("missing result")
		}
		if _, ok := a.Span(0, 2); ok {
			t.Fatal("invented source map")
		}
	}); n != 0 {
		t.Fatal(n)
	}
}

func TestTextLexicalDepthAndWordStatistics(t *testing.T) {
	for _, bad := range []string{"a", "{{", "abc"} {
		if _, err := CompileTextPlan(TextSpec{Brackets: bad}); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	p, err := CompileTextPlan(TextSpec{Brackets: "{}", WordStats: true})
	if err != nil {
		t.Fatal(err)
	}
	spec := WordSpec{Stride: 4, Pairs: []BytePair{{'a', '{', 1}, {'}', 'a', 2}, {'{', '}', 4}}}
	spec.Count[0] = 1 << '.'
	spec.Code['a'] = 1
	w, err := CompileWordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	field := []byte("}aa.{{{}}a.{}}{")
	it := w.Words(field)
	for _, ok := it.Next(); ok; _, ok = it.Next() {
	}
	for i := 0; i <= len(field); i++ {
		s := p.Start(w)
		s.Feed(field[:i], false, nil)
		if st := s.Feed(field[i:], true, nil); st != 0 {
			t.Fatal(st)
		}
		if s.Count != it.Count || s.Pairs != it.Pairs || s.Mask != it.Mask || s.Count != 2 || s.Pairs != 6 ||
			s.Opens != 5 || s.Depth != 0 || s.MinDepth != -1 || s.MaxDepth != 2 {
			t.Fatalf("cut %d stats %d/%d depth %d %d %d %d", i, s.Count, s.Pairs, s.Opens, s.Depth, s.MinDepth, s.MaxDepth)
		}
	}
}

func TestTextReaderSpellingCuts(t *testing.T) {
	spec := WordSpec{Stride: 2}
	for _, b := range []byte("AaBbcCZ") {
		spec.Code[b] = 1
	}
	words, err := CompileWordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	forms, err := CompileASCIIClassifier([]string{"[A-Za-z,]+", "(?:[A-Za-z]|%[0-9A-Fa-f]{2})+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileTextPlan(TextSpec{Forms: forms})
	if err != nil {
		t.Fatal(err)
	}
	layer := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	for _, item := range []struct {
		raw    string
		status GrammarStatus
	}{
		{"Aa%2Cb%43%2cZ", 0}, {"%41%41,b", 0}, {"b%2", Invalid | Recovered}, {"%Zc", Invalid | Recovered},
	} {
		raw := []byte(item.raw)
		for cut := 0; cut <= len(raw); cut++ {
			var data, folded [20]byte
			var origins [20]uint16
			r := p.StartPercent(words, layer, data[:], origins[:])
			if r.ObserveSpelling(forms, folded[:]) != nil {
				t.Fatal("configuration")
			}
			var got []GrammarSpan
			collect := func(w WordSpan) {
				span, ok := r.WordSource(w)
				if !ok {
					t.Fatal("missing source")
				}
				got = append(got, span)
			}
			r.Feed(raw[:cut], false, collect)
			if r.WireForms != 0 {
				t.Fatal("prefix published")
			}
			if status := r.Feed(raw[cut:], true, collect); status != item.status {
				t.Fatalf("status %d", status)
			}
			view, _ := layer.Decode(make([]byte, 0, len(raw)), raw, nil)
			if r.WireForms != forms.Classify(raw) || r.Forms != forms.Classify(view) || !bytes.Equal(data[:r.Bytes], view) || !bytes.Equal(folded[:r.Bytes], bytes.ToLower(view)) {
				t.Errorf("cut %d spelling mismatch", cut)
			}
			if len(got) == 0 {
				t.Fatal("no words")
			}
			for _, span := range got {
				ref, ok := r.Span(span.Start, span.End)
				if !ok || ref != span {
					t.Fatalf("cut %d bad source %+v want %+v", cut, span, ref)
				}
				part, _ := layer.Decode(make([]byte, 0, len(raw)), raw[span.RawStart:span.RawEnd], nil)
				if !bytes.Equal(view[span.Start:span.End], part) {
					t.Error("projected word mismatch")
				}
			}
		}
	}
	r := p.Start(words)
	if r.ObserveSpelling(forms, nil) == nil {
		t.Fatal("accepted raw without layer")
	}
	r = p.StartPercent(words, layer, make([]byte, 5), nil)
	if r.ObserveSpelling(forms, make([]byte, 1)) != nil || r.Feed([]byte("Aa"), true, nil)&Overflow == 0 || r.WireForms != 0 {
		t.Fatal("output budget")
	}
	if _, ok := r.WordSource(WordSpan{End: 1}); ok {
		t.Fatal("uncommitted projection")
	}
}

func TestTextWordCallbackOrder(t *testing.T) {
	spec := WordSpec{
		Stride: 2, Trigrams: [][]uint64{{0, 0, 0, 2}},
		Pairs: []BytePair{{'C', '+', 1}, {'+', 'X', 2}, {'Y', ' ', 4}, {' ', 'a', 8}},
	}
	for _, c := range []byte("AbCXYac") {
		spec.Code[c] = 1
	}
	for _, c := range []byte("+ a") {
		spec.Count[c>>6] |= 1 << (c & 63)
	}
	w, err := CompileWordPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileTextPlan(TextSpec{WordStats: true})
	if err != nil {
		t.Fatal(err)
	}
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: true})
	src := []byte("A%62C%2BXY+a%62c")
	want := []struct {
		word   WordSpan
		lo, hi int
		pairs  byte
		folded string
	}{
		{WordSpan{0, 3, 0, 1}, 0, 5, 1, "abc+"},
		{WordSpan{4, 6, 0, 0}, 8, 10, 7, "abc+xy "},
		{WordSpan{7, 10, 0, 1}, 11, 16, 15, "abc+xy abc"},
	}
	for cut := 0; cut <= len(src); cut++ {
		var dst, folded [16]byte
		var offsets [16]uint16
		r := p.StartPercent(w, wire, dst[:], offsets[:])
		if err := r.ObserveSpelling(nil, folded[:]); err != nil {
			t.Fatal(err)
		}
		n := 0
		visit := func(word WordSpan) {
			if n >= len(want) {
				t.Fatalf("cut %d: extra event", cut)
			}
			expect := want[n]
			span, ok := r.WordSource(word)
			if !ok || word != expect.word || span.RawStart != expect.lo || span.RawEnd != expect.hi ||
				r.Bytes != word.End || r.Pairs != expect.pairs || r.Count != n+1 ||
				string(folded[:len(expect.folded)]) != expect.folded {
				t.Fatalf("cut %d: event %d", cut, n)
			}
			n++
		}
		r.Feed(src[:cut], false, visit)
		if status := r.Feed(src[cut:], true, visit); status != 0 || n != len(want) {
			t.Fatalf("cut %d: status %d, events %d", cut, status, n)
		}
	}
}

func TestTextPlanSubstringRegister(t *testing.T) {
	for _, count := range []int{56, 57, 58} {
		words := []Word{
			{ID: 64, Text: "aB", Match: WordContains, Class: 4},
			{ID: 5, Text: "BaB", Match: WordContains, FoldASCII: true, Class: 2},
			{ID: 2, Text: "\x00\xff", Match: WordContains, FoldASCII: true, Class: 8},
			{ID: 3, Text: string(bytes.Repeat([]byte{'g'}, count)), Match: WordContains, FoldASCII: true, Class: 1},
		}
		p, e := CompileTextPlan(TextSpec{Words: words})
		if e != nil || (p.contains != nil) != (count+7 <= 64) {
			t.Fatal(count, e)
		}
		wire := CompilePercentPlan(PercentOptions{AllowMalformed: true})
		for _, last := range []string{"bAB", "bab", "baB", "bAbab", "aB", "a"} {
			raw := []byte(words[3].Text[:count-1] + "G%00%ff" + last)
			want := uint64(1<<(3-1) | 1<<(2-1))
			cl := Class(1 | 8)
			if bytes.Contains([]byte(last), []byte("aB")) {
				want |= 1 << 63
				cl |= 4
			}
			if bytes.Contains(bytes.ToLower([]byte(last)), []byte("bab")) {
				want |= 1 << 4
				cl |= 2
			}
			for cut := 0; cut <= len(raw); cut++ {
				var storage [96]byte
				r := p.StartPercent(nil, wire, storage[:], nil)
				r.Feed(raw[:cut], false, nil)
				if st := r.Feed(raw[cut:], true, nil); st != 0 || r.Words != want || r.Classes != cl {
					t.Fatalf("n=%d cut=%d last=%q status %v bits %x/%x class %x/%x", count, cut, last, st, r.Words, want, r.Classes, cl)
				}
			}
		}
	}
}

func TestTextProjectionIndependentOfOriginTracking(t *testing.T) {
	p, err := CompileTextPlan(TextSpec{Words: []Word{{ID: 5, Text: "Ab", FoldASCII: true, Match: WordContains, Class: 3}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, plus := range []bool{true, false} {
		wire := CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: plus, EscapedPlusAsSpace: !plus})
		for _, src := range [][]byte{[]byte("Ab+%2B%30%41b"), []byte("\x00\xff%00a%4%62bb"), []byte("aBC%dZb%"), []byte("a%62%f0%9f%8c%a6%2"), []byte("ab%" + "xx%0+%A%")} {
			for sz := 0; sz <= len(src); sz++ {
				for cut := 0; cut <= len(src); cut++ {
					var buf, other [64]byte
					var o [64]uint16
					a, b := p.StartPercent(nil, wire, buf[:sz], nil), p.StartPercent(nil, wire, other[:sz], o[:])
					for i, x := range [][]byte{src[:cut], src[cut:]} {
						u, v := a.Feed(x, i == 1, nil), b.Feed(x, i == 1, nil)
						if u != v || a.Bytes != b.Bytes || a.RawBytes != b.RawBytes || !bytes.Equal(buf[:], other[:]) || a.Words != b.Words || a.Classes != b.Classes || a.Mask != b.Mask {
							t.Fatalf("%q plus=%v sz=%d cut=%d part=%d inconsistent emission", src, plus, sz, cut, i)
						}
					}
					y, z := a.Projection(), b.Projection()
					if y.ok != z.ok || y.valid != z.valid || y.trace != z.trace || y.mask != z.mask || !bytes.Equal(y.data, z.data) {
						t.Fatalf("%q plus=%v sz=%d cut=%d inconsistent projection", src, plus, sz, cut)
					}
				}
			}
		}
	}
}
