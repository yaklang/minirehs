package ragel

import (
	"bytes"
	"reflect"
	"testing"
)

func sampleFoldSpec(t *testing.T) FoldSpec {
	t.Helper()
	deny := SymbolValue{Class: 99}
	m, err := CompileSymbolMap(deny, SymbolValue{Byte: '?'}, []SymbolRange{
		{First: 0xad, Last: 0xad, Class: 4},
		{First: 0x301, Last: 0x301, Class: 2},
		{First: 0x200b, Last: 0x200b, Class: 3},
		{First: 0xfb01, Last: 0xfb01, Class: 1},
		{First: 0xff21, Last: 0xff21, Bytes: "A"},
		{First: 0xfffd, Last: 0xfffd, Bytes: "?"},
		{First: 0x1d400, Last: 0x1d400, Bytes: "A"},
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := CompileASCIIClassifier([]string{"(?i:abfi)", "(?i:bar)"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	w, err := CompileLexemePlan(letters, d)
	if err != nil {
		t.Fatal(err)
	}
	s := FoldSpec{Symbols: m, Limit: 80, Words: w, Rules: []FoldRule{
		{Class: 1, Output: "fi"},
		{Class: 2, Left: 1, Right: 1},
		{Class: 3},
		{Class: 4, After: 1, Right: 1, Output: " ", Tags: 8},
		{Class: 4, Right: FoldEdge, Output: "."},
		{Class: 4},
		{Class: 5, Right: 2, Output: " "},
		{Class: 5, Output: "\r"},
	}}
	for i := range s.Classes {
		if w.Accepts(byte(i)) {
			s.Classes[i] |= 1
		}
		if i != '\n' {
			s.Classes[i] |= 2
		}
	}
	s.ASCII['\r'] = 5
	return s
}

func sampleFold(t *testing.T) (*FoldPlan, *WordPlan) {
	t.Helper()
	spec := sampleFoldSpec(t)
	p, err := CompileFoldPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Rules[0].Output = "unused"
	s := WordSpec{Stride: 2, Trigrams: [][]uint64{{0, 0, 0, 2}}}
	for i := range s.Code {
		if p.words.Accepts(byte(i)) {
			s.Code[i] = 1
			s.Tags[i] = 4
		}
	}
	trigrams, err := CompileWordPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	return p, trigrams
}

type foldTrace struct {
	result                FoldResult
	text                  string
	trim                  GrammarSpan
	mask, trimMask, lower [4]uint64
	origins               []GrammarSpan
	tokens                []FoldToken
	words                 []WordSpan
}

func sampleFoldTrace(p *FoldPlan, w *WordPlan, src []byte, cuts ...int) foldTrace {
	var result foldTrace
	var dst [80]byte
	o := FoldProjection{
		Base:    10,
		Origin:  func(x GrammarSpan) { result.origins = append(result.origins, x) },
		Lexemes: p.words, Token: func(x FoldToken) { result.tokens = append(result.tokens, x) },
		Words: w, Word: func(x WordSpan) { result.words = append(result.words, x) },
	}
	r := p.Start(dst[:], &o)
	start := 0
	for _, end := range cuts {
		r.Feed(src[start:end], false)
		start = end
	}
	result.result = r.Feed(src[start:], true)
	result.text = string(dst[:result.result.Bytes])
	result.mask, result.trim, result.trimMask, result.lower = o.Mask, o.Trim, o.TrimMask, o.LowerTrimMask
	return result
}

func TestFoldProjectionSourcesAndWords(t *testing.T) {
	p, w := sampleFold(t)
	src := []byte("\tＡ\u200bBﬁ\u00adBar \n")
	got := sampleFoldTrace(p, w, src)
	if got.text != "\tABfi Bar \n" || got.result != (FoldResult{Read: 18, Bytes: 11, Changed: true, ChangedBreak: true, ChangedWords: 1, Tags: 8}) {
		t.Fatalf("incorrect result %+v", got.result)
	}
	if got.trim != (GrammarSpan{RawStart: 11, RawEnd: 26, Start: 1, End: 9}) ||
		len(got.origins) != 12 || got.origins[2] != (GrammarSpan{RawStart: 14, RawEnd: 17, Start: 2, End: 2}) ||
		got.origins[4] != (GrammarSpan{RawStart: 18, RawEnd: 21, Start: 3, End: 4}) ||
		got.origins[5] != (GrammarSpan{RawStart: 18, RawEnd: 21, Start: 4, End: 5}) {
		t.Fatal("lost expansion, elision or trimmed source interval")
	}
	mask := func(b []byte) (m [4]uint64) {
		for _, c := range b {
			m[c>>6] |= 1 << (c & 63)
		}
		return
	}
	b := []byte(got.text)
	trim := bytes.TrimSpace(b)
	if got.mask != mask(b) || got.trimMask != mask(trim) || got.lower != mask(bytes.ToLower(trim)) {
		t.Fatal("incorrect full or trimmed masks")
	}
	if len(got.tokens) != 2 || !got.tokens[0].Changed || got.tokens[1].Changed ||
		got.tokens[0].GrammarSpan != (GrammarSpan{RawStart: 11, RawEnd: 21, Start: 1, End: 5}) ||
		got.tokens[1].GrammarSpan != (GrammarSpan{RawStart: 23, RawEnd: 26, Start: 6, End: 9}) {
		t.Fatal("incorrect token intervals")
	}
	cursor := w.Words(b)
	for i, x := range got.tokens {
		facts := p.words.StartFacts()
		facts.Extend(b[x.Start:x.End])
		word, ok := cursor.Next()
		if facts != x.Facts || facts.Match.Classes() != 1<<i || !ok || len(got.words) != 2 || word != got.words[i] {
			t.Fatal("subscribers disagree with independent projection")
		}
	}
}

func TestFoldProjectionArbitraryCuts(t *testing.T) {
	p, w := sampleFold(t)
	for k, text := range []string{"", "\tＡ\u200bBﬁ\u00adBar \n", "𝐀\u0301b\rX\r\n", "A\u0301Ａ", "A\u00ad", "A\r", " \t\u200b\n", "Ａ\u00adBar", "𝟡", "\ufffd", "abc\xff", "abc\xe2\x82", "abc\xf0\x9fZ"} {
		b := []byte(text)
		want := sampleFoldTrace(p, w, b)
		for i := 0; i <= len(b); i++ {
			for j := i; j <= len(b); j++ {
				got := sampleFoldTrace(p, w, b, i, j)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case %d split %d/%d differs", k, i, j)
				}
			}
		}
	}
}

func TestFoldLifecycleBoundsAndIsolation(t *testing.T) {
	p, _ := sampleFold(t)
	var b [80]byte
	var out FoldProjection
	r := p.Start(b[:], &out)
	for i, c := range []byte("𝐀") {
		x := r.Feed([]byte{c}, false)
		if i < 3 && (x.Status != Partial|Pending || x.Read != 0) {
			t.Fatal("partial rune committed")
		}
	}
	if x := r.Feed([]byte("\u00ad"), false); x.Status != Partial|Pending || x.Bytes != 1 || x.Read != 4 {
		t.Fatal("guard prematurely committed")
	}
	if x := r.Feed(nil, true); x.Status != 0 || string(b[:x.Bytes]) != "A." {
		t.Fatal("missing EOF mapping")
	}
	if r.Feed(nil, true).Status != Invalid {
		t.Fatal("reader reused after EOF")
	}
	for _, bad := range []string{"\x80", "\xe2\x82", "\xf4\x90\x80\x80", "文", "\u0301A", "a\u0301Ａ"} {
		if p.Apply(b[:], []byte(bad), &out).Status != Invalid {
			t.Fatal("invalid mapping accepted")
		}
	}
	if x := p.Apply(b[:], []byte("\ufffd"), &out); x.Status != 0 || x.Bytes != 1 || b[0] != '?' {
		t.Fatal("real replacement rune rejected")
	}
	if x := p.Apply(b[:], []byte("\t  \r"), &out); x.Status != 0 || out.Trim.Start != 4 || out.Trim.End != 4 || out.TrimMask != [4]uint64{} {
		t.Fatal("trim state leaked")
	}
	b[1] = '!'
	if x := p.Apply(b[:2], []byte("Aﬁ"), nil); x.Status != Overflow || x.Read != 1 || x.Bytes != 1 || b[1] != '!' {
		t.Fatal("partial expansion")
	}
	if x := p.Apply(b[:], make([]byte, 81), nil); x.Status != Overflow || x.Bytes != 80 || x.Read != 80 {
		t.Fatal("input bound ignored")
	}
	if x := p.Apply(b[:], nil, &FoldProjection{Base: int(^uint(0) >> 1)}); x.Status != Invalid {
		t.Fatal("source offset overflow")
	}
}

func TestFoldCompileBounds(t *testing.T) {
	for i, mutate := range []func(*FoldSpec){
		func(s *FoldSpec) { s.Symbols = nil }, func(s *FoldSpec) { s.Limit = 0 },
		func(s *FoldSpec) { s.Classes[1] = FoldEdge }, func(s *FoldSpec) { s.Words = nil },
		func(s *FoldSpec) { s.Rules[0].Class = 0 }, func(s *FoldSpec) { s.Rules[0].Output = "longer" },
		func(s *FoldSpec) { s.Rules[0].Output = "é" }, func(s *FoldSpec) { s.Rules = make([]FoldRule, 513) },
	} {
		s := sampleFoldSpec(t)
		mutate(&s)
		if _, err := CompileFoldPlan(s); err == nil {
			t.Fatalf("invalid spec %d accepted", i)
		}
	}
}

func TestFoldNoAllocations(t *testing.T) {
	p, w := sampleFold(t)
	b := []byte("\tＡ\u200bBﬁ\u00adBar \n")
	out := FoldProjection{Lexemes: p.words, Words: w, Token: func(FoldToken) {}, Word: func(WordSpan) {}, Origin: func(GrammarSpan) {}}
	if a := testing.AllocsPerRun(10, func() {
		var dst [80]byte
		if p.Apply(dst[:], b, nil).Bytes != 11 || p.Apply(dst[:], b, &out).Bytes != 11 {
			t.Fatal("length")
		}
	}); a != 0 {
		t.Fatalf("steady-state allocations: %v", a)
	}
}

func TestFoldCutAtLimit(t *testing.T) {
	s := sampleFoldSpec(t)
	s.Limit = 5
	p, err := CompileFoldPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"abcdef", "abc\u00adZ", "abc𝐀", "abc\rXy"} {
		input := []byte(text)
		want := sampleFoldTrace(p, nil, input)
		if want.result.Status != Overflow || want.result.Read > 5 || want.result.Bytes > 5 {
			t.Fatal("invalid limited result")
		}
		for i := 0; i <= len(input); i++ {
			if got := sampleFoldTrace(p, nil, input, i); !reflect.DeepEqual(got, want) {
				t.Fatalf("budget changed at cut %d", i)
			}
		}
	}
}

func TestFoldLayerConsumption(t *testing.T) {
	plan, err := CompileFoldPlan(sampleFoldSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	lex, err := CompileLexicalPlan([]Word{{ID: 1, Text: "abfi", Match: WordPrefix, FoldASCII: true}, {ID: 2, Text: "red", Match: WordContains, FoldASCII: true}})
	if err != nil {
		t.Fatal(err)
	}
	sel := (OctetGate{Min: 1, Max: 80, Required: "\\"}).Compile(sampleOctets(t))
	for _, s := range []string{" Ａbﬁ red  ", "A\u200bbﬁ", " b\\x4cue  ", " \t ", "\xf2\xff", "Ａbﬁ\x81", string(bytes.Repeat([]byte("Ａ"), 29))} {
		for i := 0; i <= len(s); i++ {
			var buf [80]byte
			var x LexicalCursor
			var temp [16]byte
			r := plan.StartLexical(buf[:], nil, lex, &x)
			r.Feed([]byte(s[:i]), false)
			if _, _, ok := r.ProjectLayer(lex, sel, temp[:]); ok {
				t.Fatal("partial")
			}
			z := r.Feed([]byte(s[i:]), true)
			got, mask, ok := r.ProjectLayer(lex, sel, temp[:])
			if ok != (z.Status == 0 && z.Bytes != 0) {
				t.Fatal("status", i, z)
			}
			if !ok {
				continue
			}
			b := buf[:z.Bytes]
			if mask != BuildByteSetMask(string(b)) || got.Lexical != lex.Read(b) || got.End-got.Start != len(bytes.TrimSpace(b)) {
				t.Fatalf("projection %d %v", i, got)
			}
			if bytes.Contains(b, []byte("\\")) && (got.Layers != 1 || got.Octets.Bits[0] != 1) {
				t.Fatalf("inner %d %+v", i, got)
			}
		}
	}
}

func TestFoldLayerStack(t *testing.T) {
	p, err := CompileFoldPlan(sampleFoldSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	lex, err := CompileLexicalPlan([]Word{{ID: 1, Text: "Abfi", Match: WordPrefix, FoldASCII: true}})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte(" Ａbﬁ notes ")
	if n := testing.AllocsPerRun(100, func() {
		var dst [64]byte
		var x LexicalCursor
		r := p.StartLexical(dst[:], nil, lex, &x)
		r.Feed(input, true)
		layer, _, ok := r.ProjectLayer(lex, nil, nil)
		if !ok || layer.Lexical.Words != 1 {
			panic("projection")
		}
	}); n != 0 {
		t.Fatalf("allocs %v", n)
	}
}
