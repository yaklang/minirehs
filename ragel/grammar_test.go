package ragel

import (
	"bytes"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func testGrammar(t testing.TB, sch Schema) *GrammarPlan {
	t.Helper()
	p, err := CompileSchema(sch)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func grammarField(t testing.TB, s *GrammarStream, role Role, base int, chunks ...[]byte) FieldFacts {
	t.Helper()
	if err := s.Begin(role, base); err != nil {
		t.Fatal(err)
	}
	for _, chunk := range chunks {
		if err := s.Feed(chunk); err != nil {
			t.Fatal(err)
		}
	}
	f, err := s.End()
	if err != nil {
		t.Fatal(err)
	}
	if f.Status&(Partial|Pending) != 0 {
		t.Fatalf("unfinished field %v", f.Status)
	}
	return f
}

func TestGrammarCompileAndControl(t *testing.T) {
	const (
		header Role = 1
		body   Role = 2
	)
	schema := Schema{
		Words: []Word{
			{ID: 1, Text: "form", Match: WordExact, FoldASCII: true, Class: 4},
			{ID: 2, Text: "name", Match: WordBoundary, Class: 8},
			{ID: 3, Text: "ready", Match: WordContains, Class: 8},
		},
		Grammar: Grammar{
			Rules: []Production{
				When(4, If(InRole(body), Ref(3)).Else(Ref(1))),
				When(3, Select(If(Prior(1), DecodedWord(2)), If(Always(), Ref(2)))),
				When(2, AnyOf(HasWord(2), HasClass(8))),
				{ID: 1, Test: AllOf(InRole(header), HasWord(1)), Export: true},
				When(5, DecodedClass(8)),
				When(6, AllOf(HasBoundary(MorphBoundWhitespace), Not(HasWord(3)))),
				When(7, DecodedBoundary(MorphBoundDecodeDelta)),
			},
			Triggers: []Trigger{{AllOf(InRole(body), Prior(1)), ProjectForm}},
		},
	}
	p := testGrammar(t, schema)
	schema.Words[0].Text = "bad"
	schema.Grammar.Rules[0] = When(4, Condition{})
	var s GrammarStream
	s.Reset(p, nil)
	h := grammarField(t, &s, header, 5, []byte("FORM"))
	if h.Facts != 9 || h.Raw.Words != 1 || h.Active != 0 {
		t.Fatal(h)
	}
	f := grammarField(t, &s, body, 16, []byte(" prefix+na%"), []byte("6"), []byte("De"))
	if f.Derived.View != FormView || f.Raw.Words != 0 || !f.Derived.Has(2) || f.Derived.Classes != 8 || f.Facts != 124 || f.Known != 127 || f.Derived.Bytes != 12 || !f.Derived.ContainsByte(' ') {
		t.Fatal(f)
	}
	s.Reset(p, nil)
	f = grammarField(t, &s, body, 0, []byte("ready"))
	if f.Derived.View != RawView || f.Facts != 14 || f.Known != 47 || s.Stats().DerivedBytes != 0 {
		t.Fatal(f)
	}
	if _, ok := f.Get(5); ok {
		t.Fatal("disabled view must be unknown")
	}
	if _, ok := f.Get(0); ok {
		t.Fatal("zero ID")
	}
}

func TestGrammarRejectsBadGraphs(t *testing.T) {
	var deep Condition
	for i := 0; i < 70; i++ {
		deep = Not(deep)
	}
	cases := []Schema{
		{Words: []Word{{ID: 1, Text: "x"}, {ID: 1, Text: "x"}}},
		{Words: []Word{{ID: 65, Text: "x"}}},
		{Words: []Word{{ID: 1, Text: ""}}},
		{Words: []Word{{ID: 1, Text: strings.Repeat("x", 65)}}},
		{Limits: GrammarLimits{Depth: 33}},
		{Limits: GrammarLimits{Events: -1}},
		{Grammar: Grammar{Rules: []Production{When(1, Ref(1))}}},
		{Grammar: Grammar{Rules: []Production{When(1, Ref(2)), When(2, Ref(1))}}},
		{Grammar: Grammar{Rules: []Production{When(1, Prior(1))}}},
		{Grammar: Grammar{Rules: []Production{When(1, Ref(2))}}},
		{Grammar: Grammar{Rules: []Production{When(1, Always()), When(1, Always())}}},
		{Grammar: Grammar{Rules: []Production{When(1, HasWord(1))}}},
		{Grammar: Grammar{Rules: []Production{When(1, HasClass(1))}}},
		{Grammar: Grammar{Rules: []Production{When(1, deep)}}},
		{Grammar: Grammar{Rules: []Production{When(1, DecodedBoundary(1))}}},
		{Grammar: Grammar{Triggers: []Trigger{{HasBoundary(1), ProjectForm}}}},
		{Grammar: Grammar{Triggers: []Trigger{{Always(), 1 << 7}}}},
	}
	for i, sch := range cases {
		if _, e := CompileSchema(sch); e == nil {
			t.Errorf("accepted case %d", i)
		}
	}
	p := testGrammar(t, Schema{Grammar: Grammar{Rules: []Production{When(1, InRole(5)), When(2, InRole(5)), When(3, Ref(2))}}})
	if len(p.nodes) != 2 {
		t.Fatalf("did not share expressions %v", p.nodes)
	}
}

func grammarExample() Schema {
	return Schema{
		Words: []Word{
			{ID: 1, Text: "tag", Match: WordBoundary, FoldASCII: true, Class: 4},
			{ID: 2, Text: "tag", Match: WordContains},
			{ID: 3, Text: "a", Match: WordPrefix},
			{ID: 4, Text: "ag", Match: WordSuffix},
			{ID: 5, Text: "tag", Match: WordExact},
			{ID: 6, Text: "ag", Match: WordContains},
			{ID: 64, Text: "Tag", Match: WordExact},
		},
		Grammar: Grammar{Triggers: []Trigger{{Always(), ProjectPercent | ProjectGroups}}},
	}
}

func TestGrammarSpansAndRecovery(t *testing.T) {
	p := testGrammar(t, grammarExample())
	var s GrammarStream
	var ev []GrammarEvent
	s.Reset(p, func(e GrammarEvent) { ev = append(ev, e) })
	if err := s.Begin(7, 100); err != nil {
		t.Fatal(err)
	}
	for _, piece := range []string{"t%", "6", "1g"} {
		if err := s.Feed([]byte(piece)); err != nil || s.Status()&(Partial|Pending) != (Partial|Pending) {
			t.Fatal(err, s.Status())
		}
	}
	for _, e := range ev {
		if e.Word == 1 || e.Word == 4 || e.Word == 5 {
			t.Fatal("premature right boundary", e)
		}
	}
	f, e := s.End()
	if e != nil || f.Raw.Words != 0 || f.Derived.Words != 59 || f.Derived.Bytes != 3 {
		t.Fatal(f, e)
	}
	if len(ev) != 5 {
		t.Fatal(ev)
	}
	for _, x := range ev {
		if x.View != PercentView || x.Role != 7 || x.RawEnd != 105 || x.End != 3 {
			t.Fatal(x)
		}
		if x.Word == 4 || x.Word == 6 {
			if x.RawStart != 101 || x.Start != 1 {
				t.Fatal(x)
			}
		} else if x.RawStart != 100 || x.Start != 0 {
			t.Fatal(x)
		}
	}
	ev = nil
	f = grammarField(t, &s, 5, 40, []byte("]ab%28'('[]%29%z%"))
	if f.Status != Invalid|Recovered || f.Raw.Groups != 1 || f.Derived.Groups != 2 || f.Derived.Bytes != f.Raw.Bytes-4 {
		t.Fatal(f)
	}
	var call *GrammarEvent
	for i := range ev {
		if ev[i].Kind == GrammarCall {
			call = &ev[i]
		}
	}
	if call == nil || call.Head != (GrammarSpan{41, 43, 1, 3}) || call.Body != (GrammarSpan{46, 51, 4, 9}) || call.GrammarSpan != (GrammarSpan{41, 54, 1, 10}) {
		t.Fatal(ev)
	}
	f = grammarField(t, &s, 8, 99, []byte("Tag"))
	if f.Status != 0 || !f.Raw.Has(64) || f.Raw.Has(5) || !f.Raw.Has(1) {
		t.Fatal(f)
	}
}

func TestGrammarResourceBounds(t *testing.T) {
	schema := grammarExample()
	schema.Limits = GrammarLimits{DerivedBytes: 3, Events: 1, Depth: 1}
	schema.Grammar.Rules = []Production{When(1, DecodedWord(1)), When(2, DecodedWord(2)), When(3, HasWord(2))}
	p := testGrammar(t, schema)
	var s GrammarStream
	seen := 0
	s.Reset(p, func(GrammarEvent) { seen++ })
	f := grammarField(t, &s, 1, 0, []byte("tagx([)] tag"))
	if f.Status&Overflow == 0 || f.Derived.Has(1) || f.Derived.Has(4) || f.Known != 6 || f.Facts != 6 || f.Raw.Bytes != 12 || !f.Raw.Has(1) {
		t.Fatal(f)
	}
	f = grammarField(t, &s, 1, 20, []byte("tag"))
	if f.Derived.Bytes != 0 || f.Raw.Bytes != 3 || f.Status&Overflow == 0 || !f.Raw.Has(5) {
		t.Fatal(f)
	}
	if st := s.Stats(); st.DerivedBytes != 3 || st.Events != 1 || seen != 1 || st.Dropped < 2 || st.MaxDepth != 1 || st.RawBytes != 15 {
		t.Fatal(st)
	}
	s.Reset(p, nil)
	f = grammarField(t, &s, 1, 0, []byte("tag"))
	if f.Status != 0 || f.Known != 7 || f.Facts != 7 || s.Stats().Events != 0 {
		t.Fatal(f)
	}
	s.Reset(nil, nil)
	if s.Feed(nil) == nil || s.Begin(1, 0) == nil {
		t.Fatal("unbound stream accepted input")
	}
	if _, err := s.End(); err == nil {
		t.Fatal("unbound End")
	}
	s.Reset(p, nil)
	if s.Begin(1, -1) == nil || s.Begin(1, int(^uint(0)>>1)) != nil || s.Begin(1, 0) == nil || s.Feed([]byte("x")) == nil {
		t.Fatal("offset/lifecycle")
	}
}

func TestGrammarWordBoundaries(t *testing.T) {
	word := strings.Repeat("x", 64)
	sch := grammarExample()
	sch.Words = append(sch.Words, Word{ID: 7, Text: word, Match: WordBoundary})
	p := testGrammar(t, sch)
	var s GrammarStream
	s.Reset(p, nil)
	for _, tc := range []struct {
		v    string
		want uint64
	}{
		{"tag", 59}, {"Tag", 1<<63 | 41}, {"tAg", 1}, {"atag", 46}, {"tag_", 34}, {"1tag", 42}, {"éTag", 40},
		{" tag!", 35}, {word, 64}, {"a" + word, 4}, {"?" + word + "?", 64}, {word + "y", 0},
	} {
		for i := 0; i <= len(tc.v); i++ {
			f := grammarField(t, &s, 1, 0, []byte(tc.v[:i]), nil, []byte(tc.v[i:]))
			if f.Raw.Words != tc.want || f.Derived.Words != tc.want {
				t.Fatalf("%q @%d %x want %x", tc.v, i, f.Raw.Words, tc.want)
			}
		}
	}
	var raw [256]byte
	var words []Word
	for i := range raw {
		raw[i] = byte(i)
		if i%64 == 63 {
			words = append(words, Word{ID: WordID(len(words) + 1), Text: string(raw[i-63 : i+1]), Match: WordContains})
		}
	}
	s.Reset(testGrammar(t, Schema{Words: words}), nil)
	f := grammarField(t, &s, 0, 0, raw[:])
	if f.Raw.Words != 15 {
		t.Fatal(f)
	}
}

func TestGrammarExactAndFoldedOverlap(t *testing.T) {
	// Distinct machines can finish on the same byte. Retain both hits,
	// defer the boundary, and clear the suffix on the next byte.
	p := testGrammar(t, Schema{Words: []Word{
		{ID: 1, Text: "Ab", Match: WordExact},
		{ID: 2, Text: "b", Match: WordSuffix},
		{ID: 3, Text: "aB", Match: WordBoundary, FoldASCII: true},
		{ID: 64, Text: "B", Match: WordContains, FoldASCII: true},
	}})
	const high = uint64(1) << 63
	var s GrammarStream
	s.Reset(p, nil)
	for _, tc := range []struct {
		text string
		want uint64
	}{
		{"Ab", high | 7}, {"ab", high | 6}, {"Ab.", high | 4},
		{"Abc", high}, {"A", 0}, {"b", high | 2},
	} {
		data := []byte(tc.text)
		for cut := 0; cut <= len(data); cut++ {
			f := grammarField(t, &s, 0, 11, data[:cut], nil, data[cut:])
			if f.Raw.Words != tc.want {
				t.Fatalf("size %d cut %d: got %x, want %x", len(data), cut, f.Raw.Words, tc.want)
			}
		}
	}
}

func checkGrammarChunks(t *testing.T, p *GrammarPlan, raw []byte, parts [][]byte) {
	t.Helper()
	run := func(chunks ...[]byte) (FieldFacts, []GrammarEvent, GrammarStats) {
		var s GrammarStream
		var es []GrammarEvent
		s.Reset(p, func(e GrammarEvent) { es = append(es, e) })
		f := grammarField(t, &s, 1, 14, chunks...)
		return f, es, s.Stats()
	}
	a, b, c := run(raw)
	x, y, z := run(parts...)
	if a != x || !reflect.DeepEqual(b, y) || c != z || z.RawBytes != len(raw) {
		t.Fatal("chunk dependent result", len(raw))
	}
	for _, e := range y {
		if e.RawStart < 14 || e.RawEnd > 14+len(raw) || e.RawStart >= e.RawEnd || e.Start >= e.End {
			t.Fatal(e)
		}
	}
}

func TestGrammarRandomPartitions(t *testing.T) {
	p := testGrammar(t, grammarExample())
	rng := rand.New(rand.NewSource(7))
	alphabet := []byte(" tAg[]()tag%61%(){}'\"%2B_\n\x00\xff\\tag")
	for n := 0; n < 1200; n++ {
		data := make([]byte, rng.Intn(256))
		for i := range data {
			data[i] = alphabet[rng.Intn(len(alphabet))]
		}
		var parts [][]byte
		for pos := 0; pos < len(data); {
			k := min(len(data), pos+1+rng.Intn(17))
			parts = append(parts, data[pos:k], nil)
			pos = k
		}
		checkGrammarChunks(t, p, data, parts)
	}
}

func FuzzGrammarChunks(f *testing.F) {
	p := testGrammar(f, grammarExample())
	for _, x := range []string{"", "a%", "tag(", "%74%61g", "ab([)]%", "tag%2Btag", "%ff%00%6"} {
		f.Add([]byte(x), uint16(1))
	}
	f.Fuzz(func(t *testing.T, data []byte, cut uint16) {
		if len(data) > 8192 {
			t.Skip()
		}
		k := int(cut) % (len(data) + 1)
		checkGrammarChunks(t, p, data, [][]byte{data[:k], nil, data[k:]})
	})
}

func TestGrammarConcurrentReuse(t *testing.T) {
	p := testGrammar(t, grammarExample())
	data := bytes.Repeat([]byte("tag(tag) "), 6)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var s GrammarStream
			for j := 0; j < 100; j++ {
				s.Reset(p, nil)
				_ = s.Begin(7, 0)
				_ = s.Feed(data)
				f, e := s.End()
				if e != nil || f.Raw.Groups != 6 || !f.Raw.Has(1) {
					t.Error("shared state")
					return
				}
			}
		}()
	}
	wg.Wait()
	var s GrammarStream
	run := func() { s.Reset(p, nil); _ = s.Begin(7, 0); _ = s.Feed(data); _, _ = s.End() }
	if n := testing.AllocsPerRun(500, run); n != 0 {
		t.Fatalf("steady allocs %v", n)
	}
}

func BenchmarkGrammarStream(b *testing.B) {
	p := testGrammar(b, grammarExample())
	data := bytes.Repeat([]byte("ref(tag, t%61g)\t"), 8)
	var s GrammarStream
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Reset(p, nil)
		_ = s.Begin(7, 0)
		_ = s.Feed(data)
		_, _ = s.End()
	}
}
