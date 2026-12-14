package ragel

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"unsafe"
)

func alternateTestOptions() SyntaxOptions {
	return SyntaxOptions{Languages: SyntaxAll, InnerLanguages: SyntaxAll, Sequence: true, Footprint: true,
		SQLRelations: true, MarkupRelations: true, HTMLAttributes: true, ResourceRelations: true, JavaScriptRelations: true,
		FieldAlternatives: AllFieldEncodings, IncludeBase64: true}
}

func alternateTestReduce(r *TokenRegisters, t SyntaxToken) {
	r[0]++
	r[1] = r[1]*177 + uint64(t.Start())*113 + uint64(t.End()) + t.WordID()
}

func alternateReference(t testing.TB, b []byte, o SyntaxOptions, mode FieldEncoding) FieldView {
	t.Helper()
	o.Field, o.FieldAlternatives, o.FieldProfile = mode, 0, true
	s, err := NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(alternateTestReduce)
	s.Push(b)
	s.Finish()
	v, ok := s.FieldView(mode)
	if !ok || v.Profile != s.FieldProfile() || v.Mapping != s.FieldSyntax() {
		t.Fatal("missing single view")
	}
	if mode != FieldIdentity && (v.Summary != s.FieldSyntax().Summary || v.SQLRelations != s.FieldSQLRelations() || v.MarkupRelations != s.FieldMarkupRelations() || v.JavaScriptRelations != s.FieldJavaScriptRelations() || v.Sequence != s.FieldSequence() || v.Reduction != s.FieldReduction()) {
		t.Fatal("single view accessors disagree", mode)
	}
	return v
}

func verifyAlternate(t testing.TB, actual, expected FieldView) {
	t.Helper()
	if actual.Profile == nil || *actual.Profile != *expected.Profile {
		t.Fatal("profile", expected.Profile.Encoding)
	}
	mode := expected.Profile.Encoding
	if actual.Summary == nil || *actual.Summary != *expected.Summary {
		t.Fatal("syntax", mode)
	}
	if mode != FieldIdentity {
		a, b := actual.Mapping, expected.Mapping
		if a == nil || a.Summary != actual.Summary || a.Encoding != mode || a.ErrorAt != b.ErrorAt || a.Changes != b.Changes || a.Mapped != b.Mapped || a.MapLimited != b.MapLimited || !reflect.DeepEqual(a.edits[:a.count], b.edits[:b.count]) {
			t.Fatal("mapping", mode)
		}
		actual.Mapping, expected.Mapping = nil, nil
	}
	if !reflect.DeepEqual(actual, expected) {
		x, y := reflect.ValueOf(actual), reflect.ValueOf(expected)
		for j := 0; j < x.NumField(); j++ {
			if !reflect.DeepEqual(x.Field(j).Interface(), y.Field(j).Interface()) {
				t.Fatal("observer", mode, x.Type().Field(j).Name)
			}
		}
		t.Fatal("view", mode)
	}
}

func TestAlternativeSyntax(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	var batch []*Scratch
	engines := []*Program{p, p.PureGoView()}
	for _, eng := range engines {
		sc, err := eng.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		batch = append(batch, sc)
	}
	for idx, text := range []string{
		"", "AA", "sameWord%41+space%2B", "parent%2520and%2520child", "AB%4", "AAAAAAB", "YUxwaGE%3D",
		`doc\uD83D\uDC26tail\nmore`, "p&#x2764;&#65;&amp;lt;&lt;strong&gt;", "é漢字+\xff%20",
		`<i title="width%20cm">label &amp; <b>go</b></i>`,
		`const marker='<span>'; info%28/home%2Bday/, tag%29;`, `{"field":"draw(12%29","v":"A%2BB"}`,
		`SELECT item FROM stock WHERE price %3E= 8 AND count%20%3E 2`,
		strings.Repeat("abc+", 240) + "note%28t%29" + strings.Repeat("&#65;", 680),
		strings.Repeat("a%20z%20mid%20tail", 140),
		strings.Repeat("sel", 125) + "%65ct%20item+FROM+catalog",
		`<p style="fill:url('/do%63/icon')"><a href="https%3A//a.test/a">test</a></p>`,
	} {
		raw := []byte(text)
		o := alternateTestOptions()
		o.Field = FieldEncoding(idx % 7)
		o.FieldGrams = idx%3 != 0
		if idx%4 == 2 {
			o.MaxTokens = 5
		}
		if idx%5 == 1 {
			o.MaxBytes = 9
		}
		if idx == 14 {
			o.MaxBytes = 1042
		}
		var expected [7]FieldView
		for j := range expected {
			expected[j] = alternateReference(t, raw, o, FieldEncoding(j))
		}
		var visits int
		s, err := NewSyntaxState(o, func(SyntaxEvent) { visits++ })
		if err != nil {
			t.Fatal(err)
		}
		s.SetTokenReducer(alternateTestReduce)
		for split := 0; split <= len(raw); split += max(1, len(raw)/16) {
			visits = 0
			s.Reset()
			s.Push(raw[:split])
			if _, ok := s.FieldView(FieldPercent); ok {
				t.Fatal("unfinished")
			}
			s.Push(raw[split:])
			v := s.Finish()
			s.Finish()
			if int(v.Events) != visits {
				t.Fatal("callback replay", idx)
			}
			for j, w := range expected {
				got, ok := s.FieldView(FieldEncoding(j))
				if !ok {
					t.Fatal(idx, split, j)
				}
				verifyAlternate(t, got, w)
			}
		}
		for i, sc := range batch {
			if err := sc.SetSyntaxReducer(o, alternateTestReduce); err != nil {
				t.Fatal(err)
			}
			if _, ok := sc.FieldView(FieldForm); ok {
				t.Fatal("stale observation")
			}
			opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}
			if _, err := engines[i].ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			for j, w := range expected {
				got, ok := sc.FieldView(FieldEncoding(j))
				if !ok {
					t.Fatal("missing field", i, idx, j)
				}
				verifyAlternate(t, got, w)
			}
			if err := sc.SetSyntax(SyntaxOptions{}); err != nil {
				t.Fatal(err)
			}
			if _, ok := sc.FieldView(FieldPercent); ok {
				t.Fatal("disabled")
			}
		}
	}
}

func TestAlternativeBoundaries(t *testing.T) {
	// A duplicate request still collects the original profile and uses
	// the normal declared decoder exactly once.
	q, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Field: FieldForm, FieldAlternatives: 1 << FieldForm}, nil)
	if err != nil {
		t.Fatal(err)
	}
	q.Push([]byte("n+v"))
	q.Finish()
	raw, ok := q.FieldView(FieldIdentity)
	if !ok || q.alternatives.lanes[FieldForm] != nil {
		t.Fatal("duplicate")
	}
	verifyProfile(t, raw.Profile, FieldIdentity, "n+v", true)
	verifyProfile(t, q.FieldProfile(), FieldForm, "n v", true)
	for _, mask := range []FieldSet{1, 128, 255} {
		if _, e := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, FieldAlternatives: mask}, nil); e == nil {
			t.Fatal("bad mask", mask)
		}
	}
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, FieldAlternatives: 1<<FieldForm | 1<<FieldPercent}, nil)
	s.Push([]byte("name"))
	s.Finish()
	if x, ok := s.FieldView(FieldJSONString); ok || x != (FieldView{}) {
		t.Fatal("unrequested view")
	}
	for _, k := range []FieldEncoding{FieldForm, FieldPercent} {
		v, ok := s.FieldView(k)
		if !ok || v.Summary != &s.out || s.alternatives.lanes[k].parser != nil {
			t.Fatal("unnecessary fork", k)
		}
	}
	s.Reset()
	s.Push([]byte("name+title%2Bmore"))
	s.Finish()
	a, _ := s.FieldView(FieldForm)
	b, _ := s.FieldView(FieldPercent)
	verifyProfile(t, a.Profile, FieldForm, "name title+more", true)
	verifyProfile(t, b.Profile, FieldPercent, "name+title+more", true)
	if a.Summary == b.Summary || a.Mapping.Changes != 2 || b.Mapping.Changes != 1 {
		t.Fatal("crossed decoders")
	}
	s.Reset()
	s.Push([]byte("same"))
	s.Finish()
	v, _ := s.FieldView(FieldForm)
	if v.Summary != &s.out || v.Mapping.Changes != 0 || v.Profile.Bytes != 4 {
		t.Fatal("reused branch")
	}
}

func TestAlternativeRegionPlan(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, eng := range []*Program{p, p.PureGoView()} {
		rg, err := eng.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rg.Close()
		inputs := [][]byte{[]byte("alpha%20beta"), []byte("A%2"), []byte("book+1"), []byte(`date\u0020stamp`), bytes.Repeat([]byte("a%2Bbc+def%25"), 90), []byte("plain")}
		plan := func(i int) (SyntaxOptions, TokenReducer) {
			o := alternateTestOptions()
			o.Field = FieldEncoding(i % 7)
			o.IncludeBase64 = false
			if i%3 == 0 {
				o.FieldAlternatives = 1<<FieldForm | 1<<FieldPercent
			}
			if i%4 == 0 {
				o.FieldAlternatives = 0
				o.FieldProfile = true
			}
			return o, alternateTestReduce
		}
		if err = rg.SetTokenPlan(plan); err != nil {
			t.Fatal(err)
		}
		seen := 0
		visit := func(i int, b []byte, sc *Scratch) {
			seen++
			o, _ := plan(i)
			for j := FieldIdentity; j <= FieldHTMLReferences; j++ {
				v, ok := sc.FieldView(j)
				if ok != (j == FieldIdentity || o.Field == j || o.FieldAlternatives&(1<<j) != 0) {
					t.Fatal(i, j, ok)
				}
				if !ok || j == FieldIdentity && o.FieldAlternatives == 0 && o.Field != FieldIdentity {
					continue
				}
				verifyAlternate(t, v, alternateReference(t, b, o, j))
			}
		}
		opts := StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}
		if err = rg.Begin(0, opts, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		for i := range 80 {
			if ok, e := rg.Push(i, inputs[i%len(inputs)]); e != nil || !ok {
				t.Fatal(i, e)
			}
		}
		if _, err = rg.Finish(); err != nil || seen != 80 {
			t.Fatal(seen, err)
		}
	}
}

func TestAlternativeReused(t *testing.T) {
	s, _ := NewSyntaxState(alternateTestOptions(), nil)
	b := []byte(`function save(x) { render("tag", 'page%20title+note&amp;info'); }`)
	f := func() { s.Reset(); s.Push(b); s.Finish() }
	f()
	if n := testing.AllocsPerRun(50, f); n != 0 {
		t.Fatal(n)
	}
	t.Log("set, branch and parser bytes excluding optional observers", unsafe.Sizeof(fieldAlternatives{}), unsafe.Sizeof(fieldAlternative{}), unsafe.Sizeof(SyntaxState{}))
}

func FuzzAlternativeViews(f *testing.F) {
	for _, b := range []string{"one+two%2Bthree", "a%2520b", "# &amp;&#x30;", `\uD83D\uDC26`, "aGVsbG8%3D", "one%4", "/* a */%28'abc'%29"} {
		f.Add([]byte(b), uint8(3), uint8(10), uint16(100))
	}
	p := syntaxProgram(f)
	defer p.Close()
	f.Fuzz(func(t *testing.T, b []byte, k, n uint8, l uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		o := alternateTestOptions()
		o.Field = FieldEncoding(k % 7)
		o.FieldGrams = k&1 != 0
		o.MaxBytes = int(l % 4097)
		o.MaxTokens = int(n)
		s, _ := NewSyntaxState(o, nil)
		s.SetTokenReducer(alternateTestReduce)
		mid := min(len(b), int(k))
		s.Push(b[:mid])
		s.Push(b[mid:])
		s.Finish()
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		if err = sc.SetSyntaxReducer(o, alternateTestReduce); err != nil {
			t.Fatal(err)
		}
		if _, err = p.ScanStream(b, 0, StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}, sc); err != nil {
			t.Fatal(err)
		}
		for j := FieldIdentity; j <= FieldHTMLReferences; j++ {
			v, ok := s.FieldView(j)
			w, present := sc.FieldView(j)
			if !ok || !present {
				t.Fatal("missing", j)
			}
			verifyAlternate(t, v, w)
		}
		mode := FieldEncoding(n % 7)
		v, _ := s.FieldView(mode)
		verifyAlternate(t, v, alternateReference(t, b, o, mode))
	})
}
