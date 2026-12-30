package ragel

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func exampleMedia(t testing.TB) *MediaPlan {
	t.Helper()
	spec := MediaSpec{Syntax: fixtureQualified(), Terms: []MediaTerm{
		{1, "Application/JSON", WordExact, MediaWhole, 1, true},
		{2, "application/json", WordExact, MediaEssence, 2, false},
		{3, "+json", WordSuffix, MediaEssence, 2, false},
		{4, "text/", WordPrefix, MediaWhole, 4, false},
		{5, "form", WordContains, MediaSubtype, 8, false},
		{6, "json", WordContains, MediaWhole, 16, false},
		{7, "text/", WordPrefix, MediaEssence, 32, false},
		{8, "x-", WordPrefix, MediaSubtype, 64, false},
		{9, "json", WordSuffix, MediaSubtype, 128, false},
		{10, "x-form", WordExact, MediaSubtype, 256, false},
		{11, "text/plain", WordSuffix, MediaWhole, 512, false},
		{12, "a/b", WordContains, MediaEssence, 1024, false},
	}}
	spec.Tags['"'] = 1
	spec.Tags['+'] = 2
	spec.Tags[' '] = 4
	p, err := CompileMediaPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Terms[0].Text = "oops"
	return p
}

func asciiMediaReference(b []byte) (uint64, []byte) {
	low := bytes.Clone(b)
	for i, c := range low {
		if c >= 'A' && c <= 'Z' {
			low[i] = c + 32
		}
	}
	raw := string(low)
	const white = " \t\n\r\v\f"
	name, _, _ := strings.Cut(raw, ";")
	name = strings.Trim(name, white)
	_, sub, _ := strings.Cut(name, "/")
	sub = strings.Trim(sub, white)
	var bits uint64
	for i, match := range []bool{
		raw == "application/json",
		name == "application/json",
		strings.HasSuffix(name, "+json"),
		strings.HasPrefix(raw, "text/"),
		strings.Contains(sub, "form"),
		strings.Contains(raw, "json"),
		strings.HasPrefix(name, "text/"),
		strings.HasPrefix(sub, "x-"),
		strings.HasSuffix(sub, "json"),
		sub == "x-form",
		strings.HasSuffix(raw, "text/plain"),
		strings.Contains(name, "a/b"),
	} {
		if match {
			bits |= 1 << i
		}
	}
	return bits, low
}

func checkMedia(t testing.TB, p *MediaPlan, b []byte, split int) {
	t.Helper()
	want, low := asciiMediaReference(b)
	var one, part MediaFacts
	a, c := make([]byte, len(b)), make([]byte, len(b))
	p.ReadInto(b, a, &one)
	if one.Words != want || !bytes.Equal(low, a) || one.Start != 0 || one.End != len(b) || one.EssenceStart > one.SubtypeStart || one.SubtypeStart > one.EssenceEnd || one.EssenceEnd > one.End {
		t.Fatalf("media %q spans %+v want %#x", b, one, want)
	}
	var r MediaReader
	const base = 29
	if r.Reset(p, base, c) != nil || r.Feed(b[:split]) != nil || r.Status()&Partial == 0 || r.Feed(nil) != nil || r.Feed(b[split:]) != nil || r.End(&part) != nil {
		t.Fatal("lifecycle")
	}
	part.Start -= base
	part.End -= base
	part.EssenceStart -= base
	part.EssenceEnd -= base
	part.SubtypeStart -= base
	if part != one || !bytes.Equal(a, c) || r.Feed(nil) == nil || r.End(&part) == nil {
		t.Fatalf("split %d changed facts %+v, %+v", split, part, one)
	}
}

func TestMediaScopeAndChunks(t *testing.T) {
	p := exampleMedia(t)
	for _, raw := range []string{"", " ", "a/", "/json", "text/plain; folder=application/json", "Application/Json", " application/JSON \t; q=0", "x/json+xml", "Text/x-FORM ; charset=AbC", "text/form;A=\"x\\\"y\"", "text/form;A=\"", "x/ foo+json ; y=123", "application/Jsonp", "invalid;", "a/b;z=TEXT/PLAIN", "x/a/b", "a/ x-forM ", "foo/字節", "a\x00b", "\r\n", "application/xxx+json;a=42"} {
		b := []byte(raw)
		for i := 0; i <= len(b); i++ {
			checkMedia(t, p, b, i)
		}
	}
	raw := []byte("TEXT/PLAIN; q=\"a+B\"")
	var f MediaFacts
	p.ReadInto(raw, make([]byte, 2), &f)
	if f.Status != Overflow || f.Tags != 7 || !f.Parameters || !f.Upper || f.Has(1) || !f.Has(4) {
		t.Fatalf("facts %+v", f)
	}
	if a := testing.AllocsPerRun(400, func() { p.ReadInto(raw, nil, &f) }); a != 0 {
		t.Fatalf("allocs %f", a)
	}
	var r MediaReader
	if r.Reset(p, math.MaxInt-1, nil) != nil || r.Feed(raw) == nil || r.Feed(raw[:1]) != nil || r.End(&f) != nil || f.End != math.MaxInt {
		t.Fatal("offset guard")
	}
	for _, s := range []MediaSpec{{}, {Terms: []MediaTerm{{1, "x", WordBoundary, MediaSubtype, 0, false}}}, {Terms: []MediaTerm{{1, "x", WordExact, MediaSubtype, 0, true}}}, {Terms: []MediaTerm{{1, "π", WordExact, MediaWhole, 0, false}}}} {
		if _, err := CompileMediaPlan(s); err == nil {
			t.Fatal("invalid media schema")
		}
	}
}

func TestMediaReferenceActivatesBodyOnly(t *testing.T) {
	p := exampleMedia(t)
	sch := Schema{Media: p, Words: []Word{{ID: 1, Text: "blue", Match: WordExact}}, Grammar: Grammar{
		Triggers: []Trigger{{AllOf(InRole(3), HasMedia(2)), ProjectJSON}},
		Rules:    []Production{When(1, DecodedWord(1)), When(2, HasMedia(2))},
	}}
	plan := testGrammar(t, sch)
	var s GrammarStream
	s.Reset(plan, nil)
	var f MediaFacts
	p.ReadInto([]byte("APPLICATION/JSON"), nil, &f)
	if f.Canonical != "application/json" || s.BindMedia(&f) != nil || s.Media().Start != 0 || s.Media().End != len(f.Canonical) {
		t.Fatal("missing declaration")
	}
	data := []byte("bl\\u0075e")
	header := grammarField(t, &s, 1, 20, data)
	body := grammarField(t, &s, 3, 40, data)
	if header.Derived.View != RawView || body.Derived.View != JSONView || body.Facts != 3 || body.Raw.Has(1) {
		t.Fatal("wrong activation")
	}
	p.ReadInto([]byte("text/plain"), nil, &f)
	if s.BindMedia(&f) != nil || s.Media().Status&Invalid == 0 || s.Media().Classes != 0 {
		t.Fatal("conflicting types")
	}
	conflict := grammarField(t, &s, 3, 90, data)
	if conflict.Status&Invalid == 0 || conflict.Raw.Bytes != len(data) || conflict.Derived.View != RawView || conflict.Known != 0 {
		t.Fatal("lost raw observation or trusted conflict")
	}
	s.Reset(plan, nil)
	missing := grammarField(t, &s, 3, 0, data)
	if missing.Derived.View != RawView || missing.Facts != 0 || s.Media().Present {
		t.Fatal("control escaped message")
	}
	p.ReadInto([]byte("text/plain; name=application/json"), nil, &f)
	if s.BindMedia(&f) != nil || grammarField(t, &s, 3, 90, data).Active != 0 {
		t.Fatal("parameter selected decoder")
	}
	s.Reset(plan, nil)
	p.ReadInto([]byte("x/a+json; bad=\""), nil, &f)
	if s.BindMedia(&f) != nil || grammarField(t, &s, 3, 90, data).Active != 0 {
		t.Fatal("truncated control selected decoder")
	}
	other := exampleMedia(t)
	other.ReadInto([]byte("application/json"), nil, &f)
	if s.BindMedia(&f) == nil {
		t.Fatal("wrong media vocabulary")
	}
	sch.Media = nil
	if _, err := CompileSchema(sch); err == nil {
		t.Fatal("missing media declaration")
	}
}

func FuzzMediaPlanChunks(f *testing.F) {
	p := exampleMedia(f)
	for _, s := range []string{"application/json", "x/y+json;USER=Foo", " TEXT/x-FORM \t;A=\"\\\"\"", "x/json", "a/b; c=\"text/plain"} {
		f.Add([]byte(s), uint16(3))
	}
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		if len(b) > 2048 {
			t.Skip()
		}
		checkMedia(t, p, b, int(cut)%(len(b)+1))
	})
}

func TestMediaCompiledContinuation(t *testing.T) {
	p := exampleMedia(t)
	base := []byte("APPlication/JsOn")
	for i := 0; i <= len(base); i++ {
		b := bytes.Clone(base)
		if i < len(b) {
			b[i] = '!'
		}
		for k := 0; k <= len(b); k++ {
			var a, stream MediaFacts
			var r MediaReader
			var fastDst, streamDst [64]byte
			p.ReadInto(b, fastDst[:k], &a)
			if r.Reset(p, 0, streamDst[:k]) != nil {
				t.Fatal("reset")
			}
			for j := range b {
				if r.Feed(b[j:j+1]) != nil {
					t.Fatal("feed")
				}
			}
			if r.End(&stream) != nil || a != stream || fastDst != streamDst {
				t.Fatalf("mismatch at %d budget %d, got %+v expected %+v", i, k, a, stream)
			}
		}
	}
	spec := MediaSpec{Syntax: fixtureQualified()}
	spec.Terms = []MediaTerm{{1, "TEXT/PLAIN", WordExact, MediaWhole, 1, true}}
	spec.Tags['T'] = 4
	plan, err := CompileMediaPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	var a MediaFacts
	plan.ReadInto([]byte("Text/Plain"), nil, &a)
	if a.Tags != 4 || a.Canonical != "text/plain" {
		t.Fatalf("raw tags lost %+v", a)
	}
}

func TestMediaComponentAnchors(t *testing.T) {
	spec := MediaSpec{Syntax: fixtureQualified(), Terms: []MediaTerm{
		{1, "a/", WordPrefix, MediaWhole, 1, false},
		{2, "a/x", WordExact, MediaEssence, 2, false},
		{3, "a/", WordPrefix, MediaEssence, 4, false},
		{4, "+y", WordSuffix, MediaEssence, 8, false},
		{5, "a", WordContains, MediaWhole, 16, false},
		{6, "x", WordExact, MediaSubtype, 32, false},
		{7, "x", WordPrefix, MediaSubtype, 64, false},
		{8, "+y", WordSuffix, MediaSubtype, 128, false},
	}}
	spec.Tags['#'] = 1
	spec.Tags[' '] = 2
	p, err := CompileMediaPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		s          string
		classes    Class
		head, tags uint16
	}{
		{"a/x;# ", 1 | 2 | 4 | 16 | 32 | 64, 0, 3},
		{"\u2002A/x\u2003;#", 2 | 4 | 16 | 32 | 64, 0, 1},
		{"a/\u00a0x\u00a0", 1 | 4 | 16 | 32 | 64, 0, 0},
		{" a/x" + strings.Repeat("z", 300) + "+y\u2002;#", 4 | 8 | 16 | 64 | 128, 2, 3},
		{"a/\u00a0x" + strings.Repeat("z", 300) + "+y\u2002", 1 | 4 | 8 | 16 | 64 | 128, 0, 0},
		{"\u2002;# ", 0, 0, 3},
	} {
		var whole MediaFacts
		p.ReadInto([]byte(tc.s), nil, &whole)
		if whole.PrefixTags != tc.head || whole.Tags != tc.tags {
			t.Fatal("tag domains", whole.PrefixTags, whole.Tags)
		}
		orig := whole
		for cut := 0; cut <= len(tc.s); cut++ {
			var r MediaReader
			var got MediaFacts
			if r.Reset(p, 17, nil) != nil || r.Feed([]byte(tc.s[:cut])) != nil || r.Feed([]byte(tc.s[cut:])) != nil || r.End(&got) != nil {
				t.Fatal("delivery")
			}
			cl, ok := got.UnicodeAnchors(tc.s)
			if !ok || cl != tc.classes || got.PrefixTags != tc.head || got.Tags != tc.tags {
				t.Fatalf("length %d split %d classes %d want %d", len(tc.s), cut, cl, tc.classes)
			}
		}
		if cl, ok := whole.UnicodeAnchors(tc.s); !ok || cl != tc.classes || whole != orig {
			t.Fatal("mutated fact or inconsistent whole field")
		}
		if _, ok := whole.UnicodeAnchors(tc.s + "extra"); ok {
			t.Fatal("mismatched spelling")
		}
	}
}
