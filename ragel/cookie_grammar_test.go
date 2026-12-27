package ragel

import (
	"bytes"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func cookieTestSchema(t testing.TB) CookieSchema {
	t.Helper()
	objects, err := CompileEncodedObjectPlan(EncodedObjectSpec{Prefix: "Item", MinSingle: 10, MinRepeated: 14, Limit: 80, SingleVeto: "(", RepeatedVeto: "%+();"})
	if err != nil {
		t.Fatal(err)
	}
	forms, err := CompileASCIIClassifier([]string{"[A-Za-z0-9_-]+", "[A-F0-9]+", "a.+"}, 48)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := CompileASCIIClassifier([]string{"[a-z ]+", "a.*"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	return CookieSchema{
		Fields:     CookieSpec{NameContains: []string{"cat", "bird"}, NameExact: []string{"Key", "Nine"}, NameSpecial: "/", OrphanHeaders: []string{"Field"}, Objects: objects, Forms: forms, MaxValueBytes: 32, MaxFormBytes: 12},
		ExtraForms: extra, MaxExtraBytes: 20,
		Fragment: Schema{Words: []Word{
			{ID: 1, Text: "plain", Match: WordExact, Class: 1},
			{ID: 2, Text: "fragment", Match: WordBoundary, FoldASCII: true, Class: 2},
			{ID: 3, Text: "en", Match: WordContains, Class: 4},
			{ID: 4, Text: "end", Match: WordSuffix},
		}, Grammar: Grammar{Rules: []Production{
			When(1, AllOf(InRole(CookieLaterFragment), HasWord(1))),
			When(2, HasClass(2)), When(3, HasBoundary(MorphBoundWhitespace)),
			When(4, AnyOf(HasClass(4), HasWord(4))),
		}}},
	}
}
func newTestCookieGrammar(t testing.TB) *CookieGrammar {
	t.Helper()
	g, err := CompileCookieSchema(cookieTestSchema(t))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func cookieParts(t testing.TB, g *CookieGrammar, raw []byte, chunks [][]byte) []CookieEvent {
	t.Helper()
	var store CookieNameStore
	store.Reset(make([]byte, len(raw)))
	r := g.Reader(&store)
	var got []CookieEvent
	for i, buf := range chunks {
		final := i == len(chunks)-1
		for {
			var x CookieEvent
			n, ok := r.Next(buf, final, true, &x)
			if n < 0 || n > len(buf) || !ok && n != len(buf) {
				t.Fatal("non-progress")
			}
			buf = buf[n:]
			if !ok {
				break
			}
			got = append(got, x)
			if len(got) > len(raw) {
				t.Fatal("repeated output")
			}
		}
	}
	if r.Status()&Partial != 0 || r.pos != len(raw) {
		t.Fatal("not finished", r.pos)
	}
	return got
}

func checkCookieEquivalence(t testing.TB, g *CookieGrammar, raw []byte, parts [][]byte) {
	t.Helper()
	var oldNames, newNames CookieNames
	prev := g.fields.Read(raw)
	cur := g.Read(raw)
	var want []CookieEvent
	for {
		var before CookiePair
		var after CookieEvent
		ok := prev.Next(&before, &oldNames)
		if ok != cur.Next(&after, &newNames, true) || ok && before != after.CookiePair {
			t.Fatalf("cookie framing diverged for %q\nold %+v\nnew %+v", raw, before, after.CookiePair)
		}
		if !ok {
			break
		}
		if before.Equal >= 0 {
			value := raw[before.Equal+1 : before.End]
			if after.ExtraKnown != (g.extra != nil && len(value) <= g.extraLimit) || after.ExtraKnown && after.ExtraForms != g.extra.Classify(value) {
				t.Fatalf("extra mismatch %q %+v", value, after)
			}
			if after.FragmentFacts|after.FragmentWords != 0 {
				t.Fatal("provisional name leaked", after)
			}
		} else {
			role := CookieLaterFragment
			if before.First {
				role = CookieFirstFragment
			}
			var s GrammarStream
			s.Reset(g.fragment, nil)
			_ = s.Begin(role, before.Start)
			_ = s.Feed(raw[before.Start:before.End])
			f, err := s.End()
			if err != nil || after.FragmentWords != f.Raw.Words || after.FragmentFacts != f.Facts {
				t.Fatalf("fragment mismatch %q %#v %#v", raw, after, f)
			}
		}
		want = append(want, after)
	}
	got := cookieParts(t, g, raw, parts)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("split mismatch %q\n%+v\n%+v", raw, want, got)
	}
}

func TestCookieGrammarEveryCut(t *testing.T) {
	g := newTestCookieGrammar(t)
	for _, v := range []string{
		"", "; ;  \t;", " ;a=b;;;", "a=; A=1; a=; a=\t\t; =text; plain  ;Field : yes",
		" a=ab%3Bcd%3D+== ;  ;q=\"hi\";\tmissing ; =no;  Field : yes; a=; q=\"a;b\"; a \t= v\t  ;",
		"plain \t;plain; there is a Fragment;fragmentary;fragment--; end ;\x00x=\xff;",
		"x=%7b%22itemKey%3done; B=%257b%2522a%253Db;C=%257b%2522a%253Db%2;D=%7B%22item=hello",
		"x=%7b%22itemKey%3done( ; B=%257b%2522a%253Db+;C=%257b%2522a%253Db%2;;",
		"x=" + strings.Repeat("a", 120) + ";a=" + strings.Repeat("b", 19) + "  ;z=" + strings.Repeat("q", 12),
	} {
		raw := []byte(v)
		for j := 0; j <= len(raw); j++ {
			checkCookieEquivalence(t, g, raw, [][]byte{raw[:j], nil, raw[j:], nil})
		}
		var one [][]byte
		for j := range raw {
			one = append(one, raw[j:j+1])
		}
		if len(one) > 0 {
			checkCookieEquivalence(t, g, raw, one)
		}
	}
}

func compactCookieGrammar(t testing.TB, screen bool) *CookieGrammar {
	x := cookieTestSchema(t)
	x.Fragment = Schema{Words: []Word{
		{ID: 1, Text: "plain", Match: WordExact, Class: 1},
		{ID: 2, Text: "frag", Match: WordPrefix, Class: 2, FoldASCII: true},
		{ID: 3, Text: " ", Match: WordContains, Class: 4},
		{ID: 4, Text: "end", Match: WordSuffix, Class: 8},
		{ID: 64, Text: "\t", Match: WordContains, Class: 4},
	}, Grammar: Grammar{Rules: []Production{
		When(1, AllOf(InRole(CookieLaterFragment), HasClass(5))),
		When(2, AnyOf(HasClass(2), HasWord(4))),
	}}}
	if screen {
		x.ExtraForms = nil
	} else {
		x.Fields.Objects = nil
		x.Fields.Forms = nil
	}
	g, err := CompileCookieSchema(x)
	if err != nil || g.compact == nil {
		t.Fatal("missing compact plan", err)
	}
	return g
}

func TestCookieGrammarRandom(t *testing.T) {
	for _, g := range []*CookieGrammar{newTestCookieGrammar(t), compactCookieGrammar(t, true), compactCookieGrammar(t, false)} {
		randomCookieTest(t, g)
	}
}
func randomCookieTest(t *testing.T, g *CookieGrammar) {
	rnd := rand.New(rand.NewSource(310))
	tokens := []string{";", "=", "; ", ";Field : ", "x=", " %\t", "%7b%22", "%257B%2522", "%253D", "ItemH%3d", "plain ", "fragment", ";X=", "=", ";;", " ;", "A1", "ab", "z=\x00", "\xff", "\r\n", "(", ")", "%%", "%2", "%", "%61", "\t", "\"", "x", " "}
	for j := 0; j < 5000; j++ {
		var data []byte
		for n := rnd.Intn(35); n > 0; n-- {
			data = append(data, tokens[rnd.Intn(len(tokens))]...)
		}
		i := rnd.Intn(len(data) + 1)
		k := i + rnd.Intn(len(data)-i+1)
		checkCookieEquivalence(t, g, data, [][]byte{data[:i], data[i:k], data[k:]})
	}
}

func TestCookieGrammarOwnershipAndRecovery(t *testing.T) {
	g := newTestCookieGrammar(t)
	var buf [7]byte
	var names CookieNameStore
	names.Reset(buf[:])
	r := g.Reader(&names)
	var x CookieEvent
	chunk := []byte("key=x")
	if n, ok := r.Next(chunk, false, false, &x); n != len(chunk) || ok || r.Status() != Partial|Pending {
		t.Fatal(n, ok)
	}
	clear(chunk)
	if _, ok := r.Next(nil, true, true, &x); !ok || x.ExtraKnown || x.DuplicateUnknown || x.Duplicate {
		t.Fatal(x)
	}
	r = g.Reader(&names)
	if _, ok := r.Next([]byte("key=xy"), true, true, &x); !ok || !x.Duplicate || !x.ExtraKnown || x.ExtraForms != 1 {
		t.Fatal(x)
	}
	r = g.Reader(&names)
	if _, ok := r.Next([]byte("newkey=x"), true, true, &x); !ok || !x.DuplicateUnknown || x.Status&Overflow == 0 {
		t.Fatal(x)
	}
	names.Reset(buf[:])
	r = g.Reader(&names)
	if _, ok := r.Next([]byte("key=x"), true, false, &x); !ok || x.Duplicate {
		t.Fatal(x)
	}
	data := []byte("p=1;plain; fragment\t; Item=q; k=v; k=value")
	run := func() {
		var n CookieNames
		c := g.Read(data)
		for c.Next(&x, &n, true) {
		}
	}
	if n := testing.AllocsPerRun(1000, run); n != 0 {
		t.Fatalf("batch allocations %g", n)
	}
}

func TestCookieGrammarInvalidDeclarations(t *testing.T) {
	for _, s := range []CookieSchema{
		{ExtraForms: &ASCIIClassifier{}},
		{MaxExtraBytes: -1},
		{Fragment: Schema{Grammar: Grammar{Rules: []Production{{ID: 1, Test: Always(), Export: true}}}}},
		{Fragment: Schema{Grammar: Grammar{Triggers: []Trigger{{Always(), ProjectGroups}}}}},
	} {
		if _, err := CompileCookieSchema(s); err == nil {
			t.Fatal("accepted unsupported declaration")
		}
	}
}

func FuzzCookieGrammar(f *testing.F) {
	g := newTestCookieGrammar(f)
	compact := compactCookieGrammar(f, true)
	extra := compactCookieGrammar(f, false)
	for _, x := range []string{"key=x;key=y;plain", "a=%7B%22ItemX%3D2;a=q", "k=%257b%2522one%253Dxx;", "\t; =x;Field : value;"} {
		f.Add([]byte(x), uint16(1))
	}
	f.Fuzz(func(t *testing.T, raw []byte, cut uint16) {
		if len(raw) > 2048 {
			t.Skip()
		}
		i := int(cut) % (len(raw) + 1)
		for _, gram := range []*CookieGrammar{g, compact, extra} {
			checkCookieEquivalence(t, gram, raw, [][]byte{raw[:i], nil, raw[i:]})
		}
	})
}

func BenchmarkCookieGrammar(b *testing.B) {
	b.Run("full", func(b *testing.B) { benchCookiePlans(b, newTestCookieGrammar(b)) })
	b.Run("screen", func(b *testing.B) { benchCookiePlans(b, compactCookieGrammar(b, true)) })
	b.Run("extra", func(b *testing.B) { benchCookiePlans(b, compactCookieGrammar(b, false)) })
}
func benchCookiePlans(b *testing.B, g *CookieGrammar) {
	raw := bytes.Repeat([]byte("name=abc123; region=abc;%2F=42; tag=12345678;"), 4)
	b.Run("batch", func(b *testing.B) {
		b.SetBytes(int64(len(raw)))
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c := g.Read(raw)
			var e CookieEvent
			for c.Next(&e, nil, true) {
			}
		}
	})
	b.Run("compat", func(b *testing.B) {
		b.SetBytes(int64(len(raw)))
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c := g.fields.Read(raw)
			var e CookiePair
			for c.Next(&e, nil) {
				if e.Equal >= 0 && g.extra != nil {
					g.extra.Classify(raw[e.Equal+1 : e.End])
				}
			}
		}
	})
}

func TestCookieHeadComposition(t *testing.T) {
	s := cookieTestSchema(t)
	s.ExtraForms = nil
	s.Fragment = Schema{Words: []Word{
		{ID: 1, Text: "first", Match: WordExact},
		{ID: 2, Text: "Fi", Match: WordPrefix, FoldASCII: true},
		{ID: 3, Text: " ", Match: WordContains},
		{ID: 4, Text: "st ", Match: WordSuffix},
		{ID: 5, Text: "st", Match: WordSuffix},
		{ID: 6, Text: "fi", Match: WordContains},
		{ID: 64, Text: "\t", Match: WordContains},
	}}
	g, err := CompileCookieSchema(s)
	if err != nil || g.compact == nil {
		t.Fatalf("compact head: %v", err)
	}
	// Only a real '=' selects key facts. Pending whitespace may be
	// trimmed, or become interior to a name or unassigned fragment.
	for _, value := range []string{
		"first \t ;first =ok;first; first x; fir\tst;first ;x=first",
		"Field: val;FIELD \t: key;Field \t :; field X: value; Field::value",
		"key=x;Key=x; Key=y;birdie=1;first \t=x; FIRST;fIrst=;fi;rst",
		"; \t=1;fi \x00rst;fi\xffrst;ab\tC=x;end; first \t  ",
	} {
		data := []byte(value)
		for cut := 0; cut <= len(data); cut++ {
			checkCookieEquivalence(t, g, data, [][]byte{data[:cut], nil, data[cut:]})
		}
	}
	// A product larger than a byte-sized state ID must keep the same
	// semantics and never truncate or wrap the transition table.
	s.Fields.OrphanHeaders = []string{strings.Repeat("a", 120), strings.Repeat("b", 120), strings.Repeat("c", 120)}
	g, err = CompileCookieSchema(s)
	if err != nil || g.compact != nil {
		t.Fatalf("general head: %v", err)
	}
	data := []byte("first; " + s.Fields.OrphanHeaders[2] + ": value;Key=x;Key=y")
	checkCookieEquivalence(t, g, data, [][]byte{data[:10], data[10:114], data[114:]})
}

func TestCookieNameProjection(t *testing.T) {
	spec := cookieTestSchema(t)
	spec.ExtraForms = nil
	spec.Fragment = Schema{Words: []Word{{ID: 1, Text: "frag", Match: WordPrefix, Class: 1}, {ID: 2, Text: "end", Match: WordSuffix, Class: 2}},
		Grammar: Grammar{Rules: []Production{When(1, HasClass(1)), When(2, HasClass(2))}}}
	forms, err := CompileASCIIClassifier([]string{"(?i:one|word|twins)", "w.*", "two", "x*"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := CompileTextPlan(TextSpec{Forms: forms, Words: []Word{
		{ID: 1, Match: WordPrefix, Text: "w", Class: 1},
		{ID: 2, Match: WordExact, Text: "Word", Class: 2},
		{ID: 3, Match: WordContains, Text: "Or", Class: 4, FoldASCII: true},
		{ID: 4, Match: WordSuffix, Text: "rd", Class: 8},
		{ID: 5, Match: WordContains, Text: strings.Repeat("a", 53), Class: 16},
		{ID: 6, Match: WordContains, Text: "OrD", Class: 32},
		{ID: 7, Match: WordSuffix, Text: "tail", Class: 64},
		{ID: 64, Match: WordExact, Text: "twins", Class: 128},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, frag := range []bool{true, false} {
		if !frag {
			spec.Fragment = Schema{}
		}
		g, err := CompileCookieNames(spec, keys)
		if err != nil {
			t.Fatal(err)
		}
		fallback, err := CompileCookieSchema(spec)
		if err != nil {
			t.Fatal(err)
		}
		fallback.compact = nil
		for _, v := range []string{
			"one=1;Word=2;Word=3;two=3;frAg;word=4; wOrD=5;frag end ; Field: a;twins=v",
			"Word =1;=empty;w=;ord=4;wOrd;cat=2; word=x;=;a\x00word=y;ord\xff=x;ordtail=1",
			strings.Repeat("a", 54) + "tail=ok;Word;two;Field  : test;Order=1; orphan; end",
		} {
			raw := []byte(v)
			var names CookieNames
			batch := g.Read(raw)
			old := cookieParts(t, fallback, raw, [][]byte{raw})
			want := append([]CookieEvent(nil), old...)
			for i, e := range old {
				if e.Equal >= 0 {
					_, cl, fs := keys.ClassifyString(v[e.Start:e.Equal])
					want[i].NameKnown = true
					want[i].NameClasses = cl
					want[i].NameForms = fs
				}
				var ev CookieEvent
				if !batch.Next(&ev, &names, false) || ev != want[i] {
					t.Fatalf("pair %d in %q: got %+v, want %+v", i, v, ev, want[i])
				}
			}
			if batch.Next(&CookieEvent{}, &names, false) {
				t.Fatal("unexpected trailing event")
			}
			for cut := 0; cut <= len(raw); cut++ {
				got := cookieParts(t, g, raw, [][]byte{raw[:cut], nil, raw[cut:]})
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("name commit at cut %d of %q", cut, v)
				}
			}
		}
	}
	if _, err := CompileCookieNames(spec, nil); err == nil {
		t.Fatal("missing key declaration")
	}
}
