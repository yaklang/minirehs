package ragel

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

func testCookiePlan(t testing.TB) *CookiePlan {
	t.Helper()
	objects, err := CompileEncodedObjectPlan(EncodedObjectSpec{
		Prefix: "Item", MinSingle: 10, MinRepeated: 14, Limit: 80, SingleVeto: "(", RepeatedVeto: "%+();",
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileCookiePlan(CookieSpec{NameContains: []string{"cat", "bird"}, NameExact: []string{"Key", "Nine"}, NameSpecial: "/", OrphanHeaders: []string{"Field"}, Objects: objects})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCookiePairSpans(t *testing.T) {
	p := testCookiePlan(t)
	raw := []byte(" A_A=ab%3Bcd%3D+== ;  ;q=\"hi\";\tmissing ; =no;  Field : yes; a=; q=\"a;b\"; a \t= v\t  ;")
	c := p.Read(raw)
	var index CookieNames
	var item CookiePair
	for i, want := range []struct {
		pair                                       string
		eq                                         int
		quoted, unbalanced, bad, orphan, duplicate bool
	}{
		{"A_A=ab%3Bcd%3D+==", 3, false, false, false, false, false},
		{"q=\"hi\"", 1, true, false, false, false, false},
		{"missing", -1, false, false, true, false, false},
		{"=no", 0, false, false, true, false, false},
		{"Field : yes", -1, false, false, true, true, false},
		{"a=", 1, false, false, false, false, false},
		{"q=\"a", 1, false, true, false, false, true},
		{"b\"", -1, false, false, true, false, false},
		{"a \t= v", 3, false, false, true, false, false},
	} {
		if !c.Next(&item, &index) {
			t.Fatalf("missing %d", i)
		}
		eq := item.Equal
		if eq >= 0 {
			eq -= item.Start
		}
		if item.First != (i == 0) || string(raw[item.Start:item.End]) != want.pair || eq != want.eq || item.Quoted != want.quoted || item.Unbalanced != want.unbalanced || item.BadName != want.bad || item.OrphanHeader != want.orphan || item.Duplicate != want.duplicate {
			t.Fatalf("pair %d: %+v", i, item)
		}
	}
	if c.Next(&item, &index) || c.Next(&item, &index) {
		t.Fatal("extra pair")
	}
	c = p.Read([]byte("; ; Field: text"))
	if !c.Next(&item, nil) || item.First || !item.OrphanHeader {
		t.Fatal(item)
	}
}

func TestCookiePatterns(t *testing.T) {
	p := testCookiePlan(t)
	for _, tc := range []struct {
		k     string
		match bool
	}{
		{"aCatx", true}, {"ca", false}, {"BIrD", true}, {"a/b", true}, {"Key", true}, {"key", false},
		{"catKey", true}, {"Nine", true}, {"nine", false}, {"Key2", false}, {"PreKey", false}, {"PreNine", false},
		{"cKey", false}, {"x.Y2_a", false},
	} {
		c := p.Read([]byte(tc.k + "=123"))
		var item CookiePair
		if !c.Next(&item, nil) || item.NameMatch != tc.match {
			t.Fatalf("match %q %+v", tc.k, item)
		}
		if tc.k == "x.Y2_a" && item.NameShape != 0x02020101 {
			t.Fatalf("shape %x", item.NameShape)
		}
	}
	for _, s := range []CookieSpec{
		{NameExact: []string{""}}, {NameSpecial: "ü"}, {NameContains: []string{"="}},
		{NameContains: []string{strings.Repeat("a", 64)}, NameSpecial: "_"},
		{NameExact: []string{strings.Repeat("b", 65)}}, {OrphanHeaders: []string{"f:a"}},
	} {
		if _, err := CompileCookiePlan(s); err == nil {
			t.Fatal("accepted invalid pattern")
		}
	}
}

func TestCookieNamesLifetimeAndSaturation(t *testing.T) {
	p := testCookiePlan(t)
	var names CookieNames
	var item CookiePair
	for i := 0; i < 64; i++ {
		field := []byte("Tag" + strconv.Itoa(i) + "=one")
		c := p.Read(field)
		if !c.Next(&item, &names) || item.Duplicate || item.DuplicateUnknown {
			t.Fatal(i, item)
		}
	}
	c := p.Read([]byte("Tag6=two; tag6=one; other=3"))
	if !c.Next(&item, &names) || !item.Duplicate || item.DuplicateUnknown {
		t.Fatal("existing", item)
	}
	for i := 0; i < 2; i++ {
		if !c.Next(&item, &names) || item.Duplicate || !item.DuplicateUnknown {
			t.Fatal("untracked", item)
		}
	}
	names.Reset()
	for _, k := range names.keys {
		if k != nil {
			t.Fatal("retained name")
		}
	}
	for i, k := range []string{"first", "second", "second"} {
		dup, full := names.observe([]byte(k), 13)
		if dup != (i == 2) || full {
			t.Fatal("collision", i)
		}
	}
}

func TestEncodedObjectAtCookieBoundary(t *testing.T) {
	p := testCookiePlan(t)
	for _, tc := range []struct {
		v     string
		depth uint8
	}{
		{"%7b%22ItemA%3d1", 1}, {"%7B%22ITEMa=1", 1}, {"%7B%22ItemA=1%28", 0},
		{"%7B%22ItemA=1+", 0}, {"%7B%22ItemA%3", 0}, {"%257B%2522tag%253D0", 2},
		{"%257B%2522tag%253D0%25", 0}, {"%257B%2522tag%253D0%2A", 0},
		{"%7B%22ItemA=1" + strings.Repeat("a", 80), 0},
	} {
		for _, tail := range []string{"", ";k=2+%28%253D"} {
			c := p.Read([]byte("v=" + tc.v + tail))
			var item CookiePair
			if !c.Next(&item, nil) || item.End != len(tc.v)+2 || item.AssignmentDepth != tc.depth {
				t.Fatalf("%q %+v", tc.v, item)
			}
		}
	}
	if _, err := CompileEncodedObjectPlan(EncodedObjectSpec{Limit: 10, Prefix: "v9"}); err == nil {
		t.Fatal("non-letter prefix")
	}
}

func TestCookieCursorNoAlloc(t *testing.T) {
	p := testCookiePlan(t)
	raw := []byte("a=1; ab=2; a=3; bad; tag=X+Y%3D; v=%7B%22itemA=1")
	if n := testing.AllocsPerRun(200, func() {
		var names CookieNames
		var pair CookiePair
		c := p.Read(raw)
		for c.Next(&pair, &names) {
		}
	}); n != 0 {
		t.Fatalf("%f allocs", n)
	}
}

func cookieLoopGrammar(t testing.TB) *CookieGrammar {
	t.Helper()
	forms, err := CompileASCIIClassifier([]string{"[a-z]+", "[a-z]+[.][a-z]+", "[a-z0-9]+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	windows, err := CompileFieldWindows(FieldWindow{0, 8, forms, 8}, FieldWindow{257, 5, forms, 16})
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileCookieSchema(CookieSchema{Fields: CookieSpec{Forms: forms, MaxFormBytes: 277}})
	if err != nil {
		t.Fatal(err)
	}
	g, err = g.WithValueWindows(windows)
	if err != nil {
		t.Fatal(err)
	}
	g, err = g.WithValueContains(1<<32, "blue", "green")
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestCookieLoopWindowAndBreaks(t *testing.T) {
	g := cookieLoopGrammar(t)
	for _, initial := range []string{"a", "!"} {
		for _, n := range []int{15, 16, 23, 31, 247, 255, 256, 257, 261, 269, 276, 277} {
			prefix := initial + strings.Repeat("a", n-1)
			for _, tail := range []string{"blue", ".blue", "2green", "!", ";k=v", " \t", "\x00", "\x7f", "\xff"} {
				raw := []byte("k=" + prefix + tail + "aaaaaaa; next=ab")
				cut := 2 + n
				checkCookieEquivalence(t, g, raw, [][]byte{raw[:cut], raw[cut : cut+1], raw[cut+1:]})
			}
		}
	}
}

func BenchmarkCookieLoop(b *testing.B) {
	p := cookieLoopGrammar(b).fields
	for _, size := range []int{8, 64, 256} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			raw := bytes.Repeat([]byte("abcd"), size/4)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			var out CookieValue
			for i := 0; i < b.N; i++ {
				p.projectValue(raw, &out, nil)
			}
		})
	}
}

func FuzzCookieBoundary(f *testing.F) {
	p := testCookiePlan(f)
	for _, s := range []string{"", "key=1==; value=a%3bb", "x; =0; y=+", "v=%7B%22item=1;z=2", "abc=\x00\xff;\r\n ", "; ; xx = 3"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		c := p.Read(raw)
		var item CookiePair
		remain := raw
		for {
			before, after, sep := bytes.Cut(remain, []byte(";"))
			trim := bytes.Trim(before, " \t\r\n")
			if len(trim) > 0 {
				start := len(raw) - len(remain) + len(before) - len(bytes.TrimLeft(before, " \t\r\n"))
				eq := bytes.IndexByte(trim, '=')
				if eq >= 0 {
					eq += start
				}
				if !c.Next(&item, nil) || item.Start != start || item.End != start+len(trim) || item.Equal != eq {
					t.Fatalf("inconsistent byte span: %+v", item)
				}
			}
			if !sep {
				break
			}
			remain = after
		}
		if c.Next(&item, nil) {
			t.Fatal("extra fragment")
		}
	})
}
