package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func newFormProjection(t testing.TB) *FormPlan {
	t.Helper()
	p, err := CompileNamePlan(NameSpec{Contains: []string{"test", "st"}, Exact: []string{"Type", "test"}, Special: " %"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := CompileEncodedObjectPlan(EncodedObjectSpec{Prefix: "tag", MinSingle: 12, MinRepeated: 14, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	s := FormSpec{Names: p, Objects: a, MaxDepth: 3, MaxPartBytes: 6, Root: '/'}
	s.ValueFlags[' '] = 1
	s.ValueFlags['+'] = 2
	s.ValueFlags['%'] = 4
	s.ValueFlags['/'] = 8
	form, err := CompileFormPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	return form
}

func TestNameExpressionBoundaries(t *testing.T) {
	p := newFormProjection(t).names
	for _, x := range []struct {
		name                   string
		contains, exact, first bool
	}{
		{"", false, false, false}, {"tEst", true, false, true}, {"test", true, true, true}, {"Type", false, true, false},
		{"_Type", false, false, false}, {"abcTEST", true, false, true}, {"stTest", true, false, false}, {"%test", true, false, false},
	} {
		f := p.Inspect([]byte(x.name))
		if f.Exact != x.exact || f.Contains != x.contains || p.First(f, 0) != x.first || p.First(f, 2) || p.First(f, -1) {
			t.Fatalf("%s %+v", x.name, f)
		}
	}
	for _, v := range []string{"%40n", "n%40", "a%40b%40c", "a@b", "a%41b"} {
		if _, ok := p.Identifier([]byte(v), '@'); ok {
			t.Fatal(v)
		}
	}
	for _, v := range []string{"t%40est", "x%40Type", "Ty%40pe", "x%40test"} {
		f, ok := p.Identifier([]byte(v), '@')
		if !ok || f.Exact || f.Contains != strings.HasSuffix(v, "st") || p.First(f, 0) != (v == "x%40test") {
			t.Fatalf("%s %+v", v, f)
		}
	}
	for _, s := range []NameSpec{{Special: "é"}, {Contains: []string{""}}, {Exact: []string{strings.Repeat("x", 65)}}} {
		if _, err := CompileNamePlan(s); err == nil {
			t.Fatal(s)
		}
	}
}

func TestFormValueSourceAndEdges(t *testing.T) {
	p := newFormProjection(t)
	for _, s := range []string{
		"", "&", "==", "&&=x&&a=b=c&x=", "a+z=b+c%26d%3de&x=/a&%40=x&bare&",
		"a=%7b%22tag=x&b=%257b%2522test%253d&c=plain",
		"a=" + strings.Repeat("+a", 33) + "&a=///&T=x",
		strings.Repeat("a+", 14) + "=%7b%22tag=x+y&u=%", strings.Repeat("+", 30) + "=%7b%22tag=data",
	} {
		b := []byte(s)
		c := p.Read(b)
		pos := 0
		var f FormPair
		var index FormIndex
		buf := make([]byte, len(s))
		for c.Next(&f, &index) {
			if pos >= len(s) {
				t.Fatal("extra")
			}
			word, _, _ := strings.Cut(s[pos:], "&")
			eq := strings.IndexByte(word, '=')
			if eq >= 0 {
				eq += pos
			}
			if f.Start != pos || f.Equal != eq || f.End != pos+len(word) || f.Plus != strings.Contains(word, "+") {
				t.Fatalf("%q %d %+v", s, pos, f)
			}
			for start := pos; start <= f.End; start++ {
				changed, ok := c.Copy(buf, start, f.End)
				if !ok || changed != strings.Contains(s[start:f.End], "+") || string(buf[:f.End-start]) != strings.ReplaceAll(s[start:f.End], "+", " ") {
					t.Fatalf("copy %q at %d", s, start)
				}
			}
			if _, ok := c.Copy(buf, pos-1, f.End); ok {
				t.Fatal("borrowed preceding field")
			}
			if _, ok := c.Copy(buf, pos, f.End+1); ok {
				t.Fatal("borrowed next field")
			}
			pos = f.End + 1
		}
		if pos < len(s) || !bytes.Equal(b, []byte(s)) {
			t.Fatal("lost or changed input")
		}
	}
	c := p.Read([]byte("test=/x+z%20&Type=//&a=%7b%22tag=xy&b=raw"))
	var f FormPair
	if !c.Next(&f, nil) || !f.Observed || !f.Rooted || f.ValueFlags != 5 || !f.Name.Contains || !f.Name.Exact {
		t.Fatal(f)
	}
	if !c.Next(&f, nil) || !f.Observed || !f.Rooted || f.ValueFlags != 8 || f.Name.Contains || !f.Name.Exact {
		t.Fatal(f)
	}
	if !c.Next(&f, nil) || f.AssignmentDepth != 1 || f.Observed {
		t.Fatal(f)
	}
	if !c.Next(&f, nil) || !f.Observed || f.AssignmentDepth != 0 || f.ValueFlags != 0 {
		t.Fatal(f)
	}
}

func TestFormIndexBoundAndReset(t *testing.T) {
	p := newFormProjection(t)
	for _, broken := range []string{"a[0", "a[01]", "a[0][1][][]", "a[ab][1234567]", "a[b]x", "a--b", "a-", "a[x!]"} {
		c := p.Read([]byte(broken + "=v&k[abc][25][]=z&x=v"))
		var f FormPair
		var idx FormIndex
		if !c.Next(&f, &idx) || !idx.Invalid {
			t.Fatalf("expected invalid %s %+v", broken, idx)
		}
		if !c.Next(&f, &idx) || idx.Invalid || idx.Depth != 3 || idx.Bytes != 11 || !idx.Parts[0].Member || idx.Parts[1].Slot != 25 || idx.Parts[2].Width != 0 {
			t.Fatal(idx)
		}
		if !c.Next(&f, &idx) || idx.Invalid || idx.Depth != 0 || idx.Bytes != 0 {
			t.Fatal(idx)
		}
	}
	for _, s := range []FormSpec{{MaxDepth: 17, MaxPartBytes: 8}, {MaxPartBytes: 1}, {MaxDepth: 1}, {Root: '+'}, {Root: '&'}} {
		if _, err := CompileFormPlan(s); err == nil {
			t.Fatal(s)
		}
	}
	raw := []byte("x[0]=a+b&x[1]=z&Type=text&no=change")
	if got := testing.AllocsPerRun(100, func() {
		c := p.Read(raw)
		var f FormPair
		var i FormIndex
		for c.Next(&f, &i) {
		}
	}); got != 0 {
		t.Fatal(got)
	}
}
