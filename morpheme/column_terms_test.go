package morpheme

import (
	"net/url"
	"strings"
	"testing"
)

func TestColumnPunctuation(t *testing.T) {
	w := NewWorkspace()
	read := func(s string) Column {
		w.Reset(DefaultConfig())
		w.ObserveColumns()
		w.FeedChunk([]byte("one " + s))
		w.Finish()
		r := w.CompleteColumns()
		if r == nil || r.Len() != 1 || len(r.Row(0)) != 2 {
			t.Fatalf("missing term for %q", s)
		}
		return r.Row(0)[1]
	}
	for _, s := range []string{"%{Thing_Name}", "%{THING_" + strings.Repeat("a", MaxVerifySpanBytes-9) + "}"} {
		c := read(s)
		if !c.BracedName('%') || !c.BracedNamespace('%', "thing_") || c.BracedNamespace('%', "other_") || c.MarkCount('%') != 1 || c.MarkCount('+') != 0 {
			t.Errorf("name boundary %q", s)
		}
	}
	for _, s := range []string{"%{Thing_}", "%{Thing:Name}", "%{Thing_{}}", "%{Thing_2}x", "%{Thing_2}%", "%{Thing_2", "%{3}", "%Thing_a", "!{Thing_b}"} {
		c := read(s)
		if c.BracedNamespace('%', "thing_") {
			t.Errorf("unexpected namespace for %q", s)
		}
	}
	for _, s := range []string{"abc.ODT", "/data-set/a/abc.ODT", "d/abc.odt?color=$1", "abc.odt?year=%2"} {
		c := read(s)
		p, ok := c.PathTerm()
		if !ok || !p.ExtensionIs("odt") || p.ExtensionIs("dt") || strings.Contains(s, "?") != (p.Group != 0) || strings.Contains(s, "$") != (p.Sigil == '$') {
			t.Errorf("missing local path in %q", s)
		}
	}
	for _, s := range []string{"/", "//here.ods", "data/.ods", "a.b/dir", "../a.b", "a.ods?x=%01", "a.ods?x=%0", "a.ods?x=$11", "a.ods?y=$1&z=$1", "a.ods?=%2", "a.ods?z=%", "a.ods?z=1", "a.ods?z=*1", "/d//a.b", "a-.ods", ":test.ods", "a.ods/"} {
		c := read(s)
		if _, ok := c.PathTerm(); ok {
			t.Errorf("unexpected path for %q", s)
		}
	}
	for _, s := range []string{"()", "a)", "^[test$", "a)(", "(a|)", "[%]", "foo%41", "[]", "^a\\$", "a(**)", "a**", "a*+", "(a||b)", "^(?:abc)$", "(a(b))", "abc\\", "*x"} {
		c := read(s)
		if _, ok := c.Pattern(); ok {
			t.Errorf("unexpected pattern for %q", s)
		}
	}
	for _, s := range []string{"^set/([a-z]+)$", "^shade=(blue|red)$", "^[ab](.*)$", "^v(1)\\.2$"} {
		c := read(s)
		if p, ok := c.Pattern(); !ok || p.Groups != 1 || !p.Anchored || !p.Named {
			t.Errorf("wrong capture for %q", s)
		}
	}
}

func TestColumnTermProvenance(t *testing.T) {
	w := NewWorkspace()
	c := DefaultConfig()
	c.Mode, c.DeclaredOnly = ModeForm, true
	b := []byte(url.QueryEscape("note %{Theme_Id} color=([a-z]+)\nnext /sheets/out.ods?k=%1"))
	for j := 0; j <= len(b); j++ {
		w.Reset(c)
		w.ObserveColumns()
		w.FeedChunk(b[:j])
		w.FeedChunk(b[j:])
		w.InsertTransportBoundary()
		w.Finish()
		r := w.CompleteColumns()
		if r == nil || r.Len() != 2 || !r.Row(0)[1].BracedName('%') {
			t.Fatalf("binding lost at %d", j)
		}
		q, valid := r.Row(0)[2].Pattern()
		p, ok := r.Row(1)[1].PathTerm()
		if !ok || !valid || p.Group != q.Groups || q.Groups != 1 || p.Sigil != '%' || !p.ExtensionIs("ods") {
			t.Errorf("producer mismatch at %d", j)
		}
	}
}

func TestColumnLiteralAndFileRange(t *testing.T) {
	w := NewWorkspace()
	parse := func(s string) FieldLayout {
		w.Reset(DefaultConfig())
		w.ObserveLayout()
		w.ObserveColumns()
		w.FeedChunk([]byte(s))
		w.Finish()
		return w.CompleteLayout()
	}
	for _, s := range []string{"\"index.xml\">", "\"^book(blue|red)$\">", "\"\\.(txt|doc)$\">"} {
		parse("item " + s)
		term := w.CompleteColumns().Row(0)[1]
		p, ok := term.QuotedPattern('>')
		if !ok || !p.Named || !term.IsFold(s) {
			t.Errorf("wrong quoted term %q", s)
		}
	}
	for _, s := range []string{"\"abc\"", "\">", "\"o\"k\">", "\"partial(\">", "name>"} {
		parse("item " + s)
		term := w.CompleteColumns().Row(0)[1]
		if _, ok := term.QuotedPattern('>'); ok {
			t.Errorf("malformed %q", s)
		}
	}
	for _, s := range []string{"/safe/page.txt", "/a/b/file.ext"} {
		r := parse("x=" + s)
		i, j, _ := r.TermSpan(2, r.Len())
		if !r.AbsoluteFile(2) || i != 2 || int(j) != len(s)+2 {
			t.Errorf("missing contiguous path %q %d..%d", s, i, j)
		}
	}
	for _, s := range []string{"/file", "/a/", "//a/b.txt", "/a/../b.txt", "a/b.txt", "/a /b.txt", "/a/b.txt extra", "/a/b..txt", "/a/b.\ntxt"} {
		r := parse("x=" + s)
		if r.AbsoluteFile(2) {
			t.Errorf("unexpected path %q", s)
		}
		for _, tc := range [][2]int{{-1, 0}, {0, r.Len() + 1}, {1, 1}} {
			if i, j, _ := r.TermSpan(tc[0], tc[1]); i != 0 || j != 0 {
				t.Errorf("bad term span %d..%d", i, j)
			}
		}
	}
}
