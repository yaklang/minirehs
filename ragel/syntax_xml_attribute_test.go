package ragel

import (
	"strings"
	"testing"
)

func TestInnerXMLAttributes(t *testing.T) {
	const query = "SELECT amount FROM sales WHERE cost&lt;2"
	const object = "{&quot;id&quot;:1}"
	const doc = `<?xml version="1.0"?><root id=""><row data-id = '` + object + `' q="` + query + `">` + query + `</row></root>`
	cfg := SyntaxOptions{Languages: SyntaxXML, InnerLanguages: SyntaxAll}
	prev, _ := NewSyntaxState(cfg, nil)
	prev.Push([]byte(doc))
	host := *prev.Finish()
	if x := prev.InnerSyntax(); x.Regions != 1 || x.Matched != 1 || x.Attributes.Count != 0 {
		t.Fatalf("unexpected default observation %+v", x)
	}
	cfg.XMLAttributes = true
	s, _ := NewSyntaxState(cfg, nil)
	var expected InnerSummary
	for i := 0; i <= len(doc); i++ {
		s.Reset()
		s.Push([]byte(doc[:i]))
		s.Push([]byte(doc[i:]))
		if *s.Finish() != host {
			t.Fatalf("changed parent at split %d", i)
		}
		x := s.InnerSyntax()
		checkInnerBounds(t, &host, x)
		if i > 0 && *x != expected {
			t.Fatalf("changed result at split %d", i)
		}
		expected = *x
		if x.Attributes.Count != 3 || x.Regions != 4 || x.Matched != 3 || x.Partial != 0 || x.Retained != 3 || x.Escapes != 4 {
			t.Fatalf("counts %+v", x)
		}
		for j, v := range []struct {
			key, val, tag string
			depth         uint8
		}{
			{"id", "", "<root", 1}, {"data-id", object, "<row", 2}, {"q", query, "<row", 2},
		} {
			a := x.Attributes.Spans[j]
			if doc[a.From:a.To] != v.val || doc[a.NameFrom:a.NameTo] != v.key || !strings.HasPrefix(doc[a.TagFrom:], v.tag) || a.Depth != v.depth {
				t.Fatalf("misplaced field %d %+v", j, a)
			}
		}
		for j, lang := range []SyntaxLanguage{SyntaxJSON, SyntaxSQL, SyntaxSQL} {
			e := x.Evidence[j]
			if e.Languages&lang == 0 || j < 2 && e.Kind != InnerXMLAttribute || j == 2 && e.Kind != InnerXMLText {
				t.Fatalf("wrong language or owner %+v", e)
			}
			if j < 2 && (x.Attributes.Spans[j+1].From != e.From || x.Attributes.Spans[j+1].To != e.To) {
				t.Fatal("matched the wrong XML attribute")
			}
		}
	}
}

func TestXMLAttributeBoundaries(t *testing.T) {
	const sql = "SELECT amount FROM sales"
	cfg := SyntaxOptions{Languages: SyntaxXML, InnerLanguages: SyntaxSQL, XMLAttributes: true}
	s, _ := NewSyntaxState(cfg, nil)
	for _, test := range []struct {
		body                  string
		closed, partial, loss uint16
	}{
		{`<a k="` + sql, 0, 1, 0},
		{`<r title="` + sql + `&unknown;"/>`, 1, 1, 1},
		{`<r title="` + sql + `&#X3C;2"/>`, 1, 1, 1},
		{`<r title="` + sql + `&"/>`, 1, 1, 1},
		{`<a k="` + sql + `<2" />`, 1, 1, 1},
		{`<a k=word />`, 0, 0, 0},
		{`<a k="SELECT" v="amount FROM sales"/>`, 2, 0, 0},
		{`<!-- <a k="` + sql + `"/> -->`, 0, 0, 0},
	} {
		s.Reset()
		s.Push([]byte(test.body))
		p := s.Finish()
		x := s.InnerSyntax()
		checkInnerBounds(t, p, x)
		if x.Attributes.Count != test.closed || x.Partial != test.partial || x.Unsupported != test.loss || x.Matched != 0 {
			t.Fatalf("%q %+v", test.body, x)
		}
	}
	doc := `<root>` + strings.Repeat(`<r q="`+sql+`"/>`, 8) + `</root>`
	s.Reset()
	s.Push([]byte(doc))
	p := s.Finish()
	x := s.InnerSyntax()
	checkInnerBounds(t, p, x)
	if x.Attributes.Count != 8 || x.Matched != 8 || x.Retained != MaxInnerEvidence ||
		int(x.Attributes.Spans[MaxInnerEvidence-1].From) != strings.LastIndex(doc, sql) {
		t.Fatalf("unbounded or wrong retention %+v", x)
	}
	for _, lang := range []SyntaxLanguage{SyntaxHTML, SyntaxAll} {
		cfg.Languages = lang
		s, _ = NewSyntaxState(cfg, nil)
		s.Push([]byte(doc))
		s.Finish()
		if x := s.InnerSyntax(); x.Attributes.Count != 0 || x.Matched != 0 {
			t.Fatal("implicit XML attributes")
		}
	}
}
