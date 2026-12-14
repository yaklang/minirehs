package ragel

import (
	"strings"
	"testing"
	"unsafe"
)

func checkXMLContent(t testing.TB, v *SyntaxSummary, x *XMLContentSet) {
	t.Helper()
	if x == nil || x.Count > v.Markup.LeafCount+v.Markup.CDATA {
		t.Fatal("XML count")
	}
	for _, a := range x.Spans[:min(int(x.Count), len(x.Spans))] {
		if a.TagFrom+1 >= a.NameTo || a.NameTo >= a.From || a.From > a.To || a.To > v.Processed || a.Depth == 0 || a.Depth > v.Markup.Depth ||
			a.Kind != InnerCDATA && (a.Kind != InnerXMLText || a.To == a.From) {
			t.Fatalf("bad XML coordinates %+v in %d", a, v.Processed)
		}
	}
}

func TestSyntaxXMLContent(t *testing.T) {
	q := "<root><label lang='en'> a &amp; b </label><skip>x<!--note-->y</skip><id><![CDATA[!z]]></id><price>5</price><x:flag>y</x:flag></root>"
	raw := []byte(q)
	o := SyntaxOptions{Languages: SyntaxXML, InnerLanguages: SyntaxSQL, XMLAttributes: true}
	plain, _ := NewSyntaxState(o, nil)
	plain.Push(raw)
	v := *plain.Finish()
	if plain.XMLContent() != nil || plain.xmlContent != nil {
		t.Fatal("disabled observer")
	}
	o.XMLContent = true
	s, _ := NewSyntaxState(o, nil)
	for i := 0; i <= len(raw); i++ {
		s.Reset()
		s.Push(raw[:i])
		if s.XMLContent() != nil {
			t.Fatal("exposed unfinished ranges")
		}
		s.Push(raw[i:])
		if *s.Finish() != v || *s.InnerSyntax() != *plain.InnerSyntax() {
			t.Fatalf("changed parent/child at cut %d", i)
		}
		x := s.XMLContent()
		checkXMLContent(t, &v, x)
		if x.Count != 4 {
			t.Fatalf("cut %d: %+v", i, x)
		}
		for j, tc := range []struct {
			name, value string
			kind        InnerKind
		}{
			{"label", " a &amp; b ", InnerXMLText}, {"id", "!z", InnerCDATA}, {"price", "5", InnerXMLText}, {"x:flag", "y", InnerXMLText},
		} {
			a := x.Spans[j]
			if q[a.TagFrom+1:a.NameTo] != tc.name || q[a.From:a.To] != tc.value || a.Depth != 2 || a.Kind != tc.kind || a.AmbiguousName != (j == 3) {
				t.Fatalf("cut %d range %d: %+v", i, j, a)
			}
		}
	}
}

func TestSyntaxXMLContentBounds(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxXML, XMLContent: true}, nil)
	for _, q := range []string{"<n>before<x/>after</n>", "<n>unfinished", "<n>x</wrong>", "<x>one<?pi?>two</x>", "<x><![CDATA[no end</x>", "<x><![cdata[test]]></x>", "<x>1 < 3</x>", "<x/>", "<x></x>", "<![CDATA[no owner]]>"} {
		s.Reset()
		s.Push([]byte(q))
		checkXMLContent(t, s.Finish(), s.XMLContent())
		if *s.XMLContent() != (XMLContentSet{}) {
			t.Errorf("unexpected text field in %q: %+v", q, s.XMLContent())
		}
	}
	s.Reset()
	q := "<r>" + strings.Repeat("<x>a</x>", 8) + "<y>last</y></r>"
	s.Push([]byte(q))
	checkXMLContent(t, s.Finish(), s.XMLContent())
	x := s.XMLContent()
	a := x.Spans[len(x.Spans)-1]
	if x.Count != 9 || q[a.From:a.To] != "last" {
		t.Fatal("unreported eviction")
	}
	s, _ = NewSyntaxState(SyntaxOptions{Languages: SyntaxXML, XMLContent: true, MaxBytes: 16}, nil)
	s.Push([]byte("<a><x>one</x><y>two</y></a>"))
	if v := s.Finish(); !v.Status.Incomplete() || s.XMLContent().Count != 1 {
		t.Fatal("budget cut")
	}
	s, _ = NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, XMLContent: true}, nil)
	s.Push([]byte(q))
	s.Finish()
	if s.XMLContent() != nil {
		t.Fatal("implicit dialect selected")
	}
}

func TestSyntaxXMLContentFieldFork(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	o := SyntaxOptions{Languages: SyntaxXML, XMLContent: true, Field: FieldPercent}
	s, _ := NewSyntaxState(o, nil)
	q := "<r><x>a</x><b>q%3Cz/%3Et</b><item>blue%20sky</item></r>"
	s.Push([]byte(q))
	checkXMLContent(t, s.Finish(), s.XMLContent())
	checkXMLContent(t, s.FieldSyntax().Summary, s.FieldXMLContent())
	x, y := s.XMLContent(), s.FieldXMLContent()
	if x.Count != 3 || y.Count != 2 || x.Spans[0] != y.Spans[0] || x == y {
		t.Fatal("shared field branch")
	}
	item := y.Spans[1]
	a, b, ok := s.FieldSyntax().RawRange(item.From, item.To)
	if !ok || q[a:b] != "blue%20sky" {
		t.Fatal("missing projection")
	}
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		if err = sc.SetSyntax(o); err != nil {
			t.Fatal(err)
		}
		if _, err = engine.ScanStream([]byte(q), 0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, sc); err != nil {
			t.Fatal(err)
		}
		if a, b := sc.XMLContent(TrackRaw), sc.FieldXMLContent(); a == nil || b == nil || *a != *x || *b != *y {
			t.Fatal("backend XML divergence")
		}
		if err = sc.SetSyntax(SyntaxOptions{}); err != nil || sc.XMLContent(TrackRaw) != nil || sc.FieldXMLContent() != nil {
			t.Fatal("stale XML track")
		}
	}
}

func FuzzSyntaxXMLContent(f *testing.F) {
	for _, q := range []string{"<a><x>a</x><y>中文 &amp; tea</y></a>", "<doc>one<![CDATA[zz]]></doc>", "<x>a%3Cb/%3E</x>", "<doc><a></b>zzz</doc>", strings.Repeat("<x>", 36)} {
		f.Add([]byte(q), uint16(len(q)+1))
	}
	f.Fuzz(func(t *testing.T, raw []byte, n uint16) {
		if len(raw) > 4096 {
			t.Skip()
		}
		o := SyntaxOptions{Languages: SyntaxXML, XMLContent: true, MaxBytes: int(n), Field: FieldPercent}
		s, _ := NewSyntaxState(o, nil)
		s.Push(raw)
		v := *s.Finish()
		x, y := *s.XMLContent(), *s.FieldXMLContent()
		checkXMLContent(t, &v, &x)
		checkXMLContent(t, s.FieldSyntax().Summary, &y)
		s.Reset()
		i := int(n) % (len(raw) + 1)
		s.Push(raw[:i])
		s.Push(raw[i:])
		if *s.Finish() != v || *s.XMLContent() != x || *s.FieldXMLContent() != y {
			t.Fatal("XML split changed ranges")
		}
	})
}

func BenchmarkSyntaxXMLContent(b *testing.B) {
	raw := []byte("<r>" + strings.Repeat("<x a='1'>tea &amp; coffee</x><y><![CDATA[abc]]></y>", 18) + "</r>")
	for _, k := range []string{"off", "on"} {
		b.Run(k, func(b *testing.B) {
			s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxXML, XMLContent: k == "on"}, nil)
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.Reset()
				s.Push(raw)
				s.Finish()
			}
			if s.xmlContent != nil {
				b.ReportMetric(float64(unsafe.Sizeof(*s.xmlContent)), "extra-B")
			}
		})
	}
}
