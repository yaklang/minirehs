package ragel

import (
	"strings"
	"testing"
	"unsafe"
)

func inspectResources(t testing.TB, s *SyntaxSummary, v *ResourceRelationSet) {
	t.Helper()
	if s == nil || v == nil || v.Count > v.Seen || v.Authorities > v.Count || v.Ambiguous > v.Count || v.Recovered > v.Count {
		t.Fatal("resource totals")
	}
	for _, a := range [][]uint16{v.Uses[:], v.Kinds[:], v.Sites[:]} {
		tot := 0
		for _, n := range a {
			tot += int(n)
		}
		if tot != int(v.Count) {
			t.Fatal("inconsistent resource distribution")
		}
	}
	var kinds [resourceKinds]uint16
	for i, row := range v.Bindings {
		var n uint16
		for j, q := range row {
			n += q
			kinds[j] += q
		}
		if n != v.Uses[i] {
			t.Fatal("inconsistent owner counts")
		}
	}
	if kinds != v.Kinds {
		t.Fatal("inconsistent kind counts")
	}
	var prev uint32
	for i, x := range v.Spans[:min(v.Count, MaxResourceSpans)] {
		if x.Use == ResourceUnknown || x.Use >= resourceUses || x.Kind >= resourceKinds || x.Site >= resourceSites ||
			x.NameFrom < prev || x.NameTo <= x.NameFrom || x.From <= x.NameTo || x.From > x.To || x.To > s.Processed ||
			(x.Kind == ResourceEmpty) != (x.To == x.From) || x.SchemeTo != 0 && (x.SchemeTo <= x.From || x.SchemeTo > x.To) {
			t.Fatal("invalid value", i, x, s.Processed)
		}
		switch x.Site {
		case ResourceStandaloneCSS:
			if x.TagFrom != 0 || x.TagTo != 0 {
				t.Fatal("unexpected tag", x)
			}
		case ResourceStyleBody:
			if x.TagFrom >= x.TagTo || x.TagTo > x.NameFrom {
				t.Fatal("wrong style owner", x)
			}
		default:
			if x.TagFrom >= x.NameFrom || x.TagTo <= x.To || x.TagTo > s.Processed {
				t.Fatal("wrong attribute owner", x)
			}
		}
		if x.Site != ResourceAttribute && (x.PropertyFrom >= x.PropertyTo || x.PropertyTo >= x.NameFrom || x.CallTo <= x.To || x.CallTo > s.Processed) {
			t.Fatal("invalid property", x)
		}
		prev = x.To
	}
}

func TestResourceOwners(t *testing.T) {
	const text = `<A href="//assets.test/a">x</A><video poster="cover.png" src="/play"></video><form action='#go'></form><script src='HTTPS://cdn.test/a' type="application/json"></script><object data="data:text/plain,text"></object><div data="x" src="y" data-href="z"></div>`
	o := SyntaxOptions{Languages: SyntaxAll, HTMLAttributes: true, MarkupRelations: true}
	b := []byte(text)
	plain, _ := NewSyntaxState(o, nil)
	plain.Push(b)
	want := *plain.Finish()
	if plain.ResourceRelations() != nil {
		t.Fatal("unexpected observer")
	}
	o.ResourceRelations = true
	s, e := NewSyntaxState(o, nil)
	if e != nil {
		t.Fatal(e)
	}
	if s.ResourceRelations() != nil || s.FieldResourceRelations() != nil {
		t.Fatal("unfinished")
	}
	s.Push(b)
	if *s.Finish() != want || *s.HTMLAttributes() != *plain.HTMLAttributes() || *s.MarkupRelations() != *plain.MarkupRelations() {
		t.Fatal("resource observer changed syntax")
	}
	r := *s.ResourceRelations()
	inspectResources(t, &want, &r)
	if r.Count != 6 || r.Seen != 6 || r.Authorities != 2 || r.Ambiguous != 0 || r.Recovered != 0 || !r.Spans[4].DataScript ||
		r.Bindings[ResourceScript][ResourceHTTP] != 1 || r.Bindings[ResourceScript][ResourceData] != 0 ||
		r.Bindings[ResourceEmbed][ResourceData] != 1 || r.Bindings[ResourceMedia][ResourceRelative] != 2 {
		t.Fatalf("bad counts %+v", r.Spans[:r.Count])
	}
	for j, test := range []struct {
		use       ResourceUse
		kind      ResourceKind
		name, val string
	}{
		{ResourceNavigation, ResourceNetwork, "href", "//assets.test/a"},
		{ResourceMedia, ResourceRelative, "poster", "cover.png"},
		{ResourceMedia, ResourceRelative, "src", "/play"},
		{ResourceSubmission, ResourceFragment, "action", "#go"},
		{ResourceScript, ResourceHTTP, "src", "HTTPS://cdn.test/a"},
		{ResourceEmbed, ResourceData, "data", "data:text/plain,text"},
	} {
		x := r.Spans[j]
		if x.Site != ResourceAttribute || x.Use != test.use || x.Kind != test.kind || text[x.From:x.To] != test.val || text[x.NameFrom:x.NameTo] != test.name || text[x.TagFrom] != '<' || text[x.TagTo-1] != '>' {
			t.Fatal(j, x)
		}
	}
	for cut := 0; cut <= len(b); cut++ {
		s.Reset()
		s.Push(b[:cut])
		s.Push(b[cut:])
		if *s.Finish() != want || *s.ResourceRelations() != r {
			t.Fatal("chunk", cut)
		}
	}
	t.Log("resource observer bytes", unsafe.Sizeof(resourceState{}))
	if v := testing.AllocsPerRun(25, func() { s.Reset(); s.Push(b); s.Finish() }); v != 0 {
		t.Fatal("observer allocated", v)
	}
}

func TestResourceForms(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxHTML, ResourceRelations: true}
	s, _ := NewSyntaxState(o, nil)
	for _, a := range []struct {
		input     string
		u         ResourceUse
		k         ResourceKind
		value     string
		ambiguous bool
	}{
		{`<IFRAME src='  https://example.test/ '></IFRAME>`, ResourceFrame, ResourceHTTP, "https://example.test/", false},
		{`<base href="file:menu"/>`, ResourceBase, ResourceFile, "file:menu", false},
		{`<a href="javascript:"></a>`, ResourceNavigation, ResourceScriptURI, "javascript:", false},
		{`<embed src="app:media">`, ResourceEmbed, ResourceOtherScheme, "app:media", false},
		{`<link href='data:,'>`, ResourceLink, ResourceData, "data:,", false},
		{`<body background='tile'>`, ResourceBackground, ResourceRelative, "tile", false},
		{`<input formaction=submit>`, ResourceSubmission, ResourceRelative, "submit", false},
		{`<img src="">`, ResourceMedia, ResourceEmpty, "", false},
		{`<img src="x https://example.test">`, ResourceMedia, ResourceRelative, "x https://example.test", true},
		{`<img src="ht&#116;p:">`, ResourceMedia, ResourceRelative, "ht&#116;p:", true},
		{`<img src="http ://">`, ResourceMedia, ResourceRelative, "http ://", true},
		{`<img src="http:/ /example.test">`, ResourceMedia, ResourceHTTP, "http:/ /example.test", true},
	} {
		s.Reset()
		s.Push([]byte(a.input))
		v := s.Finish()
		r := s.ResourceRelations()
		inspectResources(t, v, r)
		x := r.Spans[0]
		if r.Count != 1 || x.Kind != a.k || x.Use != a.u || a.input[x.From:x.To] != a.value || x.Ambiguous != a.ambiguous || x.Ambiguous && x.Authority {
			t.Fatal(a.input, x)
		}
	}
	for _, t0 := range []string{`plain`, `<input title="x">`, `<x:img src="uri"/>`, `<img hidden>`, `<img src="value"`, `<a href='`} {
		s.Reset()
		s.Push([]byte(t0))
		v := s.Finish()
		if r := s.ResourceRelations(); r.Count != 0 || r.Spans[0] != (ResourceSpan{}) {
			t.Fatal("discard", t0, v.Status, r.Count)
		}
	}
	for _, lang := range []SyntaxLanguage{SyntaxXML, SyntaxSQL, SyntaxJSON, SyntaxTokens} {
		o.Languages = lang
		s, _ := NewSyntaxState(o, nil)
		s.Push([]byte(`<img src='x'/>`))
		s.Finish()
		if s.ResourceRelations() != nil {
			t.Fatal(lang)
		}
	}
}

func TestResourceStyle(t *testing.T) {
	for _, a := range []struct {
		input string
		site  ResourceSite
		kind  ResourceKind
		val   string
	}{
		{`<p style="background:url('https://assets.test/a.png')">x</p>`, ResourceInlineCSS, ResourceHTTP, "https://assets.test/a.png"},
		{`<style>p{mask-image:URL( /logo.svg )}</style>`, ResourceStyleBody, ResourceRelative, "/logo.svg"},
		{`p{background:var(--texture,url(#sprite))}`, ResourceStandaloneCSS, ResourceFragment, "#sprite"},
		{`fill:url("//files.test/theme");`, ResourceStandaloneCSS, ResourceNetwork, "//files.test/theme"},
		{`<p style="width:expression(1 + (2))">text</p>`, ResourceInlineCSS, ResourceExpression, "1 + (2)"},
		{`width:expression();`, ResourceStandaloneCSS, ResourceEmpty, ""},
	} {
		o := SyntaxOptions{Languages: SyntaxAll, ResourceRelations: true}
		if a.site == ResourceStandaloneCSS {
			o.Languages = SyntaxCSS
		}
		s, _ := NewSyntaxState(o, nil)
		s.Push([]byte(a.input))
		v := s.Finish()
		r := s.ResourceRelations()
		inspectResources(t, v, r)
		x := r.Spans[0]
		if r.Count != 1 || x.Site != a.site || x.Kind != a.kind || a.input[x.From:x.To] != a.val || x.Ambiguous {
			t.Fatal(a.input, r.Seen, r.Count, x)
		}
	}
	o := SyntaxOptions{Languages: SyntaxAll, ResourceRelations: true}
	s, _ := NewSyntaxState(o, nil)
	for _, input := range []string{`<i style="background:url(test)"`, `p{width:quote('url(t)')}`, `<img title="url(x)">`, `background:my-url(note);`, `background:/*url(blank)*/none;`, `background:url(image`, `background:url ("guide");`} {
		s.Reset()
		s.Push([]byte(input))
		s.Finish()
		if s.ResourceRelations().Count != 0 {
			t.Fatal(input)
		}
	}
}

func TestResourceLimits(t *testing.T) {
	const one = `<img src="a" src="b">`
	for _, b := range []string{strings.Repeat(one, 40), `<img` + strings.Repeat(` src="x"`, 80) + `>`} {
		o := SyntaxOptions{Languages: SyntaxAll, ResourceRelations: true}
		s, _ := NewSyntaxState(o, nil)
		s.Push([]byte(b))
		v := s.Finish()
		r := s.ResourceRelations()
		inspectResources(t, v, r)
		if r.Count != 80 || r.Uses[ResourceMedia] != 80 || r.Kinds[ResourceRelative] != 80 || r.Spans[MaxResourceSpans-1].Use == 0 {
			t.Fatal(r.Count)
		}
	}
	header := []byte("GET / HTTP/1.1\r\nX-Test: <img src='test'>\r\n\r\n" + one)
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, ResourceRelations: true}, nil)
	s.Push(header)
	v := s.Finish()
	if r := s.ResourceRelations(); r.Count != 2 || string(header[r.Spans[0].From:r.Spans[0].To]) != "a" {
		t.Fatal("header leaked", r.Count, v.Request)
	}
}

func TestResourceField(t *testing.T) {
	b := []byte(`<img src='https%3A//img.test/a'><i style="background:url(%23mark)">x</i>`)
	for _, alt := range []FieldSet{0, AllFieldEncodings} {
		o := SyntaxOptions{Languages: SyntaxAll, ResourceRelations: true, Field: FieldPercent, FieldAlternatives: alt}
		s, e := NewSyntaxState(o, nil)
		if e != nil {
			t.Fatal(e)
		}
		s.Push(b)
		v := s.Finish()
		x, y := s.ResourceRelations(), s.FieldResourceRelations()
		inspectResources(t, v, x)
		inspectResources(t, s.FieldSyntax().Summary, y)
		if x == y || x.Count != 2 || y.Count != 2 || x.Kinds[ResourceRelative] != 2 || y.Kinds[ResourceHTTP] != 1 || y.Kinds[ResourceFragment] != 1 {
			t.Fatal("incorrect field fork")
		}
		a, z, ok := s.FieldSyntax().RawRange(y.Spans[1].From, y.Spans[1].To)
		if !ok || string(b[a:z]) != "%23mark" {
			t.Fatal("bad coordinates")
		}
		p := syntaxProgram(t)
		defer p.Close()
		for _, m := range []*Program{p, p.PureGoView()} {
			sc, e := m.NewScratch()
			if e != nil {
				t.Fatal(e)
			}
			defer sc.Close()
			if e = sc.SetSyntax(o); e != nil {
				t.Fatal(e)
			}
			if _, e = m.ScanStream(b, 0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, sc); e != nil {
				t.Fatal(e)
			}
			if u, w := sc.ResourceRelations(TrackRaw), sc.FieldResourceRelations(); u == nil || w == nil || *u != *x || *w != *y {
				t.Fatal("backend mismatch")
			}
			if f, ok := sc.FieldView(FieldPercent); !ok || f.ResourceRelations != sc.FieldResourceRelations() {
				t.Fatal("view mismatch")
			}
			if e = sc.SetSyntax(SyntaxOptions{}); e != nil || sc.ResourceRelations(TrackRaw) != nil || sc.FieldResourceRelations() != nil {
				t.Fatal("stale resource observation")
			}
		}
	}
}

func FuzzResourceRelations(f *testing.F) {
	for _, s := range []string{
		`<img src='HTTPS%3A//img.test/a'>`, `<div style="fill:url(%23id)">x</div>`,
		`<div style="fill:url('abc')" src='x'`, `a{color:url('a')/* hi */}`,
		`<style>p{background:url(//example.test/style)}</style>`,
		`<script src="z" type='json'></script>`, `<p>7</p>`,
		`body{width:expression(1+(2));color:url(#color)}`,
		`<a href="a" href="b" target="x">`,
		strings.Repeat(`<img src='a'>`, 34),
		"GET / HTTP/1.1\r\n\r\n<img src='body'>",
	} {
		f.Add([]byte(s), uint16(len(s)+1))
	}
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		o := SyntaxOptions{Languages: SyntaxAll, ResourceRelations: true, Field: FieldPercent, MaxBytes: int(cut)}
		s, _ := NewSyntaxState(o, nil)
		s.Push(b)
		v, x, y := *s.Finish(), *s.ResourceRelations(), *s.FieldResourceRelations()
		inspectResources(t, &v, &x)
		inspectResources(t, s.FieldSyntax().Summary, &y)
		i := int(cut) % (len(b) + 1)
		s.Reset()
		s.Push(b[:i])
		s.Push(b[i:])
		if *s.Finish() != v || *s.ResourceRelations() != x || *s.FieldResourceRelations() != y {
			t.Fatal("inconsistent chunks")
		}
	})
}
