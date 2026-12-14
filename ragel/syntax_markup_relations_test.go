package ragel

import (
	"strings"
	"testing"
	"unsafe"
)

func checkMarkupRelations(t testing.TB, s *SyntaxSummary, z *MarkupRelationSet) {
	t.Helper()
	if z == nil || z.Complete != s.Markup.Elements || z.Empty != s.Markup.Empty ||
		z.Count != s.Markup.Opened+s.Markup.Empty || z.Parent.Count+z.Roots != z.Count ||
		z.Sibling.Count > z.Count || z.WithChildren > z.Parent.Count ||
		z.WithText > z.TextRuns || z.Mixed > min(z.WithText, z.WithChildren) ||
		z.Complete > z.Count || z.Recovered > z.Count || z.RawBytes > s.Processed || z.TextBytes > s.Processed {
		t.Fatal("inconsistent element accounting")
	}
	var end uint32
	if z.TextCount > min(z.TextRuns, MaxMarkupTextRuns) {
		t.Fatal("invalid text count")
	}
	for _, x := range z.Text[:z.TextCount] {
		if x.Parent == 0 || x.Parent > min(z.Count, MaxMarkupElements) || x.From < end || x.To <= x.From || x.To > s.Processed {
			t.Fatal("invalid text coordinates", x)
		}
		p := z.Spans[x.Parent-1]
		if x.From < p.OpenTo || p.To != 0 && x.To > p.CloseFrom || p.TextRuns == 0 {
			t.Fatal("text outside element", x, p)
		}
		end = x.To
	}
	end = 0
	for i, x := range z.Spans[:min(z.Count, MaxMarkupElements)] {
		if x.From < end || x.From+1 >= x.NameTo || x.NameTo >= x.OpenTo || x.OpenTo > s.Processed ||
			x.To > s.Processed || x.To != 0 && (x.OpenTo > x.CloseFrom || x.CloseFrom > x.To) ||
			x.To == 0 && x.CloseFrom != 0 || x.Depth == 0 || x.Depth == 1 != (x.Parent == 0) ||
			x.Valued > x.Attributes || x.Quoted > x.Valued || int(x.Parent) > i || int(x.Previous) > i {
			t.Fatalf("invalid element %d %+v", i, x)
		}
		if x.Parent != 0 {
			p := z.Spans[x.Parent-1]
			if p.Depth+1 != x.Depth || p.OpenTo > x.From || p.To != 0 && max(x.OpenTo, x.To) > p.CloseFrom || p.Children == 0 {
				t.Fatal("element escaped parent", p, x)
			}
		}
		if x.Previous != 0 {
			p := z.Spans[x.Previous-1]
			if p.Parent != x.Parent || p.To == 0 || p.To > x.From || p.Depth != x.Depth {
				t.Fatal("non-sibling predecessor", p, x)
			}
		}
		end = x.OpenTo
	}
}

const elementInput = `<main>lead<a href="/read" onclick="openBook(1)"><em>red</em> blue</a>  <a style="color:red">second</a><br/>end</main><script>show(page)</script><script type="application/json">{"a":1}</script><title>Example</title>`

func TestSyntaxMarkupRelations(t *testing.T) {
	b := []byte(elementInput)
	o := SyntaxOptions{Languages: SyntaxAll, HTMLAttributes: true}
	plain, _ := NewSyntaxState(o, nil)
	plain.Push(b)
	want := *plain.Finish()
	if plain.MarkupRelations() != nil {
		t.Fatal("implicitly enabled")
	}
	o.MarkupRelations = true
	s, _ := NewSyntaxState(o, nil)
	if s.MarkupRelations() != nil {
		t.Fatal("unfinished tree")
	}
	s.Push(b)
	if *s.Finish() != want || *s.HTMLAttributes() != *plain.HTMLAttributes() {
		t.Fatal("observer changed grammar")
	}
	r := *s.MarkupRelations()
	checkMarkupRelations(t, &want, &r)
	if r.Count != 8 || r.Roots != 4 || r.Grandchildren != 1 || r.Complete != 8 || r.Empty != 1 ||
		r.Mixed != 2 || r.WithChildren != 2 || r.WithText != 4 || r.WithValues != 3 || r.MaxChildren != 3 ||
		r.RawBodies != 3 || r.DataScripts != 1 || r.WithHandlers != 1 || r.WithStyle != 1 || r.WithResource != 1 ||
		r.WithAttributeCalls != 1 || r.WithBodyCalls != 1 || r.RepeatedSiblings != 2 {
		t.Fatalf("wrong containment counts %+v", r)
	}
	// The two top-level script elements are siblings, as are the anchors.
	{
		var p, q MarkupDistance
		for _, x := range r.Spans[:r.Count] {
			if x.Parent != 0 {
				p.add(x.From - r.Spans[x.Parent-1].OpenTo)
			}
			if x.Previous != 0 {
				q.add(x.From - r.Spans[x.Previous-1].To)
			}
		}
		if p != r.Parent || q != r.Sibling || p.Count != 4 || p.Adjacent != 1 || q.Count != 5 || q.Adjacent != 4 || q.Sum != 2 || q.Squares != 4 {
			t.Fatal("incorrect edge lengths", r.Parent, r.Sibling)
		}
	}
	for i, x := range r.Spans[:r.Count] {
		if x.Parent != [...]uint16{0, 1, 2, 1, 1, 0, 0, 0}[i] ||
			x.Previous != [...]uint16{0, 0, 0, 2, 4, 1, 6, 7}[i] {
			t.Fatal("wrong owner", i, x)
		}
	}
	if r.TextCount != 5 || r.TextRuns != 5 {
		t.Fatal("missing direct text")
	}
	for i, x := range r.Text[:r.TextCount] {
		if x.Parent != [...]uint16{1, 3, 2, 4, 1}[i] || string(b[x.From:x.To]) != [...]string{"lead", "red", "blue", "second", "end"}[i] {
			t.Fatal("wrong text owner", i, x)
		}
	}
	if r.Spans[1].Features != MarkupResource|MarkupHandler || r.Spans[1].AttributeCalls != 1 ||
		r.Spans[3].Features != MarkupInlineStyle || r.Spans[4].Features != MarkupVoid|MarkupSelfClosing ||
		r.Spans[5].Features != MarkupScript || r.Spans[5].BodyLanguage != SyntaxJavaScript ||
		r.Spans[6].Features != MarkupDataScript || r.Spans[6].BodyLanguage != SyntaxJSON ||
		r.Spans[7].Features != MarkupRawText || r.Spans[7].BodyLanguage != 0 {
		t.Fatal("incorrect sublanguage")
	}
	for i := 0; i <= len(b); i++ {
		s.Reset()
		s.Push(b[:i])
		s.Push(b[i:])
		if *s.Finish() != want || *s.MarkupRelations() != r {
			t.Fatal("split", i)
		}
	}
}

func TestSyntaxMarkupRelationsBounds(t *testing.T) {
	if unsafe.Sizeof(markupRelationState{}) > 4096 {
		t.Fatal("unexpected owner storage")
	}
	o := SyntaxOptions{Languages: SyntaxXML, MarkupRelations: true, XMLContent: true}
	s, _ := NewSyntaxState(o, nil)
	for _, b := range []string{
		`<r a='1'><p>text<c/>more</p><p/><q><x></q></r>`,
		"<a><b><c></a><d/>", "<a attr='v' <b name='complete'/>", "<R><r></R>", "<a>x</b>",
		"<root>" + strings.Repeat("<node/>", 100) + "</root>", "<x>one&amp;two</x>", "plain",
	} {
		s.Reset()
		s.Push([]byte(b))
		u := s.Finish()
		r := s.MarkupRelations()
		checkMarkupRelations(t, u, r)
		if strings.HasPrefix(b, "<root>") && (r.Count != 101 || r.Spans[0].Children != 100 || r.Parent.Count != 100 || r.Sibling.Count != 99 || r.RepeatedSiblings != 99) {
			t.Fatal("dropped aggregates")
		}
		if b == "<a><b><c></a><d/>" && (r.Complete != 2 || !r.Spans[0].Recovered || r.Recovered != 1 || r.Spans[1].To != 0 || r.Spans[2].To != 0 || r.Spans[3].Previous != 1) {
			t.Fatal("cloned end tag")
		}
		if b == "plain" && *r != (MarkupRelationSet{}) {
			t.Fatal("stale owner")
		}
		for _, x := range r.Spans[:min(r.Count, MaxMarkupElements)] {
			if x.Language != SyntaxXML || x.Features&^MarkupSelfClosing != 0 {
				t.Fatal("XML treated as HTML", x)
			}
		}
	}
	for _, o := range []SyntaxOptions{
		{Languages: SyntaxHTML, MarkupRelations: true, MaxDepth: 1},
		{Languages: SyntaxHTML, MarkupRelations: true, MaxTokens: 8},
		{Languages: SyntaxHTML, MarkupRelations: true, MaxBytes: 11},
	} {
		s, _ := NewSyntaxState(o, nil)
		s.Push([]byte("<main><div><a>title</a></div></main>"))
		u := s.Finish()
		checkMarkupRelations(t, u, s.MarkupRelations())
		if !u.Status.Incomplete() || s.MarkupRelations().Spans[0].To != 0 {
			t.Fatal("closed beyond limit", u.Status)
		}
	}
}

func TestSyntaxMarkupRelationsField(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxAll, MarkupRelations: true, Field: FieldPercent, IncludeBase64: true}
	b := []byte(`<section><p>read%20this%3Cbr%3Enow</p><p>done</p></section>`)
	s, _ := NewSyntaxState(o, nil)
	s.Push(b)
	checkMarkupRelations(t, s.Finish(), s.MarkupRelations())
	x, y := s.MarkupRelations(), s.FieldMarkupRelations()
	checkMarkupRelations(t, s.FieldSyntax().Summary, y)
	if x == y || x.Count != 3 || y.Count != 4 || x.Spans[0].Children != 2 || y.Spans[0].Children != 2 ||
		x.Spans[1].Children != 0 || y.Spans[1].Children != 1 || y.Spans[3].Previous != 2 {
		t.Fatal("cross-track ownership")
	}
	a, z, ok := s.FieldSyntax().RawRange(y.Spans[2].From, y.Spans[2].To)
	if !ok || string(b[a:z]) != "%3Cbr%3E" {
		t.Fatal("incorrect wire interval")
	}
	p := syntaxProgram(t)
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		if err = sc.SetSyntax(o); err != nil {
			t.Fatal(err)
		}
		if _, err = engine.ScanStream(b, 0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, sc); err != nil {
			t.Fatal(err)
		}
		if a, z := sc.MarkupRelations(TrackRaw), sc.FieldMarkupRelations(); a == nil || z == nil || *a != *x || *z != *y {
			t.Fatal("backend divergence")
		}
		if err = sc.SetSyntax(SyntaxOptions{}); err != nil || sc.MarkupRelations(TrackRaw) != nil || sc.FieldMarkupRelations() != nil {
			t.Fatal("stale scratch")
		}
	}
}

func FuzzSyntaxMarkupRelations(f *testing.F) {
	for _, s := range []string{elementInput, "<a><b></a>", "<section>%3Cb%3Eread</section>", "<x name='open'", strings.Repeat("<n>", 33), "GET / HTTP/1.1\r\n\r\n<p>x</p>"} {
		f.Add([]byte(s), uint16(len(s)+1))
	}
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		o := SyntaxOptions{Languages: SyntaxAll, MarkupRelations: true, HTMLAttributes: true, Field: FieldPercent, MaxBytes: int(cut)}
		s, _ := NewSyntaxState(o, nil)
		s.Push(b)
		v := *s.Finish()
		x, y := *s.MarkupRelations(), *s.FieldMarkupRelations()
		checkMarkupRelations(t, &v, &x)
		checkMarkupRelations(t, s.FieldSyntax().Summary, &y)
		i := int(cut) % (len(b) + 1)
		s.Reset()
		s.Push(b[:i])
		s.Push(b[i:])
		if *s.Finish() != v || *s.MarkupRelations() != x || *s.FieldMarkupRelations() != y {
			t.Fatal("inconsistent chunk boundaries")
		}
	})
}
