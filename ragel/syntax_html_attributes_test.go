package ragel

import (
	"strings"
	"testing"
	"unsafe"
)

const htmlAttributeInput = `<section><a href="/docs" onclick="view.update(calc(1))" style="color:rgb(1,2,3)" data-kind='中文' disabled name="" name=tea>example</a></section>`

func checkHTMLAttributes(t testing.TB, summary *SyntaxSummary, x *HTMLAttributeSet) {
	t.Helper()
	if x == nil || x.Count > x.Seen || x.Count > summary.Markup.Valued {
		t.Fatal("bad attribute count", x)
	}
	var prev uint32
	for _, a := range x.Spans[:min(x.Count, MaxHTMLAttributes)] {
		if a.TagFrom+1 >= a.TagNameTo || a.TagNameTo > a.NameFrom || a.NameFrom >= a.NameTo || a.NameTo >= a.From || a.From > a.To || a.To >= a.TagTo || a.TagTo > summary.Processed || a.NameFrom < prev || a.Depth == 0 {
			t.Fatalf("bad coordinates in %d: %+v", summary.Processed, a)
		}
		prev = a.To
		if a.Language != 0 && (a.ChildFrom < a.From || a.ChildFrom > a.To) || a.Language == 0 && (a.ChildFrom != 0 || a.Calls != 0) {
			t.Fatal("invalid embedded extent", a)
		}
		c := a.FirstCall
		if a.Calls == 0 && c != (CallSite{}) || a.Calls != 0 && (c.From < a.ChildFrom || c.From >= c.Open || c.Open >= c.To || c.To > a.To) {
			t.Fatal("call escaped owner", a)
		}
	}
}

func TestSyntaxHTMLAttributes(t *testing.T) {
	q := htmlAttributeInput
	o := SyntaxOptions{Languages: SyntaxHTML | SyntaxJavaScript | SyntaxCSS}
	plain, _ := NewSyntaxState(o, nil)
	plain.Push([]byte(q))
	want := *plain.Finish()
	if plain.HTMLAttributes() != nil || plain.htmlAttributes != nil {
		t.Fatal("disabled observer")
	}
	o.HTMLAttributes = true
	s, _ := NewSyntaxState(o, nil)
	raw := []byte(q)
	for cut := 0; cut <= len(raw); cut++ {
		s.Reset()
		s.Push(raw[:cut])
		if s.HTMLAttributes() != nil {
			t.Fatal("partial exposure")
		}
		s.Push(raw[cut:])
		if *s.Finish() != want {
			t.Fatal("summary changed", cut)
		}
		x := s.HTMLAttributes()
		checkHTMLAttributes(t, &want, x)
		if x.Seen != 6 || x.Count != 6 {
			t.Fatalf("missing attributes %+v", x)
		}
		for j, r := range []struct {
			name, value, call string
			kind              HTMLAttributeKind
			lang              SyntaxLanguage
			count             uint16
		}{
			{"href", "/docs", "", HTMLAttributeResource, 0, 0},
			{"onclick", "view.update(calc(1))", "calc(1)", HTMLAttributeHandler, SyntaxJavaScript, 2},
			{"style", "color:rgb(1,2,3)", "rgb(1,2,3)", HTMLAttributeStyle, SyntaxCSS, 1},
			{"data-kind", "中文", "", HTMLAttributeOther, 0, 0},
			{"name", "", "", HTMLAttributeOther, 0, 0},
			{"name", "tea", "", HTMLAttributeOther, 0, 0},
		} {
			a := x.Spans[j]
			if q[a.TagFrom+1:a.TagNameTo] != "a" || q[a.TagTo-1] != '>' || q[a.NameFrom:a.NameTo] != r.name || q[a.From:a.To] != r.value || a.Depth != 2 || a.Kind != r.kind || a.Language != r.lang || a.Calls != r.count || q[a.FirstCall.From:a.FirstCall.To] != r.call || a.Recovered || (a.Quote == 0) != (j == 5) {
				t.Fatalf("split %d row %d %+v", cut, j, a)
			}
		}
	}
	if n := testing.AllocsPerRun(100, func() { s.Reset(); s.Push(raw); s.Finish(); s.HTMLAttributes() }); n != 0 {
		t.Fatal(n)
	}
}

func TestSyntaxHTMLAttributesBoundaries(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxAll, HTMLAttributes: true}
	s, _ := NewSyntaxState(o, nil)
	read := func(q string) *HTMLAttributeSet {
		s.Reset()
		s.Push([]byte(q))
		v := s.Finish()
		x := s.HTMLAttributes()
		checkHTMLAttributes(t, v, x)
		return x
	}
	if x := read(`<div title="text"`); x.Seen != 1 || x.Count != 0 {
		t.Fatal(x)
	}
	if x := read(`<div title="text" <img src="leaf">`); x.Seen != 2 || x.Count != 1 || x.Spans[0].Kind != HTMLAttributeResource {
		t.Fatal(x)
	}
	for _, q := range []string{`<img src="hello" disabled>`, `<div x='1'><style>span {color:rgb(2,3,4)}</style></div>`} {
		x := read(q)
		if x.Count != 1 || x.Spans[0].Calls != 0 {
			t.Fatal(x)
		}
	}
	if x := read(`<div # foo='1'>`); x.Count != 1 || !x.Spans[0].Recovered {
		t.Fatal(x)
	}
	if x := read(`<a href="javascript:void(0)" href="page">`); x.Count != 2 || x.Spans[0].Kind != HTMLAttributeScriptURI || x.Spans[0].ChildFrom != x.Spans[0].From+11 || x.Spans[1].Kind != HTMLAttributeResource {
		t.Fatal(x)
	}
	q := `<div a="start"` + strings.Repeat(` b="x"`, MaxHTMLAttributes+10) + ` c='end'><img src="lost"`
	x := read(q)
	a := x.Spans[MaxHTMLAttributes-1]
	if x.Count != MaxHTMLAttributes+12 || x.Seen != x.Count+1 || q[a.From:a.To] != "end" {
		t.Fatal(x)
	}
	if x = read(`<div a='1'>`); x.Count != 1 || x.Spans[1] != (HTMLAttributeSpan{}) {
		t.Fatal("stale spans")
	}
	if x = read(`<?xml version="1.0"?><doc a="hi"/>`); *x != (HTMLAttributeSet{}) {
		t.Fatal("XML treated as HTML")
	}
	o.Languages = SyntaxXML
	v, _ := NewSyntaxState(o, nil)
	v.Push([]byte(`<x a="1"/>`))
	v.Finish()
	if v.HTMLAttributes() != nil || v.htmlAttributes != nil {
		t.Fatal("wrong dialect")
	}
	o.Languages = SyntaxHTML
	o.MaxBytes = 22
	v, _ = NewSyntaxState(o, nil)
	v.Push([]byte(`<img src="a"><img alt="long description">`))
	if !v.Finish().Status.Incomplete() || v.HTMLAttributes().Count != 1 {
		t.Fatal("truncated tag committed")
	}
}

func TestSyntaxHTMLAttributesRetention(t *testing.T) {
	s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, HTMLAttributes: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, gap := range []string{` data-x="0"`, `><img data-x="0"`} {
		q := "<span" + strings.Repeat(gap, MaxHTMLAttributes+4) + ` onclick="view()"` +
			strings.Repeat(gap, 10) + ` style="color:rgb(1,2,3)"` +
			strings.Repeat(gap, 10) + ` title="end"><a onclick="lost()"`
		s.Reset()
		s.Push([]byte(q))
		v := s.Finish()
		a := s.HTMLAttributes()
		checkHTMLAttributes(t, v, a)
		if a.Seen != MaxHTMLAttributes+28 || a.Count != a.Seen-1 {
			t.Fatal("bad count", a)
		}
		var calls []string
		for _, x := range a.Spans {
			if x.Calls != 0 {
				calls = append(calls, q[x.FirstCall.From:x.FirstCall.To])
			}
		}
		if strings.Join(calls, " ") != "view() rgb(1,2,3)" {
			t.Fatal("lost or uncommitted call", calls)
		}
	}
}

func TestSyntaxHTMLAttributeFieldBranch(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxHTML | SyntaxCSS | SyntaxJavaScript, HTMLAttributes: true, Field: FieldPercent}
	raw := []byte(`<p lang="en"><a href="/docs%20index" onclick="view%28%29">read</a></p>`)
	s, _ := NewSyntaxState(o, nil)
	s.Push(raw)
	checkHTMLAttributes(t, s.Finish(), s.HTMLAttributes())
	x, y := s.HTMLAttributes(), s.FieldHTMLAttributes()
	checkHTMLAttributes(t, s.FieldSyntax().Summary, y)
	if x == y || x.Count != 3 || y.Count != 3 || x.Spans[0] != y.Spans[0] || x.Spans[1] == y.Spans[1] || x.Spans[2].Calls != 0 || y.Spans[2].Calls != 1 {
		t.Fatal(x, y)
	}
	c := y.Spans[2].FirstCall
	a, b, ok := s.FieldSyntax().RawRange(c.From, c.To)
	if !ok || string(raw[a:b]) != "view%28%29" {
		t.Fatal(a, b, ok)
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
		if _, err = engine.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, sc); err != nil {
			t.Fatal(err)
		}
		if a, b := sc.HTMLAttributes(TrackRaw), sc.FieldHTMLAttributes(); a == nil || b == nil || *a != *x || *b != *y {
			t.Fatal("backend or branch drift")
		}
		if err = sc.SetSyntax(SyntaxOptions{}); err != nil || sc.HTMLAttributes(TrackRaw) != nil || sc.FieldHTMLAttributes() != nil {
			t.Fatal("disabled stale result")
		}
	}
}

func FuzzSyntaxHTMLAttributes(f *testing.F) {
	for _, q := range []string{htmlAttributeInput, `<a href="%2Fa">x</a>`, `<div data-x="hello" # b=a>`, `<a onclick="go(v(0))"`, strings.Repeat("<p style='a:b'>", 24)} {
		f.Add([]byte(q), uint16(len(q)+1))
	}
	f.Fuzz(func(t *testing.T, b []byte, n uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		o := SyntaxOptions{Languages: SyntaxAll, MaxBytes: int(n), Field: FieldPercent, HTMLAttributes: true}
		s, _ := NewSyntaxState(o, nil)
		s.Push(b)
		v := *s.Finish()
		x, y := *s.HTMLAttributes(), *s.FieldHTMLAttributes()
		checkHTMLAttributes(t, &v, &x)
		checkHTMLAttributes(t, s.FieldSyntax().Summary, &y)
		s.Reset()
		i := int(n) % (len(b) + 1)
		s.Push(b[:i])
		s.Push(b[i:])
		if *s.Finish() != v || *s.HTMLAttributes() != x || *s.FieldHTMLAttributes() != y {
			t.Fatal("split changed observations")
		}
	})
}

func BenchmarkSyntaxHTMLAttributes(b *testing.B) {
	raw := []byte(strings.Repeat(htmlAttributeInput, 5))
	for _, enabled := range []bool{false, true} {
		name := "reference"
		if enabled {
			name = "links"
		}
		b.Run(name, func(b *testing.B) {
			s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, HTMLAttributes: enabled}, nil)
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.Reset()
				s.Push(raw)
				s.Finish()
			}
			b.StopTimer()
			if enabled {
				b.ReportMetric(float64(unsafe.Sizeof(*s.htmlAttributes)), "B/observer")
			}
		})
	}
}
