package ragel

import (
	"bytes"
	"testing"
)

func TestSyntaxCallRelations(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxJavaScript}, nil)
	for _, test := range []struct {
		input, outer, inner string
		n                   uint16
	}{
		{"paint(palette.rgb(1,2,3));", "paint(palette.rgb(1,2,3))", "palette.rgb(1,2,3)", 1},
		{"map(choose(2), label(3))", "map(choose(2), label(3))", "label(3)", 1},
		{"save(pack(format(7)))", "save(pack(format(7)))", "pack(format(7))", 2},
		{"label(2);paint(3);", "paint(3)", "", 0},
		{"paint('color(4)')", "paint('color(4)')", "", 0},
		{"paint(/*color(7)*/12)", "paint(/*color(7)*/12)", "", 0},
		{"color(7).name()", "color(7).name()", "", 0},
		{"paint(color(4)", "color(4)", "", 0},
		{"build(tag(5));save()", "save()", "", 1},
	} {
		b := []byte(test.input)
		for i := 0; i <= len(b); i++ {
			s.Reset()
			s.Push(b[:i])
			s.Push(b[i:])
			j := s.Finish().JavaScript
			outer, inner := j.LastCall, j.ArgumentCall
			if j.NestedCalls != test.n || string(b[outer.From:outer.To]) != test.outer || string(b[inner.From:inner.To]) != test.inner ||
				b[outer.Open] != '(' || inner.To != 0 && (b[inner.Open] != '(' || inner.From <= outer.Open || inner.To >= outer.To) {
				t.Fatalf("%q cut %d: calls=%d nested=%d last=%+v arg=%+v", test.input, i, j.Calls, j.NestedCalls, outer, inner)
			}
		}
	}
}

func TestSyntaxEmbeddedCalls(t *testing.T) {
	input := []byte(`<button onclick="render(format(7))" title="unrelated()">Next</button><a href="JavaScript:refresh()">refresh</a><i style="color:rgb(2,3,5)">text</i>`)
	want := []struct {
		owner        CallContext
		parent, call string
		depth        uint8
	}{
		{CallHandler, "render(format(7))", "format(7)", 1},
		{CallHandler, "render(format(7))", "render(format(7))", 0},
		{CallScriptURI, "refresh()", "refresh()", 0},
		{CallStyleAttr, "color:rgb(2,3,5)", "rgb(2,3,5)", 0},
	}
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll}, nil)
	for cut := 0; cut <= len(input); cut++ {
		s.Reset()
		s.Push(input[:cut])
		s.Push(input[cut:])
		m := &s.Finish().Markup
		v := &m.Bindings
		if m.ScriptURIs != 1 || v.Handler != 2 || v.ScriptURI != 1 || v.StyleAttr != 1 || int(v.Count) != len(want) {
			t.Fatalf("cut %d: %+v", cut, v)
		}
		for i, w := range want {
			c := v.Calls[i]
			if c.Context != w.owner || c.Depth != w.depth || c.From < c.ParentFrom || c.To > c.ParentTo || input[c.Open] != '(' || string(input[c.From:c.To]) != w.call || string(input[c.ParentFrom:c.ParentTo]) != w.parent {
				t.Fatalf("edge %d at %d: %+v", i, cut, c)
			}
		}
	}
	s.Reset()
	s.Push([]byte(`<style>p{color:hsl(1,2%,5%)}</style><script>one();two();three();four();</script>`))
	v := s.Finish().Markup.Bindings
	if v.Count != 4 || v.StyleBody != 1 || v.ScriptBody != 4 || v.Calls[0].Context != CallStyleBody || v.Calls[1].Context != CallScriptBody {
		t.Fatal(v)
	}
}

func TestSyntaxBindingScope(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll}, nil)
	for _, text := range []string{
		`<a href="javascript:" title="render()">next</a>`,
		`<a href="https://example.test/javascript:render()">next</a>`,
		`<a href="javascript :render()">next</a>`,
		`<a href="javascript:'render()'">next</a>`,
		`<a onclick="/*render()*/" title="render()">render()</a>`,
		`<a onclick="one(" onfocus=")">next</a>`,
		`<a onclick="one()`,
		`<script>one()`,
		`<script type="text/plain">one()</script>`,
		`<i style="color:blue" title="rgb(1,2,3)">text</i>`,
	} {
		s.Reset()
		s.Push([]byte(text))
		if v := s.Finish().Markup.Bindings; v != (CallBindings{}) {
			t.Errorf("unbound %q: %+v", text, v)
		}
	}
	b := []byte(`<i onclick="draw(1)">text</i>`)
	limited, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, MaxBytes: bytes.IndexByte(b, ')') + 1}, nil)
	limited.Push(b)
	if v := limited.Finish(); !v.Status.Incomplete() || v.Markup.Bindings != (CallBindings{}) {
		t.Fatal(v.Markup.Bindings)
	}
	html, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxHTML}, nil)
	html.Push(b)
	if html.Finish().Markup.Bindings != (CallBindings{}) {
		t.Fatal("disabled child grammar")
	}
}
func TestSyntaxCompetingCalls(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxAll}
	const call = "MEASURE_TOTAL('region', 42);"
	v := checkSyntaxChunks(t, o, call)
	both := SyntaxSQL | SyntaxJavaScript
	if v.Languages&both != 0 || v.Alternatives&both != both || v.Status&SyntaxAmbiguous == 0 ||
		v.SQL.Calls != 1 || v.JavaScript.LastCall.To != uint32(len(call)-1) {
		t.Fatalf("unqualified call: languages=%d alternatives=%d", v.Languages, v.Alternatives)
	}
	for _, text := range []string{"SELECT measure(unit => value) FROM dataset", "SELECT product.total('region')"} {
		v := checkSyntaxChunks(t, o, text)
		if v.Languages&both != SyntaxSQL || v.Alternatives&SyntaxJavaScript == 0 {
			t.Errorf("anchored projection %q: %d/%d", text, v.Languages, v.Alternatives)
		}
	}
	for _, text := range []string{"measureTotal('region');", "MEASURE_TOTaL('region');", "MEASURE.total('region');",
		"MEASURE('region'); const v = () => 2;", "<script>MEASURE('region');</script>"} {
		if v := checkSyntaxChunks(t, o, text); v.Languages&SyntaxJavaScript == 0 {
			t.Errorf("lost script %q: %d/%d", text, v.Languages, v.Alternatives)
		}
	}
	if v := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxJavaScript}, call); v.Languages != SyntaxJavaScript {
		t.Fatal("explicit script grammar suppressed")
	}
}
