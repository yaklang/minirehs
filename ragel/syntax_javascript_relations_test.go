package ragel

import (
	"slices"
	"strings"
	"testing"
	"unsafe"
)

func checkScriptLists(t testing.TB, b uint32, r *JavaScriptRelationSet) {
	t.Helper()
	if r == nil || r.Complete > r.Count || r.Headers > r.Complete || r.Constructors > r.Count ||
		r.Nested > r.Count || r.Embedded > r.Count || r.Members+r.Computed+r.Chained > r.Count ||
		r.Strings+r.Functions+r.Containers+r.Invoked > r.Arguments ||
		r.Retained > min(r.Arguments, MaxJavaScriptArguments) || r.Openings.Count != r.Count ||
		r.Openings.Covered != uint32(r.Count) || r.Openings.Last > b {
		t.Fatal("inconsistent script totals")
	}
	var open uint32
	var slots, targets uint32
	for k, n := range r.Kinds {
		if r.FirstKinds[k] > n {
			t.Fatal("invalid initial slot")
		}
		slots += uint32(n)
		targets += uint32(r.Targets[k])
	}
	if slots != uint32(r.Arguments) || targets != uint32(r.Count) || r.Adjacent > r.Arguments || r.KindChanges > r.Adjacent || r.AttributeCalls > r.Embedded {
		t.Fatal("invalid aggregate distribution")
	}
	for j, x := range r.Invocations[:min(r.Count, MaxJavaScriptInvocations)] {
		if x.From > x.TargetFrom || x.TargetFrom >= x.TargetTo || x.TargetTo > x.Open || x.Open <= open ||
			x.Open >= b || x.To > b || x.To != 0 && x.To <= x.Open+1 || int(x.Parent) > j || x.Depth == 0 ||
			x.Argument > 0 && x.Parent == 0 || x.Attribute && !x.Embedded || x.Constructor && x.From == x.TargetFrom {
			t.Fatalf("invalid invocation %d %+v", j, x)
		}
		if x.Parent != 0 {
			p := r.Invocations[x.Parent-1]
			if p.Depth >= x.Depth || p.Open >= x.From || p.To != 0 && (x.Open >= p.To || x.To >= p.To) {
				t.Fatalf("invalid parent %+v %+v", p, x)
			}
		}
		open = x.Open
	}
	var last [MaxJavaScriptInvocations]uint32
	for _, x := range r.Args[:r.Retained] {
		if x.Owner == 0 || x.Owner > min(r.Count, MaxJavaScriptInvocations) || x.From >= x.To || x.To > b || x.Kind == ScriptUnknown || x.Kind > ScriptRegExp {
			t.Fatal("invalid script slot", x)
		}
		p := r.Invocations[x.Owner-1]
		if x.From <= p.Open || p.To != 0 && x.To >= p.To || last[x.Owner-1] > x.From {
			t.Fatal("slot escaped owner", x, p)
		}
		last[x.Owner-1] = x.To
	}
}

func TestScriptRelationships(t *testing.T) {
	const src = "return make.page(outer(item), new UI.Card('title', [x, y]), {id: name}, a => a.size, plain, ...tail);"
	opt := SyntaxOptions{Languages: SyntaxJavaScript, JavaScriptRelations: true}
	s, err := NewSyntaxState(opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.JavaScriptRelations() != nil || s.StandaloneJavaScript().Relations != nil {
		t.Fatal("premature observation")
	}
	s.Push([]byte(src))
	v := s.Finish()
	r := s.JavaScriptRelations()
	checkScriptLists(t, v.Processed, r)
	if r.Count != 3 || r.Complete != 3 || r.Nested != 2 || r.Members != 2 || r.Constructors != 1 ||
		r.Arguments != 9 || r.MaxArguments != 6 || r.Strings != 1 || r.Invoked != 2 || r.Functions != 1 || r.Containers != 2 || r.Headers != 0 || r.Recovered != 0 {
		t.Fatalf("unexpected script counts %+v", r.Invocations[:3])
	}
	for i, want := range []string{"make.page", "outer", "UI.Card"} {
		x := r.Invocations[i]
		if src[x.TargetFrom:x.TargetTo] != want || x.Constructor != (i == 2) || i > 0 && (x.Parent != 1 || x.Argument != uint16(i-1)) {
			t.Fatal("callee", i, x)
		}
	}
	want := []struct {
		text string
		kind JavaScriptValue
	}{
		{"outer(item)", ScriptCall}, {"new UI.Card('title', [x, y])", ScriptConstructor},
		{"{id: name}", ScriptObject}, {"a => a.size", ScriptFunction}, {"plain", ScriptName}, {"...tail", ScriptSpread},
	}
	if r.Adjacent != 6 || r.KindChanges != 6 || r.Kinds[ScriptString] != 1 || r.FirstKinds[ScriptCall] != 1 || r.FirstKinds[ScriptName] != 1 || r.Targets[ScriptMember] != 2 {
		t.Fatal("slot transition or target distribution")
	}
	for _, a := range r.Args[:r.Retained] {
		if a.Owner == 1 {
			if w := want[a.Index]; src[a.From:a.To] != w.text || a.Kind != w.kind {
				t.Fatal("wrong argument", a, src[a.From:a.To])
			}
		}
	}
	s.Reset()
	src2 := "function render(data) { return new UI.View(data).item[key](prev())(12); }"
	s.Push([]byte(src2))
	v = s.Finish()
	r = s.JavaScriptRelations()
	checkScriptLists(t, v.Processed, r)
	if r.Count != 5 || r.Headers != 1 || !r.Invocations[0].Header || r.Chained != 1 || r.Computed != 1 || r.Constructors != 1 {
		t.Fatal("chain or header", r.Invocations[:5])
	}
	z := r.Invocations[2]
	if src2[z.TargetFrom:z.TargetTo] != "new UI.View(data).item[key]" {
		t.Fatal("wrong receiver", z)
	}
}

func TestScriptAlternateAndEmbedded(t *testing.T) {
	inputs := []string{
		"/* type: list<Item> */ render(view(42))",
		"const tag = '<label>'; layout(tag)",
		"function draw(a, b) { if (a<b) update(a); }",
		"<main><a onclick=\"show(2)\">go</a><script>draw(3)</script></main>",
		"choose(alpha, beta, )",
	}
	for i, text := range inputs {
		b := []byte(text)
		o := SyntaxOptions{Languages: SyntaxAll, Sequence: true, HTMLAttributes: true, MarkupRelations: true, Footprint: true}
		plain, _ := NewSyntaxState(o, nil)
		plain.Push(b)
		want := *plain.Finish()
		if plain.JavaScriptRelations() != nil || plain.StandaloneJavaScript().Relations != nil {
			t.Fatal("enabled implicitly")
		}
		o.JavaScriptRelations = true
		s, _ := NewSyntaxState(o, nil)
		for j := 0; j <= len(b); j++ {
			s.Reset()
			s.Push(b[:j])
			s.Push(b[j:])
			if *s.Finish() != want || *s.Sequence() != *plain.Sequence() || *s.MarkupRelations() != *plain.MarkupRelations() ||
				*s.HTMLAttributes() != *plain.HTMLAttributes() || *s.Footprint() != *plain.Footprint() {
				t.Fatal("changed prior grammar", i, j)
			}
			main := s.JavaScriptRelations()
			checkScriptLists(t, want.Processed, main)
			alt := s.StandaloneJavaScript()
			if (alt.Relations != nil) != (i < 3) {
				t.Fatal("wrong interpretation", i, j, alt)
			}
			if i < 3 {
				one, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxJavaScript, JavaScriptRelations: true}, nil)
				one.Push(b)
				v := one.Finish()
				if alt.From != uint32(strings.Index(text, "<")) || alt.Status != v.JavaScript.Status || *alt.Relations != *one.JavaScriptRelations() || alt.Relations.Complete == 0 {
					t.Fatal("alternative diverged", i, j)
				}
				checkScriptLists(t, v.Processed, alt.Relations)
			}
			if i == 3 && (main.Count != 2 || main.Embedded != 2 || !main.Invocations[0].Attribute || main.Invocations[1].Attribute || main.Invocations[1].Parent != 0) {
				t.Fatal("wrong embedding", main.Invocations[:2])
			}
		}
	}
}

func TestScriptFieldBranches(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxAll, JavaScriptRelations: true, IncludeBase64: true, Field: FieldPercent}
	s, _ := NewSyntaxState(o, nil)
	b := []byte("const c='<label>'; draw%28x%29")
	s.Push(b)
	s.Finish()
	x, y := s.StandaloneJavaScript(), s.FieldStandaloneJavaScript()
	if x.Relations == nil || y.Relations == nil || x.Relations == y.Relations || x.Relations.Count != 0 || y.Relations.Complete != 1 {
		t.Fatal("cross-track mutation")
	}
	w := y.Relations.Invocations[0]
	a, z, ok := s.FieldSyntax().RawRange(w.From, w.To)
	if !ok || string(b[a:z]) != "draw%28x%29" {
		t.Fatal("lost provenance")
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
		a0, a1 := sc.StandaloneJavaScript(TrackRaw), sc.FieldStandaloneJavaScript()
		if a0.Relations == nil || a1.Relations == nil || *a0.Relations != *x.Relations || *a1.Relations != *y.Relations ||
			*sc.JavaScriptRelations(TrackRaw) != *s.JavaScriptRelations() || *sc.FieldJavaScriptRelations() != *s.FieldJavaScriptRelations() {
			t.Fatal("backend diverged")
		}
		if err = sc.SetSyntax(SyntaxOptions{Languages: SyntaxJavaScript}); err != nil || sc.JavaScriptRelations(TrackRaw) != nil || sc.FieldJavaScriptRelations() != nil || sc.StandaloneJavaScript(TrackRaw).Relations != nil || sc.FieldStandaloneJavaScript().Relations != nil {
			t.Fatal("stale observer")
		}
	}
}

func TestScriptLiteralView(t *testing.T) {
	const input = `const p = match(/(a|b)[/]+\/part/gi, list.length / 3); /book/.test(name);`
	for _, language := range []SyntaxLanguage{SyntaxAll, SyntaxJavaScript} {
		s, _ := NewSyntaxState(SyntaxOptions{Languages: language, JavaScriptRelations: true}, nil)
		for k := 0; k <= len(input); k++ {
			s.Reset()
			s.Push([]byte(input[:k]))
			s.Push([]byte(input[k:]))
			s.Finish()
			v := s.StandaloneJavaScript()
			r := v.Relations
			if r == nil || v.From != uint32(strings.Index(input, "/")) || r.Patterns != 2 || r.Count != 2 || r.Members != 1 ||
				r.Retained != 3 || r.Args[0].Kind != ScriptRegExp || r.Args[1].Kind != ScriptExpression ||
				input[r.Args[0].From:r.Args[0].To] != `/(a|b)[/]+\/part/gi` ||
				input[r.Invocations[1].TargetFrom:r.Invocations[1].TargetTo] != "/book/.test" {
				t.Fatal("wrong pattern geometry", k, v)
			}
		}
		for _, text := range []string{"for (let item of (page)) show(item)", "for (var n in [1,2]) next(n)"} {
			s.Reset()
			s.Push([]byte(text))
			s.Finish()
			v := s.StandaloneJavaScript()
			if v.Relations == nil || v.Relations.Complete != 1 || v.Relations.Patterns != 0 {
				t.Fatal("loop separator became a call")
			}
		}
		for _, text := range []string{"mean(total / count)", "use(list.of(item))", "for(let k=of(1);k;k++) use(k)", "read(/* x */ page)", "// / x\nread(number)"} {
			s.Reset()
			s.Push([]byte(text))
			s.Finish()
			if s.StandaloneJavaScript().Relations != nil {
				t.Fatal("spurious view", text)
			}
		}
		s.Reset()
		s.Push([]byte("match(/abc[/]"))
		s.Finish()
		alt := s.StandaloneJavaScript()
		if alt.Relations == nil || alt.Relations.Patterns != 0 || alt.Status&SyntaxPartial == 0 || alt.Relations.Complete != 0 {
			t.Fatal("unterminated pattern")
		}
	}
}

func FuzzScriptRelations(f *testing.F) {
	for _, text := range []string{
		"/* list<T> */ render(draw(42), 'a', true)", "const s = '<title>'; show%28tag%29", "new C().f(x,y)",
		"f(a, ,x)", "case /* x */ note(value)", "render(1.2, null, `text $" + "{make()}`)",
		"if (f(a)) { use(b) }", "GET / HTTP/1.1\r\n\r\nread(name)",
		"for (let a of data) select(/page/gi, a)", "f(/a[ab]/i)", "read(/[/]a+/).title()",
		"<main><a onclick=\"go(2)\">go</a></main>",
	} {
		f.Add([]byte(text), uint16(len(text)+1))
	}
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		o := SyntaxOptions{Languages: SyntaxAll, JavaScriptRelations: true, Field: FieldPercent, MaxBytes: int(cut)}
		s, _ := NewSyntaxState(o, nil)
		s.Push(b)
		v := *s.Finish()
		x, y := *s.JavaScriptRelations(), *s.FieldJavaScriptRelations()
		checkScriptLists(t, v.Processed, &x)
		checkScriptLists(t, s.FieldSyntax().Summary.Processed, &y)
		if x.Complete != v.JavaScript.Calls || y.Complete != s.FieldSyntax().Summary.JavaScript.Calls {
			t.Fatal("call mismatch")
		}
		alt := s.StandaloneJavaScript()
		var copyAlt JavaScriptRelationSet
		if alt.Relations != nil {
			copyAlt = *alt.Relations
			checkScriptLists(t, v.Processed, &copyAlt)
		}
		if f := s.FieldStandaloneJavaScript(); f.Relations != nil {
			checkScriptLists(t, s.FieldSyntax().Summary.Processed, f.Relations)
		}
		s.Reset()
		j := int(cut) % (len(b) + 1)
		s.Push(b[:j])
		s.Push(b[j:])
		if *s.Finish() != v || *s.JavaScriptRelations() != x || *s.FieldJavaScriptRelations() != y {
			t.Fatal("chunk mismatch")
		}
		q := s.StandaloneJavaScript()
		if (q.Relations == nil) != (alt.Relations == nil) || q.From != alt.From || q.Status != alt.Status || q.Relations != nil && *q.Relations != copyAlt {
			t.Fatal("fork mismatch")
		}
	})
}

func TestScriptBounds(t *testing.T) {
	o := SyntaxOptions{Languages: SyntaxAll, JavaScriptRelations: true}
	s, _ := NewSyntaxState(o, nil)
	s.Push([]byte(strings.Repeat("f(x,y);", 120)))
	v := s.Finish()
	r := s.JavaScriptRelations()
	checkScriptLists(t, v.Processed, r)
	if r.Complete != 120 || r.Arguments != 240 || r.Retained != min(2*MaxJavaScriptInvocations, MaxJavaScriptArguments) || s.StandaloneJavaScript().Relations != nil {
		t.Fatal("truncated totals")
	}
	t.Logf("script observer %d, standalone %d", unsafe.Sizeof(scriptRelationState{}), unsafe.Sizeof(scriptBranch{}))
	if unsafe.Sizeof(scriptRelationState{})+unsafe.Sizeof(scriptBranch{}) > 13<<10 {
		t.Fatal("script observations exceed the per-track bound")
	}
	for _, o := range []SyntaxOptions{
		{Languages: SyntaxHTML, JavaScriptRelations: true},
		{Languages: SyntaxJavaScript},
	} {
		u, err := NewSyntaxState(o, nil)
		if err != nil || u.scriptBranch != nil || u.scriptRelations != nil {
			t.Fatal("disabled observer allocated")
		}
	}
	input := []byte("const name = '<title>'; render(pattern(/book/i), item)")
	if n := testing.AllocsPerRun(20, func() {
		s.Reset()
		s.Push(input)
		s.Finish()
		if s.StandaloneJavaScript().Relations == nil {
			t.Fatal("missing alternative")
		}
	}); n != 0 {
		t.Fatalf("reused script observer allocated %g", n)
	}
}

// The second delimiter may arrive in a later chunk. A comment must
// replay its opener once, while a scheme separator stays inactive.
func TestScriptPendingOpener(t *testing.T) {
	var events []SyntaxEvent
	s, err := NewSyntaxState(SyntaxOptions{
		Languages: SyntaxAll, JavaScriptRelations: true, MarkupRelations: true, Sequence: true,
	}, func(e SyntaxEvent) {
		events = append(events, e)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input    string
		comments int
	}{
		{"// page\nrender(item)", 1},
		{"/* draft */ view.render(row)", 1},
		{"https://example.test/page", 0},
		{"path / * display", 0},
		{"page &amp; list <p>item</p>", 0},
		{"for (item of rows) { view(item) }", 0},
	} {
		raw := []byte(tc.input)
		var summary SyntaxSummary
		var want []SyntaxEvent
		for i := 0; i <= len(raw); i++ {
			events = events[:0]
			s.Reset()
			s.Push(raw[:i])
			s.Push(raw[i:])
			got := *s.Finish()
			if i == 0 {
				summary = got
				want = slices.Clone(events)
				n := 0
				for _, e := range want {
					if e.Language == SyntaxJavaScript && e.Role == RoleComment {
						n++
					}
				}
				if n != tc.comments {
					t.Fatalf("%q: got %d comments, want %d", tc.input, n, tc.comments)
				}
			} else if got != summary || !slices.Equal(events, want) {
				t.Fatalf("%q: different summary or events at split %d", tc.input, i)
			}
		}
	}
}
