package ragel

import "testing"

func TestSpanValuesAreLocal(t *testing.T) {
	terms := languageWords(t)
	token, err := CompileASCIIClassifier([]string{"start", "node"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	q := &SpanValues{Classes: token, Max: 2, Views: 3, Widths: [64]uint8{4: 6}, RuneClasses: []HostRuneRange{{Lo: 0xff10, Hi: 0xff19, Bit: 0}}}
	q.Split[1] = 1 << 0
	q.SplitOnce[1] = 1 << 28
	q.Before[1] = 1 << ('x' & 63)
	span := &LanguageSpan{After: 1 << 4, Values: q}
	span.Stops[0] = 1<<' ' | 1<<'/'
	p, err := CompileLanguages(LanguageSpec{Terms: terms, Span: span, Views: []LanguageView{{Percent: CompilePercentPlan(PercentOptions{AllowMalformed: true})}}})
	if err != nil {
		t.Fatal(err)
	}
	r := &languageCursor{}
	st := flowActionReader{plan: &FlowActionPlan{languages: p}}
	st.lang[0] = r
	a := FlowActions{state: &st}
	run := func(text string) {
		r.reset(p)
		for i := 0; i < len(text); i++ {
			r.push(text[i])
		}
		if _, _, ok := a.SpanValue(0, 0, 0); ok {
			t.Fatal("committed before EOF")
		}
		r.finish()
	}
	run("xstart:node start:node/12 start:1.2.3.4:0009")
	v, n, ok := a.SpanValue(0, 0, 0)
	if n != 2 || !ok || v.Start != 18 || v.End != 22 || v.Parts[0].Classes != 2 {
		t.Fatal(v, n, ok)
	}
	w, _, _ := a.SpanValue(0, 0, 1)
	ip, valid := w.Parts[0].Number.Packed()
	if !valid || ip != 0x01020304 || w.Parts[0].Port != 9 || !w.Parts[0].LeadingZeroPort {
		t.Fatal(w)
	}
	run("start:node%40start")
	v, _, _ = a.SpanValue(0, 0, 0)
	w, _, _ = a.SpanValue(0, 1, 0)
	if v.Count != 1 || v.Parts[0].Classes != 0 || w.Count != 2 || w.Parts[0].Classes != 2 || w.Parts[1].Classes != 1 || v.End != w.End+2 {
		t.Fatal(v, w)
	}
	run("start:node\\n\\1@old@２")
	v, _, _ = a.SpanValue(0, 0, 0)
	if v.Count != 3 || v.Parts[2].Runes != 1 || v.Parts[1].Status != Invalid {
		t.Fatal(v)
	}
	run("start:2 start:3 start:4")
	if row, count, _ := a.SpanValue(0, 0, 1); count != 2 || row.Status != Truncated {
		t.Fatal(row, count)
	}
	run("node")
	if _, n, ok := a.SpanValue(0, 0, 0); n != 0 || !ok {
		t.Fatal("reused a previous field")
	}
	if n := testing.AllocsPerRun(100, func() { run("start:node%40start") }); n != 0 {
		t.Fatalf("allocs %f", n)
	}
}

func TestAfterTermScope(t *testing.T) {
	m, e := CompileASCIIClassifier([]string{"[0-9]+!", "a"}, 32)
	if e != nil {
		t.Fatal(e)
	}
	spec := LanguageSpec{Terms: languageWords(t), After: []AfterTerm{{Trigger: 1 << 4, Form: m, Offset: 2, First: true, Limit: 10}}}
	p, e := CompileLanguages(spec)
	if e != nil {
		t.Fatal(e)
	}
	var r languageCursor
	for src, expected := range map[string]uint64{"start:123!": 4, "start:1234!": 0, "start:0start:a": 0, "start:a": 8, "astart": 0} {
		r.reset(p)
		for i := 0; i < len(src); i++ {
			r.push(src[i])
		}
		r.finish()
		x, ok := r.facts(0, len(src))
		if !ok || x.After != expected {
			t.Errorf("%q after=%d", src, x.After)
		}
	}
	spec.After[0].Offset = 63
	if _, err := CompileLanguages(spec); err == nil {
		t.Fatal("accepted lost outputs")
	}
}

func TestRadixSeriesSeparateSubscriptions(t *testing.T) {
	words := languageWords(t)
	form, err := CompileASCIIClassifier([]string{"abc"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	spec := RadixSeries{Lead: "YW", Min: 4, Max: 12, Separator: '.', Classes: words, Forms: form, BodyClasses: words, BodyIf: 1, BodyMax: 6}
	spec.Boundaries[0] = 1 << ' '
	p, err := compileRadixSeries(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		data      string
		body      uint64
		status    GrammarStatus
		tail, bad bool
	}{
		{"YWJj.Y2Q.", 2, 0, false, false},
		{"YWJj.Y2Q.x ", 2, 0, true, false},
		{"YWJj.Y2Q.x!", 2, 0, true, true},
		{"YWJj.Y2Q@.", 2, Invalid, false, false},
		{"YWJj.Y2QYWJj.", 2, Truncated, false, false},
		{"YWJk.Y2Q.", 0, 0, false, false},
	} {
		var q radixSeriesState
		var x RadixSeriesFacts
		for j := 0; j < len(tc.data); j++ {
			q.put(p, &x, tc.data[j], j)
		}
		if !x.Valid || x.Terms[0] != 1 || x.BodyTerms[0] != tc.body || x.BodyStatus != tc.status || x.Tail != tc.tail || x.InvalidTail != tc.bad {
			t.Errorf("%q: %+v", tc.data, x)
		}
	}
}

func TestSpanComponentEscapesDoNotCreateBoundaries(t *testing.T) {
	c, e := CompileASCIIClassifier([]string{"node", "a@b"}, 32)
	if e != nil {
		t.Fatal(e)
	}
	q := &SpanValues{Classes: c, Max: 2, Views: 1, Widths: [64]uint8{4: 6}, PercentLayers: 2, PercentLimit: 12, Padding: BuildByteSetMask(" "), Split: BuildByteSetMask("@")}
	d := LanguageSpec{Terms: languageWords(t), Span: &LanguageSpan{After: 1 << 4, Values: q, Stops: BuildByteSetMask(" ")}}
	p, e := CompileLanguages(d)
	if e != nil {
		t.Fatal(e)
	}
	q.PercentLayers = 49
	if _, e = CompileLanguages(d); e == nil {
		t.Fatal("accepted unbounded expansion")
	}
	var r languageCursor
	st := flowActionReader{plan: &FlowActionPlan{languages: p}}
	st.lang[0] = &r
	a := FlowActions{state: &st}
	for _, tc := range []struct {
		part   string
		bits   uint64
		layers uint8
		status GrammarStatus
	}{
		{"node", 1, 0, 0}, {"n%6fde", 1, 1, 0}, {"n%256fde", 1, 2, 0}, {"n%25%36%66de", 1, 2, 0},
		{"a%40b", 2, 1, 0}, {"n%25256fde", 0, 2, Overflow}, {"%20node%20", 1, 1, 0}, {"n%20ode", 0, 1, Invalid}, {"node%20bad", 0, 1, Invalid}, {"n%6", 0, 1, Partial},
		{"n%2x", 0, 1, Invalid}, {"n%6fdeeeeeeee", 0, 1, Overflow},
	} {
		text := "start:" + tc.part + "@node "
		r.reset(p)
		for i := range text {
			r.push(text[i])
		}
		r.finish()
		v, n, ok := a.SpanValue(0, 0, 0)
		f := v.Parts[0]
		if !ok || n != 1 || v.Count != 2 || f.SourceWidth != len(tc.part) || f.Classes != tc.bits || f.Layers != tc.layers || f.Status != tc.status || v.Parts[1].Classes != 1 || v.Parts[1].Percent {
			t.Errorf("%q count=%d classes=%x width=%d layers=%d status=%d", tc.part, v.Count, f.Classes, f.SourceWidth, f.Layers, f.Status)
		}
	}
}
