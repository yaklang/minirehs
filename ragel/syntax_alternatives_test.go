package ragel

import (
	"bytes"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"unsafe"
)

func alternateTestOptions() SyntaxOptions {
	return SyntaxOptions{Languages: SyntaxAll, InnerLanguages: SyntaxAll, Sequence: true, Footprint: true,
		SQLRelations: true, MarkupRelations: true, HTMLAttributes: true, ResourceRelations: true, JavaScriptRelations: true,
		FieldAlternatives: AllFieldEncodings, IncludeBase64: true}
}

func alternateTestReduce(r *TokenRegisters, t SyntaxToken) {
	r[0]++
	r[1] = r[1]*177 + uint64(t.Start())*113 + uint64(t.End()) + t.WordID()
}

func alternateReference(t testing.TB, b []byte, o SyntaxOptions, mode FieldEncoding) FieldView {
	t.Helper()
	o.Field, o.FieldAlternatives, o.FieldProfile = mode, 0, true
	s, err := NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(alternateTestReduce)
	s.Push(b)
	s.Finish()
	v, ok := s.FieldView(mode)
	if !ok || v.Profile != s.FieldProfile() || v.Mapping != s.FieldSyntax() {
		t.Fatal("missing single view")
	}
	if mode != FieldIdentity && (v.Summary != s.FieldSyntax().Summary || v.SQLRelations != s.FieldSQLRelations() || v.MarkupRelations != s.FieldMarkupRelations() || v.JavaScriptRelations != s.FieldJavaScriptRelations() || v.Sequence != s.FieldSequence() || v.Reduction != s.FieldReduction()) {
		t.Fatal("single view accessors disagree", mode)
	}
	return v
}

func verifyAlternate(t testing.TB, actual, expected FieldView) {
	t.Helper()
	if actual.Profile == nil || *actual.Profile != *expected.Profile {
		t.Fatal("profile", expected.Profile.Encoding)
	}
	mode := expected.Profile.Encoding
	if actual.Summary == nil || *actual.Summary != *expected.Summary {
		t.Fatal("syntax", mode)
	}
	if mode != FieldIdentity {
		a, b := actual.Mapping, expected.Mapping
		if a == nil || a.Summary != actual.Summary || a.Encoding != mode || a.ErrorAt != b.ErrorAt || a.Changes != b.Changes || a.Mapped != b.Mapped || a.MapLimited != b.MapLimited || a.count != b.count {
			t.Fatal("mapping", mode)
		}
		n := min(MaxSyntaxEdits, a.EditRuns())
		if !slices.Equal(a.edits[:n], b.edits[:n]) {
			t.Fatal("inline edits", mode)
		}
		for i, left := 0, a.EditRuns()-n; left > 0; i, left = i+1, left-MaxSyntaxEdits {
			x, y := a.extra[i], b.extra[i]
			n := min(left, MaxSyntaxEdits)
			if x.delta != y.delta || !slices.Equal(x.runs[:n], y.runs[:n]) {
				t.Fatal("mapping page", mode, i)
			}
		}
		actual.Mapping, expected.Mapping = nil, nil
	}
	if !reflect.DeepEqual(actual, expected) {
		x, y := reflect.ValueOf(actual), reflect.ValueOf(expected)
		for j := 0; j < x.NumField(); j++ {
			if !reflect.DeepEqual(x.Field(j).Interface(), y.Field(j).Interface()) {
				t.Fatal("observer", mode, x.Type().Field(j).Name)
			}
		}
		t.Fatal("view", mode)
	}
}

func TestAlternativeSyntax(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	var batch []*Scratch
	engines := []*Program{p, p.PureGoView()}
	for _, eng := range engines {
		sc, err := eng.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		batch = append(batch, sc)
	}
	for idx, text := range []string{
		"", "AA", "sameWord%41+space%2B", "parent%2520and%2520child", "AB%4", "AAAAAAB", "YUxwaGE%3D",
		`doc\uD83D\uDC26tail\nmore`, "p&#x2764;&#65;&amp;lt;&lt;strong&gt;", "é漢字+\xff%20",
		`<i title="width%20cm">label &amp; <b>go</b></i>`,
		`const marker='<span>'; info%28/home%2Bday/, tag%29;`, `{"field":"draw(12%29","v":"A%2BB"}`,
		`SELECT item FROM stock WHERE price %3E= 8 AND count%20%3E 2`,
		strings.Repeat("abc+", 240) + "note%28t%29" + strings.Repeat("&#65;", 680),
		strings.Repeat("a%20z%20mid%20tail", 140),
		strings.Repeat("sel", 125) + "%65ct%20item+FROM+catalog",
		`<p style="fill:url('/do%63/icon')"><a href="https%3A//a.test/a">test</a></p>`,
	} {
		raw := []byte(text)
		o := alternateTestOptions()
		o.Field = FieldEncoding(idx % 7)
		o.FieldGrams = idx%3 != 0
		if idx%4 == 2 {
			o.MaxTokens = 5
		}
		if idx%5 == 1 {
			o.MaxBytes = 9
		}
		if idx == 14 {
			o.MaxBytes = 1042
		}
		var expected [7]FieldView
		for j := range expected {
			expected[j] = alternateReference(t, raw, o, FieldEncoding(j))
		}
		var visits int
		s, err := NewSyntaxState(o, func(SyntaxEvent) { visits++ })
		if err != nil {
			t.Fatal(err)
		}
		s.SetTokenReducer(alternateTestReduce)
		for split := 0; split <= len(raw); split += max(1, len(raw)/16) {
			visits = 0
			s.Reset()
			s.Push(raw[:split])
			if _, ok := s.FieldView(FieldPercent); ok {
				t.Fatal("unfinished")
			}
			s.Push(raw[split:])
			v := s.Finish()
			s.Finish()
			if int(v.Events) != visits {
				t.Fatal("callback replay", idx)
			}
			for j, w := range expected {
				got, ok := s.FieldView(FieldEncoding(j))
				if !ok {
					t.Fatal(idx, split, j)
				}
				verifyAlternate(t, got, w)
			}
		}
		for i, sc := range batch {
			if err := sc.SetSyntaxReducer(o, alternateTestReduce); err != nil {
				t.Fatal(err)
			}
			if _, ok := sc.FieldView(FieldForm); ok {
				t.Fatal("stale observation")
			}
			opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}
			if _, err := engines[i].ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			for j, w := range expected {
				got, ok := sc.FieldView(FieldEncoding(j))
				if !ok {
					t.Fatal("missing field", i, idx, j)
				}
				verifyAlternate(t, got, w)
			}
			if err := sc.SetSyntax(SyntaxOptions{}); err != nil {
				t.Fatal(err)
			}
			if _, ok := sc.FieldView(FieldPercent); ok {
				t.Fatal("disabled")
			}
		}
	}
}

func TestAlternativeBoundaries(t *testing.T) {
	// A duplicate request still collects the original profile and uses
	// the normal declared decoder exactly once.
	q, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Field: FieldForm, FieldAlternatives: 1 << FieldForm}, nil)
	if err != nil {
		t.Fatal(err)
	}
	q.Push([]byte("n+v"))
	q.Finish()
	raw, ok := q.FieldView(FieldIdentity)
	if !ok || q.alternatives.lanes[FieldForm] != nil {
		t.Fatal("duplicate")
	}
	verifyProfile(t, raw.Profile, FieldIdentity, "n+v", true)
	verifyProfile(t, q.FieldProfile(), FieldForm, "n v", true)
	for _, mask := range []FieldSet{1, 128, 255} {
		if _, e := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, FieldAlternatives: mask}, nil); e == nil {
			t.Fatal("bad mask", mask)
		}
	}
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL, FieldAlternatives: 1<<FieldForm | 1<<FieldPercent}, nil)
	s.Push([]byte("name"))
	s.Finish()
	if x, ok := s.FieldView(FieldJSONString); ok || x != (FieldView{}) {
		t.Fatal("unrequested view")
	}
	for _, k := range []FieldEncoding{FieldForm, FieldPercent} {
		v, ok := s.FieldView(k)
		if !ok || v.Summary != &s.out || s.alternatives.lanes[k].parser != nil {
			t.Fatal("unnecessary fork", k)
		}
	}
	s.Reset()
	s.Push([]byte("name+title%2Bmore"))
	s.Finish()
	a, _ := s.FieldView(FieldForm)
	b, _ := s.FieldView(FieldPercent)
	verifyProfile(t, a.Profile, FieldForm, "name title+more", true)
	verifyProfile(t, b.Profile, FieldPercent, "name+title+more", true)
	if a.Summary == b.Summary || a.Mapping.Changes != 2 || b.Mapping.Changes != 1 {
		t.Fatal("crossed decoders")
	}
	s.Reset()
	s.Push([]byte("same"))
	s.Finish()
	v, _ := s.FieldView(FieldForm)
	if v.Summary != &s.out || v.Mapping.Changes != 0 || v.Profile.Bytes != 4 {
		t.Fatal("reused branch")
	}
}

func TestAlternativeRegionPlan(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, eng := range []*Program{p, p.PureGoView()} {
		rg, err := eng.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer rg.Close()
		inputs := [][]byte{[]byte("alpha%20beta"), []byte("A%2"), []byte("book+1"), []byte(`date\u0020stamp`), bytes.Repeat([]byte("a%2Bbc+def%25"), 90), []byte("plain")}
		plan := func(i int) (SyntaxOptions, TokenReducer) {
			o := alternateTestOptions()
			o.Field = FieldEncoding(i % 7)
			o.IncludeBase64 = false
			if i%3 == 0 {
				o.FieldAlternatives = 1<<FieldForm | 1<<FieldPercent
			}
			if i%4 == 0 {
				o.FieldAlternatives = 0
				o.FieldProfile = true
			}
			return o, alternateTestReduce
		}
		if err = rg.SetTokenPlan(plan); err != nil {
			t.Fatal(err)
		}
		seen := 0
		visit := func(i int, b []byte, sc *Scratch) {
			seen++
			o, _ := plan(i)
			for j := FieldIdentity; j <= FieldHTMLReferences; j++ {
				v, ok := sc.FieldView(j)
				if ok != (j == FieldIdentity || o.Field == j || o.FieldAlternatives&(1<<j) != 0) {
					t.Fatal(i, j, ok)
				}
				if !ok || j == FieldIdentity && o.FieldAlternatives == 0 && o.Field != FieldIdentity {
					continue
				}
				verifyAlternate(t, v, alternateReference(t, b, o, j))
			}
		}
		opts := StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}
		if err = rg.Begin(0, opts, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		for i := range 80 {
			if ok, e := rg.Push(i, inputs[i%len(inputs)]); e != nil || !ok {
				t.Fatal(i, e)
			}
		}
		if _, err = rg.Finish(); err != nil || seen != 80 {
			t.Fatal(seen, err)
		}
	}
}

func TestAlternativeDispatch(t *testing.T) {
	const (
		pct   = 1 << FieldPercent
		form  = 1 << FieldForm
		json  = 1 << FieldJSONString
		b64   = 1 << FieldPercentBase64
		twice = 1 << FieldDoublePercent
		html  = 1 << FieldHTMLReferences
	)
	for i, got := range fieldTriggers {
		want := FieldSet(b64)
		switch byte(i) {
		case '%':
			want |= pct | form | twice
		case '+':
			want |= form
		case '&':
			want |= html
		case '"', '\\':
			want |= json
		default:
			if i < 32 {
				want |= json
			}
		}
		if got != want {
			t.Fatalf("byte %02x starts %07b, want %07b", i, got, want)
		}
	}
	o := alternateTestOptions()
	o.FieldGrams = true
	s, err := NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(alternateTestReduce)
	check := func(active, failed FieldSet) {
		t.Helper()
		a := s.alternatives
		if a.enabledMask != AllFieldEncodings || a.activeMask != active ||
			a.failedMask != failed || a.pendingMask != AllFieldEncodings&^(active|failed) {
			t.Fatalf("pending=%07b active=%07b failed=%07b", a.pendingMask, a.activeMask, a.failedMask)
		}
	}
	for round := 0; round < 2; round++ {
		s.Reset()
		check(0, 0)
		s.Push([]byte("abc"))
		check(b64, 0)
		s.Push([]byte("!"))
		check(0, b64)
		s.Push([]byte("+"))
		check(form, b64)
		s.Push([]byte("%"))
		check(pct|form|twice, b64)
		s.Push([]byte("z"))
		check(0, b64|pct|form|twice)
		s.Push([]byte("\"&amp;"))
		check(html, b64|pct|form|twice|json)
		s.Push([]byte("%20more+text"))
		check(html, b64|pct|form|twice|json)
		s.Finish()
		for k := FieldIdentity; k <= FieldHTMLReferences; k++ {
			got, ok := s.FieldView(k)
			if !ok {
				t.Fatal("missing view", k)
			}
			verifyAlternate(t, got, alternateReference(t, []byte("abc!+%z\"&amp;%20more+text"), o, k))
		}
	}
}

func TestSharedPercentPrefix(t *testing.T) {
	t.Run("alternative", func(t *testing.T) { checkSharedPercent(t, FieldIdentity) })
	t.Run("declared", func(t *testing.T) { checkSharedPercent(t, FieldPercent) })
}

func checkSharedPercent(t *testing.T, declared FieldEncoding) {
	t.Helper()
	const form, double = 1 << FieldForm, 1 << FieldDoublePercent
	o := alternateTestOptions()
	o.Field = declared
	o.FieldGrams = true
	s, err := NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		input  string
		shared FieldSet
	}{
		{"part%20word%2Bend", form | double},
		{"part%20word+end", double},
		{"part%20word%2520end", form},
		{"part%20word%2520+end", 0},
		{"part+word%20end", double},
		{"abc%2+", form | double},
		{"abc%25", form},
		{"abc%2F%B", form | double},
		{"abc%20%25%34%31%20+", 0},
		{"a%2b%za%25+", form | double},
		{strings.Repeat("a%20z%20mid%20tail", 120) + "%2520+", 0},
		{"a%20b", form | double},
		{"%25%32%30", form},
		{"\t%2B+", double},
		{"%2X+%25", form | double},
		{"unchanged", 0},
		{"", 0},
	} {
		data := []byte(test.input)
		for split := 0; split <= len(data); split += max(1, len(data)/12) {
			s.Reset()
			s.Push(data[:split])
			s.Push(data[split:])
			s.Finish()
			if s.alternatives.sharedPercent != test.shared {
				t.Fatalf("split %d got %b, want %b", split, s.alternatives.sharedPercent, test.shared)
			}
			var seen = make(map[*FieldGrams]bool)
			for _, mode := range []FieldEncoding{FieldPercent, FieldForm, FieldDoublePercent} {
				v, ok := s.FieldView(mode)
				if !ok || v.Grams == nil || seen[v.Grams] {
					t.Fatal("lost lane or shared mutable output", mode)
				}
				seen[v.Grams] = true
				want := alternateReference(t, data, o, mode)
				want.Reduction = nil
				verifyAlternate(t, v, want)
			}
		}
	}
}

func TestDeclaredPrefixReuse(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	for _, declared := range []FieldEncoding{FieldPercent, FieldJSONString, FieldForm, FieldPercentBase64} {
		o := alternateTestOptions()
		o.Field = declared
		// Percent may be the declared decoder without an alternative lane.
		o.FieldAlternatives = 1<<FieldForm | 1<<FieldDoublePercent
		o.MaxBytes = 17
		for i, input := range []string{
			"prefix%20one%2521+", "prefix", "ab%2+", "a+word%20more", "YWJj",
			`key\u00e9`, "edit%2Btext", "%25+", "0123456789abcdef%20", "",
		} {
			o.FieldGrams = i%3 != 0
			if err := sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			buf := []byte(input)
			if _, err := p.ScanStream(buf, 0, StreamOptions{SkipLegacyMaterialize: true}, sc); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []FieldEncoding{FieldIdentity, declared, FieldForm, FieldDoublePercent} {
				got, ok := sc.FieldView(mode)
				if !ok || mode == declared && got.Profile != sc.FieldProfile() {
					t.Fatalf("missing view %d for declared mode %d", mode, declared)
				}
				want := alternateReference(t, buf, o, mode)
				want.Reduction = nil
				verifyAlternate(t, got, want)
			}
		}
	}
}

func TestReusedAlternativeRelations(t *testing.T) {
	o := alternateTestOptions()
	o.Field, o.FieldGrams = FieldPercent, true
	s, err := NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A mid-token split reuses the same observers as a previous parse
	// that may have left a stack, an edit log, or a failed decoder.
	for _, input := range []string{
		`f(a,%20g(b,%2520c))`, `x%20`, `<div><a>title+one</a></div>`,
		`<p>unfinished`, `%2b`, `SELECT a FROM t WHERE x%20=%201`,
		`/a[b]/i`, `)`, `short%2`, ``, `a%20b%2520c+d`, `unbroken`,
	} {
		b := []byte(input)
		s.Reset()
		for i := range b {
			s.Push(b[i : i+1])
		}
		s.Finish()
		for mode := FieldIdentity; mode <= FieldHTMLReferences; mode++ {
			got, ok := s.FieldView(mode)
			if !ok {
				t.Fatalf("missing view %d for %q", mode, input)
			}
			want := alternateReference(t, b, o, mode)
			want.Reduction = nil
			verifyAlternate(t, got, want)
		}
	}
}

func TestUnsampledRelationReset(t *testing.T) {
	sql := sqlRelationState{out: SQLRelations{OmittedComparisons: 1}}
	sql.reset()
	if sql.out != (SQLRelations{}) {
		t.Fatal("omission leaked to the next observation")
	}
	for _, previous := range []JavaScriptRelationSet{{Recovered: 1}, {Patterns: 1}} {
		r := scriptRelationState{out: previous, pending: 1, attribute: true}
		r.reset()
		if r.out != (JavaScriptRelationSet{}) || r.pending != 0 || r.attribute {
			t.Fatal("script state leaked to the next observation")
		}
	}
}

func TestRawSyntaxPreservesFieldViews(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	o := alternateTestOptions()
	o.FieldGrams, o.IncludeBase64 = true, false
	if (*Scratch)(nil).SetRawSyntax(o) == nil {
		t.Fatal("nil scratch")
	}
	opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}
	for _, engine := range []*Program{p, p.PureGoView()} {
		full, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer full.Close()
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, bad := range []SyntaxOptions{
			{Languages: SyntaxSQL, Field: FieldPercent},
			{Languages: SyntaxAll, IncludeBase64: true},
			{Languages: SyntaxAll, FieldAlternatives: 1},
		} {
			if sc.SetRawSyntax(bad) == nil {
				t.Fatal("invalid plan accepted")
			}
		}
		for _, text := range []string{"red%2520green+blue", "cHJvZHVjdA==", "literal words", "half%2", "a\\u0020b&amp;c", strings.Repeat("a+%20", 300)} {
			raw := []byte(text)
			if err := full.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if err := sc.SetRawSyntax(o); err != nil {
				t.Fatal(err)
			}
			ctx, err := engine.ScanStream(raw, 0, opts, full)
			if err != nil {
				t.Fatal(err)
			}
			got, err := engine.ScanStream(raw, 0, opts, sc)
			if err != nil || got != ctx || !reflect.DeepEqual(full.Stats, sc.Stats) {
				t.Fatal("lexical observation changed", err)
			}
			if sc.TrackSyntax(TrackRaw) == nil || sc.TrackSyntax(TrackDecoded) != nil || sc.TrackSyntax(TrackBase64) != nil {
				t.Fatal("unexpected tracks")
			}
			for i := FieldIdentity; i <= FieldHTMLReferences; i++ {
				a, ok := sc.FieldView(i)
				b, present := full.FieldView(i)
				if !ok || !present {
					t.Fatal(i)
				}
				verifyAlternate(t, a, b)
			}
			if err := sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if _, err := engine.ScanStream(raw, 0, opts, sc); err != nil || !reflect.DeepEqual(sc.TrackSyntax(TrackDecoded), full.TrackSyntax(TrackDecoded)) {
				t.Fatal("decoded track not restored", err)
			}
			if err := sc.SetRawSyntax(SyntaxOptions{}); err != nil || sc.TrackSyntax(TrackRaw) != nil {
				t.Fatal("stale grammar")
			}
		}
	}
}

func TestAlternativeReused(t *testing.T) {
	s, _ := NewSyntaxState(alternateTestOptions(), nil)
	b := []byte(`function save(x) { render("tag", 'page%20title+note&amp;info'); }`)
	f := func() { s.Reset(); s.Push(b); s.Finish() }
	f()
	if n := testing.AllocsPerRun(50, f); n != 0 {
		t.Fatal(n)
	}
	t.Log("set, branch and parser bytes excluding optional observers", unsafe.Sizeof(fieldAlternatives{}), unsafe.Sizeof(fieldAlternative{}), unsafe.Sizeof(SyntaxState{}))
}

func FuzzAlternativeViews(f *testing.F) {
	for _, b := range []string{"one+two%2Bthree", "a%2520b", "# &amp;&#x30;", `\uD83D\uDC26`, "aGVsbG8%3D", "one%4", "/* a */%28'abc'%29"} {
		f.Add([]byte(b), uint8(3), uint8(10), uint16(100))
	}
	p := syntaxProgram(f)
	defer p.Close()
	f.Fuzz(func(t *testing.T, b []byte, k, n uint8, l uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		o := alternateTestOptions()
		o.Field = FieldEncoding(k % 7)
		o.FieldGrams = k&1 != 0
		o.MaxBytes = int(l % 4097)
		o.MaxTokens = int(n)
		s, _ := NewSyntaxState(o, nil)
		s.SetTokenReducer(alternateTestReduce)
		mid := min(len(b), int(k))
		s.Push(b[:mid])
		s.Push(b[mid:])
		s.Finish()
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		if err = sc.SetSyntaxReducer(o, alternateTestReduce); err != nil {
			t.Fatal(err)
		}
		if _, err = p.ScanStream(b, 0, StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, SkipLegacyMaterialize: true}, sc); err != nil {
			t.Fatal(err)
		}
		for j := FieldIdentity; j <= FieldHTMLReferences; j++ {
			v, ok := s.FieldView(j)
			w, present := sc.FieldView(j)
			if !ok || !present {
				t.Fatal("missing", j)
			}
			verifyAlternate(t, v, w)
		}
		mode := FieldEncoding(n % 7)
		v, _ := s.FieldView(mode)
		verifyAlternate(t, v, alternateReference(t, b, o, mode))
		// Reducers keep independent dispatch. Verify that sharing the
		// common prefix without a reducer produces the same observations.
		s.SetTokenReducer(nil)
		s.Push(b[:mid])
		s.Push(b[mid:])
		s.Finish()
		for _, lane := range []FieldEncoding{FieldPercent, FieldForm, FieldDoublePercent} {
			want, _ := sc.FieldView(lane)
			want.Reduction = nil
			got, _ := s.FieldView(lane)
			verifyAlternate(t, got, want)
		}
	})
}

// Exercise both a batch handoff and subsequent scalar resumptions. "AS"
// forces a Go action, including immediately after an event queue flush.
func TestCommittedSyntaxRanges(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	ref := p.PureGoView()
	var inputs [8][]byte
	var batch [8]*Scratch
	var roles [256]uint8
	opts := StreamOptions{CollectMorphology: true, RoleLUT: &roles, EnableSyntaxWindow: true,
		EnableSketch12: true, EnableInlineDecode: true, EnableBase64Peek: true}
	limits := [...]int{124, 125, 126, 250, 251, 1024, 1039, 4096}
	for i, n := range limits {
		inputs[i] = []byte(strings.Repeat("x", n-2) + "AS%20x+" + strings.Repeat("a,b:(x)%20AS&#x2345;", 128))
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		batch[i] = sc
	}
	want, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer want.Close()
	for _, alt := range []bool{true, false, true} {
		var plans [8]SyntaxOptions
		for i, n := range limits {
			o := alternateTestOptions()
			o.MaxBytes, o.FieldGrams, o.Field = n, true, FieldEncoding(i%7)
			if alt {
				o.SuffixStart = min(n-1, 125)
			} else {
				o.FieldAlternatives = 0
			}
			plans[i] = o
			if err := batch[i].SetSyntax(o); err != nil {
				t.Fatal(err)
			}
		}
		if err := p.ScanStreamBatch(inputs[:], 0, opts, batch[:]); err != nil {
			t.Fatal(err)
		}
		for i, sc := range batch {
			if err := want.SetSyntax(plans[i]); err != nil {
				t.Fatal(err)
			}
			if _, err := ref.ScanStream(inputs[i], 0, opts, want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(sc.Stats, want.Stats) || !bytes.Equal(sc.NormBytes(), want.NormBytes()) ||
				!reflect.DeepEqual(sc.TrackSyntax(TrackDecoded), want.TrackSyntax(TrackDecoded)) ||
				sc.TrackSlot(TrackRaw, 0) != want.TrackSlot(TrackRaw, 0) {
				t.Fatalf("scan changed in lane %d, alternatives=%t", i, alt)
			}
			for mode := FieldIdentity; mode <= FieldHTMLReferences; mode++ {
				if !alt && mode != plans[i].Field {
					continue
				}
				x, ok := sc.FieldView(mode)
				y, valid := want.FieldView(mode)
				if !ok || !valid {
					t.Fatal("missing view", i, mode)
				}
				verifyAlternate(t, x, y)
				if alt {
					x, start, ok := sc.SuffixView(mode)
					y, offset, valid := want.SuffixView(mode)
					if !ok || !valid || start != offset {
						t.Fatal("missing suffix", i, mode)
					}
					verifyAlternate(t, x, y)
				}
			}
		}
	}
}

func BenchmarkAlternativeBatch(b *testing.B) {
	p := syntaxProgram(b)
	defer p.Close()
	var batch [8]*Scratch
	var inputs [8][]byte
	for i := range batch {
		sc, err := p.NewScratch()
		if err != nil {
			b.Fatal(err)
		}
		defer sc.Close()
		if err := sc.SetSyntax(SyntaxOptions{Languages: SyntaxAll, FieldAlternatives: AllFieldEncodings, FieldGrams: true}); err != nil {
			b.Fatal(err)
		}
		batch[i] = sc
		inputs[i] = bytes.Repeat([]byte("blue sky and sun"), 64)
	}
	opts := StreamOptions{EnableSketch12: true, EnableInlineDecode: true, CollectMorphology: true}
	run := func() {
		if err := p.ScanStreamBatch(inputs[:], 0, opts, batch[:]); err != nil {
			b.Fatal(err)
		}
	}
	run()
	b.SetBytes(int64(len(inputs) * len(inputs[0])))
	b.ReportAllocs()
	b.ResetTimer()
	before := runtime.NumCgoCall()
	for i := 0; i < b.N; i++ {
		run()
	}
	b.StopTimer()
	b.ReportMetric(float64(runtime.NumCgoCall()-before)/float64(b.N), "cgo/batch")
}

func TestFieldGramSnapshotOwnership(t *testing.T) {
	o := alternateTestOptions()
	o.FieldGrams = true
	s, err := NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"unchanged", "a%20b", "a%2520b+tail", "unchanged"} {
		s.Reset()
		s.Push([]byte(data))
		s.Finish()
		// Write before requesting the sibling. A delayed copy from the
		// already published gram buffer would silently copy the mutation.
		first, second := FieldIdentity, FieldForm
		if data == "a%20b" {
			first = FieldPercent
		}
		a, ok := s.FieldView(first)
		if !ok || a.Grams == nil {
			t.Fatal("missing first view")
		}
		*a.Grams = FieldGrams{}
		v, ok := s.FieldView(second)
		if !ok || v.Grams == nil || *v.Grams == (FieldGrams{}) {
			t.Fatal("modified sibling", data)
		}
		want := alternateReference(t, []byte(data), o, second)
		if *v.Grams != *want.Grams {
			t.Fatal("stale or shared grams", data)
		}
	}
}

func TestFieldGramsPublishedOnDemand(t *testing.T) {
	for _, declared := range []FieldEncoding{FieldIdentity, FieldForm, FieldPercent, FieldJSONString} {
		o := alternateTestOptions()
		o.Field, o.FieldGrams = declared, true
		s, err := NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Push([]byte("unmodified"))
		s.Finish()
		// An unchanged non-declared lane has not allocated a separate
		// bank yet. Merely finishing the scan must not publish it.
		if s.alternatives.lanes[FieldHTMLReferences].profile.grams != nil {
			t.Fatal("premature gram allocation")
		}
		for _, text := range []string{"unmodified", "a%20b", "a%2", "%2520+b", "again"} {
			var expected [FieldHTMLReferences + 1]FieldGrams
			for i := range expected {
				expected[i] = *alternateReference(t, []byte(text), o, FieldEncoding(i)).Grams
			}
			for shift := range expected {
				s.Reset()
				s.Push([]byte(text))
				s.Finish()
				check := func(mode FieldEncoding) {
					v, ok := s.FieldView(mode)
					if !ok || v.Grams == nil || *v.Grams != expected[mode] {
						t.Errorf("declared %d input %q mode %d lost its original grams", declared, text, mode)
						return
					}
					v.Grams[0] ^= uint64(1) << mode
					w, _ := s.FieldView(mode)
					if w.Grams != v.Grams || w.Grams[0] != expected[mode][0]^(uint64(1)<<mode) {
						t.Errorf("mode %d changed buffer", mode)
					}
				}
				check(FieldEncoding(shift))
				var readers sync.WaitGroup
				for i := range expected {
					if i != shift {
						readers.Add(1)
						go func() {
							defer readers.Done()
							check(FieldEncoding(i))
						}()
					}
				}
				readers.Wait()
			}
		}
	}
}

// The internal lexer can use a longer burst than the externally observable
// reducer. Compare their complete observations across several drain points.
func TestInternalSyntaxBatchParity(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	wide, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer wide.Close()
	callback, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer callback.Close()
	opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true, EnableSketch12: true, MaxDecodeBytes: 16384}
	o := alternateTestOptions()
	o.FieldAlternatives = 0
	o.FieldProfile, o.FieldGrams = true, true
	o.MaxBytes, o.MaxTokens, o.MaxFieldEdits = 16384, 16384, MaxFieldEditRuns
	for _, tc := range []struct {
		field FieldEncoding
		raw   []byte
	}{
		{FieldIdentity, bytes.Repeat([]byte("a.x + 3; "), 600)},
		{FieldPercent, percentRuns(513)},
		{FieldForm, bytes.Repeat([]byte("blue+sky%20a%41"), 200)},
		{FieldJSONString, bytes.Repeat([]byte("blue\\uD83D\\uDC26!\\n"), 180)},
		{FieldHTMLReferences, bytes.Repeat([]byte("sky&amp;moon&#65;"), 140)},
		{FieldPercentBase64, bytes.Repeat([]byte("Ymx1ZXNkYXlz"), 300)},
		{FieldDoublePercent, bytes.Repeat([]byte("%2541 sky%2521"), 250)},
	} {
		o.Field = tc.field
		for _, n := range []int{len(tc.raw), 509, 510, 511, 512, 513, 124, 125, 126, 1} {
			raw := tc.raw[:n:n]
			if err = wide.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if err = callback.SetSyntaxReducer(o, alternateTestReduce); err != nil {
				t.Fatal(err)
			}
			for _, sc := range []*Scratch{wide, callback} {
				if _, err = p.ScanStream(raw, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
			}
			a, ok := wide.FieldView(tc.field)
			b, ref := callback.FieldView(tc.field)
			if !ok || !ref || wide.Stats != callback.Stats {
				t.Fatalf("field=%d n=%d summary mismatch", tc.field, n)
			}
			b.Reduction = nil
			verifyAlternate(t, a, b)
			for k := TrackRaw; k <= TrackBase64; k++ {
				if !reflect.DeepEqual(wide.TrackSyntax(k), callback.TrackSyntax(k)) || !reflect.DeepEqual(wide.TrackSequence(k), callback.TrackSequence(k)) {
					t.Fatalf("field=%d n=%d track=%d mismatch", tc.field, n, k)
				}
			}
		}
	}
}
