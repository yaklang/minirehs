package ragel

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"unsafe"
)

func checkInnerBounds(t testing.TB, p *SyntaxSummary, x *InnerSummary) {
	t.Helper()
	if x == nil || p == nil || x.Retained > MaxInnerEvidence || uint16(x.Retained) > x.Matched || x.Matched+x.Partial > x.Regions ||
		x.Bytes > p.Processed || x.Unsupported > x.Partial || x.Tokens > uint32(p.Tokens) || x.Languages&x.Alternatives != 0 ||
		(x.Carriers == 0) != (x.Matched == 0) {
		t.Fatalf("invalid child counts %+v", x)
	}
	var end uint32
	for _, a := range x.Evidence[:x.Retained] {
		if a.From >= a.To || a.From < end || a.To > p.Processed || a.Kind < InnerJSONString || a.Kind > InnerXMLAttribute ||
			x.Carriers&(1<<a.Kind) == 0 || a.Languages == 0 || a.Languages&^x.Languages != 0 || a.Tokens == 0 {
			t.Fatalf("invalid inner span %+v at %d", a, p.Processed)
		}
		end = a.To
	}
	end = 0
	if x.Attributes.Count > x.Regions {
		t.Fatal("more attribute ranges than child scopes")
	}
	for _, a := range x.Attributes.Spans[:min(x.Attributes.Count, MaxInnerEvidence)] {
		if a.TagFrom >= a.NameFrom || a.NameFrom < end || a.NameFrom >= a.NameTo ||
			a.NameTo >= a.From || a.From > a.To || a.To >= p.Processed || a.Depth == 0 || a.Depth > MaxSyntaxDepth+1 {
			t.Fatalf("invalid XML attribute %+v", a)
		}
		end = a.To
	}
}

func TestSyntaxInnerScopes(t *testing.T) {
	const query = "SELECT price FROM items WHERE active=1"
	for _, test := range []struct {
		prefix, content, suffix string
		kind                    InnerKind
		lang                    SyntaxLanguage
	}{
		{`{"data":"`, query, `"}`, InnerJSONString, SyntaxSQL},
		{`{"fragment":"`, "SELECT avg(", `"}`, InnerJSONString, SyntaxSQL},
		{`["`, `const x = 1;\nconsole.log(\"note\");`, `"]`, InnerJSONString, SyntaxJavaScript},
		{`{"a":{"b":"`, `{\u0022value\u0022:42}`, `"}}`, InnerJSONString, SyntaxJSON},
		{`<a><![CDATA[`, query, `]]></a>`, InnerCDATA, SyntaxSQL},
		{`<a><![CDATA[`, `[1,2,3]`, `]]></a>`, InnerCDATA, SyntaxJSON},
		{`<pre><code>`, `{&quot;key&quot;:true}`, `</code></pre>`, InnerCodeText, SyntaxJSON},
		{`<code>`, `{&#34;key&#x22;:42}`, `</code>`, InnerCodeText, SyntaxJSON},
		{`<samp>`, `{&#0034;k&#X0022;:3}`, `</samp>`, InnerCodeText, SyntaxJSON},
		{"Notes\n```text\n", query + "\n", "```", InnerCodeFence, SyntaxSQL},
		{"Documentation\r\n ~~~~other\r\n", query + "\r\n", "   ~~~~~\r\nend", InnerCodeFence, SyntaxSQL},
		{"```sql\n", "const data = [1,2];\n", "```\n", InnerCodeFence, SyntaxJavaScript},
	} {
		b := []byte(test.prefix + test.content + test.suffix)
		o := SyntaxOptions{Languages: SyntaxAll, InnerLanguages: SyntaxAll}
		s, err := NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		prev, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll}, nil)
		prev.Push(b)
		want := *prev.Finish()
		if prev.InnerSyntax() != nil || s.InnerSyntax() != nil {
			t.Fatal("early observation")
		}
		var expected InnerSummary
		for split := 0; split <= len(b); split++ {
			s.Reset()
			s.Push(b[:split])
			s.Push(b[split:])
			if *s.Finish() != want {
				t.Fatal("changed host syntax")
			}
			v := s.InnerSyntax()
			checkInnerBounds(t, &want, v)
			if split > 0 && *v != expected {
				t.Fatalf("split %d changed child in %q", split, b)
			}
			expected = *v
			a := v.Evidence[0]
			if v.Retained != 1 || a.Kind != test.kind || a.Languages&test.lang == 0 || int(a.From) != len(test.prefix) || int(a.To) != len(test.prefix)+len(test.content) {
				t.Fatalf("%q: languages %d partial %d unsupported %d span %+v", b, v.Languages, v.Partial, v.Unsupported, a)
			}
		}
	}
	t.Logf("inner state %d bytes; summary %d", unsafe.Sizeof(innerState{}), unsafe.Sizeof(InnerSummary{}))
}

func TestSyntaxInnerXMLText(t *testing.T) {
	const q = " SELECT price FROM items WHERE active&lt;2 "
	for _, tc := range []struct {
		doc                        string
		hits, partial, unsupported uint16
		kind                       InnerKind
	}{
		{"<q>" + q + "</q>", 1, 0, 0, InnerXMLText},
		{"<r>" + q + "<q>" + q + "</q>" + q + "</r>", 1, 0, 0, InnerXMLText},
		{"<r>" + q + "<![CDATA[[1,2,3]]]></r>", 1, 0, 0, InnerCDATA},
		{"<r>" + q + "<!-- comment --></r>", 0, 0, 0, 0},
		{"<r>" + q + "<q/></r>", 0, 0, 0, 0},
		{"<r>" + q + "</R>", 0, 1, 0, 0},
		{"<r>" + q + "</r", 0, 1, 0, 0},
		{"<r>" + q, 0, 1, 0, 0},
		{"<r>" + q + "&unknown;</r>", 0, 1, 1, 0},
		{"<r>" + strings.Repeat("<entry>"+q+"</entry>", 7) + "</r>", 7, 0, 0, InnerXMLText},
	} {
		b := []byte(tc.doc)
		s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxXML, InnerLanguages: SyntaxAll}, nil)
		plain, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxXML}, nil)
		plain.Push(b)
		parent := *plain.Finish()
		var first InnerSummary
		for i := 0; i <= len(b); i++ {
			s.Reset()
			s.Push(b[:i])
			s.Push(b[i:])
			if *s.Finish() != parent {
				t.Fatal("changed host")
			}
			v := s.InnerSyntax()
			checkInnerBounds(t, &parent, v)
			if i > 0 && first != *v {
				t.Fatalf("split %d changed child", i)
			}
			first = *v
			if v.Matched != tc.hits || v.Partial != tc.partial || v.Unsupported != tc.unsupported || int(v.Retained) != min(int(tc.hits), MaxInnerEvidence) {
				t.Fatalf("%q: %d matches, %d partial, %d unsupported", tc.doc, v.Matched, v.Partial, v.Unsupported)
			}
			for _, e := range v.Evidence[:v.Retained] {
				if e.Kind != tc.kind || tc.kind == InnerXMLText && (e.Languages&SyntaxSQL == 0 || tc.doc[e.From:e.To] != q || e.Escapes != 1) {
					t.Fatalf("unexpected region %+v", e)
				}
			}
		}
	}
}

func TestSyntaxInnerIsolation(t *testing.T) {
	for _, item := range []struct {
		text                 string
		partial, unsupported bool
	}{
		{`{"SELECT value FROM records":"42"}`, false, false},
		{`{"a":"SELECT","b":"price FROM","c":"items"}`, false, false},
		{`{"a":"SELECT","b":"avg("}`, false, false},
		{`{"a":"SELECT -- example"}`, false, false},
		{`{"a":"Learn how to return the result."}`, false, false},
		{`{"a":"SELECT price FROM items`, true, false},
		{`{"a":"`, true, false},
		{`{"a":"SELECT price FROM items \u0061"}`, true, true},
		{`{"a":"SELECT price FROM items \z"}`, true, true},
		{`<log><![CDATA[SELECT value FROM logs`, true, false},
		{`<code>SELECT value FROM logs &example;</code>`, true, true},
		{"x```sql\nSELECT price FROM items\n```", false, false},
		{"    ```sql\nSELECT price FROM items\n```", false, false},
		{"```sql\nSELECT price FROM items\n``", true, false},
		{"```sql\nSELECT price FROM items\n``` notes", true, false},
		{"~~~~\nSELECT price FROM items\n```", true, false},
	} {
		s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, InnerLanguages: SyntaxAll}, nil)
		s.Push([]byte(item.text))
		p := s.Finish()
		x := s.InnerSyntax()
		checkInnerBounds(t, p, x)
		if x.Languages != 0 || (x.Partial != 0) != item.partial || (x.Unsupported != 0) != item.unsupported {
			t.Errorf("%q: hits %d partial %d unsupported %d", item.text, x.Languages, x.Partial, x.Unsupported)
		}
	}
	for _, o := range []SyntaxOptions{{Languages: SyntaxTokens, InnerLanguages: SyntaxSQL}, {Languages: SyntaxJSON, InnerLanguages: SyntaxTokens}, {InnerLanguages: SyntaxJavaScript}} {
		if _, err := NewSyntaxState(o, nil); err == nil {
			t.Fatal("invalid inner selection")
		}
	}
	b := []byte("[" + strings.Repeat(`"SELECT key FROM cache",`, 12) + `"SELECT id FROM jobs"]`)
	for _, o := range []SyntaxOptions{
		{MaxTokens: 6}, {MaxBytes: 21}, {},
	} {
		o.Languages, o.InnerLanguages = SyntaxJSON, SyntaxSQL
		s, err := NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Push(b)
		p := s.Finish()
		x := s.InnerSyntax()
		checkInnerBounds(t, p, x)
		if p.Status.Incomplete() {
			if x.Languages != 0 || !x.Status.Incomplete() {
				t.Fatal("truncation was lost")
			}
		} else if x.Matched != 13 || x.Retained != MaxInnerEvidence || string(b[x.Evidence[MaxInnerEvidence-1].From:x.Evidence[MaxInnerEvidence-1].To]) != "SELECT id FROM jobs" {
			t.Fatal("evidence bound or final span")
		}
		if testing.AllocsPerRun(25, func() { s.Reset(); s.Push(b); s.Finish() }) != 0 {
			t.Fatal("allocated in child parser")
		}
	}
}

func TestSyntaxInnerTrackFork(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		o := SyntaxOptions{Languages: SyntaxAll, InnerLanguages: SyntaxAll, Field: FieldPercent, IncludeBase64: true}
		raw := []byte(`{"first":"SELECT id FROM logs","later":"SELECT name%20FROM%20data"}`)
		s, _ := NewSyntaxState(o, nil)
		s.Push(raw)
		s.Finish()
		value, err := url.PathUnescape(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		ref, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, InnerLanguages: SyntaxAll}, nil)
		ref.Push([]byte(value))
		ref.Finish()
		if s.FieldInnerSyntax() == s.InnerSyntax() || *s.FieldInnerSyntax() != *ref.InnerSyntax() || s.FieldInnerSyntax().Matched != 2 {
			t.Fatal("incorrect copy on changed prefix")
		}
		if err := sc.SetSyntax(o); err != nil {
			t.Fatal(err)
		}
		opt := contentOptions()
		for _, b := range [][]byte{raw, []byte(value), []byte(base64.StdEncoding.EncodeToString([]byte(value))), raw} {
			s.Reset()
			s.Push(b)
			s.Finish()
			if _, err := prog.ScanStream(b, 0, opt, sc); err != nil {
				t.Fatal(err)
			}
			if *sc.InnerSyntax(TrackRaw) != *s.InnerSyntax() || *sc.FieldInnerSyntax() != *s.FieldInnerSyntax() {
				t.Fatal("track or field fork drift")
			}
			for tr, part := range map[TrackKind][]byte{TrackDecoded: sc.NormBytes(), TrackBase64: sc.B64Bytes()} {
				got := sc.InnerSyntax(tr)
				if sc.TrackSyntax(tr) == nil {
					if got != nil {
						t.Fatal("stale child")
					}
					continue
				}
				ref.Reset()
				ref.Push(part)
				ref.Finish()
				if got == nil || *got != *ref.InnerSyntax() {
					t.Fatal("derived drift", tr)
				}
			}
		}
		for _, clear := range []SyntaxOptions{{}, {Languages: SyntaxAll}} {
			if err := sc.SetSyntax(clear); err != nil {
				t.Fatal(err)
			}
			if _, err := prog.ScanStream(raw, 0, opt, sc); err != nil {
				t.Fatal(err)
			}
			if sc.InnerSyntax(TrackRaw) != nil || sc.FieldInnerSyntax() != nil {
				t.Fatal("child not disabled")
			}
		}
	}
}

func TestInnerSingleToken(t *testing.T) {
	// Compare the scalar shortcut against the eager grammar, including
	// masks under which a bare scalar itself emits diagnostics.
	for mask := SyntaxLanguage(1); mask <= SyntaxAll; mask++ {
		cfg, err := (SyntaxOptions{Languages: mask}).limits()
		if err != nil {
			t.Fatal(err)
		}
		var eager, lazy innerState
		eager.child.opts, lazy.child.opts = cfg, cfg
		for _, word := range []string{"a", "word", "0123", "5e", "123tag", "true", "null", "SELECT", "group", "return", "const", "新", "_", "documentation", "x0079"} {
			var l syntaxLexer
			for i, b := range []byte(word) {
				l.push(b, uint32(i), nil)
			}
			end := uint32(len(word))
			token := l.finish(end)
			for _, complete := range []bool{false, true} {
				eager.reset()
				lazy.reset()
				eager.begin(InnerJSONString, 0)
				lazy.begin(InnerJSONString, 0)
				eager.activate()
				eager.push(token)
				lazy.push(token)
				eager.close(end, complete)
				lazy.close(end, complete)
				if eager.summary != lazy.summary {
					t.Fatalf("word %q mask %d closed %v", word, mask, complete)
				}
			}
		}
	}
}

func BenchmarkInnerSyntax(b *testing.B) {
	for _, tc := range []struct{ name, text string }{
		{"plain", strings.Repeat("A summary of the monthly report. ", 32)},
		{"empty", "[" + strings.Repeat(`"",`, 340) + `""]`},
		{"short", "[" + strings.Repeat(`"title",`, 127) + `"title"]`},
		{"query", "[" + strings.Repeat(`"SELECT amount FROM sales",`, 37) + `"ok"]`},
		{"entities", "<pre>" + strings.Repeat(`{&quot;value&quot;:1}`, 48) + "</pre>"},
		{"cdata", "<a><![CDATA[" + strings.Repeat("]", 1010) + "]]></a>"},
		{"fence", "~~~\n" + strings.Repeat("~", 1016) + "x\n~~~"},
	} {
		for _, variant := range []struct {
			name  string
			inner SyntaxLanguage
		}{{"host", 0}, {"both", SyntaxAll}} {
			b.Run(tc.name+"/"+variant.name, func(b *testing.B) {
				s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, InnerLanguages: variant.inner, MaxTokens: 4096}, nil)
				if err != nil {
					b.Fatal(err)
				}
				buf := []byte(tc.text)
				b.SetBytes(int64(len(buf)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					s.Reset()
					s.Push(buf)
					s.Finish()
				}
				b.StopTimer()
				if s.Finish().Processed != uint32(len(buf)) {
					b.Fatal("cut")
				}
				if variant.inner != 0 {
					checkInnerBounds(b, s.Finish(), s.InnerSyntax())
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(buf)), "ns/byte")
			})
		}
	}
}

func FuzzInnerSyntax(f *testing.F) {
	p := syntaxProgram(f)
	defer p.Close()
	f.Add([]byte(`<x><q>SELECT avg(a) FROM items</q><v>[1,2]</v></x>`), uint16(121), uint8(101))
	f.Add([]byte(`<row q ="SELECT%20count(id) FROM t" data='{&quot;id&quot;:1}'>[1]</row>`), uint16(123), uint8(107))
	for _, v := range []string{`{"view":"SELECT value FROM table1"}`, `{"a":"hello","b":"const x=1;\nshow(\"x\")"}`, `<n><![CDATA[[1,2,3]]]></n>`, `<pre>{&#34;k&#x22;:true}</pre>`, "```text\nSELECT key FROM tab\n```\n", "~~~~\r\nvalue\r\n~~~x\r\n~~~~", `{"a":"SELECT x%20FROM%20t"}`} {
		f.Add([]byte(v), uint16(120), uint8(121))
	}
	sc, err := p.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	defer sc.Close()
	f.Fuzz(func(t *testing.T, b []byte, n uint16, m uint8) {
		if len(b) > 2048 || len(b) == 0 {
			return
		}
		cfg := SyntaxOptions{Languages: SyntaxAll, InnerLanguages: SyntaxAll, MaxBytes: int(n), MaxTokens: int(m), Field: FieldPercent}
		if n&1 != 0 {
			cfg.Languages = SyntaxXML
			cfg.XMLAttributes = n&2 != 0
		}
		s, _ := NewSyntaxState(cfg, nil)
		i := int(m) % (len(b) + 1)
		s.Push(b[:i])
		s.Push(b[i:])
		raw := *s.Finish()
		a, v := *s.InnerSyntax(), *s.FieldInnerSyntax()
		checkInnerBounds(t, &raw, &a)
		checkInnerBounds(t, s.FieldSyntax().Summary, &v)
		if err := sc.SetSyntax(cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := p.ScanStream(b, 0, contentOptions(), sc); err != nil {
			t.Fatal(err)
		}
		if *sc.InnerSyntax(TrackRaw) != a || *sc.FieldInnerSyntax() != v || raw != *sc.TrackSyntax(TrackRaw) {
			t.Fatal("inconsistent child")
		}
		cfg.InnerLanguages = 0
		plain, _ := NewSyntaxState(cfg, nil)
		plain.Push(b)
		if *plain.Finish() != raw || *plain.FieldSyntax().Summary != *s.FieldSyntax().Summary {
			t.Fatal("changed host")
		}
		if bytes.Contains(b, []byte{'%'}) {
			return
		}
		if v != a {
			t.Fatal("identity field")
		}
	})
}
