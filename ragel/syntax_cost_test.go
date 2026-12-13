package ragel

import (
	"strings"
	"testing"
	"unsafe"
)

func TestSyntaxRelationGeometry(t *testing.T) {
	var s SyntaxState
	emit := func(lang SyntaxLanguage, role SyntaxRole, a, b uint32) { s.event(lang, role, a, b, 0) }
	emit(SyntaxSQL, RoleCall, 3, 6)
	emit(SyntaxHTML, RoleElement, 0, 8)
	emit(SyntaxSQL, RoleExpression, 1, 7)
	emit(SyntaxSQL, RoleRecovery, 3, 8)
	emit(SyntaxSQL, RoleExpression, 9, 10)
	emit(SyntaxSQL, RoleExpression, 14, 15)
	emit(SyntaxSQL, RoleCall, 11, 16) // encompasses the preceding one
	emit(SyntaxSQL, RoleCall, 11, 16) // identical intervals have no strict containment
	want := SyntaxRelations{Nodes: 7, Parents: 2, Siblings: 2, RoleChanges: 2,
		MaxSpan: 8, MaxGap: 4, SpanBytes: 29, ParentLead: 5, ParentTrail: 2, GapBytes: 6, GapSquares: 20}
	if r := s.out.Relations; r != want || r.GapVariance() != 1 {
		t.Fatalf("geometry: %+v", r)
	}
	s.Reset()
	emit(SyntaxSQL, RoleExpression, 2, 3)
	r := s.out.Relations
	if r.Parents != 0 || r.RoleChanges != 0 || r.Siblings != 0 || r.GapVariance() != 0 {
		t.Fatalf("relation survived reset: %+v", r)
	}
}

func TestSyntaxWorkBounds(t *testing.T) {
	for _, v := range []struct{ name, unit string }{{"levels", "[["}, {"noise", "};,!"}, {"space", " "}, {"word", "x"}, {"quote", "'"}, {"tag", "<x>"}} {
		t.Run(v.name, func(t *testing.T) {
			s, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, MaxBytes: 1 << 20, MaxTokens: MaxSyntaxTokens}, nil)
			if err != nil {
				t.Fatal(err)
			}
			block := []byte(strings.Repeat(v.unit, 4096))
			for i := 0; i < 257; i++ {
				s.Push(block)
			}
			r := s.Finish()
			if r.Bytes != uint64(257*len(block)) || r.Processed > 1<<20 || r.Status&SyntaxByteLimit == 0 || r.Retained > MaxSyntaxEvidence || r.Depth > 16 || r.Tokens != r.Positions.Count {
				t.Fatalf("bytes=%d processed=%d status=%x tokens=%d depth=%d", r.Bytes, r.Processed, r.Status, r.Tokens, r.Depth)
			}
			if r.Relations.MaxSpan > r.Processed || r.Relations.Nodes > r.Events || r.Relations.Parents+r.Relations.Siblings > r.Relations.Nodes {
				t.Fatal("unbounded relation")
			}
		})
	}
}

func BenchmarkSyntaxObserver(b *testing.B) {
	for _, v := range []struct {
		name     string
		language SyntaxLanguage
		unit     string
	}{
		{"SQL", SyntaxSQL, "select count(o.id), o.region from orders o where price > 18 group by o.region; "},
		{"HTML", SyntaxHTML, `<article lang="en"><b>Example</b> &amp; item</article>`},
		{"JavaScript", SyntaxJavaScript, `const total = cart.items.map(x => x.price).reduce(sum,0); `},
		{"CSS", SyntaxCSS, `.label { padding: 1px; color: rgb(1,2,3); } `},
		{"XML", SyntaxXML, `<catalog><book id="4"><title>Sample</title></book></catalog>`},
		{"JSON", SyntaxJSON, `{"cart":[1,2,3],"title":"a\u003cb","checked":true}`},
		{"PromQL", SyntaxPromQL, `avg(rate(reads{tag=~"2.."}[25ms])) by (zone)`},
		{"Plain", SyntaxAll, "Light cloud with a chance of drizzle. "},
		{"Dense", SyntaxAll, "{}[]();,"},
		{"Nesting", SyntaxAll, "[[[["},
	} {
		masks := []SyntaxLanguage{v.language}
		if v.language != SyntaxAll {
			masks = append(masks, SyntaxAll)
		}
		for _, lang := range masks {
			suffix := "/known"
			if lang == SyntaxAll {
				suffix = "/open"
			}
			b.Run(v.name+suffix, func(b *testing.B) {
				data := []byte(v.unit)
				if v.name == "PromQL" {
					data = []byte(v.unit)
				} else if v.name == "JSON" {
					data = []byte("[" + strings.Repeat(v.unit+",", 19) + v.unit + "]")
				} else {
					data = []byte(strings.Repeat(v.unit, 1024/len(v.unit)))
				}
				s, err := NewSyntaxState(SyntaxOptions{Languages: lang, MaxTokens: 4096}, nil)
				if err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				b.SetBytes(int64(len(data)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					s.Reset()
					s.Push(data)
					s.Finish()
				}
				b.StopTimer()
				if r := s.Finish(); r.Processed != uint32(len(data)) {
					b.Fatal("observer truncated")
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(len(data)*b.N), "ns/byte")
				b.ReportMetric(float64(unsafe.Sizeof(*s)), "state-B")
			})
		}
	}
}

// Measure the marginal cost against the identical input with just a raw
// syntax observer. The optional projection shares the unescaped prefix.
func BenchmarkSyntaxField(b *testing.B) {
	p := syntaxProgram(b)
	defer p.Close()
	for _, tc := range []struct {
		name string
		mode FieldEncoding
		raw  string
	}{
		{"percent", FieldPercent, "select%20title%20from%20books"},
		{"form", FieldForm, "select+title+from+books"},
		{"json", FieldJSONString, `select\u0020title\u0020from\u0020books`},
		{"percent_base64", FieldPercentBase64, "c2VsZWN0IHRpdGxlIGZyb20gYm9va3M%3D"},
		{"double_percent", FieldDoublePercent, "select%2520title%2520from%2520books"},
		{"html", FieldHTMLReferences, "select&#x20;title&#x20;from&#x20;books"},
	} {
		for _, mode := range []FieldEncoding{FieldIdentity, tc.mode} {
			name := tc.name + "/raw"
			if mode != FieldIdentity {
				name = tc.name + "/dual"
			}
			b.Run(name, func(b *testing.B) {
				sc, err := p.NewScratch()
				if err != nil {
					b.Fatal(err)
				}
				defer sc.Close()
				if err = sc.SetSyntax(SyntaxOptions{Languages: SyntaxSQL, Field: mode}); err != nil {
					b.Fatal(err)
				}
				data := []byte(tc.raw)
				o := StreamOptions{SkipLegacyMaterialize: true}
				scan := func() {
					if _, err := p.ScanStream(data, 0, o, sc); err != nil {
						b.Fatal(err)
					}
				}
				scan()
				if mode != FieldIdentity {
					v := sc.FieldSyntax()
					if v == nil || v.ErrorAt >= 0 || v.Summary.Bytes != uint64(len("select title from books")) || v.Summary.Languages&SyntaxSQL == 0 {
						b.Fatal("incomplete observer")
					}
				}
				b.ReportAllocs()
				b.SetBytes(int64(len(data)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					scan()
				}
				b.StopTimer()
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(len(data)*b.N), "ns/byte")
			})
		}
	}
}
