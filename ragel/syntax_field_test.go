package ragel

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/url"
	"strings"
	"testing"
	"unsafe"
)

func checkFieldSyntax(t testing.TB, p *Program, o SyntaxOptions, raw []byte, split int) {
	t.Helper()
	s, err := NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Push(raw[:split])
	s.Push(raw[split:])
	a := *s.Finish()
	want := s.FieldSyntax()
	if want == nil || want.Summary == nil || want.Mapped > uint32(want.Summary.Bytes) || want.Summary.Bytes > uint64(len(raw)) {
		t.Fatal("invalid projection limits")
	}
	view := *want
	view.Summary = nil
	outcome := *want.Summary
	if from, to, ok := want.RawRange(0, want.Mapped); ok && (from != 0 || to > uint32(len(raw)) || from >= to) {
		t.Fatal("bad bounds")
	}
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, e := engine.NewScratch()
		if e != nil {
			t.Fatal(e)
		}
		defer sc.Close()
		if e = sc.SetSyntax(o); e != nil {
			t.Fatal(e)
		}
		if _, e = engine.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, sc); e != nil {
			t.Fatal(e)
		}
		if got := sc.TrackSyntax(TrackRaw); got == nil || *got != a {
			t.Fatal("raw state changed")
		}
		got := sc.FieldSyntax()
		if got == nil || got.Summary == nil || *got.Summary != outcome {
			t.Fatal("field projection mismatch", len(raw), o)
		}
		g := *got
		g.Summary = nil
		if g != view {
			t.Fatal("position mismatch", g.Mapped, view.Mapped, g.Changes, view.Changes)
		}
		plain := []byte("plain")
		if o.Field == FieldPercentBase64 {
			plain = nil
		}
		if _, e = engine.ScanStream(plain, 0, StreamOptions{}, sc); e != nil || sc.FieldSyntax().Changes != 0 || sc.FieldSyntax().Summary != sc.TrackSyntax(TrackRaw) {
			t.Fatal("stale projection", e)
		}
		if e = sc.SetSyntax(SyntaxOptions{}); e != nil || sc.FieldSyntax() != nil {
			t.Fatal("disable", e)
		}
	}
	if uint64(len(raw)) == a.Bytes && a.Status&SyntaxByteLimit == 0 {
		var x string
		var e error
		switch o.Field {
		case FieldPercentBase64:
			var src string
			src, e = url.PathUnescape(string(raw))
			if e == nil {
				if strings.ContainsAny(src, "\r\n") {
					e = url.EscapeError("whitespace")
				} else {
					var next []byte
					next, e = base64.StdEncoding.Strict().DecodeString(src)
					x = string(next)
				}
			}
		case FieldForm:
			x, e = url.QueryUnescape(string(raw))
		case FieldPercent:
			x, e = url.PathUnescape(string(raw))
		case FieldDoublePercent:
			x, e = url.PathUnescape(string(raw))
			if e == nil {
				x, e = url.PathUnescape(x)
			}
		case FieldHTMLReferences:
			// The standard library recovers unsupported and malformed
			// references. Compare only the supported subset here.
			if want.ErrorAt != -1 {
				return
			}
			x = html.UnescapeString(string(raw))
		case FieldJSONString:
			if !json.Valid(append(append([]byte{'"'}, raw...), '"')) {
				return
			}
			e = json.Unmarshal(append(append([]byte{'"'}, raw...), '"'), &x)
			// Unpaired surrogates and invalid source UTF-8 are replaced by the
			// standard library. This observer never fabricates replacement runes.
			if strings.ContainsRune(x, '\uFFFD') {
				return
			}
		}
		if e != nil {
			if want.ErrorAt < 0 {
				t.Fatal("accepted malformed escape")
			}
			return
		}
		if want.ErrorAt >= 0 {
			t.Fatal("rejected complete escape", want.ErrorAt)
		}
		o.Field = FieldIdentity
		ref, _ := NewSyntaxState(o, nil)
		ref.Push([]byte(x))
		if *ref.Finish() != outcome {
			t.Fatal("decoder differs from reference", o, len(x), len(raw))
		}
	}
}

func TestSyntaxFieldReference(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, v := range []struct {
		mode  FieldEncoding
		input string
	}{
		{FieldPercent, "select%20sum%28x%29%20AS%20total&value=A+B"},
		{FieldForm, "select+%27%2B%27+AS+v; A+B"},
		{FieldJSONString, `a\n\u0041S\u0020\u4e16\u754c\ud83d\ude42 \t\\\"\/\b\f\r\u0000`},
		{FieldJSONString, `\u00ff\u0800\u07FF\uFFFF\uD800\uDC00\uDBFF\uDFFF`},
		{FieldJSONString, `end\uD800\u0009`},
		{FieldJSONString, `before\udfff`},
		{FieldJSONString, "raw\x01control"},
		{FieldJSONString, `bad\uv000`},
		{FieldJSONString, `prefix\`},
		{FieldForm, "partial%a"},
		{FieldPercentBase64, "QVMgVG90YWw%3D"},
		{FieldPercentBase64, "5LiW55WM"},
		{FieldPercentBase64, "Zg=="},
		{FieldPercentBase64, "Zg="},
		{FieldPercentBase64, "Zh=="},
		{FieldPercentBase64, "YQ%3D%3Dabc"},
		{FieldDoublePercent, "A%2520B+%25%34%31%20%25%32f%252541"},
		{FieldDoublePercent, strings.Repeat("AS%2520", 28)},
		{FieldDoublePercent, "%25%3"},
		{FieldHTMLReferences, "&lt;p&gt;&#x4E16;&#30028;&#X1f642;&lt;/p&gt; 100%"},
		{FieldHTMLReferences, "AS&amp;lt; &quot;a&apos;b&quot; &#9;&#00000010;"},
		{FieldHTMLReferences, strings.Repeat("a&#37;AS&amp;", 12)},
		{FieldHTMLReferences, "AS&#x;"},
		{FieldPercent, "item%2g"},
		{FieldPercent, ""},
	} {
		raw := []byte(v.input)
		for i := 0; i <= len(raw); i++ {
			checkFieldSyntax(t, p, SyntaxOptions{Languages: SyntaxAll, Field: v.mode}, raw, i)
		}
	}
	for _, mode := range []FieldEncoding{FieldForm, FieldPercent, FieldJSONString} {
		raw := bytes.Repeat([]byte("word%20AS+%41\\\\AS__,\\u002f()"), 90)
		for _, limit := range []int{0, 1, 7, 9, 14, 19, 31, 83, 128, 256, 521, 1200} {
			checkFieldSyntax(t, p, SyntaxOptions{Languages: SyntaxAll, Field: mode, MaxTokens: limit, MaxBytes: limit}, raw, len(raw)/3)
		}
	}
	t.Logf("auxiliary field state=%d bytes, second parser for dual views=%d bytes", unsafe.Sizeof(syntaxFieldState{}), unsafe.Sizeof(SyntaxState{}))
}

func TestSyntaxFieldSourceCoordinates(t *testing.T) {
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Field: FieldJSONString}, nil)
	s.Push([]byte(`A\u4e16B\ud83d\ude42\u0063\n`))
	s.Finish()
	v := s.FieldSyntax()
	for _, w := range [][4]uint32{{0, 1, 0, 1}, {1, 2, 1, 7}, {2, 5, 1, 8}, {4, 5, 7, 8}, {5, 9, 8, 20}, {6, 8, 8, 20}, {9, 11, 20, 28}, {0, 11, 0, 28}} {
		lo, hi, ok := v.RawRange(w[0], w[1])
		if !ok || w[2] != lo || w[3] != hi {
			t.Fatalf("bounds %v: %d %d %v", w, lo, hi, ok)
		}
	}
	if _, _, ok := v.RawRange(0, 12); ok {
		t.Fatal("past end")
	}
	s, _ = NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Field: FieldForm}, nil)
	s.Push(bytes.Repeat([]byte("%41x"), 80))
	s.Finish()
	v = s.FieldSyntax()
	if v.MapLimited || v.Mapped != 160 || v.Changes != 80 || v.count != 1 || v.edits[0].gap != 1 {
		t.Fatal("periodic edits", v.Mapped)
	}
	for i := uint32(0); i < 160; i++ {
		start := i/2*4 + i%2*3
		if a, b, ok := v.RawRange(i, i+1); !ok || a != start || b != start+3-2*(i%2) {
			t.Fatal(i, a, b, ok)
		}
	}
	s.Reset()
	s.Push(bytes.Repeat([]byte("%41x%42xx"), 80))
	s.Finish()
	v = s.FieldSyntax()
	if !v.MapLimited || v.Mapped != 320 || v.Changes != 160 || v.Summary.Bytes != 400 {
		t.Fatal("map cap", v.Mapped)
	}
	if _, _, ok := v.RawRange(320, 321); ok {
		t.Fatal("fabricated coordinate after cap")
	}
	s.Reset()
	s.Push(bytes.Repeat([]byte("%41"), 1000))
	s.Finish()
	v = s.FieldSyntax()
	if a, b, ok := v.RawRange(71, 722); !ok || a != 213 || b != 2166 || v.MapLimited || v.count != 1 {
		t.Fatal("contiguous run", a, b, v.count)
	}
	if n := testing.AllocsPerRun(100, func() { s.Reset(); s.Push([]byte("name%20AS%20item")); s.Finish() }); n != 0 {
		t.Fatal("per-field allocation", n)
	}
}
func TestSyntaxFieldStrides(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, tc := range []struct {
		mode FieldEncoding
		atom string
	}{
		{FieldForm, "%41x+"},
		{FieldPercent, "item%20"},
		{FieldJSONString, `\u4e16AB`},
		{FieldJSONString, `\ud83d\ude42Z`},
		{FieldPercentBase64, "Q%55JD"},
	} {
		data := bytes.Repeat([]byte(tc.atom), 176)
		o := SyntaxOptions{Languages: SyntaxTokens, Field: tc.mode, MaxTokens: 4096}
		checkFieldSyntax(t, p, o, data, 1)
		s, _ := NewSyntaxState(o, nil)
		for i := range data {
			s.Push(data[i : i+1])
		}
		s.Finish()
		v := s.FieldSyntax()
		if v.count != 1 || v.ErrorAt >= 0 || v.MapLimited || uint64(v.Mapped) != v.Summary.Bytes {
			t.Fatal("periodic", tc.mode, v.count, v.ErrorAt)
		}
		if tc.mode == FieldPercentBase64 {
			for i := uint32(0); i < v.Mapped; i++ {
				base := i / 3 * 6
				gotA, gotB, ok := v.RawRange(i, i+1)
				if !ok || gotA != base+[3]uint32{0, 1, 4}[i%3] || gotB != base+[3]uint32{4, 5, 6}[i%3] {
					t.Fatal(i, gotA, gotB)
				}
			}
		}
	}
	// A gap wider than can be represented must start a separate run.
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens, Field: FieldPercent, MaxBytes: 1 << 18}, nil)
	for _, gap := range []int{1<<16 - 1, 1 << 16} {
		s.Reset()
		b := []byte("%41" + strings.Repeat("x", gap) + "%42")
		s.Push(b)
		s.Finish()
		v := s.FieldSyntax()
		left, right, ok := v.RawRange(v.Mapped-1, v.Mapped)
		if !ok || int(left) != len(b)-3 || int(right) != len(b) || (gap < 1<<16) != (v.count == 1) {
			t.Fatal(gap, v.count, left, right)
		}
	}
}

// Compare compressed intervals to a deliberately uncompressed per-byte
// reference. Include equal strides, a new run before the prior stride's
// next edit, and partial UTF-8 scalar coverage.
func FuzzSyntaxIntervals(f *testing.F) {
	for _, seed := range [][]byte{{0, 1, 2, 3, 4, 5, 0, 2, 2, 0, 1, 5}, bytes.Repeat([]byte{3, 0, 1}, 128), bytes.Repeat([]byte{5, 0, 0, 5, 1}, 80)} {
		f.Add(seed, uint16(3))
		f.Add(seed, uint16(4))
		f.Add(seed, uint16(5))
	}
	f.Fuzz(func(t *testing.T, plan []byte, cut uint16) {
		if len(plan) > 512 {
			t.Skip()
		}
		type unit struct {
			raw   string
			width int
		}
		atoms := [...]unit{{"a", 1}, {" ", 1}, {`\u0041`, 1}, {`\u00e9`, 2}, {`\u4e16`, 3}, {`\ud83d\ude42`, 4}, {`\\`, 1}}
		mode := FieldJSONString
		switch cut % 3 {
		case 1:
			mode = FieldDoublePercent
			atoms = [...]unit{{"a", 1}, {"+", 1}, {"%41", 1}, {"%2541", 1}, {"%25%341", 1}, {"%254%31", 1}, {"%25%34%31", 1}}
		case 2:
			mode = FieldHTMLReferences
			atoms = [...]unit{{"a", 1}, {" ", 1}, {"&amp;", 1}, {"&#128506;", 4}, {"&#x4E16;", 3}, {"&#233;", 2}, {"&#X00000041;", 1}}
		}
		var raw []byte
		var ref [][2]uint32
		for _, k := range plan {
			u := atoms[int(k)%len(atoms)]
			start := uint32(len(raw))
			raw = append(raw, u.raw...)
			for i := 0; i < u.width; i++ {
				ref = append(ref, [2]uint32{start, uint32(len(raw))})
			}
		}
		s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens, Field: mode, MaxTokens: 8192}, nil)
		j := int(cut) % (len(raw) + 1)
		s.Push(raw[:j])
		s.Push(raw[j:])
		s.Finish()
		v := s.FieldSyntax()
		if v.ErrorAt >= 0 || int(v.Summary.Bytes) != len(ref) || int(v.Mapped) > len(ref) || v.MapLimited != (int(v.Mapped) < len(ref)) {
			t.Fatal("extent", v.ErrorAt, v.Mapped, len(ref))
		}
		for i := uint32(0); i < v.Mapped; i++ {
			a, b, ok := v.RawRange(i, i+1)
			if !ok || [2]uint32{a, b} != ref[i] {
				t.Fatal(i, a, b, ref[i])
			}
		}
	})
}

func TestSyntaxFieldComposedOffsets(t *testing.T) {
	for _, tc := range []struct {
		mode  FieldEncoding
		steps [][2]string
	}{
		{FieldDoublePercent, [][2]string{
			{"p", "p"}, {"%25%32%30", " "}, {"%252%46", "/"}, {"%2525", "%"}, {"+", "+"}, {"%20", " "}, {"y", "y"},
		}},
		{FieldHTMLReferences, [][2]string{
			{"p", "p"}, {"&#9;", "\t"}, {"&#X1F642;", "🙂"}, {"&amp;", "&"}, {"&#30028;", "界"}, {"%", "%"}, {"t", "t"},
		}},
	} {
		var raw, want string
		var starts, ends []uint32
		for _, item := range tc.steps {
			for i := 0; i < len(item[1]); i++ {
				starts = append(starts, uint32(len(raw)))
				ends = append(ends, uint32(len(raw)+len(item[0])))
			}
			raw += item[0]
			want += item[1]
		}
		s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Field: tc.mode}, nil)
		for i := 0; i < len(raw); i++ {
			s.Push([]byte{raw[i]})
		}
		s.Finish()
		v := s.FieldSyntax()
		if v.ErrorAt != -1 || v.MapLimited || int(v.Mapped) != len(want) || v.Changes != 4 {
			t.Fatalf("mode %d error %d mapped %d changes %d", tc.mode, v.ErrorAt, v.Mapped, v.Changes)
		}
		for i := range starts {
			for j := i + 1; j <= len(starts); j++ {
				a, b, ok := v.RawRange(uint32(i), uint32(j))
				if !ok || a != starts[i] || b != ends[j-1] {
					t.Fatal(tc.mode, i, j, a, b)
				}
			}
		}
	}
}

func TestSyntaxFieldComposedFailure(t *testing.T) {
	p := syntaxProgram(t)
	defer p.Close()
	for _, tc := range []struct {
		mode FieldEncoding
		bad  []string
	}{
		{FieldDoublePercent, []string{"%25", "%25%", "%252", "%25%30", "%25%3g", "%25k0", "%25%25", "%25%41g"}},
		{FieldHTMLReferences, []string{"&", "&#", "&#;", "&#x;", "&amp", "&unknown;", "&#0;", "&#xD800;", "&#X110000;", "&#x80;", "&#000000041;", "&#1a;"}},
	} {
		for _, bad := range tc.bad {
			const prefix = "prefix "
			opts := SyntaxOptions{Languages: SyntaxAll, Field: tc.mode}
			raw := []byte(prefix + bad)
			checkFieldSyntax(t, p, opts, raw, len(raw)-1)
			s, _ := NewSyntaxState(opts, nil)
			s.Push(raw)
			all := s.Finish()
			v := s.FieldSyntax()
			if v.ErrorAt != len(prefix) || int(v.Mapped) != len(prefix) || int(all.Processed) != len(raw) || v.Summary.Status&SyntaxTruncated == 0 {
				t.Fatalf("%q error %d mapped %d status %d", bad, v.ErrorAt, v.Mapped, v.Summary.Status)
			}
		}
	}
	for _, raw := range []string{"a%2520b", "a&#x40;b"} {
		mode := FieldDoublePercent
		if raw[1] == '&' {
			mode = FieldHTMLReferences
		}
		for i := 2; i < len(raw)-1; i++ {
			opts := SyntaxOptions{Languages: SyntaxTokens, Field: mode, MaxBytes: i}
			checkFieldSyntax(t, p, opts, []byte(raw), i)
			s, _ := NewSyntaxState(opts, nil)
			s.Push([]byte(raw))
			all := s.Finish()
			v := s.FieldSyntax()
			if v.ErrorAt != -1 || v.Mapped != 1 || all.Status&SyntaxByteLimit == 0 || v.Summary.Status&SyntaxTruncated == 0 {
				t.Fatal(raw, i, v.ErrorAt, v.Mapped, v.Summary.Status)
			}
		}
	}
}

func FuzzSyntaxField(f *testing.F) {
	p := syntaxProgram(f)
	defer p.Close()
	for _, k := range []string{"", "AS%20AS%2f%00", "name+a+q", "AS\\u0041S\\ud83d\\ude01", "a\\uD800\\", "\\n\\t\\u0000", "word%GG", strings.Repeat("a%2B", 52)} {
		for n := uint8(0); n < uint8(FieldHTMLReferences); n++ {
			f.Add([]byte(k), n, uint16(0), uint8(0))
		}
	}
	f.Add([]byte("foo%25%34%31%2520x+%25g"), uint8(FieldDoublePercent-1), uint16(0), uint8(0))
	f.Add([]byte("a&#X1F603;b&amp;lt;&#10;&gt;&#x;"), uint8(FieldHTMLReferences-1), uint16(0), uint8(0))
	f.Fuzz(func(t *testing.T, raw []byte, mode uint8, n uint16, k uint8) {
		if len(raw) > 4096 {
			t.Skip()
		}
		checkFieldSyntax(t, p, SyntaxOptions{Languages: SyntaxAll, Field: 1 + FieldEncoding(mode)%FieldHTMLReferences, MaxBytes: int(n), MaxTokens: int(k)}, raw, int(n)%(len(raw)+1))
	})
}
