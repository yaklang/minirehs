package ragel

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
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
	t.Logf("auxiliary field state=%d bytes", unsafe.Sizeof(syntaxFieldState{}))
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
	if !v.MapLimited || v.Mapped != 128 || v.Changes != 80 || v.Summary.Bytes != 160 {
		t.Fatal("map cap", v.Mapped)
	}
	if _, _, ok := v.RawRange(128, 129); ok {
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
func FuzzSyntaxField(f *testing.F) {
	p := syntaxProgram(f)
	defer p.Close()
	for _, k := range []string{"", "AS%20AS%2f%00", "name+a+q", "AS\\u0041S\\ud83d\\ude01", "a\\uD800\\", "\\n\\t\\u0000", "word%GG", strings.Repeat("a%2B", 52)} {
		for n := uint8(0); n < 4; n++ {
			f.Add([]byte(k), n, uint16(0), uint8(0))
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte, mode uint8, n uint16, k uint8) {
		if len(raw) > 4096 {
			t.Skip()
		}
		checkFieldSyntax(t, p, SyntaxOptions{Languages: SyntaxAll, Field: 1 + FieldEncoding(mode%4), MaxBytes: int(n), MaxTokens: int(k)}, raw, int(n)%(len(raw)+1))
	})
}
