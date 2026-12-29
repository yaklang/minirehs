package ragel

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func exampleJSONStrings(t testing.TB) *JSONStringPlan {
	t.Helper()
	names, err := CompileNamePlan(NameSpec{Contains: []string{"part"}, Exact: []string{"Key", "kind"}, Special: ". "})
	if err != nil {
		t.Fatal(err)
	}
	spec := JSONStringSpec{Names: names, BeforeEscapedQuote: "..", MatchUnit: func(v uint16) bool { return v >= 128 }}
	spec.RawTags['a'] = 1
	spec.RawTags['\\'] = 2
	p, err := CompileJSONStrings(spec)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func checkJSONString(t testing.TB, p *JSONStringPlan, b []byte, cut int) {
	t.Helper()
	storage := make([]byte, len(b)+4)
	a := p.Read(b, storage)
	if a.Start != 0 || a.End > len(b) || a.Bytes > len(storage) || a.Status&Overflow != 0 {
		t.Fatalf("bounds %+v", a)
	}
	raw := b[:a.End]
	got := raw
	if a.Escaped {
		got = storage[:a.Bytes]
	}
	if a.Closed && a.Status&Invalid == 0 {
		var expected string
		doc := append([]byte{'"'}, b[:a.End+1]...)
		if err := json.Unmarshal(doc, &expected); err != nil || !utf8.Valid(raw) || string(got) != expected {
			t.Fatalf("decode %q => %q, oracle %q err=%v %+v", doc, got, expected, err, a)
		}
	}
	if f := p.names.Inspect(got); f != a.Name {
		t.Fatalf("name %q got %+v want %+v", got, a.Name, f)
	}
	scratch := make([]byte, len(b)+4)
	var r JSONStringReader
	if err := r.Reset(p, 9, scratch); err != nil {
		t.Fatal(err)
	}
	var v JSONString
	used, done, err := r.Next(b[:cut], false, &v)
	if err != nil {
		t.Fatal(err)
	}
	if !done {
		if used != cut || r.Status()&Partial == 0 {
			t.Fatal("not pending")
		}
		n, ok, err := r.Next(b[cut:], true, &v)
		if err != nil || !ok {
			t.Fatal("final chunk", err)
		}
		used += n
	}
	expect := a.End
	if a.Closed {
		expect++
	}
	v.Start -= 9
	v.End -= 9
	if v != a || used != expect || !bytes.Equal(scratch[:v.Bytes], got) {
		t.Fatalf("split=%d input=%q %+v vs %+v output=%q vs %q", cut, b, v, a, scratch[:v.Bytes], got)
	}
}

func TestJSONStringAcrossChunks(t *testing.T) {
	p := exampleJSONStrings(t)
	for _, s := range []string{
		"", "\"", "abc\"rest", "Key\":0", "pArt\",", "中文📙\"x",
		"\\u004bey\"", "ki\\u006ed\"", "a\\n\\t\\r\\b\\f\\\"\\\\\\/\"",
		"a..\\\"\\u6211\\uD83D\\uDCD9\"", "x\\uD83D\\u0061b\"", "\\ud801\\ud801\\udc04\"",
		"\\uD801\\uZ\"", "\\udc00\\n\"", "\\uF\\u0061\"", "\\x41\"", "\\", "\\u", "\\u00", "\\u1234",
		"\x00\"", "\xc0\xaf\"", "\xed\xa0\x80\"", "\xe3\x88\"", "\xf4\x91\x80\x80\"",
	} {
		for i := 0; i <= len(s); i++ {
			checkJSONString(t, p, []byte(s), i)
		}
	}
	var dst [3]byte
	got := p.Read([]byte("a..\\\"\\n\\u5B57\""), dst[:])
	if !got.BeforeQuote || got.MatchedUnits != 1 || got.LayoutEscapes != 1 || got.Status&Overflow == 0 || !got.Closed || got.Bytes != 8 {
		t.Fatalf("summary %+v", got)
	}
	if _, e := CompileJSONStrings(JSONStringSpec{BeforeEscapedQuote: strings.Repeat("a", 9)}); e == nil {
		t.Fatal("unbounded quote context")
	}
}

func TestJSONGrammarEscapeProvenance(t *testing.T) {
	sch := Schema{
		Words: []Word{
			{ID: 1, Text: "Key", Match: WordBoundary},
			{ID: 2, Text: "📙", Match: WordContains},
			{ID: 3, Text: "done", Match: WordSuffix},
		},
		Grammar: Grammar{
			Triggers: []Trigger{{InRole(6), ProjectJSON | ProjectGroups}},
			Rules:    []Production{When(1, DecodedWord(1)), When(2, DecodedWord(2)), When(3, DecodedWord(3))},
		},
	}
	p := testGrammar(t, sch)
	raw := []byte("call(\\u004bey,\\uD83D\\uDCD9)done")
	var reference []GrammarEvent
	var baseline FieldFacts
	var s GrammarStream
	for split := 0; split <= len(raw); split++ {
		var events []GrammarEvent
		s.Reset(p, func(e GrammarEvent) { events = append(events, e) })
		f := grammarField(t, &s, 6, 11, raw[:split], nil, raw[split:])
		if f.Status != 0 || f.Derived.View != JSONView || f.Derived.Bytes != len("call(Key,📙)done") || f.Facts != 7 || f.Known != 7 || s.Stats().RawBytes != len(raw) {
			t.Fatalf("facts %+v", f)
		}
		if split == 0 {
			reference = events
			baseline = f
		} else if !reflect.DeepEqual(reference, events) || baseline != f {
			t.Fatalf("cut %d %+v %+v", split, reference, events)
		}
	}
	var origins []string
	for _, e := range reference {
		if e.View == JSONView && e.Kind == GrammarWord {
			origins = append(origins, string(raw[e.RawStart-11:e.RawEnd-11]))
		}
	}
	if !reflect.DeepEqual(origins, []string{"\\u004bey", "\\uD83D\\uDCD9", "done"}) {
		t.Fatal(origins)
	}
	bad := grammarField(t, &s, 6, 33, []byte("\\ud800\\u0"))
	if bad.Status&(Invalid|Recovered) != (Invalid | Recovered) {
		t.Fatalf("accepted incomplete escape %+v", bad)
	}
	fresh := grammarField(t, &s, 6, 99, []byte("ok"))
	if fresh.Status != 0 || fresh.Facts != 0 || fresh.Derived.Bytes != 2 {
		t.Fatalf("leaked %+v", fresh)
	}
	sch.Limits.DerivedBytes = 2
	s.Reset(testGrammar(t, sch), nil)
	overflow := grammarField(t, &s, 6, 0, raw)
	if overflow.Status&Overflow == 0 || overflow.Known != 0 || overflow.Raw.Bytes != len(raw) {
		t.Fatal("budget", overflow)
	}
	sch.Grammar.Triggers = append(sch.Grammar.Triggers, Trigger{Always(), ProjectForm})
	s.Reset(testGrammar(t, sch), nil)
	conflict := grammarField(t, &s, 6, 0, raw)
	if conflict.Status&Invalid == 0 || conflict.Derived.View != RawView || conflict.Raw.Bytes != len(raw) {
		t.Fatal("ambiguous decoding")
	}
}

func FuzzJSONStringChunks(f *testing.F) {
	p := exampleJSONStrings(f)
	for _, s := range []string{"\\u004bey\"", "a..\\\"b\"", "📙\"", "\\ud83d\\udcd9\"", "\\u00\\n\""} {
		f.Add([]byte(s), uint16(2))
	}
	f.Fuzz(func(t *testing.T, b []byte, cut uint16) {
		if len(b) > 4096 {
			t.Skip()
		}
		checkJSONString(t, p, b, int(cut)%(len(b)+1))
	})
}

// The action byte and its lookahead can belong to another field. Neither
// may contribute tags to the preceding run. The full eight-byte quote
// context must also survive a split at any point in that run.
func TestJSONStringRunBoundaries(t *testing.T) {
	spec := JSONStringSpec{BeforeEscapedQuote: "12345678"}
	spec.RawTags['a'], spec.RawTags['8'], spec.RawTags['\\'] = 0x8000, 1, 2
	spec.RawTags['Z'], spec.RawTags['"'], spec.RawTags['n'] = 4, 8, 16
	p, err := CompileJSONStrings(spec)
	if err != nil {
		t.Fatal(err)
	}
	for pad := 1; pad <= 12; pad++ {
		a := strings.Repeat("a", pad)
		raw := []byte(a + `\n12345678\"` + a + `"ZZZ`)
		want := []byte(a + "\n12345678\"" + a)
		for _, size := range []int{0, pad, len(want)} {
			dst := make([]byte, size)
			f := p.Read(raw, dst)
			if !f.Closed || !f.BeforeQuote || f.Bytes != len(want) || f.End != len(raw)-4 ||
				f.Tags != 0x8003 || (f.Status&Overflow != 0) != (size < len(want)) || !bytes.Equal(dst, want[:size]) {
				t.Fatalf("pad=%d size=%d facts=%+v output=%q", pad, size, f, dst)
			}
			for cut := 0; cut <= len(raw); cut++ {
				var r JSONStringReader
				clear(dst)
				if err := r.Reset(p, 17, dst); err != nil {
					t.Fatal(err)
				}
				var got JSONString
				n, done, err := r.Next(raw[:cut], false, &got)
				if err == nil && !done {
					var m int
					m, done, err = r.Next(raw[n:], true, &got)
					n += m
				}
				got.Start -= 17
				got.End -= 17
				if err != nil || !done || n != f.End+1 || got != f || !bytes.Equal(dst, want[:size]) {
					t.Fatalf("pad=%d size=%d cut=%d used=%d facts=%+v err=%v", pad, size, cut, n, got, err)
				}
			}
		}
	}
}

func TestJSONStringRawPrefixLanes(t *testing.T) {
	var spec JSONStringSpec
	for i := range spec.RawTags {
		spec.RawTags[i] = 1 << (i & 15)
	}
	p, err := CompileJSONStrings(spec)
	if err != nil {
		t.Fatal(err)
	}
	for lane := 0; lane < 8; lane++ {
		for c := 0; c < 256; c++ {
			b := []byte("12345678abcdefgh\"tail")
			b[8+lane] = byte(c)
			var tags uint32
			end := 0
			for ; end < len(b) && p.raw[b[end]]&jsonTextStop == 0; end++ {
				tags |= p.raw[b[end]]
			}
			if got, mask := p.rawPrefix(b); got != end || mask != tags {
				t.Fatalf("lane %d byte %x got %d/%x want %d/%x", lane, c, got, mask, end, tags)
			}
		}
	}
}
