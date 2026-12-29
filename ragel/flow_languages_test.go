package ragel

import (
	"bytes"
	"encoding/base64"
	"math/rand"
	"testing"
)

func languageWords(t *testing.T) *LiteralMask {
	t.Helper()
	terms, err := CompileLiteralMask([]LiteralBit{
		{Text: "ab"}, {Bit: 1, Text: "cd"}, {Bit: 2, Text: "az"}, {Bit: 3, Text: "a+b"}, {Bit: 4, Text: "start:"}, {Bit: 78, Text: "abcz"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return terms
}

func TestLanguageProjectionBranches(t *testing.T) {
	esc, err := CompileEscapePlan(EscapeOptions{
		Hex8: "xX", Hex16: "uU", ByteOnly: true, KeepUnknown: true,
		Codes: []EscapeCode{{'n', '\n', 0}, {'\\', '\\', 0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	form := CompilePercentPlan(PercentOptions{PlusAsSpace: true, AllowMalformed: true})
	var omit [4]uint64
	omit[0] = 1<<' ' | 1<<'+'
	terms := languageWords(t)
	views := []LanguageView{
		{Escape: esc}, {Parent: 1, Escape: esc},
		{Percent: form}, {Parent: 3, Omit: omit},
		{Parent: 2, DropOpen: "[[", DropClose: "]]]"},
	}
	p, err := CompileLanguages(LanguageSpec{Terms: terms, Views: views, MaxStates: 64, Forms: []string{"[a-z]+[+]b", "[aA]b"}})
	if err != nil {
		t.Fatal(err)
	}
	views[0] = LanguageView{}
	e := func(data []byte) []byte {
		v, _, ok := esc.Decode(make([]byte, 0, len(data)), data, nil)
		if !ok {
			t.Fatal("non-total reference")
		}
		return v
	}
	clean := func(data []byte) []byte {
		var result []byte
		for len(data) != 0 {
			a, b, open := bytes.Cut(data, []byte("[["))
			result = append(result, a...)
			if !open {
				break
			}
			_, data, _ = bytes.Cut(b, []byte("]]]"))
		}
		return result
	}
	var r languageCursor
	check := func(src []byte) {
		t.Helper()
		r.reset(p)
		for _, b := range src {
			r.push(b)
		}
		if _, ok := r.facts(0, len(src)); ok {
			t.Fatal("accepted an open view")
		}
		r.finish()
		r.finish()
		f, ok := form.Decode(make([]byte, 0, len(src)), src, nil)
		if !ok {
			t.Fatal("non-total transport")
		}
		single := e(src)
		double := e(single)
		shrink := bytes.ReplaceAll(bytes.ReplaceAll(f, []byte("+"), nil), []byte(" "), nil)
		for i, data := range [][]byte{src, single, double, f, shrink, clean(double)} {
			got, ok := r.facts(i, len(src))
			if !ok {
				t.Fatal("missing view", i)
			}
			var want [4]uint64
			for _, b := range data {
				want[b>>6] |= 1 << (b & 63)
			}
			lo, hi := terms.Matches(data)
			if got.Mask != want || got.SourceBytes != len(src) || got.Bytes != len(data) || got.Terms != [2]uint64{lo, hi} || (got.Forms&2 != 0) != (bytes.Contains(data, []byte("ab")) || bytes.Contains(data, []byte("Ab"))) {
				t.Fatalf("view %d of %q: width %d want %d or incorrect lexical projection", i, src, got.Bytes, len(data))
			}
			if _, ok := r.facts(i, len(src)+1); ok {
				t.Fatal("accepted different source width")
			}
		}
	}
	for _, s := range []string{"", "a\\", "ab\\u00", "a\\x62c\\u007a", "ab%2b%63%64", "a[[a]]]]a+\\x62b", "a[[z\\x41]]]\\\\x62", "a+%62+z", "a%+z", "a[[", "a\\x5b[zzz]]]b"} {
		check([]byte(s))
	}
	rng := rand.New(rand.NewSource(243))
	alphabet := []string{"a", "b", "c", "d", "z", " ", "+", "%", "%62", "%2b", "\\", "\\x", "\\u0", "\\x41", "\\u007a", "x62", "\\\\", "\\b", "[[", "]", "]]]", "[", "\x00", "\xff"}
	for i := 0; i < 4000; i++ {
		data := make([]byte, 0, 96)
		n := rng.Intn(45)
		for j := 0; j < n; j++ {
			data = append(data, alphabet[rng.Intn(len(alphabet))]...)
		}
		check(data)
	}
	r.reset(p)
	for _, b := range []byte("abc") {
		r.push(b)
	}
	if r.active != 1 {
		t.Fatalf("unchanged branches were not shared: %x", r.active)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		r.reset(p)
		for _, b := range []byte("a[[abc]]]\\\\x62%20b") {
			r.push(b)
		}
		r.finish()
	}); allocs != 0 {
		t.Fatalf("reused reduction allocated %.1f", allocs)
	}
}

func TestLanguageSpanAndRadix(t *testing.T) {
	forms, err := CompileASCIIClassifier([]string{"[a-z]+", "cd"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	words := languageWords(t)
	span := LanguageSpan{After: 1 << 4, Whole: forms}
	span.Stops[0] = 1 << ';'
	scope := LanguageScope{Begin: [4]uint64{1 << '<'}, End: [4]uint64{1 << '>'}}
	encoded := base64.RawURLEncoding.EncodeToString([]byte("abcz"))
	spec := RadixSeries{Lead: encoded[:3], Separator: '.', Min: 4, Max: 10, Classes: words}
	spec.RejectBefore['a'>>6] = 1 << ('a' & 63)
	p, err := CompileLanguages(LanguageSpec{Terms: words, Span: &span, Scope: &scope, Radix: &spec})
	if err != nil {
		t.Fatal(err)
	}
	span.After = 0
	scope.Begin[0] = 0
	spec.Max = 0
	var r languageCursor
	read := func(s string) LanguageFacts {
		r.reset(p)
		for _, b := range []byte(s) {
			r.push(b)
		}
		r.finish()
		got, ok := r.facts(0, len(s))
		if !ok {
			t.Fatal("missing facts")
		}
		return got
	}
	if got := read("cd<ab>start:ab;start:cd"); got.Span.Count != 2 || got.Span.Some != 3 || got.Span.All != 1 || got.Scoped[0] != 1 {
		t.Fatalf("non-independent spans: %+v", got)
	}
	if got := read("start:cd;start:\xff"); got.Span.All != 0 || got.Span.Some != 3 {
		t.Fatal(got)
	}
	if got := read(encoded + ".abcd.a").Radix; !got.Valid || !got.Tail || got.Decoded != 4 || got.Body != 4 || got.Terms[1] != (1<<14) {
		t.Fatal(got)
	}
	if got := read(encoded + ".abcd.").Radix; !got.Valid || got.Tail {
		t.Fatal(got)
	}
	for _, s := range []string{encoded + "aaa.abcd.", encoded + "%.abcd.", encoded + ".abcd", "a" + encoded + ".abcd.", encoded + "aaaaaaaa.abc."} {
		if read(s).Radix.Valid {
			t.Fatal("invalid frame accepted")
		}
	}
}

func TestLanguageHeadReduction(t *testing.T) {
	terms := languageWords(t)
	pattern, err := CompileASCIIClassifier([]string{"(?s:.*)ab"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	start, err := CompileASCIIClassifier([]string{"(?s:.*)abc", "(?s:.*)Z", "(?s:.*)YWJj", "(?s:.*)XYZ"}, 48)
	if err != nil {
		t.Fatal(err)
	}
	h := LanguageHead{Starts: start, Capture: &RadixCapture{Open: 4, Again: 8, Terms: terms, Form: pattern}}
	h.Continue[1] = 1 << ('z' & 63)
	p, err := CompileLanguages(LanguageSpec{Terms: terms, Prefix: &h})
	if err != nil {
		t.Fatal(err)
	}
	var r languageCursor
	run := func(s string) LanguageFacts {
		r.reset(p)
		for _, b := range []byte(s) {
			r.push(b)
		}
		r.finish()
		f, _ := r.facts(0, len(s))
		return f
	}
	if run("Z!").Prefix != 0 || run("Zz").Prefix != 1 || run("abc").Prefix != 1 {
		t.Fatal("incorrect suffix length")
	}
	if got := run("YWJjeg!").Embedded; !got.Seen || got.Bytes != 4 || got.Status != 0 || got.Forms != 1 || got.Terms[1] != 1<<14 {
		t.Fatal(got)
	}
	if got := run("YWJjeg!XYZ").Embedded; got.Status&Pending == 0 {
		t.Fatal("lost competing record")
	}
}
func TestLanguagePlanRejectsAmbiguousDefinitions(t *testing.T) {
	for _, v := range []LanguageView{{}, {Parent: 1, Omit: [4]uint64{1}}, {DropClose: "]"}, {Percent: CompilePercentPlan(PercentOptions{})}, {DropOpen: "[", DropClose: "]", Omit: [4]uint64{1}}} {
		if _, err := CompileLanguages(LanguageSpec{Terms: languageWords(t), Views: []LanguageView{v}}); err == nil {
			t.Fatal("invalid branch accepted")
		}
	}
}

func TestFormOrderAndPerViewEscapeLeads(t *testing.T) {
	e, err := CompileEscapePlan(EscapeOptions{Hex8: "xX", ByteOnly: true, KeepUnknown: true, Codes: []EscapeCode{{'n', '\n', 0}, {'\\', '\\', 0}}})
	if err != nil {
		t.Fatal(err)
	}
	spec := LanguageSpec{
		Forms: []string{"ab", "b", "z"}, MaxStates: 32,
		Orders: []FormOrder{{First: 1, Last: 2}, {First: 1, Last: 2, Coincident: true}, {First: 1, Last: 4}},
		Views:  []LanguageView{{Escape: e}, {Parent: 1, Escape: e}},
	}
	p, err := CompileLanguages(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Orders[0].First = 8
	if _, err = CompileLanguages(spec); err == nil {
		t.Fatal("accepted undeclared predecessor")
	}
	var r languageCursor
	for _, tc := range []struct {
		input    string
		order    [3]uint64
		one, two byte
	}{
		{"zab", [3]uint64{2, 2, 2}, 0, 0},
		{"abz", [3]uint64{6, 6, 6}, 0, 0},
		{"abbz", [3]uint64{7, 7, 7}, 0, 0},
		{"a\\x62z", [3]uint64{0, 6, 6}, 'x', 0},
		{"a\\\\x62z", [3]uint64{0, 0, 6}, '\\', 'x'},
		{"ab\\\\n", [3]uint64{2, 2, 2}, '\\', 'n'},
		{"\\n", [3]uint64{}, 'n', 0},
		{"a\\", [3]uint64{}, 0, 0},
		{"ab", [3]uint64{2, 2, 2}, 0, 0},
	} {
		r.reset(p)
		for i := 0; i < len(tc.input); i++ {
			r.push(tc.input[i])
		}
		r.finish()
		for i, code := range [3]byte{0, tc.one, tc.two} {
			f, ok := r.facts(i, len(tc.input))
			var want [4]uint64
			if code != 0 {
				want[code>>6] |= 1 << (code & 63)
			}
			if !ok || f.Ordered != tc.order[i] || f.EscapeLeads != want || code != 0 && !f.Escaped(code) {
				t.Fatalf("%q view %d, ordered %d leads %x", tc.input, i, f.Ordered, f.EscapeLeads)
			}
		}
	}
}

func TestLanguageWordStart(t *testing.T) {
	spec := LanguageSpec{Forms: []string{"ab", "ab"}, WordStart: 1, MaxStates: 24}
	p, err := CompileLanguages(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.WordStart = 4
	if _, err := CompileLanguages(spec); err == nil {
		t.Fatal("out-of-range word mask")
	}
	var r languageCursor
	for _, tc := range []struct {
		value string
		want  uint64
	}{
		{"ab", 3}, {"~ab", 3}, {"_ab", 2}, {"fab", 2}, {"7ab", 2}, {"🫖ab", 3}, {"ab ab", 3}, {"a_ab ab", 3}, {"a_ab", 2},
	} {
		r.reset(p)
		for j := 0; j < len(tc.value); j++ {
			r.push(tc.value[j])
		}
		r.finish()
		if f, ok := r.facts(0, len(tc.value)); !ok || f.Forms != tc.want {
			t.Errorf("%q forms=%d ok=%v", tc.value, f.Forms, ok)
		}
	}
}
