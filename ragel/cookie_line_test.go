package ragel

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

func linePlans(t testing.TB) (*HTTPPlan, [2]*CookieGrammar) {
	t.Helper()
	p := sampleHTTP(t)
	h, err := CompileHeaderPlan(HeaderSpec{Keys: []HeaderKey{{"cookie", 1, 0}, {"note", 2, 0}}})
	if err != nil {
		t.Fatal(err)
	}
	hp, err := CompileHTTPPlan(HTTPSpec{Start: p.start, Headers: h, Cookie: 1})
	if err != nil {
		t.Fatal(err)
	}
	spec := cookieTestSchema(t)
	spec.Fragment = Schema{Words: []Word{{ID: 1, Text: " ", Match: WordContains}, {ID: 2, Text: "plain", Match: WordExact}},
		Grammar: Grammar{Rules: []Production{When(1, AnyOf(HasWord(1), HasWord(2)))}}}
	extra := spec.ExtraForms
	spec.ExtraForms = nil
	g, err := CompileCookieSchema(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fragment = Schema{}
	spec.Fields.Forms, spec.Fields.Objects, spec.ExtraForms = nil, nil, extra
	alt, err := CompileCookieSchema(spec)
	if err != nil {
		t.Fatal(err)
	}
	return hp, [2]*CookieGrammar{g, alt}
}

func compareCookieLine(t testing.TB, hp *HTTPPlan, g *CookieGrammar, b []byte) {
	t.Helper()
	var want, got HeaderLine
	var control HTTPControl
	var h HTTPHead
	h.plan, h.maxLength = hp, len(b)
	var ws, gs [32]byte
	front, tail, key := hp.headers.Split(b, ws[:], true, &want)
	cursor := g.CookieHeaders()
	line, rest, lower := h.OpenHeader(b, gs[:], true, &got, &control, &cursor)
	if !cursor.InHeader() || line != nil || rest != nil || !bytes.Equal(lower, key) {
		t.Fatalf("cookie cursor was not selected: %q", b)
	}
	var left, right CookieNames
	original := g.Read(want.Value(front))
	for i := 0; ; i++ {
		var a, c CookieEvent
		extra := i%2 == 0
		more := original.Next(&a, &left, extra)
		if next := cursor.Next(&c, &right, extra); next != more {
			t.Fatalf("event count %d for %q", i, b)
		}
		if !more {
			break
		}
		diff := want.ValueStart - want.Delimiter - 1
		a.Start += diff
		a.End += diff
		if a.Equal >= 0 {
			a.Equal += diff
		}
		if a != c {
			t.Fatalf("event %d in %q got %+v want %+v", i, b, c, a)
		}
	}
	line, rest = h.CloseCookie(b, &got, &cursor)
	if got != want || !bytes.Equal(line, front) || !bytes.Equal(rest, tail) || (rest == nil) != (tail == nil) || cursor.InHeader() || h.Next != len(b)-len(tail) {
		t.Fatalf("line %q got %+v want %+v", b, got, want)
	}
}

func TestCookiePhysicalLine(t *testing.T) {
	p, gs := linePlans(t)
	for _, s := range []string{"", "\x00", " ; ; ;  ", "id=abc; lang=en; plain ", "blue", "a=\x00; b=two", "a=Hello world ; b=2;", "a=ab; a=xyz\t \t", "a=; =a; x", "x=one\r\rtwo", "a=\r\r", "a=é\r", "a=%7B%22item%3D" + strings.Repeat("Y", 32), "a=%257B%2522%253D", "x=" + strings.Repeat("Z", 512) + "\x00\x80", "y=  ; ; z= \r\t ", "a=" + strings.Repeat(" ", 101)} {
		for _, g := range gs {
			for _, tail := range []string{"", "\nNote: clear\n", "\r\nCookie: blue=sky\r\n", "\r\r\nbody"} {
				compareCookieLine(t, p, g, []byte("Cookie:  "+s+tail))
			}
		}
	}
	rng := rand.New(rand.NewSource(17))
	const alphabet = "012abcQR=;\r\t  ;=-_\x00%.\"/:\x85"
	for i := 0; i < 4800; i++ {
		b := []byte("Cookie:  ")
		for n := rng.Intn(173); n > 0; n-- {
			b = append(b, alphabet[rng.Intn(len(alphabet))])
		}
		b = append(b, "\r\nNote: next\r\n"...)
		compareCookieLine(t, p, gs[i%2], b)
	}
}

func TestCloseCookieEarly(t *testing.T) {
	p, gs := linePlans(t)
	raw := []byte("GET / HTTP/1.1\r\nCookie: x=one; y=two; z=three\r\nNote: next\r\n\r\n")
	var h HTTPHead
	var start StartLine
	var f HeaderLine
	var control HTTPControl
	var e CookieEvent
	g := gs[0].CookieHeaders()
	run := func() {
		_, b := h.SplitStart(p, raw, &start)
		h.OpenHeader(b, nil, false, &f, &control, &g)
		if !g.Next(&e, nil, false) {
			panic("missing cookie")
		}
		_, tail := h.CloseCookie(b, &f, &g)
		line, _, _ := h.OpenHeader(tail, nil, false, &f, &control, &g)
		if string(f.Value(line)) != "next" || g.InHeader() {
			panic("cross-field cursor")
		}
	}
	if n := testing.AllocsPerRun(200, run); n != 0 {
		t.Fatalf("%g allocations", n)
	}
}

func FuzzCookiePhysicalLine(f *testing.F) {
	p, gs := linePlans(f)
	f.Add([]byte(" lang=en; aaa=bbb abc \r\nNote: end"))
	f.Add([]byte(" a=one; b=%7B%22Item%3D12%22  \r\n"))
	f.Fuzz(func(t *testing.T, s []byte) {
		if len(s) > 4096 {
			return
		}
		b := append([]byte("Cookie:"), s...)
		for _, g := range gs {
			compareCookieLine(t, p, g, b)
		}
	})
}

func TestEncodedCookieWireBudget(t *testing.T) {
	p, gs := linePlans(t)
	g := gs[0]
	for _, veto := range []string{"(", "\t\r (", "*"} {
		obj, err := CompileEncodedObjectPlan(EncodedObjectSpec{Prefix: "Item", Limit: 40, SingleVeto: veto, RepeatedVeto: "%+"})
		if err != nil {
			t.Fatal(err)
		}
		g.fields.objects = obj
		for _, head := range []string{"%7B%22Item%3D", "%257B%2522%253D", "%7B%22item=", "%7B%22Item%2"} {
			for _, n := range []int{26, 38, 39, 40, 41, 97} {
				for _, tail := range []string{"\r\n", "\t  \r\n", " \t ;more=p\r\n", " \tx\r\n", "\r \r\n", "%2\r\n", "\x00y\r\n", "+\r\n"} {
					b := []byte("Cookie: v=" + head + strings.Repeat("a", n-len(head)) + tail + "Notes: value\r\n")
					compareCookieLine(t, p, g, b)
				}
			}
		}
	}
}
