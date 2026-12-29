package ragel

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

func sampleHTTP(t testing.TB) *HTTPPlan {
	t.Helper()
	h, err := CompileHeaderPlan(HeaderSpec{
		Keys:  []HeaderKey{{"content-length", 1, 0}, {"transfer-encoding", 2, 0}, {"content-type", 3, 0}, {"notes", 4, 0}, {"other", 5, 0}},
		Marks: []HeaderMark{{[]Role{2, 3, 4}, "=,\x00", 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := CompileLiteralMask([]LiteralBit{{0, "road"}, {65, "road "}, {127, "way"}})
	start, _ := CompileStartPlan(StartSpec{Methods: []string{"GET", "POST"}})
	p, err := CompileHTTPPlan(HTTPSpec{Start: start, Headers: h, Length: 1, Transfer: 2, ContentType: 3, Media: exampleMedia(t), Terms: map[Role]*LiteralMask{4: a}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHTTPPlanCompile(t *testing.T) {
	p := sampleHTTP(t)
	for _, bad := range []HTTPSpec{
		{}, {Start: p.start, Headers: p.headers, Length: 33},
		{Start: p.start, Headers: p.headers, Length: 1, Transfer: 1},
		{Start: p.start, Headers: p.headers, ContentType: 3},
		{Start: p.start, Headers: p.headers, Media: p.media},
		{Start: p.start, Headers: p.headers, Terms: map[Role]*LiteralMask{1: nil}},
		{Start: p.start, Headers: p.headers, Terms: map[Role]*LiteralMask{0: httpTransferWords}},
	} {
		if _, err := CompileHTTPPlan(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	var r HTTPHeaderReader
	var f HeaderEvent
	var c HTTPControl
	if r.Reset(p, math.MaxInt, -1) != nil {
		t.Fatal("reset")
	}
	if _, _, err := r.Next([]byte("x"), false, &f, &c); err == nil {
		t.Fatal("offset overflow")
	}
}

func checkHTTPControl(t testing.TB, p *HTTPPlan, b []byte, cut, limit int) {
	t.Helper()
	var a, bf HeaderLine
	var scratch, ref [64]byte
	var want HTTPControl
	line, rest, low := p.SplitHeader(b, scratch[:], true, limit, &a, &want)
	wline, wrest, wlow := p.headers.Split(b, ref[:], true, &bf)
	if a != bf || !bytes.Equal(line, wline) || !bytes.Equal(rest, wrest) || !bytes.Equal(low, wlow) {
		t.Fatalf("header %q %+v != %+v", b, a, bf)
	}
	val := a.Value(line)
	switch want.Kind {
	case HTTPSetCookie:
		r := p.attributes.Reader()
		var part SetCookiePart
		var facts SetCookieFacts
		for {
			n, ok := r.Next(val, true, &part)
			if !ok {
				break
			}
			val = val[n:]
			if part.Control || part.Unbalanced || part.BadName || part.Primary && part.Equal < 0 {
				facts.Malformed++
			}
			if !part.Primary && part.End > part.Start {
				facts.Attributes++
				if part.Duplicate {
					facts.Duplicates++
				}
			}
		}
		if facts != want.SetCookie {
			t.Fatalf("line %q: %+v want %+v", b, want.SetCookie, facts)
		}
	case HTTPMedia:
		var m MediaReader
		var wf MediaFacts
		folded := make([]byte, len(val))
		m.Reset(p.media, a.ValueStart, folded)
		m.Feed(val)
		m.End(&wf)
		dst := make([]byte, len(val))
		if want.Media != wf || !want.CopyMedia(dst, val) || !bytes.Equal(dst, folded) {
			t.Fatalf("media %q %+v != %+v", b, want.Media, wf)
		}
	case HTTPLength:
		n := 0
		bad, large := false, false
		for _, ch := range val {
			if ch < '0' || ch > '9' {
				bad = true
				break
			}
			if !large {
				d := int(ch - '0')
				if n > (math.MaxInt-d)/10 {
					large, n = true, math.MaxInt
					continue
				}
				n = n*10 + d
				large = limit >= 0 && n > limit
			}
		}
		if n != want.Length || bad != want.InvalidLength || large != want.TooLarge || (len(val) > 1 && val[0] == '0') != want.LeadingZero {
			t.Fatalf("length %q got %d %v %v want %d %v %v", b, want.Length, want.InvalidLength, want.TooLarge, n, bad, large)
		}
	case HTTPTransfer, HTTPLiterals:
		m := p.actions[a.ID].terms
		x, y := m.Matches(val)
		if x != want.Lo || y != want.Hi {
			t.Fatalf("terms %q", b)
		}
		if want.Kind == HTTPTransfer {
			raw := line[a.Delimiter+1:]
			ctl := false
			for _, c := range raw {
				ctl = ctl || c < 0x20
			}
			_, low := asciiMediaReference(val)
			if want.ControlByte != ctl || want.DoubleSpace != bytes.HasPrefix(raw, []byte("  ")) || want.TrailingSpace != bytes.HasSuffix(raw, []byte(" ")) ||
				want.ContainsChunked != bytes.Contains(low, []byte("chunked")) || want.Chunked != (string(low) == "chunked") || want.Identity != (string(low) == "identity") {
				t.Fatalf("transfer %q %+v", b, want)
			}
		}
	}
	var r HTTPHeaderReader
	var e HeaderEvent
	var got HTTPControl
	r.Reset(p, 0, limit)
	total := 0
	for i, part := range [][]byte{b[:cut], nil, b[cut:]} {
		n, ok, err := r.Next(part, i == 2, &e, &got)
		total += n
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			if total != len(b)-len(rest) || e.HeaderIdentity != a.HeaderIdentity || e.HasNUL != a.HasNUL || e.End != len(line) || e.ValueStart != a.ValueStart || e.ValueEnd != a.ValueEnd || e.ValueTags != a.ValueTags || got != want {
				t.Fatalf("cut %d input %q: %+v %+v / %+v %+v", cut, b, e, a, want, got)
			}
			return
		}
	}
	if len(b) > 0 {
		t.Fatal("uncommitted input")
	}
}

func TestHTTPControlEveryCut(t *testing.T) {
	p := sampleHTTP(t)
	for _, s := range []string{
		"Content-Length: 001\r\nlater", "Content-Length:\r\r\n", "Content-Length: 3 0", "Content-Length :\t92\r1",
		"Content-Length: 9999999999999999999999999999\r\n", "Content-Length: 999999999bad\r\n",
		"Transfer-Encoding: Chunked\r\n", "transfer-encoding:  identITY \r\n", "transfer-encoding: \tchunked, a\r b\r\n",
		"Content-type:\tAPPLICATION/JSON \r\n", "CONTENT-type:   \r\r\n", "content-type: \rx/abc+json;x=\"a b\"  \t\n",
		"content-type: text/plain;z=" + strings.Repeat("UPdown ", 18) + "\r\n",
		"Notes: Road \r\n", "Notes: road way\x00", "Notes:  WAY ROAD\r\n \r\n",
		"Other: hello\r\n", "X \r:(zz)\r\n", "broken\r\n", "\r\n",
	} {
		for _, limit := range []int{-1, 15} {
			for cut := 0; cut <= len(s); cut++ {
				checkHTTPControl(t, p, []byte(s), cut, limit)
			}
		}
	}
	data := []byte("Content-Type: application/json\r\n")
	if n := testing.AllocsPerRun(100, func() {
		var r HTTPHeaderReader
		var c HTTPControl
		var e HeaderEvent
		var a HeaderLine
		r.Reset(p, 97, -1)
		r.Next(data, false, &e, &c)
		if c.Media.Start != 97+14 {
			panic("offset")
		}
		p.SplitHeader(data, nil, false, -1, &a, &c)
	}); n != 0 {
		t.Fatalf("allocated %g", n)
	}
}

func FuzzHTTPControl(f *testing.F) {
	p := sampleHTTP(f)
	f.Add([]byte("0\t123 \r\n"), uint16(1), uint8(17))
	f.Add([]byte("application/json \t\n"), uint16(3), uint8(0))
	f.Fuzz(func(t *testing.T, v []byte, id uint16, at uint8) {
		if len(v) > 1024 {
			return
		}
		field := p.headers.Name(id%5 + 1)
		b := append([]byte(field+":"), v...)
		checkHTTPControl(t, p, b, int(at)%(len(b)+1), 512)
	})
}

func TestHTTPSetCookieControl(t *testing.T) {
	p := sampleHTTP(t)
	attributes, err := CompileSetCookiePlan(SetCookieSpec{Attributes: []string{"path", "secure", "expires"}})
	if err != nil {
		t.Fatal(err)
	}
	s := HTTPSpec{Start: p.start, Headers: p.headers, Response: true, SetCookie: 4, Attributes: attributes}
	h, err := CompileHTTPPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", "  \r", ";", "i=abc; Path=/; Secure; SECURE; expires=Wed, 09 Dec 2037 10:15:47 GMT", "i=\"ok\"; Path=\r\r ;\t ; Secure;", "bad name;Path;Path=\x00", "\r\nNext: y", "t=a; Path \r\t \r=blue; path", "x=\"test; Path=/;\t\r;", "x=;path; path \t \r \t"} {
		b := []byte("Notes: \t" + value + "\r\nOther: a=b; secure\r\n")
		for cut := 0; cut <= len(b); cut++ {
			checkHTTPControl(t, h, b, cut, len(b))
		}
	}
	var f HeaderLine
	var c HTTPControl
	raw := []byte("notes: a=b;secure;path=/;SECURE; x=y\r\n")
	allocs := testing.AllocsPerRun(300, func() { h.SplitHeader(raw, nil, false, -1, &f, &c) })
	if allocs != 0 || c.Kind != HTTPSetCookie || c.SetCookie != (SetCookieFacts{Attributes: 4, Duplicates: 1}) {
		t.Fatalf("allocs %g, facts %+v", allocs, c.SetCookie)
	}
	for _, modify := range []func(*HTTPSpec){
		func(s *HTTPSpec) { s.Response = false }, func(s *HTTPSpec) { s.Attributes = nil },
		func(s *HTTPSpec) { s.SetCookie = 0 }, func(s *HTTPSpec) { s.SetCookie = 88 },
		func(s *HTTPSpec) { s.Length = s.SetCookie },
	} {
		bad := s
		modify(&bad)
		if _, err := CompileHTTPPlan(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestHTTPPlainDictionaryWithColumns(t *testing.T) {
	p := sampleHTTP(t)
	d, err := CompileExactIDs([]string{"one", "one two", "abcdefghijklmnop"}, []uint16{3, 5, 7})
	if err != nil {
		t.Fatal(err)
	}
	values, err := p.headers.CompileValues(map[string]*ExactWords{"other": d})
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithValues(values)
	if err != nil {
		t.Fatal(err)
	}
	q, err := CompileASCIIClassifier([]string{"[a-z]+", "one two", "one.*"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := p.CompileHeaderColumns(HeaderSelection{Role: 5, Form: q, Prefix: q})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"", "one", "one two", "one  two", "abcdefghijklmnop", "one  abcdefghijk", "one\x00two", "ab\xffcd"} {
		raw := []byte("Other: \t" + text + " \t\r\nNext: more\n")
		var h HTTPHead
		h.plan, h.maxLength = p, len(raw)
		var cols HeaderColumns
		cols.Reset(plan)
		if err := h.UseColumns(&cols); err != nil {
			t.Fatal(err)
		}
		var line HeaderLine
		var ctrl HTTPControl
		body, rest, _ := h.OpenHeader(raw, nil, false, &line, &ctrl, nil)
		v, ok := cols.Result()
		want := []byte(text)
		prefix, _ := q.LongestPrefix(want)
		if !ok || !ctrl.ExactKnown || int(ctrl.ExactID) != d.Lookup(want) ||
			v.Forms != q.Classify(want) || v.Prefix != prefix || v.Start != line.ValueStart || v.End != line.ValueEnd ||
			!bytes.Equal(line.Value(body), want) || string(rest) != "Next: more\n" {
			t.Fatalf("plain projection for %q: %+v, exact %d", text, v, ctrl.ExactID)
		}
	}
}

func TestHTTPLengthDictionary(t *testing.T) {
	p := sampleHTTP(t)
	d, err := CompileExactIDs([]string{"0", "012", "1 2", "12"}, []uint16{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	values, err := p.headers.CompileValues(map[string]*ExactWords{"content-length": d})
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithValues(values)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"", "0", "012", "1 2", "12", "12 3", "1\x002", "999999999999999999999999999999"} {
		raw := []byte("Content-Length: \t" + text + " \t\r\nNext: 42\n")
		for _, limit := range []int{-1, 9} {
			checkHTTPControl(t, p, raw, len(raw)/2, limit)
		}
	}
}
