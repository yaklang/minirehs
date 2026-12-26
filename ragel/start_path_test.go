package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func compareStartPath(t *testing.T, plan *StartPlan, paths *PathPlan, text string, cuts ...int) {
	t.Helper()
	const base = 127
	raw := []byte(text)
	var a, b StartReader
	var got, want StartLine
	var pref PathPrefix
	_ = a.Reset(plan, base, false)
	_ = b.Reset(plan, base, false)
	_ = pref.Reset(paths)
	pos := 0
	for k, stop := range append(cuts, len(raw)) {
		chunk, final := raw[pos:stop], k == len(cuts)
		n, ok, err := a.NextPath(chunk, final, &got, &pref)
		m, done, other := b.Next(chunk, final, &want)
		if err != nil || other != nil || n != m || ok != done || got != want || a.Status() != b.Status() {
			t.Fatalf("%q cuts %v at %d: used %d/%d got %+v want %+v, errors %v/%v", text, cuts, stop, n, m, got, want, err, other)
		}
		pos += n
		if ok {
			break
		}
	}
	if got.Next != base+pos {
		t.Fatal(text, "bad offset", got)
	}
	path := raw[want.PathStart:want.PathEnd]
	var r PathReader
	_ = r.Reset(paths, 0)
	for {
		var x, y PathSegment
		before := pref.Facts().Bytes
		ok, err := pref.Next(path, &x)
		_, more, other := r.Next(path[r.Facts().Bytes:], true, &y)
		if err != nil || other != nil || x != y || ok != more || pref.Facts().Bytes < before {
			t.Fatalf("%q cuts %v: %+v %+v, errors %v/%v", text, cuts, x, y, err, other)
		}
		if !ok || !x.More {
			break
		}
	}
	if pref.Facts() != r.Facts() || pref.Facts().Bytes != len(path) {
		t.Fatal(text, cuts, pref.Facts(), r.Facts())
	}
}

func TestStartPathCuts(t *testing.T) {
	paths, err := CompilePathSchema(pathDecisionSchema())
	if err != nil {
		t.Fatal(err)
	}
	percent, _ := CompileLiteralMask([]LiteralBit{{0, "%20"}})
	terms, _ := CompileLiteralMask([]LiteralBit{{0, "cat"}, {1, "leaf"}, {2, "g?ref"}})
	r := rand.New(rand.NewSource(3))
	for _, mask := range []*LiteralMask{nil, percent, terms} {
		start, err := CompileStartPlan(StartSpec{Methods: []string{"GET", "HEAD"}, Target: mask, TargetSkip: 1, TargetLimit: 40})
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{
			"", "GET ", "GET /", "HEAD    /cAtalog/Tag/item HTTP/1.0\r\nmore",
			"GET /catalog/tag?ref=/leaf HTTP/1.1\r\nextra", "get /a%20b///c/ HTTP/1.1\n",
			"GET /cafÉ/蓝/图 HTTP/2", "GET /a/b/c/d/e/f/g/h/leaf/ HTTP/1.1\r\n",
			"GET /" + strings.Repeat("a", 42) + "%20b HTTP/1.1\r\n",
			"GET http://example.test/guide?a=1 HTTP/1.1\r\n", "GET https://example.test?name=cat HTTP/1.1",
			"GET /book title HTTP/1.1\n", "GET /x  HTTP/1.1\n", "GET /one/two\tHTTP/1.1\n",
			"GET /tail\r", "GET /item\r\n", "GET /head\rtitle HTTP/1.1\n",
			"GET /data HTTP/3", "GET /?q=blue HTTP/1.1\r\n", "GET /page HTTP/1.1   \n",
			"GET\t/a HTTP/1.1\n", " /note HTTP/1.0\n", "notes",
		} {
			for cut := 0; cut <= len(text); cut++ {
				compareStartPath(t, start, paths, text, cut)
			}
			var cuts []int
			for cut := 0; cut < len(text); cut += 1 + r.Intn(5) {
				cuts = append(cuts, cut)
			}
			compareStartPath(t, start, paths, text, cuts...)
		}
	}
}

func TestStartPathResume(t *testing.T) {
	p, _ := CompileStartPlan(StartSpec{Methods: []string{"GET"}})
	paths, err := CompilePathSchema(pathDecisionSchema())
	if err != nil {
		t.Fatal(err)
	}
	var prefix PathPrefix
	var r StartReader
	var e StartLine
	var seg PathSegment
	if prefix.Reset(nil) == nil {
		t.Fatal("nil plan")
	}
	_ = prefix.Reset(paths)
	_ = r.Reset(p, startUnset-1, false)
	if _, _, err := r.NextPath([]byte("ab"), true, &e, &prefix); err == nil {
		t.Fatal("overflow")
	}
	for _, tc := range []struct{ text, prefix string }{
		{"GET /one/two/three?q=1 HTTP/1.1\r\n", "/one/two/three"},
		{"GET /a/b/c/d/extra/last HTTP/1.1\r\n", "/a/b/c/d/e"},
		{"GET /one/two title HTTP/1.1\n", "/one/two"},
		{"GET http://example.test/news HTTP/1.1\n", ""},
		{"GET / HTTP/1.1\n", "/"},
	} {
		raw := []byte(tc.text)
		_ = prefix.Reset(paths)
		_ = r.Reset(p, 0, false)
		for i := range raw {
			if _, ok, err := r.NextPath(raw[i:i+1], false, &e, &prefix); err != nil || ok != (i == len(raw)-1) {
				t.Fatal(tc.text, i, err)
			}
		}
		if prefix.Facts().Bytes != len(tc.prefix) {
			t.Fatal(tc.text, prefix.Facts().Bytes, tc.prefix)
		}
		path := raw[e.PathStart:e.PathEnd]
		if prefix.Facts().Bytes > 0 {
			if _, err := prefix.Next(nil, &seg); err == nil {
				t.Fatal("short path")
			}
		}
		for {
			ok, err := prefix.Next(path, &seg)
			if err != nil {
				t.Fatal(tc.text, err)
			}
			if !ok || !seg.More {
				break
			}
		}
		if prefix.Facts().Bytes != len(path) {
			t.Fatal(tc.text, prefix.Facts())
		}
		if _, err := prefix.Next(path, &seg); err == nil {
			t.Fatal("double final")
		}
	}
}

func TestStartPathTargetWindows(t *testing.T) {
	paths, err := CompilePathSchema(pathDecisionSchema())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		word, path  string
		skip, limit int
		hit         bool
	}{
		{"%20", "/a%20b", 1, 6, true},
		{"%20", "/a%20bb", 1, 6, false},
		{"%20", "/a%20b", 3, 6, false},
		{"g?ref", "/catalog?ref=leaf", 1, 0, true},
		{"/", "/item", 1, 0, false},
		{"?", "/item?title=book", 0, 0, true},
		{"%20", "/item?title=green%20tea" + strings.Repeat("a", 70), 1, 0, true},
		{"%20", "/item?title=green%20tea" + strings.Repeat("a", 70), 1, 18, false},
		{"%20", "/item?title=green%21tea" + strings.Repeat("a", 70), 1, 0, false},
		{"cat", "/item?title=" + strings.Repeat("x", 30) + "CAT", 1, 0, true},
		{"%20", "/a/b/c/d/e/f/g?note=one%20two", 1, 0, true},
	} {
		target, err := CompileLiteralMask([]LiteralBit{{0, tc.word}})
		if err != nil {
			t.Fatal(err)
		}
		p, err := CompileStartPlan(StartSpec{Methods: []string{"GET"}, Target: target, TargetSkip: tc.skip, TargetLimit: tc.limit})
		if err != nil {
			t.Fatal(err)
		}
		wire := "GET " + tc.path + " HTTP/1.1\r\nHost: example.test\r\n"
		var line StartLine
		p.Split([]byte(wire), false, &line)
		if line.TargetHit != tc.hit {
			t.Fatal(tc, line.TargetHit)
		}
		for cut := 0; cut <= len(wire); cut++ {
			compareStartPath(t, p, paths, wire, cut)
		}
	}
}

func TestStartPathIsolation(t *testing.T) {
	request, response := exampleHTTPMessage(t, false), exampleHTTPMessage(t, true)
	paths, err := CompilePathSchema(pathDecisionSchema())
	if err != nil {
		t.Fatal(err)
	}
	var h HTTPHead
	var prefix PathPrefix
	var line StartLine
	var seg PathSegment
	data := []byte("GET /catalog/tag/title HTTP/1.1\r\nmore")
	status := []byte("HTTP/1.1 204 Ready\r\nmore")
	for _, mode := range []string{"off", "response", "chunked input"} {
		h.SplitStartPath(request, data, &line, paths, &prefix)
		if prefix.Facts().Exports == 0 || prefix.count == 0 {
			t.Fatal("no directories")
		}
		switch mode {
		case "off":
			h.SplitStartPath(request, data, &line, nil, &prefix)
		case "response":
			h.SplitStartPath(response, status, &line, paths, &prefix)
			if line.Code != 204 {
				t.Fatal(line)
			}
		default:
			var r StartReader
			_ = r.Reset(response.start, 0, true)
			_, _, _ = r.NextPath(status[:3], false, &line, &prefix)
			_, _, _ = r.NextPath(status[3:], true, &line, &prefix)
			if line.Code != 204 {
				t.Fatal(line)
			}
		}
		if prefix.Facts() != (PathFacts{}) || prefix.count != 0 {
			t.Fatal(mode, "stale facts")
		}
		if _, err := prefix.Next(data, &seg); err == nil {
			t.Fatal(mode, "stale cursor")
		}
	}
}

func TestStartPathAllocations(t *testing.T) {
	plan := exampleHTTPMessage(t, false)
	paths, err := CompilePathSchema(pathDecisionSchema())
	if err != nil {
		t.Fatal(err)
	}
	wire := []byte("GET /catalog/tag/a/b/c/d/leaf?ref=page HTTP/1.1\r\nmore")
	n := testing.AllocsPerRun(50, func() {
		var head HTTPHead
		var line StartLine
		var prefix PathPrefix
		var seg PathSegment
		src, _ := head.SplitStartPath(plan, wire, &line, paths, &prefix)
		path := src[line.PathStart:line.PathEnd]
		for {
			ok, err := prefix.Next(path, &seg)
			if err != nil {
				panic(err)
			}
			if !ok || !seg.More {
				break
			}
		}
		if prefix.Facts().Bytes != len(path) {
			panic("incomplete path")
		}
	})
	if n != 0 {
		t.Fatalf("allocations per request: %g", n)
	}
}

// A complete method and a full directory batch can both bypass general
// framing. Compare their combined output with the independent readers,
// including cuts inside the first word and a literal spanning the query.
func TestStartPathMethodAndDeferredTail(t *testing.T) {
	paths, err := CompilePathSchema(pathDecisionSchema())
	if err != nil {
		t.Fatal(err)
	}
	percent, err := CompileLiteralMask([]LiteralBit{{91, "%20"}})
	if err != nil {
		t.Fatal(err)
	}
	terms, err := CompileLiteralMask([]LiteralBit{{0, "GET"}, {74, "e?ref"}, {127, "leaf"}})
	if err != nil {
		t.Fatal(err)
	}
	methods := []string{"G", "GET", "GETS", "OPTIONS", "PROPFIND"}
	for _, spec := range []StartSpec{
		{},
		{Methods: methods, Target: percent, TargetSkip: 1, TargetLimit: 24},
		{Methods: methods, Target: terms},
	} {
		start, err := CompileStartPlan(spec)
		if err != nil {
			t.Fatal(err)
		}
		check := func(text string) {
			t.Helper()
			compareStartPath(t, start, paths, text)
			for i := len(text); i >= 0; i-- {
				compareStartPath(t, start, paths, text, i, i)
			}
		}
		const prefix = "/a/b/c/d/"
		for _, method := range []string{"G", "gEt", "GETS", "opTions", "PROPFIND", "A-B", "A:B", "mÉ", "GET\t", "GET  ", ""} {
			check(method + " " + prefix + "e?ref=one HTTP/1.1\r\nTitle: next")
		}
		for pad := 0; pad < 8; pad++ {
			// Move the first query and percent delimiter across all word lanes.
			base := "GET " + prefix + "e" + strings.Repeat("z", pad)
			check(base + "?ref=blue%20sky?view=day HTTP/1.0\n")
			check(base + "%20leaf?ref=x HTTP/1.1\r\n")
		}
		for _, tail := range []string{"?", "e?ref\r", "e?ref\tHTTP/2\n", "e part HTTP/1.1\r\r\n", "e\rnote?ref HTTP/1.1\n", "e\x00note?ref", "e//leaf HTTP/1.1\n"} {
			check("GET " + prefix + tail)
		}
	}
}
