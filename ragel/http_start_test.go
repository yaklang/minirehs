package ragel

import (
	"bytes"
	"strings"
	"testing"
)

func TestStartReaderCuts(t *testing.T) {
	mask, err := CompileLiteralMask([]LiteralBit{{0, "%name"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileStartPlan(StartSpec{Methods: []string{"GET", "POST", "TEST"}, Target: mask, TargetSkip: 1, TargetLimit: 128})
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{
		"GET /a HTTP/1.1\r\nX: y", "gEt\t/b\tHTTP/2\n", "GET /b?with spaces HTTP/1.0\n", "GET http://x@y?a=/ HTTP/1.1\r\r\n",
		"GET /a?b=" + strings.Repeat("x", 50) + "%NaMe HTTP/1.1\n", "TEST https://a?x=%name HTTP/1.1", "GET a\r\rb HTTP/1.0\r", "GET /?" + strings.Repeat("z", 180) + "%name HTTP/3",
		"HTTP/1.1   204 No Content\r\nTail", "HTTP/2 301", "V 20\r\n", "", "\r", "GET   ", "GET /b\tc HTTP/1.1\n", "\r\n", "/xyz?y=4",
	} {
		raw := []byte(in)
		for _, response := range []bool{false, true} {
			var want StartLine
			line, rest := p.Split(raw, response, &want)
			if want.End != len(line) || want.Next != len(raw)-len(rest) {
				t.Fatal(want)
			}
			want.Start += 91
			want.End += 91
			want.Next += 91
			for cut := 0; cut <= len(raw); cut++ {
				var got StartLine
				var r StartReader
				if err := r.Reset(p, 91, response); err != nil {
					t.Fatal(err)
				}
				a, done, err := r.Next(raw[:cut], false, &got)
				if err != nil {
					t.Fatal(err)
				}
				if !done {
					if a != cut || r.Status()&Partial == 0 {
						t.Fatal(cut, a, r.Status())
					}
					k, ok, err := r.Next(raw[cut:], true, &got)
					if err != nil || !ok {
						t.Fatal(err, ok)
					}
					a += k
				}
				if a+91 != got.Next || got != want || r.Status() != got.Status {
					t.Fatalf("%q @%d got %+v want %+v", in, cut, got, want)
				}
				if _, _, err := r.Next(nil, true, &got); err == nil {
					t.Fatal("double final")
				}
			}
		}
	}
}

func TestStartReaderBoundaries(t *testing.T) {
	for _, spec := range []StartSpec{{Methods: []string{""}}, {Methods: []string{"GET", "get"}}, {Methods: []string{"A B"}}, {TargetLimit: -1}} {
		if _, err := CompileStartPlan(spec); err == nil {
			t.Fatal("accepted", spec)
		}
	}
	mask, _ := CompileLiteralMask([]LiteralBit{{0, "%name"}})
	p, _ := CompileStartPlan(StartSpec{Methods: []string{"GET", "PATCH"}, Target: mask, TargetSkip: 1, TargetLimit: 60})
	var r StartReader
	var e StartLine
	if r.Reset(p, -1, false) == nil || r.Reset(nil, 1, false) == nil {
		t.Fatal("invalid plan or offset")
	}
	_ = r.Reset(p, startUnset-1, false)
	if _, _, err := r.Next([]byte("xx"), true, &e); err == nil {
		t.Fatal("offset overflow")
	}
	in := []byte("Get HTTPS://me@host.test?q=/path%Name HTTP/1.1\r\nrest")
	l, tail := p.Split(in, false, &e)
	if !e.RecordLower || e.RecordMethod != "GET" || !e.Supported(true) || !e.TargetHit || !e.HasUserinfo || string(l[e.AuthorityStart:e.AuthorityEnd]) != "host.test" || string(l[e.PathStart:e.PathEnd]) != "/" || string(l[e.QueryStart:e.TargetEnd]) != "q=/path%Name" || string(tail) != "rest" {
		t.Fatal(e)
	}
	for _, tgt := range []string{"%name", "/plain", "/" + strings.Repeat("x", 60) + "%name"} {
		p.Split([]byte("GET "+tgt+" HTTP/1.0\n%name"), false, &e)
		if e.TargetHit || !e.Supported(false) || e.Supported(true) {
			t.Fatal(e)
		}
	}
	p.Split([]byte("get\t/a HTTP/1.1\n"), false, &e)
	if !e.RecordValid || !e.Unusual || !e.RecordLower || !e.Ambiguous || e.Status&(Invalid|Recovered) != (Invalid|Recovered) {
		t.Fatal(e)
	}
	p.Split([]byte("HTTP/2 203 New\r\n"), true, &e)
	if e.Code != 203 || e.Status != 0 {
		t.Fatal(e)
	}
	if n := testing.AllocsPerRun(100, func() { p.Split(in, false, &e) }); n != 0 {
		t.Fatalf("allocations %v", n)
	}
}

func FuzzStartReader(f *testing.F) {
	p, _ := CompileStartPlan(StartSpec{Methods: []string{"GET", "POST"}})
	f.Add([]byte("GET https://example.net/a?q=2 HTTP/1.1\r\nx"), false, uint8(7))
	f.Add([]byte("HTTP/1.1 204 status\n"), true, uint8(3))
	f.Fuzz(func(t *testing.T, b []byte, resp bool, width uint8) {
		var r StartReader
		var got, want StartLine
		_ = r.Reset(p, 0, resp)
		p.Split(b, resp, &want)
		for i := 0; ; {
			end := min(i+int(width)+1, len(b))
			n, ok, err := r.Next(b[i:end], end == len(b), &got)
			if err != nil {
				t.Fatal(err)
			}
			i += n
			if ok {
				if got != want || i != got.Next || got.TargetStart > got.TargetEnd || got.PathEnd > got.TargetEnd || got.PathStart > got.PathEnd || got.End > i || got.End != len(bytes.TrimRight(bytes.SplitN(b, []byte{'\n'}, 2)[0], "\r")) {
					t.Fatal(got, want)
				}
				break
			}
			if i == len(b) || n == 0 {
				t.Fatal("no progress")
			}
		}
	})
}
