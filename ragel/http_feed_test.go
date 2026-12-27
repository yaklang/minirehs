package ragel

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// The synthetic head is the byte oracle. In particular no event, Value
// fragment or normalization performed by the reader determines its length.
type headByteCheck struct {
	t                                 *testing.T
	plan                              *HeaderPlan
	head                              string
	base, startLen, seen, line, colon int
	id                                HeaderIdentity
}

func (w *headByteCheck) expect(pos int, c byte, start bool) {
	if w.seen >= len(w.head) || pos != w.base+w.seen || c != w.head[w.seen] || (w.seen < w.startLen) != start {
		w.t.Fatalf("feed divergence at relative byte %d (pos %d, start %t)", w.seen, pos, start)
	}
	w.seen++
}

func (w *headByteCheck) startByte(pos int, c byte) { w.expect(pos, c, true) }

func (w *headByteCheck) headerByte(pos int, c byte, e *HeaderEvent) {
	w.expect(pos, c, false)
	if c == ':' && w.colon < 0 {
		w.colon = pos
		name := strings.Trim(w.head[w.line:pos-w.base], " \t\r")
		w.id = w.plan.Identify([]byte(name))
	}
	if e == nil || e.Start != w.base+w.line || e.Delimiter != w.colon || e.HeaderIdentity != w.id || e.Terminated != (c == '\n') {
		w.t.Fatalf("provisional line identity or boundary at byte %d", w.seen-1)
	}
	if c == '\n' {
		w.line, w.colon, w.id = w.seen, -1, HeaderIdentity{}
	}
}

type feedValueCheck struct {
	id     HeaderIdentity
	pos, n int
	final  bool
}

func checkHeadFeed(t *testing.T, p *HTTPPlan, o HTTPReadOptions, base int, start, headers, body, after string, cut int) {
	t.Helper()
	head := start + headers
	src := []byte(head + body + after)
	w := headByteCheck{t: t, plan: p.headers, base: base, startLen: len(start), head: head, line: len(start), colon: -1}
	var sub, plain HTTPReader
	var values [2][]feedValueCheck
	for k, r := range []*HTTPReader{&sub, &plain} {
		o.Value = func(id HeaderIdentity, pos int, b []byte, final bool) {
			i := pos - base
			if i < 0 || i+len(b) > len(head) || !bytes.Equal(src[i:i+len(b)], b) {
				t.Fatal("value span changed")
			}
			values[k] = append(values[k], feedValueCheck{id, pos, len(b), final})
		}
		if err := r.Reset(p, base, o); err != nil {
			t.Fatal(err)
		}
	}
	sub.bindFeed(&w)
	at := 0
	consume := func(end int, final bool) {
		for !sub.Done() {
			var a, b HTTPEvent
			n, ok, err := sub.Next(src[at:end], final, &a)
			m, valid, other := plain.Next(src[at:end], final, &b)
			if err != nil || other != nil || n != m || ok != valid || a != b || sub.Offset() != plain.Offset() || sub.Done() != plain.Done() ||
				sub.Head() != plain.Head() || sub.Status() != plain.Status() || sub.Opaque() != plain.Opaque() || sub.EntityBytes() != plain.EntityBytes() ||
				!slices.Equal(values[0], values[1]) {
				t.Fatalf("public API divergence at cut %d, byte %d", cut, at)
			}
			at += n
			if w.seen != min(at, len(head)) || sub.Offset() != base+at {
				t.Fatalf("cursor diverged at cut %d, consumed %d, delivered %d", cut, at, w.seen)
			}
			if at == end {
				return
			}
			if n <= 0 {
				t.Fatal("no progress")
			}
		}
	}
	if cut < 0 {
		for end := 1; end <= len(src) && !sub.Done(); end++ {
			consume(end, false)
		}
	} else {
		consume(cut, false)
	}
	consume(len(src), true)
	if !sub.Done() || at != len(head)+len(body) || w.seen != len(head) {
		t.Fatalf("boundary cut=%d consumed=%d delivered=%d", cut, at, w.seen)
	}
	var out HTTPEvent
	if n, ok, err := sub.Next(src[at:], true, &out); n != 0 || ok || err != errGrammarLifecycle || w.seen != len(head) {
		t.Fatal("events after Done")
	}
}

func TestHTTPFeedCuts(t *testing.T) {
	req, resp := exampleHTTPMessage(t, false), exampleHTTPMessage(t, true)
	attrs, err := CompileSetCookiePlan(SetCookieSpec{Attributes: []string{"path", "secure"}})
	if err != nil {
		t.Fatal(err)
	}
	other, err := CompileHTTPPlan(HTTPSpec{Start: resp.start, Headers: resp.headers, Response: true, SetCookie: 4, Attributes: attrs})
	if err != nil {
		t.Fatal(err)
	}
	const (
		request  = "GET /book?view=short HTTP/1.1\r\n"
		response = "HTTP/1.1 200 Fine\r\n"
		next     = "GET /more HTTP/1.1\r\nOther: next\r\n\r\n"
	)
	for _, tc := range []struct {
		name                        string
		p                           *HTTPPlan
		o                           HTTPReadOptions
		start, headers, body, after string
	}{
		{"plain", req, HTTPReadOptions{}, request, "Other:\t blue:two  \r\nNew-Item: 三\r\nNotes: Road way\r\n\r\n", "", next},
		{"fixed", req, HTTPReadOptions{MaxBodyBytes: 2}, request, "Content-Type: text/plain\r\nContent-Length: 4\r\n\r\n", "text", next},
		{"chunked", req, HTTPReadOptions{}, request, "Transfer-Encoding: chunked\r\n\r\n", "3\r\nabc\r\n0\r\nOther: end\r\n\r\n", next},
		{"response", resp, HTTPReadOptions{}, response, "Content-Length: 2\r\nNotes: \t\r\n\r\n", "ok", response},
		{"attributes", other, HTTPReadOptions{}, "HTTP/1.1 204 Done\r\n", "Notes: theme=blue; Path=/\r\n\r\n", "", response},
		{"head", resp, HTTPReadOptions{ResponseTo: "HEAD"}, response, "Content-Length: 8\r\n\r\n", "", response},
		{"until-end", resp, HTTPReadOptions{}, response, "Other: blue\r\n\r\n", "read\r\n", ""},
		{"opaque", req, HTTPReadOptions{MaxBodyBytes: 3}, request, "Content-Length: unknown\r\n\r\n", "note\r\n", ""},
		{"capture", req, HTTPReadOptions{CaptureBody: true}, request, "\r\n", "read\r\n", ""},
		{"recovered", req, HTTPReadOptions{}, "GET /part\r\rway HTTP/1.1\r\r\n", "broken\n:empty\r\n NoTeS\t:  \troad\r\rbook\t\r\nOther: new\x00word\r\n\r\n", "", next},
		{"bounded", req, HTTPReadOptions{MaxFields: 1}, request, "Notes:first\r\nOther: second\r\nThird: \tend\r\n\r\n", "", next},
		{"long", req, HTTPReadOptions{}, request, strings.Repeat("a", 32) + ": note\r\nOther: a" + strings.Repeat("\r", 71) + "b\r\n\r\n", "", next},
		{"bare", req, HTTPReadOptions{}, "GET / HTTP/1.1\n", "Other:\n\n", "", next},
		{"empty", req, HTTPReadOptions{}, "\r\n", "\r\n", "", next},
		{"partial-start", req, HTTPReadOptions{}, "GET /book\r\r", "", "", ""},
		{"partial-value", req, HTTPReadOptions{}, request, "Notes: summer\r\r", "", ""},
		{"partial-name", resp, HTTPReadOptions{}, response, "Unfinished", "", ""},
		{"missing-end", req, HTTPReadOptions{}, request, "Notes: one\r\n", "", ""},
		{"empty-input", req, HTTPReadOptions{}, "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for cut := -1; cut <= len(tc.start)+len(tc.headers)+len(tc.body)+len(tc.after); cut++ {
				checkHeadFeed(t, tc.p, tc.o, 137, tc.start, tc.headers, tc.body, tc.after, cut)
			}
		})
	}
}

// Exercise the standalone fast path without HTTPReader's raw atom sink.
// The subscribed cursor must still expose every byte skipped by its peer.
func TestHTTPFeedStartBlocks(t *testing.T) {
	for _, response := range []bool{false, true} {
		p := exampleHTTPMessage(t, response)
		line := "GET /chapter?title=" + strings.Repeat("blue", 20) + " HTTP/1.1\r\n"
		if response {
			line = "HTTP/1.1 200 " + strings.Repeat("blue", 20) + "\r\n"
		}
		src := []byte(line + "Other: next\r\n")
		eligible := false
		for cut := 0; cut <= len(src); cut++ {
			var a, b StartReader
			const base = 61
			if a.Reset(p.start, base, response) != nil || b.Reset(p.start, base, response) != nil {
				t.Fatal("start reset")
			}
			w := headByteCheck{t: t, base: base, head: line, startLen: len(line)}
			at := 0
			for j, end := range []int{cut, len(src)} {
				if at+8 <= len(line) && a.canSkip() {
					eligible = true
				}
				var x, y StartLine
				n, ok, err := a.Next(src[at:end], j == 1, &x)
				m, valid, other := b.next(src[at:end], j == 1, &y, nil, &w)
				at += n
				if err != nil || other != nil || n != m || ok != valid || x != y || a.Status() != b.Status() || w.seen != at {
					t.Fatalf("start block divergence at cut %d", cut)
				}
				if ok {
					break
				}
			}
			if w.seen != len(line) {
				t.Fatal("start boundary")
			}
		}
		if !eligible {
			t.Fatal("test missed the block path")
		}
	}
}

func TestHTTPFeedResetAndOffsets(t *testing.T) {
	p := exampleHTTPMessage(t, false)
	const first = "GET /one HTTP/1.1\r\n"
	const second = "GET /two HTTP/1.1\n"
	messages := []string{first + "broken\r\nOther: first\r\n\r\n", second + "Notes: second\n\n"}
	src := []byte(strings.Join(messages, ""))
	base := 49
	var r HTTPReader
	var e HTTPEvent
	var checks [2]headByteCheck
	for i, msg := range messages {
		w := &checks[i]
		*w = headByteCheck{t: t, plan: p.headers, head: msg, base: base, startLen: strings.IndexByte(msg, '\n') + 1, colon: -1}
		w.line = w.startLen
		if err := r.Reset(p, base, HTTPReadOptions{}); err != nil {
			t.Fatal(err)
		}
		r.bindFeed(w)
		at := 0
		for !r.Done() {
			n, _, err := r.Next(src[at:], true, &e)
			if err != nil || n == 0 {
				t.Fatal("no progress in pipeline")
			}
			at += n
		}
		if i == 0 && r.Status()&(Invalid|Recovered) != Invalid|Recovered {
			t.Fatal("lost recovery")
		}
		if at != len(msg) || w.seen != at || r.Offset() != base+at {
			t.Fatalf("message %d crossed boundary", i)
		}
		src = src[at:]
		base += at
	}
	// A successful Reset drops the previous binding. Explicit nil must
	// also detach it before any bytes arrive.
	for _, detach := range []bool{false, true} {
		if err := r.Reset(p, 0, HTTPReadOptions{}); err != nil {
			t.Fatal(err)
		}
		if detach {
			r.bindFeed(&checks[0])
			r.bindFeed(nil)
		}
		if n, ok, err := r.Next([]byte(first), false, &e); n != len(first) || !ok || err != nil {
			t.Fatal("reset")
		}
	}
	if err := r.Reset(p, startUnset-1, HTTPReadOptions{}); err != nil {
		t.Fatal(err)
	}
	w := headByteCheck{t: t, base: startUnset - 1, head: "\n", startLen: 1}
	r.bindFeed(&w)
	if n, ok, err := r.Next([]byte(first), false, &e); n != 0 || ok || err != errGrammarOffset || w.seen != 0 {
		t.Fatal("overflow delivered bytes")
	}
	if n, ok, err := r.Next([]byte("\n"), false, nil); n != 0 || ok || err != errGrammarLifecycle || w.seen != 0 {
		t.Fatal("invalid destination delivered bytes")
	}
	if n, ok, err := r.Next([]byte("\n"), false, &e); n != 1 || !ok || err != nil || w.seen != 1 {
		t.Fatal("last usable position")
	}
	if n, ok, err := r.Next([]byte("\n"), false, &e); n != 0 || ok || err != errGrammarOffset || w.seen != 1 {
		t.Fatal("header overflow delivered bytes")
	}
}

type countHeadFeed struct{ start, headers int }

func (w *countHeadFeed) startByte(int, byte)                { w.start++ }
func (w *countHeadFeed) headerByte(int, byte, *HeaderEvent) { w.headers++ }

func TestHTTPFeedAllocs(t *testing.T) {
	p := exampleHTTPMessage(t, false)
	const line = "POST /books HTTP/1.1\r\n"
	const fields = "Other: blue\r\nNotes: road\r\nContent-Length: 3\r\n\r\n"
	src := []byte(line + fields + "tea")
	var r HTTPReader
	var w countHeadFeed
	for _, step := range []int{1, len(src)} {
		run := func() {
			w = countHeadFeed{}
			if r.Reset(p, 0, HTTPReadOptions{}) != nil {
				panic("reset")
			}
			r.bindFeed(&w)
			for !r.Done() {
				var e HTTPEvent
				i := r.Offset()
				end := min(i+step, len(src))
				if n, _, err := r.Next(src[i:end], end == len(src), &e); err != nil || n <= 0 {
					panic("reader cursor")
				}
			}
			if w.start != len(line) || w.headers != len(fields) || r.EntityBytes() != 3 {
				panic("delivery")
			}
		}
		if n := testing.AllocsPerRun(32, run); n != 0 {
			t.Fatalf("reused reader step=%d allocated %g", step, n)
		}
	}
	// In particular an interface call with a direct &r.field must not
	// force a fresh unbound reader onto the heap.
	if n := testing.AllocsPerRun(32, func() {
		var local HTTPReader
		var e HTTPEvent
		if local.Reset(p, 0, HTTPReadOptions{}) != nil {
			panic("reset")
		}
		for !local.Done() {
			if n, _, err := local.Next(src[local.Offset():], true, &e); err != nil || n <= 0 {
				panic("unbound reader")
			}
		}
	}); n != 0 {
		t.Fatalf("unbound reader allocated %g", n)
	}
}
