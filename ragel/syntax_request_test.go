package ragel

import (
	"strings"
	"testing"
)

const requestPrefixExample = "GET /?format=new&kind=plain HTTP/1.1\r\nHost: example.invalid\r\nX-Chart: labels\r\nX-Chart: axes\r\n\r\n"

func TestSyntaxRequestBoundary(t *testing.T) {
	cfg := SyntaxOptions{Languages: SyntaxAll}
	p := syntaxProgram(t)
	defer p.Close()
	for _, end := range []string{"\r\n", "\n"} {
		head := strings.ReplaceAll(requestPrefixExample, "\r\n", end)
		for _, tc := range []struct {
			body   string
			script bool
		}{
			{"", false},
			{"count=2", false},
			{"chart.point=42", false},
			{"const x = render(data);", true},
			{"<section><script>render(data)</script></section>", true},
		} {
			b := head + tc.body
			v := checkSyntaxChunks(t, cfg, b)
			h := v.Request
			if int(h.LineEnd) != strings.IndexByte(head, '\n')+1 || int(h.HeadEnd) != len(head) || h.Fields != 3 || h.Head.Languages&SyntaxJavaScript == 0 {
				t.Fatalf("missing request prefix %+v", h)
			}
			if (v.Languages&SyntaxJavaScript != 0) != tc.script || (v.Alternatives&SyntaxJavaScript != 0) == tc.script || v.Roles[RoleKeyword] == 0 {
				t.Fatalf("classification across %q: %x / %x", tc.body, v.Languages, v.Alternatives)
			}
			checkSyntax(t, p, cfg, []byte(b), len(head)-1)
		}
	}
	for _, h := range []string{"GET / HTTP/1.1\r\nView: chart.draw(value)\r\n\r\n", "POST / HTTP/1.1\nView: <script>draw(value)</script>\n\n"} {
		v := checkSyntaxChunks(t, cfg, h)
		if v.Languages&SyntaxJavaScript == 0 || v.Request.Head.Languages&SyntaxJavaScript == 0 {
			t.Fatal("lost scoped header evidence")
		}
	}

	only := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxJavaScript}, requestPrefixExample)
	if only.Request != (RequestHint{}) || only.Languages&SyntaxJavaScript == 0 {
		t.Fatal("single grammar plan changed")
	}
}

func TestSyntaxRequestBounds(t *testing.T) {
	for _, head := range []string{"PROPFIND /items HTTP/1.0\r\nCount.1: 4\r\n\r\n", "X-LOOKUP * HTTP/1.1\nX+#: short\n\n", "options * http/1.1\nexample: yes\n\n"} {
		if v := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxAll}, head); int(v.Request.HeadEnd) != len(head) || v.Request.Fields != 1 {
			t.Fatalf("missed request hint %+v", v.Request)
		}
	}
	for _, a := range []string{
		"item HTTP/1.1\n\n",
		"GET / HTTP/2.0\r\n\r\n",
		"GET / HTTP/1.1\r\nIncomplete:\r\n",
		"GET / HTTP/1.1\n Missing: field\n\n",
		"GET / HTTP/1.1\nBad Name: x\n\n",
		"GET / HTTP/1.1\nName : field\n\n",
		"GET / HTTP/1.1\r\nName: x\n\n",
		"ET / HTTP/1.1\n\nGET / HTTP/1.1\n\n",
		"POST /a b HTTP/1.1\n\n",
		"prefix " + requestPrefixExample,
	} {
		if v := checkSyntaxChunks(t, SyntaxOptions{Languages: SyntaxAll}, a); v.Request != (RequestHint{}) {
			t.Fatalf("unconfirmed hint: %+v", v.Request)
		}
	}
	for _, cfg := range []SyntaxOptions{{Languages: SyntaxAll, MaxBytes: len(requestPrefixExample) - 1}, {Languages: SyntaxAll, MaxTokens: 12}} {
		v := checkSyntaxChunks(t, cfg, requestPrefixExample)
		if v.Request != (RequestHint{}) || !v.Status.Incomplete() {
			t.Fatalf("partial head: %+v status %d", v.Request, v.Status)
		}
	}
}

// A full unknown-language scan must produce the body's independent
// events in order, translated exactly once into track coordinates.
func checkRequestScope(t testing.TB, body []byte) {
	t.Helper()
	cfg := SyntaxOptions{Languages: SyntaxAll, MaxTokens: 8192}
	var ev []SyntaxEvent
	s, err := NewSyntaxState(cfg, func(e SyntaxEvent) { ev = append(ev, e) })
	if err != nil {
		t.Fatal(err)
	}
	h := []byte(requestPrefixExample)
	s.Push(h)
	s.Push(body)
	got := *s.Finish()
	ctx := got.Request
	if ctx.HeadEnd != uint32(len(h)) || ctx.HeadEvents > uint32(len(ev)) {
		t.Fatal("head accounting")
	}
	for _, e := range ev[:ctx.HeadEvents] {
		if e.To > ctx.HeadEnd {
			t.Fatal("head crossed the boundary")
		}
	}
	tail := append([]SyntaxEvent(nil), ev[ctx.HeadEvents:]...)
	s.Reset()
	ev = ev[:0]
	s.Push(body)
	v := s.Finish()
	if v.Request.HeadEnd != 0 {
		// A nested wire record is opaque to this one-level hint.
		return
	}
	scope := SyntaxScope{v.Languages, v.Alternatives, v.Status, v.Depth}
	if ctx.Body != scope || len(ev) != len(tail) || got.Tokens != ctx.HeadTokens+v.Tokens || v.Languages&^got.Languages != 0 {
		t.Fatalf("scope %+v / %+v, events %d / %d", ctx.Body, scope, len(tail), len(ev))
	}
	for i, e := range ev {
		e.From += ctx.HeadEnd
		e.To += ctx.HeadEnd
		if e != tail[i] {
			t.Fatalf("event %d: %+v, want %+v", i, tail[i], e)
		}
	}
}

func TestSyntaxRequestScopes(t *testing.T) {
	for _, body := range []string{"", "    ", "{\"a\": [1,true]}", "SELECT sum(value) FROM items", "body {color:green}", "render(note(7));", "avg(metric{app=\"demo\"})", "TEXT('page');", "&copy", "<html><script>draw(x)</script></html>", "<feed><item/></feed>"} {
		checkRequestScope(t, []byte(body))
	}
}

func FuzzSyntaxRequest(f *testing.F) {
	p := syntaxProgram(f)
	defer p.Close()
	for _, body := range []string{"", "const x=render(data);", "key=value", "{\"name\":\"shade\"}", "article\n\npage"} {
		f.Add([]byte(body), uint16(len(requestPrefixExample)+len(body)+1))
	}
	f.Fuzz(func(t *testing.T, b []byte, limit uint16) {
		if len(b) > 2048 {
			t.Skip()
		}
		cfg := SyntaxOptions{Languages: SyntaxAll, MaxBytes: int(limit)}
		checkRequestScope(t, b)
		wire := append([]byte(requestPrefixExample), b...)
		checkSyntax(t, p, cfg, wire, int(limit)%(len(wire)+1))
	})
}
