package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func messageFlow(t *testing.T) *FlowPlan {
	t.Helper()
	p := testFlowPlan(t)
	headers, err := CompileHeaderPlan(HeaderSpec{Keys: []HeaderKey{
		{"content-length", 1, 0}, {"transfer-encoding", 2, 0}, {"content-type", 3, 0}, {"cookie", 4, 0}, {"set-cookie", 5, 0},
	}})
	if err != nil {
		t.Fatal(err)
	}
	start, err := CompileStartPlan(StartSpec{Methods: []string{"GET", "POST"}})
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := CompileSetCookiePlan(SetCookieSpec{Attributes: []string{"path", "secure", "httponly"}})
	if err != nil {
		t.Fatal(err)
	}
	spec := HTTPSpec{Start: start, Headers: headers, Length: 1, Transfer: 2, ContentType: 3, Media: exampleMedia(t), Cookie: 4,
		BodyRules: []Production{When(1, HasMedia(8))}}
	req, err := CompileHTTPPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Cookie, spec.SetCookie, spec.Attributes, spec.Response = 0, 5, attrs, true
	resp, err := CompileHTTPPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	p.request = FlowHTTP{Plan: req, Form: 1}
	p.response = FlowHTTP{Plan: resp, Form: 1}
	return p
}

func messageTrace(t *testing.T, p *FlowPlan, kind FlowKind, raw string, cut int) (flowTrace, FlowStats, GrammarStatus) {
	t.Helper()
	var c FlowCursor
	var x flowTrace
	if err := c.Reset(p, kind, 31, &x); err != nil {
		t.Fatal(err)
	}
	if err := c.ObserveGrammar(x.ObserveGrammar); err != nil {
		t.Fatal(err)
	}
	data := []byte(raw)
	for at := 0; !c.Done(); {
		n := len(data)
		if cut < 0 {
			n = min(n, at+1)
		} else if at == 0 && cut > 0 {
			n = min(cut, n)
		}
		used, err := c.Feed(data[at:n], n == len(data))
		if err != nil || used == 0 && at != len(data) {
			t.Fatal(at, n, err)
		}
		at += used
		if at > len(data) || at == len(data) && !c.Done() {
			t.Fatal("invalid progress")
		}
	}
	return x, c.Stats(), c.Status()
}
func TestFlowHTTPFieldCuts(t *testing.T) {
	p := messageFlow(t)
	const headers = "POST /colors?shade=blue&n=3 HTTP/1.1\r\nCookie: shade=bl%75e; width=87; empty=\r\nOther:  blue sky   \r\n"
	const media = "Content-Type: application/x-form\r\n"
	for _, tc := range []struct {
		kind   FlowKind
		packet string
	}{
		{FlowRequest, headers + media + "Content-Length: 12\r\n\r\ncolor=soft+x"},
		{FlowRequest, headers + media + "Transfer-Encoding: chunked\r\n\r\n7\r\nshade=%\r\n5\r\n62lue\r\n0\r\n\r\n"},
		{FlowResponse, "HTTP/1.1 200 All Fine\r\nSet-Cookie: shade=blue; Path=/; Secure\r\nContent-Length: 4\r\n\r\nblue"},
		{FlowRequest, "GET / HTTP/1.1\nmissing colon\nCookie:  a= ; shade=blue\n\n"},
		{FlowResponse, "HTTP/1.1 204 Done\r\nSet-Cookie: height=2\r\n\r\n"},
		{FlowRequest, headers + media + "Content-Length: 9\r\n\r\nk=m"},
	} {
		want, a, status := messageTrace(t, p, tc.kind, tc.packet, 0)
		if a.WireBytes != len(tc.packet) {
			t.Fatalf("consumed %d of %d", a.WireBytes, len(tc.packet))
		}
		for cut := -1; cut <= len(tc.packet); cut++ {
			x, b, state := messageTrace(t, p, tc.kind, tc.packet, cut)
			if a != b || status != state || !reflect.DeepEqual(want, x) {
				t.Fatalf("cut %d kind %d packet width %d expected status %d got %d", cut, tc.kind, len(tc.packet), status, state)
			}
		}
		var count [flowParts]int
		for _, q := range want.fields {
			f := q.Field
			count[q.Identity.Part]++
			if q.Identity.Input != tc.kind || f.RawStart < 31 || f.RawEnd > 31+len(tc.packet) || f.RawEnd < f.RawStart ||
				!q.Identity.Discontinuous && f.RawEnd-f.RawStart != f.Raw.Bytes {
				t.Fatal("bad span", q.Identity)
			}
			if q.Identity.Part == FlowHeaderValue && f.Raw.Bytes == 8 && tc.packet[f.RawStart-31:f.RawEnd-31] != "blue sky" {
				t.Fatal("untrimmed value")
			}
		}
		if strings.Contains(tc.packet, "Cookie: shade=bl%") {
			if count[FlowQueryValue] != 2 || count[FlowCookieValue] != 3 || count[FlowFormValue] != 1 {
				t.Fatal("physical production counts", count)
			}
			v := want.fields[len(want.fields)-1]
			if strings.Contains(tc.packet, "chunked") && (!v.Identity.Discontinuous || !v.Field.Derived.Has(1)) {
				t.Fatal("split escape lost")
			}
		}
		if tc.kind == FlowResponse && (count[FlowCookieName] != 0 || count[FlowSetCookieName] != 1) {
			t.Fatal("cross-direction state", count)
		}
	}
}

func TestFlowHTTPDoesNotBorrowOrConsumeNextMessage(t *testing.T) {
	p := messageFlow(t)
	const first = "GET /list?n=2 HTTP/1.1\r\nCookie: n=23\r\n\r\n"
	const second = "HTTP/1.1 200 OK\r\nSet-Cookie: mode=clean; Secure\r\nContent-Length: 2\r\n\r\nok"
	both := []byte(first + second)
	var c FlowCursor
	var q countFlow
	listen := q.ObserveGrammar
	run := func() {
		q = countFlow{}
		if c.Reset(p, FlowRequest, 23, &q) != nil || c.ObserveGrammar(listen) != nil {
			t.Fatal("reset")
		}
		n, err := c.Feed(both, true)
		if n != len(first) || err != nil || !c.Done() || q.count != 8 || c.Stats().WireBytes != n {
			t.Fatal(n, err, q.count, c.Status(), c.Stats())
		}
		if _, _, ok := c.Envelope(); !ok {
			t.Fatal("missing request envelope")
		}
		q = countFlow{}
		if c.Reset(p, FlowResponse, 23+n, &q) != nil || c.ObserveGrammar(listen) != nil {
			t.Fatal("reset")
		}
		n, err = c.Feed(both[n:], true)
		if n != len(second) || err != nil || !c.Done() || q.count != 10 || c.Stats().WireBytes != n {
			t.Fatal(n, err, q.count, c.Status(), c.Stats())
		}
	}
	run()
	if a := testing.AllocsPerRun(200, run); a != 0 {
		t.Fatal("message pair allocated", a)
	}
}

func TestFlowHTTPInvalidEscapeRetainsSecondOffset(t *testing.T) {
	const head = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-form\r\n\r\n3\r\ns=%\r\n5\r\n"
	const tail = "blue!\r\n0\r\n\r\n"
	x, _, status := messageTrace(t, messageFlow(t), FlowRequest, head+tail, -1)
	f := x.fields[len(x.fields)-1]
	if !f.Identity.Discontinuous || f.Field.Derived.Bytes != 6 || status&Recovered == 0 {
		t.Fatal(status, f.Identity)
	}
	for _, e := range x.events {
		if e.View == FormView && e.Word == 1 {
			if e.RawStart != 31+len(head) || e.RawEnd != 31+len(head)+4 {
				t.Fatalf("word origin %d..%d", e.RawStart, e.RawEnd)
			}
			return
		}
	}
	t.Fatal("missing word on recovered view")
}
