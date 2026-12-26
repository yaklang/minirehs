package ragel

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func exampleHTTPMessage(t testing.TB, response bool) *HTTPPlan {
	t.Helper()
	src := sampleHTTP(t)
	p, err := CompileHTTPPlan(HTTPSpec{Start: src.start, Headers: src.headers, Response: response, Length: 1, Transfer: 2, ContentType: 3, Media: src.media,
		BodyRole: 8, BodyRules: []Production{
			When(1, HasMedia(2)), When(2, Select(If(InRole(8), Ref(1)))), When(3, Not(Ref(2))),
		},
		Terms: map[Role]*LiteralMask{4: src.actions[4].terms},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type httpReadCheck struct {
	events         []HTTPEvent
	values         []string
	head           HTTPHead
	entity, opaque []byte
	status         GrammarStatus
	tail           ViewFacts
	offset         int
}

func checkMessage(t testing.TB, p *HTTPPlan, b []byte, base int, cuts []int, opts HTTPReadOptions) httpReadCheck {
	t.Helper()
	var r HTTPReader
	var result httpReadCheck
	var value []byte
	opts.Value = func(id HeaderIdentity, start int, v []byte, final bool) {
		if start < base || start+len(v)-base > len(b) || !bytes.Equal(v, b[start-base:start-base+len(v)]) {
			t.Fatalf("bad header value origin %d:%d", start, len(v))
		}
		value = append(value, v...)
		if final {
			result.values = append(result.values, string(value))
			value = value[:0]
		}
	}
	if err := r.Reset(p, base, opts); err != nil {
		t.Fatal(err)
	}
	pos := 0
	for i := 0; i <= len(cuts) && !r.Done(); i++ {
		end := len(b)
		final := i == len(cuts)
		if !final {
			end = cuts[i]
		}
		for !r.Done() {
			part := b[pos:end]
			from := pos + base
			var e HTTPEvent
			used, ok, err := r.Next(part, final, &e)
			if err != nil || used < 0 || used > len(part) || (used == 0 && len(part) > 0 && !r.Done()) {
				t.Fatalf("no progress %+v /%d %v", e.Kind, used, err)
			}
			pos += used
			if r.Offset() != pos+base {
				t.Fatal("position drift")
			}
			if ok {
				switch e.Kind {
				case HTTPEntity, HTTPOpaque:
					d := e.Data
					dst := &result.entity
					if e.Kind == HTTPOpaque {
						dst = &result.opaque
					}
					if d.RawStart < from || d.RawEnd > pos+base || d.Start != len(*dst) || d.End-d.Start != d.RawEnd-d.RawStart || d.Start == d.End {
						t.Fatalf("bad origin %+v", e)
					}
					*dst = append(*dst, part[d.RawStart-from:d.RawEnd-from]...)
				default:
					result.events = append(result.events, e)
					if e.Kind == HTTPHeader && e.Header.Delimiter >= 0 {
						v := b[e.Header.Delimiter+1-base : e.Header.End-base]
						if !bytes.Equal(v, []byte(result.values[len(result.values)-1])) {
							t.Fatalf("bad value %q %q", v, result.values)
						}
					}
				}
			}
			if pos == end {
				break
			}
		}
	}
	if !r.Done() || len(value) > 0 || r.EntityBytes() != len(result.entity) {
		t.Fatalf("uncommitted state %d %d %+v", pos, len(value), r.Status())
	}
	result.head, result.status, result.offset, result.tail = r.Head(), r.Status(), pos, r.Opaque()
	return result
}

func TestHTTPReaderEveryCut(t *testing.T) {
	req, res := exampleHTTPMessage(t, false), exampleHTTPMessage(t, true)
	const start = "POST /catalog?a=b HTTP/1.1\r\n"
	const next = "GET / HTTP/1.1\r\n\r\n"
	const good = "Content-Type: application/json\r\n"
	const te = "Transfer-Encoding: chunked\r\n\r\n"
	const data = "2\r\nab\r\n3\r\ncde\r\n0\r\nNotes: ok\r\n\r\n"
	const response = "HTTP/1.1 200 OK\r\n"
	const cl = "Content-Length: 5\r\n\r\n"
	for _, tc := range []struct {
		plan                       *HTTPPlan
		wire, entity, opaque, rest string
		o                          HTTPReadOptions
		status                     GrammarStatus
	}{
		{req, start + good + cl + "hello" + next, "hello", "", next, HTTPReadOptions{}, 0},
		{req, start + "Notes: way\r\rroad \r\n" + good + te + data + next, "abcde", "", next, HTTPReadOptions{}, 0},
		{req, start + good + good + cl + "hello", "hello", "", "", HTTPReadOptions{}, Invalid | Recovered},
		{req, start + "Notes\r\n" + cl + "hello", "hello", "", "", HTTPReadOptions{}, Invalid | Recovered},
		{req, start + "Notes: lead\t\r\nOther:\r\n\r\n" + next, "", "", next, HTTPReadOptions{}, 0},
		{req, start + good + "\r\nrecord", "record", "", "", HTTPReadOptions{CaptureBody: true}, 0},
		{req, start + te + "1\r\na\r\ninvalid\r\ntext", "a", "text", "", HTTPReadOptions{}, Invalid | Recovered},
		{req, start + "Content-Length: 1\r\n" + cl + "hello", "", "hello", "", HTTPReadOptions{}, Invalid | Recovered},
		{req, start + cl + "ab", "ab", "", "", HTTPReadOptions{}, Invalid | Partial},
		{req, start + te + "3\r\nab", "ab", "", "", HTTPReadOptions{}, Invalid | Partial},
		{req, start + "Notes: open", "", "", "", HTTPReadOptions{}, Invalid | Partial},
		{req, start + "Notes: open\r\n", "", "", "", HTTPReadOptions{}, Invalid | Partial},
		{req, start + "Notes: first\r\n" + cl + "hello" + next, "he", "", next, HTTPReadOptions{MaxFields: 1, MaxBodyBytes: 2}, Overflow},
		{res, response + te + data + next, "abc", "", next, HTTPReadOptions{MaxBodyBytes: 3}, Overflow},
		{res, response + cl + next, "", "", next, HTTPReadOptions{ResponseTo: "HEAD"}, 0},
		{res, response + "\r\nbody", "body", "", "", HTTPReadOptions{}, 0},
		{res, "HTTP/1.1 204 OK\r\n\r\n" + next, "", "", next, HTTPReadOptions{}, 0},
		{res, response + "\r\ntunnel", "", "", "tunnel", HTTPReadOptions{ResponseTo: "CONNECT"}, 0},
		{req, "", "", "", "", HTTPReadOptions{}, Invalid | Partial},
	} {
		b := []byte(tc.wire)
		want := checkMessage(t, tc.plan, b, 317, nil, tc.o)
		if string(want.entity) != tc.entity || string(want.opaque) != tc.opaque || string(b[want.offset:]) != tc.rest || want.status&tc.status != tc.status || tc.status == 0 && want.status != 0 {
			t.Fatalf("%q got %q %q %q status=%d want %d", tc.wire, want.entity, want.opaque, b[want.offset:], want.status, tc.status)
		}
		for cut := 0; cut <= len(b)+1; cut++ {
			cuts := []int{cut, cut}
			if cut == len(b)+1 {
				cuts = make([]int, len(b))
				for j := range cuts {
					cuts[j] = j + 1
				}
			}
			got := checkMessage(t, tc.plan, b, 317, cuts, tc.o)
			if !reflect.DeepEqual(want, got) {
				t.Fatalf("input %q cut %d got %v/%v %d %d %q want %v/%v %d %d %q", b, cut, got.status, got.head.Status, got.offset, len(got.events), got.values, want.status, want.head.Status, want.offset, len(want.events), want.values)
			}
		}
	}
}

func TestHTTPHeadBorrowed(t *testing.T) {
	p := exampleHTTPMessage(t, false)
	var h HTTPHead
	var start StartLine
	var f HeaderLine
	var c HTTPControl
	var buf [32]byte
	for _, headers := range []string{
		"Content-Type: APPLICATION/JSON\r\nContent-Length: 3\r\n",
		"Content-type: text/plain\nContent-Length: 6\r\n",
		"Content-type: application/json\r\nContent-type: text/plain\r\n",
		"Content-type: \r\nNotes: foo\r\n",
		"Transfer-Encoding: chunked\r\n",
		"Transfer-Encoding: unknown\r\n",
		"Content-Length: 2\r\nContent-Length: 2\r\n",
		"Notes: road\r\n",
	} {
		wire := []byte("POST / HTTP/1.1\r\n" + headers + "\r\n")
		x := checkMessage(t, p, wire, 0, nil, HTTPReadOptions{})
		run := func() {
			_, rest := h.SplitStart(p, wire, &start)
			for len(rest) > 0 {
				_, rest, _ = h.SplitHeader(rest, buf[:], false, &f, &c)
			}
		}
		run()
		// Only the streaming reader sees the final (missing entity) EOF.
		h.maxLength = x.head.maxLength
		if h != x.head {
			t.Fatalf("borrowed head %q %+v != %+v", headers, h, x.head)
		}
		yes, known := h.Body.Get(2)
		if known != (h.Media.Status == 0) || yes != strings.Contains(headers, "APPLICATION/JSON") {
			t.Fatalf("selection %q %t %t", headers, yes, known)
		}
		if n := testing.AllocsPerRun(50, run); n != 0 {
			t.Fatalf("borrowed allocations %g", n)
		}
	}
}

func TestHTTPReaderReuse(t *testing.T) {
	p := exampleHTTPMessage(t, false)
	var r HTTPReader
	var e HTTPEvent
	src := []byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
	run := func() {
		if err := r.Reset(p, 0, HTTPReadOptions{}); err != nil {
			panic(err)
		}
		for !r.Done() {
			if _, _, err := r.Next(src[r.Offset():], true, &e); err != nil {
				panic(err)
			}
		}
		if r.Status() != 0 || r.Offset() != len(src) {
			panic("bad reset")
		}
	}
	if n := testing.AllocsPerRun(200, run); n != 0 {
		t.Fatal(n)
	}
	if _, _, err := r.Next(nil, true, &e); err == nil {
		t.Fatal("stale reader")
	}
}

func FuzzHTTPMessageCuts(f *testing.F) {
	p := exampleHTTPMessage(f, false)
	f.Add([]byte("Notes: a\r\nContent-Length: 5\r\n\r\nhello"), uint16(17))
	f.Add([]byte("Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"), uint16(36))
	f.Fuzz(func(t *testing.T, v []byte, n uint16) {
		if len(v) > 1536 {
			return
		}
		b := append([]byte("POST / HTTP/1.1\r\n"), v...)
		o := HTTPReadOptions{MaxBodyBytes: 256, MaxFields: 5}
		i := int(n) % (len(b) + 1)
		a := checkMessage(t, p, b, 67, nil, o)
		c := checkMessage(t, p, b, 67, []int{i, i, len(b)}, o)
		if !reflect.DeepEqual(a, c) {
			t.Fatalf("chunk-dependent output at %d status %d %d head %d %d", i, a.status, c.status, a.head.Status, c.head.Status)
		}
	})
}
