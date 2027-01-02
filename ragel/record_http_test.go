package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func testHTTPRecord(t *testing.T, strict bool) *RecordHTTPPlan {
	t.Helper()
	p, err := CompileRecordHTTPPlan(testHTTPRecordSpec(t, strict))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testHTTPRecordSpec(t *testing.T, strict bool) RecordHTTPSpec {
	t.Helper()
	start, err := fixtureRow(fixtureRowSpec{Methods: []string{"GET", "HEAD", "POST"}})
	if err != nil {
		t.Fatal(err)
	}
	headers, err := fixtureProperties(PropertySpec{Keys: []PropertyKey{
		{Name: "host", Role: 1, Class: 1}, {Name: "content-length", Role: 2}, {Name: "content-type", Role: 3},
		{Name: "trailer", Role: 4}, {Name: "note", Role: 5, Class: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	param, err := CompileMIMEPlan(MIMESpec{Syntax: fixtureQualified(), Keys: []MIMEKey{{Name: "boundary", Role: 7}}})
	if err != nil {
		t.Fatal(err)
	}
	media, err := CompileMediaPlan(MediaSpec{Syntax: fixtureQualified(), Terms: []MediaTerm{{ID: 1, Text: "multipart/mixed", Match: WordExact, Scope: MediaEssence, Class: 4}}})
	if err != nil {
		t.Fatal(err)
	}
	mask, err := CompileLiteralMask([]LiteralBit{{0, "example"}, {1, "journal"}})
	if err != nil {
		t.Fatal(err)
	}
	return RecordHTTPSpec{Start: start, Alternate: fixtureNumberRow(), Headers: headers, Pseudo: headers, Head: mask, StrictCRLF: strict,
		Fields: []RecordHTTPField{{Role: 2, DecimalLimit: 100}, {Role: 3, Parameter: param, Media: media}, {Role: 4, List: headers}}}
}

type testRecordResult struct {
	RecordHTTPFacts
	fields []RecordHTTPLine
	items  []RecordHTTPMember
}

func httpRecordCuts(t *testing.T, p *RecordHTTPPlan, s string, response bool, limit int) testRecordResult {
	t.Helper()
	const base = 37
	read := func(cut int) testRecordResult {
		var r RecordHTTPReader
		fields := make([]RecordHTTPLine, limit)
		var items [2]RecordHTTPMember
		if err := r.Reset(p, base, response, fields, items[:]); err != nil {
			t.Fatal(err)
		}
		for i := 0; !r.Done(); {
			end := len(s)
			if cut < 0 {
				end = min(i+1, end)
			} else if i == 0 && cut != 0 {
				end = cut
			}
			b := []byte(s[i:end])
			n, err := r.Feed(b, false)
			if err != nil || n > len(b) || !r.Done() && n != len(b) {
				t.Fatalf("cut %d consumed %d: %v", cut, n, err)
			}
			for k := range b {
				b[k] = 0
			}
			i += n
			if i == len(s) && !r.Done() {
				if r.Status()&Partial == 0 {
					t.Fatalf("missing partial at %d", cut)
				}
				if _, err = r.Feed(nil, true); err != nil {
					t.Fatal(err)
				}
			}
			if r.Done() && i+base != r.Facts().Next {
				t.Fatalf("bad remainder at %d", cut)
			}
		}
		f := r.Facts()
		return testRecordResult{f, fields[:f.Lines], items[:f.Members]}
	}
	want := read(0)
	for cut := -1; cut < len(s); cut++ {
		if got := read(cut); !reflect.DeepEqual(got, want) {
			t.Fatalf("cut %d: %+v want %+v", cut, got, want)
		}
	}
	return want
}

func TestRecordHTTPFraming(t *testing.T) {
	p := testHTTPRecord(t, false)
	const b = "POST /notes?page=2 HTTP/1.1\r\nHost: example.test\r\nContent-Length: 7\r\nContent-Type: multipart/mixed; comment=\"a;b\"; boundary=\"ab c\" \r\n\r\njournal"
	f := httpRecordCuts(t, p, b, false, 8)
	if f.Status != 0 || !f.Separated || !f.HasStart || f.Lines != 3 || f.HeadLo != 1 || f.First.AlternateLabel != "POST" ||
		f.First.Locator.QueryStart != 12 || f.HeadEnd != 37+strings.Index(b, "\r\n\r\n") || b[f.BodyStart-37:] != "journal" {
		t.Fatalf("%+v", f)
	}
	cl, ct := f.fields[1], f.fields[2]
	if !cl.Numeric || cl.Decimal != 7 || ct.ValueClass != 4 || ct.Parameter.Role != 7 || b[ct.Parameter.ValueStart-37:ct.Parameter.ValueEnd-37] != "ab c" {
		t.Fatalf("%+v %+v", cl, ct)
	}
	f = httpRecordCuts(t, p, "Host: example.test\nNote: 2\n\njournal\nNote: 3", false, 2)
	if !f.Separated || f.Lines != 2 || f.HeadLo != 1 || f.HasStart || !f.BareBreak || f.Status&Overflow != 0 || f.BodyStart >= f.Next {
		t.Fatalf("%+v", f)
	}
	f = httpRecordCuts(t, p, "Host: example.test\n\nNote: journal\r\n\r\nend", false, 4)
	if f.Lines != 3 || !f.fields[1].Empty() || f.HeadLo != 3 || f.BodyStart != f.Next {
		t.Fatalf("%+v", f)
	}
	f = httpRecordCuts(t, p, "Note: 2\r\nHost: local", false, 2)
	if f.Separated || f.fields[1].Terminated || f.Status&Partial == 0 {
		t.Fatalf("%+v", f)
	}
}

func TestRecordHTTPStrictAndBudgets(t *testing.T) {
	p := testHTTPRecord(t, true)
	f := httpRecordCuts(t, p, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", true, 2)
	if f.First.Number != 200 || !f.Separated || f.BareBreak || f.Lines != 1 || f.Status != 0 {
		t.Fatalf("%+v", f)
	}
	for _, s := range []string{"GET /a HTTP/1.1\nHost: example.test\n\n", "GET /a HTTP/1.1\r\nNote: a\rb\r\n\r\n", "GET /a HTTP/1.1\r\nNote: a\r\r\n\r\n"} {
		if got := httpRecordCuts(t, p, s, false, 2); !got.BareBreak || got.Status&Invalid == 0 {
			t.Fatalf("%q %+v", s, got)
		}
	}
	f = httpRecordCuts(t, p, "GET /a HTTP/1.1\r\nNote: one\r\nNote: two\r\n\r\ntext", false, 1)
	if f.Lines != 1 || f.Status&Overflow == 0 || !f.Separated {
		t.Fatalf("%+v", f)
	}
	f = httpRecordCuts(t, p, "GET /a HTTP/1.1\r\nTrailer: a, b, note\r\nContent-Length: 12345\r\n\r\n", false, 2)
	if f.Members != 2 || f.Status&Overflow == 0 || f.fields[0].MemberClasses != 2 || !f.fields[1].Numeric || f.fields[1].Decimal != 123 {
		t.Fatalf("%+v", f)
	}
}

func TestRecordHTTPFieldIsolation(t *testing.T) {
	p := testHTTPRecord(t, false)
	f := httpRecordCuts(t, p, "Note: one\nContent-Type: text/plain; boundary=\"aa\nContent-Type: text/plain\nContent-Length: 1 2\nNote: next", false, 8)
	if f.fields[1].Parameter.Status&Partial == 0 || f.fields[2].Parameter.ID != 0 || f.fields[3].Numeric || f.fields[4].Role != 5 {
		t.Fatalf("%+v", f)
	}
	f = httpRecordCuts(t, p, "Note: one\n:note : two\nGET /help HTTP/1.1\n long note\nOther-1_ : a", false, 8)
	if f.fields[1].PseudoID != 5 || !f.fields[2].StartValid || !f.fields[3].Continuation || !f.fields[4].SimpleName {
		t.Fatalf("%+v", f)
	}
	var r RecordHTTPReader
	if _, err := r.Feed(nil, true); err == nil {
		t.Fatal("uninitialized")
	}
	if err := r.Reset(p, startUnset, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Feed([]byte("x"), false); err == nil {
		t.Fatal("offset")
	}
	if err := r.Reset(p, 0, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Feed([]byte("Note: hello\r"), false); err != nil || r.Status()&Pending == 0 {
		t.Fatal(r.Status(), err)
	}
	if _, err := r.Feed([]byte("\n\r\n"), true); err != nil || r.Status()&Overflow == 0 {
		t.Fatal(r.Status(), err)
	}
	if _, err := r.Feed(nil, true); err == nil {
		t.Fatal("after final")
	}
}

func TestRecordHTTPTargetAndProjection(t *testing.T) {
	proto := testHTTPRecord(t, false)
	token, err := CompileRecordHTTPToken("item=", "abcdefghijklmnopqrstuvwxyz0123456789")
	if err != nil {
		t.Fatal(err)
	}
	mask, err := CompileLiteralMask([]LiteralBit{{0, "/notes"}, {1, "may"}, {2, "s?d"}, {65, "date"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileRecordHTTPPlan(RecordHTTPSpec{Start: proto.start, Headers: proto.headers, Target: mask, Fields: []RecordHTTPField{{Role: 5, Token: token}}})
	if err != nil {
		t.Fatal(err)
	}
	const src = "GET https://example.test/notes?date=May HTTP/1.1\r\nNote: item=tea2; count=2\r\nNote: no items\r\n\r\ntext"
	f := httpRecordCuts(t, p, src, false, 3)
	if f.PathLo != 1 || f.QueryLo != 2 || f.QueryHi != 2 || f.PathHi != 0 || f.AuthorityUser ||
		src[f.AuthorityStart-37:f.AuthorityEnd-37] != "example.test" {
		t.Fatalf("%+v", f)
	}
	a, b := f.fields[0], f.fields[1]
	if src[a.TokenStart-37:a.TokenEnd-37] != "tea2" || b.TokenStart != 0 {
		t.Fatalf("%+v %+v", a, b)
	}
	var lines [3]RecordHTTPLine
	c := p.Read([]byte(src), false, lines[:], nil)
	if c.BodyStart+37 != f.BodyStart || c.PathLo != f.PathLo || c.QueryLo != f.QueryLo || lines[0].TokenEnd+37 != a.TokenEnd {
		t.Fatalf("%+v", c)
	}
}

func TestRecordHTTPProvisionalSeparator(t *testing.T) {
	p := testHTTPRecord(t, false)
	var lines [3]RecordHTTPLine
	var r RecordHTTPReader
	if err := r.Reset(p, 0, false, lines[:], nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Feed([]byte("Note: one\n\nNote: journal"), false); err != nil {
		t.Fatal(err)
	}
	f := r.Facts()
	if f.Status&Pending == 0 || f.Lines != 1 || f.HeadLo != 0 || f.BodyStart != 11 {
		t.Fatalf("%+v", f)
	}
	n, err := r.Feed([]byte("\r\n\r\nbody"), false)
	if err != nil || n != 4 || !r.Done() {
		t.Fatalf("separator %d %v", n, err)
	}
	f = r.Facts()
	if f.Status&Pending != 0 || f.Lines != 3 || f.HeadLo != 2 || f.BodyStart != f.Next {
		t.Fatalf("%+v", f)
	}
}

func TestRecordHTTPQuotedParameters(t *testing.T) {
	p := testHTTPRecord(t, false)
	for _, tc := range []struct {
		value, want string
		space       bool
	}{
		{"multipart/mixed; comment=\"boundary=spring\"; BOUNDARY=June", "June", false},
		{"multipart/mixed; comment='boundary=spring' boundary=\"June notes\"", "June notes", false},
		{"multipart/mixed; boundary=June ; charset=utf-8", "June", true},
		{"multipart/mixed; boundary=June notes", "June notes", true},
		{"multipart/mixed; boundary= June", "June", false},
		{"multipart/mixed; boundary=June; boundary=May", "June", false},
	} {
		src := "Content-Type: " + tc.value + "\r\nNote: hello"
		f := httpRecordCuts(t, p, src, false, 2)
		e := f.fields[0].Parameter
		if e.Role != 7 || e.Space != tc.space || src[e.ValueStart-37:e.ValueEnd-37] != tc.want {
			t.Fatalf("%s %+v", src, e)
		}
	}
}

func TestRecordHTTPBoundedCR(t *testing.T) {
	p := testHTTPRecord(t, false)
	const base = 37
	b := "Note: prose" + strings.Repeat("\r", 16) + "line\r\nNote: May\r\r\n\r\nend"
	f := httpRecordCuts(t, p, b, false, 2)
	if !f.BareBreak || !f.Separated || f.Lines != 2 || !f.fields[0].Control || f.fields[1].Control ||
		b[f.fields[1].ValueStart-base:f.fields[1].ValueEnd-base] != "May" {
		t.Fatalf("%+v", f)
	}
	var r RecordHTTPReader
	var lines [1]RecordHTTPLine
	if err := r.Reset(p, 0, false, lines[:], nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Feed([]byte("Note: item"+strings.Repeat("\r", 512)), false); err != nil || r.cr > 2 {
		t.Fatal(r.cr, err)
	}
	if _, err := r.Feed([]byte("\n\r\n"), true); err != nil || !r.Done() || lines[0].ValueEnd != 10 {
		t.Fatal(lines[0], err)
	}
}

func TestRecordBorrowedBuffers(t *testing.T) {
	p, chunks := testHTTPRecord(t, false), testRecordChunks(t, 24)
	src := []byte("GET /note HTTP/1.1\r\nNote: hello\r\n\r\n")
	body := []byte("3\r\nsky\r\n0\r\n\r\n")
	if n := testing.AllocsPerRun(200, func() {
		var fields [40]RecordHTTPLine
		var members [12]RecordHTTPMember
		f := p.Read(src, false, fields[:], members[:])
		if !f.HasStart || f.Lines != 1 || f.BodyStart != len(src) {
			panic("HTTP fields")
		}
		var data [512]byte
		var spans [16]GrammarSpan
		var trailers [48]RecordChunkTrailer
		c, err := chunks.Read(body, data[:], spans[:], trailers[:])
		if err != nil || c.Decoded != 3 || c.Chunks != 1 || string(data[:3]) != "sky" {
			panic("body")
		}
	}); n != 0 {
		t.Fatalf("%g allocations per borrowed record", n)
	}
}
