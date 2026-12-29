package ragel

import (
	"bytes"
	"math"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

const multipartTestBase = 47

func multipartTestSpec(t *testing.T) MultipartSpec {
	t.Helper()
	headers, err := fixtureProperties(PropertySpec{
		Keys:  []PropertyKey{{Name: "Content-Disposition", Role: 1}, {Name: "Content-Type", Role: 2}, {Name: "Content-Transfer-Encoding", Role: 3}, {Name: "Content-ID", Role: 4}},
		Marks: []PropertyMark{{Roles: []Role{2}, Mask: 1, Bytes: ";"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := CompileMediaPlan(MediaSpec{Syntax: fixtureQualified(), Terms: []MediaTerm{{ID: 1, Scope: MediaEssence, Match: WordExact, Text: "text/plain", Class: 2}, {ID: 2, Scope: MediaWhole, Match: WordExact, Text: "text/plain", Class: 4}}})
	if err != nil {
		t.Fatal(err)
	}
	return MultipartSpec{Headers: headers, Fields: []MultipartField{
		{Role: 1, Parameters: testMIMEPlan(t, 0)}, {Role: 2, Media: m}, {Role: 3, Tokens: []string{"base64", "binary"}},
	}, RecoverOpening: true}
}

type multipartTestResult struct {
	Primary, Alternate MultipartFacts
	Parts              []MultipartPart
	Headers            []MultipartHeader
	Params             []MultipartParameter
	Values             map[MultipartScope]string
}

func collectMultipart(t *testing.T, p *MultipartPlan, boundary, alt, wire string, cuts ...int) multipartTestResult {
	t.Helper()
	var r MultipartReader
	const base = multipartTestBase
	key, second := []byte(boundary), []byte(alt)
	if err := r.Reset(p, base, key, second); err != nil {
		t.Fatal(err)
	}
	clear(key)
	clear(second)
	got := multipartTestResult{Values: make(map[MultipartScope]string)}
	sink := MultipartSink{
		Parameter: func(e MultipartParameter) {
			if e.Start < base || e.End > base+len(wire) || e.ValueStart < e.Start || e.ValueEnd > e.End || e.ValueStart > e.ValueEnd || e.NameStart < e.Start || e.NameEnd > e.Equal || e.Equal >= e.ValueStart {
				t.Fatalf("parameter span %+v", e)
			}
			e.Unfolded = bytes.Clone(e.Unfolded)
			got.Params = append(got.Params, e)
		},
		Header: func(e MultipartHeader) {
			if e.Start < base || e.ValueStart < e.Start || e.ValueEnd > e.End || e.ValueStart > e.ValueEnd || e.End > e.Next || e.Next > base+len(wire) {
				t.Fatalf("header span %+v", e)
			}
			e.Unfolded = bytes.Clone(e.Unfolded)
			got.Headers = append(got.Headers, e)
		},
		Data: func(scope MultipartScope, x GrammarSpan) {
			if x.RawStart < base || x.RawEnd > base+len(wire) || x.Start != len(got.Values[scope]) || x.End <= x.Start || x.RawEnd-x.RawStart != x.End-x.Start {
				t.Fatalf("data %+v %+v", scope, x)
			}
			got.Values[scope] += wire[x.RawStart-base : x.RawEnd-base]
		},
		Part: func(e MultipartPart) {
			if e.Start < base || e.End < e.Start || e.BodyStart < e.Start || e.BodyStart > e.End || e.End > e.BoundaryStart || e.Next < e.BoundaryStart || e.Next > base+len(wire) {
				t.Fatalf("part span %+v", e)
			}
			if want := wire[e.BodyStart-base : e.End-base]; want != got.Values[e.MultipartScope] {
				t.Fatalf("body %q want %q part %+v input %q", got.Values[e.MultipartScope], want, e, wire)
			}
			got.Parts = append(got.Parts, e)
		},
	}
	off := 0
	for _, cut := range cuts {
		b := []byte(wire[off:cut])
		if err := r.Feed(b, false, sink); err != nil {
			t.Fatal(err)
		}
		clear(b)
		off = cut
	}
	if err := r.Feed([]byte(wire[off:]), true, sink); err != nil {
		t.Fatal(err)
	}
	got.Primary = r.Facts()
	var ok bool
	got.Alternate, ok = r.Alternate()
	if !r.Done() || ok != (alt != "") || got.Primary.End != base+len(wire) {
		t.Fatal("terminal", got.Primary)
	}
	return got
}

func compareMultipartCuts(t *testing.T, p *MultipartPlan, boundary, alt, wire string) multipartTestResult {
	t.Helper()
	want := collectMultipart(t, p, boundary, alt, wire)
	check := func(cuts ...int) {
		got := collectMultipart(t, p, boundary, alt, wire, cuts...)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("cuts %v input %q\ngot %+v\nwant %+v", cuts, wire, got, want)
		}
	}
	all := make([]int, len(wire)+1)
	for i := range all {
		all[i] = i
		check(i, i)
	}
	check(all...)
	r := rand.New(rand.NewSource(179))
	for i := 0; i < 12; i++ {
		var cuts []int
		for n := 0; n < len(wire); n += 1 + r.Intn(14) {
			cuts = append(cuts, n)
		}
		check(cuts...)
	}
	return want
}

func TestMultipartReaderSplits(t *testing.T) {
	p, err := CompileMultipartPlan(multipartTestSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	const value = "red--Ab\r\n--Ab-x\n--AB\r\n--Ab--x\n--Ab  x\r\n--A\r\nblue\x00"
	const msg = "Preamble\r\n--Ab \t\r\nContent-Disposition: form-data; name=\"notes;1\"\r\nContent-Type: Text/Plain; charset=utf-8\r\nContent-Transfer-Encoding: BINARY\t\r\n\r\n" + value + "\r\n--Ab\nContent-Type: text/plain  \n\n\n--Ab-- \t\r\nend"
	got := compareMultipartCuts(t, p, "Ab", "", msg)
	f := got.Primary
	if !f.Opened || !f.Closed || f.Status != 0 || f.Parts != 2 || f.Headers != 4 || f.CloseEnd != multipartTestBase+len(msg)-3 || f.First != multipartTestBase+len("Preamble\r\n") {
		t.Fatal(f)
	}
	if got.Values[MultipartScope{}] != value || !got.Parts[1].HasBody || got.Parts[1].End != got.Parts[1].BodyStart || !got.Parts[1].Closed {
		t.Fatal(got.Parts, got.Values)
	}
	if len(got.Params) != 1 || got.Params[0].Role != 1 || got.Headers[1].Media.Classes != 2 || got.Headers[1].ValueTags != 1 || got.Headers[2].Token != 2 || got.Headers[3].Media.Classes != 6 {
		t.Fatal(got.Params, got.Headers)
	}
	e := got.Params[0]
	if msg[e.ValueStart-multipartTestBase:e.ValueEnd-multipartTestBase] != "notes;1" {
		t.Fatal(e)
	}
	for _, wire := range []string{"", "--Ab", "--Ab\r\n", "--Ab--", "--Ab--\t", "--Ab--\r", "--Ab\n--Ab--\n", "--Ab\r\nContent-ID: A\r\n\r\nhello\r\n--Ab-", "--Ab\nContent-ID: brief\n\n\x00\r", "--Ab\r\nContent-Disposition: form-data; name=\"red\r\n--Ab\r\nContent-ID: b\r\n\r\nnext\r\n--Ab--"} {
		compareMultipartCuts(t, p, "Ab", "", wire)
	}
}

func TestMultipartReaderRecoveryAndFolds(t *testing.T) {
	p, err := CompileMultipartPlan(multipartTestSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	const first = "--New\r\nContent-Disposition: form-data;\r\n name=\"Tea\r\n  Time\"; file*0*=a\r\nContent-Type:\r\n text/plain\r\n\r\nbook\r\n--New--"
	for _, b := range []string{"", "old", "New"} {
		got := compareMultipartCuts(t, p, b, "", first)
		if got.Primary.RecoveredOpening != (b != "New") || got.Primary.Status != Invalid|Recovered || !got.Primary.Closed || len(got.Params) != 2 || len(got.Headers) != 2 || got.Values[MultipartScope{}] != "book" {
			t.Fatal(got)
		}
		h := got.Headers[0]
		e := got.Params[0]
		if !h.Folded || string(h.Unfolded) != "form-data; name=\"Tea Time\"; file*0*=a" || string(e.Unfolded) != "Tea Time" || got.Headers[1].Media.Classes != 6 {
			t.Fatal(h, e, got.Headers[1])
		}
		if raw := first[e.ValueStart-multipartTestBase : e.ValueEnd-multipartTestBase]; raw != "Tea\r\n  Time" {
			t.Fatal(raw)
		}
	}
	got := compareMultipartCuts(t, p, "New", "", "prefix"+first)
	if !got.Primary.RecoveredOpening || len(got.Parts) != 1 {
		t.Fatal(got)
	}
	got = compareMultipartCuts(t, p, "unknown", "", "--Other\nUnknown: value\n\na\n--Other--")
	if got.Primary.Opened || got.Primary.Status != Partial|Invalid || len(got.Parts) != 0 {
		t.Fatal(got)
	}
	got = compareMultipartCuts(t, p, "New", "", "--New\r\nBroken\r\nContent-ID: ok\r\n\r\nblue")
	if got.Primary.Closed || got.Primary.Status != Partial|Invalid|Recovered || !got.Parts[0].Truncated || got.Values[MultipartScope{}] != "blue" || len(got.Headers) != 2 {
		t.Fatal(got)
	}
}

func TestMultipartReaderViewsAndLimits(t *testing.T) {
	s := multipartTestSpec(t)
	s.MaxHeaders, s.MaxParts, s.MaxFoldBytes, s.MaxBoundary = 1, 1, 40, 8
	p, err := CompileMultipartPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	const body = "--A\r\nContent-ID: a\r\n\r\nouter\r\n--A2\r\nContent-ID: b\r\n\r\ninner\r\n--A2--\r\n--A--\r\n"
	got := compareMultipartCuts(t, p, "A", "A2", body)
	if !got.Primary.Closed || !got.Alternate.Closed || got.Values[MultipartScope{View: 1}] != "inner" || !strings.Contains(got.Values[MultipartScope{}], "--A2--") || len(got.Headers) != 2 {
		t.Fatal(got)
	}
	got = compareMultipartCuts(t, p, "A", "", "--A\nContent-ID: one\nMore: other\n\na\n--A\nContent-ID: two\n\nb\n--A--")
	if !got.Primary.HeadersLimited || !got.Primary.PartsLimited || got.Primary.Status != Overflow || got.Primary.Parts != 2 || len(got.Parts) != 1 || !got.Primary.Closed || got.Values[MultipartScope{}] != "a" {
		t.Fatal(got)
	}
	got = compareMultipartCuts(t, p, "A", "", "--A\nContent-ID: a\n "+strings.Repeat("z", 55)+"\n\nbody\n--A--")
	if got.Primary.Status&Overflow == 0 || got.Values[MultipartScope{}] != "body" || string(got.Headers[0].Unfolded) != "" {
		t.Fatal(got)
	}
	got = compareMultipartCuts(t, p, "very-long-boundary", "", "--A\nContent-ID: one\n\nyes\n--A--")
	if !got.Primary.RecoveredOpening || got.Primary.Status&Overflow == 0 {
		t.Fatal(got)
	}
}

func TestMultipartReaderLifecycle(t *testing.T) {
	for _, s := range []MultipartSpec{{RecoverOpening: true}, {MaxBoundary: MaxMultipartBoundary + 1}, {MaxFoldBytes: MaxMultipartFold + 1}, {MaxHeaders: -1}, {MaxParts: -1}} {
		if _, err := CompileMultipartPlan(s); err == nil {
			t.Fatal(s)
		}
	}
	s := multipartTestSpec(t)
	s.Fields = append(s.Fields, s.Fields[0])
	if _, err := CompileMultipartPlan(s); err == nil {
		t.Fatal("duplicate")
	}
	p, err := CompileMultipartPlan(MultipartSpec{})
	if err != nil {
		t.Fatal(err)
	}
	var r MultipartReader
	var sink MultipartSink
	if r.Reset(nil, 0, nil, nil) == nil || r.Reset(p, -1, nil, nil) == nil || r.Reset(p, math.MaxInt, []byte("b"), nil) != nil {
		t.Fatal("reset")
	}
	if err := r.Feed([]byte("."), true, sink); err == nil || r.Done() {
		t.Fatal("offset")
	}
	r.Reset(p, 32, []byte("b"), []byte("c"))
	r.Feed([]byte("--b\r"), false, sink)
	if r.Status() != Partial|Pending {
		t.Fatal(r.Status())
	}
	r.Reset(p, 0, []byte("x"), nil)
	r.Feed([]byte("--x\r\ntext\r\n--x--"), true, sink)
	if _, ok := r.Alternate(); ok || r.Status() != 0 || r.Facts().Parts != 1 || r.Feed(nil, true, sink) == nil {
		t.Fatal(r.Facts())
	}
	got := compareMultipartCuts(t, p, "x", "", "--x\nplain\n--x--")
	if got.Values[MultipartScope{}] != "plain" {
		t.Fatal(got)
	}
}

func TestMultipartChunkedComposition(t *testing.T) {
	p, err := CompileMultipartPlan(multipartTestSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	chunks := chunkTestPlan(t, 4)
	const base = 313
	const head = "--m\r\nContent-Disposition: form-data; name=\"one\"\r\n\r\n"
	const value = "green\r\nblue"
	const entity = head + value + "\r\n--m--"
	// Three-byte chunks deliberately split names, delimiters, data
	// and CRLF. Keep an independent per-byte wire map in the test.
	var buf bytes.Buffer
	var wireAt []int
	for s := entity; len(s) > 0; {
		n := min(3, len(s))
		buf.WriteByte(byte('0' + n))
		buf.WriteString("\r\n")
		for _, c := range []byte(s[:n]) {
			wireAt = append(wireAt, base+buf.Len())
			buf.WriteByte(c)
		}
		buf.WriteString("\r\n")
		s = s[n:]
	}
	buf.WriteString("0\r\nX-Note: ok\r\n\r\n")
	end := buf.Len()
	buf.WriteString("next")
	wire := buf.Bytes()
	for _, width := range []int{1, 2, 5, 13, len(wire)} {
		var c ChunkReader
		var r MultipartReader
		if err := c.Reset(chunks, base, len(entity)); err != nil {
			t.Fatal(err)
		}
		if err := r.Reset(p, 0, []byte("m"), nil); err != nil {
			t.Fatal(err)
		}
		var part MultipartPart
		var name MultipartParameter
		var spans []GrammarSpan
		sink := MultipartSink{
			Part:      func(x MultipartPart) { part = x },
			Parameter: func(x MultipartParameter) { name = x },
		}
		off := 0
		for !c.Done() {
			var e ChunkEvent
			top := min(off+width, len(wire))
			n, ok, err := c.Next(wire[off:top], top == len(wire), &e)
			if err != nil || n == 0 {
				t.Fatal(err, n)
			}
			off += n
			if ok && e.Kind == ChunkData {
				d := e.Data
				spans = append(spans, d)
				if err := r.Feed(wire[d.RawStart-base:d.RawEnd-base], false, sink); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := r.Feed(nil, true, sink); err != nil {
			t.Fatal(err)
		}
		if off != end || c.Status() != 0 || r.Status() != 0 || c.Facts().Trailers != 1 || !part.Closed || entity[name.ValueStart:name.ValueEnd] != "one" || entity[part.BodyStart:part.End] != value {
			t.Fatal(width, c.Facts(), r.Facts(), part, name)
		}
		at := 0
		for _, span := range spans {
			for i := span.Start; i < span.End; i++ {
				if at != i || span.RawStart+(i-span.Start) != wireAt[i] {
					t.Fatalf("width %d position %d: %+v", width, i, span)
				}
				at++
			}
		}
		if at != len(entity) {
			t.Fatal("missing bytes")
		}
	}
}

func TestMultipartReaderConditionalActivation(t *testing.T) {
	s := multipartTestSpec(t)
	s.RecordSeparators = true
	p, err := CompileMultipartPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	var r MultipartReader
	if err := r.Reset(p, 16, []byte("B"), nil); err != nil {
		t.Fatal(err)
	}
	var seen []int
	var parts []MultipartPart
	sink := MultipartSink{
		Admit:     func(scope MultipartScope) bool { return scope.Part != 1 },
		Header:    func(e MultipartHeader) { seen = append(seen, e.Part) },
		Parameter: func(MultipartParameter) { t.Fatal("unselected field activated") },
		Part:      func(e MultipartPart) { parts = append(parts, e) },
	}
	const wire = "--B\r\nContent-ID: 1\r\n\r\nblue\r\n--B\r\nContent-Disposition: form-data; name=two\r\n\r\ngreen\r\n--B\r\nContent-ID: 3\r\n\r\nred\r\n--B--"
	if err := r.Feed([]byte(wire), true, sink); err != nil {
		t.Fatal(err)
	}
	f := r.Facts()
	if !reflect.DeepEqual(seen, []int{0, 2}) || len(parts) != 2 || f.Parts != 3 || f.Headers != 2 || !f.Closed || !f.PartsLimited || f.Status != Overflow {
		t.Fatal(f, parts, seen)
	}
	got := compareMultipartCuts(t, p, "B", "", "--B\n\n\nblue\n--B--")
	if got.Values[MultipartScope{}] != "blue" {
		t.Fatal(got)
	}
}

func TestMultipartReaderRecordSeparators(t *testing.T) {
	s := multipartTestSpec(t)
	s.RecordSeparators = true
	p, err := CompileMultipartPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	const head = "--B\nContent-ID: first\n\n"
	const second = "Content-Disposition: form-data; name=second"
	for _, tc := range []struct {
		rest, body string
		accept     bool
	}{
		{second + "\n\nblue", second + "\n\nblue", false},
		{second + "\r\n\r\nblue", "blue", true},
		{"one\r\n\r\ntwo", "two", true},
		{"one\r\n", "one\r\n", false},
	} {
		got := compareMultipartCuts(t, p, "B", "", head+tc.rest+"\r\n--B--")
		if len(got.Parts) != 1 || got.Parts[0].AcceptPending != tc.accept || got.Values[MultipartScope{}] != tc.body {
			t.Fatal(tc, got)
		}
		if tc.accept {
			if got.Primary.Status != Invalid|Recovered || got.Primary.Headers != 2 {
				t.Fatal(got)
			}
		} else if got.Primary.Status != 0 || got.Primary.Headers != 1 {
			t.Fatal(got)
		}
		for _, e := range got.Params {
			if e.Status&Pending == 0 {
				t.Fatal("tentative parameter published", e)
			}
		}
	}
}

func TestMultipartReaderSharedPlan(t *testing.T) {
	p, err := CompileMultipartPlan(multipartTestSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, delimiter := range []string{"a", "b", "c"} {
		t.Run(delimiter, func(t *testing.T) {
			t.Parallel()
			wire := "--" + delimiter + "\r\nContent-ID: label\r\n\r\n" + delimiter + "\r\n--" + delimiter + "--\r\n"
			got := collectMultipart(t, p, delimiter, "", wire, 1, 2, 5)
			if got.Primary.Status != 0 || got.Values[MultipartScope{}] != delimiter {
				t.Fatal(got)
			}
		})
	}
}

func TestMultipartReaderPendingParent(t *testing.T) {
	s := multipartTestSpec(t)
	s.RecordSeparators = true
	p, err := CompileMultipartPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	const text = "Content-Disposition: form-data; name=z; file*0*=page"
	const wire = "--b\nContent-ID: first\n\n" + text + "\n--b\nContent-ID: next\n\nblue\n--b--"
	got := compareMultipartCuts(t, p, "b", "", wire)
	if len(got.Params) != 2 || len(got.Parts) != 2 || got.Parts[0].AcceptPending || got.Primary.Headers != 2 || got.Values[MultipartScope{}] != text || got.Values[MultipartScope{Part: 1}] != "blue" {
		t.Fatal(got)
	}
	for _, e := range got.Params {
		parent := false
		for _, h := range got.Headers {
			if h.Part == e.Part && h.Start == e.HeaderStart && h.Status&Pending != 0 {
				parent = true
			}
		}
		if e.Status&Pending == 0 || !parent {
			t.Fatal(e, got.Headers)
		}
	}
}
