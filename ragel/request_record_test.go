package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func testRequestPlan(t *testing.T) *RequestRecordPlan {
	t.Helper()
	return testRequestPlanForTarget(t, nil)
}

// Bind both consumers at compile time. A different target alphabet also
// changes the byte columns owned by the path plan.
func testRequestPlanForTarget(t *testing.T, target *LiteralMask) *RequestRecordPlan {
	t.Helper()
	spec := testHTTPRecordSpec(t, false)
	spec.Target = target
	var err error
	spec.Pseudo, err = fixtureProperties(PropertySpec{Keys: []PropertyKey{{Name: "method"}, {Name: "path"}, {Name: "authority"}}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileRecordHTTPPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := fixtureProperties(PropertySpec{Keys: []PropertyKey{{Name: "calendar"}}})
	if err != nil {
		t.Fatal(err)
	}
	mask, err := CompileLiteralMask([]LiteralBit{{0, "notes"}, {1, "may"}})
	if err != nil {
		t.Fatal(err)
	}
	if target == nil {
		target = mask
	}
	path, err := CompilePathSchema(PathSchema{Whole: target})
	if err != nil {
		t.Fatal(err)
	}
	q, err := CompileRequestRecordPlan(RequestRecordSpec{Records: p, Extra: extra, Inline: extra,
		Markers: []string{" HTTP/1.1 "}, MarkerOffset: 4, Path: path, Continuation: mask})
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestRequestRecordSplits(t *testing.T) {
	p := testRequestPlan(t)
	for _, tc := range []struct {
		mode                    RequestRecordMode
		raw, target, path, body string
	}{
		{RequestLine, "GET /notes?date=May HTTP/1.1\r\nHost: example.test\r\n\r\nmore", "/notes?date=May", "/notes", "more"},
		{RequestLine, "GET /notes?q=green tea   \nHost: example.test\n\nbody", "/notes?q=green tea", "/notes", "body"},
		{RequestLine, "GET /notes  HTTP/1.1 \nHost: example.test\n\r\nbody", "/notes ", "/notes ", "body"},
		{RequestLine, "GET /notes HTTP/2.0\r\nHost: example.test", "/notes", "/notes", ""},
		{RequestPseudo, ":method: GET\n:path:  /notes?q=May  \n:authority: example.test\n\none", "/notes?q=May", "/notes", "one"},
		{RequestPseudo, ":method: GET\r\n:path: /notes?d=May\r\n:path: /notes \r\n\r\ntwo", "/notes", "/notes", "two"},
		{RequestFields, "Content-Type: text/plain; charset=utf-8\n\nMay\r\n\r\nJune", "", "", "May\r\n\r\nJune"},
	} {
		const base = 71
		read := func(cut int) (RequestRecordFacts, []RecordHTTPLine) {
			var r RequestRecordReader
			lines := make([]RecordHTTPLine, 8)
			if err := r.Reset(p, base, tc.mode, lines, nil); err != nil {
				t.Fatal(err)
			}
			for i := 0; !r.Done(); {
				end := len(tc.raw)
				if cut < 0 {
					end = min(i+1, end)
				} else if i == 0 && cut != 0 {
					end = cut
				}
				data := []byte(tc.raw[i:end])
				n, err := r.Feed(data, end == len(tc.raw))
				if err != nil || n > len(data) || n == 0 && !r.Done() {
					t.Fatal(cut, n, err)
				}
				for k := range data {
					data[k] = 0
				}
				i += n
			}
			f := r.Facts()
			return f, lines[:f.Lines]
		}
		f, lines := read(0)
		if tc.mode != RequestFields && (tc.raw[f.TargetStart-base:f.TargetEnd-base] != tc.target || f.Path.Bytes != len(tc.path) || f.Path.Seen != 1) {
			t.Fatalf("%q %+v", tc.raw, f)
		}
		if tc.raw[f.BodyStart-base:] != tc.body || f.Next != f.BodyStart {
			t.Fatalf("body %q %+v", tc.raw, f)
		}
		if tc.mode == RequestFields && tc.raw[lines[0].ValueStart-base:lines[0].EssenceEnd-base] != "text/plain" {
			t.Fatal(lines[0])
		}
		for split := -1; split <= len(tc.raw); split++ {
			g, h := read(split)
			if !reflect.DeepEqual(g, f) || !reflect.DeepEqual(h, lines) {
				t.Fatalf("%q split %d: %+v != %+v", tc.raw, split, g, f)
			}
		}
	}
}

func TestRequestRecordScopes(t *testing.T) {
	p := testRequestPlan(t)
	var lines [5]RecordHTTPLine
	src := "GET /notes HTTP/1.1 Calendar: May\r\nHost: example.test\r\n  calendar: May\r\n  other_field: next\r\n\r\n"
	f := p.Read([]byte(src), RequestLine, lines[:], nil)
	if !f.Inline || !lines[f.Headers+1].CompactName || !lines[f.Headers+1].FoldHit || lines[f.Headers+2].CompactName || lines[f.Headers+2].FoldHit {
		t.Fatal(f, lines)
	}
	for _, line := range []string{"  Calendar: May", "\tnote: notes", "\tsection"} {
		h := p.Field([]byte(line))
		if !h.Continuation || h.FoldHit != (strings.Contains(line, "May") || strings.Contains(line, "notes")) {
			t.Fatal(line, h)
		}
	}
}

func TestRequestRecordSelection(t *testing.T) {
	base := testRequestPlan(t)
	head, err := CompileLiteralMask([]LiteralBit{{0, "multipart/"}})
	if err != nil {
		t.Fatal(err)
	}
	parent := base.records
	p, err := CompileRequestRecordPlan(RequestRecordSpec{
		Records: parent, Path: base.path, Head: head,
		Fields: []RecordHTTPField{parent.fields[3]},
	})
	if err != nil {
		t.Fatal(err)
	}
	// A versionless target still owns the first line. Its text does
	// not consume a header slot, and unselected decimal work stays off.
	const src = "GET /notes?month=May\nHost: example.test\nContent-Length: 4\nContent-Type: multipart/mixed; boundary=sample\n\nJune"
	var fields [3]RecordHTTPLine
	f := p.Read([]byte(src), RequestLine, fields[:], nil)
	if f.Headers != 0 || f.Lines != 3 || !f.HasStart || f.HeadLo != 1 || f.Status&Overflow != 0 || fields[1].Numeric || fields[2].ValueClass != 4 {
		t.Fatal(f, fields)
	}
	if h := fields[2].Parameter; src[h.ValueStart:h.ValueEnd] != "sample" {
		t.Fatal(h)
	}
	if parent.fields[2].DecimalLimit == 0 || parent.head == p.records.head {
		t.Fatal("changed parent")
	}
	for cut := 0; cut <= len(src); cut++ {
		var r RequestRecordReader
		var lines [3]RecordHTTPLine
		if err := r.Reset(p, 0, RequestLine, lines[:], nil); err != nil {
			t.Fatal(err)
		}
		n, err := r.Feed([]byte(src[:cut]), false)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Done() {
			if _, err := r.Feed([]byte(src[n:]), true); err != nil {
				t.Fatal(err)
			}
		}
		if g := r.Facts(); !reflect.DeepEqual(g, f) || !reflect.DeepEqual(fields, lines) {
			t.Fatal(cut, g, lines)
		}
	}
	g := p.Read([]byte(src), RequestLine, fields[:1], nil)
	if g.Status&Overflow == 0 || g.Lines != 1 || fields[0].Role != 1 || g.BodyStart != f.BodyStart {
		t.Fatal(g)
	}
}

func TestRequestRecordFieldFirst(t *testing.T) {
	parent := testRequestPlan(t)
	p, err := CompileRequestRecordPlan(RequestRecordSpec{Records: parent.records, Path: parent.path, Fields: []RecordHTTPField{}})
	if err != nil {
		t.Fatal(err)
	}
	const src = ":method: GET\n:path: /notes?q=May\n:path: /June  \n\ncalendar"
	const base = 27
	var lines [3]RecordHTTPLine
	var r RequestRecordReader
	if err := r.Reset(p, base, RequestPseudo, lines[:], nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; !r.Done(); i++ {
		if n, err := r.Feed([]byte{src[i]}, false); n != 1 || err != nil {
			t.Fatal(i, n, err)
		}
	}
	f := r.Facts()
	if f.HasStart || f.First.Start != base || !f.First.Terminated || f.First.Next != lines[0].Next || f.Lines != 3 || f.Headers != 0 ||
		f.Query != -1 || f.Path.Bytes != len("/June") || src[f.TargetStart-base:f.TargetEnd-base] != "/June" || src[f.BodyStart-base:] != "calendar" {
		t.Fatal(f, lines)
	}
	if _, err := r.Feed(nil, true); err == nil {
		t.Fatal("accepted input after the separator")
	}
	if err := r.Reset(p, base, RequestFields, lines[:], nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Feed([]byte("Note: June"), true); err != nil {
		t.Fatal(err)
	}
	if g := r.Facts(); g.Status&Partial == 0 || g.Query != -1 || g.Path.Bytes != 0 || g.Lines != 1 || g.First.Terminated || lines[0].PseudoID != 0 {
		t.Fatal(g)
	}
}
