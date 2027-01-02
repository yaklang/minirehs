package ragel

import (
	"strings"
	"testing"
)

// The two independent readers are specifications only. Production
// callers borrow a single event table and a bounded terminal checkpoint.
func checkCaptureViews(t *testing.T, p *RequestRecordPlan, src string, mode RequestRecordMode, limit int) {
	t.Helper()
	b := []byte(src)
	var got, raw, trim [40]RecordHTTPLine
	var gm, rm, tm [12]RecordHTTPMember
	m := min(limit, len(gm))
	q, c := p.ReadCapture(b, mode, got[:limit], gm[:m])
	r := p.Read(b, mode, raw[:limit], rm[:m])
	input := strings.TrimRight(src, " \t\r\n\v\f")
	f := p.records.Read([]byte(input), false, trim[:limit], tm[:m])
	if q != r {
		t.Fatalf("request %q limit=%d\n got %+v\nwant %+v", src, limit, q, r)
	}
	if c.End != len(input) || c.RecordHTTPFacts != f {
		t.Fatalf("capture %q limit=%d\n got %+v\nwant %+v", src, limit, c.RecordHTTPFacts, f)
	}
	for i, w := range raw[:r.Lines] {
		if got[i] != w {
			t.Fatalf("request field %q %d\n got %+v\nwant %+v", src, i, got[i], w)
		}
	}
	for i, w := range trim[:f.Lines] {
		g := *c.Line(got[:limit], i)
		// These projections are exclusive to the request plan.
		g.ExtraID, g.PseudoStart, g.FoldFirst = 0, 0, 0
		g.FoldHit, g.FoldContent, g.CompactName, g.PseudoExact = false, false, false, false
		if g != w {
			t.Fatalf("capture field %q %d\n got %+v\nwant %+v", src, i, g, w)
		}
	}
	for i, w := range rm[:r.Members] {
		if gm[i] != w {
			t.Fatal("request member", src, i, gm[i], w)
		}
	}
	for i, w := range tm[:f.Members] {
		if gm[i] != w {
			t.Fatal("capture member", src, i, gm[i], w)
		}
	}
	if c.Line(got[:limit], -1) != nil || c.Line(got[:limit], f.Lines) != nil {
		t.Fatal("read uncommitted event")
	}
}

func TestRequestRecordCaptureViews(t *testing.T) {
	p := testRequestPlan(t)
	for _, tc := range []struct {
		mode RequestRecordMode
		head string
	}{
		{RequestLine, "GET /notes?day=May HTTP/1.1\r\nHost: example.test"},
		{RequestLine, "GET /notes?q=green tea\nHost: example.test\nNote: June"},
		{RequestLine, "POST /notes HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/mixed; boundary=journal"},
		{RequestLine, "GET /notes HTTP/1.1\r\nHost: example.test\r\nTrailer: Progress, Digest"},
		{RequestLine, "GET /notes HTTP/1.1\nHost: example.test\nNote: calendar\n Monday"},
		{RequestPseudo, ":method: GET\r\n:path: /notes?month=May\r\n:authority: example.test"},
		{RequestPseudo, ":method: GET\n:path: /calendar\n:path: /notes?month=May"},
		{RequestFields, "Content-Type: text/plain\nCalendar: June"},
	} {
		for _, sep := range []string{"", "\r", "\n", "\r\n", "\r\n\r\n", "\n\n", "\r\n\n", "\n\r\n", "\r\r\n\r\n"} {
			for _, body := range []string{"", "  ", "\t\r\n  ", "May", "  May  \n", "May\r\n\r\nJune", "May\n\nJune\r\n\r\nJuly"} {
				for _, limit := range []int{0, 1, 3, 40} {
					checkCaptureViews(t, p, tc.head+sep+body, tc.mode, limit)
				}
			}
		}
	}
}

func TestRequestRecordCapturePrefixes(t *testing.T) {
	p := testRequestPlan(t)
	for _, s := range []string{
		"GET /notes?day=May HTTP/1.1\r\nHost: example.test\r\nNote: morning   \r\n\r\nJune",
		"GET /notes HTTP/1.1\nHost: example.test\n\nMay\r\n\r\nJune",
		"GET /notes HTTP/1.1\nHost: example.test\n\r\nMay\r\n\r\nJune",
	} {
		for i := 0; i <= len(s); i++ {
			checkCaptureViews(t, p, s[:i], RequestLine, 40)
		}
	}
}

func TestRequestRecordCaptureStorage(t *testing.T) {
	p := testRequestPlan(t)
	for _, s := range []string{
		"GET /notes HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"GET /notes HTTP/1.1\nHost: example.test\n\nMay\r\n\r\nJune",
		"GET /notes HTTP/1.1\r\nHost: example.test\r\nTrailer: Progress, Digest   ",
	} {
		b := []byte(s)
		allocs := testing.AllocsPerRun(5, func() {
			var fields [40]RecordHTTPLine
			var members [12]RecordHTTPMember
			q, c := p.ReadCapture(b, RequestLine, fields[:], members[:])
			if q.Lines == 0 || c.Line(fields[:], 0) == nil {
				t.Fatal("missing field")
			}
		})
		if allocs != 0 {
			t.Fatalf("request reader or output table escaped: %v allocations", allocs)
		}
	}
}

// An independent capture cursor with the same dictionary is an oracle
// for both words, including when the two target grammars disagree.
func TestRequestRecordCaptureTarget(t *testing.T) {
	terms := []LiteralBit{{0, "notes"}, {1, "june"}, {72, "may"}, {76, "calendar"}}
	mask, err := CompileLiteralMask(terms)
	if err != nil {
		t.Fatal(err)
	}
	p := testRequestPlanForTarget(t, mask)
	var lines [3]RecordHTTPLine
	_, capture := p.ReadCapture([]byte("GET /notes/May?view=calendar HTTP/1.1\r\nHost: example.test\r\n\r\n"), RequestLine, lines[:], nil)
	if capture.PathLo != 1 || capture.PathHi != 1<<(72-64) || capture.QueryLo != 0 || capture.QueryHi != 1<<(76-64) {
		t.Fatalf("wrong shared projections: path %x/%x query %x/%x", capture.PathLo, capture.PathHi, capture.QueryLo, capture.QueryHi)
	}
	for _, s := range []string{
		"GET /notes/May?view=calendar HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"GET /calendar/June?notes=May HTTP/1.1\nHost: example.test\n\nJune",
		"GET /notes/May June\nHost: example.test\n\n",
		"GET  /notes/May HTTP/1.1\nHost: example.test\n\n",
		"GET\t/calendar/June HTTP/1.1\nHost: example.test\n\n",
		"GET /calendar/May",
	} {
		checkCaptureViews(t, p, s, RequestLine, 3)
	}
}

func TestRequestRecordRecoveredMedia(t *testing.T) {
	p := testRequestPlan(t)
	parent := p.records
	media, err := CompileMediaPlan(MediaSpec{Syntax: fixtureQualified(), Terms: []MediaTerm{{ID: 1, Scope: MediaWhole, Match: WordContains, Text: "May", Class: 8}}})
	if err != nil {
		t.Fatal(err)
	}
	p.records, err = parent.WithRecoveredMedia([]string{"Note(month)"}, media)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Note", "", "Note(month) ", "Note:month", "Note\nmonth"} {
		if _, err := parent.WithRecoveredMedia([]string{name}, media); err == nil {
			t.Fatal("accepted invalid declaration", name)
		}
	}
	for _, plan := range []*RecordHTTPPlan{nil, {}, p.records, testHTTPRecord(t, true)} {
		if _, err := plan.WithRecoveredMedia([]string{"Note(month)"}, media); err == nil {
			t.Fatal("invalid, duplicate or strict recovery declaration")
		}
	}
	const s = "GET /calendar HTTP/1.1\r\nNote(MONTH) : May  \r\nNote(day): May\r\n Note(month): May\r\nNote(month): June  "
	checkCaptureViews(t, p, s, RequestLine, 4)
	var fields [4]RecordHTTPLine
	if f := parent.Read([]byte(s), false, fields[:], nil); f.Lines != 4 || fields[0].ValueClass != 0 {
		t.Fatal("parent mutated")
	}
	var r RequestRecordReader
	if err := r.Reset(p, 31, RequestLine, fields[:], nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(s); i++ {
		if n, err := r.Feed([]byte{s[i]}, i+1 == len(s)); n != 1 || err != nil {
			t.Fatal(i, n, err)
		}
	}
	h := &fields[0]
	if h.Valid || h.ID != 0 || h.Role != 0 || h.Status&(Invalid|Recovered) != Invalid|Recovered || h.ValueClass != 8 ||
		s[h.ValueStart-31:h.ValueEnd-31] != "May" {
		t.Fatal(*h)
	}
	for _, v := range fields[1:] {
		if v.ValueClass != 0 {
			t.Fatal("projection crossed field boundary", v)
		}
	}
}

func TestRequestRecordCaptureLimits(t *testing.T) {
	p := testRequestPlan(t)
	for _, s := range []string{
		"GET /notes HTTP/1.1\r\nTrailer: " + strings.Repeat("Note, ", 15) + "Date\t \r\n\r\n",
		"GET /notes HTTP/1.1\n" + strings.Repeat("Note: May\n", 41) + "\nJune\r\n\r\nJuly",
		"GET /notes HTTP/1.1\n\n\n\r\n\r\nJune",
		"GET /notes HTTP/1.1\nHost: example.test\n\r\r\n\r\nJune",
		"GET /notes HTTP/1.1\r\nNote: May\t\v\f \r\n\t",
		"GET /notes HTTP/1.1\r\nNote: May\r\r\r\n\r\nJune",
	} {
		for _, limit := range []int{0, 1, 3, 40} {
			checkCaptureViews(t, p, s, RequestLine, limit)
		}
	}
	selected, err := CompileRequestRecordPlan(RequestRecordSpec{Records: p.records, Path: p.path, Fields: []RecordHTTPField{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, plan := range []*RequestRecordPlan{nil, {}, selected} {
		q, c := plan.ReadCapture([]byte("GET /notes HTTP/1.1"), RequestLine, nil, nil)
		if q.Status != Invalid || c.Status != Invalid || q.Query != -1 || q.Version != -1 || c.Lines != 0 {
			t.Fatal("invalid capture plan", q, c)
		}
	}
}
