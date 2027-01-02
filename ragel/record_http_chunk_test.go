package ragel

import (
	"reflect"
	"strings"
	"testing"
)

func testRecordChunks(t *testing.T, lines int) *RecordChunkPlan {
	t.Helper()
	h, err := fixtureProperties(PropertySpec{Keys: []PropertyKey{{Name: "note", Class: 7}}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := CompileChunkPlan(ChunkSpec{Syntax: fixtureBlockSyntax(), Trailers: h})
	if err != nil {
		t.Fatal(err)
	}
	m, err := CompileLiteralMask([]LiteralBit{{0, "0\r\n\r\n"}, {1, "ell"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileRecordChunkPlan(RecordChunkSpec{Chunks: c, MaxDigits: 4, MaxLines: lines, Marks: m})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type recordChunkResult struct {
	RecordChunkFacts
	spans    []GrammarSpan
	trailers []RecordChunkTrailer
	data     string
}

func recordChunkCuts(t *testing.T, p *RecordChunkPlan, s string, capacity, spans, trailers int) recordChunkResult {
	t.Helper()
	const base = 19
	read := func(cut int) recordChunkResult {
		var r RecordChunkReader
		buf := make([]byte, capacity)
		a, b := make([]GrammarSpan, spans), make([]RecordChunkTrailer, trailers)
		if err := r.Reset(p, base, buf, a, b); err != nil {
			t.Fatal(err)
		}
		feed := func(s string, final bool) {
			src := []byte(s)
			if err := r.Feed(src, final); err != nil {
				t.Fatal(err)
			}
			if !final && r.Status()&Partial == 0 {
				t.Fatal("partial")
			}
			for i := range src {
				src[i] = '?'
			}
		}
		if cut < 0 {
			for i := range []byte(s) {
				feed(s[i:i+1], false)
			}
			feed("", true)
		} else {
			feed(s[:cut], false)
			feed(s[cut:], true)
		}
		f := r.Facts()
		if !r.Done() || f.Next != base+len(s) {
			t.Fatalf("lifecycle %+v", f)
		}
		for _, span := range a[:f.Chunks] {
			if got, want := string(buf[span.Start:span.End]), s[span.RawStart-base:span.RawEnd-base]; got != want {
				t.Fatalf("wrong span %+v: %q != %q", span, got, want)
			}
		}
		return recordChunkResult{f, a[:f.Chunks], b[:f.Trailers], string(buf[:f.Decoded])}
	}
	want := read(0)
	for i := -1; i <= len(s); i++ {
		got := read(i)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%q split %d got %+v want %+v", s, i, got, want)
		}
	}
	return want
}

func TestRecordHTTPChunkSpans(t *testing.T) {
	p := testRecordChunks(t, 48)
	const body = "4\r\nHell\r\n1\r\no\r\n0\r\nNote: May\r\n\r\n"
	g := recordChunkCuts(t, p, body, 5, 2, 1)
	if g.Status != 0 || !g.Complete || g.data != "Hello" || g.MarksLo != 2 || g.Trailers != 1 ||
		g.trailers[0].Class != 7 || body[g.trailers[0].NameStart-19:g.trailers[0].NameEnd-19] != "Note" {
		t.Fatalf("%+v", g)
	}
	const raw = "1\r\na\r\n0\r\n\r\n"
	g = recordChunkCuts(t, p, raw, 8, 2, 2)
	if !g.Complete || g.FirstMarkEnd != 19+len(raw) || g.LastNonSpace != g.FirstMarkEnd-4 {
		t.Fatalf("%+v", g)
	}
	for n := 0; n < len(raw); n++ {
		got := recordChunkCuts(t, p, raw[:n], 8, 2, 2)
		if got.Status&Partial == 0 || got.Complete || n < 4 && got.Decoded != 0 {
			t.Fatalf("cut %d %+v", n, got)
		}
	}
}

func TestRecordHTTPChunkRecovery(t *testing.T) {
	p := testRecordChunks(t, 48)
	for _, v := range []struct {
		input, data string
		status      GrammarStatus
	}{
		{"2\nhi\n0\nNote: June", "hi", Recovered},
		{"2\r\nhi\r\n3\r\nma", "hi", Partial},
		{"2\r\nhi\r\n6\r\nMonday\r\n0\r\n\r\n", "hi", Overflow},
		{"1\r\na\r\n1\r\nb\r\n1\r\nc\r\n0\r\n\r\n", "ab", Overflow},
		{"3;date=may\r\nMay\r\n0\r\n\r\n", "", Recovered},
		{"2\r\nhi\r\n0\r\nNote", "hi", Partial},
		{"002", "", Partial},
		{"3\r\nMon\r\n0\r\nNote: May\r\nNote: June\r\n\r\n", "Mon", Overflow},
	} {
		got := recordChunkCuts(t, p, v.input, 5, 2, 1)
		if got.data != v.data || got.Status&v.status == 0 {
			t.Fatalf("input %q: %+v", v.input, got)
		}
	}
	g := recordChunkCuts(t, testRecordChunks(t, 2), "1\r\na\r\n0\r\n\r\n", 8, 2, 1)
	if g.Status&Overflow == 0 || g.FirstMarkEnd == 0 || !g.Complete {
		t.Fatalf("%+v", g)
	}
	var r RecordChunkReader
	if err := r.Reset(p, startUnset, make([]byte, 1), nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Feed([]byte("x"), true); err == nil {
		t.Fatal("offset")
	}
	if err := r.Feed(nil, true); err != nil {
		t.Fatal(err)
	}
	if err := r.Feed(nil, true); err == nil {
		t.Fatal("feed after final")
	}
}

func TestRecordHTTPBoundaryCuts(t *testing.T) {
	p, err := CompileMultipartPlan(MultipartSpec{MaxBoundary: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"May", "a--a", "---", "s ", strings.Repeat("-", 70)} {
		marker := "--" + name
		for _, s := range []string{"", "notes", "see " + marker + " now", strings.ToUpper(marker + "--"), marker + "--  " + marker, "pin " + marker + "-- " + marker + " more", strings.Repeat("-", 98)} {
			const base = 29
			first, closeEnd, after := strings.Index(strings.ToLower(s), strings.ToLower(marker)), strings.Index(strings.ToLower(s), strings.ToLower(marker)+"--"), -1
			if first >= 0 {
				first += base
			}
			if closeEnd >= 0 {
				closeEnd += len(marker) + 2
				if i := strings.Index(strings.ToLower(strings.TrimRight(s[closeEnd:], " ")), strings.ToLower(marker)); i >= 0 {
					after = base + closeEnd + i + len(marker)
				}
				closeEnd += base
			}
			for cut := 0; cut <= len(s); cut++ {
				var r RecordBoundaryReader
				if err := r.Reset(p, base, []byte(name)); err != nil {
					t.Fatal(err)
				}
				if err := r.Feed([]byte(s[:cut]), false); err != nil {
					t.Fatal(err)
				}
				if err := r.Feed([]byte(s[cut:]), true); err != nil {
					t.Fatal(err)
				}
				f := r.Facts()
				if f.First != first || f.CloseEnd != closeEnd || f.AfterEnd != after || f.Next != base+len(s) {
					t.Fatalf("%q %q split %d %+v want %d %d %d", s, name, cut, f, first, closeEnd, after)
				}
			}
		}
	}
}
