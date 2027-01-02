package ragel

import (
	"math"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func chunkTestPlan(t *testing.T, maxFields int) *ChunkPlan {
	t.Helper()
	h, err := fixtureProperties(PropertySpec{Keys: []PropertyKey{{Name: "X-Note", Role: 4}}, Marks: []PropertyMark{{Roles: []Role{4}, Mask: 1, Bytes: "."}}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileChunkPlan(ChunkSpec{Syntax: fixtureBlockSyntax(), Trailers: h, MaxTrailers: maxFields})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type chunkTestResult struct {
	Facts   ChunkFacts
	Lines   []ChunkLine
	Spans   []GrammarSpan
	Headers []PropertyEvent
	Text    string
}

func readChunkTest(t *testing.T, p *ChunkPlan, limit int, cuts ...string) chunkTestResult {
	t.Helper()
	const base = 31
	var r ChunkReader
	if err := r.Reset(p, base, limit); err != nil {
		t.Fatal(err)
	}
	var got chunkTestResult
	pos := base
	for j, cut := range cuts {
		b := []byte(cut)
		for !r.Done() {
			var e ChunkEvent
			n, ok, err := r.Next(b, j == len(cuts)-1, &e)
			if err != nil || n > len(b) || n == 0 && len(b) > 0 {
				t.Fatalf("progress %d/%d %v", n, len(b), err)
			}
			if ok {
				switch e.Kind {
				case ChunkSize:
					got.Lines = append(got.Lines, e.Line)
				case ChunkData:
					x := e.Data
					if x.RawStart < pos || x.RawEnd > pos+n || x.Start != len(got.Text) || x.End-x.Start != x.RawEnd-x.RawStart {
						t.Fatal("data", x)
					}
					got.Text += string(b[x.RawStart-pos : x.RawEnd-pos])
					if k := len(got.Spans) - 1; k >= 0 && got.Spans[k].RawEnd == x.RawStart {
						got.Spans[k].RawEnd, got.Spans[k].End = x.RawEnd, x.End
					} else {
						got.Spans = append(got.Spans, x)
					}
				case ChunkTrailer:
					got.Headers = append(got.Headers, e.Trailer)
				default:
					t.Fatal("unknown event")
				}
			}
			pos += n
			b = b[n:]
			if len(b) == 0 {
				break
			}
		}
	}
	got.Facts = r.Facts()
	if !r.Done() || pos != got.Facts.Next || len(got.Text) != got.Facts.Decoded {
		t.Fatalf("terminal %+v", got)
	}
	return got
}

func TestChunkReaderSplits(t *testing.T) {
	p := chunkTestPlan(t, 0)
	const base = 31
	wire := "3; a=\"one;two\\\"x\"; flag\r\nred\r\n4 \t; label = blue\r\nblue\r\n0\r\nX-NOTE:  a.b \t\r\nOther: two\r\n\r\n"
	got := readChunkTest(t, p, 7, wire+"next")
	f := got.Facts
	if !f.Last || !f.Complete || f.Status != 0 || f.Chunks != 2 || f.Trailers != 2 || f.Next != len(wire)+base || got.Text != "redblue" || len(got.Spans) != 2 || len(got.Lines) != 3 || got.Lines[0].Start != base || !got.Lines[1].Extension {
		t.Fatalf("wire: %+v", got)
	}
	h := got.Headers[0]
	if h.Role != 4 || h.ValueTags != 1 || !h.Valid || wire[h.ValueStart-base:h.ValueEnd-base] != "a.b" || wire[h.NameStart-base:h.NameEnd-base] != "X-NOTE" || got.Headers[1].Role != 0 {
		t.Fatal("header", got.Headers)
	}
	random := rand.New(rand.NewSource(57))
	for _, s := range []string{wire + "next", wire, "", "0\r\n", "3\r\nab", "1\r\nx\r", "1\nx0\r\n\r\n", " 2\r\nhi\r\n0\r\nX-Note: blue\r", "2; x=\r\nhi\r\n0\r\nother\r\nX-Note: ok\r\n\r\n", "8000000000000000\r\n", "1\r\na\r\nzz\r\nmore", "1\r\nx\r\n2\r\nyz\r\n0\r\n\r\n"} {
		for _, limit := range []int{1, 4, 7} {
			want := readChunkTest(t, p, limit, s)
			check := func(cuts ...string) {
				if got := readChunkTest(t, p, limit, cuts...); !reflect.DeepEqual(got, want) {
					t.Fatalf("%q %d: got %+v want %+v", cuts, limit, got, want)
				}
			}
			for i := 0; i <= len(s); i++ {
				check(s[:i], "", s[i:])
			}
			check(append(strings.Split(s, ""), "")...)
			for round := 0; round < 12; round++ {
				var cuts []string
				for rem := s; len(rem) > 0; {
					n := min(1+random.Intn(8), len(rem))
					cuts, rem = append(cuts, rem[:n]), rem[n:]
				}
				check(append(cuts, "")...)
			}
		}
	}
}

func TestChunkReaderLimitsAndRecovery(t *testing.T) {
	p := chunkTestPlan(t, 1)
	got := readChunkTest(t, p, 2, "3\r\nred\r\n2\r\nhi\r\n0\r\nX-Note: a\r\nX-Note: b\r\n\r\n")
	if got.Text != "re" || got.Facts.Status != Overflow || !got.Facts.Complete || !got.Facts.DataLimited || !got.Facts.TrailerLimited || got.Facts.Trailers != 2 || len(got.Headers) != 1 {
		t.Fatal(got)
	}
	got = readChunkTest(t, p, 8, "2\r\nhi\r\n3\r\nab")
	if got.Text != "hiab" || !got.Facts.Truncated || got.Facts.Status != Partial|Invalid {
		t.Fatal(got)
	}
	got = readChunkTest(t, p, 8, " 2; abc=\r\nhi0\r\n\r\n")
	if got.Text != "hi" || !got.Facts.BadSeparator || !got.Facts.LeadingSpace || !got.Lines[0].BadExtension || got.Facts.Status != Invalid|Recovered {
		t.Fatal(got)
	}
	got = readChunkTest(t, p, 8, "8000000000000000\r\nnext")
	if got.Facts.Status != Invalid|Overflow || got.Facts.Complete || !got.Lines[0].SizeOverflow || got.Facts.Next != 31+18 {
		t.Fatal(got)
	}
	got = readChunkTest(t, p, 8, "fffffffffffffff\r\nx")
	if got.Lines[0].BadSize || got.Text != "x" || !got.Facts.Truncated {
		t.Fatal(got)
	}
	framing, _ := CompileChunkPlan(ChunkSpec{Syntax: fixtureBlockSyntax()})
	if got := readChunkTest(t, framing, 8, "0\r\nX-Note: blue\r\n\r\n"); got.Facts.Trailers != 1 || !got.Facts.Complete || len(got.Headers) != 0 {
		t.Fatal(got)
	}
}

func TestChunkReaderLifecycle(t *testing.T) {
	p := chunkTestPlan(t, 1)
	var r ChunkReader
	var e ChunkEvent
	if _, err := CompileChunkPlan(ChunkSpec{Syntax: fixtureBlockSyntax(), MaxTrailers: -1}); err == nil {
		t.Fatal("negative budget")
	}
	if r.Reset(nil, 0, 1) == nil || r.Reset(p, 0, 0) == nil || r.Reset(p, -1, 1) == nil || r.Reset(p, math.MaxInt, 1) != nil {
		t.Fatal("reset")
	}
	if n, _, err := r.Next([]byte("0"), true, &e); err == nil || n != 0 {
		t.Fatal("overflow")
	}
	if err := r.Reset(p, 12, 4); err != nil {
		t.Fatal(err)
	}
	if n, ok, err := r.Next([]byte("2\r"), false, &e); n != 2 || ok || err != nil || r.Status() != Partial|Pending {
		t.Fatal(n, ok, err, r.Status())
	}
	r.Next(nil, true, &e)
	if !r.Done() || !r.Facts().Truncated {
		t.Fatal(r.Facts())
	}
	if _, _, err := r.Next(nil, true, &e); err == nil {
		t.Fatal("reuse after EOF")
	}
	if err := r.Reset(p, 0, 1); err != nil || r.Facts().Status != Partial {
		t.Fatal("reset state")
	}
	var dst [2]PropertyEvent
	b := []byte("hi\r\n0\r\nX-Note: blue")
	x, err := p.InspectTail(b, 9, dst[:])
	if err != nil || !x.Found || x.Empty || x.Fields != 1 || x.Status != Partial || dst[0].Role != 4 || dst[0].ValueEnd != 9+len(b) {
		t.Fatal(x, dst, err)
	}
}
