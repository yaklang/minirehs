package ragel

import (
	"bytes"
	"slices"
	"testing"
)

func TestGramSequenceUnknownBoundary(t *testing.T) {
	g := testFormComponents(t).Plan
	input := bytes.Repeat([]byte("aB%\n\xff1"), 220)
	for _, shape := range [][5]int{{3, 5, 64, 2, 64}, {1, 7, 0, 1, 4}, {2, 2, 64, 16, 2}} {
		p, err := CompileGramStride(GramStrideSpec{Min: shape[0], Max: shape[1], PrefixBytes: shape[2], PrefixStep: shape[3], TailStarts: shape[4], BucketBits: 13, Salts: [2]uint64{33, 71}, Space: []byte{'\n'}, FoldASCII: true})
		if err != nil {
			t.Fatal(err)
		}
		var s GrammarStream
		var v GramSequence
		s.Reset(g, nil)
		if s.SubscribeOrdered(2, p, -1, &v) == nil || s.SubscribeOrdered(0, p, 12, &v) == nil || s.SubscribeOrdered(2, p, 1300, &v) != nil || s.SubscribeOrdered(1, p, 1300, &v) == nil {
			t.Fatal("subscription checks")
		}
		want, got := make([]uint16, p.Capacity()), make([]uint16, p.Capacity())
		for _, n := range []int{1, 0, 2, 3, 4, 5, 6, 64, 63, 65, 97, 98, 99, 100, 131, 132, 134, 256, 512, 1299, 1300, 1301, 11} {
			if err := s.Begin(2, 111); err != nil {
				t.Fatal(err)
			}
			for j := 0; j < n; j += 7 {
				if err := s.Feed(input[j:min(j+7, n)]); err != nil {
					t.Fatal(err)
				}
			}
			if _, st, ok := v.Read(2, 111, 111+n, got); !ok || st != Partial {
				t.Fatal("uncommitted output")
			}
			if _, err := s.End(); err != nil {
				t.Fatal(err)
			}
			count, st, ok := v.Read(2, 111, 111+n, got)
			if !ok || v.window != 0 || cap(v.keys) > 1300*(p.max-p.min+1)*2 {
				t.Fatal("lifecycle or storage")
			}
			if n > 1300 {
				if st != Overflow || count != 0 {
					t.Fatal("failed budget committed keys")
				}
				continue
			}
			w, status := p.Project(input[:n], want)
			if st != 0 || status != 0 || !slices.Equal(got[:count], want[:w]) {
				t.Fatalf("shape %v size %d count %d want %d", shape, n, count, w)
			}
			if count != 0 {
				if k, st, ok := v.Read(2, 111, 111+n, got[:count-1]); !ok || k != 0 || st != Overflow {
					t.Fatal("short destination")
				}
			}
			if _, _, ok := v.Read(2, 112, 112+n, got); ok {
				t.Fatal("accepted unrelated span")
			}
			if err := s.Begin(1, 111); err != nil {
				t.Fatal(err)
			}
			if _, _, ok := v.Read(2, 111, 111+n, got); ok {
				t.Fatal("reused previous role")
			}
			if _, err := s.End(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestGramSequenceValueFrames(t *testing.T) {
	p, e := CompileGramStride(GramStrideSpec{Min: 2, Max: 3, PrefixStep: 1, TailStarts: 12, BucketBits: 14})
	if e != nil {
		t.Fatal(e)
	}
	var seq GramSequence
	compare := func(role Role, start int, raw []byte) {
		var a, b [48]uint16
		n, st, ok := seq.Read(role, start, start+len(raw), a[:])
		w, status := p.Project(raw, b[:])
		if !ok || st != 0 || status != 0 || !slices.Equal(a[:n], b[:w]) {
			t.Fatalf("interval %d/%d count=%d committed=%t status=%d", start, len(raw), n, ok, st)
		}
	}
	g := testFormComponents(t)
	input := []byte("x=red+fox%2B&bare&x=&x=after")
	q := newFormProjection(t).Read(input)
	var projection FormProjection
	if err := q.Project(g, 40, &projection, nil); err != nil {
		t.Fatal(err)
	}
	if err := projection.SubscribeValueKeys(p, len(input), &seq); err != nil {
		t.Fatal(err)
	}
	var item FormPair
	n := 0
	for q.Next(&item, nil) {
		if item.Equal < 0 {
			if seq.ready {
				t.Fatal("bare item")
			}
		} else {
			compare(g.Value, item.Equal+41, input[item.Equal+1:item.End])
		}
		n++
	}
	if n != 4 {
		t.Fatal(n)
	}
	plan := contractList(t, contractListSchema())
	lexical, err := CompileSchema(Schema{Words: []Word{{ID: 1, Text: "edge", Match: WordSuffix}}})
	if err != nil {
		t.Fatal(err)
	}
	parts := ListComponents{Key: FieldProgram{Plan: lexical, Role: 1}, Value: FieldProgram{Plan: lexical, Role: 2}, TrimTail: true}
	raw := []byte("a@foo %32  |next@bar")
	for cut := 0; cut <= len(raw); cut++ {
		var dst ListProjection
		r := plan.Reader(nil)
		if err := r.Project(parts, 113, &dst, nil); err != nil {
			t.Fatal(err)
		}
		if err := dst.SubscribeValueKeys(p, len(raw), &seq); err != nil {
			t.Fatal(err)
		}
		emitted := 0
		for j, b := range [][]byte{raw[:cut], raw[cut:]} {
			var ev ListEvent
			for {
				used, ok := r.Next(b, j == 1, true, &ev)
				b = b[used:]
				if !ok {
					break
				}
				_, f := dst.Fields()
				compare(2, f.RawStart, raw[f.RawStart-113:f.RawEnd-113])
				emitted++
				if len(b) == 0 {
					break
				}
			}
		}
		if emitted != 2 {
			t.Fatalf("cut=%d emitted=%d", cut, emitted)
		}
	}
}
