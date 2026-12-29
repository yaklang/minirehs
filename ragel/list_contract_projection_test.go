package ragel

import (
	"bytes"
	"math"
	"testing"
)

func TestListContractProjectionOrigins(t *testing.T) {
	const base = 37
	raw := []byte("  red@bl%75e   |word|@|k@|key@x%7Cy%40+@")
	p := contractList(t, contractListSchema())
	key, err := CompileSchema(Schema{Words: []Word{
		{ID: 1, Text: "red", Match: WordExact},
		{ID: 2, Text: "blue", Match: WordContains},
	}})
	if err != nil {
		t.Fatal(err)
	}
	value, err := key.WithView(PercentView)
	if err != nil {
		t.Fatal(err)
	}
	parts := ListComponents{Key: FieldProgram{Role: 11, Plan: key}, Value: FieldProgram{Role: 12, Plan: value}}
	// The lexical spelling includes pending padding. The entry ends
	// before that padding. An absent value has no lexical field at all.
	want := []struct{ start, eq, end, lexEnd, decoded int }{
		{2, 5, 12, 15, 7}, {16, -1, 20, 20, 0}, {21, 21, 22, 22, 0}, {23, 24, 25, 25, 0}, {26, 29, 40, 40, 6},
	}
	for cut := -1; cut <= len(raw); cut++ {
		var proj ListProjection
		var e ListEvent
		var words []GrammarEvent
		listen := func(e GrammarEvent) {
			if e.Kind == GrammarWord {
				words = append(words, e)
			}
		}
		i := 0
		check := func() {
			if i >= len(want) {
				t.Fatal("extra entry")
			}
			w := want[i]
			k, v := proj.Fields()
			end := w.eq
			if end < 0 {
				end = w.lexEnd
			}
			if e.Start != w.start || e.End != w.end || e.Equal != w.eq ||
				k.Role != 11 || k.RawStart != base+w.start || k.RawEnd != base+end || k.Raw.Bytes != end-w.start || k.Derived.View != RawView {
				t.Fatalf("split %d item %d: entry %+v, key [%d,%d)", cut, i, e.ListPair, k.RawStart, k.RawEnd)
			}
			if w.eq < 0 {
				if *v != (FieldFacts{}) {
					t.Fatal("bare key retained prior value")
				}
			} else if v.Role != 12 || v.RawStart != base+w.eq+1 || v.RawEnd != base+w.lexEnd || v.Raw.Bytes != w.lexEnd-w.eq-1 ||
				v.Derived.View != PercentView || v.Derived.Bytes != w.decoded || v.Derived.Has(2) != (i == 0) || v.Raw.Has(2) {
				t.Fatalf("split %d item %d: value [%d,%d), decoded %d", cut, i, v.RawStart, v.RawEnd, v.Derived.Bytes)
			}
			if i == 4 && (!v.Derived.ContainsByte('|') || !v.Derived.ContainsByte('@') || !v.Derived.ContainsByte('+') || v.Derived.ContainsByte(' ')) {
				t.Fatal("derived delimiters changed framing or spelling")
			}
			i++
		}
		if cut < 0 {
			c := p.Read(raw)
			if err := c.Project(parts, base, &proj, listen); err != nil {
				t.Fatal(err)
			}
			for c.Next(&e, nil, false) {
				check()
			}
		} else {
			r := p.Reader(nil)
			if err := r.Project(parts, base, &proj, listen); err != nil {
				t.Fatal(err)
			}
			for j, b := range [][]byte{raw[:cut], nil, raw[cut:]} {
				for {
					n, ok := r.Next(b, j == 2, false, &e)
					if !ok {
						if n != len(b) {
							t.Fatal("discarded input")
						}
						break
					}
					check()
					b = b[n:]
				}
			}
		}
		if a := proj.Stats(); i != len(want) || a.Fields != 9 || a.RawBytes != 30 || a.DerivedBytes != 13 || a.Dropped != 0 {
			t.Fatalf("split %d: %d items, stats %+v", cut, i, a)
		}
		if len(words) != 2 || words[0].Role != 11 || words[0].View != RawView || words[0].Word != 1 ||
			words[0].GrammarSpan != (GrammarSpan{RawStart: base + 2, RawEnd: base + 5, End: 3}) ||
			words[1].Role != 12 || words[1].View != PercentView || words[1].Word != 2 ||
			words[1].GrammarSpan != (GrammarSpan{RawStart: base + 6, RawEnd: base + 12, End: 4}) {
			t.Fatalf("split %d: word origins %+v", cut, words)
		}
	}
	var dst ListProjection
	c := p.Read(raw)
	if c.Project(parts, -1, &dst, nil) == nil || c.Project(parts, math.MaxInt-len(raw)+1, &dst, nil) == nil {
		t.Fatal("invalid origin accepted")
	}
	r := p.Reader(nil)
	if err := r.Project(parts, math.MaxInt-2, &dst, nil); err != nil {
		t.Fatal(err)
	}
	var e ListEvent
	if n, ok := r.Next(raw, true, false, &e); n != 0 || ok || r.Status()&Overflow == 0 || dst.Stats().RawBytes != 0 {
		t.Fatal("offset overflow consumed input")
	}
}

func TestListContractAttachedBoundary(t *testing.T) {
	s := contractListSchema()
	s.Fields.Syntax.Trim = " \t~"
	p := contractList(t, s)
	bound := ListBoundary{End: '!', Tail: '~'}
	for _, tc := range []struct {
		data, line, trimmed string
		nul, terminated     bool
	}{
		{"  a@1|b@two \t~~!next", "  a@1|b@two \t", "a@1|b@two", false, true},
		{"a@1|b@\x00~!more", "a@1|b@\x00", "a@1|b@\x00", true, true},
		{"a@1|b@三~four~", "a@1|b@三~four", "a@1|b@三~four", false, false},
		{" \t~~!x", " \t", "", false, true},
		{"!x", "", "", false, true},
	} {
		raw := []byte(tc.data)
		other := bytes.Clone(raw)
		var c ListCursor
		c.Reset(p)
		for stop := 0; stop <= 3; stop++ {
			if !c.Attach(raw, bound) || !c.Active() || c.Attach(raw, bound) {
				t.Fatal("attachment lifecycle")
			}
			var e ListEvent
			for i := 0; i < stop && c.Next(&e, nil, false); i++ {
				if e.End > len(tc.line) {
					t.Fatal("crossed record")
				}
			}
			if _, _, _, _, _, _, ok := c.Release(other); ok || !c.Active() {
				t.Fatal("accepted unrelated input")
			}
			lo, hi, end, next, nul, done, ok := c.Release(raw)
			wantNext := len(raw)
			if tc.terminated {
				wantNext = bytes.IndexByte(raw, '!') + 1
			}
			if !ok || c.Active() || nul != tc.nul || done != tc.terminated || next != wantNext ||
				string(raw[:end]) != tc.line || string(raw[lo:hi]) != tc.trimmed {
				t.Fatalf("%q stop %d: [%d,%d) end %d next %d nul %t terminated %t", raw, stop, lo, hi, end, next, nul, done)
			}
		}
	}
}
