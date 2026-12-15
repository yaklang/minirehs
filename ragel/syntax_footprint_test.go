package ragel

import (
	"math/bits"
	"strings"
	"testing"
)

func TestFootprintGrid(t *testing.T) {
	var x SyntaxFootprint
	for i := 0; i < 64; i++ {
		if a := foldCells(uint64(1) << i); a != uint64(1)<<(i/2) {
			t.Fatal("bit order", i, a)
		}
	}
	if foldCells(^uint64(0)) != 0xffffffff {
		t.Fatal("coarsening")
	}
	for _, n := range []uint32{0, 1, 2, 3, 31, 63, 64, 65, 73, 127, 128, 129, 511, 512, 513, MaxSyntaxBytes} {
		x.extend(n)
		if x.Cells(2, 1) != 0 || x.Cells(0, 0) != 0 || x.Cells(0, n+1) != 0 || x.Bytes(^uint64(0)) != n {
			t.Fatal("extent", n, x)
		}
		if n == 0 {
			continue
		}
		if x.Shift != uint8(max(0, bits.Len32(n-1)-6)) {
			t.Fatal("shift", n, x.Shift)
		}
		for start := uint32(0); start < n; start += max(1, n/71) {
			for _, end := range []uint32{start + 1, n} {
				mask := x.Cells(start, end)
				var want uint64
				var count uint32
				width := uint32(1) << x.Shift
				for j := uint32(0); j < 64; j++ {
					a, b := j*width, min(n, (j+1)*width)
					if start < b && a < end {
						want |= 1 << j
						count += b - a
					}
				}
				if mask != want || x.Bytes(mask) != count || count < end-start {
					t.Fatal(n, start, end, mask, want, count, x.Bytes(mask))
				}
			}
		}
	}
}

func TestFootprintProjection(t *testing.T) {
	plain, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll}, nil)
	plain.Push([]byte("abc"))
	plain.Finish()
	if plain.footprint != nil || plain.Footprint() != nil || plain.FieldFootprint() != nil {
		t.Fatal("default observation")
	}
	s, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxTokens, Footprint: true}, nil)
	s.Push([]byte("ab=1 c"))
	if s.Footprint() != nil {
		t.Fatal("premature")
	}
	s.Finish()
	if *s.Footprint() != (SyntaxFootprint{Extent: 6, Tokens: 0b101111, Words: 0b101011, Punctuation: 0b000100}) {
		t.Fatal(s.Footprint())
	}
	s.Reset()
	if s.Footprint() != nil {
		t.Fatal("stale")
	}
	s.Finish()
	if *s.Footprint() != (SyntaxFootprint{}) {
		t.Fatal("not reset")
	}
	var events []SyntaxEvent
	s, _ = NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Footprint: true, Sequence: true}, func(e SyntaxEvent) { events = append(events, e) })
	for _, text := range []string{"select id from catalog where id = 12", htmlAttributeInput, requestPrefixExample + `{"title":"green tea"}`, strings.Repeat("let a = read(x); ", 256), "select id from catalog" + strings.Repeat(" ", 300)} {
		events = events[:0]
		s.Reset()
		s.Push([]byte(text))
		v := s.Finish()
		got := s.Footprint()
		if got.Extent != v.Processed {
			t.Fatal(got.Extent, v.Processed)
		}
		// Build the same union at the final scale in the opposite order.
		var want SyntaxFootprint
		want.extend(v.Processed)
		for i := len(events) - 1; i >= 0; i-- {
			e := events[i]
			want.event(e, structuralRole(e.Role))
		}
		want.Tokens, want.Words, want.Punctuation = got.Tokens, got.Words, got.Punctuation
		if want != *got || got.Bytes(got.Tokens) < v.Positions.Covered {
			t.Fatal(want, *got)
		}
		if got.Shift == 0 && got.Bytes(got.Tokens) != v.Positions.Covered {
			t.Fatal("short track not exact")
		}
	}
}

func TestFootprintTracks(t *testing.T) {
	raw := []byte(strings.Repeat("title=", 15) + "green%20tea%20and%20cookies")
	decoded := []byte(strings.Repeat("title=", 15) + "green tea and cookies")
	o := SyntaxOptions{Languages: SyntaxAll, InnerLanguages: SyntaxAll, Footprint: true, Field: FieldPercent}
	s, _ := NewSyntaxState(o, nil)
	d, _ := NewSyntaxState(SyntaxOptions{Languages: SyntaxAll, Footprint: true}, nil)
	d.Push(decoded)
	d.Finish()
	for cut := 0; cut <= len(raw); cut++ {
		s.Reset()
		s.Push(raw[:cut])
		s.Push(raw[cut:])
		s.Finish()
		if s.Footprint() == s.FieldFootprint() || *s.FieldFootprint() != *d.Footprint() {
			t.Fatal("fork", cut)
		}
	}
	p := syntaxProgram(t)
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, on := range []bool{true, false, true} {
			o.Footprint = on
			if err = sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if sc.TrackFootprint(TrackRaw) != nil || sc.FieldFootprint() != nil {
				t.Fatal("stale")
			}
			if _, err = engine.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, sc); err != nil {
				t.Fatal(err)
			}
			a, b := sc.TrackFootprint(TrackRaw), sc.FieldFootprint()
			if on {
				if a == nil || b == nil || *a != *s.Footprint() || *b != *d.Footprint() {
					t.Fatal("backend or field drift")
				}
				if v := sc.TrackSyntax(TrackDecoded); v != nil && sc.TrackFootprint(TrackDecoded).Extent != v.Processed {
					t.Fatal("decoded prefix")
				}
			} else if a != nil || b != nil {
				t.Fatal("disabled observations")
			}
		}
	}
	if n := testing.AllocsPerRun(20, func() { s.Reset(); s.Push(raw); s.Finish() }); n != 0 {
		t.Fatalf("allocated %v", n)
	}
}

func TestFootprintAlignment(t *testing.T) {
	var none *Scratch
	if _, ok := none.FieldAlignment(); ok {
		t.Fatal("nil field")
	}
	if a, ok := none.TrackAlignment(TrackRaw); ok {
		t.Fatal("nil raw")
	} else if x, missing := a.Project(3); x != 0 || missing != 3 {
		t.Fatal(x, missing)
	}
	p := syntaxProgram(t)
	defer p.Close()
	for _, engine := range []*Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, tc := range []struct {
			mode                FieldEncoding
			text                string
			maxBytes            int
			query, raw, missing uint64
		}{
			{FieldForm, "a+b%20c", 0, 0b01010, 0b0111010, 0},
			{FieldDoublePercent, "a%2520b", 0, 2, 0b0111110, 0},
			{FieldJSONString, `a\u00E9b`, 0, 4, 0b01111110, 0},
			{FieldHTMLReferences, "a&amp;b", 0, 6, 0b1111110, 0},
			{FieldPercentBase64, "Zm9v", 0, 4, 12, 0},
			{FieldPercent, "%41%42%43", 4, 7, 7, 6},
			{FieldPercent, strings.Repeat("x", 129), 0, 1<<32 | 1<<33, 1 << 32, 1 << 33},
		} {
			o := SyntaxOptions{Languages: SyntaxAll, Footprint: true, Field: tc.mode, MaxBytes: tc.maxBytes}
			if err = sc.SetSyntax(o); err != nil {
				t.Fatal(err)
			}
			if _, err = engine.ScanStream([]byte(tc.text), 0, StreamOptions{EnableInlineDecode: true, SkipLegacyMaterialize: true}, sc); err != nil {
				t.Fatal(err)
			}
			a, ok := sc.FieldAlignment()
			if x, missing := a.Project(tc.query); !ok || x != tc.raw || missing != tc.missing {
				t.Fatalf("mode %d: got %b missing %b, want %b missing %b", tc.mode, x, missing, tc.raw, tc.missing)
			}
			for _, k := range []TrackKind{TrackRaw, TrackDecoded, TrackBase64} {
				a, ok := sc.TrackAlignment(k)
				v := sc.TrackFootprint(k)
				if ok != (v != nil) {
					t.Fatal("availability", k)
				}
				if !ok {
					continue
				}
				raw := sc.TrackFootprint(TrackRaw)
				cell := 1 << v.Shift
				for from := 0; from < int(v.Extent); from += cell {
					to := min(from+cell, int(v.Extent))
					x, y, mapped := sc.TrackRawRange(k, from, to)
					var want uint64
					if mapped {
						want = raw.Cells(uint32(x), uint32(y))
					}
					pick := v.Cells(uint32(from), uint32(to))
					if got, missing := a.Project(pick); got != want || (missing == 0) != (want != 0) {
						t.Fatal(k, from, to, want, got, missing)
					}
				}
			}
		}
		if n := testing.AllocsPerRun(50, func() {
			a, ok := sc.FieldAlignment()
			if x, missing := a.Project(3); !ok || x != 3 || missing != 0 {
				t.Fatal("unexpected projection")
			}
		}); n != 0 {
			t.Fatalf("allocated %v", n)
		}
	}
}

func FuzzSyntaxFootprint(f *testing.F) {
	for _, b := range []string{"", "a%2", "{\\\"test\\\":true}", htmlAttributeInput, requestPrefixExample + "green", strings.Repeat("a%20b=", 66)} {
		f.Add([]byte(b), uint16(128), uint16(84), uint16(251), uint8(1))
	}
	f.Fuzz(func(t *testing.T, b []byte, j, n, tokens uint16, mode uint8) {
		if len(b) > 4096 {
			t.Skip()
		}
		opt := SyntaxOptions{Languages: SyntaxAll, Footprint: true, Field: FieldEncoding(mode % uint8(FieldHTMLReferences+1)), MaxBytes: int(n), MaxTokens: int(tokens)}
		s, _ := NewSyntaxState(opt, nil)
		cut := min(int(j), len(b))
		s.Push(b[:cut])
		s.Push(b[cut:])
		a := *s.Finish()
		v := *s.Footprint()
		if v.Extent != a.Processed || v.Bytes(v.Tokens) < a.Positions.Covered {
			t.Fatal("raw extent", v.Extent, a.Processed)
		}
		var q SyntaxFootprint
		if z := s.FieldFootprint(); z != nil {
			q = *z
		}
		s.Reset()
		s.Push(b)
		s.Finish()
		if v != *s.Footprint() || s.FieldFootprint() != nil && q != *s.FieldFootprint() {
			t.Fatal("chunk dependence")
		}
		opt.Footprint = false
		ref, _ := NewSyntaxState(opt, nil)
		ref.Push(b)
		if a != *ref.Finish() || opt.Field != FieldIdentity && *s.FieldSyntax().Summary != *ref.FieldSyntax().Summary {
			t.Fatal("changed an existing result")
		}
	})
}
