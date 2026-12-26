package ragel

import (
	"bytes"
	"slices"
	"testing"
)

func TestSegmentFieldIndependentProjection(t *testing.T) {
	lit, err := CompileLiteralMask([]LiteralBit{{Bit: 5, Text: "a/b"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileSegmentPlan(SegmentSpec{Alphabet: "abc./", Separators: "|", Escaped: "|/", EscapedOnly: "/", NotFirst: "./", NotLast: ".", NoRepeat: "./", MinItems: 2, MaxItems: 3, MaxWidth: 5, Literals: lit})
	if err != nil {
		t.Fatal(err)
	}
	pat, ok := p.WirePattern()
	if !ok {
		t.Fatal("missing wire grammar")
	}
	q, err := CompileASCIIClassifier([]string{pat}, 64)
	if err != nil {
		t.Fatal(err)
	}
	b := WordSpec{Stride: 2, Trigrams: [][]uint64{{0, 0, 0, 2}}}
	b.Code['a'], b.Code['b'], b.Code['c'] = 1, 1, 1
	words, err := CompileWordPlan(b)
	if err != nil {
		t.Fatal(err)
	}
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	strict := CompilePercentPlan(PercentOptions{})
	for _, text := range []string{
		"", "a%2Fb%7cabc", "a|b%2fc", "ab%7Cc", "a|a|b", "a", "ab.", "a|b.", "a|%2fc", "a/b|c",
		"a|b..c", "ab%2f%2f|c", "abcdef|abc", "a|b|c|d", "a||c", "%61|b", "%", "x%zz|a%7Cb",
		"abc%2", "a%00|b", "x%2b++%7c", "a%7c%77%21", "ab%\xff%62", "a%7C\x00ab", "abc|%7c",
	} {
		raw := []byte(text)
		src := p.Start(words)
		dst := make([]byte, len(raw))
		var wantWords []WordSpan
		valid := src.Feed(raw, dst, true, func(w WordSpan) { wantWords = append(wantWords, w) }) == 0
		if valid && q.Classify(raw) == 0 {
			t.Fatalf("rejecting valid list %q", text)
		}
		ref := wire.Project(make([]byte, 0, len(raw)), raw, nil)
		for i := 0; i <= len(raw); i++ {
			out := make([]byte, len(raw))
			offsets := make([]uint16, len(raw))
			cur := p.StartPercent(words, wire, out, offsets)
			var parts []WordSpan
			visit := func(w WordSpan) { parts = append(parts, w) }
			if st := cur.Feed(raw[:i], false, visit); st&Partial == 0 {
				t.Fatal("missing partial")
			}
			tmp := cur.Projection()
			if _, _, _, known := tmp.Read(wire); known {
				t.Fatal("premature projection")
			}
			if st := cur.Feed(raw[i:], true, visit); (st == 0) != valid {
				t.Fatalf("%q/%d: %v", text, i, st)
			}
			if valid && (!bytes.Equal(out[:cur.Parts.Bytes], dst[:src.Bytes]) || cur.Parts.Items != src.Items || cur.Parts.Mask != src.Mask || cur.Parts.Bits != src.Bits || !slices.Equal(parts, wantWords)) {
				t.Fatalf("%q/%d: list facts differ", text, i)
			}
			view := cur.Projection()
			for _, plan := range []*PercentPlan{wire, strict} {
				v, m, ok, known := view.Read(plan)
				z, a, pass, ready := ref.Read(plan)
				if ok != pass || known != ready || m != a || !bytes.Equal(v, z) {
					t.Fatalf("%q/%d: transport changed", text, i)
				}
			}
			if span, ok := cur.Span(0, len(view.data)); !ok || span.RawStart != 0 || span.RawEnd != len(raw) {
				t.Fatalf("%q/%d: span %v", text, i, span)
			}
			if cur.Feed(nil, true, nil) != Invalid {
				t.Fatal("second field")
			}
		}
	}
	text := []byte("a%7cb")
	var storage [16]byte
	var pos [16]uint16
	r := p.StartPercent(nil, wire, storage[:], pos[:])
	if r.Feed(text[:2], false, nil) != Partial|Pending || r.Feed(text[2:], true, nil) != 0 {
		t.Fatal("split delimiter")
	}
	if span, ok := r.Span(1, 2); !ok || span.RawStart != 1 || span.RawEnd != 4 {
		t.Fatal(span)
	}
	r = p.StartPercent(nil, wire, storage[:2], nil)
	if r.Feed(text, true, nil)&Overflow == 0 {
		t.Fatal("missing overflow")
	}
	x := r.Projection()
	if _, _, _, known := x.Read(wire); known {
		t.Fatal("overflow projection")
	}
	if n := testing.AllocsPerRun(100, func() {
		rd := p.StartPercent(words, wire, storage[:], nil)
		if rd.Feed(text, true, nil) != 0 {
			panic("unexpected rejection")
		}
	}); n != 0 {
		t.Fatal(n)
	}
}

func TestSegmentWireShapeScope(t *testing.T) {
	for _, def := range []SegmentSpec{
		{Alphabet: "a", Separators: "|", MinItems: 1, MaxItems: 1, MaxWidth: 2},
		{Alphabet: "a", Separators: "|", Escaped: "a|", EscapedOnly: "a|", MinItems: 1, MaxItems: 3, MaxWidth: 2},
		{Alphabet: "a-]\\^", Separators: "|", MinItems: 1, MaxItems: 2, MaxWidth: 2},
		{Alphabet: "a\xff", Separators: "|", MinItems: 1, MaxItems: 2, MaxWidth: 2},
	} {
		p, err := CompileSegmentPlan(def)
		if err != nil {
			t.Fatal(err)
		}
		pat, ok := p.WirePattern()
		if !ok && p.literal[255] != 0 {
			continue
		}
		if !ok {
			t.Fatal("missing wire pattern")
		}
		q, err := CompileASCIIClassifier([]string{pat}, 64)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"a", "a|a", "%61", "%61%7C%61", "-]|\\^"} {
			rd := p.Start(nil)
			if rd.Feed([]byte(s), nil, true, nil) == 0 && q.Classify([]byte(s)) == 0 {
				t.Fatal("missing valid list")
			}
		}
	}
}
