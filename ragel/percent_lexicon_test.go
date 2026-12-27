package ragel

import (
	"bytes"
	"testing"
)

func TestPercentLexicalSources(t *testing.T) {
	lex, err := CompileLexicalPlan([]Word{
		{ID: 1, Match: WordPrefix, Text: "alpha", FoldASCII: true, Class: 4},
		{ID: 2, Match: WordContains, Text: "leaf", FoldASCII: true, Class: 8},
		{ID: 3, Match: WordSuffix, Text: "ok", FoldASCII: true},
	}, WordRun{Head: 1, Alphabet: BuildByteSetMask("0123456789")}, WordRun{Head: 2, Alphabet: BuildByteSetMask("xy")})
	if err != nil {
		t.Fatal(err)
	}
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true})
	text, err := CompileTextPlan(TextSpec{})
	if err != nil {
		t.Fatal(err)
	}
	seg, err := CompileSegmentPlan(SegmentSpec{Alphabet: "abc./", Separators: "|", Escaped: "|/", EscapedOnly: "/", MinItems: 2, MaxItems: 4, MaxWidth: 32})
	if err != nil {
		t.Fatal(err)
	}
	for _, str := range []string{
		"  al%50ha12%33|L%45afxy OK%20", "%20alpha12Leaf%78y%7CLeafx", "Leafx+%2Bok", "%4Leafxx+%00", "  %20", "%A%20Leafxy%3", "%61lpha1%30|ok",
	} {
		b := []byte(str)
		exp, ok := wire.Decode(make([]byte, 0, 128), b, nil)
		if !ok {
			t.Fatal("reference")
		}
		n := len(exp) - len(bytes.TrimLeft(exp, " \t\v\f\r\n"))
		end := n + len(bytes.TrimSpace(exp))
		test := func(v PercentProjection) {
			src, _, ok, known := v.Read(wire)
			f, lo, hi, have := v.Lexical(lex, src)
			if !ok || !known || !have || !bytes.Equal(src, exp) || lo != n || hi != end || f != lex.Read(exp) {
				t.Fatalf("view %q %q %d %d %t %+v", str, src, lo, hi, have, f)
			}
			if _, _, _, have = v.Lexical(lex, bytes.Clone(src)); have {
				t.Fatal("foreign spelling")
			}
			if _, _, _, have = v.Lexical(lex, src[:len(src)-1]); have {
				t.Fatal("incomplete spelling")
			}
		}
		var state LexicalCursor
		test(wire.ProjectLexical(make([]byte, 128), b, nil, lex, &state))
		for cut := 0; cut <= len(b); cut++ {
			for _, offsets := range [][]uint16{nil, make([]uint16, 128)} {
				dst := make([]byte, 128)
				r := text.StartPercent(nil, wire, dst, offsets)
				if r.ObserveLexicon(lex, &state) != nil {
					t.Fatal("attach")
				}
				r.Feed(b[:cut], false, nil)
				part := r.Projection()
				if _, _, _, have := part.Lexical(lex, dst[:len(exp)]); have {
					t.Fatal("speculative view")
				}
				r.Feed(b[cut:], true, nil)
				if r.ObserveLexicon(lex, &state) == nil {
					t.Fatal("late subscribe")
				}
				test(r.Projection())
				if offsets != nil && str == "  al%50ha12%33|L%45afxy OK%20" {
					v := r.Projection()
					f, _, _, _ := v.Lexical(lex, v.data)
					run := f.Runs[0]
					span, ok := r.Span(run.Start, run.End)
					if !ok || span.RawStart != 2 || span.RawEnd != 14 {
						t.Fatalf("raw interval %+v", span)
					}
				}
				s := seg.StartPercent(nil, wire, dst, offsets)
				if s.ObserveLexicon(lex, &state) != nil {
					t.Fatal("segment attach")
				}
				s.Feed(b[:cut], false, nil)
				s.Feed(b[cut:], true, nil)
				test(s.Projection())
			}
		}
	}
}

func TestPercentLexicalPolicy(t *testing.T) {
	p, err := CompileLexicalPlan([]Word{{ID: 1, Text: "a+b", Match: WordContains, FoldASCII: true}, {ID: 2, Text: "a b", Match: WordContains, FoldASCII: true}, {ID: 3, Text: "%00", Match: WordContains, FoldASCII: true}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		plan := CompilePercentPlan(PercentOptions{PlusAsSpace: i&1 != 0, EscapedPlusAsSpace: i&2 != 0, PreserveEscapedNUL: i&4 != 0, AllowMalformed: i&8 != 0})
		for _, src := range []string{"a+b", "a%2bb", "a%00b", "a%0", "a%t1b", "a+b%00a%2bb"} {
			var x LexicalCursor
			v := plan.ProjectLexical(make([]byte, 64), []byte(src), nil, p, &x)
			out, _, ok, _ := v.Read(plan)
			got, _, _, known := v.Lexical(p, out)
			if known != ok || known && got != p.Read(out) {
				t.Fatal(i, src, ok, got, known)
			}
			if !ok {
				continue
			}
			if expanded := v.ExpandNUL(make([]byte, 64)); expanded.ok {
				if _, _, _, known := expanded.Lexical(p, expanded.data); known {
					t.Fatal("expanded spelling reused incompatible facts")
				}
			}
		}
	}
}
