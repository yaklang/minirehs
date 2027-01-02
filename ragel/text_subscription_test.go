package ragel

import "testing"

func TestTextSubscription(t *testing.T) {
	forms, e := CompileASCIIClassifier([]string{"(Ice|Tea)[-a-zA-Z.]*", "M[a-z]+[0-9]"}, 128)
	if e != nil {
		t.Fatal(e)
	}
	terms := []Word{
		{ID: 1, Text: "Ice", Class: 5, Match: WordPrefix},
		{ID: 2, Text: "Tea", Class: 5, Match: WordPrefix, FoldASCII: true},
		{ID: 3, Text: "Mint", Class: 2, Match: WordContains, FoldASCII: true},
		{ID: 4, Text: "..", Class: 2, Match: WordContains},
		{ID: 64, Text: "ice", Class: 1 << 63, Match: WordContains, FoldASCII: true},
	}
	text, e := CompileTextPlan(TextSpec{Words: terms, Forms: forms})
	if e != nil {
		t.Fatal(e)
	}
	terms[0].Class = 0
	q, e := text.Subscribe(TrackMaskRaw | TrackMaskDecoded)
	if e != nil {
		t.Fatal(e)
	}
	if len(q.classes) != 3 {
		t.Fatal("class fan-out not compacted")
	}
	unbound, _ := text.Subscribe(TrackMaskRaw)
	b := NewBuilder()
	for i := 0; i < 2; i++ {
		if e = b.ObserveText(q); e != nil {
			t.Fatal(e)
		}
	}
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	for _, pr := range []*Program{p, p.PureGoView()} {
		sc, e := pr.NewScratch()
		if e != nil {
			t.Fatal(e)
		}
		for _, s := range []string{"I", "Ic", "Ice", "ice", "Mint9", "prefixTea", "..", "tea-MINT", "Tea", "(ICE)", "Te%61..", "IceM%69nt", "tea-..", "xMint\xff", "Ice ", "%49ce", " Tea", "abc", "Mint9"} {
			raw := []byte(s)
			if _, e = pr.ScanStream(raw, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); e != nil {
				t.Fatal(e)
			}
			for k, v := range [][]byte{raw, sc.NormBytes()} {
				if len(v) == 0 {
					continue
				}
				r := text.Start(nil)
				if r.Feed(v, true, nil) != 0 {
					t.Fatal("bad reference")
				}
				view := sc.ProjectLiterals(TrackKind(k), len(v))
				want := TextSummary{r.Classes, r.Forms, len(v)}
				got, known := q.Capture(view)
				if !known || got != want {
					t.Fatalf("input %q track %d got %+v %v want %+v", s, k, got, known, want)
				}
				if _, ok := unbound.Capture(view); ok {
					t.Fatal("unbound track")
				}
				if _, ok := q.Capture(view.FoldedOnly()); ok {
					t.Fatal("case-sensitive view")
				}
				if _, ok := q.Capture(sc.ProjectLiterals(TrackKind(k), len(v)+1)); ok {
					t.Fatal("partial width")
				}
				if n := testing.AllocsPerRun(25, func() {
					if snap, ok := q.Capture(view); !ok || snap != want {
						t.Fatal("detached class changed")
					}
				}); n != 0 {
					t.Fatal("class read allocated", n)
				}
				clear(v)
				if again, ok := q.Capture(view); !ok || again != want {
					t.Fatal("capture retained source")
				}
			}
		}
		sc.Close()
	}
	for _, w := range []Word{{ID: 1, Class: 1, Text: "A", Match: WordContains}, {ID: 1, Class: 1, Text: "A", Match: WordExact}} {
		bad, e := CompileTextPlan(TextSpec{Words: []Word{w}})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = bad.Subscribe(TrackMaskRaw); e == nil {
			t.Fatal("unsupported binding")
		}
	}
}
