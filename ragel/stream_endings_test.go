package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestSharedEndings(t *testing.T) {
	terms := []Anchor{{Text: ".tea", FoldASCII: true}, {Text: "ea", Bit: 1, FoldASCII: true}, {Text: ".green.tea", Bit: 2, FoldASCII: true}}
	raw, err := CompileEndings(TrackMaskRaw, 2, 80, terms...)
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := CompileEndings(TrackMaskDecoded, 2, 80, terms...)
	other, _ := CompileEndings(TrackMaskRaw, 1, 80, Anchor{Text: "a", FoldASCII: true})
	terms[0].Text = ".x"
	b := NewBuilder()
	word := b.Flag("visible")
	b.RuleFlag(word, b.LitI("green"))
	for _, p := range []*Endings{raw, raw, dec, other} {
		if err := b.ObserveEndings(p); err != nil {
			t.Fatal(err)
		}
	}
	if len(b.endings) != 3 || b.endings[1].shift != 0 || b.endings[2].shift != 3 {
		t.Fatal("redundant terminal outputs")
	}
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	source := rand.New(rand.NewSource(173))
	opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 128}
	count := 0
	for i := 0; i < 1000; i++ {
		tail := []string{"TeA", "green.tea", ".green.TeA", ".TEA ", ".tea.b", "%2Egreen.%74ea", "ea", "a"}[i%8]
		data := append(bytes.Repeat([]byte("a"), source.Intn(83)), tail...)
		if _, err := prog.ScanStream(data, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		out := RegionOutput{lane: sc, width: len(data)}
		check := func(tk TrackKind, plan *Endings, input []byte) {
			t.Helper()
			got, ok := out.Literals(tk).Endings(plan)
			var want uint64
			active := len(input) >= plan.lo && len(input) <= plan.hi
			if active {
				for _, term := range plan.terms {
					if bytes.HasSuffix(bytes.ToLower(input), []byte(term.Text)) {
						want |= 1 << term.Bit
					}
				}
			}
			if ok != active || want != got {
				t.Fatalf("row=%d track=%v length=%d got=%d/%t want=%d/%t", i, tk, len(input), got, ok, want, active)
			}
		}
		check(TrackRaw, raw, data)
		check(TrackRaw, other, data)
		if sc.Stats.HasDecoded {
			check(TrackDecoded, dec, sc.NormBytes())
			count++
		}
		if _, ok := out.Literals(TrackRaw).Endings(dec); ok {
			t.Fatal("cross-track terminal")
		}
	}
	if count == 0 {
		t.Fatal("normalization workload absent")
	}
}
