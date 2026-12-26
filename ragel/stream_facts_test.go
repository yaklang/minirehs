package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestPassiveStreamLiterals(t *testing.T) {
	b := NewBuilder()
	ordinary := b.Flag("ordinary")
	b.RuleFlag(ordinary, b.LitI("green"))
	spec := []LiteralBit{{0, "banana"}, {1, "ana"}, {2, "loop"}, {63, "panda"}, {63, "loop"}, {3, "ana"}}
	b.ObserveLiterals(spec[:3]...)
	b.ObserveLiterals(spec[3:]...)
	next := b.Flag("later")
	b.RuleFlag(next, b.LitI("blue"))
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	only := p.DecisionFlags(BuildFlagMask(ordinary, next, 64, 127))
	if only != BuildFlagMask(ordinary, next) {
		t.Fatal("fact range overlaps a decision word")
	}
	m, _ := CompileLiteralMask(spec)
	for _, pr := range []*Program{p, p.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		opts := StreamOptions{EnableInlineDecode: true}
		r := rand.New(rand.NewSource(9742))
		for n := 0; n < 450; n++ {
			list := []string{"banAna", "Loop", "paNda", "%6cOop", "green", "BLUE", "plain", "mix", "aNa", "%20"}
			var pieces []string
			for j := 0; j < n%17+1; j++ {
				pieces = append(pieces, list[r.Intn(len(list))])
			}
			raw := []byte(strings.Repeat(" ", n%130) + strings.Join(pieces, " "))
			if _, err = pr.ScanStream(raw, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			hasEffect := false
			for i, v := range [][]byte{raw, sc.NormBytes()} {
				got, known := sc.LiteralFacts(TrackKind(i))
				if len(v) == 0 {
					if known {
						t.Fatal("unused track reported")
					}
					continue
				}
				want, _ := m.Matches(v)
				if !known || got != want {
					t.Fatalf("row=%d track=%d known=%t got=%x want=%x", n, i, known, got, want)
				}
				s := strings.ToLower(string(v))
				hasEffect = hasEffect || strings.Contains(s, "green") || strings.Contains(s, "blue")
				if got != 0 && sc.ZeroTrackEffects() {
					t.Fatal("physical flags missing")
				}
			}
			if sc.ZeroDecisionEffects() == hasEffect {
				t.Fatalf("decision state leaked at row %d", n)
			}
		}
	}
}
