package ragel

import (
	"strings"
	"testing"
)

// The fast prefix must feed every name register, even after changing
// the list program on a reused cursor. Use independent prefix facts.
func TestProbeNameSubscriptionAcrossReuse(t *testing.T) {
	forms := contractForms(t, "[A-Z][a-z]+", "a+", "")
	tx, e := CompileTextPlan(TextSpec{Forms: forms})
	if e != nil {
		t.Fatal(e)
	}
	bare, e := CompileListNames(contractListSchema(), tx)
	if e != nil {
		t.Fatal(e)
	}
	aux, e := contractForms(t, "[a-zA-Z]+", "Blue", "x.*").WithOutputs(8, 16, 32)
	if e != nil {
		t.Fatal(e)
	}
	both, e := bare.WithNameSketch("prefix").WithAdditionalNameForms(aux)
	if e != nil {
		t.Fatal(e)
	}
	if both.compact == nil {
		t.Fatal("compact route required")
	}
	var rt flowRuntime
	for round, g := range []*ListProgram{both, bare, both, both.WithNameSketch("another"), bare, both} {
		rt.group.List = g
		for _, word := range []string{"Blue", "a", "aa", "x2", "abc", "X", strings.Repeat("a", 64), "Bluea", ""} {
			for split := 0; split <= len(word); split++ {
				rt.names.Reset(rt.storage[:1024])
				rt.pair.resetFlowPair(g, &rt.names, false)
				rt.acceptPlainKeySlice([]byte(word[:split]), 0)
				for i := split; i < len(word); i++ {
					rt.accept(word[i], i)
				}
				rt.accept('@', len(word))
				z := rt.pair.pair.event
				out := forms.ClassifyString(word)
				if g.nameAux != nil {
					out |= aux.ClassifyString(word)
				}
				if z.NameForms != out {
					t.Fatalf("auxiliary round=%d width=%d split=%d got=%x need=%x", round, len(word), split, z.NameForms, out)
				}
				if z.SketchKnown != (g.sketch != nil) {
					t.Fatal("sketch liveness")
				}
				if g.sketch != nil {
					seed := *g.sketch
					for i := range len(word) {
						seed = spellingNext(seed, word[i])
					}
					if z.NameSketch != seed {
						t.Fatalf("sketch round=%d width=%d split=%d", round, len(word), split)
					}
				}
			}
		}
	}
}
