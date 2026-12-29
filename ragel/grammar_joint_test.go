package ragel

import (
	"math/rand"
	"reflect"
	"testing"
)

func TestJoinedLexAndSurfaceParity(t *testing.T) {
	rng := rand.New(rand.NewSource(207))
	for _, view := range []Projection{0, ProjectPercent, ProjectJSON, ProjectForm} {
		schema := grammarExample()
		schema.Grammar.Triggers[0] = Trigger{Always(), view | ProjectGroups}
		spec := &SurfaceSpec{Syntax: true, CheckUTF8: true, Pairs: "()[]", Quotes: "'\"", Escape: 92, LineOpen: "//", LineEnd: 10, BlockOpen: "/*", BlockClose: "*/", Infix: 39, Interior: 2}
		spec.Trim['t'] = true
		spec.Counted['a'] = true
		spec.Totals['b'] = 3
		schema.Surface = spec
		orig := testGrammar(t, schema)
		fast := testGrammar(t, schema)
		if fast.lex.combined == nil {
			t.Fatal("joint lexicon inactive")
		}
		orig.lex.combined = nil
		orig.surface.plain = [256]bool{}
		var a, b GrammarStream
		var ea, eb []GrammarEvent
		chars := []byte("abTaG_tag0120%aaabaaaaxy%A1\n\t/ ()[]*'\\\"")
		for i := 0; i < 2000; i++ {
			raw := make([]byte, rng.Intn(256))
			for j := range raw {
				raw[j] = chars[rng.Intn(len(chars))]
				if rng.Intn(25) == 0 {
					raw[j] = byte(rng.Intn(256))
				}
			}
			ea = ea[:0]
			eb = eb[:0]
			a.Reset(orig, func(e GrammarEvent) { ea = append(ea, e) })
			b.Reset(fast, func(e GrammarEvent) { eb = append(eb, e) })
			if a.Begin(3, 45) != nil || b.Begin(3, 45) != nil {
				t.Fatal("begin")
			}
			for j := 0; j < len(raw); {
				k := min(j+rng.Intn(21)+1, len(raw))
				if a.Feed(raw[j:k]) != nil || b.Feed(raw[j:k]) != nil || a.Status() != b.Status() {
					t.Fatalf("view %d row %d at %d", view, i, k)
				}
				j = k
			}
			x, xe := a.End()
			y, ye := b.End()
			if xe != ye || !reflect.DeepEqual(x, y) || !reflect.DeepEqual(ea, eb) || a.Stats() != b.Stats() {
				t.Fatalf("view %d row %d", view, i)
			}
		}
	}
}
